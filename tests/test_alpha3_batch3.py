"""Tests for 2.0.0-alpha3 #236: encrypted keyring backend, migration, memfd delivery & explicit policy."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from bui.cli.secrets import handle_secret_command
from bui.core import launch
from bui.core.compartments import (
    CompartmentError,
    CompartmentValidationError,
    clone_compartment,
    create_compartment,
    create_secrets_memfd,
    destroy_compartment,
    get_secrets_path,
    list_compartment_secret_keys,
    load_compartment,
    load_compartment_secrets,
    migrate_compartment_secrets,
    prepare_launch_secrets_payload,
    remove_compartment_secret,
    reset_compartment,
    set_compartment_secret,
)
from bui.core.default_profiles import ensure_profiles_initialized
from bui.core.model import BoundDirectory, SandboxConfig
from bui.core.net.secrets_handoff import SECRETS_HANDOFF_SCRIPT, spawn_secrets_handoff_server
from bui.core.process_runner import prepare_secrets_fd
from bui.core.profiles import Profile
from bui.core.runtime_bindings import RuntimeBindings


class _FakeSecretTool:
    """In-memory stand-in for host D-Bus Secret Service probe + ``secret-tool``."""

    def __init__(self) -> None:
        self.store: dict[tuple[str, str], bytes] = {}
        self.locked_store: dict[tuple[str, str], bytes] = {}
        self.calls: list[list[str]] = []
        self.locked = False
        self.service_unavailable = False
        self.fail_lookup_key: str | None = None
        self.corrupt_readback_key: str | None = None

    def _search_items_json(self, argv: list[str]) -> str:
        attrs: dict[str, str] = {}
        if "a{ss}" in argv:
            pos = argv.index("a{ss}")
            count = int(argv[pos + 1])
            pair_tokens = argv[pos + 2 : pos + 2 + 2 * count]
            for i in range(0, len(pair_tokens), 2):
                attrs[pair_tokens[i]] = pair_tokens[i + 1]
        mid = attrs.get("bui.media_id", "")
        key = attrs.get("bui.key")

        def _matches(mapping: dict[tuple[str, str], bytes], col: str) -> list[str]:
            out: list[str] = []
            for idx, (m, k) in enumerate(sorted(mapping)):
                if m == mid and (key is None or k == key):
                    out.append(f"/org/freedesktop/secrets/collection/{col}/{idx}")
            return out

        if self.locked:
            unlocked_paths: list[str] = []
            locked_paths = _matches(self.store, "login") + _matches(self.locked_store, "secondary")
        else:
            unlocked_paths = _matches(self.store, "login")
            locked_paths = _matches(self.locked_store, "secondary")
        return json.dumps({"type": "aoao", "data": [unlocked_paths, locked_paths]})

    def run(self, argv, *, input=None, text=False, **_kwargs):
        self.calls.append(list(argv))
        exe = Path(argv[0]).name

        # D-Bus lock-state and SearchItems probes (busctl / gdbus / dbus-send) — never decrypts secrets
        if exe in ("busctl", "gdbus", "dbus-send"):
            if self.service_unavailable:
                return subprocess.CompletedProcess(
                    argv, 1, stdout="", stderr="org.freedesktop.DBus.Error.ServiceUnknown"
                )
            if "SearchItems" in argv:
                return subprocess.CompletedProcess(
                    argv, 0, stdout=self._search_items_json(argv), stderr=""
                )
            val = "b true\n" if self.locked else "b false\n"
            return subprocess.CompletedProcess(argv, 0, stdout=val, stderr="")

        assert argv[1] != "search", "detect_keyring_status must NEVER run secret-tool search"

        if self.locked:
            err = "Cannot access locked keyring" if text else b"Cannot access locked keyring"
            empty = "" if text else b""
            return subprocess.CompletedProcess(argv, 1, stdout=empty, stderr=err)

        cmd = argv[1]
        attrs: dict[str, str] = {}
        idx = 2
        while idx < len(argv):
            if argv[idx].startswith("--"):
                idx += 1
                continue
            if idx + 1 < len(argv):
                attrs[argv[idx]] = argv[idx + 1]
                idx += 2
            else:
                break
        media_id = attrs.get("bui.media_id", "")
        key = attrs.get("bui.key", "")
        if cmd == "store":
            raw = input.encode("utf-8") if isinstance(input, str) else (input or b"")
            self.store[(media_id, key)] = raw
            return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
        if cmd == "lookup":
            if self.fail_lookup_key == key:
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"simulated lookup failure")
            if (media_id, key) not in self.store:
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            val = self.store[(media_id, key)]
            if self.corrupt_readback_key == key:
                val = val + b"_CORRUPTED"
            return subprocess.CompletedProcess(argv, 0, stdout=val, stderr=b"")
        if cmd == "clear":
            if key:
                self.store.pop((media_id, key), None)
            else:
                for mk in [k for k in self.store if k[0] == media_id]:
                    del self.store[mk]
            return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
        return subprocess.CompletedProcess(argv, 2, stdout=b"", stderr=f"unexpected cmd {cmd}".encode())


@pytest.fixture
def fake_keyring(monkeypatch):
    ft = _FakeSecretTool()

    def _which(name: str) -> str | None:
        if name == "secret-tool":
            return "/usr/bin/secret-tool"
        if name == "busctl":
            return "/usr/bin/busctl"
        return None

    monkeypatch.setattr("bui.core.compartments.secrets.shutil.which", _which)
    monkeypatch.setattr("bui.core.compartments.secrets._has_session_bus", lambda: True)
    monkeypatch.setattr("bui.core.compartments.secrets.subprocess.run", ft.run)
    return ft


class TestKeyringBackendAndMigration:
    """Verify Secret Service keyring isolation, failure modes, migration, and lifecycle (#236)."""

    def test_keyring_store_lookup_list_remove_and_media_id_isolation(self, tmp_path, fake_keyring):
        c1 = create_compartment("svc", policy="ai-cli", secrets_backend="keyring", base_dir=tmp_path)
        loc = set_compartment_secret("svc", "API_KEY", "secret-alpha", base_dir=tmp_path)
        assert str(loc).startswith("keyring:")
        assert not get_secrets_path("svc", base_dir=tmp_path).exists()
        assert list_compartment_secret_keys("svc", base_dir=tmp_path) == ["API_KEY"]
        # Secret value MUST never appear in secret-tool argv
        assert all("secret-alpha" not in arg for call in fake_keyring.calls for arg in call)
        assert load_compartment_secrets("svc", base_dir=tmp_path) == {"API_KEY": "secret-alpha"}

        # Clone keeps backend but copies zero secrets
        cloned = clone_compartment("svc", "svc-clone", base_dir=tmp_path)
        assert cloned.secrets_backend == "keyring"
        assert cloned.secret_keys == []
        assert list_compartment_secret_keys("svc-clone", base_dir=tmp_path) == []

        # Reset retains keyring secrets
        reset_compartment("svc", base_dir=tmp_path)
        assert load_compartment_secrets("svc", base_dir=tmp_path) == {"API_KEY": "secret-alpha"}

        # Destroy purges keyring secrets
        destroy_compartment("svc", base_dir=tmp_path)
        assert (c1.media_id, "API_KEY") not in fake_keyring.store

        # Recreating same name gets a fresh media_id and cannot see stale entries
        fake_keyring.store[(c1.media_id, "STALE_KEY")] = b"should-not-leak"
        c2 = create_compartment("svc", policy="ai-cli", secrets_backend="keyring", base_dir=tmp_path)
        assert c2.media_id != c1.media_id
        assert list_compartment_secret_keys("svc", base_dir=tmp_path) == []

    def test_locked_or_unavailable_keyring_fails_closed(self, tmp_path, fake_keyring, monkeypatch):
        create_compartment("lockedcomp", policy="ai-cli", secrets_backend="keyring", base_dir=tmp_path)
        set_compartment_secret("lockedcomp", "TOK", "val1", base_dir=tmp_path)
        # Listing keys does NOT touch or unlock the keyring
        fake_keyring.calls.clear()
        fake_keyring.locked = True
        assert list_compartment_secret_keys("lockedcomp", base_dir=tmp_path) == ["TOK"]
        assert fake_keyring.calls == []

        # Loading secrets MUST fail explicitly when locked (never silent empty or plaintext)
        with pytest.raises(CompartmentError, match="locked"):
            load_compartment_secrets("lockedcomp", base_dir=tmp_path)
        with pytest.raises(CompartmentError, match="locked"):
            prepare_launch_secrets_payload("lockedcomp", keys=["TOK"], base_dir=tmp_path)

        # Unavailable secret-tool also fails explicitly
        monkeypatch.setattr("bui.core.compartments.secrets.shutil.which", lambda _name: None)
        with pytest.raises(CompartmentError, match="not installed"):
            prepare_launch_secrets_payload("lockedcomp", keys=["TOK"], base_dir=tmp_path)

    def test_migrate_roundtrip_and_rollback_on_readback_failure(self, tmp_path, fake_keyring):
        create_compartment("mig", policy="ai-cli", base_dir=tmp_path)
        set_compartment_secret("mig", "K1", "v1", base_dir=tmp_path)
        set_compartment_secret("mig", "K2", "v2'quote", base_dir=tmp_path)
        assert get_secrets_path("mig", base_dir=tmp_path).exists()

        # Failed readback aborts migration and preserves plaintext secrets.env intact
        fake_keyring.corrupt_readback_key = "K2"
        with pytest.raises(CompartmentError, match="readback"):
            migrate_compartment_secrets("mig", "keyring", base_dir=tmp_path)
        assert load_compartment("mig", base_dir=tmp_path).secrets_backend == "plaintext"
        assert get_secrets_path("mig", base_dir=tmp_path).exists()
        assert fake_keyring.store == {}

        # Successful migration plaintext -> keyring removes secrets.env only after commit
        fake_keyring.corrupt_readback_key = None
        keys = migrate_compartment_secrets("mig", "keyring", base_dir=tmp_path)
        assert keys == ["K1", "K2"]
        assert load_compartment("mig", base_dir=tmp_path).secrets_backend == "keyring"
        assert not get_secrets_path("mig", base_dir=tmp_path).exists()
        assert load_compartment_secrets("mig", base_dir=tmp_path) == {"K1": "v1", "K2": "v2'quote"}

        # Round-trip keyring -> plaintext restores 0600 secrets.env and purges keyring
        keys_back = migrate_compartment_secrets("mig", "plaintext", base_dir=tmp_path)
        assert keys_back == ["K1", "K2"]
        assert load_compartment("mig", base_dir=tmp_path).secrets_backend == "plaintext"
        assert get_secrets_path("mig", base_dir=tmp_path).exists()
        assert fake_keyring.store == {}
        assert load_compartment_secrets("mig", base_dir=tmp_path) == {"K1": "v1", "K2": "v2'quote"}

    def test_concurrent_keyring_set_and_remove_preserve_consistency(self, tmp_path, fake_keyring):
        create_compartment("kconc", policy="ai-cli", secrets_backend="keyring", base_dir=tmp_path)
        set_compartment_secret("kconc", "K1", "one", base_dir=tmp_path)

        entered = threading.Event()
        release = threading.Event()
        rem_done = threading.Event()
        orig_run = fake_keyring.run

        def _paused_run(argv, **kwargs):
            if argv[1] == "store" and "K2" in argv and not entered.is_set():
                entered.set()
                release.wait(timeout=2.0)
            return orig_run(argv, **kwargs)

        def _add():
            set_compartment_secret("kconc", "K2", "two", base_dir=tmp_path)

        def _rem():
            assert entered.wait(timeout=2.0)
            remove_compartment_secret("kconc", "K1", base_dir=tmp_path)
            rem_done.set()

        with patch("bui.core.compartments.secrets.subprocess.run", side_effect=_paused_run):
            t1 = threading.Thread(target=_add)
            t2 = threading.Thread(target=_rem)
            t1.start()
            t2.start()
            assert entered.wait(timeout=2.0)
            assert not rem_done.wait(timeout=0.15)
            release.set()
            t1.join(timeout=3.0)
            t2.join(timeout=3.0)

        assert load_compartment_secrets("kconc", base_dir=tmp_path) == {"K2": "two"}


class TestExplicitDeliveryAndZeroDiskLaunch:
    """Verify untrusted explicit-only default, --no-secrets without unlock, and zero disk copies (#236)."""

    def test_untrusted_defaults_to_explicit_and_ai_cli_keeps_all(self, tmp_path):
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        u_cfg, _ = Profile(profiles_dir / "untrusted.json").load(["/usr/bin/true"])
        a_cfg, _ = Profile(profiles_dir / "ai-cli.json").load(["/usr/bin/true"])
        assert u_cfg.environment.secrets_delivery == "explicit"
        assert a_cfg.environment.secrets_delivery == "all"

    def test_launch_with_untrusted_explicit_and_no_secrets_avoids_keyring_unlock(self, tmp_path, fake_keyring):
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        create_compartment("u", policy="untrusted", secrets_backend="keyring", base_dir=comp_root)
        set_compartment_secret("u", "TOKEN", "tok_secret_value", base_dir=comp_root)
        fake_keyring.locked = True
        fake_keyring.calls.clear()

        u_cfg, _ = Profile(profiles_dir / "untrusted.json").load(["/usr/bin/true"])
        with (
            patch("bui.core.launch.load_profile", return_value=u_cfg),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.execute_sandbox") as mock_exec,
        ):
            launch.run_compartment_command("u", ["/usr/bin/true"], base_dir=comp_root, quiet=True)
        assert mock_exec.call_args.kwargs["secrets_payload"] is None
        assert fake_keyring.calls == []
        # No temporary scoped secret file created on disk
        assert not list((comp_root / "u").glob("bui-scoped-secrets-*"))

        # --no-secrets also never touches keyring even on ai-cli
        a_cfg, _ = Profile(profiles_dir / "ai-cli.json").load(["/usr/bin/true"])
        with (
            patch("bui.core.launch.load_profile", return_value=a_cfg),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.execute_sandbox") as mock_exec2,
        ):
            launch.run_compartment_command("u", ["/usr/bin/true"], no_secrets=True, base_dir=comp_root, quiet=True)
        assert mock_exec2.call_args.kwargs["secrets_payload"] is None
        assert fake_keyring.calls == []

        # Explicit --secret TOKEN unlocks and passes ONLY TOKEN in-memory
        fake_keyring.locked = False
        u_cfg2, _ = Profile(profiles_dir / "untrusted.json").load(["/usr/bin/true"])
        with (
            patch("bui.core.launch.load_profile", return_value=u_cfg2),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.execute_sandbox") as mock_exec3,
        ):
            launch.run_compartment_command("u", ["/usr/bin/true"], secret_names=["TOKEN"], base_dir=comp_root, quiet=True)
        assert "TOKEN=tok_secret_value" in mock_exec3.call_args.kwargs["secrets_payload"]
        assert mock_exec3.call_args.kwargs["secret_keys"] == ["TOKEN"]
        assert not list((comp_root / "u").glob("bui-scoped-secrets-*"))

        # Missing requested key fails explicitly
        u_cfg3, _ = Profile(profiles_dir / "untrusted.json").load(["/usr/bin/true"])
        with (
            patch("bui.core.launch.load_profile", return_value=u_cfg3),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            pytest.raises(SystemExit) as exc,
        ):
            launch.run_compartment_command("u", ["/usr/bin/true"], secret_names=["NO_SUCH"], base_dir=comp_root, quiet=True)
        assert exc.value.code == 1


class TestSecretsCliAndInspectorUI:
    """Verify `bui secret status|migrate` CLI and Inspector SecretsTab migration UI (#236)."""

    def test_cli_status_and_migrate_json(self, tmp_path, fake_keyring, capsys):
        create_compartment("c1", policy="ai-cli", base_dir=tmp_path)
        set_compartment_secret("c1", "GH_TOKEN", "ghp_xyz", base_dir=tmp_path)

        handle_secret_command(["status", "c1", "--json"], base_dir=tmp_path)
        st = json.loads(capsys.readouterr().out)
        assert st["backend"] == "plaintext"
        assert st["keys"] == ["GH_TOKEN"]
        assert st["keyring"]["ready"] is True

        handle_secret_command(["migrate", "c1", "keyring"], base_dir=tmp_path)
        out = capsys.readouterr().out
        assert "keyring" in out
        assert "backups" in out.lower()

        handle_secret_command(["status", "c1", "--json"], base_dir=tmp_path)
        st2 = json.loads(capsys.readouterr().out)
        assert st2["backend"] == "keyring"
        assert st2["keys"] == ["GH_TOKEN"]

    @pytest.mark.asyncio
    async def test_inspector_secrets_tab_shows_backend_and_migrates(self, tmp_path, fake_keyring):
        from textual.widgets import Static, TabbedContent
        from bui.manager.app import CompartmentManagerApp

        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir(mode=0o700)
        create_compartment("web", policy="ai-cli", base_dir=comp_root)
        set_compartment_secret("web", "K", "v1", base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            app.screen.query_one("#inspector-tabs", TabbedContent).active = "tab-secrets"
            await pilot.pause()

            assert "Plaintext" in str(app.screen.query_one("#secrets-hint", Static).render())
            await pilot.click("#btn-migrate-secrets")
            await pilot.pause()
            await pilot.click("#confirm-ok-btn")
            await pilot.pause()

            assert load_compartment("web", base_dir=comp_root).secrets_backend == "keyring"
            assert "Encrypted Keyring" in str(app.screen.query_one("#secrets-hint", Static).render())
            assert not get_secrets_path("web", base_dir=comp_root).exists()


@pytest.mark.skipif(
    os.environ.get("BUI_TEST_NETWORK") != "1" or not shutil.which("bwrap"),
    reason="requires BUI_TEST_NETWORK=1 and bwrap",
)
class TestZeroDiskMemfdLiveSandbox:
    """Live bwrap verification for direct memfd and SCM_RIGHTS handoff secret delivery (#236)."""

    def _base_cfg(self, tmp_path: Path, script: str, payload: str) -> SandboxConfig:
        cfg = SandboxConfig(command=["/usr/bin/python3", "-c", script])
        for sys_dir in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
            if Path(sys_dir).exists():
                cfg.bound_dirs.append(BoundDirectory(path=Path(sys_dir), readonly=True))
        cfg.network.share_net = False
        cfg.network.bind_resolv_conf = False
        cfg.network.bind_ssl_certs = False
        cfg.namespace.unshare_net = True
        cfg.namespace.unshare_user = True
        cfg.environment.clear_env = True
        cfg.runtime_bindings = RuntimeBindings(secrets_payload=payload, secrets_keys=["SYNTH_TOK"])
        return cfg

    def test_live_bwrap_direct_memfd_delivery_and_unlink(self, tmp_path):
        script = (
            "import os\n"
            "assert os.environ.get('SYNTH_TOK') == 'memfd_live_value_42'\n"
            "assert not os.path.exists('/run/bui-secrets.env')\n"
        )
        cfg = self._base_cfg(tmp_path, script, "SYNTH_TOK='memfd_live_value_42'\n")
        cmd = cfg.build_command()
        assert "memfd_live_value_42" not in " ".join(cmd[: cmd.index("--")])
        cmd, sfd = prepare_secrets_fd(cmd, secrets_payload="SYNTH_TOK='memfd_live_value_42'\n")
        assert sfd is not None
        try:
            res = subprocess.run(cmd, pass_fds=(sfd,), capture_output=True, text=True, timeout=20)
        finally:
            os.close(sfd)
        assert res.returncode == 0, res.stderr

    def test_live_bwrap_scm_rights_handoff_delivery_and_unlink(self, tmp_path):
        script = (
            "import os\n"
            "assert os.environ.get('SYNTH_TOK') == 'handoff_live_value_99'\n"
            "assert not os.path.exists('/run/bui-secrets.env')\n"
        )
        payload = "SYNTH_TOK='handoff_live_value_99'\n"
        cfg = self._base_cfg(tmp_path, script, payload)
        cmd = cfg.build_command()
        # Replace sentinel with --perms 0600 --file 9 /run/bui-secrets.env (exact pasta wrapper shape)
        idx = cmd.index("__BUI_SECRETS_MEMFD__")
        cmd = [*cmd[: idx - 1], "--perms", "0600", "--file", "9", "/run/bui-secrets.env", *cmd[idx + 2 :]]

        sock_path = tmp_path / "secrets.sock"
        memfd = create_secrets_memfd(payload)
        srv_proc = spawn_secrets_handoff_server(sock_path, memfd, timeout=10.0)
        os.close(memfd)
        try:
            # Readiness handshake guarantees socket is listening immediately (no polling needed, #236)
            assert sock_path.exists()

            exec_cmd = [
                sys.executable,
                "-I",
                str(SECRETS_HANDOFF_SCRIPT),
                "--recv-exec",
                str(sock_path),
                "9",
                "--",
                *cmd,
            ]
            res = subprocess.run(exec_cmd, capture_output=True, text=True, timeout=20)
            assert res.returncode == 0, res.stderr
            srv_proc.wait(timeout=5.0)
            assert not sock_path.exists()
        finally:
            if srv_proc.poll() is None:
                srv_proc.terminate()
                srv_proc.wait(timeout=2.0)


class TestBatch3SecurityReviewRegressions:
    """Regression suite covering every #230 and #236 security review finding."""

    def test_dbus_lock_probe_never_runs_secret_tool_search_and_detects_locked(
        self, fake_keyring
    ):
        from bui.core.compartments import detect_keyring_status

        st = detect_keyring_status()
        assert st.available and st.ready and not st.locked
        assert all("search" not in call for call in fake_keyring.calls)

        fake_keyring.locked = True
        st_locked = detect_keyring_status()
        assert st_locked.available and not st_locked.ready and st_locked.locked

        fake_keyring.locked = False
        fake_keyring.service_unavailable = True
        st_unavail = detect_keyring_status()
        assert not st_unavail.available and not st_unavail.ready and not st_unavail.locked

    def test_keyring_preserves_crlf_and_enforces_8kib_limit(self, tmp_path, fake_keyring):
        create_compartment("bincomp", policy="ai-cli", secrets_backend="keyring", base_dir=tmp_path)
        set_compartment_secret("bincomp", "CERT", "line1\r\nline2\rline3", base_dir=tmp_path)
        assert load_compartment_secrets("bincomp", base_dir=tmp_path) == {
            "CERT": "line1\r\nline2\rline3"
        }
        with pytest.raises(CompartmentValidationError, match="8192"):
            set_compartment_secret("bincomp", "HUGE", "x" * 9000, base_dir=tmp_path)

    def test_memfd_is_sealed_and_pipe_fallback_handles_over_64kib(self, monkeypatch):
        import fcntl

        fd = create_secrets_memfd("A='1'\n")
        try:
            seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
            assert seals & fcntl.F_SEAL_WRITE
            assert seals & fcntl.F_SEAL_SEAL
            with pytest.raises(PermissionError):
                os.write(fd, b"tamper")
        finally:
            os.close(fd)

        # Pipe fallback > 64 KiB must not deadlock
        monkeypatch.delattr(os, "memfd_create", raising=False)
        big = "BIG='" + ("a" * 100_000) + "'\n"
        rfd = create_secrets_memfd(big)
        try:
            chunks = []
            while True:
                data = os.read(rfd, 16384)
                if not data:
                    break
                chunks.append(data)
            assert b"".join(chunks).decode("utf-8") == big
        finally:
            os.close(rfd)

    def test_legacy_compartment_without_media_id_does_not_self_deadlock(self, tmp_path):
        comp = create_compartment("legacy-c", policy="ai-cli", base_dir=tmp_path)
        set_compartment_secret("legacy-c", "K1", "val1", base_dir=tmp_path)
        meta_path = comp.get_metadata_path(tmp_path)
        raw = json.loads(meta_path.read_text(encoding="utf-8"))
        raw.pop("media_id", None)
        meta_path.write_text(json.dumps(raw), encoding="utf-8")

        payload, keys = prepare_launch_secrets_payload("legacy-c", base_dir=tmp_path)
        assert keys == ["K1"]
        assert payload is not None and "K1=val1" in payload

    def test_locked_destroy_fails_closed_and_orphan_purge_and_interrupted_migration(
        self, tmp_path, fake_keyring, capsys
    ):
        c = create_compartment("orphan", policy="ai-cli", secrets_backend="keyring", base_dir=tmp_path)
        set_compartment_secret("orphan", "K1", "v1", base_dir=tmp_path)
        fake_keyring.locked = True
        with pytest.raises(CompartmentError, match="locked"):
            destroy_compartment("orphan", base_dir=tmp_path)
        # Directory and metadata must survive failed destroy when keyring is locked
        assert c.get_dir(tmp_path).exists()

        # Orphan keyring item with empty secret_keys is still purged on unlock+destroy
        fake_keyring.locked = False
        remove_compartment_secret("orphan", "K1", base_dir=tmp_path)
        fake_keyring.store[(c.media_id, "ORPHAN")] = b"leftover"
        destroy_compartment("orphan", base_dir=tmp_path)
        assert (c.media_id, "ORPHAN") not in fake_keyring.store

        # Empty compartment refuses migration to keyring when unavailable
        create_compartment("empty-c", policy="ai-cli", base_dir=tmp_path)
        fake_keyring.service_unavailable = True
        with pytest.raises(CompartmentError, match="Cannot migrate"):
            migrate_compartment_secrets("empty-c", "keyring", base_dir=tmp_path)

        # Interrupted migration leaves plaintext secrets.env -> status warns & re-running cleans up
        fake_keyring.service_unavailable = False
        set_compartment_secret("empty-c", "T", "v", base_dir=tmp_path)
        migrate_compartment_secrets("empty-c", "keyring", base_dir=tmp_path)
        plain_path = get_secrets_path("empty-c", base_dir=tmp_path)
        plain_path.write_text("T='v'\n", encoding="utf-8")

        handle_secret_command(["status", "empty-c", "--json"], base_dir=tmp_path)
        st = json.loads(capsys.readouterr().out)
        assert st["leftover_plaintext_file"] is True

        migrate_compartment_secrets("empty-c", "keyring", base_dir=tmp_path)
        assert not plain_path.exists()

    def test_cli_set_and_migrate_reject_stale_media_id_on_recreate(self, tmp_path, fake_keyring):
        c1 = create_compartment("stale-cli", policy="ai-cli", base_dir=tmp_path)

        def _recreate_during_prompt(_prompt):
            destroy_compartment("stale-cli", base_dir=tmp_path)
            create_compartment("stale-cli", policy="ai-cli", base_dir=tmp_path)
            return "secret-value"

        with (
            patch("bui.cli.secrets.sys.stdin.isatty", return_value=True),
            patch("bui.cli.secrets.getpass.getpass", side_effect=_recreate_during_prompt),
            pytest.raises(SystemExit) as exc,
        ):
            handle_secret_command(["set", "stale-cli", "API_KEY"], base_dir=tmp_path)
        assert exc.value.code == 1
        assert list_compartment_secret_keys("stale-cli", base_dir=tmp_path) == []

        with pytest.raises(CompartmentError, match="recreated or replaced"):
            migrate_compartment_secrets(
                "stale-cli", "keyring", base_dir=tmp_path, expected_media_id=c1.media_id
            )

    def test_explicit_selection_across_desktop_shim_summary_and_completion(self, tmp_path):
        from bui.cli.completion import complete_words
        from bui.core.desktop.entries import add_desktop_entry, parse_desktop_file
        from bui.core.desktop.shims import add_shim
        from bui.core.model import SandboxConfig
        from bui.manager.models import spawn_compartment_launcher

        comp_root = tmp_path / "compartments"
        apps_dir = tmp_path / "apps"
        icons_dir = tmp_path / "icons"
        sys_apps = tmp_path / "sys-apps"
        bin_dir = tmp_path / "bin"
        sys_apps.mkdir()
        create_compartment("appc", policy="untrusted", base_dir=comp_root)

        src_desktop = sys_apps / "demo.desktop"
        src_desktop.write_text(
            "[Desktop Entry]\nType=Application\nName=Demo\nExec=/usr/bin/true\n",
            encoding="utf-8",
        )
        entry = add_desktop_entry(
            "appc",
            str(src_desktop),
            secret_names=["API_KEY"],
            base_dir=comp_root,
            applications_dir=apps_dir,
            icons_dir=icons_dir,
        )
        main = dict(parse_desktop_file(entry.path)[0][1])
        assert "--secret API_KEY" in main["Exec"]

        tool = tmp_path / "mytool"
        tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        tool.chmod(0o755)
        shim = add_shim(
            "appc",
            str(tool),
            no_secrets=True,
            base_dir=comp_root,
            bin_dir=bin_dir,
        )
        assert "--no-secrets" in shim.path.read_text(encoding="utf-8")

        cfg = SandboxConfig(command=["true"])
        cfg.environment.secrets_delivery = "explicit"
        assert "Explicit only" in (cfg.environment.to_summary() or "")

        with patch("bui.manager.models.subprocess.run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess(
                ["bui-launch"], 0, stdout="", stderr="Note: 1 stored secret(s) withheld\n"
            )
            ok, msg = spawn_compartment_launcher(
                "appc",
                ["true"],
                detach=True,
                secret_names=["API_KEY"],
            )
            assert ok
            assert "withheld" in msg
            called_cmd = mock_run.call_args[0][0]
            assert "--secret" in called_cmd and "API_KEY" in called_cmd

        assert "status" in complete_words(["bui", "secret", ""], 2, base_dir=comp_root)
        assert "migrate" in complete_words(["bui", "secret", ""], 2, base_dir=comp_root)
        assert complete_words(["bui", "secret", "migrate", "appc", ""], 4, base_dir=comp_root) == [
            "keyring",
            "plaintext",
        ]

    @pytest.mark.asyncio
    async def test_secrets_tab_reveal_error_preserves_table_and_reveals_single_key(
        self, tmp_path, fake_keyring
    ):
        from textual.widgets import Button, DataTable, TabbedContent
        from bui.manager.app import CompartmentManagerApp

        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir(mode=0o700)
        create_compartment("secui", policy="ai-cli", secrets_backend="keyring", base_dir=comp_root)
        set_compartment_secret("secui", "A_KEY", "val-a", base_dir=comp_root)
        set_compartment_secret("secui", "B_KEY", "val-b", base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            app.screen.query_one("#inspector-tabs", TabbedContent).active = "tab-secrets"
            await pilot.pause()

            btn = app.screen.query_one("#btn-toggle-reveal-secret", Button)
            # Locked keyring reveal error must NOT wipe table rows or overwrite error status
            fake_keyring.locked = True
            btn.press()
            await pilot.pause()
            table = app.screen.query_one("#secrets-table", DataTable)
            assert table.row_count == 2
            assert "locked" in str(app.screen.query_one("#inspector-status").render()).lower()

            # Unlocking and revealing A_KEY must only look up A_KEY (not B_KEY)
            fake_keyring.locked = False
            fake_keyring.calls.clear()
            btn.press()
            await pilot.pause()
            lookup_calls = [c for c in fake_keyring.calls if len(c) > 1 and c[1] == "lookup"]
            assert any("A_KEY" in c for c in lookup_calls)
            assert all("B_KEY" not in c for c in lookup_calls)
            assert "Revealed secret 'A_KEY'" in str(app.screen.query_one("#inspector-status").render())

