"""Tests for keyring secrets backend, memfd zero-disk delivery, and handoff (#236)."""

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
from bui.core.net import secrets_handoff
from bui.core.net.secrets_handoff import SECRETS_HANDOFF_SCRIPT, spawn_secrets_handoff_server
from bui.core.process_runner import prepare_secrets_fd
from bui.core.profiles import Profile
from bui.core.runtime_bindings import RuntimeBindings
from helpers.secrets import FakeSecretTool as _FakeSecretTool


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
        monkeypatch.setattr("shutil.which", lambda _name: None)
        with pytest.raises(CompartmentError, match="not installed"):
            prepare_launch_secrets_payload("lockedcomp", keys=["TOK"], base_dir=tmp_path)

    def test_migrate_roundtrip_and_rollback_on_readback_failure(self, tmp_path, fake_keyring):
        create_compartment("mig", policy="ai-cli", secrets_backend="plaintext", base_dir=tmp_path)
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

        with patch("subprocess.run", side_effect=_paused_run):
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

        # Missing requested key raises CompartmentError (no SystemExit in core, #273)
        from bui.core.compartments import CompartmentError

        u_cfg3, _ = Profile(profiles_dir / "untrusted.json").load(["/usr/bin/true"])
        with (
            patch("bui.core.launch.load_profile", return_value=u_cfg3),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            pytest.raises(CompartmentError, match="NO_SUCH"),
        ):
            launch.run_compartment_command("u", ["/usr/bin/true"], secret_names=["NO_SUCH"], base_dir=comp_root, quiet=True)


class TestSecretsCliAndInspectorUI:
    """Verify `bui secret status|migrate` CLI and Inspector SecretsTab migration UI (#236)."""

    def test_cli_status_and_migrate_json(self, tmp_path, fake_keyring, capsys):
        create_compartment("c1", policy="ai-cli", secrets_backend="plaintext", base_dir=tmp_path)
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
        create_compartment("web", policy="ai-cli", secrets_backend="plaintext", base_dir=comp_root)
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
        create_compartment("empty-c", policy="ai-cli", secrets_backend="plaintext", base_dir=tmp_path)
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


class TestSecretsHandoffNoFdLeak:
    """#232: Close both readiness pipe ends and reap spawned helper on every error path."""

    def test_repeated_spawn_failures_leak_zero_fds_in_filter_and_audit(self, tmp_path):
        from bui.core.runtime_bindings import RuntimeBindings

        def _fd_count() -> int:
            return len(os.listdir("/proc/self/fd"))

        base_fds = _fd_count()
        for i in range(4):
            memfd = os.memfd_create("bui-test-sec", os.MFD_CLOEXEC)
            try:
                with patch("bui.core.net.secrets_handoff.subprocess.Popen", side_effect=OSError("spawn fail")):
                    with pytest.raises(OSError, match="spawn fail"):
                        secrets_handoff.spawn_secrets_handoff_server(tmp_path / f"s{i}.sock", memfd)
            finally:
                os.close(memfd)
        assert _fd_count() == base_fds

        # Readiness exception AFTER spawn must terminate & reap helper and close both pipe ends
        memfd2 = os.memfd_create("bui-test-sec2", os.MFD_CLOEXEC)
        spawned: list[subprocess.Popen] = []
        real_popen = subprocess.Popen

        def _capture_popen(*args, **kwargs):
            p = real_popen(*args, **kwargs)
            spawned.append(p)
            return p

        try:
            with (
                patch("bui.core.net.secrets_handoff.subprocess.Popen", side_effect=_capture_popen),
                patch("bui.core.net.secrets_handoff.select.select", side_effect=OSError("select interrupted")),
            ):
                with pytest.raises(OSError, match="select interrupted"):
                    secrets_handoff.spawn_secrets_handoff_server(tmp_path / "sel.sock", memfd2)
        finally:
            os.close(memfd2)
        assert spawned and spawned[0].poll() is not None
        assert _fd_count() == base_fds


class TestSecretsHandoffHardening320:
    """#320: Harden pasta secrets.sock handoff against /tmp-bound sandbox interception."""

    def test_handoff_uses_xdg_runtime_dir_and_state_fallback_never_tmp(self, tmp_path, monkeypatch):
        import stat
        from bui.core.detection import RuntimeDirError

        fake_tmp = tmp_path / "bui-net-fake"
        fake_tmp.mkdir(mode=0o700)

        # 1. Primary: $XDG_RUNTIME_DIR/bui/
        rt_dir = tmp_path / "rt"
        rt_dir.mkdir(mode=0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))
        with secrets_handoff.SecretsHandoffContext(fake_tmp, "API='rt_val'\n") as ctx:
            assert ctx.socket_path is not None and ctx.token_path is not None
            assert ctx.socket_path.parent == rt_dir / "bui"
            assert ctx.token_path.parent == rt_dir / "bui"
            assert not list(fake_tmp.iterdir())
            assert stat.S_IMODE(ctx.socket_path.parent.stat().st_mode) == 0o700
            assert stat.S_IMODE(ctx.token_path.stat().st_mode) == 0o600
            assert len(os.fsencode(str(ctx.socket_path))) <= 104
            saved_sock, saved_tok = ctx.socket_path, ctx.token_path
        assert not saved_sock.exists()
        assert not saved_tok.exists()

        # 2. Fallback: $XDG_STATE_HOME/bui/runtime/ when XDG_RUNTIME_DIR is unavailable
        state_home = tmp_path / "st"
        monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
        monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
        with patch("bui.core.detection.get_runtime_dir", side_effect=RuntimeDirError("no runtime")):
            with secrets_handoff.SecretsHandoffContext(fake_tmp, "API='state_val'\n") as ctx2:
                assert ctx2.socket_path is not None and ctx2.token_path is not None
                assert ctx2.socket_path.parent == state_home / "bui" / "runtime"
                assert ctx2.token_path.parent == state_home / "bui" / "runtime"
                assert not list(fake_tmp.iterdir())
                saved_sock2, saved_tok2 = ctx2.socket_path, ctx2.token_path
        assert not saved_sock2.exists()
        assert not saved_tok2.exists()

    def test_verify_peer_fails_closed_on_missing_peercred_wrong_uid_and_foreign_mnt_ns(self, monkeypatch):
        import socket as sock_mod
        import struct

        class _FakeConn:
            def __init__(self, pid: int, uid: int, gid: int = 0) -> None:
                self._creds = struct.pack("3i", pid, uid, gid)

            def getsockopt(self, _level, _opt, _buflen):
                return self._creds

        # 1. Missing SO_PEERCRED must fail CLOSED (False)
        monkeypatch.delattr(sock_mod, "SO_PEERCRED", raising=False)
        assert secrets_handoff._verify_peer(_FakeConn(os.getpid(), os.getuid())) is False

    def test_verify_peer_rejects_wrong_uid_bwrap_root_bwrap_ancestor_and_wrong_cgroup(self):
        import socket as sock_mod
        import struct

        if not hasattr(sock_mod, "SO_PEERCRED"):
            pytest.skip("SO_PEERCRED unavailable")

        class _FakeConn:
            def __init__(self, pid: int, uid: int, gid: int = 0) -> None:
                self._creds = struct.pack("3i", pid, uid, gid)

            def getsockopt(self, _level, _opt, _buflen):
                return self._creds

        # Wrong UID rejected
        assert secrets_handoff._verify_peer(_FakeConn(os.getpid(), os.getuid() + 1)) is False
        # Non-positive PID rejected
        assert secrets_handoff._verify_peer(_FakeConn(0, os.getuid())) is False

        host_root = ("0:39", "/root", "btrfs", "/dev/mapper/root")
        bwrap_root = ("0:110", "/newroot", "tmpfs", "tmpfs")

        # 1. Pivoted bwrap tmpfs /newroot rejected (even when UID matches)
        with (
            patch(
                "bui.core.net.secrets_handoff._read_root_mount_identity",
                side_effect=lambda p: host_root if p == "self" else bwrap_root,
            ),
            patch("bui.core.net.secrets_handoff._has_bwrap_ancestor", return_value=False),
            patch("bui.core.net.secrets_handoff._read_peer_cgroup_segments", return_value=["user.slice"]),
        ):
            assert secrets_handoff._verify_peer(_FakeConn(os.getpid(), os.getuid())) is False

        # 2. bwrap ancestor rejected even if root mount check were unavailable
        with (
            patch("bui.core.net.secrets_handoff._read_root_mount_identity", return_value=host_root),
            patch("bui.core.net.secrets_handoff._has_bwrap_ancestor", return_value=True),
            patch("bui.core.net.secrets_handoff._read_peer_cgroup_segments", return_value=["user.slice"]),
        ):
            assert secrets_handoff._verify_peer(_FakeConn(os.getpid(), os.getuid())) is False

        # 3. Foreign bui-*.scope rejected when no scope unit expected
        with (
            patch("bui.core.net.secrets_handoff._read_root_mount_identity", return_value=host_root),
            patch("bui.core.net.secrets_handoff._has_bwrap_ancestor", return_value=False),
            patch(
                "bui.core.net.secrets_handoff._read_peer_cgroup_segments",
                return_value=["user.slice", "bui-other-deadbeef.scope", "payload"],
            ),
        ):
            assert secrets_handoff._verify_peer(_FakeConn(os.getpid(), os.getuid())) is False
            # Wrong expected scope unit rejected
            assert (
                secrets_handoff._verify_peer(
                    _FakeConn(os.getpid(), os.getuid()),
                    expected_cgroup_unit="bui-mine-12345678.scope",
                )
                is False
            )
            # Matching expected scope unit (including delegated /payload child cgroup) accepted
            assert (
                secrets_handoff._verify_peer(
                    _FakeConn(os.getpid(), os.getuid()),
                    expected_cgroup_unit="bui-other-deadbeef.scope",
                )
                is True
            )

        # 4. Matching host root + no bwrap ancestor + non-foreign cgroup accepted (modern pasta without systemd)
        with (
            patch("bui.core.net.secrets_handoff._read_root_mount_identity", return_value=host_root),
            patch("bui.core.net.secrets_handoff._has_bwrap_ancestor", return_value=False),
            patch("bui.core.net.secrets_handoff._read_peer_cgroup_segments", return_value=["user.slice", "app.slice"]),
        ):
            assert secrets_handoff._verify_peer(_FakeConn(os.getpid(), os.getuid())) is True

    def test_recv_exec_reports_clean_error_without_traceback_on_bad_token(self, tmp_path):
        handoff_dir = tmp_path / "h-err"
        handoff_dir.mkdir(mode=0o700)
        sock_path = handoff_dir / "s-err.sock"
        bad_tok_path = handoff_dir / "s-bad.tok"
        secrets_handoff._write_private_token_file(bad_tok_path, b"Z" * 32)

        memfd = create_secrets_memfd("K='v'\n")
        srv_proc = spawn_secrets_handoff_server(sock_path, memfd, timeout=5.0, token=b"A" * 32)
        os.close(memfd)
        try:
            res = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(SECRETS_HANDOFF_SCRIPT),
                    "--recv-exec",
                    str(sock_path),
                    "9",
                    "--token-file",
                    str(bad_tok_path),
                    "--",
                    "/bin/true",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert res.returncode == 1
            assert "[bui-secrets] Error:" in res.stderr
            assert "Traceback" not in res.stderr
            assert not bad_tok_path.exists()
            assert sock_path.exists()  # Bad probe did not DoS server
        finally:
            if srv_proc.poll() is None:
                srv_proc.terminate()
                srv_proc.wait(timeout=2.0)

    def test_live_pasta_filter_and_audit_secrets_delivery_and_withholding(self, tmp_path, monkeypatch):
        """Live regression (#320): verify selected-key delivery, --no-secrets, and withheld delivery
        through real pasta + bwrap in both Filter and Audit modes (without systemd scope)."""
        import shutil
        from bui.core.default_profiles import ensure_profiles_initialized
        from bui.core.launch import run_compartment_command

        if not shutil.which("pasta") or not shutil.which("bwrap"):
            pytest.skip("pasta or bwrap unavailable")
        probe = subprocess.run(
            ["pasta", "--config-net", "--foreground", "--quiet", "--", "/bin/true"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if probe.returncode != 0:
            pytest.skip(f"live pasta userns unavailable in this environment: {probe.stderr.strip()}")

        home = tmp_path / "home"
        home.mkdir()
        cfg_home = home / ".config"
        state_home = home / ".local" / "state"
        rt_dir = tmp_path / "rt"
        rt_dir.mkdir(mode=0o700)

        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg_home))
        monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))
        monkeypatch.setenv("BUI_DISABLE_SYSTEMD", "1")
        monkeypatch.setenv("BUI_NO_UPDATE_CHECK", "1")

        policies_dir = cfg_home / "bui" / "policies"
        ensure_profiles_initialized(policies_dir)
        monkeypatch.setattr("bui.core.profiles.BUI_PROFILES_DIR", policies_dir)
        monkeypatch.setattr("bui.core.launch.BUI_PROFILES_DIR", policies_dir)

        comp_root = state_home / "bui" / "compartments"
        create_compartment("livefilter", policy="untrusted", base_dir=comp_root)
        set_compartment_secret("livefilter", "CHECK_KEY", "synth_live_ok_320", base_dir=comp_root)

        # Create an audit-mode copy of untrusted policy
        audit_pol_path = policies_dir / "untrusted-audit.json"
        import json as _json

        raw_untrusted = _json.loads((policies_dir / "untrusted.json").read_text(encoding="utf-8"))
        raw_untrusted["_network_group"]["_values"]["network_mode"] = "audit"
        raw_untrusted["_network_group"]["_values"]["audit_pcap_path"] = str(tmp_path / "live-audit.pcap")
        audit_pol_path.write_text(_json.dumps(raw_untrusted, indent=2), encoding="utf-8")
        os.chmod(audit_pol_path, 0o600)
        create_compartment("liveaudit", policy="untrusted-audit", base_dir=comp_root)
        set_compartment_secret("liveaudit", "CHECK_KEY", "synth_audit_ok_320", base_dir=comp_root)

        check_present_py = (
            "import os, sys; "
            "assert os.environ.get('CHECK_KEY') == sys.argv[1], repr(os.environ.get('CHECK_KEY')); "
            "assert not os.path.exists('/run/bui-secrets.env')"
        )
        check_absent_py = (
            "import os; "
            "assert 'CHECK_KEY' not in os.environ, 'secret leaked'; "
            "assert not os.path.exists('/run/bui-secrets.env')"
        )

        # Use system /usr/bin/python3 (mounted via /usr) rather than sys.executable, which on
        # GitHub Actions points into /opt/hostedtoolcache and needs libpython outside /usr.
        sandbox_py = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable

        # 1. Filter mode: --secret delivers key; --no-secrets & default explicit withholding omit it
        rc_f_sec = run_compartment_command(
            "livefilter",
            [sandbox_py, "-c", check_present_py, "synth_live_ok_320"],
            bind_cwd=False,
            use_pty=False,
            quiet=True,
            secret_names=["CHECK_KEY"],
            base_dir=comp_root,
        )
        assert rc_f_sec == 0

        rc_f_nosec = run_compartment_command(
            "livefilter",
            [sandbox_py, "-c", check_absent_py],
            bind_cwd=False,
            use_pty=False,
            quiet=True,
            no_secrets=True,
            base_dir=comp_root,
        )
        assert rc_f_nosec == 0

        rc_f_withheld = run_compartment_command(
            "livefilter",
            [sandbox_py, "-c", check_absent_py],
            bind_cwd=False,
            use_pty=False,
            quiet=True,
            base_dir=comp_root,
        )
        assert rc_f_withheld == 0

        # 2. Audit mode: --secret delivers key; --no-secrets omits it
        rc_a_sec = run_compartment_command(
            "liveaudit",
            [sandbox_py, "-c", check_present_py, "synth_audit_ok_320"],
            bind_cwd=False,
            use_pty=False,
            quiet=True,
            secret_names=["CHECK_KEY"],
            base_dir=comp_root,
        )
        assert rc_a_sec == 0

        rc_a_nosec = run_compartment_command(
            "liveaudit",
            [sandbox_py, "-c", check_absent_py],
            bind_cwd=False,
            use_pty=False,
            quiet=True,
            no_secrets=True,
            base_dir=comp_root,
        )
        assert rc_a_nosec == 0

        # No leftover handoff sockets or token files in runtime dir
        bui_rt = rt_dir / "bui"
        if bui_rt.exists():
            assert list(bui_rt.glob("s-*.sock")) == []
            assert list(bui_rt.glob("s-*.tok")) == []

        # 3. Real bwrap sandbox peer with the EXACT valid token is still rejected by _verify_peer()
        #    (pivoted tmpfs /newroot + bwrap ancestor check), leaving the socket alive for a valid client
        atk_dir = tmp_path / "atk"
        atk_dir.mkdir(mode=0o700)
        atk_sock = atk_dir / "s-atk.sock"
        tok_bytes = b"K" * 32
        memfd = create_secrets_memfd("TOP='secret'\n")
        srv_proc = spawn_secrets_handoff_server(atk_sock, memfd, timeout=10.0, token=tok_bytes)
        os.close(memfd)
        try:
            attacker_py = (
                "import socket\n"
                f"s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                "s.settimeout(3.0)\n"
                f"s.connect({str(atk_sock)!r})\n"
                f"s.sendall({tok_bytes!r})\n"
                "try:\n"
                "    msg, anc, _, _ = s.recvmsg(64, socket.CMSG_SPACE(16))\n"
                "    assert msg == b'' and anc == [], f'unexpected FD: {msg!r} {anc!r}'\n"
                "except ConnectionResetError:\n"
                "    pass\n"
            )
            atk_res = subprocess.run(
                [
                    "bwrap",
                    "--unshare-user",
                    "--unshare-pid",
                    "--cap-drop",
                    "ALL",
                    "--ro-bind",
                    "/usr",
                    "/usr",
                    "--ro-bind",
                    "/lib",
                    "/lib",
                    "--ro-bind",
                    "/lib64",
                    "/lib64",
                    "--ro-bind",
                    "/bin",
                    "/bin",
                    "--bind",
                    str(atk_dir),
                    str(atk_dir),
                    "--",
                    "/usr/bin/python3",
                    "-c",
                    attacker_py,
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert atk_res.returncode == 0, atk_res.stderr
            assert atk_sock.exists()
            assert srv_proc.poll() is None
        finally:
            if srv_proc.poll() is None:
                srv_proc.terminate()
                srv_proc.wait(timeout=2.0)
            atk_sock.unlink(missing_ok=True)

    def test_bad_token_probes_rejected_without_dos_and_legitimate_token_file_succeeds(self, tmp_path):
        import socket as sock_mod

        handoff_dir = tmp_path / "h"
        handoff_dir.mkdir(mode=0o700)
        sock_path = handoff_dir / "s-tok.sock"
        tok_path = handoff_dir / "s-tok.tok"
        good_token = b"A" * 32
        secrets_handoff._write_private_token_file(tok_path, good_token)

        payload = "SECRET_TOKEN='handoff_verified_320'\n"
        memfd = create_secrets_memfd(payload)
        srv_proc = spawn_secrets_handoff_server(sock_path, memfd, timeout=10.0, token=good_token)
        os.close(memfd)
        try:
            # 1. Attacker connects with wrong token -> gets NO FD, socket stays alive (no DoS)
            for bad_payload in (b"B" * 32, b"short", b""):
                attacker = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
                attacker.settimeout(2.0)
                try:
                    attacker.connect(str(sock_path))
                    if bad_payload:
                        attacker.sendall(bad_payload)
                    attacker.shutdown(sock_mod.SHUT_WR)
                    msg, ancdata, _flags, _addr = attacker.recvmsg(64, sock_mod.CMSG_SPACE(16))
                    assert msg == b""
                    assert ancdata == []
                finally:
                    attacker.close()
            assert sock_path.exists()
            assert srv_proc.poll() is None

            # 2. Legitimate --recv-exec --token-file client succeeds, reads FD 9, and unlinks token & socket
            child_py = (
                "import os\n"
                "data = os.read(9, 4096).decode('utf-8')\n"
                "assert data == \"SECRET_TOKEN='handoff_verified_320'\\n\", repr(data)\n"
            )
            res = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(SECRETS_HANDOFF_SCRIPT),
                    "--recv-exec",
                    str(sock_path),
                    "9",
                    "--token-file",
                    str(tok_path),
                    "--",
                    sys.executable,
                    "-c",
                    child_py,
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert res.returncode == 0, res.stderr
            assert srv_proc.wait(timeout=5.0) == 0
            assert not tok_path.exists()
            assert not sock_path.exists()
        finally:
            if srv_proc.poll() is None:
                srv_proc.terminate()
                srv_proc.wait(timeout=2.0)


class TestKeyringDefaultBackend345:
    """Verify new compartments default to Secret Service keyring when ready (#345)."""

    def test_create_compartment_defaults_to_keyring_when_ready_and_falls_back_otherwise(
        self, tmp_path, fake_keyring, monkeypatch
    ):
        # 1. Keyring ready -> defaults to keyring with no plaintext file created
        c_ready = create_compartment("auto-kr", policy="ai-cli", base_dir=tmp_path)
        assert c_ready.secrets_backend == "keyring"
        assert load_compartment("auto-kr", base_dir=tmp_path).secrets_backend == "keyring"
        loc = set_compartment_secret("auto-kr", "API_KEY", "kr-val", base_dir=tmp_path)
        assert str(loc).startswith("keyring:")
        assert not get_secrets_path("auto-kr", base_dir=tmp_path).exists()

        # 2. Explicit plaintext override wins even when keyring is ready
        c_plain_opt = create_compartment(
            "opt-plain", policy="ai-cli", secrets_backend="plaintext", base_dir=tmp_path
        )
        assert c_plain_opt.secrets_backend == "plaintext"

        # 3. Locked keyring -> falls back to plaintext on auto-create
        fake_keyring.locked = True
        c_locked = create_compartment("auto-locked", policy="ai-cli", base_dir=tmp_path)
        assert c_locked.secrets_backend == "plaintext"
        # Explicit keyring override still records keyring
        c_force_kr = create_compartment(
            "force-kr", policy="ai-cli", secrets_backend="keyring", base_dir=tmp_path
        )
        assert c_force_kr.secrets_backend == "keyring"

        # 4. Unavailable Secret Service -> falls back to plaintext
        fake_keyring.locked = False
        fake_keyring.service_unavailable = True
        c_unavail = create_compartment("auto-unavail", policy="ai-cli", base_dir=tmp_path)
        assert c_unavail.secrets_backend == "plaintext"

        # 5. Missing secret-tool -> falls back to plaintext
        fake_keyring.service_unavailable = False
        monkeypatch.setattr("shutil.which", lambda _name: None)
        c_notool = create_compartment("auto-notool", policy="ai-cli", base_dir=tmp_path)
        assert c_notool.secrets_backend == "plaintext"

    def test_cli_compartment_create_and_show_expose_keyring_default_and_override(
        self, tmp_path, fake_keyring, capsys
    ):
        from bui.cli.compartments import handle_compartment_command

        handle_compartment_command(["create", "cli-auto", "--policy", "ai-cli"], base_dir=tmp_path)
        out = capsys.readouterr().out
        assert "storage=keyring" in out
        assert load_compartment("cli-auto", base_dir=tmp_path).secrets_backend == "keyring"

        handle_compartment_command(["show", "cli-auto"], base_dir=tmp_path)
        show_out = capsys.readouterr().out
        assert "storage:     keyring" in show_out

        handle_compartment_command(
            ["create", "cli-plain", "--policy", "ai-cli", "--secrets-backend", "plaintext"],
            base_dir=tmp_path,
        )
        out_plain = capsys.readouterr().out
        assert "storage=plaintext" in out_plain
        assert load_compartment("cli-plain", base_dir=tmp_path).secrets_backend == "plaintext"

    @pytest.mark.asyncio
    async def test_new_compartment_modal_displays_keyring_vs_plaintext_storage(
        self, tmp_path, fake_keyring
    ):
        from textual.widgets import Static
        from bui.manager.app import CompartmentManagerApp
        from bui.manager.modals import NewCompartmentModal

        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)

        app = CompartmentManagerApp(
            base_dir=tmp_path / "compartments",
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(110, 36)) as pilot:
            await pilot.pause()
            app.push_screen(NewCompartmentModal(["untrusted", "ai-cli"], profiles_dir=profiles_dir))
            await pilot.pause()
            hint_ready = str(app.screen.query_one("#new-comp-secrets-hint", Static).render())
            assert "Storage: encrypted keyring" in hint_ready
            await pilot.click("#new-comp-cancel-btn")
            await pilot.pause()

            fake_keyring.service_unavailable = True
            app.push_screen(NewCompartmentModal(["untrusted", "ai-cli"], profiles_dir=profiles_dir))
            await pilot.pause()
            hint_unavail = str(app.screen.query_one("#new-comp-secrets-hint", Static).render())
            assert "Storage: plaintext (0600, keyring unavailable)" in hint_unavail

