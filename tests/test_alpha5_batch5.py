"""Regression tests for Alpha 5 Batch 5 (#315, #318)."""

from __future__ import annotations

import os
import stat
import sys
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from bui.core.model import BoundDirectory, OverlayConfig, SandboxConfig


# ---------------------------------------------------------------------------
# #315 (L-01, L-03, L-04, L-05): Secrets, Desktop/Shim/Update/Wayland, Completion, Mounts
# ---------------------------------------------------------------------------


class TestTicket315LowHardeningAndPolish:
    """Verify every L-01, L-03, L-04, and L-05 hardening item."""

    def test_l01_secrets_migration_rollback_unresolved_keys_reserved_keys_and_destroy_preflight(
        self, tmp_path
    ):
        from bui.core.compartments import (
            Compartment,
            CompartmentError,
            CompartmentValidationError,
            create_compartment,
            destroy_compartment,
        )
        from bui.core.compartments.secrets import (
            SecretsRecoveryState,
            _parse_secrets_env,
            _write_secrets_atomic,
            get_secrets_path,
            migrate_compartment_secrets,
        )
        from bui.core.desktop.shims import add_shim
        from bui.core.fileutils import atomic_write_json

        # 1. needs_destroy_purge covers pending_keyring_purge_keys even when pending_keyring_purge=False
        c_only_keys = Compartment(
            name="only-keys",
            secrets_backend="plaintext",
            pending_keyring_purge=False,
            pending_keyring_purge_keys=["ORPHAN_KEY"],
        )
        assert SecretsRecoveryState.needs_destroy_purge(c_only_keys) is True

        # 2. _parse_secrets_env rejects reserved environment keys
        with pytest.raises(CompartmentValidationError, match="Reserved environment variable"):
            _parse_secrets_env("LD_PRELOAD='/tmp/evil.so'\nGOOD_KEY='ok'\n")

        # 3. _write_secrets_atomic and atomic_write_json clean up temp files on KeyboardInterrupt & ensure 0o700 dir
        priv_dir = tmp_path / "priv-sub"
        sec_path = priv_dir / "secrets.env"
        with (
            patch("bui.core.compartments.secrets.plaintext_backend.os.replace", side_effect=KeyboardInterrupt()),
            pytest.raises(KeyboardInterrupt),
        ):
            _write_secrets_atomic(sec_path, "K='v'\n")
        assert stat.S_IMODE(os.lstat(priv_dir).st_mode) == 0o700
        assert not list(priv_dir.glob(".*.tmp"))

        json_dir = tmp_path / "json-sub"
        with (
            patch("bui.core.fileutils.os.replace", side_effect=KeyboardInterrupt()),
            pytest.raises(KeyboardInterrupt),
        ):
            atomic_write_json(json_dir / "data.json", {"a": 1})
        assert stat.S_IMODE(os.lstat(json_dir).st_mode) == 0o700
        assert not list(json_dir.glob(".*.tmp"))

        # 4. keyring -> plaintext migration rolls back secrets.env if _commit_compartment_meta fails,
        #    and includes + clears unresolved_keys when purge succeeds
        base = tmp_path / "comps"
        comp = create_compartment("migbox", base_dir=base)
        comp.secrets_backend = "keyring"
        comp.secret_keys = ["API_KEY"]
        comp.pending_keyring_unresolved_keys = ["STALE_UNRESOLVED"]
        atomic_write_json(comp.get_metadata_path(base), comp.to_dict(), mode=0o600)

        with (
            patch("bui.core.compartments.secrets.journal.detect_keyring_status", return_value=SimpleNamespace(ready=True, reason="ok")),
            patch("bui.core.compartments.secrets.journal._ensure_keyring_unlocked"),
            patch("bui.core.compartments.secrets.journal._load_keyring_secrets", return_value={"API_KEY": "val1"}),
            patch("bui.core.compartments.secrets.journal._commit_compartment_meta", side_effect=CompartmentError("disk full")),
            pytest.raises(CompartmentError, match="disk full"),
        ):
            migrate_compartment_secrets("migbox", "plaintext", base_dir=base)
        assert not get_secrets_path("migbox", base_dir=base).exists()

        purged_args: list[tuple[str, list[str]]] = []

        def fake_purge(media_id, keys):
            purged_args.append((media_id, list(keys)))

        with (
            patch("bui.core.compartments.secrets.journal.detect_keyring_status", return_value=SimpleNamespace(ready=True, reason="ok")),
            patch("bui.core.compartments.secrets.journal._ensure_keyring_unlocked"),
            patch("bui.core.compartments.secrets.journal._load_keyring_secrets", return_value={"API_KEY": "val1"}),
            patch("bui.core.compartments.secrets.journal.purge_compartment_keyring_secrets", side_effect=fake_purge),
        ):
            keys = migrate_compartment_secrets("migbox", "plaintext", base_dir=base)
        assert keys == ["API_KEY"]
        assert purged_args and "STALE_UNRESOLVED" in purged_args[0][1]
        from bui.core.compartments import load_compartment

        reloaded = load_compartment("migbox", base_dir=base)
        assert reloaded.pending_keyring_unresolved_keys == []
        assert reloaded.pending_keyring_purge_keys == []

        # 5. destroy_compartment verifies kr.ready BEFORE removing shims
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        host_bin = tmp_path / "mytool"
        host_bin.write_text("#!/bin/sh\n")
        host_bin.chmod(0o755)
        kr_comp = create_compartment("krbox", base_dir=base)
        add_shim("krbox", str(host_bin), shim_name="krtool", base_dir=base, bin_dir=bin_dir)
        kr_comp = load_compartment("krbox", base_dir=base)
        kr_comp.secrets_backend = "keyring"
        kr_comp.secret_keys = ["SECRET_1"]
        atomic_write_json(kr_comp.get_metadata_path(base), kr_comp.to_dict(), mode=0o600)

        rdir = tmp_path / "running"
        rdir.mkdir(mode=0o700)
        with (
            patch("bui.core.compartments.secrets.detect_keyring_status", return_value=SimpleNamespace(ready=False, reason="locked")),
            pytest.raises(CompartmentError, match="Cannot purge keyring secrets"),
        ):
            destroy_compartment("krbox", base_dir=base, bin_dir=bin_dir, running_dir=rdir)
        # Shim must still exist untouched when keyring check fails closed!
        assert (bin_dir / "krtool").is_file()

    def test_l03_desktop_double_escape_shim_symlinks_update_check_wayland_and_uninstall_timeout(
        self, tmp_path
    ):
        from bui.core.desktop.parser import quote_desktop_exec_arg
        from bui.core.desktop.shims import SHIM_MARKER_PREFIX, ShimError, is_bui_shim, list_shims, remove_shim
        from bui.core.desktop.wayland_security import (
            WaylandSecurityContextError,
            _wl_pack_string,
            _wl_unpack_string,
        )
        from bui.core.update_check import _NoRedirectHandler, _read_cache, parse_version

        # 1. Freedesktop double-layer escaping for \, ", `, $
        assert quote_desktop_exec_arg(r'a\b"c`d$e') == r'"a\\\\b\\"c\\`d\\$e"'
        assert quote_desktop_exec_arg("plain") == "plain"

        # 2. shims.py rejects symlinks in is_bui_shim, list_shims, remove_shim
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        real_shim = tmp_path / "real-shim"
        real_shim.write_text(f"#!/bin/sh\n{SHIM_MARKER_PREFIX} compartment=work target=/bin/true\n")
        os.chmod(real_shim, 0o755)
        sym_shim = bin_dir / "linked"
        sym_shim.symlink_to(real_shim)
        assert is_bui_shim(real_shim) is True
        assert is_bui_shim(sym_shim) is False
        assert list_shims(bin_dir=bin_dir) == []
        with pytest.raises(ShimError, match="symlink"):
            remove_shim("linked", bin_dir=bin_dir)

        # 3. update_check: ASCII + length-capped version regex, O_NOFOLLOW cache read, no redirects
        assert parse_version("v2.0.0") == (2, 0, 0)
        assert parse_version("123456789.0.0") is None  # > 8 digits rejected
        assert parse_version("v٢.٠.٠") is None  # non-ASCII Arabic-Indic digits rejected

        real_cache = tmp_path / "real_cache.json"
        real_cache.write_text('{"checked_at": 100.0, "latest_version": "9.9.9"}', encoding="utf-8")
        sym_cache = tmp_path / "sym_cache.json"
        sym_cache.symlink_to(real_cache)
        assert _read_cache(sym_cache) == (None, None)
        assert _read_cache(real_cache) == (100.0, "9.9.9")

        handler = _NoRedirectHandler()
        req = SimpleNamespace(full_url="https://api.github.com/repos/reubenfirmin/bubblewrap-tui/releases/latest")
        with pytest.raises(urllib.error.HTTPError, match="Redirects disabled"):
            handler.redirect_request(req, None, 302, "Found", {}, "http://downgrade.example/")

        # 4. Wayland wire bounds & NUL checks
        with pytest.raises(WaylandSecurityContextError, match="NUL"):
            _wl_pack_string("bad\x00app")
        with pytest.raises(WaylandSecurityContextError, match="exceeds"):
            _wl_pack_string("a" * 5000)
        with pytest.raises(WaylandSecurityContextError):
            _wl_unpack_string(b"\x00\x00", 0)
        with pytest.raises(WaylandSecurityContextError):
            _wl_unpack_string(b"\x00\x00\x00\x00", 0)  # zero length

    def test_l04_bash_mapfile_profile_name_filter_and_complete_before_double_dash(self, tmp_path):
        from bui.cli import parse_args
        from bui.cli.completion import generate_completion_script
        from bui.core.profiles import Profile

        bash_script = generate_completion_script("bash")
        assert "mapfile -t COMPREPLY < <(" in bash_script
        assert "COMPREPLY=( $(" not in bash_script

        # Profile.list_profiles skips filenames that fail validate_profile_name
        pdir = tmp_path / "policies"
        pdir.mkdir(mode=0o700)
        (pdir / "good-policy.json").write_text("{}", encoding="utf-8")
        (pdir / "bad name;rm -rf.json").write_text("{}", encoding="utf-8")
        (pdir / ".hidden.json").write_text("{}", encoding="utf-8")
        listed = [p.name for p in Profile.list_profiles(pdir)]
        assert listed == ["good-policy"]

        # __complete dispatches BEFORE split_bui_argv so `--` boundary is passed raw
        seen_raw: list[list[str]] = []
        with (
            patch.object(sys, "argv", ["bui", "__complete", "4", "bui", "-c", "work", "--", ""]),
            patch("bui.cli.handle_complete_internal", side_effect=seen_raw.append),
            pytest.raises(SystemExit) as exc,
        ):
            parse_args()
        assert exc.value.code == 0
        assert seen_raw == [["4", "bui", "-c", "work", "--", ""]]

    def test_l05_overlay_depth_sort_empty_tmpfs_precedence_secrets_exec_double_dash_and_ephemeral_bind(
        self, tmp_path
    ):
        from bui.core.launch import prepare_ephemeral_config

        cfg = SandboxConfig(command=["--weird-cmd"])
        cfg.overlays = [
            OverlayConfig(source="", dest="/a/b/c", mode="tmpfs"),
            OverlayConfig(source="", dest="/a", mode="tmpfs"),
        ]
        cfg.bound_dirs = [
            BoundDirectory(path=Path("/proj"), dest=Path("/target"), readonly=True, empty_tmpfs=True),
            BoundDirectory(path=Path("/proj"), dest=Path("/target"), readonly=True, empty_tmpfs=False),
            BoundDirectory(path=Path("/proj"), dest=Path("/target"), readonly=False, empty_tmpfs=False),
        ]
        from bui.core.runtime_bindings import RuntimeBindings

        cfg.runtime_bindings = RuntimeBindings(secrets_payload="TOKEN='1'\n")
        cmd = cfg.build_command()

        # Overlays sorted shallower -> deeper
        assert cmd.index("/a") < cmd.index("/a/b/c")
        # Same-depth mounts ordered RW -> RO -> empty_tmpfs
        rw_idx = cmd.index("--bind")
        ro_idx = cmd.index("--ro-bind")
        tmpfs_idx = [i for i, tok in enumerate(cmd) if tok == "--tmpfs" and cmd[i + 1] == "/target"][0]
        assert rw_idx < ro_idx < tmpfs_idx
        # Secrets wrapper guards leading-dash command names portably across Dash & Bash (#315)
        joined = " ".join(cmd)
        assert 'exec -- "$@"' not in joined
        assert 'case "$1" in ""|-*)' in joined
        assert 'exec "$@"' in joined

        # prepare_ephemeral_config binds host command executable read-only by default
        host_tool = tmp_path / "custom-tool"
        host_tool.write_text("#!/bin/sh\necho ok\n")
        host_tool.chmod(0o755)
        ecfg = SandboxConfig(command=[str(host_tool)])
        prepare_ephemeral_config(ecfg)
        assert any(bd.path == host_tool.resolve() and bd.readonly for bd in ecfg.bound_dirs)


# ---------------------------------------------------------------------------
# #318 (L-06): Coverage floors, stale socket pruning, scope validation & net log
# ---------------------------------------------------------------------------


class TestTicket318CoverageFloorsAndRuntimeEdgeCases:
    """Verify #318 runtime edge cases and coverage floor registration."""

    def test_coverage_floors_include_all_nine_security_modules(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "check_proxy_coverage",
            Path(__file__).resolve().parents[1] / "scripts" / "check_proxy_coverage.py",
        )
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for required in (
            "src/bui/core/runtime/launch_log.py",
            "src/bui/core/runtime/detach_launcher.py",
            "src/bui/core/net/port_forward_client.py",
        ):
            assert required in mod.COVERAGE_FLOORS
        assert len(mod.COVERAGE_FLOORS) >= 9

    def test_prune_stale_unlinks_orphaned_net_and_fwd_sockets(self, tmp_path):
        from bui.core.runtime.registry import (
            RunningInstance,
            list_running_instances,
            register_running_instance,
        )

        rdir = tmp_path / "running"
        rdir.mkdir(mode=0o700)
        dead = RunningInstance(
            instance_id="dead1234",
            compartment="old",
            command=["sh"],
            root_pid=99999999,
            root_pid_starttime=1,
        )
        register_running_instance(dead, running_dir=rdir)
        net_sock = rdir / "dead1234.net.sock"
        fwd_sock = rdir / "dead1234.fwd.sock"
        net_sock.write_text("")
        fwd_sock.write_text("")

        live = list_running_instances(prune_stale=True, running_dir=rdir)
        assert live == []
        assert not (rdir / "dead1234.json").exists()
        assert not net_sock.exists()
        assert not fwd_sock.exists()

    def test_scope_validation_rejects_bad_unit_desc_and_disallowed_properties(self, tmp_path):
        from bui.core.runtime.scope import find_scope_cgroup_path, wrap_with_systemd_scope

        with pytest.raises(ValueError, match="Invalid systemd scope unit"):
            wrap_with_systemd_scope(["/bin/true"], "../evil.service", systemd_run_bin="/usr/bin/systemd-run")
        with pytest.raises(ValueError, match="description"):
            wrap_with_systemd_scope(["/bin/true"], "bui-ok-1.scope", description="bad\nline", systemd_run_bin="/usr/bin/systemd-run")
        with pytest.raises(ValueError, match="Disallowed systemd resource limit property"):
            wrap_with_systemd_scope(
                ["/bin/true"],
                "bui-ok-1.scope",
                systemd_run_bin="/usr/bin/systemd-run",
                resource_limits={"ExecStartPre": "/bin/pwn"},
            )
        assert find_scope_cgroup_path("*", cgroup_root=tmp_path) is None
        assert find_scope_cgroup_path("ssh-agent.service", cgroup_root=tmp_path) is None

    def test_bui_net_log_handles_zero_limit_and_mixed_unmanaged_instances(self, capsys):
        from bui.cli.net import _cmd_log
        from bui.core.runtime.registry import RunningInstance

        unmanaged = RunningInstance(
            instance_id="unm1",
            compartment="dev",
            command=["sh"],
            root_pid=100,
            net_control_socket=None,
        )
        managed = RunningInstance(
            instance_id="man1",
            compartment="dev",
            command=["sh"],
            root_pid=101,
            net_control_socket="/tmp/fake.sock",
        )
        fake_client = MagicMock()
        fake_client.get_dns_log.return_value = [
            {"ts": 1.0, "action": "ALLOW", "hostname": "example.com", "mode": "whitelist"}
        ]

        # --limit 0 returns empty cleanly (never all_entries[-0:])
        with patch("bui.cli.net.connect_instance_net_control", return_value=fake_client):
            _cmd_log([managed], limit=0, as_json=True)
        assert capsys.readouterr().out.strip() == "[]"

        # Mixed unmanaged + managed skips unmanaged and still outputs managed entries
        with patch("bui.cli.net.connect_instance_net_control", return_value=fake_client):
            _cmd_log([unmanaged, managed], limit=10, as_json=False)
        captured = capsys.readouterr()
        assert "example.com" in captured.out
        assert "unmanaged" in captured.err

        # All unmanaged -> exits 1
        with pytest.raises(SystemExit) as exc:
            _cmd_log([unmanaged], limit=10, as_json=False)
        assert exc.value.code == 1
