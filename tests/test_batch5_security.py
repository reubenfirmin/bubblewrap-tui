"""Regression tests for Batch 5 security fixes (#205, #204, #207, #208)."""

from __future__ import annotations

import os
import shlex
import subprocess
import tomllib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from bui.cli.runtime import handle_logs_command
from bui.core.command_execution import execute_sandbox
from bui.core.compartments import (
    SANDBOX_SECRETS_PATH,
    create_compartment,
    destroy_compartment,
    load_compartment,
    set_compartment_secret,
)
from bui.core.desktop import (
    DesktopEntryError,
    ShimError,
    add_desktop_entry,
    add_shim,
    remove_shim,
    rewrite_desktop_exec,
)
from bui.core.desktop.parser import quote_desktop_exec_arg
from bui.core.model import SandboxConfig
from bui.core.net.control_server import LiveNetController
from bui.core.process_runner import _open_bounded_log
from bui.core.runtime_bindings import RuntimeBindings
from bui.core.update_check import check_for_update
from bui.manager.launch_suggest import collect_compartment_suggestions
from bui.manager.models import spawn_compartment_launcher


class TestLaunchersShimsAndDesktop:
    """#205 (M-20): single-owner shims, quoted suggestions, Path= strip, % escaping, python -I."""

    def test_shim_single_owner_enforcement_transfer_and_safe_destroy(self, tmp_path):
        comp_root = tmp_path / "compartments"
        bin_dir = tmp_path / "bin"
        create_compartment("alpha", base_dir=comp_root)
        create_compartment("beta", base_dir=comp_root)

        add_shim("alpha", "/bin/true", shim_name="mytool", base_dir=comp_root, bin_dir=bin_dir)

        # Without --force, beta cannot hijack alpha's shim
        with pytest.raises(ShimError, match="already owned by compartment 'alpha'"):
            add_shim("beta", "/bin/true", shim_name="mytool", base_dir=comp_root, bin_dir=bin_dir)

        # remove_shim with mismatched expected_compartment refuses deletion
        with pytest.raises(ShimError, match="owned by 'alpha'"):
            remove_shim("mytool", expected_compartment="beta", base_dir=comp_root, bin_dir=bin_dir)

        # With --force, ownership transfers cleanly and alpha loses tracking
        add_shim("beta", "/bin/true", shim_name="mytool", force=True, base_dir=comp_root, bin_dir=bin_dir)
        assert "mytool" not in load_compartment("alpha", base_dir=comp_root).launchers.shims
        assert "mytool" in load_compartment("beta", base_dir=comp_root).launchers.shims

        # Even if alpha's stale metadata still listed 'mytool', destroying alpha won't unlink beta's shim
        alpha = load_compartment("alpha", base_dir=comp_root)
        alpha.launchers.shims.append("mytool")
        from bui.core.compartments import save_compartment

        save_compartment(alpha, base_dir=comp_root)
        destroy_compartment("alpha", base_dir=comp_root, bin_dir=bin_dir)
        assert (bin_dir / "mytool").exists()

    def test_launch_suggestions_quote_spaces_in_home_and_shim_paths(self, tmp_path):
        comp_root = tmp_path / "compartments"
        bin_dir = tmp_path / "bin"
        comp = create_compartment("demo", base_dir=comp_root)

        spaced_home_bin = comp.get_home_dir(comp_root) / ".local" / "bin" / "My Demo Tool"
        spaced_home_bin.parent.mkdir(parents=True)
        spaced_home_bin.write_text("#!/bin/sh\n")
        spaced_home_bin.chmod(0o755)

        spaced_host_bin = tmp_path / "Program Files" / "Run App"
        spaced_host_bin.parent.mkdir(parents=True)
        spaced_host_bin.write_text("#!/bin/sh\n")
        spaced_host_bin.chmod(0o755)
        add_shim("demo", str(spaced_host_bin), shim_name="run-app", base_dir=comp_root, bin_dir=bin_dir)

        suggestions = collect_compartment_suggestions(
            comp,
            base_dir=comp_root,
            applications_dir=tmp_path / "apps",
            bin_dir=bin_dir,
        )
        home_item = next(s for s in suggestions if s.label == "My Demo Tool")
        assert shlex.split(home_item.command) == ["/home/sandbox/.local/bin/My Demo Tool"]

        shim_item = next(s for s in suggestions if s.label == "run-app")
        assert shlex.split(shim_item.command) == [str(spaced_host_bin.resolve())]

    def test_desktop_entry_strips_path_escapes_percent_and_writes_atomically(self, tmp_path):
        comp_root = tmp_path / "compartments"
        sys_apps = tmp_path / "sys_apps"
        user_apps = tmp_path / "user_apps"
        icons_dir = tmp_path / "icons"
        sys_apps.mkdir()
        user_apps.mkdir()
        create_compartment("work", base_dir=comp_root)

        # Quote helper escapes literal '%' as '%%' while keeping %U intact
        assert quote_desktop_exec_arg("100%") == "100%%"
        assert quote_desktop_exec_arg("save 50% off") == '"save 50%% off"'
        assert quote_desktop_exec_arg("%U") == "%U"
        rewritten = rewrite_desktop_exec('/usr/bin/app --ratio 100% %U', "work")
        assert "100%%" in rewritten
        assert rewritten.endswith(" %U")

        # Source desktop entry with Path= (must be stripped)
        src_desktop = sys_apps / "demo.desktop"
        src_desktop.write_text(
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Name=Demo\n"
            "Path=/home/user/sensitive\n"
            "Exec=/usr/bin/demo --pct 50% %u\n"
        )

        # Pre-plant a symlink at the target output path; atomic replace must replace the link, not overwrite target
        victim = tmp_path / "victim.txt"
        victim.write_text("UNTOUCHED")
        (user_apps / "bui-work-demo.desktop").symlink_to(victim)

        entry = add_desktop_entry(
            "work",
            str(src_desktop),
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=icons_dir,
        )
        assert victim.read_text() == "UNTOUCHED"
        assert not entry.path.is_symlink()
        written = entry.path.read_text()
        assert "Path=" not in written
        assert "50%%" in written

    def test_spawn_compartment_launcher_uses_python_isolated_mode_fallback(self, monkeypatch):
        run = Mock(return_value=SimpleNamespace(returncode=0, stderr=""))
        monkeypatch.setattr("bui.manager.models.subprocess.run", run)
        monkeypatch.setattr("bui.manager.models.shutil.which", lambda _: None)
        ok, _ = spawn_compartment_launcher("demo", ["true"], detach=True, bind_cwd=False)
        assert ok is True
        argv = run.call_args.args[0]
        assert argv[1:4] == ["-I", "-m", "bui.core.launch"]


class TestBoundedLogsLimitsAndAuditCleanup:
    """#204 (M-18): bounded log seek, controller ring buffer, non-systemd warning, audit cleanup."""

    def test_open_bounded_log_rejects_symlink_and_trims_without_read_bytes(self, tmp_path, monkeypatch):
        from bui.core import process_runner

        monkeypatch.setattr(process_runner, "MAX_LAUNCH_LOG_BYTES", 128)
        log = tmp_path / "launch.log"
        log.write_bytes(b"line-data\n" * 40)

        read_all = Mock(side_effect=AssertionError("read_bytes must not be called"))
        monkeypatch.setattr(Path, "read_bytes", read_all)
        opened = _open_bounded_log(log)
        assert opened is not None
        os.close(opened[0])
        assert log.stat().st_size <= 128

        # Symlink log path is refused
        sym_log = tmp_path / "sym.log"
        sym_log.symlink_to(log)
        assert _open_bounded_log(sym_log) is None

    def test_bui_logs_reads_tail_without_full_read_text(self, tmp_path, monkeypatch, capsys):
        comp_root = tmp_path / "compartments"
        comp = create_compartment("logbox", base_dir=comp_root)
        log = comp.get_log_path(comp_root)
        log.write_text("".join(f"line-{i}\n" for i in range(200)), encoding="utf-8")

        orig_read_text = Path.read_text

        def _guarded_read_text(self, *args, **kwargs):
            if self == log:
                raise AssertionError("read_text must not be called on launch.log")
            return orig_read_text(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _guarded_read_text)
        handle_logs_command(["logbox", "-n", "5"], base_dir=comp_root)
        lines = capsys.readouterr().out.strip().splitlines()
        assert lines == ["line-195", "line-196", "line-197", "line-198", "line-199"]

    def test_live_net_controller_bounds_history_when_not_dry_run(self):
        ctrl = LiveNetController(iptables_path="/sbin/iptables", dry_run=False)
        with patch("bui.core.net.control_server.subprocess.run"):
            for i in range(400):
                ctrl._run_ipt(False, ["-A", "OUTPUT", "-d", f"198.51.100.{i % 255}/32", "-j", "DROP"])
        assert len(ctrl.applied_commands) == ctrl._MAX_LIVE_HISTORY

    def test_execute_sandbox_warns_when_resource_limits_lack_systemd_scope(self, capsys):
        cfg = SandboxConfig(command=["true"])
        cfg.network.share_net = True
        cfg.process.tasks_max = "512"
        cfg.process.memory_max = "4G"

        with patch("bui.core.runtime.has_systemd_user_session", return_value=False), \
             patch("bui.core.runtime.register_running_instance"), \
             patch("bui.core.runtime.unregister_running_instance"), \
             patch("bui.core.command_execution._execute_direct", return_value=0):
            with pytest.raises(SystemExit) as exc:
                execute_sandbox(cfg, None, lambda c, fm: ["bwrap", "--", *c.command], "dev", [])
            assert exc.value.code == 0

        err = capsys.readouterr().err
        assert "NOT enforced" in err
        assert "TasksMax=512" in err
        assert "MemoryMax=4G" in err

    def test_audit_mode_cleans_wrapper_script_even_when_pcap_retained(self, tmp_path, untrusted_config, monkeypatch):
        from bui.core.net import pasta_exec

        custom_pcap = tmp_path / "kept.pcap"
        untrusted_config.network.network_mode = "audit"
        untrusted_config.network_filter.audit.pcap_path = custom_pcap

        created_tmp_dirs: list[Path] = []
        orig_mkdtemp = pasta_exec.tempfile.mkdtemp

        def _track_mkdtemp(*args, **kwargs):
            d = orig_mkdtemp(*args, **kwargs)
            created_tmp_dirs.append(Path(d))
            return d

        def _fake_popen(_cmd):
            custom_pcap.write_bytes(b"pcap-placeholder")
            return SimpleNamespace(pid=12345, wait=lambda: 0, terminate=lambda: None)

        monkeypatch.setattr(pasta_exec.tempfile, "mkdtemp", _track_mkdtemp)
        monkeypatch.setattr(pasta_exec, "validate_filtering_requirements", lambda _f: ("/sbin/iptables", "/sbin/ip6tables", False))
        monkeypatch.setattr(pasta_exec, "generate_pasta_args", lambda *_a, **_k: ["pasta"])
        monkeypatch.setattr(pasta_exec, "subprocess", SimpleNamespace(Popen=_fake_popen, run=Mock(), SubprocessError=OSError))
        monkeypatch.setattr("bui.core.net.audit.parse_pcap", lambda _p: None)
        monkeypatch.setattr("bui.core.net.audit.print_audit_summary", lambda *_a, **_k: None)

        rc = pasta_exec.execute_with_audit(
            untrusted_config, None, lambda *_: ["bwrap", "--", "true"], quiet=True, on_spawn=lambda _p: None
        )
        assert rc == 0
        assert custom_pcap.exists()
        assert created_tmp_dirs and not created_tmp_dirs[0].exists()


class TestSupplyChainUpdateCacheAndSecretsWrapper:
    """#207 (M-21) and #208 (M-22): update cache refresh, lockfile/CI parity, and secrets rm."""

    def test_update_cache_overwrites_cleanly_after_expiry(self, tmp_path):
        calls = 0

        def _fetch():
            nonlocal calls
            calls += 1
            return "v2.0.1"

        assert check_for_update("2.0.0", cache_dir=tmp_path, now=100.0, interval=10.0, fetch_fn=_fetch) == "2.0.1"
        assert calls == 1
        # Expired -> refreshes once and overwrites cache
        assert check_for_update("2.0.0", cache_dir=tmp_path, now=115.0, interval=10.0, fetch_fn=_fetch) == "2.0.1"
        assert calls == 2
        # Fresh again -> uses overwritten cache without hitting network
        assert check_for_update("2.0.0", cache_dir=tmp_path, now=116.0, interval=10.0, fetch_fn=_fetch) == "2.0.1"
        assert calls == 2

    def test_lockfile_version_matches_pyproject_and_ci_uses_locked_sync(self):
        root = Path(__file__).resolve().parents[1]
        py_ver = tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"]
        lock_text = (root / "uv.lock").read_text()
        assert f'name = "bubblewrap-tui"\nversion = "{py_ver}"' in lock_text
        assert "uv sync --dev --locked" in (root / ".github" / "workflows" / "test.yml").read_text()
        assert "uv sync --dev --locked" in (root / ".github" / "workflows" / "release.yml").read_text()

    def test_secrets_wrapper_uses_posix_command_p_rm(self, tmp_path):
        create_compartment("sec", base_dir=tmp_path)
        spath = set_compartment_secret("sec", "API_KEY", "secret-val", base_dir=tmp_path)
        cfg = SandboxConfig(command=["/bin/true"])
        cmd = cfg.build_command(runtime_bindings=RuntimeBindings(secrets_file=str(spath)))
        sep = cmd.index("--")
        sh_script = cmd[sep + 3]
        assert f'command -p rm -f "{SANDBOX_SECRETS_PATH}"' in sh_script
