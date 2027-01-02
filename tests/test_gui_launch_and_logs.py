"""Tests for T26 (PTY drain), T27 (detached launch logs & `bui logs`), and T28 (`bind_opt_apps`)."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from bui import cli
from bui.cli.completion import complete_words
from bui.core.compartments import create_compartment
from bui.core.default_profiles import build_starter_profiles
from bui.core.detection import bind_command_executable, resolve_opt_app_bundle
from bui.core.model import SandboxConfig
from bui.core.process_runner import _format_exit_status, _run_detached, format_file_link


class TestPtyFastExitDrain:
    """T26: _run_with_pty must flush stderr/stdout from fast-crashing processes."""

    def test_fast_crash_stderr_is_not_dropped(self):
        # Run _run_with_pty in a subprocess so sys.stdout is a normal pipe we can inspect
        code = (
            "import sys; "
            "from bui.core.process_runner import _run_with_pty; "
            "rc = _run_with_pty(['/bin/sh', '-c', 'echo FAST_CRASH_ERROR_MSG >&2; exit 42']); "
            "sys.exit(rc)"
        )
        res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=10)
        assert res.returncode == 42
        assert "FAST_CRASH_ERROR_MSG" in res.stdout


class TestDetachedLaunchLogsAndCli:
    """T27: detached logging, fast-crash reporting, size rotation, and `bui logs`."""

    def test_detached_writes_log_and_reports_fast_crash(self, tmp_path, capsys):
        log_path = tmp_path / "comp" / "launch.log"
        rc = _run_detached(
            ["/bin/sh", "-c", "echo 'chrome: missing /opt/google/chrome/chrome' >&2; exit 1"],
            log_path=log_path,
            log_header="[2026-12-26] launch: chrome",
            crash_check_seconds=0.5,
        )
        assert rc == 1
        assert log_path.exists()
        assert stat.S_IMODE(log_path.stat().st_mode) == 0o600
        content = log_path.read_text()
        assert "launch: chrome" in content
        assert "missing /opt/google/chrome/chrome" in content

        err = capsys.readouterr().err
        assert "missing /opt/google/chrome/chrome" in err
        assert log_path.resolve().as_uri() in err
        assert "\x1b]8;;" not in err  # non-TTY stderr stays plain URI
        assert "[bui] exec:" in content
        assert "[bui] Process exited with code 1" in content

    def test_detached_silent_crash_logs_exit_code_and_details(self, tmp_path, capsys):
        log_path = tmp_path / "comp" / "launch.log"
        rc = _run_detached(
            ["/bin/sh", "-c", "exit 133"],
            log_path=log_path,
            log_header="[2026-12-26] launch: silent-crash",
            log_details=["[bui] compartment=chrome net=filter opt_apps=on"],
            crash_check_seconds=0.5,
        )
        assert rc == 133
        content = log_path.read_text()
        assert "[bui] compartment=chrome net=filter opt_apps=on" in content
        assert "[bui] exec:" in content
        assert "exited with code 133 (signal 5 / SIGTRAP)" in content
        assert "no stdout/stderr output" in content

        err = capsys.readouterr().err
        assert "SIGTRAP" in err
        assert log_path.resolve().as_uri() in err
        assert "killed by signal 11 (SIGSEGV)" in _format_exit_status(-11)

    def test_detach_holder_survives_child_closing_all_fds_and_cleans_up_on_exit(self, tmp_path):
        """Regression test: pasta calls close_range() on startup; holder must keep pipes alive."""
        r_fd, w_fd = os.pipe()
        os.set_inheritable(w_fd, True)
        temp_sock = tmp_path / "wl-sec-test.sock"
        temp_sock.write_text("placeholder")
        temp_dir = tmp_path / "dbus-test"
        temp_dir.mkdir()
        (temp_dir / "bus").write_text("placeholder")

        try:
            # Child explicitly closes all FDs > 2 (like pasta's close_range()), then sleeps briefly
            child_py = (
                "import os, time; "
                "os.closerange(3, 1024); "
                "time.sleep(0.45)"
            )
            rc = _run_detached(
                [sys.executable, "-c", child_py],
                extra_pass_fds=(w_fd,),
                cleanup_paths=(str(temp_sock), str(temp_dir)),
                crash_check_seconds=0.1,
            )
            assert rc == 0

            # While child is still alive (after closerange(3, 1024)!), r_fd must NOT see EOF
            import select
            ready, _, _ = select.select([r_fd], [], [], 0.1)
            assert ready == [], "Held lifecycle FD closed prematurely while detached child was alive"
            assert temp_sock.exists()
            assert temp_dir.exists()

            # Once child exits, detach_holder closes w_fd -> r_fd hits EOF, and cleans up temp paths
            ready, _, _ = select.select([r_fd], [], [], 3.0)
            assert ready == [r_fd], "detach_holder did not close lifecycle FD after child exited"
            assert os.read(r_fd, 1) == b""

            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and (temp_sock.exists() or temp_dir.exists()):
                time.sleep(0.05)
            assert not temp_sock.exists()
            assert not temp_dir.exists()
        finally:
            os.close(r_fd)

    def test_wayland_security_context_stop_preserves_socket_after_detach_handover(self, tmp_path):
        from bui.core.desktop.wayland_security import WaylandSecurityContextSession

        r_fd, w_fd = os.pipe()
        sock_file = tmp_path / "wl-sec-1234.sock"
        sock_file.write_text("sock")
        session = WaylandSecurityContextSession(
            socket_path=sock_file,
            sandbox_socket_path="/run/user/1000/wayland-0",
            sandbox_display_name="wayland-0",
            close_write_fd=w_fd,
        )
        try:
            handed = session.detach_handover()
            assert handed == w_fd
            session.stop()
            assert sock_file.exists(), "stop() must not unlink socket after detach_handover()"
        finally:
            os.close(r_fd)
            os.close(w_fd)

    def test_bootstrap_reports_stage_on_failure_and_writes_no_shell_scripts(self, tmp_path):
        import json
        import subprocess
        from bui.core.model.network_filter import NetworkFilter
        from bui.core.net.filtering import create_launch_plan
        from bui.core.net.pasta_bootstrap import BootstrapError, run_bootstrap

        plan_dir = tmp_path / "plan-stage"
        plan_dir.mkdir(mode=0o700)
        nf = NetworkFilter()
        plan_path = create_launch_plan(
            nf,
            ["bwrap", "--", "/bin/true"],
            "/sbin/iptables",
            None,
            False,
            tmp_path=plan_dir,
        )
        assert list(plan_dir.glob("*.sh")) == []
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        assert plan["schema_version"] == 1
        assert plan["firewall"] is not None

        def _fail_ipt(*_a, **_kw):
            return subprocess.CompletedProcess([], 1, stdout=b"", stderr=b"ipt boom")

        with pytest.raises(BootstrapError, match="failed during firewall"):
            run_bootstrap(plan, run_fn=_fail_ipt)

        def _ok_ipt(*_a, **_kw):
            return subprocess.CompletedProcess([], 0, stdout=b"", stderr=b"")

        def _fail_exec(_exe, _argv):
            raise OSError("exec boom")

        with pytest.raises(BootstrapError, match="failed during exec"):
            run_bootstrap(plan, run_fn=_ok_ipt, exec_fn=_fail_exec)

    def test_format_file_link_and_manager_status_osc8(self, tmp_path):
        from bui.manager.models import format_status_text

        log_path = tmp_path / "chrome" / "launch.log"
        uri = log_path.resolve().as_uri()
        assert uri.startswith("file:///")
        assert format_file_link(log_path, osc8=False) == uri
        assert format_file_link(log_path, osc8=True) == f"\x1b]8;;{uri}\x1b\\{uri}\x1b]8;;\x1b\\"

        rich_text = format_status_text(
            f"Launch failed (exit 1): (See log: {uri})",
            trusted_log_uri=uri,
        )
        assert str(rich_text) == f"Launch failed (exit 1): (See log: {uri})"
        link_spans = [s for s in rich_text.spans if getattr(s.style, "link", None) == uri]
        assert len(link_spans) == 1

        # Without a matching trusted_log_uri, even `(See log: file:///...)` in sandbox stderr
        # must NEVER become a clickable OSC 8 hyperlink (#306 / M-14).
        spoofed_text = format_status_text(
            "Launch failed: (See log: file:///etc/passwd) \x1b]52;c;evil\x1b\\",
            trusted_log_uri=uri,
        )
        assert "\x1b" not in str(spoofed_text)
        assert not any(getattr(s.style, "link", None) for s in spoofed_text.spans)

        # Untrusted file:// URIs outside trusted `(See log: ...)` must NOT become clickable links (#169)
        evil_text = format_status_text("Launch failed: click file:///etc/passwd \x1b]52;c;evil\x07")
        assert "\x1b" not in str(evil_text)
        assert not any(getattr(s.style, "link", None) for s in evil_text.spans)

    def test_terminal_sanitization_and_launch_log_setenv_redaction(self, tmp_path, capsys):
        """Regression (#169): strip ANSI/OSC from logs/process trees; redact --setenv in launch.log."""
        from bui.core.fileutils import sanitize_terminal_text
        from bui.core.process_runner import redact_command_for_log
        from bui.core.runtime import ProcessInfo, render_process_tree

        assert sanitize_terminal_text("ok\x1b]52;c;YmFk\x07\x1b[31mhi\x1b[0m\x00") == "okhi "
        tree = render_process_tree([
            ProcessInfo(pid=10, ppid=1, name="x", state="S", cmdline="app \x1b]0;pwned\x07arg")
        ])
        assert "\x1b" not in tree[0]

        redacted = redact_command_for_log(
            ["bwrap", "--setenv", "API_KEY", "sk-secret", "--setenv", "HOME", "/home/sb", "--", "app", "--setenv", "keep"]
        )
        assert redacted == [
            "bwrap", "--setenv", "API_KEY", "<redacted>", "--setenv", "HOME", "<redacted>", "--", "app", "--setenv", "keep"
        ]

        # Verify _run_detached redacts --setenv in launch.log and strips ANSI in fast-crash stderr
        log_path = tmp_path / "redacted.log"
        rc = _run_detached(
            ["/bin/sh", "-c", "printf 'boom\\033]52;c;bad\\007\\n' >&2; exit 1"],
            log_path=log_path,
            crash_check_seconds=0.5,
        )
        assert rc == 1
        assert "\x1b" not in capsys.readouterr().err

    @pytest.mark.asyncio
    async def test_manager_status_bar_renders_osc8_file_link(self, tmp_path):
        from textual.geometry import Region
        from textual.widgets import Static
        from bui.manager.app import CompartmentManagerApp

        uri = (tmp_path / "launch.log").resolve().as_uri()
        app = CompartmentManagerApp(
            base_dir=tmp_path / "compartments",
            running_dir=tmp_path / "running",
            refresh_interval=0,
        )
        async with app.run_test(size=(140, 30)) as pilot:
            await pilot.pause()
            app._set_status(f"Launch failed (exit 1): (See log: {uri})", trusted_log_uri=uri)
            await pilot.pause()
            bar = app.query_one("#status-bar", Static)
            crop = Region(0, 0, bar.content_size.width or bar.size.width, max(1, bar.size.height))
            rendered = "".join(strip.render(app.console) for strip in bar.render_lines(crop))
            assert f";{uri}\x1b\\" in rendered
            assert uri in str(bar.render())

            # Spoofed (See log: file:///etc/passwd) from sandbox stderr must NOT emit OSC 8 link (#306)
            app._set_status(
                "Launch failed: (See log: file:///etc/passwd)",
                trusted_log_uri=uri,
            )
            await pilot.pause()
            rendered_spoof = "".join(strip.render(app.console) for strip in bar.render_lines(crop))
            assert ";file:///etc/passwd\x1b\\" not in rendered_spoof

    def test_detached_returns_zero_when_process_stays_alive(self, tmp_path):
        log_path = tmp_path / "comp" / "launch.log"
        rc = _run_detached(
            ["/bin/sh", "-c", "echo started; sleep 0.6"],
            log_path=log_path,
            log_header="[2026-12-26] launch: app",
            crash_check_seconds=0.15,
        )
        assert rc == 0
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and "started" not in log_path.read_text():
            time.sleep(0.02)
        assert "started" in log_path.read_text()

    def test_execute_sandbox_detached_with_log_path_logs_disable_userns(self, tmp_path):
        """Regression (#171): execute_sandbox(..., detach=True, log_path=...) must read config.namespace.disable_userns."""
        from bui.core.command_execution import execute_sandbox

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.namespace.disable_userns = True
        log_path = tmp_path / "launch.log"

        with patch("bui.core.runtime.has_systemd_user_session", return_value=False), \
             patch("bui.core.runtime.register_running_instance"), \
             patch("bui.core.runtime.unregister_running_instance"), \
             patch("bui.core.command_execution._run_detached", return_value=0) as mock_det:
            rc = execute_sandbox(
                cfg,
                None,
                lambda c, fm: ["bwrap", "--", *c.command],
                "chrome",
                [],
                detach=True,
                log_path=log_path,
            )
        assert rc == 0
        details = mock_det.call_args.kwargs["log_details"]
        assert any("disable_userns=on" in line for line in details)

    def test_detached_log_rotates_when_over_cap(self, tmp_path, monkeypatch):
        import bui.core.process_runner as pr

        monkeypatch.setattr(pr, "MAX_LAUNCH_LOG_BYTES", 500)
        log_path = tmp_path / "launch.log"
        log_path.write_text("old-line\n" * 100)
        assert log_path.stat().st_size > 500

        rc = _run_detached(
            ["/bin/sh", "-c", "echo fresh-line"],
            log_path=log_path,
            log_header="new-launch",
            crash_check_seconds=0.3,
        )
        assert rc == 0
        assert log_path.stat().st_size < 500
        assert "new-launch" in log_path.read_text()

    def test_bui_logs_cli_and_completions(self, tmp_path, capsys):
        comp_root = tmp_path / "compartments"
        comp = create_compartment("chrome", policy="browser", base_dir=comp_root)

        # Empty log message
        cli.handle_logs_command(["chrome"], base_dir=comp_root)
        assert "No detached launch logs yet" in capsys.readouterr().out

        # --path prints exact launch.log path
        cli.handle_logs_command(["chrome", "--path"], base_dir=comp_root)
        assert capsys.readouterr().out.strip() == str(comp.get_log_path(comp_root))

        # Tail -n lines
        comp.get_log_path(comp_root).write_text("line1\nline2\nline3\nline4\n")
        cli.handle_logs_command(["chrome", "-n", "2"], base_dir=comp_root)
        assert capsys.readouterr().out.splitlines() == ["line3", "line4"]

        # --clear empties log
        cli.handle_logs_command(["chrome", "--clear"], base_dir=comp_root)
        assert "Cleared launch log" in capsys.readouterr().out
        assert comp.get_log_path(comp_root).read_text() == ""

        # Shell tab completion includes `logs` and completes compartment names
        assert "logs" in complete_words(["bui", "lo"], 1, base_dir=comp_root)
        assert "chrome" in complete_words(["bui", "logs", "ch"], 2, base_dir=comp_root)


class TestOptAppBundleProfileToggle:
    """T28: profile-controlled `bind_opt_apps` for root-owned /opt app bundles."""

    def test_starter_profile_defaults_for_bind_opt_apps(self):
        starters = build_starter_profiles()
        assert starters["untrusted"]["_process_group"]["_values"]["bind_opt_apps"] is False
        assert starters["ai-cli"]["_process_group"]["_values"]["bind_opt_apps"] is False
        assert starters["browser"]["_process_group"]["_values"]["bind_opt_apps"] is True
        assert starters["ai-gui-electron"]["_process_group"]["_values"]["bind_opt_apps"] is True

    def test_resolve_opt_app_bundle_layouts_and_safety_guards(self, tmp_path):
        fake_opt = tmp_path / "opt"
        chrome_bin = fake_opt / "google" / "chrome" / "google-chrome"
        chrome_bin.parent.mkdir(parents=True)
        chrome_bin.write_text("#!/bin/sh\n")

        nested_bin = fake_opt / "antigravity" / "bin" / "antigravity"
        nested_bin.parent.mkdir(parents=True)
        nested_bin.write_text("#!/bin/sh\n")

        top_level_bin = fake_opt / "direct-tool"
        top_level_bin.write_text("#!/bin/sh\n")

        outside_bin = tmp_path / "home" / "tool"
        outside_bin.parent.mkdir(parents=True)
        outside_bin.write_text("#!/bin/sh\n")

        for p in (
            fake_opt,
            fake_opt / "google",
            fake_opt / "google" / "chrome",
            fake_opt / "antigravity",
            fake_opt / "antigravity" / "bin",
            chrome_bin,
            nested_bin,
            top_level_bin,
            outside_bin.parent,
            outside_bin,
        ):
            os.chmod(p, 0o755)

        # With root-ownership check bypassed in tmp_path (owned by test UID)
        assert resolve_opt_app_bundle(chrome_bin, opt_root=fake_opt, require_root_owned=False) == fake_opt / "google" / "chrome"
        assert resolve_opt_app_bundle(nested_bin, opt_root=fake_opt, require_root_owned=False) == fake_opt / "antigravity"
        # Never binds /opt itself or paths outside /opt
        assert resolve_opt_app_bundle(top_level_bin, opt_root=fake_opt, require_root_owned=False) is None
        assert resolve_opt_app_bundle(outside_bin, opt_root=fake_opt, require_root_owned=False) is None

        # Default require_root_owned=True rejects non-root-owned directory (when test runs unprivileged)
        if os.getuid() != 0:
            assert resolve_opt_app_bundle(chrome_bin, opt_root=fake_opt, require_root_owned=True) is None

        # World-writable directory is always rejected
        os.chmod(chrome_bin.parent, 0o777)
        try:
            assert resolve_opt_app_bundle(chrome_bin, opt_root=fake_opt, require_root_owned=False) is None
        finally:
            os.chmod(chrome_bin.parent, 0o755)

    def test_bind_command_executable_respects_allow_opt_bundle_flag(self, tmp_path):
        fake_opt = tmp_path / "opt"
        chrome_dir = fake_opt / "google" / "chrome"
        chrome_bin = chrome_dir / "google-chrome"
        chrome_dir.mkdir(parents=True)
        chrome_bin.write_text("#!/bin/sh\n")
        for p in (fake_opt, fake_opt / "google", chrome_dir, chrome_bin):
            os.chmod(p, 0o755)

        # Opt-out (default False): binds ONLY the single executable file
        cfg_off = SandboxConfig(command=[str(chrome_bin)])
        bind_command_executable(cfg_off, allow_opt_bundle=False)
        assert [bd.path for bd in cfg_off.bound_dirs] == [chrome_bin.resolve()]
        assert cfg_off.bound_dirs[0].readonly is True

        # Opt-in (True): binds the /opt/google/chrome bundle RO
        cfg_on = SandboxConfig(command=[str(chrome_bin)])
        with patch(
            "bui.core.executable_bind.resolve_opt_app_bundle",
            side_effect=lambda p: resolve_opt_app_bundle(p, opt_root=fake_opt, require_root_owned=False),
        ):
            bind_command_executable(cfg_on, allow_opt_bundle=True)
        assert [bd.path for bd in cfg_on.bound_dirs] == [chrome_dir.resolve()]
        assert cfg_on.bound_dirs[0].readonly is True
        assert cfg_on.command[0] == str(chrome_bin.resolve())

    @pytest.mark.asyncio
    async def test_sandbox_tab_mounts_and_syncs_bind_opt_apps_checkbox(self):
        from textual.widgets import Checkbox
        from bui.tui.app import BubblewrapTUI

        app = BubblewrapTUI(["/bin/bash"])
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            cb = app.query_one("#opt-bind-opt-apps", Checkbox)
            assert cb.value is False
            cb.value = True
            await pilot.pause()
            assert app.config.process.bind_opt_apps is True
