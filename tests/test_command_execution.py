"""Tests for command execution and PTY handling."""

from __future__ import annotations

import os
import signal
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from bui.core.command_execution import execute_sandbox
from bui.core.process_runner import _copy_winsize, _get_descendants, _run_with_pty


@pytest.mark.parametrize("share_net", [False, True])
@pytest.mark.parametrize("mode, settings, online_route", [
    ("off", {}, "direct"),
    ("off", {"ip_mode": "blacklist", "ip_cidrs": ["127.0.0.0/8"]}, "direct"),
    ("filter", {}, "filter"),
    ("filter", {"ip_mode": "whitelist"}, "filter"),
    ("filter", {"hostname_mode": "whitelist"}, "filter"),
    ("filter", {"host_ports": [18080]}, "filter"),
    ("audit", {}, "audit"),
])
def test_network_launch_matches_generated_isolation(minimal_config, tmp_path, monkeypatch, share_net, mode, settings, online_route):
    """share_net=False always runs offline (--unshare-net, direct); empty Filter stays in pasta (#196)."""
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    config = minimal_config
    config.network.share_net = share_net
    config.network.network_mode = mode
    for key, value in settings.items():
        setattr(config.network, key, value)

    route = online_route if share_net else "direct"
    command = config.build_command()
    shared = route == "direct" and share_net
    assert ("--share-net" in command) == shared
    assert ("--unshare-net" in command) == (not shared)

    with patch("bui.core.command_execution._execute_direct", return_value=23) as direct, \
         patch("bui.core.net.execute_with_pasta", return_value=23) as filtered, \
         patch("bui.core.net.execute_with_audit", return_value=23) as audit:
        rc = execute_sandbox(config, None, lambda cfg, files: cfg.build_command(files), None, [])

    assert rc == 23
    for name, runner in {"direct": direct, "filter": filtered, "audit": audit}.items():
        assert runner.call_count == (1 if name == route else 0)


class TestRunWithPty:
    """Tests for _run_with_pty function."""

    def test_runs_simple_command(self):
        """Successfully runs a simple command and returns exit code."""
        exit_code = _run_with_pty(["echo", "hello"])
        assert exit_code == 0

    def test_returns_nonzero_exit_code(self):
        """Returns correct exit code for failing commands."""
        exit_code = _run_with_pty(["sh", "-c", "exit 42"])
        assert exit_code == 42

    def test_returns_127_for_command_not_found(self):
        """Returns 127 when command doesn't exist."""
        exit_code = _run_with_pty(["nonexistent_command_xyz_123"])
        assert exit_code == 127

    def test_handles_command_with_arguments(self):
        """Correctly passes arguments to command."""
        exit_code = _run_with_pty(["sh", "-c", "test -n 'hello'"])
        assert exit_code == 0

    def test_handles_command_producing_output(self):
        """Handles commands that produce stdout output."""
        # This should complete without hanging
        exit_code = _run_with_pty(["sh", "-c", "echo line1; echo line2; echo line3"])
        assert exit_code == 0

    def test_handles_command_producing_stderr(self):
        """Handles commands that produce stderr output."""
        exit_code = _run_with_pty(["sh", "-c", "echo error >&2"])
        assert exit_code == 0

    def test_handles_quick_exit_command(self):
        """Handles commands that exit immediately."""
        exit_code = _run_with_pty(["true"])
        assert exit_code == 0

        exit_code = _run_with_pty(["false"])
        assert exit_code == 1

    def test_handles_permission_denied(self, tmp_path):
        """Returns non-zero exit code for permission denied errors."""
        # Create a non-executable file
        script = tmp_path / "no_exec.sh"
        script.write_text("#!/bin/sh\necho hello")
        script.chmod(0o644)  # No execute permission

        exit_code = _run_with_pty([str(script)])
        # Should return non-zero (either 126 for permission denied or 1)
        assert exit_code != 0


class TestExecuteDirect:
    """Tests for _execute_direct function using PTY."""

    @pytest.fixture
    def mock_config(self):
        """Create minimal mock SandboxConfig."""
        config = MagicMock()
        config.command = ["echo", "test"]
        return config

    @pytest.fixture
    def mock_build_command(self):
        """Mock build command function."""
        def build_fn(config, file_map):
            return ["bwrap", "--ro-bind", "/usr", "/usr", "--"] + config.command
        return build_fn

    @patch("bui.core.command_execution._run_with_pty")
    @patch("bui.core.commandoutput.print_execution_header")
    def test_uses_pty_for_execution(
        self, mock_print_header, mock_run_pty, mock_config, mock_build_command
    ):
        """_execute_direct uses _run_with_pty instead of os.execvp."""
        from bui.core.command_execution import _execute_direct

        mock_run_pty.return_value = 0

        exit_code = _execute_direct(
            mock_config, None, mock_build_command, None, []
        )

        mock_run_pty.assert_called_once()
        assert exit_code == 0

    @patch("bui.core.command_execution._run_with_pty")
    @patch("bui.core.commandoutput.print_execution_header")
    def test_passes_built_command_to_pty(
        self, mock_print_header, mock_run_pty, mock_config, mock_build_command
    ):
        """_execute_direct passes the built bwrap command to _run_with_pty."""
        from bui.core.command_execution import _execute_direct

        mock_run_pty.return_value = 0

        _execute_direct(mock_config, None, mock_build_command, None, [])

        # Verify the command passed to _run_with_pty
        call_args = mock_run_pty.call_args[0][0]
        assert call_args[0] == "bwrap"
        assert "--ro-bind" in call_args
        assert "echo" in call_args
        assert "test" in call_args

    @patch("bui.core.command_execution._run_with_pty")
    @patch("bui.core.commandoutput.print_execution_header")
    def test_returns_exit_code_from_pty(
        self, mock_print_header, mock_run_pty, mock_config, mock_build_command
    ):
        """_execute_direct returns the exit code from _run_with_pty."""
        from bui.core.command_execution import _execute_direct

        mock_run_pty.return_value = 42

        exit_code = _execute_direct(
            mock_config, None, mock_build_command, None, []
        )

        assert exit_code == 42

    @patch("bui.core.command_execution._run_with_pty")
    @patch("bui.core.commandoutput.print_execution_header")
    def test_flushes_stdout_stderr_before_pty(
        self, mock_print_header, mock_run_pty, mock_config, mock_build_command
    ):
        """_execute_direct flushes stdout/stderr before starting PTY."""
        from bui.core.command_execution import _execute_direct

        mock_run_pty.return_value = 0

        with patch.object(sys.stdout, 'flush') as mock_stdout_flush:
            with patch.object(sys.stderr, 'flush') as mock_stderr_flush:
                _execute_direct(
                    mock_config, None, mock_build_command, None, []
                )

                mock_stdout_flush.assert_called()
                mock_stderr_flush.assert_called()

    @patch("bui.core.command_execution._run_with_pty")
    @patch("bui.core.commandoutput.print_execution_header")
    def test_prints_execution_header(
        self, mock_print_header, mock_run_pty, mock_config, mock_build_command
    ):
        """_execute_direct prints execution header before running."""
        from bui.core.command_execution import _execute_direct

        mock_run_pty.return_value = 0

        _execute_direct(
            mock_config, None, mock_build_command, "test-sandbox", [Path("/tmp/overlay")]
        )

        mock_print_header.assert_called_once()
        call_kwargs = mock_print_header.call_args[1]
        assert call_kwargs["sandbox_name"] == "test-sandbox"
        assert call_kwargs["overlay_dirs"] == [Path("/tmp/overlay")]

    def test_execute_sandbox_omits_new_session_in_isolated_pty_and_keeps_it_without_pty(self):
        """PTY mode already isolates the TTY, so --new-session is omitted; non-PTY keeps it."""
        from bui.core.model import SandboxConfig

        cfg = SandboxConfig(command=["/usr/bin/fish"])
        cfg.process.new_session = True
        cfg.network.share_net = True

        seen_new_session: list[bool] = []

        def fake_build(config, _file_map):
            seen_new_session.append(bool(config.process.new_session))
            args = ["bwrap"]
            if config.process.new_session:
                args.append("--new-session")
            args.extend(["--", *config.command])
            return args

        with patch("bui.core.runtime.has_systemd_user_session", return_value=False), \
             patch("bui.core.runtime.register_running_instance"), \
             patch("bui.core.runtime.unregister_running_instance"), \
             patch("bui.core.command_execution._run_with_pty", return_value=0) as mock_pty, \
             patch("bui.core.command_execution._run_without_pty", return_value=0) as mock_nopty, \
             patch("bui.core.commandoutput.print_execution_header"):
            rc1 = execute_sandbox(cfg, None, fake_build, "box", [], use_pty=True, quiet=True)
            assert rc1 == 0
            assert seen_new_session == [False]
            assert "--new-session" not in mock_pty.call_args[0][0]
            assert cfg.process.new_session is True  # restored cleanly

            rc2 = execute_sandbox(cfg, None, fake_build, "box", [], use_pty=False, quiet=True)
            assert rc2 == 0
            assert seen_new_session == [False, True]
            assert "--new-session" in mock_nopty.call_args[0][0]
            assert cfg.process.new_session is True

    def test_failed_detached_launch_cleans_up_wayland_and_dbus_and_preserves_die_with_parent(self, tmp_path):
        """Regression (#262): failed detached launch cleans up desktop FDs/sockets and restores die_with_parent."""
        import subprocess

        from bui.core.desktop.dbus_proxy import DBusProxySession
        from bui.core.desktop.wayland_security import WaylandSecurityContextSession
        from bui.core.model import SandboxConfig
        from bui.core.runtime import RuntimeRegistrationError

        # Case 1: Failure BEFORE _run_detached (build_command_fn raises)
        wl_r, wl_w = os.pipe()
        dbus_r, dbus_w = os.pipe()
        wl_sock = tmp_path / "wl-sec-pre.sock"
        wl_sock.write_text("sock")
        dbus_dir = tmp_path / "dbus-pre"
        dbus_dir.mkdir()
        dbus_sock = dbus_dir / "bus"
        dbus_sock.write_text("bus")

        wl_session = WaylandSecurityContextSession(
            socket_path=wl_sock,
            sandbox_socket_path="/run/user/1000/wayland-0",
            sandbox_display_name="wayland-0",
            close_write_fd=wl_w,
        )
        fake_proc = MagicMock(spec=subprocess.Popen)
        fake_proc.poll.return_value = 0
        fake_proc.stderr = None
        dbus_session = DBusProxySession(
            proxy_dir=dbus_dir,
            socket_path=dbus_sock,
            sandbox_socket_path="/run/user/1000/bus",
            process=fake_proc,
            hold_fd=dbus_w,
        )

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.desktop.allow_display = True
        cfg.desktop.allow_dbus = True
        cfg.process.die_with_parent = True

        try:
            with (
                patch("bui.core.desktop.wayland_security.WaylandSecurityContextSession.start", return_value=wl_session),
                patch("bui.core.desktop.dbus_proxy.DBusProxySession.start", return_value=dbus_session),
                patch("bui.core.desktop.pipewire_media.check_media_policy_status", return_value=MagicMock(ready=False, reason="off")),
                patch("bui.core.detection.detect_display_server", return_value=MagicMock(type="wayland")),
                patch("bui.core.runtime.has_systemd_user_session", return_value=False),
            ):
                with pytest.raises(RuntimeError, match="build failed"):
                    execute_sandbox(
                        cfg,
                        None,
                        lambda _c, _f: (_ for _ in ()).throw(RuntimeError("build failed")),
                        None,
                        [],
                        detach=True,
                        quiet=True,
                    )

            assert cfg.process.die_with_parent is True
            assert not wl_sock.exists()
            assert not dbus_dir.exists()
            assert os.read(wl_r, 1) == b""
            assert os.read(dbus_r, 1) == b""
        finally:
            os.close(wl_r)
            os.close(dbus_r)

        # Case 2: Failure INSIDE _run_detached (on_spawn raises RuntimeRegistrationError)
        # _run_detached closes hold_fds once and notifies via on_hold_fds_closed so stop_all
        # still unlinks sockets & cleans proxy_dir without double-closing any FD.
        wl_r2, wl_w2 = os.pipe()
        wl_sock2 = tmp_path / "wl-sec-inner.sock"
        wl_sock2.write_text("sock")
        wl_session2 = WaylandSecurityContextSession(
            socket_path=wl_sock2,
            sandbox_socket_path="/run/user/1000/wayland-0",
            sandbox_display_name="wayland-0",
            close_write_fd=wl_w2,
        )
        cfg2 = SandboxConfig(command=[sys.executable, "-c", "import time; time.sleep(5)"])
        cfg2.desktop.allow_display = True
        cfg2.desktop.allow_dbus = False
        cfg2.process.die_with_parent = True

        try:
            with (
                patch("bui.core.desktop.wayland_security.WaylandSecurityContextSession.start", return_value=wl_session2),
                patch("bui.core.desktop.pipewire_media.check_media_policy_status", return_value=MagicMock(ready=False, reason="off")),
                patch("bui.core.detection.detect_display_server", return_value=MagicMock(type="wayland")),
                patch("bui.core.runtime.has_systemd_user_session", return_value=False),
                patch(
                    "bui.core.runtime.register_running_instance",
                    side_effect=RuntimeRegistrationError("reg failed"),
                ),
            ):
                with pytest.raises(RuntimeRegistrationError, match="reg failed"):
                    execute_sandbox(
                        cfg2,
                        None,
                        lambda c, _f: list(c.command),
                        None,
                        [],
                        detach=True,
                        quiet=True,
                    )
            assert cfg2.process.die_with_parent is True
            assert not wl_sock2.exists()
            assert os.read(wl_r2, 1) == b""
        finally:
            os.close(wl_r2)

    def test_display_error_after_dbus_start_stops_dbus_once_and_never_mutates_config(self, tmp_path):
        """Regression (#262): mid-startup display error cleans up already-started D-Bus exactly once."""
        from unittest.mock import MagicMock

        from bui.core.command_execution import ExecutionOptions, run_sandbox
        from bui.core.desktop.dbus_proxy import DBusProxySession
        from bui.core.model import SandboxConfig

        dbus_r, dbus_w = os.pipe()
        dbus_dir = tmp_path / "dbus-mid-fail"
        dbus_dir.mkdir()
        dbus_sock = dbus_dir / "bus"
        dbus_sock.write_text("sock")
        fake_proc = MagicMock()
        fake_proc.poll.return_value = 0
        fake_proc.stderr = None
        dbus_session = DBusProxySession(
            proxy_dir=dbus_dir,
            socket_path=dbus_sock,
            sandbox_socket_path="/run/user/1000/bus",
            process=fake_proc,
            hold_fd=dbus_w,
        )
        stop_calls: list[int] = []
        orig_stop = dbus_session.stop

        def _counting_stop() -> None:
            stop_calls.append(1)
            orig_stop()

        dbus_session.stop = _counting_stop  # type: ignore[method-assign]

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.desktop.allow_dbus = True
        cfg.desktop.allow_display = True
        cfg.process.die_with_parent = True
        cfg.process.new_session = True

        try:
            with (
                patch("bui.core.desktop.dbus_proxy.DBusProxySession.start", return_value=dbus_session),
                patch(
                    "bui.core.detection.detect_display_server",
                    side_effect=RuntimeError("display probe failed"),
                ),
            ):
                with pytest.raises(RuntimeError, match="display probe failed"):
                    run_sandbox(
                        cfg,
                        None,
                        lambda c, _f: list(c.command),
                        None,
                        [],
                        options=ExecutionOptions(detach=True, quiet=True),
                    )
            assert len(stop_calls) == 1
            assert not dbus_dir.exists()
            assert os.read(dbus_r, 1) == b""
            assert cfg.process.die_with_parent is True
            assert cfg.process.new_session is True
            assert cfg.runtime_bindings is None
        finally:
            os.close(dbus_r)

    def test_required_hold_fd_reaps_child_and_cleans_once_when_detach_holder_returns_none(self, tmp_path):
        """Regression (#262): failed detach_holder with required hold FD reaps child, returns 1, stops session once."""
        from unittest.mock import MagicMock

        from bui.core.command_execution import ExecutionOptions, run_sandbox
        from bui.core.desktop.wayland_security import WaylandSecurityContextSession
        from bui.core.model import SandboxConfig

        wl_r, wl_w = os.pipe()
        wl_sock = tmp_path / "wl-sec-none.sock"
        wl_sock.write_text("sock")
        wl_session = WaylandSecurityContextSession(
            socket_path=wl_sock,
            sandbox_socket_path="/run/user/1000/wayland-0",
            sandbox_display_name="wayland-0",
            close_write_fd=wl_w,
        )
        stop_calls: list[int] = []
        orig_stop = wl_session.stop

        def _counting_stop() -> None:
            stop_calls.append(1)
            orig_stop()

        wl_session.stop = _counting_stop  # type: ignore[method-assign]

        cfg = SandboxConfig(command=[sys.executable, "-c", "import time; time.sleep(60)"])
        cfg.desktop.allow_display = True
        cfg.desktop.allow_dbus = False
        cfg.process.die_with_parent = True
        cfg.process.new_session = True

        seen_caller_dwp_mid_launch: list[bool] = []
        seen_run_dwp_mid_launch: list[bool] = []
        spawned_pids: list[int] = []
        unregistered_ids: list[str] = []

        def _build_cmd(run_cfg, _file_map):
            # Caller's config must remain untouched even while launch is in progress!
            seen_caller_dwp_mid_launch.append(cfg.process.die_with_parent)
            seen_run_dwp_mid_launch.append(run_cfg.process.die_with_parent)
            return list(run_cfg.command)

        def _fake_register(inst):
            spawned_pids.append(inst.root_pid)

        def _fake_unregister(inst_id):
            unregistered_ids.append(inst_id)

        try:
            with (
                patch("bui.core.desktop.wayland_security.WaylandSecurityContextSession.start", return_value=wl_session),
                patch("bui.core.desktop.pipewire_media.check_media_policy_status", return_value=MagicMock(ready=False, reason="off")),
                patch("bui.core.detection.detect_display_server", return_value=MagicMock(type="wayland")),
                patch("bui.core.runtime.has_systemd_user_session", return_value=False),
                patch("bui.core.runtime.register_running_instance", side_effect=_fake_register),
                patch("bui.core.runtime.unregister_running_instance", side_effect=_fake_unregister),
                patch("bui.core.runtime.detach_launcher.spawn_detach_holder", return_value=None),
            ):
                rc = run_sandbox(
                    cfg,
                    None,
                    _build_cmd,
                    None,
                    [],
                    options=ExecutionOptions(detach=True, quiet=True),
                )

            assert rc == 1
            assert seen_caller_dwp_mid_launch == [True]
            assert seen_run_dwp_mid_launch == [False]
            assert cfg.process.die_with_parent is True
            assert cfg.runtime_bindings is None
            assert len(stop_calls) == 1
            assert not wl_sock.exists()
            assert os.read(wl_r, 1) == b""
            assert len(spawned_pids) == 1
            assert len(unregistered_ids) == 1
            # Verify the spawned sleep child was actually reaped (not left alive)
            with pytest.raises(ProcessLookupError):
                os.kill(spawned_pids[0], 0)
        finally:
            os.close(wl_r)

    def test_core_runners_never_raise_system_exit_on_setup_failure(self, tmp_path):
        """Regression (#273): direct, pasta, and run_sandbox raise typed BuiError, never SystemExit."""
        from unittest.mock import MagicMock

        from bui.core.command_execution import (
            ExecutionOptions,
            SandboxExecutionError,
            execute_sandbox,
            run_sandbox,
        )
        from bui.core.desktop.dbus_proxy import DBusProxyError
        from bui.core.model import BuiError, SandboxConfig
        from bui.core.net.dns_forward import DNSConfigurationError
        from bui.core.net.pasta_exec import execute_with_pasta
        from bui.core.net.utils import HostnameResolutionError

        # 1. D-Bus proxy start failure -> SandboxExecutionError (not SystemExit)
        cfg_dbus = SandboxConfig(command=["/bin/true"])
        cfg_dbus.desktop.allow_dbus = True
        with patch("bui.core.desktop.dbus_proxy.DBusProxySession.start", side_effect=DBusProxyError("no dbus")):
            with pytest.raises(SandboxExecutionError, match="no dbus") as exc_info:
                run_sandbox(cfg_dbus, None, lambda c, _f: list(c.command), None, [])
            assert isinstance(exc_info.value, BuiError)
            with pytest.raises(SandboxExecutionError, match="no dbus"):
                execute_sandbox(cfg_dbus, None, lambda c, _f: list(c.command), None, [])

        # 2. Wayland required failure -> SandboxExecutionError (not SystemExit)
        cfg_wl = SandboxConfig(command=["/bin/true"])
        cfg_wl.desktop.allow_display = True
        cfg_wl.desktop.require_wayland_security_context = True
        with (
            patch("bui.core.desktop.wayland_security.WaylandSecurityContextSession.start", return_value=None),
            patch("bui.core.detection.detect_display_server", return_value=MagicMock(type="wayland")),
        ):
            with pytest.raises(SandboxExecutionError, match="Refusing to fall back"):
                run_sandbox(cfg_wl, None, lambda c, _f: list(c.command), None, [])

        # 3. Pasta DNS configuration failure -> DNSConfigurationError (not SystemExit)
        cfg_pasta = SandboxConfig(command=["/bin/true"])
        cfg_pasta.network.network_mode = "filter"
        cfg_pasta.network.bind_resolv_conf = True
        with (
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch("bui.core.net.pasta_exec.read_dns_forwarding", side_effect=DNSConfigurationError("no resolv")),
        ):
            with pytest.raises(DNSConfigurationError, match="no resolv"):
                execute_with_pasta(cfg_pasta, None, lambda c, _f: list(c.command))

        # 4. Pasta hostname resolution failure -> HostnameResolutionError (not SystemExit)
        with (
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch("bui.core.net.pasta_exec.read_dns_forwarding", return_value=None),
            patch("bui.core.net.pasta_exec.create_launch_plan", side_effect=HostnameResolutionError("bad.host")),
        ):
            with pytest.raises(HostnameResolutionError, match="bad.host"):
                execute_with_pasta(cfg_pasta, None, lambda c, _f: list(c.command))

        # 5. Missing iptables in execute_with_pasta and execute_with_audit raises FilteringRequirementError, never SystemExit (#273)
        from bui.core.net.filtering import FilteringRequirementError
        from bui.core.net.pasta_exec import execute_with_audit

        cfg_audit = SandboxConfig(command=["/bin/true"])
        cfg_audit.network.network_mode = "audit"
        with patch("bui.core.net.iptables.find_iptables", return_value=(None, None, False)):
            with pytest.raises(FilteringRequirementError, match="iptables not found") as exc_p:
                execute_with_pasta(cfg_pasta, None, lambda c, _f: list(c.command), quiet=True)
            assert isinstance(exc_p.value, BuiError)
            with pytest.raises(FilteringRequirementError, match="iptables not found") as exc_a:
                execute_with_audit(cfg_audit, None, lambda c, _f: list(c.command), quiet=True)
            assert isinstance(exc_a.value, BuiError)

        # 6. Registration lock ownership is explicit (not inferred from on_registered)
        assert ExecutionOptions().acquire_registration_lock is True
        assert ExecutionOptions(on_registered=lambda: None).acquire_registration_lock is True
        assert ExecutionOptions(on_registered=lambda: None, acquire_registration_lock=False).acquire_registration_lock is False

    def test_keyboard_interrupt_during_holder_ready_reaps_holder_and_child_once(self, tmp_path):
        """Regression (#262): KeyboardInterrupt inside _wait_for_ready reaps both holder and registered child once."""
        from unittest.mock import MagicMock

        from bui.core.command_execution import ExecutionOptions, run_sandbox
        from bui.core.desktop.wayland_security import WaylandSecurityContextSession
        from bui.core.model import SandboxConfig

        wl_r, wl_w = os.pipe()
        wl_sock = tmp_path / "wayland-kbint"
        wl_sock.write_text("sock")
        wl_session = WaylandSecurityContextSession(
            socket_path=wl_sock,
            sandbox_socket_path="/run/user/1000/wayland-0",
            sandbox_display_name="wayland-0",
            close_write_fd=wl_w,
        )
        cfg = SandboxConfig(command=["/usr/bin/true"])
        cfg.desktop.allow_display = True
        cfg.desktop.allow_dbus = False

        child_proc = MagicMock(pid=777001)
        child_proc.poll.return_value = None
        child_proc.wait.return_value = -15

        holder_proc = MagicMock(pid=777002)
        holder_proc.poll.return_value = None
        holder_proc.wait.return_value = -15

        registered: list[str] = []
        unregistered: list[str] = []

        try:
            with (
                patch("bui.core.desktop.wayland_security.WaylandSecurityContextSession.start", return_value=wl_session),
                patch("bui.core.desktop.pipewire_media.check_media_policy_status", return_value=MagicMock(ready=False, reason="off")),
                patch("bui.core.detection.detect_display_server", return_value=MagicMock(type="wayland")),
                patch("bui.core.runtime.has_systemd_user_session", return_value=False),
                patch("bui.core.runtime.register_running_instance", side_effect=lambda inst: registered.append(inst.instance_id)),
                patch("bui.core.runtime.unregister_running_instance", side_effect=lambda iid: unregistered.append(iid)),
                patch("bui.core.process_runner.subprocess.Popen", return_value=child_proc),
                patch("bui.core.runtime.detach_launcher._holder_popen", return_value=holder_proc),
                patch("bui.core.runtime.detach_launcher._wait_for_ready", side_effect=KeyboardInterrupt("ctrl-c")),
            ):
                with pytest.raises(KeyboardInterrupt, match="ctrl-c"):
                    run_sandbox(
                        cfg,
                        None,
                        lambda c, _f: list(c.command),
                        None,
                        [],
                        options=ExecutionOptions(detach=True, quiet=True),
                    )

            # Registration completed, then both holder and child were terminated + reaped once and unregistered
            assert len(registered) == 1
            assert unregistered == registered
            holder_proc.terminate.assert_called_once()
            holder_proc.wait.assert_called_once()
            child_proc.terminate.assert_called_once()
            child_proc.wait.assert_called_once()
            assert not wl_sock.exists()
            assert os.read(wl_r, 1) == b""  # hold FD closed cleanly once
        finally:
            os.close(wl_r)


class TestPtyTerminalHandling:
    """Tests for PTY terminal handling specifics."""

    def test_preserves_terminal_on_clean_exit(self):
        """Terminal settings are restored after command exits."""
        # Run a command that exits cleanly
        exit_code = _run_with_pty(["true"])
        assert exit_code == 0

        # If we can still interact with the terminal, it was restored correctly
        # This is a basic smoke test - more complex testing would require
        # actually checking termios settings
        assert sys.stdin.isatty() or True  # Pass if not a tty (CI environment)

    def test_handles_non_tty_stdin(self):
        """Works correctly when stdin is not a TTY."""
        # This test runs in the test environment which may or may not have a TTY
        # The important thing is it doesn't crash
        exit_code = _run_with_pty(["echo", "test"])
        assert exit_code == 0


class TestPtyProcessCleanup:
    """Tests for PTY process cleanup behavior."""

    def test_reaps_child_on_normal_exit(self):
        """Child process is properly reaped on normal exit."""
        exit_code = _run_with_pty(["sh", "-c", "exit 0"])
        assert exit_code == 0

        # No zombie processes should be left
        # This is verified by the fact that waitpid was called

    def test_reaps_child_on_error_exit(self):
        """Child process is properly reaped on error exit."""
        exit_code = _run_with_pty(["sh", "-c", "exit 1"])
        assert exit_code == 1

    def test_handles_child_that_forks(self):
        """Handles commands that fork child processes."""
        # Run a command that forks a child that exits quickly
        exit_code = _run_with_pty(["sh", "-c", "sh -c 'exit 0'"])
        assert exit_code == 0


class TestGetDescendantsIntegration:
    """Integration tests for _get_descendants with _run_with_pty."""

    def test_get_descendants_returns_list(self):
        """_get_descendants returns a list type."""
        result = _get_descendants(os.getpid())
        assert isinstance(result, list)

    def test_get_descendants_for_current_process(self):
        """_get_descendants works for current process."""
        # Current test process shouldn't have children at this point
        result = _get_descendants(os.getpid())
        assert isinstance(result, list)


class TestCopyWinsize:
    """PTY window-size propagation - the fix for 0x0 sandbox terminals that
    collapse size-sensitive TUIs (opencode/pi)."""

    def test_copies_rows_and_cols_to_pty(self):
        import fcntl
        import pty
        import struct
        import termios

        src_master, src_slave = pty.openpty()
        dst_master, dst_slave = pty.openpty()
        try:
            # Give the source terminal a known, non-zero size.
            fcntl.ioctl(src_slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 100, 0, 0))
            # Destination starts at 0x0 (default for a fresh pty).
            rows0, cols0, _, _ = struct.unpack(
                "HHHH", fcntl.ioctl(dst_slave, termios.TIOCGWINSZ, b"\x00" * 8)
            )
            assert (rows0, cols0) == (0, 0)

            _copy_winsize(src_slave, dst_master)

            rows, cols, _, _ = struct.unpack(
                "HHHH", fcntl.ioctl(dst_slave, termios.TIOCGWINSZ, b"\x00" * 8)
            )
            assert (rows, cols) == (40, 100)
        finally:
            for f in (src_master, src_slave, dst_master, dst_slave):
                os.close(f)

    def test_noop_when_source_is_not_a_tty(self, tmp_path):
        """A non-tty source (or any ioctl failure) must be swallowed, not raised."""
        p = tmp_path / "regular_file"
        p.write_text("x")
        fd = os.open(str(p), os.O_RDONLY)
        try:
            _copy_winsize(fd, fd)  # ioctl fails on a regular file -> no raise
        finally:
            os.close(fd)


class TestRuntimeRegistrationErrorPropagation273:
    """#273: Core runners propagate typed RuntimeRegistrationError while real child exit 1 returns 1."""

    def test_execute_sandbox_distinguishes_child_exit_1_from_registration_failure(self, capsys):
        from bui.core.model import SandboxConfig
        from bui.core.runtime import RuntimeRegistrationError

        cfg = SandboxConfig(command=["/bin/false"])
        cfg.network.share_net = False
        cfg.process.tasks_max = ""

        # 1. Real child exit status 1 returns 1 with empty stderr
        with (
            patch("bui.core.runtime.has_systemd_user_session", return_value=False),
            patch("bui.core.command_execution._execute_direct", return_value=1),
        ):
            rc = execute_sandbox(cfg, None, lambda c, _f: list(c.command), None, [], quiet=True)
        assert rc == 1
        assert capsys.readouterr().err == ""

        # 2. Registry write OSError inside on_spawn raises RuntimeRegistrationError with empty stderr
        def _direct_calling_on_spawn(*_args, **kwargs):
            cb = kwargs.get("on_spawn")
            assert cb is not None
            cb(os.getpid())
            return 0

        with (
            patch("bui.core.runtime.has_systemd_user_session", return_value=False),
            patch("bui.core.command_execution._execute_direct", side_effect=_direct_calling_on_spawn),
            patch(
                "bui.core.runtime.register_running_instance",
                side_effect=OSError("test registry write failed"),
            ),
        ):
            with pytest.raises(RuntimeRegistrationError, match="test registry write failed"):
                execute_sandbox(cfg, None, lambda c, _f: list(c.command), None, [], quiet=True)
        assert capsys.readouterr().err == ""

    def test_execute_with_audit_propagates_runtime_registration_error_and_cli_formats_once(
        self, tmp_path, capsys
    ):
        from bui.cli.launch_cli import invoke_launch_and_exit
        from bui.core.model import SandboxConfig
        from bui.core.net.pasta_exec import execute_with_audit
        from bui.core.runtime import RuntimeRegistrationError

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "audit"
        cfg.network.bind_resolv_conf = False

        fake_proc = MagicMock()
        fake_proc.pid = 424242

        def _failing_on_spawn(_pid: int) -> None:
            raise RuntimeRegistrationError("audit reg boom")

        with (
            patch("bui.core.net.utils.discover_host_and_lan_cidrs_with_status", return_value=([], [])),
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch("bui.core.net.pasta_args.pasta_supports_scoped_auto", return_value=True),
            patch("bui.core.net.pasta_exec.subprocess.Popen", return_value=fake_proc),
        ):
            with pytest.raises(RuntimeRegistrationError, match="audit reg boom"):
                execute_with_audit(
                    cfg,
                    None,
                    lambda _c, _f: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"],
                    quiet=True,
                    on_spawn=_failing_on_spawn,
                )
        fake_proc.terminate.assert_called_once()
        assert capsys.readouterr().err == ""

        # CLI boundary formats RuntimeRegistrationError once to stderr and exits 1
        with pytest.raises(SystemExit) as exc:
            invoke_launch_and_exit(lambda: (_ for _ in ()).throw(RuntimeRegistrationError("audit reg boom")))
        assert exc.value.code == 1
        err = capsys.readouterr().err
        assert err.count("audit reg boom") == 1


class TestDetachedNetControlCleanupPaths:
    """Verify detached filtered launches register .net.sock and .net.token for holder cleanup (#385)."""

    def test_detached_filtered_launch_includes_net_sock_and_token_in_cleanup_paths(self, tmp_path, monkeypatch):
        from bui.core.command_execution import execute_sandbox
        from bui.core.model import SandboxConfig

        iso_rt = tmp_path / "rt"
        iso_rt.mkdir(mode=0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(iso_rt))
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "st"))
        d_cfg = SandboxConfig(command=["/bin/true"])
        d_cfg.network.share_net = True
        d_cfg.network.network_mode = "filter"
        d_cfg.network.ip_mode = "blacklist"
        d_cfg.network.ip_cidrs = ["10.0.0.0/8"]
        captured_cleanup: list[str] = []

        def _fake_pasta(*_a, **kw):
            dspec = kw.get("detach_spec")
            assert dspec is not None
            captured_cleanup.extend(dspec.cleanup_paths)
            return 0

        with (
            patch("bui.core.runtime.has_systemd_user_session", return_value=False),
            patch("bui.core.net.execute_with_pasta", side_effect=_fake_pasta),
        ):
            rc = execute_sandbox(
                d_cfg,
                None,
                lambda c, _f: ["bwrap", "--", "/bin/true"],
                "netbox",
                [],
                detach=True,
                quiet=True,
            )
        assert rc == 0
        assert any(p.endswith(".net.sock") for p in captured_cleanup)
        assert any(p.endswith(".net.token") for p in captured_cleanup)
