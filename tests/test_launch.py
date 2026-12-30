"""Tests for detached/non-PTY execution modes and `bui-launch` entrypoint (T3)."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from bui.core import launch
from bui.core.command_execution import _execute_direct, execute_sandbox
from bui.core.compartments import create_compartment
from bui.core.model import BoundDirectory, SandboxConfig
from bui.core.net.pasta_exec import execute_with_audit, execute_with_pasta
from bui.core.process_runner import _run_detached, _run_without_pty


class TestRunDetached:
    """Verify detached background process execution."""

    def test_spawns_detached_process_without_blocking(self, tmp_path):
        marker = tmp_path / "detached.txt"
        start = time.monotonic()
        rc = _run_detached(
            ["/bin/sh", "-c", f"sleep 0.15 && echo done > {marker}"]
        )
        elapsed = time.monotonic() - start

        assert rc == 0
        # Should return immediately rather than waiting for the child
        assert elapsed < 1.0

        # Wait briefly for detached child to finish writing marker
        deadline = time.monotonic() + 5.0
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert marker.exists()
        assert marker.read_text().strip() == "done"

    def test_detached_returns_127_for_missing_command(self):
        assert _run_detached(["nonexistent_bui_detached_binary_xyz"]) == 127

    def test_detached_closes_seccomp_fd_in_parent(self, tmp_path):
        dummy = tmp_path / "seccomp.bpf"
        dummy.write_bytes(b"bpf")
        fd = os.open(str(dummy), os.O_RDONLY)
        os.set_inheritable(fd, True)

        rc = _run_detached(["/bin/true"], seccomp_fd=fd)
        assert rc == 0

        # FD must have been closed in the parent process
        with pytest.raises(OSError):
            os.fstat(fd)


class TestRunWithoutPty:
    """Verify foreground non-PTY execution."""

    def test_runs_foreground_and_propagates_exit_codes(self):
        assert _run_without_pty(["/bin/true"]) == 0
        assert _run_without_pty(["/bin/sh", "-c", "exit 42"]) == 42
        assert _run_without_pty(["nonexistent_bui_nopty_binary_xyz"]) == 127

    def test_without_pty_closes_seccomp_fd(self, tmp_path):
        dummy = tmp_path / "seccomp.bpf"
        dummy.write_bytes(b"bpf")
        fd = os.open(str(dummy), os.O_RDONLY)
        os.set_inheritable(fd, True)

        rc = _run_without_pty(["/bin/true"], seccomp_fd=fd)
        assert rc == 0
        with pytest.raises(OSError):
            os.fstat(fd)


class TestExecutionModeDispatch:
    """Verify detach/use_pty routing across direct, pasta, and audit modes."""

    def test_detach_disables_die_with_parent_and_skips_vfiles_cleanup(
        self, minimal_config, tmp_path
    ):
        minimal_config.process.die_with_parent = True
        vdir = tmp_path / "bui-vfiles-test1234"
        vdir.mkdir()
        passwd_file = vdir / "passwd"
        passwd_file.write_text("user:x:1000:1000::/home/sandbox:/bin/sh\n")

        captured_cmds: list[list[str]] = []
        seen_die_with_parent: list[bool] = []

        def fake_build(cfg, files):
            seen_die_with_parent.append(cfg.process.die_with_parent)
            return cfg.build_command(files)

        def fake_detached(cmd, seccomp_fd=None, **kwargs):
            captured_cmds.append(cmd)
            handoff = kwargs.get("on_cleanup_handoff")
            if handoff is not None:
                handoff()
            return 0

        with patch("bui.core.command_execution._run_detached", side_effect=fake_detached) as mock_det, \
             patch("bui.core.commandoutput.print_execution_header") as mock_hdr:
            rc = execute_sandbox(
                minimal_config,
                {"/etc/passwd": str(passwd_file)},
                fake_build,
                "test",
                [],
                detach=True,
            )

        assert rc == 0
        mock_det.assert_called_once()
        mock_hdr.assert_not_called()
        assert seen_die_with_parent == [False]
        assert minimal_config.process.die_with_parent is True
        assert "--die-with-parent" not in captured_cmds[0]
        # Must not delete virtual-files dir while detached sandbox runs
        assert vdir.exists()

    def test_direct_no_pty_routes_to_run_without_pty(self, minimal_config):
        with patch("bui.core.command_execution._run_without_pty", return_value=7) as mock_nopty, \
             patch("bui.core.commandoutput.print_execution_header"):
            rc = _execute_direct(
                minimal_config,
                None,
                lambda cfg, files: cfg.build_command(files),
                None,
                [],
                use_pty=False,
            )
        assert rc == 7
        mock_nopty.assert_called_once()

    def test_pasta_detach_and_no_pty_dispatch(self, untrusted_config):
        with patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)), \
             patch("bui.core.net.pasta_exec.read_dns_forwarding", return_value=None), \
             patch("bui.core.net.pasta_exec.create_wrapper_script", return_value=Path("/tmp/fake-wrapper.sh")), \
             patch("bui.core.net.pasta_exec._check_port_availability"), \
             patch("bui.core.net.pasta_exec._run_detached", return_value=0) as mock_det, \
             patch("bui.core.net.pasta_exec._run_without_pty", return_value=0) as mock_nopty, \
             patch("bui.core.commandoutput.print_execution_header") as mock_hdr:
            untrusted_config.network.bind_resolv_conf = False

            rc_det = execute_with_pasta(
                untrusted_config,
                None,
                lambda cfg, files: cfg.build_command(files),
                detach=True,
            )
            assert rc_det == 0
            mock_det.assert_called_once()
            mock_hdr.assert_not_called()

            rc_nopty = execute_with_pasta(
                untrusted_config,
                None,
                lambda cfg, files: cfg.build_command(files),
                use_pty=False,
                quiet=True,
            )
            assert rc_nopty == 0
            mock_nopty.assert_called_once()
            mock_hdr.assert_not_called()

    def test_audit_detach_dispatches_to_run_detached(self, minimal_config):
        minimal_config.network.network_mode = "audit"
        with patch("bui.core.net.pasta_exec._run_detached", return_value=0) as mock_det, \
             patch("bui.core.commandoutput.print_audit_header") as mock_hdr:
            rc = execute_with_audit(
                minimal_config,
                None,
                lambda cfg, files: cfg.build_command(files),
                detach=True,
            )
        assert rc == 0
        mock_det.assert_called_once()
        mock_hdr.assert_not_called()


class TestBuiLaunchCLI:
    """Verify `bui-launch` argument parsing and host vs compartment-local binary handling."""

    def test_parse_positional_compartment_with_detach(self):
        args, cmd, comp = launch.parse_launch_args(
            ["work", "--detach", "--bind-cwd", "--", "/usr/bin/chrome", "--incognito"]
        )
        assert comp == "work"
        assert args.detach is True
        assert args.bind_cwd is True
        assert cmd == ["/usr/bin/chrome", "--incognito"]

    def test_parse_flag_compartment_and_binds(self):
        args, cmd, comp = launch.parse_launch_args(
            [
                "--compartment", "ai",
                "--bind", "/opt/app",
                "--bind-rw", "/tmp/proj",
                "--bind-env", "FOO=bar",
                "--no-pty",
                "--",
                "pi",
                "--help",
            ]
        )
        assert comp == "ai"
        assert args.bind == ["/opt/app"]
        assert args.bind_rw == ["/tmp/proj"]
        assert args.bind_env == ["FOO=bar"]
        assert args.no_pty is True
        assert cmd == ["pi", "--help"]

    def test_parse_profile_without_compartment(self):
        args, cmd, comp = launch.parse_launch_args(["--profile", "untrusted", "--", "bash"])
        assert comp is None
        assert args.profile == "untrusted"
        assert cmd == ["bash"]

    def test_parse_without_double_dash(self):
        args, cmd, comp = launch.parse_launch_args(["--compartment", "work", "echo", "hi"])
        assert comp == "work"
        assert cmd == ["echo", "hi"]

        args2, cmd2, comp2 = launch.parse_launch_args(["echo", "hi"])
        assert comp2 is None
        assert cmd2 == ["echo", "hi"]

    def test_host_binary_bound_ro_and_compartment_local_binary_preserved(
        self, tmp_path, untrusted_config
    ):
        # Create a host executable outside standard /usr
        host_app_dir = tmp_path / "opt_app"
        host_app_dir.mkdir()
        host_bin = host_app_dir / "my-ai-tool"
        host_bin.write_text("#!/bin/sh\necho hi\n")
        host_bin.chmod(0o755)

        comp_root = tmp_path / "compartments"
        create_compartment("ai-work", policy="untrusted", base_dir=comp_root)

        # 1. Shared host binary should be bound RO while home stays RW
        def fake_load_profile(_policy, cmd):
            untrusted_config.command = list(cmd)
            return untrusted_config

        with patch("bui.core.launch.load_profile", side_effect=fake_load_profile), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec:
            launch.run_compartment_command(
                "ai-work",
                [str(host_bin), "--flag"],
                bind_rw_paths=[tmp_path / "proj"],
                detach=True,
                base_dir=comp_root,
            )
            cfg = mock_exec.call_args[0][0]
            kwargs = mock_exec.call_args[1]
            assert kwargs["detach"] is True
            ro_paths = [bd.path for bd in cfg.bound_dirs if bd.readonly]
            rw_paths = [bd.path for bd in cfg.bound_dirs if not bd.readonly]
            assert host_bin.resolve() in ro_paths
            assert (tmp_path / "proj") in rw_paths

        # 2. Compartment-local binary under /home/sandbox/... is left untouched
        local_cfg = SandboxConfig(command=["/home/sandbox/.local/bin/claude"])
        local_cfg.environment.custom_env_vars["HOME"] = "/home/sandbox"
        launch._bind_command_if_host_binary(local_cfg)
        assert local_cfg.command == ["/home/sandbox/.local/bin/claude"]
        assert local_cfg.bound_dirs == []

    def test_bui_launch_never_imports_textual(self):
        src_root = Path(__file__).parent.parent / "src"
        env = os.environ.copy()
        env["PYTHONPATH"] = str(src_root)
        code = """
import sys
from bui.core.launch import parse_launch_args
args, cmd, comp = parse_launch_args(["work", "--detach", "--", "/bin/true"])
assert comp == "work" and args.detach and cmd == ["/bin/true"]
bad = [m for m in sys.modules if m == "textual" or m.startswith(("textual.", "bui.tui", "bui.manager"))]
assert not bad, f"Unexpected UI imports: {bad}"
"""
        res = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
        assert res.returncode == 0, res.stderr

    def test_execute_direct_closes_fds_on_runner_error(self, tmp_path):
        from bui.core.command_execution import _execute_direct

        seccomp_file = tmp_path / "seccomp.bpf"
        seccomp_file.write_bytes(b"bpf")
        secrets_file = tmp_path / "secrets.env"
        secrets_file.write_text("TOKEN='abc'\n")

        cfg = SandboxConfig(command=["/bin/true"])
        opened_fds: list[int] = []

        def fake_build(_cfg, _fm):
            return [
                "bwrap",
                "--ro-bind",
                str(secrets_file),
                "/run/bui-secrets.env",
                "--",
                "/bin/true",
            ]

        def failing_runner(cmd, seccomp_fd=None, extra_pass_fds=(), on_spawn=None):
            if seccomp_fd is not None:
                opened_fds.append(seccomp_fd)
            opened_fds.extend(extra_pass_fds)
            raise RuntimeError("boom")

        with patch("bui.core.command_execution._run_with_pty", side_effect=failing_runner):
            with pytest.raises(RuntimeError, match="boom"):
                _execute_direct(
                    cfg,
                    {"/seccomp.bpf": str(seccomp_file)},
                    fake_build,
                    None,
                    [],
                    quiet=True,
                    use_info_fd=True,
                )

        assert len(opened_fds) >= 3  # seccomp_fd, secrets_fd, info_w_fd
        for fd in opened_fds:
            with pytest.raises(OSError):
                os.fstat(fd)

    def test_bui_launch_cli_wires_compact_and_verbose_header(self):
        """Regression (#270): bui-launch forwards --compact-header and --verbose-header."""
        from bui.cli import launch_cli

        with patch("bui.core.launch.run_compartment_command") as mock_run:
            launch_cli.main(["dev", "--compact-header", "--", "/bin/true"])
        assert mock_run.call_args.kwargs["compact_header"] is True

        with patch("bui.core.launch.run_compartment_command") as mock_run2:
            launch_cli.main(["dev", "--verbose-header", "--", "/bin/true"])
        assert mock_run2.call_args.kwargs["compact_header"] is False

    def test_run_sandbox_returns_int_and_honors_explicit_lock_option(self):
        """Regression (#273): run_sandbox() returns int exit code and respects acquire_registration_lock."""
        from bui.core.command_execution import ExecutionOptions, run_sandbox
        from bui.core.model import SandboxConfig

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.share_net = False

        with (
            patch("bui.core.compartments.storage.compartment_lock") as mock_lock,
            patch("bui.core.runtime.has_systemd_user_session", return_value=False),
            patch("bui.core.runtime.register_running_instance"),
            patch("bui.core.runtime.unregister_running_instance"),
            patch("bui.core.command_execution._execute_direct", return_value=42),
        ):
            rc = run_sandbox(
                cfg,
                None,
                lambda c, f: c.build_command(f),
                "box",
                [],
                options=ExecutionOptions(
                    quiet=True,
                    use_pty=False,
                    acquire_registration_lock=False,
                ),
            )
        assert rc == 42
        mock_lock.assert_not_called()

    def test_wrap_bwrap_fds_for_shell_and_secrets_handoff_context(self, tmp_path):
        """Regression (#273): wrap_bwrap_fds_for_shell handles seccomp FD 8 + secrets FD 9; SecretsHandoffContext cleans up."""
        from bui.core.compartments.secrets import SANDBOX_SECRETS_MEMFD_SENTINEL, SANDBOX_SECRETS_PATH
        from bui.core.net.filtering import wrap_bwrap_fds_for_shell
        from bui.core.net.secrets_handoff import SecretsHandoffContext

        base_cmd = [
            "bwrap",
            "--unshare-user",
            "--cap-drop",
            "ALL",
            "--ro-bind",
            SANDBOX_SECRETS_MEMFD_SENTINEL,
            SANDBOX_SECRETS_PATH,
            "--",
            "/bin/true",
        ]
        sock_path = tmp_path / "secrets.sock"
        wrapped = wrap_bwrap_fds_for_shell(
            base_cmd,
            str(tmp_path / "seccomp.bpf"),
            secrets_handoff_socket=sock_path,
        )
        assert wrapped.use_memfd_handoff is True
        assert "--seccomp" in wrapped.bwrap_cmd and "8" in wrapped.bwrap_cmd
        assert "--file" in wrapped.bwrap_cmd and "9" in wrapped.bwrap_cmd
        assert "exec 8<" in wrapped.seccomp_setup
        assert "--recv-exec" in wrapped.exec_cmd and str(sock_path) in wrapped.exec_cmd

        # SecretsHandoffContext starts and stops cleanly (no leftover socket or child)
        with SecretsHandoffContext(tmp_path, "KEY='val'\n") as ctx:
            assert ctx.socket_path is not None and ctx.socket_path.exists()
            assert ctx.process is not None and ctx.process.poll() is None
            assert len(ctx.terminate_targets()) == 1
        assert not (tmp_path / "secrets.sock").exists()
