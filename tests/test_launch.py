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
             patch("bui.core.net.pasta_exec.create_launch_plan", return_value=Path("/tmp/fake-launch.json")), \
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
        os.chmod(secrets_file, 0o600)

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

    def test_prepare_pasta_bwrap_fds_and_secrets_handoff_context(self, tmp_path, monkeypatch):
        """Regression (#273, #320, #344): prepare_pasta_bwrap_fds handles seccomp FD 8 + secrets FD 9 + token file; SecretsHandoffContext uses runtime dir & cleans up."""
        from bui.core.compartments.secrets import SANDBOX_SECRETS_MEMFD_SENTINEL, SANDBOX_SECRETS_PATH
        from bui.core.net.filtering import prepare_pasta_bwrap_fds
        from bui.core.net.secrets_handoff import SecretsHandoffContext

        rt_dir = tmp_path / "rt"
        rt_dir.mkdir(mode=0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))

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
        sock_path = rt_dir / "bui" / "s-test.sock"
        tok_path = rt_dir / "bui" / "s-test.tok"
        prepared = prepare_pasta_bwrap_fds(
            base_cmd,
            str(tmp_path / "seccomp.bpf"),
            secrets_handoff_socket=sock_path,
            secrets_handoff_token_file=tok_path,
        )
        assert prepared.use_memfd_handoff is True
        assert "--seccomp" in prepared.bwrap_cmd and "8" in prepared.bwrap_cmd
        assert "--file" in prepared.bwrap_cmd and "9" in prepared.bwrap_cmd
        assert prepared.seccomp_filter_path == str(tmp_path / "seccomp.bpf")
        assert prepared.secrets_file_path is None
        assert "--recv-exec" in prepared.exec_argv and str(sock_path) in prepared.exec_argv
        assert "--token-file" in prepared.exec_argv and str(tok_path) in prepared.exec_argv

        # SecretsHandoffContext places socket & token under $XDG_RUNTIME_DIR/bui (not tmp_path) and cleans up
        with SecretsHandoffContext(tmp_path, "KEY='val'\n") as ctx:
            assert ctx.socket_path is not None and ctx.socket_path.exists()
            assert ctx.token_path is not None and ctx.token_path.exists()
            assert ctx.socket_path.parent == rt_dir / "bui"
            assert ctx.token_path.parent == rt_dir / "bui"
            assert not (tmp_path / "secrets.sock").exists()
            assert ctx.process is not None and ctx.process.poll() is None
            assert len(ctx.terminate_targets()) == 1
            assert set(ctx.cleanup_paths()) == {str(ctx.socket_path), str(ctx.token_path)}
            saved_sock = ctx.socket_path
            saved_tok = ctx.token_path
        assert not saved_sock.exists()
        assert not saved_tok.exists()
        assert not (tmp_path / "secrets.sock").exists()

    def test_core_launch_functions_return_status_propagate_errors_and_preserve_cleanup(
        self, tmp_path, untrusted_config, capsys
    ):
        """Regression (#273): run_profile_command and run_compartment_command never call sys.exit();
        CLI entry points format errors and exit with matching codes."""
        import copy

        from bui import cli
        from bui.cli import launch_cli
        from bui.cli.runtime import handle_shell_command
        from bui.core.compartments import create_compartment
        from bui.core.launch import PastaRequirementError
        from bui.core.net.filtering import FilteringRequirementError

        comp_root = tmp_path / "compartments"
        create_compartment("demo", policy="untrusted", base_dir=comp_root)

        def _make_vfiles():
            vf = MagicMock()
            vf.get_file_map.return_value = {}
            return vf

        # 1. Core run_profile_command returns int status (no SystemExit) and cleans up vfiles
        vf_prof_fg = _make_vfiles()
        with (
            patch("bui.core.launch.load_profile", return_value=copy.deepcopy(untrusted_config)),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.setup_virtual_files", return_value=vf_prof_fg),
        ):
            rc = launch.run_profile_command(
                "untrusted",
                ["/bin/true"],
                quiet=True,
                execute_fn=lambda *_a, **_kw: 7,
            )
        assert rc == 7
        vf_prof_fg.cleanup.assert_called_once()

        # 2. Core run_profile_command propagates FilteringRequirementError silently (no SystemExit, no stderr)
        vf_prof_err = _make_vfiles()
        with (
            patch("bui.core.launch.load_profile", return_value=copy.deepcopy(untrusted_config)),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.setup_virtual_files", return_value=vf_prof_err),
            pytest.raises(FilteringRequirementError, match="iptables missing"),
        ):
            launch.run_profile_command(
                "untrusted",
                ["/bin/true"],
                quiet=True,
                execute_fn=MagicMock(side_effect=FilteringRequirementError("iptables missing")),
            )
        assert capsys.readouterr().err == ""
        vf_prof_err.cleanup.assert_called_once()

        # 3. Detached profile launch: success keeps vfiles alive; non-zero exit cleans up vfiles
        vf_prof_det_ok = _make_vfiles()
        with (
            patch("bui.core.launch.load_profile", return_value=copy.deepcopy(untrusted_config)),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.setup_virtual_files", return_value=vf_prof_det_ok),
        ):
            assert (
                launch.run_profile_command(
                    "untrusted",
                    ["/bin/true"],
                    detach=True,
                    quiet=True,
                    execute_fn=lambda *_a, **_kw: 0,
                )
                == 0
            )
        vf_prof_det_ok.cleanup.assert_not_called()

        vf_prof_det_fail = _make_vfiles()
        with (
            patch("bui.core.launch.load_profile", return_value=copy.deepcopy(untrusted_config)),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.setup_virtual_files", return_value=vf_prof_det_fail),
        ):
            assert (
                launch.run_profile_command(
                    "untrusted",
                    ["/bin/true"],
                    detach=True,
                    quiet=True,
                    execute_fn=lambda *_a, **_kw: 1,
                )
                == 1
            )
        vf_prof_det_fail.cleanup.assert_called_once()

        # 4. Core run_compartment_command returns int status, propagates errors, and keeps detach cleanup rules
        vf_comp_fg = _make_vfiles()
        with (
            patch("bui.core.launch.load_profile", return_value=copy.deepcopy(untrusted_config)),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.setup_virtual_files", return_value=vf_comp_fg),
            patch("bui.core.launch.execute_sandbox", return_value=7),
        ):
            rc_comp = launch.run_compartment_command(
                "demo", ["/bin/true"], bind_cwd=False, quiet=True, base_dir=comp_root
            )
        assert rc_comp == 7
        vf_comp_fg.cleanup.assert_called_once()

        vf_comp_err = _make_vfiles()
        with (
            patch("bui.core.launch.load_profile", return_value=copy.deepcopy(untrusted_config)),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.setup_virtual_files", return_value=vf_comp_err),
            patch(
                "bui.core.launch.execute_sandbox",
                side_effect=FilteringRequirementError("iptables missing"),
            ),
            pytest.raises(FilteringRequirementError, match="iptables missing"),
        ):
            launch.run_compartment_command(
                "demo", ["/bin/true"], bind_cwd=False, quiet=True, base_dir=comp_root
            )
        assert capsys.readouterr().err == ""
        vf_comp_err.cleanup.assert_called_once()

        vf_comp_det_ok = _make_vfiles()
        with (
            patch("bui.core.launch.load_profile", return_value=copy.deepcopy(untrusted_config)),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.setup_virtual_files", return_value=vf_comp_det_ok),
            patch("bui.core.launch.execute_sandbox", return_value=0),
        ):
            assert (
                launch.run_compartment_command(
                    "demo",
                    ["/bin/true"],
                    bind_cwd=False,
                    detach=True,
                    quiet=True,
                    base_dir=comp_root,
                )
                == 0
            )
        vf_comp_det_ok.cleanup.assert_not_called()

        vf_comp_det_fail = _make_vfiles()
        with (
            patch("bui.core.launch.load_profile", return_value=copy.deepcopy(untrusted_config)),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.setup_virtual_files", return_value=vf_comp_det_fail),
            patch("bui.core.launch.execute_sandbox", return_value=1),
        ):
            assert (
                launch.run_compartment_command(
                    "demo",
                    ["/bin/true"],
                    bind_cwd=False,
                    detach=True,
                    quiet=True,
                    base_dir=comp_root,
                )
                == 1
            )
        vf_comp_det_fail.cleanup.assert_called_once()

        # Missing pasta raises PastaRequirementError without exiting or printing
        with (
            patch("bui.core.launch.load_profile", return_value=copy.deepcopy(untrusted_config)),
            patch("bui.core.launch.validate_network_filter", return_value=False),
            pytest.raises(PastaRequirementError, match="pasta"),
        ):
            launch.run_compartment_command(
                "demo", ["/bin/true"], bind_cwd=False, quiet=True, base_dir=comp_root
            )
        assert capsys.readouterr().err == ""

        # 5. CLI boundaries (`bui`, `bui-launch`, and `bui shell`) convert return codes & errors to process exits
        # 5a. `bui --policy ...`
        with (
            patch.object(sys, "argv", ["bui", "--policy", "untrusted", "--", "/bin/true"]),
            patch.object(cli, "maybe_run_first_run_setup", return_value=True),
            patch("bui.core.desktop.ensure_manager_desktop_entry"),
            patch("bui.core.update_check.maybe_check_and_notify", return_value=None),
            patch.object(cli, "run_profile_command", return_value=7),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()
        assert exc.value.code == 7

        with (
            patch.object(sys, "argv", ["bui", "--policy", "untrusted", "--", "/bin/true"]),
            patch.object(cli, "maybe_run_first_run_setup", return_value=True),
            patch("bui.core.desktop.ensure_manager_desktop_entry"),
            patch("bui.core.update_check.maybe_check_and_notify", return_value=None),
            patch.object(
                cli,
                "run_profile_command",
                side_effect=FilteringRequirementError("iptables missing"),
            ),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()
        assert exc.value.code == 1
        assert "iptables missing" in capsys.readouterr().err

        # 5b. `bui --compartment ...`
        with (
            patch.object(sys, "argv", ["bui", "--compartment", "demo", "--", "/bin/true"]),
            patch.object(cli, "maybe_run_first_run_setup", return_value=True),
            patch("bui.core.desktop.ensure_manager_desktop_entry"),
            patch("bui.core.update_check.maybe_check_and_notify", return_value=None),
            patch.object(cli, "run_compartment_command", return_value=7),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()
        assert exc.value.code == 7

        with (
            patch.object(sys, "argv", ["bui", "--compartment", "demo", "--", "/bin/true"]),
            patch.object(cli, "maybe_run_first_run_setup", return_value=True),
            patch("bui.core.desktop.ensure_manager_desktop_entry"),
            patch("bui.core.update_check.maybe_check_and_notify", return_value=None),
            patch.object(
                cli,
                "run_compartment_command",
                side_effect=FilteringRequirementError("iptables missing"),
            ),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()
        assert exc.value.code == 1
        assert "iptables missing" in capsys.readouterr().err

        # 5c. `bui-launch` (compartment and profile)
        with (
            patch("bui.core.launch.run_compartment_command", return_value=7),
            pytest.raises(SystemExit) as exc,
        ):
            launch_cli.main(["demo", "--", "/bin/true"])
        assert exc.value.code == 7

        with (
            patch(
                "bui.core.launch.run_profile_command",
                side_effect=FilteringRequirementError("ip6tables missing"),
            ),
            pytest.raises(SystemExit) as exc,
        ):
            launch_cli.main(["--policy", "untrusted", "--", "/bin/true"])
        assert exc.value.code == 1
        assert "ip6tables missing" in capsys.readouterr().err

        # 5d. `bui shell` route preserves exit codes and formats core launch errors
        with (
            patch.object(cli, "run_compartment_command", return_value=7),
            pytest.raises(SystemExit) as exc,
        ):
            handle_shell_command(["demo"], ["/bin/true"], base_dir=comp_root)
        assert exc.value.code == 7

        with (
            patch.object(
                cli,
                "run_compartment_command",
                side_effect=FilteringRequirementError("iptables missing"),
            ),
            pytest.raises(SystemExit) as exc,
        ):
            handle_shell_command(["demo"], ["/bin/true"], base_dir=comp_root)
        assert exc.value.code == 1
        assert "iptables missing" in capsys.readouterr().err

        # Verify zero sys.exit() calls remain in src/bui/core/launch.py
        import ast

        tree = ast.parse(Path(launch.__file__).read_text(encoding="utf-8"))
        exit_calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "exit"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "sys"
        ]
        assert exit_calls == []


class TestEphemeralLaunchOverridesAndBuiLaunchCwd:
    """Regressions (#293): shared LaunchOverrides/execute_ephemeral_config and bui-launch CWD & validation."""

    def test_execute_ephemeral_config_carries_process_options_and_vfiles_cleanup(self, tmp_path):
        """execute_ephemeral_config honors detach/use_pty/quiet/compact_header and cleans vfiles properly."""
        from bui.core.launch import LaunchOverrides, apply_ephemeral_launch_overrides, execute_ephemeral_config

        ro_dir = tmp_path / "ro-dir"
        rw_dir = tmp_path / "rw-dir"
        cwd_dir = tmp_path / "cwd-dir"
        for d in (ro_dir, rw_dir, cwd_dir):
            d.mkdir()

        cfg = SandboxConfig(command=["/bin/true"])
        overrides = LaunchOverrides(
            bind_cwd=True,
            bind_paths=(ro_dir, ro_dir),  # duplicate RO bind deduplicated
            bind_rw_paths=(rw_dir,),
            bind_env=("FOO=bar", "EMPTY="),
            detach=False,
            use_pty=False,
            quiet=True,
            compact_header=True,
        )
        apply_ephemeral_launch_overrides(cfg, overrides, cwd=cwd_dir)

        ro_matches = [bd for bd in cfg.bound_dirs if bd.path.resolve() == ro_dir.resolve() and bd.readonly]
        assert len(ro_matches) == 1
        assert any(bd.path.resolve() == rw_dir.resolve() and not bd.readonly for bd in cfg.bound_dirs)
        assert any(bd.path.resolve() == cwd_dir.resolve() and not bd.readonly for bd in cfg.bound_dirs)
        assert cfg.process.bind_cwd is True
        assert cfg.environment.custom_env_vars["FOO"] == "bar"
        assert cfg.environment.custom_env_vars["EMPTY"] == ""
        assert "FOO" not in cfg.environment.keep_env_vars

        # Foreground execution forwards options and cleans up vfiles
        vf_fg = MagicMock()
        vf_fg.get_file_map.return_value = {}
        seen_kwargs: list[dict] = []
        rc = execute_ephemeral_config(
            cfg,
            detach=False,
            use_pty=False,
            quiet=True,
            compact_header=True,
            execute_fn=lambda *_a, **kw: seen_kwargs.append(kw) or 9,
            validate_net_fn=lambda _c: True,
            setup_vfiles_fn=lambda _c: vf_fg,
        )
        assert rc == 9
        assert seen_kwargs[0]["use_pty"] is False
        assert seen_kwargs[0]["quiet"] is True
        assert seen_kwargs[0]["compact_header"] is True
        vf_fg.cleanup.assert_called_once()

        # Detached success skips cleanup; detached failure cleans up
        vf_det_ok = MagicMock()
        vf_det_ok.get_file_map.return_value = {}
        rc_ok = execute_ephemeral_config(
            cfg,
            detach=True,
            execute_fn=lambda *_a, **_kw: 0,
            validate_net_fn=lambda _c: True,
            setup_vfiles_fn=lambda _c: vf_det_ok,
        )
        assert rc_ok == 0
        vf_det_ok.cleanup.assert_not_called()

        vf_det_fail = MagicMock()
        vf_det_fail.get_file_map.return_value = {}
        rc_fail = execute_ephemeral_config(
            cfg,
            detach=True,
            execute_fn=lambda *_a, **_kw: 127,
            validate_net_fn=lambda _c: True,
            setup_vfiles_fn=lambda _c: vf_det_fail,
        )
        assert rc_fail == 127
        vf_det_fail.cleanup.assert_called_once()

    def test_bui_launch_cwd_modes_for_compartments_and_policies(self, tmp_path, monkeypatch):
        """Regression (#293): bui-launch covers automatic, --bind-cwd, and --no-bind-cwd for compartments and policies."""
        from bui.cli import launch_cli
        from bui.core.default_profiles import ensure_profiles_initialized
        from bui.core.profiles import Profile

        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        comp_root = tmp_path / "compartments"
        create_compartment("coder", policy="ai-cli", base_dir=comp_root)
        create_compartment("strict", policy="untrusted", base_dir=comp_root)

        proj = tmp_path / "project"
        proj.mkdir()
        monkeypatch.chdir(proj)

        def _fake_load_profile(name, cmd):
            cfg, _ = Profile(profiles_dir / f"{name}.json").load(cmd)
            return cfg

        # 1. Compartment automatic / --bind-cwd / --no-bind-cwd via launch_cli.main
        comp_cases = [
            (["coder", "--", "/bin/true"], True),  # ai-cli automatic binds safe project CWD
            (["coder", "--no-bind-cwd", "--", "/bin/true"], False),  # explicit disable overrides ai-cli
            (["strict", "--", "/bin/true"], False),  # untrusted automatic keeps CWD unbound
            (["strict", "--bind-cwd", "--", "/bin/true"], True),  # explicit enable overrides untrusted
        ]
        for argv, expect_bound in comp_cases:
            captured: list[SandboxConfig] = []
            with (
                patch("bui.core.launch.load_profile", side_effect=_fake_load_profile),
                patch("bui.core.launch.validate_network_filter", return_value=True),
                patch("bui.core.launch.execute_sandbox", side_effect=lambda *a, **kw: captured.append(a[0]) or 0),
                patch("bui.core.compartments.model.BUI_COMPARTMENTS_DIR", comp_root),
                pytest.raises(SystemExit) as exc,
            ):
                launch_cli.main(argv)
            assert exc.value.code == 0
            has_cwd_rw = any(bd.path.resolve() == proj.resolve() and not bd.readonly for bd in captured[0].bound_dirs)
            assert has_cwd_rw is expect_bound, f"Unexpected CWD bind for {argv}"

        # 2. Policy route: default unbound, --bind-cwd binds RW, --no-bind-cwd stays unbound & sets bind_cwd=False
        pol_cases = [
            (["--policy", "ai-cli", "--", "/bin/true"], False, None),
            (["--policy", "ai-cli", "--bind-cwd", "--", "/bin/true"], True, True),
            (["--policy", "ai-cli", "--no-bind-cwd", "--", "/bin/true"], False, False),
        ]
        for argv, expect_bound, expect_flag in pol_cases:
            captured_pol: list[SandboxConfig] = []
            with (
                patch("bui.core.launch.load_profile", side_effect=_fake_load_profile),
                patch("bui.core.launch.validate_network_filter", return_value=True),
                patch("bui.core.launch.execute_sandbox", side_effect=lambda *a, **kw: captured_pol.append(a[0]) or 0),
                pytest.raises(SystemExit) as exc,
            ):
                launch_cli.main(argv)
            assert exc.value.code == 0
            cfg = captured_pol[0]
            has_cwd_rw = any(bd.path.resolve() == proj.resolve() and not bd.readonly for bd in cfg.bound_dirs)
            assert has_cwd_rw is expect_bound, f"Unexpected policy CWD bind for {argv}"
            if expect_flag is not None:
                assert cfg.process.bind_cwd is expect_flag

    @pytest.mark.parametrize(
        "argv",
        [
            ["--no-secrets", "--", "/bin/true"],
            ["--secret", "API_KEY", "--", "/bin/true"],
            ["--policy", "untrusted", "--no-secrets", "--", "/bin/true"],
            ["--policy", "untrusted", "--secret", "API_KEY", "--", "/bin/true"],
            ["dev", "--no-secrets", "--secret", "API_KEY", "--", "/bin/true"],
            ["dev", "--bind-cwd", "--no-bind-cwd", "--", "/bin/true"],
            ["--policy", "untrusted", "--bind-cwd", "--no-bind-cwd", "--", "/bin/true"],
            ["dev", "--compact-header", "--verbose-header", "--", "/bin/true"],
            ["dev", "--bind-env", "MISSING_EQUALS", "--", "/bin/true"],
            ["comp1", "--compartment", "comp2", "--", "/bin/true"],
        ],
    )
    def test_bui_launch_rejects_unsupported_combinations_before_execution(self, capsys, argv):
        """Regression (#293): bui-launch rejects invalid flag combinations with exit 2 before calling core runners."""
        from bui.cli import launch_cli

        with (
            patch("bui.core.launch.run_compartment_command", side_effect=AssertionError("must not run compartment")),
            patch("bui.core.launch.run_profile_command", side_effect=AssertionError("must not run profile")),
            pytest.raises(SystemExit) as exc,
        ):
            launch_cli.main(argv)

        assert exc.value.code == 2
        assert capsys.readouterr().err.strip()


class TestManagerLaunchFallbackCliEntrypoint:
    """Regressions (#302): Manager fallback uses `-I -m bui.cli.launch_cli` and handles malformed secrets cleanly."""

    def test_manager_fallback_uses_isolated_launch_cli_module_when_missing_from_path(self):
        from bui.manager import models

        with (
            patch("bui.core.desktop.shims.resolve_trusted_bui_bin", return_value=None),
            patch("bui.manager.models.shutil.which", return_value=None),
            patch("bui.manager.models.subprocess.run") as mock_run,
        ):
            mock_run.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
            ok, _msg = models.spawn_compartment_launcher(
                "demo",
                ["/bin/true"],
                detach=True,
                bind_cwd=False,
                secret_names=["API_KEY"],
            )

        assert ok is True
        called_cmd = mock_run.call_args.args[0]
        assert called_cmd[:4] == [sys.executable, "-I", "-m", "bui.cli.launch_cli"]
        assert "demo" in called_cmd
        assert "--secret" in called_cmd and "API_KEY" in called_cmd

    @pytest.mark.parametrize("use_installed_bin", [True, False])
    @pytest.mark.parametrize("delivery_case", ["explicit", "withheld"])
    def test_malformed_secrets_env_fails_cleanly_via_installed_cli_and_manager_fallback(
        self, tmp_path, monkeypatch, use_installed_bin, delivery_case
    ):
        """Regression (#302): malformed secrets.env surfaces clean typed CLI error (no traceback)
        for both installed `bui-launch` and Manager `-I -m bui.cli.launch_cli` fallback under
        explicit (`--secret`) and withheld (`secrets_delivery=explicit`) delivery."""
        from bui.core.compartments.secrets import get_secrets_path
        from bui.core.default_profiles import ensure_profiles_initialized
        from bui.manager import models

        home = tmp_path / "home"
        home.mkdir()
        cfg_home = home / ".config"
        state_home = home / ".local" / "state"
        data_home = home / ".local" / "share"
        cache_home = home / ".cache"
        runtime_dir = tmp_path / "runtime"
        runtime_dir.mkdir(mode=0o700)

        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg_home))
        monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
        monkeypatch.setenv("XDG_DATA_HOME", str(data_home))
        monkeypatch.setenv("XDG_CACHE_HOME", str(cache_home))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime_dir))

        policies_dir = cfg_home / "bui" / "policies"
        ensure_profiles_initialized(policies_dir)
        comp_root = state_home / "bui" / "compartments"
        # `untrusted` starter policy uses secrets_delivery = "explicit"
        create_compartment("badsec", policy="untrusted", base_dir=comp_root)

        secrets_file = get_secrets_path("badsec", base_dir=comp_root)
        secrets_file.write_text("API_KEY='unterminated\n", encoding="utf-8")
        secrets_file.chmod(0o600)

        bui_launch_bin = Path(sys.executable).parent / "bui-launch"
        which_value = str(bui_launch_bin) if (use_installed_bin and bui_launch_bin.is_file()) else None

        secret_names = ["API_KEY"] if delivery_case == "explicit" else None
        with patch("bui.manager.models.shutil.which", return_value=which_value):
            ok, msg = models.spawn_compartment_launcher(
                "badsec",
                ["/bin/true"],
                detach=True,
                bind_cwd=False,
                secret_names=secret_names,
            )

        assert ok is False
        assert "Launch failed:" in msg
        assert "Corrupted secrets file" in msg
        assert "Traceback" not in msg

    def test_run_compartment_command_surfaces_warnings_and_refuses_protected_binds(
        self, tmp_path, untrusted_config, monkeypatch, capsys
    ):
        """Regression (#321): run_compartment_command prints validation warnings to stderr and refuses /tmp & bui state binds."""
        import copy

        from bui.core import launch
        from bui.core.profiles import ProfileValidationError

        fake_home = tmp_path / "home"
        fake_home.mkdir()
        state_home = fake_home / ".local" / "state"
        cfg_home = fake_home / ".config"
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg_home))

        comp_root = tmp_path / "compartments"
        create_compartment("wcomp", policy="untrusted", base_dir=comp_root)

        # 1. Explicit protected binds (/tmp, ~/.local/state/bui) fail closed before execution
        for forbidden in (Path("/tmp"), state_home / "bui", cfg_home / "bui"):
            with (
                patch("bui.core.launch.load_profile", return_value=copy.deepcopy(untrusted_config)),
                patch("bui.core.launch.execute_sandbox") as mock_exec,
            ):
                with pytest.raises(ProfileValidationError, match="Blocked:"):
                    launch.run_compartment_command(
                        "wcomp",
                        ["/bin/true"],
                        bind_cwd=False,
                        bind_paths=[forbidden],
                        base_dir=comp_root,
                    )
                mock_exec.assert_not_called()

        # 2. Explicit $HOME bind succeeds with a visible warning printed to stderr (not discarded)
        vf = MagicMock()
        vf.get_file_map.return_value = {}
        with (
            patch("bui.core.launch.load_profile", return_value=copy.deepcopy(untrusted_config)),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.setup_virtual_files", return_value=vf),
            patch("bui.core.launch.execute_sandbox", return_value=0),
        ):
            rc = launch.run_compartment_command(
                "wcomp",
                ["/bin/true"],
                bind_cwd=False,
                bind_paths=[fake_home],
                base_dir=comp_root,
                quiet=False,
            )
        assert rc == 0
        err = capsys.readouterr().err
        assert "Warning:" in err
        assert "entire host home directory" in err

    def test_run_profile_command_revalidates_cli_bind_overrides_308(
        self, tmp_path, monkeypatch
    ):
        """Regression (#308 / H-04): run_profile_command() must re-run validate_config()
        after applying CLI --bind, --bind-rw, and --bind-cwd overrides."""
        import copy
        from bui.core.profiles import ProfileValidationError

        fake_home = tmp_path / "home308"
        rt_dir = tmp_path / "rt308"
        state_home = fake_home / ".local" / "state"
        for d in (state_home, rt_dir):
            d.mkdir(parents=True, mode=0o700)
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))

        base_cfg = SandboxConfig(command=["/bin/true"])
        mock_exec = MagicMock(return_value=0)

        with patch("bui.core.launch.load_profile", return_value=copy.deepcopy(base_cfg)):
            with pytest.raises(ProfileValidationError, match="Blocked:"):
                launch.run_profile_command(
                    "untrusted",
                    ["/bin/true"],
                    bind_paths=[rt_dir],
                    execute_fn=mock_exec,
                )
        mock_exec.assert_not_called()

        with patch("bui.core.launch.load_profile", return_value=copy.deepcopy(base_cfg)):
            with pytest.raises(ProfileValidationError, match="Blocked:"):
                launch.run_profile_command(
                    "untrusted",
                    ["/bin/true"],
                    bind_rw_paths=[Path("/tmp")],
                    execute_fn=mock_exec,
                )
        mock_exec.assert_not_called()

        monkeypatch.chdir(state_home)
        with patch("bui.core.launch.load_profile", return_value=copy.deepcopy(base_cfg)):
            with pytest.raises(ProfileValidationError, match="Blocked:"):
                launch.run_profile_command(
                    "untrusted",
                    ["/bin/true"],
                    bind_cwd=True,
                    execute_fn=mock_exec,
                )
        mock_exec.assert_not_called()

    def test_bind_env_never_leaks_real_host_secret_into_bwrap_argv_or_keep_env_356(
        self, monkeypatch
    ):
        """Regression (#356 / F-20): --bind-env OPENAI_API_KEY=dummy must NEVER emit real host env value."""
        from bui.core.bwrap import BubblewrapSerializer
        from bui.core.launch import LaunchOverrides, apply_ephemeral_launch_overrides

        monkeypatch.setenv("OPENAI_API_KEY", "sk-real-secret-must-not-leak")
        cfg = SandboxConfig(command=["/bin/true"])
        cfg.environment.clear_env = True
        cfg.environment.keep_env_vars = {"TERM"}

        apply_ephemeral_launch_overrides(
            cfg,
            LaunchOverrides(bind_env=("OPENAI_API_KEY=dummy",)),
        )
        assert "OPENAI_API_KEY" not in cfg.environment.keep_env_vars
        assert cfg.environment.custom_env_vars["OPENAI_API_KEY"] == "dummy"

        cmd = BubblewrapSerializer(cfg).serialize()
        assert "sk-real-secret-must-not-leak" not in cmd
        triples = list(zip(cmd, cmd[1:], cmd[2:]))
        assert ("--setenv", "OPENAI_API_KEY", "dummy") in triples
