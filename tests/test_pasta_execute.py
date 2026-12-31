"""Tests for pasta execution functions in net/pasta_exec.py and related modules."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, call, patch

import pytest

from bui.core.model.network_filter import (
    AuditConfig,
    FilterMode,
    HostnameFilter,
    IPFilter,
    NetworkFilter,
    NetworkMode,
    PortForwarding,
)
from bui.core.model.sandbox_config import SandboxConfig
from bui.core.net.filtering import validate_filtering_requirements
from bui.core.net.pasta_args import prepare_bwrap_command


class TestGetDescendants:
    """Tests for _get_descendants helper."""

    def test_returns_empty_for_nonexistent_pid(self):
        """Returns empty list for a PID that doesn't exist."""
        from bui.core.process_runner import _get_descendants

        result = _get_descendants(99999999)
        assert result == []

    def test_handles_permission_errors(self):
        """Handles processes we can't read gracefully."""
        from bui.core.process_runner import _get_descendants

        # PID 1 (init) may not be readable depending on system config
        result = _get_descendants(1)
        assert isinstance(result, list)

    def test_returns_children_in_reverse_order(self):
        """Returns deepest descendants first for safe termination."""
        from bui.core.process_runner import _get_descendants

        # Test with current process - should return empty since we have no children
        result = _get_descendants(os.getpid())
        assert isinstance(result, list)

    @patch("pathlib.Path.exists")
    @patch("pathlib.Path.read_text")
    def test_parses_children_file_correctly(self, mock_read, mock_exists):
        """Correctly parses space-separated PIDs from /proc children file."""
        from bui.core.process_runner import _get_descendants

        # First call for the root pid returns children, subsequent calls return empty
        call_count = [0]

        def exists_side_effect():
            return True

        def read_side_effect():
            call_count[0] += 1
            if call_count[0] == 1:
                return "100 101"
            return ""

        mock_exists.side_effect = exists_side_effect
        mock_read.side_effect = read_side_effect

        result = _get_descendants(50)
        # Should contain 100 and 101 in reverse order (deepest first)
        assert 100 in result
        assert 101 in result

    @patch("pathlib.Path.exists")
    @patch("pathlib.Path.read_text")
    def test_handles_empty_children_file(self, mock_read, mock_exists):
        """Handles empty children file (process with no children)."""
        from bui.core.process_runner import _get_descendants

        mock_exists.return_value = True
        mock_read.return_value = ""

        result = _get_descendants(50)
        assert result == []

    @patch("pathlib.Path.exists")
    def test_handles_missing_children_file(self, mock_exists):
        """Handles missing children file (process exited)."""
        from bui.core.process_runner import _get_descendants

        mock_exists.return_value = False

        result = _get_descendants(50)
        assert result == []


class TestCheckPortAvailability:
    """Tests for _check_port_availability pre-flight check."""

    def test_passes_when_ports_are_free(self, capsys):
        """Returns empty busy set and prints no warning when ports are available."""
        from bui.core.net.pasta_exec import _check_port_availability

        nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            port_forwarding=PortForwarding(expose_ports=[19876], host_ports=[19877]),
        )
        busy = _check_port_availability(nf)
        assert busy == set()
        assert capsys.readouterr().err == ""

    def test_warns_without_exiting_when_expose_port_in_use(self, capsys):
        """Does NOT exit when an expose port is busy; warns and returns busy specs."""
        import socket

        from bui.core.net.pasta_exec import _check_port_availability
        from bui.core.net.utils import ExposePortSpec

        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        port = blocker.getsockname()[1]
        try:
            nf = NetworkFilter(
                mode=NetworkMode.FILTER,
                port_forwarding=PortForwarding(expose_ports=[port]),
            )
            busy = _check_port_availability(nf, auto_expose=True)
            assert busy == {ExposePortSpec(sandbox_port=port, host_port=port, bind_addr="127.0.0.1")}
            err = capsys.readouterr().err
            assert f"127.0.0.1:{port}" in err
            assert "automatically" in err

            # quiet=True suppresses stderr warning while still reporting busy specs
            busy_quiet = _check_port_availability(nf, auto_expose=False, quiet=True)
            assert busy_quiet == busy
            assert capsys.readouterr().err == ""
        finally:
            blocker.close()

    def test_execute_with_pasta_succeeds_when_expose_port_busy(self, tmp_path):
        """Launching with a busy persisted expose_port must not crash and passes ,auto to pasta."""
        import socket

        from bui.core.net.pasta_exec import execute_with_pasta

        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        port = blocker.getsockname()[1]

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "filter"
        cfg.network.bind_resolv_conf = False
        cfg.network.expose_ports = [port]

        try:
            with patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)), \
                 patch("bui.core.net.pasta_exec.create_launch_plan", return_value=tmp_path / "launch.json"), \
                 patch("bui.core.net.pasta_exec.pasta_supports_scoped_auto", return_value=True), \
                 patch("bui.core.net.pasta_exec._run_without_pty", return_value=0) as mock_run:
                rc = execute_with_pasta(
                    cfg,
                    None,
                    lambda c, f: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"],
                    use_pty=False,
                    quiet=True,
                )
            assert rc == 0
            launched_cmd = mock_run.call_args[0][0]
            assert f"127.0.0.1/{port},auto" in launched_cmd
        finally:
            blocker.close()

    def test_ignores_host_ports(self):
        """host_ports (-T) are NOT checked — they forward existing host services."""
        import socket

        from bui.core.net.pasta_exec import _check_port_availability

        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("", 0))
        blocker.listen(1)
        port = blocker.getsockname()[1]
        try:
            nf = NetworkFilter(
                mode=NetworkMode.FILTER,
                port_forwarding=PortForwarding(host_ports=[port]),
            )
            assert _check_port_availability(nf) == set()
        finally:
            blocker.close()

    def test_no_check_when_no_ports(self):
        """No error when no port forwarding is configured."""
        from bui.core.net.pasta_exec import _check_port_availability

        nf = NetworkFilter(mode=NetworkMode.FILTER)
        assert _check_port_availability(nf) == set()


class TestValidateFilteringRequirements:
    """Tests for validate_filtering_requirements function."""

    @patch("bui.core.net.iptables.find_iptables")
    def test_raises_when_iptables_missing(self, mock_find_iptables):
        """Raises FilteringRequirementError (never SystemExit) when iptables not found (#273)."""
        from bui.core.net.filtering import FilteringRequirementError

        mock_find_iptables.return_value = (None, None, False)
        nf = NetworkFilter(mode=NetworkMode.FILTER)

        with pytest.raises(FilteringRequirementError, match="iptables not found"):
            validate_filtering_requirements(nf)

    @patch("bui.core.net.iptables.find_iptables")
    def test_raises_when_ip6tables_missing_but_needed(self, mock_find_iptables):
        """Raises FilteringRequirementError when IPv6 filtering needed but no ip6tables (#273)."""
        from bui.core.net.filtering import FilteringRequirementError

        mock_find_iptables.return_value = ("/usr/bin/iptables", None, False)

        # Hostname filter enables IPv6 filtering
        nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            hostname_filter=HostnameFilter(
                mode=FilterMode.WHITELIST, hosts=["example.com"]
            ),
        )

        with pytest.raises(FilteringRequirementError, match="ip6tables not found"):
            validate_filtering_requirements(nf)

    @patch("bui.core.net.iptables.find_iptables")
    def test_returns_paths_when_all_available(self, mock_find_iptables):
        """Returns (iptables, ip6tables, is_multicall) when all available."""
        mock_find_iptables.return_value = (
            "/usr/bin/iptables",
            "/usr/bin/ip6tables",
            False,
        )

        nf = NetworkFilter(mode=NetworkMode.FILTER)
        result = validate_filtering_requirements(nf)

        assert result[0] == "/usr/bin/iptables"
        assert result[1] == "/usr/bin/ip6tables"
        assert result[2] is False

    @patch("bui.core.net.iptables.find_iptables")
    def test_requires_ip6tables_for_ipv4_only_and_empty_ip_whitelist(self, mock_find_iptables):
        """Regression (#120 / #170 / #273): IPv4-only and empty IP whitelists fail closed when ip6tables is missing."""
        from bui.core.net.filtering import FilteringRequirementError

        mock_find_iptables.return_value = ("/usr/bin/iptables", None, False)

        for cidrs in (["10.0.0.0/8"], []):
            nf = NetworkFilter(
                mode=NetworkMode.FILTER,
                ip_filter=IPFilter(mode=FilterMode.WHITELIST, cidrs=cidrs),
            )
            with pytest.raises(FilteringRequirementError, match="ip6tables not found"):
                validate_filtering_requirements(nf)

    @patch("bui.core.net.iptables.find_iptables")
    def test_allows_missing_ip6tables_for_ipv4_only_blacklist_and_disables_ipv6_in_pasta(self, mock_find_iptables):
        """IPv4-only blacklist permits missing ip6tables and pasta passes --ipv4-only (#170)."""
        from bui.core.net.pasta_args import generate_pasta_args

        mock_find_iptables.return_value = ("/usr/bin/iptables", None, False)

        nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            ip_filter=IPFilter(mode=FilterMode.BLACKLIST, cidrs=["10.0.0.0/8"]),
        )
        result = validate_filtering_requirements(nf)
        assert result[0] == "/usr/bin/iptables"
        assert result[1] is None

        pasta_args = generate_pasta_args(nf, ipv4_only=True)
        assert "--ipv4-only" in pasta_args


class TestPrepareBwrapCommand:
    """Tests for prepare_bwrap_command function."""

    def test_removes_unshare_net(self):
        """Removes --unshare-net from command."""
        cmd = ["bwrap", "--unshare-net", "--ro-bind", "/usr", "/usr", "--", "bash"]
        result = prepare_bwrap_command(cmd, "/tmp/test")
        assert "--unshare-net" not in result

    def test_does_not_bind_tmp_dir_and_mounts_only_resolv_conf(self, tmp_path):
        """Never bind-mounts tmp_dir RW into bwrap; mounts only resolv.conf RO when present."""
        cmd = ["bwrap", "--ro-bind", "/usr", "/usr", "--", "bash"]
        result_no_resolv = prepare_bwrap_command(cmd, str(tmp_path))
        assert "--bind" not in result_no_resolv
        assert str(tmp_path) not in result_no_resolv

        resolv = tmp_path / "resolv.conf"
        resolv.write_text("nameserver 127.0.0.1\n")
        result_with_resolv = prepare_bwrap_command(cmd, str(tmp_path))
        assert "--bind" not in result_with_resolv
        assert str(tmp_path) not in result_with_resolv
        idx = result_with_resolv.index(str(resolv))
        assert result_with_resolv[idx - 1 : idx + 2] == ["--ro-bind", str(resolv), "/etc/resolv.conf"]

    def test_enforces_unshare_user_and_cap_drop_all(self):
        """Regression (#163): pasta mode always enforces --unshare-user and --cap-drop ALL."""
        cmd = ["bwrap", "--unshare-net", "--ro-bind", "/usr", "/usr", "--", "bash"]
        result = prepare_bwrap_command(cmd, "/tmp/test")
        sep = result.index("--")
        opts = result[:sep]
        assert "--unshare-user" in opts
        assert "--uid" in opts and "--gid" in opts
        cap_pairs = [(opts[i], opts[i + 1]) for i in range(len(opts) - 1) if opts[i] == "--cap-drop"]
        assert ("--cap-drop", "ALL") in cap_pairs

    def test_keeps_unshare_user(self):
        """Keeps --unshare-user in command (needed for --disable-userns)."""
        cmd = ["bwrap", "--unshare-user", "--unshare-net", "--ro-bind", "/usr", "/usr", "--", "bash"]
        result = prepare_bwrap_command(cmd, "/tmp/test")
        assert "--unshare-user" in result

    def test_keeps_disable_userns(self):
        """Keeps --disable-userns in command."""
        cmd = ["bwrap", "--unshare-user", "--disable-userns", "--ro-bind", "/usr", "/usr", "--", "bash"]
        result = prepare_bwrap_command(cmd, "/tmp/test")
        assert "--disable-userns" in result

    def test_preserves_other_arguments(self):
        """Preserves other bwrap arguments."""
        cmd = [
            "bwrap",
            "--unshare-net",
            "--ro-bind",
            "/usr",
            "/usr",
            "--bind",
            "/home",
            "/home",
            "--proc",
            "/proc",
            "--",
            "bash",
            "-c",
            "echo hello",
        ]
        result = prepare_bwrap_command(cmd, "/tmp/test")
        assert "--ro-bind" in result
        assert "--proc" in result
        assert "bash" in result
        assert "-c" in result
        assert "echo hello" in result

    def test_arity_aware_scanning_blocks_setenv_flag_spoofing_and_framing_corruption_307(self, tmp_path):
        """Regression (#307 / H-06): option values equal to bwrap flags or '--' cannot spoof
        --unshare-user / --cap-drop ALL or corrupt argv framing when stripping --unshare-net."""
        from bui.core.compartments.secrets import SANDBOX_SECRETS_PATH
        from bui.core.net.filtering import _validate_bwrap_isolation, prepare_pasta_bwrap_fds
        from bui.core.primitives.bwrap_argv import parse_bwrap_argv
        from bui.core.process_runner import prepare_secrets_fd

        # 1. Spoofed --unshare-user & --cap-drop ALL inside --setenv values must NOT satisfy isolation
        spoofed_cmd = [
            "bwrap",
            "--setenv", "FOO", "--unshare-user",
            "--setenv", "--cap-drop", "ALL",
            "--ro-bind", "/usr", "/usr",
            "--",
            "/bin/sh",
        ]
        with pytest.raises(ValueError, match="--unshare-user, --unshare-pid, and --cap-drop ALL"):
            _validate_bwrap_isolation(spoofed_cmd)

        prepared = prepare_bwrap_command(spoofed_cmd, str(tmp_path))
        parsed = parse_bwrap_argv(prepared)
        assert parsed.has_flag("--unshare-user")
        assert parsed.has_flag("--unshare-pid")
        assert parsed.has_option("--uid", "1000")
        assert parsed.has_option("--gid", "1000")
        assert parsed.has_option("--cap-drop", "ALL")
        # Both --setenv values remain intact (never stripped or corrupted)
        assert parsed.has_option("--setenv", "FOO", "--unshare-user")
        assert parsed.has_option("--setenv", "--cap-drop", "ALL")
        _validate_bwrap_isolation(prepared)

        # 2. --setenv FOO --unshare-net must NOT be stripped (would swallow next flag!),
        #    while a real --unshare-net flag IS stripped, even after --setenv BAR --
        unshare_val_cmd = [
            "bwrap",
            "--setenv", "FOO", "--unshare-net",
            "--setenv", "BAR", "--",
            "--unshare-net",
            "--ro-bind", "/usr", "/usr",
            "--",
            "/bin/sh",
            "--unshare-net",
        ]
        prepared2 = prepare_bwrap_command(unshare_val_cmd, str(tmp_path))
        parsed2 = parse_bwrap_argv(prepared2)
        assert not parsed2.has_flag("--unshare-net")
        assert parsed2.has_option("--setenv", "FOO", "--unshare-net")
        assert parsed2.has_option("--setenv", "BAR", "--")
        assert parsed2.has_option("--ro-bind", "/usr", "/usr")
        assert parsed2.tail == ("--", "/bin/sh", "--unshare-net")

        # 3. Unknown or truncated bwrap options, --args, and --not-a-security-boundary fail closed
        with pytest.raises(ValueError, match="Unknown bwrap option"):
            parse_bwrap_argv(["bwrap", "--bogus-flag", "--unshare-user", "--", "/bin/sh"])
        with pytest.raises(ValueError, match="Truncated bwrap option"):
            parse_bwrap_argv(["bwrap", "--setenv", "ONLY_ONE"])
        with pytest.raises(ValueError, match="opaque --args"):
            _validate_bwrap_isolation(["bwrap", "--args", "5", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/sh"])
        with pytest.raises(ValueError, match="--not-a-security-boundary"):
            _validate_bwrap_isolation(["bwrap", "--not-a-security-boundary", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/sh"])

        # 4. prepare_pasta_bwrap_fds & prepare_secrets_fd ignore --setenv value "--" and spoofed --ro-bind
        sec_file = tmp_path / "sec.env"
        sec_file.write_text("SECRET=1\n", encoding="utf-8")
        os.chmod(sec_file, 0o600)
        sec_cmd = [
            "bwrap",
            "--setenv", "DASH", "--",
            "--setenv", "--ro-bind", SANDBOX_SECRETS_PATH,
            "--ro-bind", str(sec_file), SANDBOX_SECRETS_PATH,
            "--",
            "/bin/sh",
        ]
        wrapped_fds = prepare_pasta_bwrap_fds(sec_cmd, None)
        parsed_w = parse_bwrap_argv(wrapped_fds.bwrap_cmd)
        assert parsed_w.has_option("--setenv", "DASH", "--")
        assert parsed_w.has_option("--setenv", "--ro-bind", SANDBOX_SECRETS_PATH)
        assert parsed_w.has_option("--file", "9", SANDBOX_SECRETS_PATH)
        assert not parsed_w.has_option("--ro-bind", str(sec_file), SANDBOX_SECRETS_PATH)

        upgraded_direct, direct_fd = prepare_secrets_fd(sec_cmd)
        try:
            assert direct_fd is not None
            parsed_d = parse_bwrap_argv(upgraded_direct)
            assert parsed_d.has_option("--setenv", "DASH", "--")
            assert parsed_d.has_option("--file", str(direct_fd), SANDBOX_SECRETS_PATH)
        finally:
            if direct_fd is not None:
                os.close(direct_fd)


class TestExecuteWithPasta:
    """Integration tests for execute_with_pasta with mocks."""

    @pytest.fixture
    def minimal_config(self):
        """Create minimal SandboxConfig for testing."""
        config = SandboxConfig(command=["echo", "test"])
        config.network.network_mode = "filter"
        config.network.ip_mode = "whitelist"
        config.network.ip_cidrs = ["8.8.8.8"]
        return config

    @pytest.fixture
    def mock_build_command(self):
        """Mock build command function."""

        def build_fn(config, file_map):
            return ["bwrap", "--unshare-net", "--unshare-user", "--ro-bind", "/usr", "/usr", "--"] + config.command

        return build_fn

    @patch("bui.core.net.pasta_exec._run_with_pty")
    @patch("bui.core.commandoutput.print_execution_header")
    @patch("bui.core.net.pasta_exec.validate_filtering_requirements")
    def test_validates_requirements_before_execution(
        self,
        mock_validate,
        mock_print_header,
        mock_run_pty,
        minimal_config,
        mock_build_command,
    ):
        """Calls validation function before proceeding."""
        mock_validate.return_value = (
            "/usr/bin/iptables",
            "/usr/bin/ip6tables",
            False,
        )
        mock_run_pty.return_value = 0

        from bui.core.net.pasta_exec import execute_with_pasta

        execute_with_pasta(minimal_config, None, mock_build_command)

        mock_validate.assert_called_once_with(minimal_config.network_filter)

    @patch("bui.core.net.pasta_exec._run_with_pty")
    @patch("bui.core.commandoutput.print_execution_header")
    @patch("bui.core.net.pasta_exec.validate_filtering_requirements")
    def test_creates_launch_plan_and_cleans_up_on_foreground_exit(
        self,
        mock_validate,
        mock_print_header,
        mock_run_pty,
        minimal_config,
        mock_build_command,
        tmp_path,
    ):
        """Creates launch.json (zero .sh scripts) in helper dir during run and cleans up on exit."""
        mock_validate.return_value = (
            "/usr/bin/iptables",
            "/usr/bin/ip6tables",
            False,
        )
        run_dir = tmp_path / "bui-net-run"
        run_dir.mkdir(mode=0o700)
        saw_plan = []
        saw_shell = []

        def _capture_run(cmd, **kwargs):
            saw_plan.append((run_dir / "launch.json").exists())
            saw_shell.append(list(run_dir.glob("*.sh")))
            return 0

        mock_run_pty.side_effect = _capture_run

        from bui.core.net.pasta_exec import execute_with_pasta

        with patch("tempfile.mkdtemp", return_value=str(run_dir)):
            execute_with_pasta(minimal_config, None, mock_build_command)

        assert saw_plan == [True]
        assert saw_shell == [[]]
        assert not run_dir.exists()

    @patch("bui.core.net.pasta_exec.validate_filtering_requirements")
    def test_handles_hostname_resolution_error(
        self, mock_validate, minimal_config, mock_build_command
    ):
        """Exits cleanly on DNS failure."""
        from bui.core.net.utils import HostnameResolutionError

        mock_validate.return_value = (
            "/usr/bin/iptables",
            "/usr/bin/ip6tables",
            False,
        )

        from bui.core.net.pasta_exec import execute_with_pasta

        # Mock create_launch_plan to raise HostnameResolutionError
        with patch("bui.core.net.pasta_exec.create_launch_plan") as mock_create:
            mock_create.side_effect = HostnameResolutionError(
                "Failed to resolve 'bad.hostname'"
            )

            with pytest.raises(HostnameResolutionError, match="bad.hostname"):
                execute_with_pasta(minimal_config, None, mock_build_command)


class TestExecuteWithAudit:
    """Integration tests for execute_with_audit with mocks."""

    @pytest.fixture
    def audit_config(self):
        """Create SandboxConfig with audit mode."""
        config = SandboxConfig(command=["curl", "example.com"])
        config.network.network_mode = "audit"
        return config

    @pytest.fixture
    def mock_build_command(self):
        """Mock build command function."""

        def build_fn(config, file_map):
            return ["bwrap", "--unshare-net", "--ro-bind", "/usr", "/usr", "--"] + config.command

        return build_fn

    @patch("sys.exit")
    @patch("bui.core.net.audit.print_audit_summary")
    @patch("bui.core.net.audit.parse_pcap")
    @patch("subprocess.run")
    @patch("bui.core.commandoutput.print_audit_header")
    @patch("tempfile.mkdtemp")
    def test_creates_pcap_directory(
        self,
        mock_mkdtemp,
        mock_print_header,
        mock_run,
        mock_parse_pcap,
        mock_print_summary,
        mock_exit,
        audit_config,
        mock_build_command,
        tmp_path,
    ):
        """Creates temp directory for pcap."""
        mock_mkdtemp.return_value = str(tmp_path)
        mock_run.return_value = MagicMock(returncode=0)
        mock_parse_pcap.return_value = MagicMock(dest_ips={})

        from bui.core.net.pasta_exec import execute_with_audit

        execute_with_audit(audit_config, None, mock_build_command)
        mock_mkdtemp.assert_called_once()

    @patch("sys.exit")
    @patch("bui.core.net.audit.print_audit_summary")
    @patch("bui.core.net.audit.parse_pcap")
    @patch("subprocess.run")
    @patch("bui.core.commandoutput.print_audit_header")
    @patch("tempfile.mkdtemp")
    def test_passes_pcap_path_to_pasta(
        self,
        mock_mkdtemp,
        mock_print_header,
        mock_run,
        mock_parse_pcap,
        mock_print_summary,
        mock_exit,
        audit_config,
        mock_build_command,
        tmp_path,
    ):
        """Includes --pcap argument in pasta command."""
        mock_mkdtemp.return_value = str(tmp_path)
        mock_run.return_value = MagicMock(returncode=0)
        mock_parse_pcap.return_value = MagicMock(dest_ips={})

        from bui.core.net.pasta_exec import execute_with_audit

        execute_with_audit(audit_config, None, mock_build_command)

        # Check subprocess.run was called with --pcap
        call_args = mock_run.call_args[0][0]
        assert "--pcap" in call_args

    @patch("sys.exit")
    @patch("bui.core.net.audit.print_audit_summary")
    @patch("bui.core.net.audit.parse_pcap")
    @patch("subprocess.run")
    @patch("bui.core.commandoutput.print_audit_header")
    @patch("tempfile.mkdtemp")
    def test_parses_pcap_after_execution(
        self,
        mock_mkdtemp,
        mock_print_header,
        mock_run,
        mock_parse_pcap,
        mock_print_summary,
        mock_exit,
        audit_config,
        mock_build_command,
        tmp_path,
    ):
        """Calls parse_pcap on pcap file after sandbox exits."""
        mock_mkdtemp.return_value = str(tmp_path)
        mock_run.return_value = MagicMock(returncode=0)
        mock_parse_pcap.return_value = MagicMock(dest_ips={})

        # Create a fake pcap file
        pcap_path = tmp_path / "audit.pcap"
        pcap_path.write_bytes(b"fake pcap")

        from bui.core.net.pasta_exec import execute_with_audit

        execute_with_audit(audit_config, None, mock_build_command)

        mock_parse_pcap.assert_called_once()

    @patch("sys.exit")
    @patch("bui.core.net.audit.print_audit_summary")
    @patch("bui.core.net.audit.parse_pcap")
    @patch("subprocess.run")
    @patch("bui.core.commandoutput.print_audit_header")
    @patch("tempfile.mkdtemp")
    def test_prints_audit_summary(
        self,
        mock_mkdtemp,
        mock_print_header,
        mock_run,
        mock_parse_pcap,
        mock_print_summary,
        mock_exit,
        audit_config,
        mock_build_command,
        tmp_path,
    ):
        """Calls print_audit_summary after parsing."""
        mock_mkdtemp.return_value = str(tmp_path)
        mock_run.return_value = MagicMock(returncode=0)
        mock_result = MagicMock(dest_ips={})
        mock_parse_pcap.return_value = mock_result

        # Create a fake pcap file
        pcap_path = tmp_path / "audit.pcap"
        pcap_path.write_bytes(b"fake pcap")

        from bui.core.net.pasta_exec import execute_with_audit

        execute_with_audit(audit_config, None, mock_build_command)

        mock_print_summary.assert_called_once()

    @patch("sys.exit")
    @patch("subprocess.run")
    @patch("bui.core.commandoutput.print_audit_header")
    @patch("tempfile.mkdtemp")
    def test_handles_keyboard_interrupt(
        self,
        mock_mkdtemp,
        mock_print_header,
        mock_run,
        mock_exit,
        audit_config,
        mock_build_command,
        tmp_path,
    ):
        """Returns exit code 130 on Ctrl+C."""
        mock_mkdtemp.return_value = str(tmp_path)
        mock_run.side_effect = KeyboardInterrupt()

        from bui.core.net.pasta_exec import execute_with_audit

        exit_code = execute_with_audit(audit_config, None, mock_build_command)

        assert exit_code == 130

    @patch("sys.exit")
    @patch("bui.core.net.audit.print_audit_summary")
    @patch("bui.core.net.audit.parse_pcap")
    @patch("subprocess.run")
    @patch("bui.core.commandoutput.print_audit_header")
    def test_temp_directory_has_secure_permissions(
        self,
        mock_print_header,
        mock_run,
        mock_parse_pcap,
        mock_print_summary,
        mock_exit,
        audit_config,
        mock_build_command,
    ):
        """Temp directory is created with 0o700 (not world-writable)."""
        import tempfile

        mock_run.return_value = MagicMock(returncode=0)
        mock_parse_pcap.return_value = MagicMock(dest_ips={})

        from bui.core.net.pasta_exec import execute_with_audit

        # Track the temp directory created
        created_dirs = []
        original_mkdtemp = tempfile.mkdtemp

        def tracking_mkdtemp(*args, **kwargs):
            result = original_mkdtemp(*args, **kwargs)
            created_dirs.append(result)
            return result

        with patch("tempfile.mkdtemp", side_effect=tracking_mkdtemp):
            execute_with_audit(audit_config, None, mock_build_command)

        # Verify at least one temp dir was created
        assert len(created_dirs) >= 1
        tmp_dir = Path(created_dirs[0])

        # Check permissions are 0o700 (owner only), NOT 0o777 (world-writable)
        if tmp_dir.exists():
            mode = tmp_dir.stat().st_mode & 0o777
            assert mode == 0o700, f"Expected 0o700 but got {oct(mode)}"

    @patch("subprocess.run")
    @patch("bui.core.commandoutput.print_audit_header")
    @patch("tempfile.mkdtemp")
    def test_handles_file_not_found_error(
        self,
        mock_mkdtemp,
        mock_print_header,
        mock_run,
        audit_config,
        mock_build_command,
        tmp_path,
    ):
        """Returns exit code 127 when command not found."""
        mock_mkdtemp.return_value = str(tmp_path)
        mock_run.side_effect = FileNotFoundError("pasta: command not found")

        from bui.core.net.pasta_exec import execute_with_audit

        exit_code = execute_with_audit(audit_config, None, mock_build_command)

        assert exit_code == 127

    @patch("subprocess.run")
    @patch("bui.core.commandoutput.print_audit_header")
    @patch("tempfile.mkdtemp")
    def test_handles_os_error(
        self,
        mock_mkdtemp,
        mock_print_header,
        mock_run,
        audit_config,
        mock_build_command,
        tmp_path,
    ):
        """Returns exit code 1 on OS error."""
        mock_mkdtemp.return_value = str(tmp_path)
        mock_run.side_effect = OSError("Resource temporarily unavailable")

        from bui.core.net.pasta_exec import execute_with_audit

        exit_code = execute_with_audit(audit_config, None, mock_build_command)

        assert exit_code == 1

    @patch("bui.core.net.audit.print_audit_summary")
    @patch("bui.core.net.audit.parse_pcap")
    @patch("subprocess.run")
    @patch("bui.core.commandoutput.print_audit_header")
    def test_audit_seccomp_uses_bootstrap_launch_plan_inside_pasta(
        self,
        mock_print_header,
        mock_run,
        mock_parse_pcap,
        mock_print_summary,
        audit_config,
        mock_build_command,
        tmp_path,
    ):
        """Regression (#171, #344): seccomp in audit mode uses pasta_bootstrap.py + launch.json so pasta close_range doesn't drop FD."""
        import json

        seccomp_file = tmp_path / "seccomp.bpf"
        seccomp_file.write_bytes(b"bpf")
        captured_plans = []

        def fake_run(cmd, **kwargs):
            # launch.json should exist while pasta runs, with zero .sh wrappers
            assert "pass_fds" not in kwargs
            assert cmd[-3].endswith("pasta_bootstrap.py")
            assert cmd[-2] == "--config"
            plan_path = Path(cmd[-1])
            assert list(plan_path.parent.glob("*.sh")) == []
            captured_plans.append(json.loads(plan_path.read_text(encoding="utf-8")))
            return MagicMock(returncode=0)

        mock_run.side_effect = fake_run
        mock_parse_pcap.return_value = MagicMock(dest_ips={})

        from bui.core.net.pasta_exec import execute_with_audit

        rc = execute_with_audit(
            audit_config,
            {"/seccomp.bpf": str(seccomp_file)},
            mock_build_command,
        )
        assert rc == 0
        assert captured_plans
        plan = captured_plans[0]
        assert plan["mode"] == "audit"
        assert plan["seccomp_filter_path"] == str(seccomp_file)
        exec_argv = plan["exec_argv"]
        assert "--seccomp" in exec_argv and exec_argv[exec_argv.index("--seccomp") + 1] == "8"
        assert "--unshare-user" in exec_argv
        assert "--cap-drop" in exec_argv and exec_argv[exec_argv.index("--cap-drop") + 1] == "ALL"
        # Regression (#195): Audit mode must enforce baseline host/LAN/metadata DROP rules
        v4_lines = [" ".join(r) for r in plan["firewall"]["v4_rules"]]
        v6_lines = [" ".join(r) for r in plan["firewall"]["v6_rules"]]
        assert "-A OUTPUT -d 10.0.0.0/8 -j DROP" in v4_lines
        assert "-A OUTPUT -d 169.254.0.0/16 -j DROP" in v4_lines
        assert "-A OUTPUT -d fc00::/7 -j DROP" in v6_lines

    def test_dynamic_host_and_lan_cidr_discovery_and_merge(self):
        """Regression (#195): parse global IPv6 /64 & host public IPv4 while never blocking default routes."""
        import json

        from bui.core.net.utils import (
            _parse_ip_addr_json,
            _parse_ip_route_json,
            merge_dynamic_host_lan_cidrs,
        )

        addr_json = json.dumps([
            {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1"}, {"family": "inet6", "local": "::1"}]},
            {
                "ifname": "wlan0",
                "addr_info": [
                    {"family": "inet", "local": "192.168.1.42"},
                    {"family": "inet", "local": "198.51.100.10"},
                    {"family": "inet6", "local": "fe80::1"},
                    {"family": "inet6", "local": "2601:db8:abcd:1234::42"},
                ],
            },
        ])
        r4_json = json.dumps([
            {"dst": "default", "gateway": "192.168.1.1", "dev": "wlan0"},
            {"dst": "192.168.1.0/24", "dev": "wlan0", "protocol": "kernel", "scope": "link"},
            {"dst": "203.0.113.0/24", "gateway": "192.168.1.1", "dev": "wlan0"},
        ])
        r6_json = json.dumps([
            {"dst": "default", "gateway": "fe80::1", "dev": "wlan0"},
            {"dst": "2601:db8:abcd:1234::/64", "dev": "wlan0", "protocol": "ra"},
            {"dst": "fe80::/64", "dev": "wlan0", "protocol": "kernel"},
        ])

        a4, a6 = _parse_ip_addr_json(addr_json)
        rt4, _ = _parse_ip_route_json(r4_json, ipv6=False)
        _, rt6 = _parse_ip_route_json(r6_json, ipv6=True)

        discovered = [str(n) for n in (a4 + rt4 + a6 + rt6)]
        assert "198.51.100.10/32" in discovered
        assert "2601:db8:abcd:1234::/64" in discovered
        assert "203.0.113.0/24" not in discovered  # gateway route excluded
        assert "0.0.0.0/0" not in discovered
        assert "::/0" not in discovered

        merged, added = merge_dynamic_host_lan_cidrs(
            ["192.168.0.0/16", "fc00::/7"],
            ["192.168.1.0/24", "198.51.100.10/32", "2601:db8:abcd:1234::/64"],
        )
        assert "192.168.1.0/24" not in added  # already covered by 192.168.0.0/16
        assert added == ["198.51.100.10/32", "2601:db8:abcd:1234::/64"]
        assert "2601:db8:abcd:1234::/64" in merged


class TestFindIptables:
    """Tests for find_iptables function."""

    @patch("shutil.which")
    @patch("os.path.realpath")
    def test_finds_standard_iptables(self, mock_realpath, mock_which):
        """Finds standard iptables binaries."""
        mock_which.side_effect = lambda x: f"/usr/bin/{x}" if x in ["iptables", "ip6tables"] else None
        mock_realpath.side_effect = lambda x: x

        from bui.core.net.iptables import find_iptables

        v4, v6, multicall = find_iptables()
        assert v4 == "/usr/bin/iptables"
        assert v6 == "/usr/bin/ip6tables"
        assert multicall is False

    @patch("shutil.which")
    @patch("os.path.realpath")
    def test_detects_multicall_binary(self, mock_realpath, mock_which):
        """Detects xtables-nft-multi multicall binary."""
        mock_which.side_effect = lambda x: "/usr/bin/iptables" if x in ["iptables", "ip6tables"] else None
        mock_realpath.return_value = "/usr/lib/xtables-nft-multi"

        from bui.core.net.iptables import find_iptables

        v4, v6, multicall = find_iptables()
        assert "multi" in v4
        assert multicall is True

    @patch("shutil.which")
    def test_returns_none_when_not_found(self, mock_which):
        """Returns None when iptables not installed."""
        mock_which.return_value = None

        from bui.core.net.iptables import find_iptables

        v4, v6, multicall = find_iptables()
        assert v4 is None
        assert v6 is None
        assert multicall is False


class TestCheckIptables:
    """Tests for check_iptables function."""

    @patch("bui.core.net.iptables.find_iptables")
    def test_returns_true_when_available(self, mock_find):
        """Returns True when iptables is available."""
        mock_find.return_value = ("/usr/bin/iptables", "/usr/bin/ip6tables", False)

        from bui.core.net.iptables import check_iptables

        assert check_iptables() is True

    @patch("bui.core.net.iptables.find_iptables")
    def test_returns_false_when_not_available(self, mock_find):
        """Returns False when iptables not available."""
        mock_find.return_value = (None, None, False)

        from bui.core.net.iptables import check_iptables

        assert check_iptables() is False


class TestPastaSecretsHandoffWiring320:
    """#320: Detached pasta launch wires runtime-dir token file and cleanup paths."""

    def test_pasta_detached_wires_token_file_and_handoff_cleanup_paths(self, tmp_path, monkeypatch):
        from bui.core.net.pasta_exec import execute_with_pasta
        from bui.core.runtime_bindings import RuntimeBindings

        rt_dir = tmp_path / "rt"
        rt_dir.mkdir(mode=0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "filter"
        cfg.network.bind_resolv_conf = False
        cfg.runtime_bindings = RuntimeBindings(secrets_payload="API_KEY='xyz'\n")

        captured_wrapper_text: list[str] = []
        captured_detach_kwargs: list[dict] = []

        def _fake_run_detached(full_cmd, **kwargs):
            wrapper_path = Path(full_cmd[-1])
            captured_wrapper_text.append(wrapper_path.read_text(encoding="utf-8"))
            captured_detach_kwargs.append(kwargs)
            return 0

        with (
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch("bui.core.net.pasta_exec.pasta_supports_scoped_auto", return_value=True),
            patch("bui.core.net.pasta_exec._run_detached", side_effect=_fake_run_detached),
            patch("bui.core.net.utils.discover_host_and_lan_cidrs_with_status", return_value=([], [])),
        ):
            rc = execute_with_pasta(
                cfg,
                None,
                lambda _c, _f: [
                    "bwrap",
                    "--unshare-user",
                    "--cap-drop",
                    "ALL",
                    "--ro-bind",
                    "__BUI_SECRETS_MEMFD__",
                    "/run/bui-secrets.env",
                    "--",
                    "/bin/true",
                ],
                detach=True,
                quiet=True,
            )

        assert rc == 0
        assert captured_wrapper_text and captured_detach_kwargs
        script = captured_wrapper_text[0]
        assert "--recv-exec" in script
        assert "--token-file" in script
        assert str(rt_dir / "bui") in script

        cleanup_paths = captured_detach_kwargs[0].get("cleanup_paths", ())
        sock_cleanups = [p for p in cleanup_paths if p.endswith(".sock")]
        tok_cleanups = [p for p in cleanup_paths if p.endswith(".tok")]
        assert len(sock_cleanups) == 1 and str(rt_dir / "bui") in sock_cleanups[0]
        assert len(tok_cleanups) == 1 and str(rt_dir / "bui") in tok_cleanups[0]

        # Terminate the spawned handoff server and clean up temp dir from mock run
        import shutil
        import signal

        for target in captured_detach_kwargs[0].get("terminate_pids", ()):
            pid = int(str(target).split(":", 1)[0])
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        for p in cleanup_paths:
            path = Path(p)
            if path.is_dir():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink(missing_ok=True)


class TestPastaPidIsolationAndForbiddenOverrides359:
    """#359 (F-17): Enforce --unshare-pid inside pasta and reject cap/namespace overrides."""

    def test_prepare_injects_unshare_pid_even_against_spoofed_setenv_value(self, tmp_path):
        from bui.core.net.filtering import _validate_bwrap_isolation
        from bui.core.primitives.bwrap_argv import parse_bwrap_argv

        # Command missing real --unshare-pid (even with spoofed --setenv FOO --unshare-pid)
        cmd = [
            "bwrap",
            "--unshare-user",
            "--cap-drop",
            "ALL",
            "--setenv",
            "FOO",
            "--unshare-pid",
            "--",
            "/bin/sh",
        ]
        with pytest.raises(ValueError, match="--unshare-pid"):
            _validate_bwrap_isolation(cmd)

        prepared = prepare_bwrap_command(cmd, str(tmp_path))
        parsed = parse_bwrap_argv(prepared)
        assert parsed.has_flag("--unshare-pid")
        assert parsed.has_option("--setenv", "FOO", "--unshare-pid")
        _validate_bwrap_isolation(prepared)

    @pytest.mark.parametrize(
        "bad_args",
        [
            ["--cap-add", "CAP_NET_ADMIN"],
            ["--userns", "3"],
            ["--userns2", "4"],
            ["--pidns", "5"],
        ],
    )
    def test_validate_bwrap_isolation_rejects_cap_add_and_ns_fd_overrides(self, bad_args):
        from bui.core.net.filtering import _validate_bwrap_isolation

        cmd = [
            "bwrap",
            "--unshare-user",
            "--unshare-pid",
            "--cap-drop",
            "ALL",
            *bad_args,
            "--",
            "/bin/sh",
        ]
        with pytest.raises(ValueError, match=bad_args[0]):
            _validate_bwrap_isolation(cmd)
