"""pasta execution functions for sandbox network setup."""

from __future__ import annotations

import logging
import shlex
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Sequence

if TYPE_CHECKING:
    from bui.core.model.network_filter import NetworkFilter
    from bui.core.model.sandbox_config import SandboxConfig

from bui.core.command_execution import _run_detached, _run_with_pty, _run_without_pty
from bui.core.net.dns_forward import DNSConfigurationError, read_dns_forwarding
from bui.core.net.dns_proxy import needs_dns_proxy
from bui.core.net.filtering import create_wrapper_script, validate_filtering_requirements
from bui.core.net.pasta_args import generate_pasta_args, prepare_bwrap_command
from bui.core.net.utils import HostnameResolutionError

logger = logging.getLogger(__name__)


def _check_port_availability(nf: "NetworkFilter") -> None:
    """Check that forwarded ports are available on the host.

    pasta with --quiet silently fails to set up port forwarding when a port
    is already in use. This pre-flight check gives a clear error instead.
    """
    import errno
    import socket
    import sys

    from bui.core.net.utils import parse_expose_port_spec

    # Only check expose_ports (-t): pasta needs to bind a new listener on the host.
    # host_ports (-T) forward existing host services into the sandbox,
    # so those ports SHOULD already be in use.
    for entry in nf.port_forwarding.expose_ports:
        spec = parse_expose_port_spec(entry)
        family = socket.AF_INET6 if spec.is_ipv6 else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.bind((spec.bind_addr, spec.host_port))
        except OSError as e:
            if e.errno == errno.EADDRINUSE:
                print(f"Error: Port {spec.host_label()} is already in use", file=sys.stderr)
                print("", file=sys.stderr)
                print(f"Another process is listening on {spec.host_label()}.", file=sys.stderr)
                print("pasta cannot forward this port while it is in use.", file=sys.stderr)
                print("Stop the other process or choose a different port.", file=sys.stderr)
                sys.exit(1)
        finally:
            sock.close()


def execute_with_pasta(
    config: "SandboxConfig",
    file_map: dict[str, str] | None,
    build_command_fn: Callable[["SandboxConfig", dict[str, str] | None], list[str]],
    sandbox_name: str | None = None,
    overlay_dirs: list[str] | None = None,
    *,
    detach: bool = False,
    use_pty: bool = True,
    quiet: bool = False,
    extra_pass_fds: tuple[int, ...] = (),
    scope_unit: str | None = None,
    resource_limits: dict[str, str] | None = None,
    secret_keys: list[str] | None = None,
    on_spawn: Callable[[int], None] | None = None,
    net_control_socket: Path | None = None,
    log_path: Path | None = None,
    log_header: str | None = None,
    log_details: Sequence[str] | None = None,
    crash_check_seconds: float = 0.0,
    cleanup_paths: tuple[str, ...] = (),
) -> int:
    """Execute bwrap with network filtering via pasta spawn mode.

    pasta creates a new user+network namespace and runs a wrapper script inside.
    The wrapper applies iptables rules, starts DNS proxy if needed, then execs bwrap.

    This architecture allows bwrap to use --unshare-user --disable-userns for full
    namespace isolation, because iptables runs BEFORE bwrap (doesn't need CAP_NET_ADMIN
    inside the sandbox).

    Architecture:
        pasta --config-net -- wrapper.sh
                                 |-> iptables rules
                                 |-> start DNS proxy (if needed)
                                 |-> exec bwrap --unshare-user --disable-userns ... -- user_cmd

    Args:
        config: SandboxConfig with network_filter enabled
        file_map: Optional file mapping for virtual user files
        build_command_fn: Function to build bwrap command from config
        sandbox_name: Optional sandbox name for overlay info
        overlay_dirs: Optional list of overlay directories

    Returns:
        Exit code from the sandboxed process
    """
    import sys

    nf = config.network_filter

    # Validate all required tools are available
    iptables_path, ip6tables_path, is_multicall = validate_filtering_requirements(nf)

    dns_forwarding = None
    if config.network.bind_resolv_conf or needs_dns_proxy(nf.hostname_filter):
        try:
            dns_forwarding = read_dns_forwarding()
            if ip6tables_path is None and any(":" in addr for addr, _ in dns_forwarding.servers):
                raise DNSConfigurationError("IPv6 DNS forwarding requires ip6tables.")
        except DNSConfigurationError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(1)

    # Build bwrap command (this is what wrapper.sh will exec)
    bwrap_cmd = build_command_fn(config, file_map)

    # Create wrapper script in temp directory
    import shutil
    import tempfile
    tmp_dir = tempfile.mkdtemp(prefix="bui-net-")
    tmp_path = Path(tmp_dir)

    # Get seccomp filter path if present in file_map
    seccomp_filter_path = file_map.get("/seccomp.bpf") if file_map else None

    # Create wrapper script that does iptables setup then execs bwrap
    try:
        wrapper_kwargs: dict[str, object] = {
            "seccomp_filter_path": seccomp_filter_path,
            "dns_forwarding": dns_forwarding,
        }
        if net_control_socket is not None:
            wrapper_kwargs["control_socket_path"] = net_control_socket
        wrapper_script_path = create_wrapper_script(
            nf, bwrap_cmd, iptables_path, ip6tables_path, is_multicall, tmp_path,
            **wrapper_kwargs,
        )
    except HostnameResolutionError as e:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        print("=" * 60, file=sys.stderr)
        print("Error: Hostname resolution failed", file=sys.stderr)
        print("", file=sys.stderr)
        print(str(e), file=sys.stderr)
        print("", file=sys.stderr)
        print("Network filtering requires all hostnames to resolve.", file=sys.stderr)
        print("Check your spelling and network connectivity.", file=sys.stderr)
        print("=" * 60, file=sys.stderr)
        sys.exit(1)

    # Pre-flight: check that forwarded ports are available on the host
    # pasta with --quiet silently fails if a port is already in use
    try:
        _check_port_availability(nf)
    except BaseException:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise

    # Print header (suppressed in quiet/detached mode)
    bwrap_cmd = prepare_bwrap_command(bwrap_cmd, tmp_dir)
    if not quiet and not detach:
        from bui.core.commandoutput import print_execution_header
        hdr_kwargs: dict[str, object] = {
            "network_filter": nf,
            "sandbox_name": sandbox_name,
            "overlay_dirs": overlay_dirs,
            "dns_forwarding": dns_forwarding,
        }
        if scope_unit and resource_limits:
            hdr_kwargs["resource_limits"] = resource_limits
        if secret_keys:
            hdr_kwargs["secret_keys"] = secret_keys
        print_execution_header(bwrap_cmd, **hdr_kwargs)  # type: ignore[arg-type]

    # Build pasta command: pasta [args] -- /bin/sh wrapper.sh
    # We use /bin/sh to execute the script rather than directly because
    # SELinux prevents pasta from executing scripts directly in some contexts
    # Disable IPv6 in pasta whenever ip6tables is unavailable so IPv6 cannot bypass IPv4 rules.
    pasta_args = generate_pasta_args(
        nf,
        dns_forwarding=dns_forwarding,
        ipv4_only=(ip6tables_path is None),
    )
    full_cmd = pasta_args + ["--", "/bin/sh", str(wrapper_script_path)]

    if scope_unit:
        from bui.core.runtime.scope import wrap_with_systemd_scope
        full_cmd = wrap_with_systemd_scope(
            full_cmd, scope_unit, resource_limits=resource_limits
        )

    run_kwargs = {}
    if extra_pass_fds:
        run_kwargs["extra_pass_fds"] = extra_pass_fds
    if on_spawn is not None:
        run_kwargs["on_spawn"] = on_spawn

    sys.stdout.flush()
    sys.stderr.flush()
    if detach:
        if log_path is not None:
            from bui.core.process_runner import redact_command_for_log

            run_kwargs["log_path"] = log_path
            details = list(log_details or ())
            details.append(f"[bui] bwrap: {shlex.join(redact_command_for_log(bwrap_cmd))}")
            details.append(f"[bui] pasta: {shlex.join(redact_command_for_log(full_cmd))}")
            run_kwargs["log_details"] = details
        if log_header is not None:
            run_kwargs["log_header"] = log_header
        if crash_check_seconds > 0:
            run_kwargs["crash_check_seconds"] = crash_check_seconds
        all_cleanup = tuple(dict.fromkeys([*cleanup_paths, tmp_dir]))
        if all_cleanup:
            run_kwargs["cleanup_paths"] = all_cleanup
        return _run_detached(full_cmd, **run_kwargs)
    try:
        if not use_pty:
            return _run_without_pty(full_cmd, **run_kwargs)
        # Use pty to run pasta - this prevents terminal corruption when bwrap
        # --new-session receives SIGINT (a known bwrap issue #369)
        return _run_with_pty(full_cmd, **run_kwargs)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def execute_with_audit(
    config: "SandboxConfig",
    file_map: dict[str, str] | None,
    build_command_fn: Callable[["SandboxConfig", dict[str, str] | None], list[str]],
    sandbox_name: str | None = None,
    overlay_dirs: list[str] | None = None,
    *,
    detach: bool = False,
    quiet: bool = False,
    extra_pass_fds: tuple[int, ...] = (),
    scope_unit: str | None = None,
    resource_limits: dict[str, str] | None = None,
    on_spawn: Callable[[int], None] | None = None,
    net_control_socket: Path | None = None,
    log_path: Path | None = None,
    log_header: str | None = None,
    log_details: Sequence[str] | None = None,
    crash_check_seconds: float = 0.0,
    cleanup_paths: tuple[str, ...] = (),
) -> int:
    """Execute bwrap with network auditing via pasta.

    Similar to execute_with_pasta but captures traffic instead of filtering.
    Uses subprocess instead of execvp so we can analyze the pcap after exit.

    Architecture:
        pasta --config-net --no-splice --pcap FILE -- bwrap [args]

    After the sandbox exits, parses the pcap and prints a summary of
    unique hosts/IPs that were contacted.

    Args:
        config: SandboxConfig with network_filter in audit mode
        file_map: Optional file mapping for virtual user files
        build_command_fn: Function to build bwrap command from config
        sandbox_name: Optional sandbox name for overlay info
        overlay_dirs: Optional list of overlay directories

    Returns:
        Exit code from the sandboxed process
    """
    import shutil
    import subprocess
    import sys
    import tempfile

    from bui.core.net.audit import parse_pcap, print_audit_summary

    nf = config.network_filter

    # Create temp directory for pcap file (mkdtemp creates with 0o700)
    tmp_dir = tempfile.mkdtemp(prefix="bui-audit-")
    tmp_path = Path(tmp_dir)

    pcap_path = nf.audit.pcap_path or (tmp_path / "audit.pcap")

    # Build bwrap command and enforce pasta userns / cap-drop invariants
    cmd = build_command_fn(config, file_map)
    cmd = prepare_bwrap_command(cmd, tmp_dir)

    # Handle seccomp filter and one-shot secrets via an audit wrapper script
    # executed inside pasta (pasta calls close_range() on startup).
    from bui.core.compartments.secrets import SANDBOX_SECRETS_PATH

    seccomp_filter_path = file_map.get("/seccomp.bpf") if file_map else None
    host_secrets_path: str | None = None
    sep = cmd.index("--") if "--" in cmd else len(cmd)
    for i in range(sep - 2):
        if cmd[i] == "--ro-bind" and cmd[i + 2] == SANDBOX_SECRETS_PATH:
            host_secrets_path = cmd[i + 1]
            cmd = [
                *cmd[:i],
                "--perms",
                "0600",
                "--file",
                "11",
                SANDBOX_SECRETS_PATH,
                *cmd[i + 3 :],
            ]
            break

    audit_child_cmd: list[str]
    if seccomp_filter_path or host_secrets_path:
        from bui.core.fileutils import write_file_atomic

        wrapped_bwrap = list(cmd)
        fd_lines = ["#!/bin/sh", "set -e"]
        if seccomp_filter_path:
            fd_lines.append(f"exec 10<{shlex.quote(seccomp_filter_path)}")
            wrapped_bwrap = [wrapped_bwrap[0], "--seccomp", "10", *wrapped_bwrap[1:]]
        if host_secrets_path:
            fd_lines.append(f"exec 11<{shlex.quote(host_secrets_path)}")
        fd_lines.append(f"exec {shlex.join(wrapped_bwrap)}")
        wrapper_path = tmp_path / "audit-wrapper.sh"
        write_file_atomic(wrapper_path, "\n".join(fd_lines) + "\n", 0o700)
        audit_child_cmd = ["/bin/sh", str(wrapper_path)]
    else:
        audit_child_cmd = cmd

    # Print header
    if not quiet and not detach:
        from bui.core.commandoutput import print_audit_header
        print_audit_header(
            cmd,
            pcap_path=pcap_path,
            sandbox_name=sandbox_name,
            overlay_dirs=overlay_dirs,
        )

    # Build pasta command with audit options
    pasta_args = generate_pasta_args(nf, pcap_path)
    full_cmd = pasta_args + ["--"] + audit_child_cmd

    if scope_unit:
        from bui.core.runtime.scope import wrap_with_systemd_scope
        full_cmd = wrap_with_systemd_scope(
            full_cmd, scope_unit, resource_limits=resource_limits
        )

    if detach:
        det_kwargs: dict[str, object] = {}
        if extra_pass_fds:
            det_kwargs["extra_pass_fds"] = extra_pass_fds
        if on_spawn is not None:
            det_kwargs["on_spawn"] = on_spawn
        if log_path is not None:
            from bui.core.process_runner import redact_command_for_log

            det_kwargs["log_path"] = log_path
            details = list(log_details or ())
            details.append(f"[bui] pasta: {shlex.join(redact_command_for_log(full_cmd))}")
            det_kwargs["log_details"] = details
        if log_header is not None:
            det_kwargs["log_header"] = log_header
        if crash_check_seconds > 0:
            det_kwargs["crash_check_seconds"] = crash_check_seconds
        all_cleanup = tuple(dict.fromkeys([*cleanup_paths, tmp_dir]))
        if all_cleanup:
            det_kwargs["cleanup_paths"] = all_cleanup
        return _run_detached(full_cmd, None, **det_kwargs)  # type: ignore[arg-type]

    # Execute with subprocess so we can post-process
    try:
        result = subprocess.run(full_cmd)
        exit_code = result.returncode
    except KeyboardInterrupt:
        print("\nInterrupted by user")
        exit_code = 130
    except FileNotFoundError as e:
        print(f"Error: Command not found: {e}", file=sys.stderr)
        exit_code = 127
    except OSError as e:
        print(f"Error: Failed to run command: {e}", file=sys.stderr)
        exit_code = 1

    # Parse and display audit results
    if pcap_path.exists():
        try:
            audit_result = parse_pcap(pcap_path)
            print_audit_summary(audit_result, pcap_path)
        except Exception as e:
            print(f"\nWarning: Failed to parse pcap: {e}", file=sys.stderr)
    else:
        # Clean up empty temp directory if no pcap was created
        try:
            shutil.rmtree(tmp_dir)
        except Exception:
            pass

    return exit_code
