"""pasta execution functions for sandbox network setup."""

from __future__ import annotations

import errno
import logging
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Sequence

if TYPE_CHECKING:
    from bui.core.model.network_filter import NetworkFilter
    from bui.core.model.sandbox_config import SandboxConfig

from bui.core.net.dns_forward import DNSConfigurationError, read_dns_forwarding
from bui.core.net.dns_proxy import needs_dns_proxy
from bui.core.net.filtering import create_wrapper_script, validate_filtering_requirements
from bui.core.net.pasta_args import generate_pasta_args, prepare_bwrap_command
from bui.core.net.utils import HostnameResolutionError, parse_expose_port_spec
from bui.core.process_runner import _run_detached, _run_with_pty, _run_without_pty

logger = logging.getLogger(__name__)


def _check_port_availability(nf: "NetworkFilter") -> None:
    """Check that forwarded ports are available on the host.

    pasta with --quiet silently fails to set up port forwarding when a port
    is already in use. This pre-flight check gives a clear error instead.
    """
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


def _wrap_scope_if_needed(
    cmd: list[str],
    scope_unit: str | None,
    resource_limits: dict[str, str] | None,
) -> list[str]:
    """Wrap ``cmd`` in ``systemd-run --user --scope`` when a scope unit is configured."""
    if not scope_unit:
        return cmd
    from bui.core.runtime.scope import wrap_with_systemd_scope

    return wrap_with_systemd_scope(cmd, scope_unit, resource_limits=resource_limits)


def _run_pasta_detached(
    full_cmd: list[str],
    *,
    tmp_dir: str,
    bwrap_cmd: list[str] | None = None,
    extra_pass_fds: tuple[int, ...] = (),
    on_spawn: Callable[[int], None] | None = None,
    log_path: Path | None = None,
    log_header: str | None = None,
    log_details: Sequence[str] | None = None,
    crash_check_seconds: float = 0.0,
    cleanup_paths: tuple[str, ...] = (),
) -> int:
    """Launch a pasta command detached, wiring redacted logs and temp-dir cleanup."""
    run_kwargs: dict[str, Any] = {}
    if extra_pass_fds:
        run_kwargs["extra_pass_fds"] = extra_pass_fds
    if on_spawn is not None:
        run_kwargs["on_spawn"] = on_spawn
    if log_path is not None:
        from bui.core.process_runner import redact_command_for_log

        run_kwargs["log_path"] = log_path
        details = list(log_details or ())
        if bwrap_cmd is not None:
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


def execute_with_pasta(
    config: "SandboxConfig",
    file_map: dict[str, str] | None,
    build_command_fn: Callable[["SandboxConfig", dict[str, str] | None], list[str]],
    sandbox_name: str | None = None,
    overlay_dirs: list[str] | list[Path] | None = None,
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
    """
    nf = config.network_filter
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

    bwrap_cmd = build_command_fn(config, file_map)
    tmp_dir = tempfile.mkdtemp(prefix="bui-net-")
    tmp_path = Path(tmp_dir)
    seccomp_filter_path = file_map.get("/seccomp.bpf") if file_map else None

    try:
        wrapper_kwargs: dict[str, Any] = {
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

    try:
        _check_port_availability(nf)
    except BaseException:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise

    bwrap_cmd = prepare_bwrap_command(bwrap_cmd, tmp_dir)
    if not quiet and not detach:
        from bui.core.commandoutput import print_execution_header

        hdr_kwargs: dict[str, Any] = {
            "network_filter": nf,
            "sandbox_name": sandbox_name,
            "overlay_dirs": overlay_dirs,
            "dns_forwarding": dns_forwarding,
        }
        if scope_unit and resource_limits:
            hdr_kwargs["resource_limits"] = resource_limits
        if secret_keys:
            hdr_kwargs["secret_keys"] = secret_keys
        print_execution_header(bwrap_cmd, **hdr_kwargs)

    # Use /bin/sh to execute wrapper.sh so SELinux contexts allow execution under pasta.
    pasta_args = generate_pasta_args(
        nf,
        dns_forwarding=dns_forwarding,
        ipv4_only=(ip6tables_path is None),
    )
    full_cmd = _wrap_scope_if_needed(
        pasta_args + ["--", "/bin/sh", str(wrapper_script_path)],
        scope_unit,
        resource_limits,
    )

    sys.stdout.flush()
    sys.stderr.flush()
    if detach:
        return _run_pasta_detached(
            full_cmd,
            tmp_dir=tmp_dir,
            bwrap_cmd=bwrap_cmd,
            extra_pass_fds=extra_pass_fds,
            on_spawn=on_spawn,
            log_path=log_path,
            log_header=log_header,
            log_details=log_details,
            crash_check_seconds=crash_check_seconds,
            cleanup_paths=cleanup_paths,
        )

    run_kwargs: dict[str, Any] = {}
    if extra_pass_fds:
        run_kwargs["extra_pass_fds"] = extra_pass_fds
    if on_spawn is not None:
        run_kwargs["on_spawn"] = on_spawn
    try:
        if not use_pty:
            return _run_without_pty(full_cmd, **run_kwargs)
        # PTY mode avoids terminal corruption when bwrap --new-session gets SIGINT (#369)
        return _run_with_pty(full_cmd, **run_kwargs)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _prepare_audit_child_cmd(
    cmd: list[str],
    file_map: dict[str, str] | None,
    tmp_path: Path,
) -> tuple[list[str], list[str]]:
    """Build audit-mode bwrap command and wrapper script for seccomp/secrets FDs.

    Returns ``(display_bwrap_cmd, audit_child_cmd)``.
    """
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

    if not seccomp_filter_path and not host_secrets_path:
        return cmd, cmd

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
    return cmd, ["/bin/sh", str(wrapper_path)]


def execute_with_audit(
    config: "SandboxConfig",
    file_map: dict[str, str] | None,
    build_command_fn: Callable[["SandboxConfig", dict[str, str] | None], list[str]],
    sandbox_name: str | None = None,
    overlay_dirs: list[str] | list[Path] | None = None,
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
    """Execute bwrap with network auditing via pasta and summarize captured pcap."""
    from bui.core.net.audit import parse_pcap, print_audit_summary

    nf = config.network_filter
    tmp_dir = tempfile.mkdtemp(prefix="bui-audit-")
    tmp_path = Path(tmp_dir)
    pcap_path = nf.audit.pcap_path or (tmp_path / "audit.pcap")

    cmd = prepare_bwrap_command(build_command_fn(config, file_map), tmp_dir)
    cmd, audit_child_cmd = _prepare_audit_child_cmd(cmd, file_map, tmp_path)

    if not quiet and not detach:
        from bui.core.commandoutput import print_audit_header

        print_audit_header(
            cmd,
            pcap_path=pcap_path,
            sandbox_name=sandbox_name,
            overlay_dirs=overlay_dirs,
        )

    pasta_args = generate_pasta_args(nf, pcap_path)
    full_cmd = _wrap_scope_if_needed(
        pasta_args + ["--"] + audit_child_cmd,
        scope_unit,
        resource_limits,
    )

    if detach:
        return _run_pasta_detached(
            full_cmd,
            tmp_dir=tmp_dir,
            extra_pass_fds=extra_pass_fds,
            on_spawn=on_spawn,
            log_path=log_path,
            log_header=log_header,
            log_details=log_details,
            crash_check_seconds=crash_check_seconds,
            cleanup_paths=cleanup_paths,
        )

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

    if pcap_path.exists():
        try:
            audit_result = parse_pcap(pcap_path)
            print_audit_summary(audit_result, pcap_path)
        except Exception as e:
            print(f"\nWarning: Failed to parse pcap: {e}", file=sys.stderr)
    else:
        try:
            shutil.rmtree(tmp_dir)
        except OSError:
            pass

    return exit_code
