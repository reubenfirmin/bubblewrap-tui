"""pasta execution functions for sandbox network setup."""

from __future__ import annotations

import errno
import inspect
import logging
import os
import resource
import shlex
import shutil
import signal
import socket
import stat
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
from bui.core.net.pasta_args import (
    generate_pasta_args,
    pasta_supports_scoped_auto,
    prepare_bwrap_command,
)
from bui.core.net.utils import ExposePortSpec, HostnameResolutionError, parse_expose_port_spec
from bui.core.process_runner import _run_detached, _run_with_pty, _run_without_pty

logger = logging.getLogger(__name__)


def _check_port_availability(
    nf: "NetworkFilter",
    *,
    auto_expose: bool = True,
    quiet: bool = False,
) -> set[ExposePortSpec]:
    """Check whether configured expose_ports are currently busy on the host.

    Never aborts sandbox launch: returns the set of busy ``ExposePortSpec``
    entries and prints a concise non-fatal warning to stderr (unless
    ``quiet=True``). With port-scoped ``pasta -t <spec>,auto``, pasta does not
    squat on host ports at startup and will automatically bind once a sandbox
    process listens on the port and the host port becomes free.
    """
    # Only check expose_ports (-t): pasta binds a host listener for those.
    # host_ports (-T) forward existing host services into the sandbox,
    # so those ports SHOULD already be in use.
    busy: set[ExposePortSpec] = set()
    for entry in nf.port_forwarding.expose_ports:
        spec = parse_expose_port_spec(entry)
        family = socket.AF_INET6 if spec.is_ipv6 else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.bind((spec.bind_addr, spec.host_port))
        except OSError as e:
            if e.errno == errno.EADDRINUSE:
                busy.add(spec)
                if not quiet:
                    if auto_expose:
                        print(
                            f"Warning: Port {spec.host_label()} is currently in use on the host — "
                            f"pasta will bind it automatically once a sandbox process listens on "
                            f":{spec.sandbox_port} and the host port is free.",
                            file=sys.stderr,
                        )
                    else:
                        print(
                            f"Warning: Port {spec.host_label()} is already in use on the host — "
                            f"skipping static forward (use `bui net expose` once free).",
                            file=sys.stderr,
                        )
        finally:
            sock.close()
    return busy


def _wrap_scope_if_needed(
    cmd: list[str],
    scope_unit: str | None,
    resource_limits: dict[str, str] | None,
    *,
    delegate: bool = False,
) -> list[str]:
    """Wrap ``cmd`` in ``systemd-run --user --scope`` when a scope unit is configured."""
    if not scope_unit:
        return cmd
    from bui.core.runtime.scope import wrap_with_systemd_scope

    return wrap_with_systemd_scope(
        cmd,
        scope_unit,
        resource_limits=resource_limits,
        delegate=delegate,
    )


def _run_pasta_detached(
    full_cmd: list[str],
    *,
    tmp_dir: str | None,
    bwrap_cmd: list[str] | None = None,
    extra_pass_fds: tuple[int, ...] = (),
    on_spawn: Callable[[int], None] | None = None,
    log_path: Path | None = None,
    log_header: str | None = None,
    log_details: Sequence[str] | None = None,
    crash_check_seconds: float = 0.0,
    cleanup_paths: tuple[str, ...] = (),
    terminate_pids: tuple[int | str, ...] = (),
    git_snapshot_path: str | None = None,
    on_cleanup_handoff: Callable[[], None] | None = None,
    preexec_fn: Callable[[], None] | None = None,
) -> int:
    """Launch a pasta command detached, wiring redacted logs and temp-dir cleanup."""
    run_kwargs: dict[str, Any] = {}
    if preexec_fn is not None:
        run_kwargs["preexec_fn"] = preexec_fn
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
    all_cleanup = tuple(
        dict.fromkeys([*cleanup_paths, *([tmp_dir] if tmp_dir is not None else [])])
    )
    if all_cleanup:
        run_kwargs["cleanup_paths"] = all_cleanup
    if terminate_pids:
        run_kwargs["terminate_pids"] = terminate_pids
    if git_snapshot_path:
        run_kwargs["git_snapshot_path"] = git_snapshot_path
    if on_cleanup_handoff is not None:
        run_kwargs["on_cleanup_handoff"] = on_cleanup_handoff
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
    terminate_pids: tuple[int | str, ...] = (),
    git_snapshot_path: str | None = None,
    on_cleanup_handoff: Callable[[], None] | None = None,
    compact_header: bool = False,
) -> int:
    """Execute bwrap with network filtering via pasta spawn mode.

    pasta creates a new user+network namespace and runs a wrapper script inside.
    The wrapper applies iptables rules, starts DNS proxy if needed, then execs bwrap.
    """
    nf = config.network_filter
    effective_nf = nf
    dynamic_host_lan_cidrs: list[str] = []

    from bui.core.model.network_filter import FilterMode
    from bui.core.net.utils import (
        discover_host_and_lan_cidrs_with_status,
        merge_dynamic_host_lan_cidrs,
        should_auto_block_host_lan,
    )

    discovery_warning_lines: list[str] = []
    if should_auto_block_host_lan(nf):
        discovered, disc_warnings = discover_host_and_lan_cidrs_with_status()
        for warn in disc_warnings:
            print(f"Warning: {warn}", file=sys.stderr)
            discovery_warning_lines.append(f"[bui] Warning: {warn}")
        merged_cidrs, added_dyn = merge_dynamic_host_lan_cidrs(nf.ip_filter.cidrs, discovered)
        if added_dyn:
            from dataclasses import replace

            effective_nf = replace(
                nf,
                ip_filter=replace(nf.ip_filter, cidrs=merged_cidrs),
            )
            dynamic_host_lan_cidrs = added_dyn
    elif nf.is_filter_mode() and (
        nf.hostname_filter.mode == FilterMode.WHITELIST
        or net_control_socket is not None
    ):
        # Discover host IPs & global IPv6/VPN LAN subnets to block DNS rebinding
        # into BUI_DNS_ALLOW in hostname-whitelist mode (#250).
        discovered, disc_warnings = discover_host_and_lan_cidrs_with_status()
        for warn in disc_warnings:
            print(f"Warning: {warn}", file=sys.stderr)
            discovery_warning_lines.append(f"[bui] Warning: {warn}")
        dynamic_host_lan_cidrs = list(discovered)

    iptables_path, ip6tables_path, is_multicall = validate_filtering_requirements(effective_nf)

    dns_forwarding = None
    if not effective_nf.dns_server and (
        config.network.bind_resolv_conf or needs_dns_proxy(effective_nf.hostname_filter)
    ):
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

    secrets_handoff_proc = None
    secrets_handoff_socket: Path | None = None
    bindings = getattr(config, "runtime_bindings", None)
    secrets_payload = getattr(bindings, "secrets_payload", None) if bindings else None

    def _stop_secrets_handoff() -> None:
        if secrets_handoff_proc is not None:
            if secrets_handoff_proc.poll() is None:
                try:
                    secrets_handoff_proc.terminate()
                    secrets_handoff_proc.wait(timeout=1.0)
                except (OSError, subprocess.SubprocessError):
                    try:
                        secrets_handoff_proc.kill()
                        secrets_handoff_proc.wait(timeout=1.0)
                    except (OSError, subprocess.SubprocessError):
                        pass
            else:
                try:
                    secrets_handoff_proc.wait(timeout=0.1)
                except (OSError, subprocess.SubprocessError):
                    pass
        if secrets_handoff_socket is not None:
            try:
                secrets_handoff_socket.unlink(missing_ok=True)
            except OSError:
                pass

    use_auto_expose = pasta_supports_scoped_auto()
    try:
        busy_expose_specs = _check_port_availability(
            nf,
            auto_expose=use_auto_expose,
            quiet=quiet,
        )
    except BaseException:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise

    active_expose_ports = [
        entry
        for entry in nf.port_forwarding.expose_ports
        if use_auto_expose or parse_expose_port_spec(entry) not in busy_expose_specs
    ]

    try:
        if secrets_payload is not None:
            from bui.core.compartments.secrets import create_secrets_memfd
            from bui.core.net.secrets_handoff import spawn_secrets_handoff_server

            secrets_handoff_socket = tmp_path / "secrets.sock"
            memfd = create_secrets_memfd(secrets_payload)
            try:
                secrets_handoff_proc = spawn_secrets_handoff_server(secrets_handoff_socket, memfd)
            finally:
                try:
                    os.close(memfd)
                except OSError:
                    pass
        wrapper_kwargs: dict[str, Any] = {
            "seccomp_filter_path": seccomp_filter_path,
            "dns_forwarding": dns_forwarding,
            "active_expose_ports": active_expose_ports,
        }
        if secrets_handoff_socket is not None:
            wrapper_kwargs["secrets_handoff_socket"] = secrets_handoff_socket
        if net_control_socket is not None:
            wrapper_kwargs["control_socket_path"] = net_control_socket
        if dynamic_host_lan_cidrs:
            wrapper_kwargs["dynamic_host_lan_cidrs"] = dynamic_host_lan_cidrs
        wrapper_script_path = create_wrapper_script(
            effective_nf, bwrap_cmd, iptables_path, ip6tables_path, is_multicall, tmp_path,
            **wrapper_kwargs,
        )
    except HostnameResolutionError as e:
        _stop_secrets_handoff()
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
    except BaseException:
        _stop_secrets_handoff()
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise

    try:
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
            if compact_header:
                hdr_kwargs["compact"] = True
            print_execution_header(bwrap_cmd, **hdr_kwargs)

        # Use /bin/sh to execute wrapper.sh so SELinux contexts allow execution under pasta.
        pasta_args = generate_pasta_args(
            nf,
            dns_forwarding=dns_forwarding,
            ipv4_only=(ip6tables_path is None),
            auto_expose=use_auto_expose,
            skip_expose_specs=busy_expose_specs,
        )
        full_cmd = _wrap_scope_if_needed(
            pasta_args + ["--", "/bin/sh", str(wrapper_script_path)],
            scope_unit,
            resource_limits,
            delegate=True,
        )
    except BaseException:
        _stop_secrets_handoff()
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise

    sys.stdout.flush()
    sys.stderr.flush()
    if detach:
        from bui.core.runtime.detach_holder import format_terminate_target
        from bui.core.runtime.registry import read_pid_starttime

        effective_log_details = list(log_details or ()) + discovery_warning_lines
        handoff_term: tuple[str, ...] = ()
        if secrets_handoff_proc is not None:
            st = read_pid_starttime(secrets_handoff_proc.pid)
            if st is not None:
                handoff_term = (format_terminate_target(secrets_handoff_proc.pid, st),)
        effective_terminate = tuple(terminate_pids) + handoff_term
        return _run_pasta_detached(
            full_cmd,
            tmp_dir=tmp_dir,
            bwrap_cmd=bwrap_cmd,
            extra_pass_fds=extra_pass_fds,
            on_spawn=on_spawn,
            log_path=log_path,
            log_header=log_header,
            log_details=effective_log_details,
            crash_check_seconds=crash_check_seconds,
            cleanup_paths=cleanup_paths,
            terminate_pids=effective_terminate,
            git_snapshot_path=git_snapshot_path,
            on_cleanup_handoff=on_cleanup_handoff,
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
        _stop_secrets_handoff()
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _make_audit_pasta_preexec(max_pcap_bytes: int) -> Callable[[], None]:
    """Return a ``preexec_fn`` enforcing private 0600 capture mode and kernel RLIMIT_FSIZE cap (#219)."""
    limit_bytes = max(1, int(max_pcap_bytes))

    def _preexec() -> None:
        os.umask(0o077)
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        _soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        cap = min(limit_bytes, hard) if hard != resource.RLIM_INFINITY else limit_bytes
        resource.setrlimit(resource.RLIMIT_FSIZE, (cap, hard))

    return _preexec


def _supports_preexec_fn(func: Any) -> bool:
    """Return True if ``func`` accepts a ``preexec_fn`` keyword argument (handles test mocks)."""
    try:
        sig = inspect.signature(func)
    except (TypeError, ValueError):
        return True
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD or param.name == "preexec_fn":
            return True
    return False


def _prepare_audit_child_cmd(
    cmd: list[str],
    file_map: dict[str, str] | None,
    tmp_path: Path,
    *,
    iptables_script: str = "",
    dns_proxy_setup: str = "",
    restore_umask: int | None = None,
    restore_fsize_soft: int | None = None,
    secrets_handoff_socket: Path | None = None,
) -> tuple[list[str], list[str]]:
    """Build audit-mode bwrap command and wrapper script for baseline firewall, DNS proxy, FDs & limits.

    Returns ``(display_bwrap_cmd, audit_child_cmd)``.
    """
    from bui.core.compartments.secrets import (
        SANDBOX_SECRETS_MEMFD_SENTINEL,
        SANDBOX_SECRETS_PATH,
    )

    seccomp_filter_path = file_map.get("/seccomp.bpf") if file_map else None
    host_secrets_path: str | None = None
    use_memfd_handoff = False
    sep = cmd.index("--") if "--" in cmd else len(cmd)
    for i in range(sep - 2):
        if cmd[i] == "--ro-bind" and cmd[i + 2] == SANDBOX_SECRETS_PATH:
            if cmd[i + 1] == SANDBOX_SECRETS_MEMFD_SENTINEL:
                if secrets_handoff_socket is None:
                    raise ValueError("Missing secrets handoff socket for memfd secrets sentinel")
                use_memfd_handoff = True
            else:
                host_secrets_path = cmd[i + 1]
            cmd = [
                *cmd[:i],
                "--perms",
                "0600",
                "--file",
                "9",
                SANDBOX_SECRETS_PATH,
                *cmd[i + 3 :],
            ]
            break

    if (
        not iptables_script
        and not dns_proxy_setup
        and not seccomp_filter_path
        and not host_secrets_path
        and not use_memfd_handoff
        and restore_umask is None
        and restore_fsize_soft is None
    ):
        return cmd, cmd

    from bui.core.fileutils import write_file_atomic

    wrapped_bwrap = list(cmd)
    fd_lines = ["#!/bin/sh", "set -e"]
    if iptables_script:
        fd_lines.append("# Baseline host/LAN/metadata blocking during audit (#195)")
        fd_lines.append(iptables_script)
    if dns_proxy_setup:
        fd_lines.append("# DNS proxy for .local/.arpa blocking and custom dns_server (#201)")
        fd_lines.append(dns_proxy_setup)
    if seccomp_filter_path:
        # Single-digit FDs (0-9) for POSIX /bin/sh (dash) compatibility
        fd_lines.append(f"exec 8<{shlex.quote(seccomp_filter_path)}")
        wrapped_bwrap = [wrapped_bwrap[0], "--seccomp", "8", *wrapped_bwrap[1:]]
    if host_secrets_path:
        fd_lines.append(f"exec 9<{shlex.quote(host_secrets_path)}")
    if restore_umask is not None:
        fd_lines.append(f"umask {restore_umask:04o}")
    if restore_fsize_soft is not None:
        fd_lines.append("trap - XFSZ 2>/dev/null || true")
        if restore_fsize_soft == resource.RLIM_INFINITY:
            fd_lines.append("ulimit -S -f unlimited 2>/dev/null || true")
        else:
            blocks = max(1, (restore_fsize_soft + 511) // 512)
            fd_lines.append(f"ulimit -S -f {blocks} 2>/dev/null || true")
    if use_memfd_handoff and secrets_handoff_socket is not None:
        from bui.core.net.secrets_handoff import SECRETS_HANDOFF_SCRIPT

        exec_target = [
            sys.executable,
            "-I",
            str(SECRETS_HANDOFF_SCRIPT),
            "--recv-exec",
            str(secrets_handoff_socket),
            "9",
            "--",
            *wrapped_bwrap,
        ]
        fd_lines.append(f"exec {shlex.join(exec_target)}")
    else:
        fd_lines.append(f"exec {shlex.join(wrapped_bwrap)}")
    wrapper_path = tmp_path / "audit-wrapper.sh"
    write_file_atomic(wrapper_path, "\n".join(fd_lines) + "\n", 0o700)
    return cmd, ["/bin/sh", str(wrapper_path)]


def _build_audit_baseline_filter(
    *,
    dns_server: str = "",
    allow_loopback: bool | None = None,
    quiet: bool = False,
    warnings_out: list[str] | None = None,
) -> "NetworkFilter":
    """Return baseline private/LAN/metadata + dynamic host/on-link DROP filter for Audit mode (#195, #219)."""
    from bui.core.default_profiles import _private_network_cidrs
    from bui.core.model.network_filter import FilterMode, IPFilter, NetworkFilter, NetworkMode
    from bui.core.net.utils import discover_host_and_lan_cidrs_with_status, merge_dynamic_host_lan_cidrs

    base_cidrs = _private_network_cidrs(include_loopback=(allow_loopback is not True))
    discovered, disc_warnings = discover_host_and_lan_cidrs_with_status()
    for warn in disc_warnings:
        print(f"Warning: {warn}", file=sys.stderr)
        if warnings_out is not None:
            warnings_out.append(warn)
    merged_cidrs, _ = merge_dynamic_host_lan_cidrs(base_cidrs, discovered)
    return NetworkFilter(
        mode=NetworkMode.FILTER,
        ip_filter=IPFilter(mode=FilterMode.BLACKLIST, cidrs=merged_cidrs),
        dns_server=dns_server,
        allow_loopback=allow_loopback,
    )


def _validate_custom_pcap_path(pcap_path: Path) -> None:
    """Validate and enforce owner-only mode 0600 on custom audit capture paths before recording (#254)."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(pcap_path), flags)
    except FileNotFoundError:
        return
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink audit capture path: {pcap_path}") from e
        raise ValueError(f"Cannot safely open audit capture path {pcap_path}: {e}") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular audit capture path: {pcap_path}")
        if stat.S_IMODE(st.st_mode) & 0o077:
            try:
                os.fchmod(fd, 0o600)
            except OSError as e:
                raise ValueError(
                    f"Cannot restrict existing audit capture path {pcap_path} to mode 0600: {e}"
                ) from e
            after = os.fstat(fd)
            if stat.S_IMODE(after.st_mode) & 0o077:
                raise ValueError(
                    f"Refusing audit capture path {pcap_path} with group/other permissions "
                    f"({oct(stat.S_IMODE(after.st_mode))})"
                )
    finally:
        os.close(fd)


def _harden_pcap_permissions(pcap_path: Path) -> bool:
    """Enforce and verify mode 0600 on a regular non-symlink capture file (#254)."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(pcap_path), flags)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        if stat.S_IMODE(st.st_mode) & 0o077:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                return False
            if stat.S_IMODE(os.fstat(fd).st_mode) & 0o077:
                return False
        return True
    finally:
        os.close(fd)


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
    terminate_pids: tuple[int | str, ...] = (),
    git_snapshot_path: str | None = None,
    on_cleanup_handoff: Callable[[], None] | None = None,
    max_pcap_bytes: int | None = None,
    compact_header: bool = False,
) -> int:
    """Execute bwrap with network auditing via pasta (keeping baseline host/LAN blocking) and summarize pcap."""
    from bui.core.fileutils import write_file_atomic
    from bui.core.net.audit import (
        DEFAULT_MAX_PCAP_BYTES,
        _format_bytes,
        parse_pcap,
        print_audit_summary,
    )
    from bui.core.net.filtering import _setup_dns_proxy_files, _validate_bwrap_isolation
    from bui.core.net.iptables import generate_init_script

    nf = config.network_filter
    if nf.audit.pcap_path is not None:
        _validate_custom_pcap_path(nf.audit.pcap_path)
    custom_dns = (nf.dns_server or "").strip()
    audit_warnings: list[str] = []
    audit_fw = _build_audit_baseline_filter(
        dns_server=custom_dns,
        allow_loopback=getattr(nf, "allow_loopback", None),
        quiet=quiet,
        warnings_out=audit_warnings,
    )
    discovery_warning_lines = [f"[bui] Warning: {w}" for w in audit_warnings]
    iptables_path, ip6tables_path, is_multicall = validate_filtering_requirements(audit_fw)

    dns_forwarding = None
    if not custom_dns and config.network.bind_resolv_conf:
        try:
            dns_forwarding = read_dns_forwarding()
            if ip6tables_path is None and any(":" in addr for addr, _ in dns_forwarding.servers):
                raise DNSConfigurationError("IPv6 DNS forwarding requires ip6tables.")
        except DNSConfigurationError:
            dns_forwarding = None

    tmp_dir = tempfile.mkdtemp(prefix="bui-audit-")
    tmp_path = Path(tmp_dir)
    try:
        os.chmod(tmp_dir, 0o700)
    except OSError:
        pass
    pcap_path = nf.audit.pcap_path or (tmp_path / "audit.pcap")
    effective_max_pcap_bytes = (
        int(max_pcap_bytes)
        if max_pcap_bytes is not None
        else int(getattr(nf.audit, "max_pcap_bytes", DEFAULT_MAX_PCAP_BYTES))
    )
    orig_umask = os.umask(0o077)
    os.umask(orig_umask)
    orig_fsize_soft, _orig_fsize_hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    audit_preexec = _make_audit_pasta_preexec(effective_max_pcap_bytes)

    _audit_helper_names = (
        "audit-wrapper.sh",
        "resolv.conf",
        "dns_config.json",
        "dns_config.json.ready",
        "dns_rules.json",
        "dns_proxy.pid",
        "dns_log.jsonl",
        "secrets.sock",
    )

    audit_handoff_proc = None
    audit_handoff_sock: Path | None = None
    audit_bindings = getattr(config, "runtime_bindings", None)
    audit_secrets_payload = getattr(audit_bindings, "secrets_payload", None) if audit_bindings else None

    def _stop_audit_handoff() -> None:
        if audit_handoff_proc is not None:
            if audit_handoff_proc.poll() is None:
                try:
                    audit_handoff_proc.terminate()
                    audit_handoff_proc.wait(timeout=1.0)
                except (OSError, subprocess.SubprocessError):
                    try:
                        audit_handoff_proc.kill()
                        audit_handoff_proc.wait(timeout=1.0)
                    except (OSError, subprocess.SubprocessError):
                        pass
            else:
                try:
                    audit_handoff_proc.wait(timeout=0.1)
                except (OSError, subprocess.SubprocessError):
                    pass
        if audit_handoff_sock is not None:
            try:
                audit_handoff_sock.unlink(missing_ok=True)
            except OSError:
                pass

    def _cleanup_audit_setup_helpers() -> None:
        _stop_audit_handoff()
        try:
            in_tmp = pcap_path.resolve().is_relative_to(tmp_path.resolve())
        except OSError:
            in_tmp = True
        if in_tmp and pcap_path.exists():
            for name in _audit_helper_names:
                try:
                    (tmp_path / name).unlink(missing_ok=True)
                except OSError:
                    pass
        else:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    try:
        if audit_secrets_payload is not None:
            from bui.core.compartments.secrets import create_secrets_memfd
            from bui.core.net.secrets_handoff import spawn_secrets_handoff_server

            audit_handoff_sock = tmp_path / "secrets.sock"
            memfd = create_secrets_memfd(audit_secrets_payload)
            try:
                audit_handoff_proc = spawn_secrets_handoff_server(audit_handoff_sock, memfd)
            finally:
                try:
                    os.close(memfd)
                except OSError:
                    pass

        enable_dns_proxy = bool(custom_dns) or (dns_forwarding is not None)
        dns_files = _setup_dns_proxy_files(
            audit_fw,
            tmp_path,
            enable_dns_proxy=enable_dns_proxy,
            iptables_path=iptables_path,
            ip6tables_path=ip6tables_path,
            is_multicall=is_multicall,
            dns_forwarding=dns_forwarding,
            control_socket_path=None,
        )

        iptables_script = generate_init_script(
            audit_fw,
            iptables_path,
            ip6tables_path,
            is_multicall,
            dns_forwarding,
            force_dns_proxy=enable_dns_proxy,
        )

        cmd = prepare_bwrap_command(build_command_fn(config, file_map), tmp_dir)
        _validate_bwrap_isolation(cmd)
        cmd, audit_child_cmd = _prepare_audit_child_cmd(
            cmd,
            file_map,
            tmp_path,
            iptables_script=iptables_script,
            dns_proxy_setup=dns_files.setup_commands,
            restore_umask=orig_umask,
            restore_fsize_soft=orig_fsize_soft,
            secrets_handoff_socket=audit_handoff_sock,
        )

        if not quiet and not detach:
            from bui.core.commandoutput import print_audit_header

            audit_hdr_kw: dict[str, Any] = {
                "pcap_path": pcap_path,
                "sandbox_name": sandbox_name,
                "overlay_dirs": overlay_dirs,
                "max_pcap_bytes": effective_max_pcap_bytes,
            }
            if compact_header:
                audit_hdr_kw["compact"] = True
            print_audit_header(cmd, **audit_hdr_kw)

        pasta_args = generate_pasta_args(nf, pcap_path, dns_forwarding)
        full_cmd = _wrap_scope_if_needed(
            pasta_args + ["--"] + audit_child_cmd,
            scope_unit,
            resource_limits,
        )
    except BaseException:
        _cleanup_audit_setup_helpers()
        raise

    if detach:
        effective_log_details = list(log_details or ()) + discovery_warning_lines
        audit_notice_lines = [
            f"[bui] Audit capture file (retained on exit, mode 0600): {pcap_path}",
            f"[bui] Audit recording byte cap: {_format_bytes(effective_max_pcap_bytes)} (partial capture if exceeded)",
            "[bui] Cleanup: bui --clean skips retained audit captures; delete manually when done.",
            "[bui] Summary: foreground/interrupted runs print a summary; detached runs retain the capture without an automatic exit summary.",
        ]
        effective_log_details.extend(audit_notice_lines)
        if log_path is None and not quiet:
            for line in audit_notice_lines:
                print(line, file=sys.stderr)
        try:
            pcap_in_tmp = pcap_path.resolve().is_relative_to(tmp_path.resolve())
        except OSError:
            pcap_in_tmp = True
        helper_cleanups = tuple(str(tmp_path / name) for name in _audit_helper_names)
        if pcap_in_tmp:
            detached_tmp_dir: str | None = None
            detached_cleanup = (*cleanup_paths, *helper_cleanups)
        else:
            detached_tmp_dir = tmp_dir
            detached_cleanup = (*cleanup_paths, *helper_cleanups)
        from bui.core.runtime.detach_holder import format_terminate_target
        from bui.core.runtime.registry import read_pid_starttime

        audit_handoff_term: tuple[str, ...] = ()
        if audit_handoff_proc is not None:
            st = read_pid_starttime(audit_handoff_proc.pid)
            if st is not None:
                audit_handoff_term = (format_terminate_target(audit_handoff_proc.pid, st),)
        effective_terminate = tuple(terminate_pids) + audit_handoff_term
        return _run_pasta_detached(
            full_cmd,
            tmp_dir=detached_tmp_dir,
            extra_pass_fds=extra_pass_fds,
            on_spawn=on_spawn,
            log_path=log_path,
            log_header=log_header,
            log_details=effective_log_details,
            crash_check_seconds=crash_check_seconds,
            cleanup_paths=detached_cleanup,
            terminate_pids=effective_terminate,
            git_snapshot_path=git_snapshot_path,
            on_cleanup_handoff=on_cleanup_handoff,
            preexec_fn=audit_preexec,
        )

    try:
        try:
            if on_spawn is not None and hasattr(subprocess, "Popen"):
                popen_kw = {"preexec_fn": audit_preexec} if _supports_preexec_fn(subprocess.Popen) else {}
                proc = subprocess.Popen(full_cmd, **popen_kw)
                try:
                    try:
                        on_spawn(proc.pid)
                    except BaseException:
                        try:
                            proc.terminate()
                            proc.wait(timeout=1.5)
                        except (OSError, subprocess.SubprocessError):
                            try:
                                proc.kill()
                                proc.wait(timeout=1.5)
                            except (OSError, subprocess.SubprocessError):
                                pass
                        raise
                    exit_code = proc.wait()
                except KeyboardInterrupt:
                    print("\nInterrupted by user")
                    try:
                        proc.terminate()
                        proc.wait(timeout=2.0)
                    except (OSError, subprocess.SubprocessError):
                        pass
                    exit_code = 130
            else:
                run_kw = {"preexec_fn": audit_preexec} if _supports_preexec_fn(subprocess.run) else {}
                result = subprocess.run(full_cmd, **run_kw)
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
    finally:
        _stop_audit_handoff()
        # Always clean up temporary helper scripts/configs (including secrets.sock & dns ready, #204, #232, #236)
        for helper_name in _audit_helper_names:
            try:
                (tmp_path / helper_name).unlink(missing_ok=True)
            except OSError:
                pass
        if not pcap_path.exists():
            try:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            except OSError:
                pass

    if pcap_path.exists():
        is_safe_pcap = _harden_pcap_permissions(pcap_path)
        trusted_dns_ips: set[str] = set()
        if enable_dns_proxy:
            trusted_dns_ips.update(("127.0.0.1", "::1"))
        if custom_dns:
            trusted_dns_ips.add(custom_dns)
        if dns_forwarding is not None:
            for addr, _upstream in dns_forwarding.servers:
                trusted_dns_ips.add(addr)
        if is_safe_pcap:
            try:
                audit_result = parse_pcap(
                    pcap_path,
                    trusted_dns_ips=frozenset(trusted_dns_ips),
                    max_pcap_bytes=effective_max_pcap_bytes,
                )
                print_audit_summary(audit_result, pcap_path)
            except Exception as e:
                print(f"\nWarning: Failed to parse pcap: {e}", file=sys.stderr)
        else:
            print(
                f"\nWarning: Refusing to parse unsafe/non-regular capture path: {pcap_path}",
                file=sys.stderr,
            )
        # If pcap was written outside tmp_dir, remove the now-empty temp dir too
        try:
            if not pcap_path.resolve().is_relative_to(tmp_path.resolve()):
                shutil.rmtree(tmp_dir, ignore_errors=True)
        except OSError:
            pass
    else:
        try:
            shutil.rmtree(tmp_dir)
        except OSError:
            pass

    return exit_code
