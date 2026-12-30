"""Network filtering validation and script generation."""

from __future__ import annotations

from dataclasses import dataclass
import json
import shlex
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from bui.core.model.network_filter import NetworkFilter
    from bui.core.net.dns_forward import DNSForwarding

from bui.core.fileutils import write_file_atomic
from bui.core.model.errors import BuiError
from bui.core.net.dns_proxy import build_dns_proxy_config, get_dns_proxy_init_commands, needs_dns_proxy


class FilteringRequirementError(BuiError):
    """Raised when required host firewall binaries (iptables/ip6tables) are missing (#273)."""


@dataclass(frozen=True)
class _DnsProxyFiles:
    """File paths and shell commands created for the local DNS proxy."""

    rules_path: Path | None = None
    pid_path: Path | None = None
    log_path: Path | None = None
    setup_commands: str = ""


def validate_filtering_requirements(nf: "NetworkFilter") -> tuple[str, str | None, bool]:
    """Validate that all required tools are available for network filtering.

    Args:
        nf: NetworkFilter configuration

    Returns:
        Tuple of (iptables_path, ip6tables_path, is_multicall)

    Raises:
        FilteringRequirementError: If required iptables/ip6tables binaries are missing (#273)
    """
    from bui.core.model.network_filter import FilterMode
    from bui.core.net.iptables import find_iptables

    # Check iptables availability
    iptables_path, ip6tables_path, is_multicall = find_iptables()
    if iptables_path is None:
        raise FilteringRequirementError(
            "iptables not found. Network filtering requires iptables; "
            "install with your package manager (e.g. iptables, nftables)."
        )

    # Check if IPv6 filtering is needed but ip6tables is unavailable.
    # Require ip6tables for ANY IP whitelist (even IPv4-only or empty, closing #120),
    # hostname filtering, or explicit IPv6 CIDRs so IPv6 can never fail open.
    has_ipv6_filtering = False
    if nf.hostname_filter.mode != FilterMode.OFF:
        has_ipv6_filtering = True
    if nf.dns_server and ":" in nf.dns_server:
        has_ipv6_filtering = True
    if nf.ip_filter.mode == FilterMode.WHITELIST:
        has_ipv6_filtering = True
    elif nf.ip_filter.mode != FilterMode.OFF:
        from bui.core.net.utils import is_ipv6
        has_ipv6_filtering = has_ipv6_filtering or any(is_ipv6(cidr) for cidr in nf.ip_filter.cidrs)

    if has_ipv6_filtering and ip6tables_path is None:
        raise FilteringRequirementError(
            "ip6tables not found. IPv6 filtering rules cannot be applied; "
            "install ip6tables or disable IPv6 filtering."
        )

    return iptables_path, ip6tables_path, is_multicall


def _setup_dns_proxy_files(
    nf: "NetworkFilter",
    tmp_path: Path,
    *,
    enable_dns_proxy: bool,
    iptables_path: str,
    ip6tables_path: str | None,
    is_multicall: bool,
    dns_forwarding: "DNSForwarding | None",
    control_socket_path: Path | None,
    dynamic_host_lan_cidrs: list[str] | None = None,
) -> _DnsProxyFiles:
    """Write DNS proxy config/rules/resolv.conf files and return shell init commands."""
    dns_rules_path: Path | None = None
    dns_pid_path: Path | None = None
    dns_log_path: Path | None = None
    dns_proxy_setup = ""

    if enable_dns_proxy:
        from bui.core.model.network_filter import FilterMode

        dns_config_path = tmp_path / "dns_config.json"
        custom_dns = nf.dns_server.strip() if nf.dns_server else ""
        upstream = custom_dns or (dns_forwarding.servers[0][0] if dns_forwarding else None)
        blocked_cidrs = list(nf.ip_filter.cidrs) if nf.ip_filter.mode == FilterMode.BLACKLIST else []
        if nf.hostname_filter.mode == FilterMode.WHITELIST and dynamic_host_lan_cidrs:
            existing_blocked = set(blocked_cidrs)
            for dyn in dynamic_host_lan_cidrs:
                dyn_s = str(dyn).strip()
                if dyn_s and dyn_s not in existing_blocked:
                    blocked_cidrs.append(dyn_s)
                    existing_blocked.add(dyn_s)
        allowed_cidrs = list(nf.ip_filter.cidrs) if nf.ip_filter.mode == FilterMode.WHITELIST else []
        deny_hosts = list(nf.hostname_filter.deny_hosts)
        if control_socket_path is not None:
            dns_rules_path = tmp_path / "dns_rules.json"
            dns_pid_path = tmp_path / "dns_proxy.pid"
            dns_log_path = tmp_path / "dns_log.jsonl"
            write_file_atomic(
                dns_rules_path,
                json.dumps({
                    "mode": nf.hostname_filter.mode.value,
                    "ip_mode": nf.ip_filter.mode.value,
                    "hosts": list(nf.hostname_filter.hosts),
                    "deny_hosts": deny_hosts,
                    "blocked_cidrs": blocked_cidrs,
                    "allowed_cidrs": allowed_cidrs,
                }),
                0o600,
            )
            write_file_atomic(dns_log_path, "", 0o600)

        dns_proxy_cfg = build_dns_proxy_config(
            nf.hostname_filter,
            upstream_dns=upstream,
            rules_file=str(dns_rules_path) if dns_rules_path else "",
            log_file=str(dns_log_path) if dns_log_path else "",
            deny_hosts=deny_hosts,
            iptables_path=iptables_path,
            ip6tables_path=ip6tables_path or "",
            is_multicall=is_multicall,
            blocked_cidrs=blocked_cidrs,
            allowed_cidrs=allowed_cidrs,
            ip_mode=nf.ip_filter.mode.value,
        )
        write_file_atomic(dns_config_path, json.dumps(dns_proxy_cfg), 0o600)
        dns_proxy_setup = get_dns_proxy_init_commands(
            str(dns_config_path),
            pid_file=str(dns_pid_path) if dns_pid_path else None,
        )

    if nf.dns_server:
        # Explicit non-host upstream DNS: point sandbox strictly at local DNS proxy
        write_file_atomic(tmp_path / "resolv.conf", "nameserver 127.0.0.1\n", 0o444)
    elif dns_forwarding:
        resolv_conf = dns_forwarding.resolv_conf(proxy=enable_dns_proxy)
        write_file_atomic(tmp_path / "resolv.conf", resolv_conf, 0o444)
    elif enable_dns_proxy:
        write_file_atomic(tmp_path / "resolv.conf", "nameserver 127.0.0.1\n", 0o444)

    return _DnsProxyFiles(
        rules_path=dns_rules_path,
        pid_path=dns_pid_path,
        log_path=dns_log_path,
        setup_commands=dns_proxy_setup,
    )


def _build_control_server_setup(
    nf: "NetworkFilter",
    tmp_path: Path,
    *,
    control_socket_path: Path | None,
    iptables_path: str,
    ip6tables_path: str | None,
    is_multicall: bool,
    dns_forwarding: "DNSForwarding | None",
    dns_files: _DnsProxyFiles,
    dynamic_host_lan_cidrs: list[str] | None = None,
    active_expose_ports: list[int | str] | None = None,
) -> str:
    """Write initial live-control state and return the shell launch snippet."""
    if control_socket_path is None:
        return ""

    state_path = tmp_path / "net_state.json"
    recorded_expose_ports = (
        list(active_expose_ports)
        if active_expose_ports is not None
        else list(nf.port_forwarding.expose_ports)
    )
    write_file_atomic(
        state_path,
        json.dumps({
            "cut": False,
            "ip_mode": nf.ip_filter.mode.value,
            "ip_cidrs": list(nf.ip_filter.cidrs),
            "dynamic_host_lan_cidrs": list(dynamic_host_lan_cidrs or []),
            "dns_mode": nf.hostname_filter.mode.value,
            "dns_hosts": list(nf.hostname_filter.hosts),
            "dns_deny_hosts": list(nf.hostname_filter.deny_hosts),
            "dns_aliases": [addr for addr, _ in dns_forwarding.servers] if dns_forwarding else [],
            "expose_ports": recorded_expose_ports,
            "host_ports": [int(p) for p in nf.port_forwarding.host_ports],
            "allow_loopback": getattr(nf, "allow_loopback", None),
        }),
        0o600,
    )
    server_script = Path(__file__).parent / "control_server.py"
    ctrl_parts = [
        shlex.quote(sys.executable),
        "-I",
        shlex.quote(str(server_script)),
        "--socket",
        shlex.quote(str(control_socket_path)),
        "--watch-pid",
        "$$",
        "--iptables",
        shlex.quote(iptables_path),
        "--init-state",
        shlex.quote(str(state_path)),
    ]
    if ip6tables_path:
        ctrl_parts.extend(["--ip6tables", shlex.quote(ip6tables_path)])
    if is_multicall:
        ctrl_parts.append("--multicall")
    if dns_files.rules_path:
        ctrl_parts.extend(["--rules-file", shlex.quote(str(dns_files.rules_path))])
    if dns_files.pid_path:
        ctrl_parts.extend(["--dns-pid-file", shlex.quote(str(dns_files.pid_path))])
    if dns_files.log_path:
        ctrl_parts.extend(["--dns-log", shlex.quote(str(dns_files.log_path))])
    ctrl_parts.extend(["--cleanup-dir", shlex.quote(str(tmp_path))])
    return f"\n# Start live network control server (outside bwrap mount namespace)\n{' '.join(ctrl_parts)} &\n"


def _validate_bwrap_isolation(bwrap_cmd: list[str]) -> None:
    """Enforce fail-closed nested userns + full capability drop inside pasta."""
    bwrap_opts = bwrap_cmd[: bwrap_cmd.index("--")] if "--" in bwrap_cmd else bwrap_cmd
    has_cap_drop_all = any(
        bwrap_opts[i] == "--cap-drop" and bwrap_opts[i + 1] == "ALL"
        for i in range(len(bwrap_opts) - 1)
    )
    if "--unshare-user" not in bwrap_opts or not has_cap_drop_all:
        raise ValueError(
            "Refusing to run pasta network filter without --unshare-user and --cap-drop ALL"
        )


@dataclass(frozen=True)
class WrappedBwrapFds:
    """Result of attaching FD 8 (seccomp) and FD 9 (secrets) for POSIX ``/bin/sh`` wrappers (#273)."""

    bwrap_cmd: list[str]
    seccomp_setup: str
    secrets_setup: str
    use_memfd_handoff: bool
    exec_cmd: list[str]


def wrap_bwrap_fds_for_shell(
    bwrap_cmd: list[str],
    seccomp_filter_path: str | None,
    *,
    secrets_handoff_socket: Path | None = None,
    secrets_handoff_token_file: Path | None = None,
) -> WrappedBwrapFds:
    """Attach FD 8 (seccomp BPF) and FD 9 (one-shot secrets) to ``bwrap_cmd`` (#273, #320).

    Shared by both pasta filter wrappers (``create_wrapper_script``) and audit
    wrappers (``_prepare_audit_child_cmd``). Uses single-digit FDs (0-9) for
    POSIX ``/bin/sh`` (``dash``) compatibility.
    """
    from bui.core.compartments.secrets import (
        SANDBOX_SECRETS_MEMFD_SENTINEL,
        SANDBOX_SECRETS_PATH,
    )

    wrapped = list(bwrap_cmd)
    seccomp_setup = ""
    if seccomp_filter_path:
        seccomp_setup = f"exec 8<{shlex.quote(seccomp_filter_path)}"
        wrapped = [wrapped[0], "--seccomp", "8", *wrapped[1:]]

    secrets_setup = ""
    use_memfd_handoff = False
    sep = wrapped.index("--") if "--" in wrapped else len(wrapped)
    for i in range(sep - 2):
        if wrapped[i] == "--ro-bind" and wrapped[i + 2] == SANDBOX_SECRETS_PATH:
            host_secrets_path = wrapped[i + 1]
            if host_secrets_path == SANDBOX_SECRETS_MEMFD_SENTINEL:
                if secrets_handoff_socket is None:
                    raise ValueError("Missing secrets handoff socket for memfd secrets sentinel")
                use_memfd_handoff = True
            else:
                secrets_setup = f"exec 9<{shlex.quote(host_secrets_path)}\n"
            wrapped = [
                *wrapped[:i],
                "--perms",
                "0600",
                "--file",
                "9",
                SANDBOX_SECRETS_PATH,
                *wrapped[i + 3 :],
            ]
            break

    if use_memfd_handoff and secrets_handoff_socket is not None:
        from bui.core.net.secrets_handoff import SECRETS_HANDOFF_SCRIPT

        exec_cmd = [
            sys.executable,
            "-I",
            str(SECRETS_HANDOFF_SCRIPT),
            "--recv-exec",
            str(secrets_handoff_socket),
            "9",
        ]
        if secrets_handoff_token_file is not None:
            exec_cmd.extend(["--token-file", str(secrets_handoff_token_file)])
        exec_cmd.extend(["--", *wrapped])
    else:
        exec_cmd = list(wrapped)

    return WrappedBwrapFds(
        bwrap_cmd=wrapped,
        seccomp_setup=seccomp_setup,
        secrets_setup=secrets_setup,
        use_memfd_handoff=use_memfd_handoff,
        exec_cmd=exec_cmd,
    )


def _wrap_bwrap_fds(
    bwrap_cmd: list[str],
    seccomp_filter_path: str | None,
    *,
    secrets_handoff_socket: Path | None = None,
    secrets_handoff_token_file: Path | None = None,
) -> tuple[list[str], str, str, bool]:
    """Backwards-compatible tuple wrapper over :func:`wrap_bwrap_fds_for_shell`."""
    res = wrap_bwrap_fds_for_shell(
        bwrap_cmd,
        seccomp_filter_path,
        secrets_handoff_socket=secrets_handoff_socket,
        secrets_handoff_token_file=secrets_handoff_token_file,
    )
    return res.bwrap_cmd, res.seccomp_setup, res.secrets_setup, res.use_memfd_handoff


def create_wrapper_script(
    nf: "NetworkFilter",
    bwrap_cmd: list[str],
    iptables_path: str,
    ip6tables_path: str | None,
    is_multicall: bool,
    tmp_path: Path | None = None,
    seccomp_filter_path: str | None = None,
    dns_forwarding: "DNSForwarding | None" = None,
    control_socket_path: Path | None = None,
    dynamic_host_lan_cidrs: list[str] | None = None,
    active_expose_ports: list[int | str] | None = None,
    secrets_handoff_socket: Path | None = None,
    secrets_handoff_token_file: Path | None = None,
) -> Path:
    """Create the wrapper script that runs iptables/DNS setup then execs bwrap.

    This script runs BEFORE bwrap (in pasta's namespace), which allows bwrap
    to use --unshare-user --disable-userns for full namespace isolation.

    Architecture:
        pasta -- wrapper.sh
                    |-> iptables rules (needs CAP_NET_ADMIN)
                    |-> DNS proxy start (needs port 53 binding)
                    |-> live net control server (if control_socket_path set;
                    |   outside bwrap mount ns so sandbox cannot access socket)
                    |-> exec bwrap --unshare-user --disable-userns ... -- user_cmd

    Args:
        nf: NetworkFilter configuration
        bwrap_cmd: The complete bwrap command to exec
        iptables_path: Path to iptables binary
        ip6tables_path: Path to ip6tables binary (or None)
        is_multicall: Whether iptables is a multicall binary
        tmp_path: Optional temp directory to use. If None, creates a new one.
        seccomp_filter_path: Optional path to seccomp BPF filter file
        dns_forwarding: Optional host DNS forwarding plan
        control_socket_path: Optional host Unix socket path for live firewall/DNS control

    Returns:
        Path to the created wrapper script
    """
    from bui.core.net.iptables import generate_init_script
    from bui.core.net.pasta_args import prepare_bwrap_command

    if tmp_path is None:
        tmp_path = Path(tempfile.mkdtemp(prefix="bui-net-"))

    wrapper_script_path = tmp_path / "wrapper.sh"

    # Start DNS proxy whenever hostname filtering is configured, an explicit
    # non-host upstream DNS server is set (#201), or live control is active with DNS.
    enable_dns_proxy = (
        needs_dns_proxy(nf.hostname_filter)
        or bool(nf.dns_server)
        or (control_socket_path is not None and dns_forwarding is not None)
    )

    iptables_script = generate_init_script(
        nf,
        iptables_path,
        ip6tables_path,
        is_multicall,
        dns_forwarding,
        force_dns_proxy=enable_dns_proxy,
    )
    dns_files = _setup_dns_proxy_files(
        nf,
        tmp_path,
        enable_dns_proxy=enable_dns_proxy,
        iptables_path=iptables_path,
        ip6tables_path=ip6tables_path,
        is_multicall=is_multicall,
        dns_forwarding=dns_forwarding,
        control_socket_path=control_socket_path,
        dynamic_host_lan_cidrs=dynamic_host_lan_cidrs,
    )
    control_setup = _build_control_server_setup(
        nf,
        tmp_path,
        control_socket_path=control_socket_path,
        iptables_path=iptables_path,
        ip6tables_path=ip6tables_path,
        is_multicall=is_multicall,
        dns_forwarding=dns_forwarding,
        dns_files=dns_files,
        dynamic_host_lan_cidrs=dynamic_host_lan_cidrs,
        active_expose_ports=active_expose_ports,
    )

    # The resolver file must exist before prepare_bwrap_command checks for it.
    bwrap_cmd = prepare_bwrap_command(bwrap_cmd, str(tmp_path))
    _validate_bwrap_isolation(bwrap_cmd)
    wrapped_fds = wrap_bwrap_fds_for_shell(
        bwrap_cmd,
        seccomp_filter_path,
        secrets_handoff_socket=secrets_handoff_socket,
        secrets_handoff_token_file=secrets_handoff_token_file,
    )
    seccomp_setup = wrapped_fds.seccomp_setup
    secrets_setup = wrapped_fds.secrets_setup
    bwrap_cmd_str = " ".join(shlex.quote(arg) for arg in wrapped_fds.exec_cmd)
    wrapper_script = f'''#!/bin/sh
set -e
_bui_stage="iptables"
trap '_rc=$?; if [ "$_rc" -ne 0 ]; then echo "[bui-wrapper] failed during $_bui_stage (exit $_rc)" >&2; fi' EXIT

# Set up iptables rules (requires CAP_NET_ADMIN from pasta)
{iptables_script}
_bui_stage="dns_proxy"
{dns_files.setup_commands}_bui_stage="control_server"
{control_setup}
_bui_stage="seccomp"
{seccomp_setup}
{secrets_setup}_bui_stage="cgroup_payload"
# Place bwrap into a delegated child cgroup when available so freezing the
# compartment pauses sandbox processes without freezing control_server.py (#192).
_bui_cg_rel=$(awk -F: '$1 == "0" {{print $3; exit}}' /proc/self/cgroup 2>/dev/null || true)
if [ -n "$_bui_cg_rel" ] && [ -w "/sys/fs/cgroup${{_bui_cg_rel}}" ]; then
    if mkdir -p "/sys/fs/cgroup${{_bui_cg_rel}}/payload" 2>/dev/null; then
        if ! echo "$$" > "/sys/fs/cgroup${{_bui_cg_rel}}/payload/cgroup.procs" 2>/dev/null; then
            rmdir "/sys/fs/cgroup${{_bui_cg_rel}}/payload" 2>/dev/null || true
            echo "[bui-wrapper] warning: failed to move payload into delegated child cgroup; pause will avoid freezing control_server" >&2
        fi
    fi
fi
_bui_stage="bwrap"
# Execute bwrap with full namespace isolation
# --unshare-user creates nested user namespace
# --disable-userns blocks further namespace creation (prevents escapes)
exec {bwrap_cmd_str}
'''

    write_file_atomic(wrapper_script_path, wrapper_script, 0o700)
    return wrapper_script_path


def uses_dns_proxy(nf: "NetworkFilter") -> bool:
    """Check if the network filter configuration will use the DNS proxy.

    This is used by other modules to determine if they should skip
    binding the host's /etc/resolv.conf (since the DNS proxy creates its own).

    Args:
        nf: NetworkFilter configuration

    Returns:
        True if DNS proxy will be used
    """
    return needs_dns_proxy(nf.hostname_filter) or bool(nf.dns_server)
