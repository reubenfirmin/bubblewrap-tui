"""Network filtering validation and structured pasta launch-plan generation (#344)."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import resource
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from bui.core.model.network_filter import NetworkFilter
    from bui.core.net.dns_forward import DNSForwarding

from bui.core.fileutils import write_file_atomic
from bui.core.model.errors import BuiError
from bui.core.net.dns_proxy import DNS_PROXY_SCRIPT_PATH, build_dns_proxy_config, needs_dns_proxy

PASTA_BOOTSTRAP_SCRIPT = Path(__file__).resolve().parent / "pasta_bootstrap.py"
LAUNCH_PLAN_FILENAME = "launch.json"


class FilteringRequirementError(BuiError):
    """Raised when required host firewall binaries (iptables/ip6tables) are missing (#273)."""


@dataclass(frozen=True)
class _DnsProxyFiles:
    """File paths and structured bootstrap config created for the local DNS proxy."""

    rules_path: Path | None = None
    pid_path: Path | None = None
    log_path: Path | None = None
    dns_proxy_plan: dict[str, Any] | None = None


def resolve_pasta_python_executable() -> str:
    """Return a resolved Python executable runnable directly under ``pasta``'s SELinux domain (#344).

    All scripts executed inside ``pasta``'s namespace (``pasta_bootstrap.py``,
    ``dns_proxy_script.py``, ``control_server.py``, ``secrets_handoff.py``) are
    pure-stdlib Python run under ``-I``. Under SELinux ``pasta_t`` (e.g. Fedora),
    ``pasta`` can ``execve()`` system binaries labeled ``bin_t`` (``/usr/bin/python3*``)
    but receives ``EACCES`` when asked to exec a venv symlink in ``/tmp``
    (``user_tmp_t``) or a user-home standalone toolchain (``user_home_t`` /
    ``data_home_t``).
    """
    real = os.path.realpath(sys.executable)
    if real.startswith(("/usr/", "/bin/", "/sbin/")):
        return real
    for candidate in ("/usr/bin/python3", "/bin/python3"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return os.path.realpath(candidate)
    return real


def build_pasta_bootstrap_cmd(plan_path: Path) -> list[str]:
    """Return the argv to invoke the packaged ``pasta_bootstrap.py`` under ``pasta --`` (#344)."""
    return [
        resolve_pasta_python_executable(),
        "-I",
        str(PASTA_BOOTSTRAP_SCRIPT),
        "--config",
        str(plan_path),
    ]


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
    """Write DNS proxy config/rules/resolv.conf files and return structured bootstrap plan."""
    dns_rules_path: Path | None = None
    dns_pid_path: Path | None = None
    dns_log_path: Path | None = None
    dns_proxy_plan: dict[str, Any] | None = None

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

        from bui.core.net.iptables import resolve_family_multicall

        v4_mc, v6_mc = resolve_family_multicall(iptables_path, ip6tables_path, is_multicall)
        dns_proxy_cfg = build_dns_proxy_config(
            nf.hostname_filter,
            upstream_dns=upstream,
            rules_file=str(dns_rules_path) if dns_rules_path else "",
            log_file=str(dns_log_path) if dns_log_path else "",
            deny_hosts=deny_hosts,
            iptables_path=iptables_path,
            ip6tables_path=ip6tables_path or "",
            is_multicall=v4_mc,
            v4_is_multicall=v4_mc,
            v6_is_multicall=v6_mc,
            blocked_cidrs=blocked_cidrs,
            allowed_cidrs=allowed_cidrs,
            ip_mode=nf.ip_filter.mode.value,
        )
        write_file_atomic(dns_config_path, json.dumps(dns_proxy_cfg), 0o600)
        dns_proxy_plan = {
            "python_executable": resolve_pasta_python_executable(),
            "script_path": str(DNS_PROXY_SCRIPT_PATH),
            "config_path": str(dns_config_path),
            "ready_path": f"{dns_config_path}.ready",
            "pid_path": str(dns_pid_path) if dns_pid_path else None,
            "ready_timeout_seconds": 5.0,
        }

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
        dns_proxy_plan=dns_proxy_plan,
    )


def _build_control_server_plan(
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
) -> dict[str, Any] | None:
    """Write initial live-control state (0600) and return structured control-server launch data.

    The per-instance ``auth_token`` is written ONLY to the private token file
    (mode ``0600`` inside ``$XDG_STATE_HOME/bui/runtime/tokens/``); it is NEVER
    written to ``net_state.json`` or ``launch.json`` (#367). Validates the
    Linux ``AF_UNIX`` 104-byte path limit pre-launch and configures a readiness
    marker so startup failures fail closed (#365).
    """
    if control_socket_path is None:
        return None

    encoded_sock = os.fsencode(str(control_socket_path))
    if len(encoded_sock) > 104:
        raise ValueError(
            f"Control socket path exceeds Linux AF_UNIX 104-byte limit "
            f"({len(encoded_sock)} bytes): {control_socket_path}"
        )

    import secrets as _secrets
    from bui.core.fileutils import ensure_private_dir, write_text_atomic_replace
    from bui.core.net.iptables import resolve_family_multicall, validate_host_port
    from bui.core.net.port_forwarder import get_net_control_token_path

    state_path = tmp_path / "net_state.json"
    ready_path = tmp_path / "control_server.ready"
    recorded_expose_ports = (
        list(active_expose_ports)
        if active_expose_ports is not None
        else list(nf.port_forwarding.expose_ports)
    )
    validated_host_ports = [validate_host_port(p) for p in nf.port_forwarding.host_ports]
    v4_mc, v6_mc = resolve_family_multicall(iptables_path, ip6tables_path, is_multicall)
    auth_token = _secrets.token_hex(32)
    token_path = get_net_control_token_path(control_socket_path)
    ensure_private_dir(token_path.parent)
    write_text_atomic_replace(token_path, auth_token + "\n", 0o600, private_dir=True)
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
            "host_ports": validated_host_ports,
            "allow_loopback": getattr(nf, "allow_loopback", None),
            "auth_token_file": str(token_path),
        }),
        0o600,
    )
    server_script = Path(__file__).resolve().parent / "control_server.py"
    ctrl_args = [
        "--socket",
        str(control_socket_path),
        "--iptables",
        iptables_path,
        "--init-state",
        str(state_path),
        "--ready-file",
        str(ready_path),
    ]
    if ip6tables_path:
        ctrl_args.extend(["--ip6tables", ip6tables_path])
    if v4_mc and (not ip6tables_path or v6_mc):
        ctrl_args.append("--multicall")
    else:
        if v4_mc:
            ctrl_args.append("--v4-multicall")
        if v6_mc:
            ctrl_args.append("--v6-multicall")
    if dns_files.rules_path:
        ctrl_args.extend(["--rules-file", str(dns_files.rules_path)])
    if dns_files.pid_path:
        ctrl_args.extend(["--dns-pid-file", str(dns_files.pid_path)])
    if dns_files.log_path:
        ctrl_args.extend(["--dns-log", str(dns_files.log_path)])
    ctrl_args.extend(["--cleanup-dir", str(tmp_path), "--daemon"])
    return {
        "python_executable": resolve_pasta_python_executable(),
        "script_path": str(server_script),
        "args": ctrl_args,
        "ready_path": str(ready_path),
        "ready_timeout_seconds": 5.0,
    }


def _validate_bwrap_isolation(bwrap_cmd: list[str]) -> None:
    """Enforce fail-closed nested userns + PID isolation + full capability drop inside pasta (#307, #359)."""
    from bui.core.primitives.bwrap_argv import parse_bwrap_argv

    parsed = parse_bwrap_argv(bwrap_cmd)
    if parsed.has_flag("--args") or parsed.has_flag("--not-a-security-boundary"):
        raise ValueError(
            "Refusing to run pasta network filter with opaque --args or --not-a-security-boundary"
        )
    forbidden_overrides = [
        flag
        for flag in ("--cap-add", "--userns", "--userns2", "--pidns")
        if parsed.has_flag(flag)
    ]
    if forbidden_overrides:
        raise ValueError(
            "Refusing to run pasta network filter with forbidden namespace/capability override(s): "
            + ", ".join(forbidden_overrides)
        )
    if (
        not parsed.has_flag("--unshare-user")
        or not parsed.has_flag("--unshare-pid")
        or not parsed.has_option("--cap-drop", "ALL")
    ):
        raise ValueError(
            "Refusing to run pasta network filter without --unshare-user, --unshare-pid, and --cap-drop ALL"
        )


@dataclass(frozen=True)
class PreparedPastaBwrapFds:
    """Structured FD 8 (seccomp) and FD 9 (secrets) wiring for ``pasta_bootstrap.py`` (#344)."""

    bwrap_cmd: list[str]
    seccomp_filter_path: str | None
    secrets_file_path: str | None
    use_memfd_handoff: bool
    exec_argv: list[str]


def prepare_pasta_bwrap_fds(
    bwrap_cmd: list[str],
    seccomp_filter_path: str | None,
    *,
    secrets_handoff_socket: Path | None = None,
    secrets_handoff_token_file: Path | None = None,
) -> PreparedPastaBwrapFds:
    """Attach FD 8 (seccomp BPF) and FD 9 (secrets / memfd handoff) without shell generation (#273, #320, #344)."""
    from bui.core.compartments.secrets import (
        SANDBOX_SECRETS_MEMFD_SENTINEL,
        SANDBOX_SECRETS_PATH,
    )
    from bui.core.primitives.bwrap_argv import BwrapOption, ParsedBwrapArgv, parse_bwrap_argv

    parsed = parse_bwrap_argv(bwrap_cmd)
    options = list(parsed.options)
    effective_seccomp = seccomp_filter_path or None
    if effective_seccomp:
        options.insert(0, BwrapOption("--seccomp", ("8",)))

    secrets_file_path: str | None = None
    use_memfd_handoff = False
    # Match only the trailing internal secrets --ro-bind so an earlier bind can never hijack FD 9 (#343).
    secrets_opt_idx: int | None = None
    for idx in range(len(options) - 1, -1, -1):
        opt = options[idx]
        if opt.flag == "--ro-bind" and len(opt.args) == 2 and opt.args[1] == SANDBOX_SECRETS_PATH:
            secrets_opt_idx = idx
            break
    rewritten_opts: list[BwrapOption] = []
    for idx, opt in enumerate(options):
        if idx == secrets_opt_idx:
            host_secrets_path = opt.args[0]
            if host_secrets_path == SANDBOX_SECRETS_MEMFD_SENTINEL:
                if secrets_handoff_socket is None:
                    raise ValueError("Missing secrets handoff socket for memfd secrets sentinel")
                use_memfd_handoff = True
            else:
                secrets_file_path = host_secrets_path
            rewritten_opts.append(BwrapOption("--perms", ("0600",)))
            rewritten_opts.append(BwrapOption("--file", ("9", SANDBOX_SECRETS_PATH)))
        else:
            rewritten_opts.append(opt)

    wrapped = ParsedBwrapArgv(
        binary=parsed.binary,
        options=tuple(rewritten_opts),
        tail=parsed.tail,
    ).to_argv()

    if use_memfd_handoff and secrets_handoff_socket is not None:
        from bui.core.net.secrets_handoff import SECRETS_HANDOFF_SCRIPT

        exec_argv = [
            resolve_pasta_python_executable(),
            "-I",
            str(SECRETS_HANDOFF_SCRIPT),
            "--recv-exec",
            str(secrets_handoff_socket),
            "9",
        ]
        if secrets_handoff_token_file is not None:
            exec_argv.extend(["--token-file", str(secrets_handoff_token_file)])
        exec_argv.extend(["--", *wrapped])
    else:
        exec_argv = list(wrapped)

    return PreparedPastaBwrapFds(
        bwrap_cmd=wrapped,
        seccomp_filter_path=effective_seccomp,
        secrets_file_path=secrets_file_path,
        use_memfd_handoff=use_memfd_handoff,
        exec_argv=exec_argv,
    )


def _build_firewall_plan(
    nf: "NetworkFilter",
    iptables_path: str,
    ip6tables_path: str | None,
    is_multicall: bool,
    dns_forwarding: "DNSForwarding | None",
    *,
    force_dns_proxy: bool,
) -> dict[str, Any]:
    from bui.core.net.iptables import (
        DNS_ALLOW_CHAIN,
        DNS_DENY_CHAIN,
        generate_iptables_arg_lists,
        resolve_family_multicall,
    )

    v4_rules, v6_rules = generate_iptables_arg_lists(
        nf,
        dns_forwarding,
        force_dns_proxy=force_dns_proxy,
    )
    create_dns_allow = bool(
        force_dns_proxy
        or any(DNS_ALLOW_CHAIN in r for r in v4_rules)
        or any(DNS_ALLOW_CHAIN in r for r in v6_rules)
    )
    create_dns_deny = bool(
        force_dns_proxy
        or any(DNS_DENY_CHAIN in r for r in v4_rules)
        or any(DNS_DENY_CHAIN in r for r in v6_rules)
    )
    v4_mc, v6_mc = resolve_family_multicall(iptables_path, ip6tables_path, is_multicall)
    return {
        "iptables_path": iptables_path,
        "ip6tables_path": ip6tables_path,
        "is_multicall": bool(v4_mc or v6_mc),
        "v4_is_multicall": v4_mc,
        "v6_is_multicall": v6_mc,
        "v4_rules": v4_rules,
        "v6_rules": v6_rules if ip6tables_path else [],
        "create_dns_allow_chain": create_dns_allow,
        "create_dns_deny_chain": create_dns_deny,
    }


def create_launch_plan(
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
    restore_sigint: bool = False,
) -> Path:
    """Write a private ``0600`` ``launch.json`` plan for packaged ``pasta_bootstrap.py`` (#344).

    Generates zero temporary executable shell scripts. Runs inside ``pasta``'s
    user+network namespace via::

        pasta ... -- <abs-python> -I <installed-pasta_bootstrap.py> --config <launch.json>

    Returns:
        Path to the written ``launch.json`` file (mode ``0600``).
    """
    from bui.core.net.pasta_args import prepare_bwrap_command
    from bui.core.net.secrets_handoff import create_private_helper_dir

    if tmp_path is None:
        tmp_path = create_private_helper_dir("bui-net-")

    plan_path = tmp_path / LAUNCH_PLAN_FILENAME

    enable_dns_proxy = (
        needs_dns_proxy(nf.hostname_filter)
        or bool(nf.dns_server)
        or (control_socket_path is not None and dns_forwarding is not None)
    )

    firewall_plan = _build_firewall_plan(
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
    control_plan = _build_control_server_plan(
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
    prepared_fds = prepare_pasta_bwrap_fds(
        bwrap_cmd,
        seccomp_filter_path,
        secrets_handoff_socket=secrets_handoff_socket,
        secrets_handoff_token_file=secrets_handoff_token_file,
    )

    plan = {
        "schema_version": 1,
        "mode": "filter",
        "firewall": firewall_plan,
        "dns_proxy": dns_files.dns_proxy_plan,
        "control_server": control_plan,
        "seccomp_filter_path": prepared_fds.seccomp_filter_path,
        "secrets_file_path": prepared_fds.secrets_file_path,
        "cgroup_payload": True,
        "restore_sigint": bool(restore_sigint),
        "restore_umask": None,
        "restore_fsize_soft": None,
        "exec_argv": prepared_fds.exec_argv,
    }
    write_file_atomic(plan_path, json.dumps(plan, separators=(",", ":")), 0o600)
    return plan_path


def create_audit_launch_plan(
    bwrap_cmd: list[str],
    tmp_path: Path,
    *,
    seccomp_filter_path: str | None = None,
    firewall_plan: dict[str, Any] | None = None,
    dns_proxy_plan: dict[str, Any] | None = None,
    restore_umask: int | None = None,
    restore_fsize_soft: int | None = None,
    secrets_handoff_socket: Path | None = None,
    secrets_handoff_token_file: Path | None = None,
) -> tuple[list[str], Path | None]:
    """Write a private ``0600`` ``launch.json`` plan for Audit mode ``pasta_bootstrap.py`` (#344).

    Returns ``(display_bwrap_cmd, plan_path_or_none)``. When no bootstrap setup
    (firewall, DNS proxy, FDs, or Audit limit restoration) is needed, returns
    ``(bwrap_cmd, None)`` so the caller can invoke ``bwrap`` directly.
    """
    prepared_fds = prepare_pasta_bwrap_fds(
        bwrap_cmd,
        seccomp_filter_path,
        secrets_handoff_socket=secrets_handoff_socket,
        secrets_handoff_token_file=secrets_handoff_token_file,
    )
    has_fd_rewrites = bool(
        prepared_fds.seccomp_filter_path
        or prepared_fds.secrets_file_path
        or prepared_fds.use_memfd_handoff
    )
    if (
        firewall_plan is None
        and dns_proxy_plan is None
        and not has_fd_rewrites
        and restore_umask is None
        and restore_fsize_soft is None
    ):
        return bwrap_cmd, None

    encoded_fsize: int | None = None
    if restore_fsize_soft is not None:
        encoded_fsize = -1 if restore_fsize_soft == resource.RLIM_INFINITY else int(restore_fsize_soft)

    plan_path = tmp_path / LAUNCH_PLAN_FILENAME
    plan = {
        "schema_version": 1,
        "mode": "audit",
        "firewall": firewall_plan,
        "dns_proxy": dns_proxy_plan,
        "control_server": None,
        "seccomp_filter_path": prepared_fds.seccomp_filter_path,
        "secrets_file_path": prepared_fds.secrets_file_path,
        "cgroup_payload": False,
        "restore_sigint": False,
        "restore_umask": restore_umask,
        "restore_fsize_soft": encoded_fsize,
        "exec_argv": prepared_fds.exec_argv,
    }
    write_file_atomic(plan_path, json.dumps(plan, separators=(",", ":")), 0o600)
    return prepared_fds.bwrap_cmd, plan_path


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
