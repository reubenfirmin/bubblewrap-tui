"""DNS proxy configuration and launch helpers for dynamic hostname filtering.

Launches the standalone stdlib module ``bui/core/net/dns_proxy_script.py``
with a JSON configuration file inside the pasta network namespace so hostname
filtering handles IP rotation (CDNs, load balancers) without code-generation
templating.
"""

from __future__ import annotations

import ipaddress
import shlex
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from bui.core.model.network_filter import HostnameFilter

DNS_PROXY_SCRIPT_PATH = Path(__file__).parent / "dns_proxy_script.py"


def _validate_dns_server(addr: str) -> str:
    """Validate that ``addr`` is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(addr)
        return addr
    except ValueError:
        raise ValueError(f"Invalid DNS server address: {addr!r}")


def get_host_nameservers() -> list[str]:
    """Read nameservers from the host's ``/etc/resolv.conf``.

    Returns an empty list if none are found (no silent fallback to public DNS).
    """
    resolv_conf = Path("/etc/resolv.conf")
    nameservers: list[str] = []

    try:
        if resolv_conf.exists():
            content = resolv_conf.read_text()
            for line in content.splitlines():
                line = line.strip()
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) >= 2:
                        nameservers.append(parts[1])
    except OSError:
        pass

    return nameservers


def has_host_dns() -> bool:
    """Return True if at least one host nameserver is configured."""
    return len(get_host_nameservers()) > 0


def build_dns_proxy_config(
    hostname_filter: "HostnameFilter",
    upstream_dns: str | None = None,
    upstream_port: int = 53,
    *,
    rules_file: str = "",
    log_file: str = "",
    deny_hosts: list[str] | None = None,
    iptables_path: str = "",
    ip6tables_path: str = "",
    is_multicall: bool = False,
    v4_is_multicall: bool | None = None,
    v6_is_multicall: bool | None = None,
    blocked_cidrs: list[str] | None = None,
    allowed_cidrs: list[str] | None = None,
    ip_mode: str = "off",
) -> dict[str, Any]:
    """Build a JSON-serializable configuration dict for ``dns_proxy_script.py``."""
    from bui.core.model.network_filter import FilterMode
    from bui.core.net.iptables import resolve_family_multicall

    if hostname_filter.mode == FilterMode.WHITELIST:
        mode = "whitelist"
    elif hostname_filter.mode == FilterMode.BLACKLIST:
        mode = "blacklist"
    else:
        mode = "off"

    if upstream_dns is None:
        nameservers = get_host_nameservers()
        if not nameservers:
            raise ValueError(
                "No DNS nameservers configured on host. "
                "Hostname filtering requires working DNS."
            )
        upstream_dns = nameservers[0]

    upstream_dns = _validate_dns_server(upstream_dns)
    effective_deny = list(deny_hosts) if deny_hosts is not None else list(hostname_filter.deny_hosts)
    resolved_v4_mc, resolved_v6_mc = resolve_family_multicall(
        iptables_path or None,
        ip6tables_path or None,
        is_multicall,
    )
    eff_v4_mc = resolved_v4_mc if v4_is_multicall is None else bool(v4_is_multicall)
    eff_v6_mc = resolved_v6_mc if v6_is_multicall is None else bool(v6_is_multicall)

    return {
        "upstream_dns": upstream_dns,
        "upstream_port": int(upstream_port),
        "mode": mode,
        "hosts": list(hostname_filter.hosts),
        "deny_hosts": effective_deny,
        "rules_file": rules_file,
        "log_file": log_file,
        "iptables_path": iptables_path or "",
        "ip6tables_path": ip6tables_path or "",
        "is_multicall": bool(eff_v4_mc or eff_v6_mc),
        "v4_is_multicall": eff_v4_mc,
        "v6_is_multicall": eff_v6_mc,
        "blocked_cidrs": list(blocked_cidrs or []),
        "allowed_cidrs": list(allowed_cidrs or []),
        "ip_mode": str(ip_mode or "off"),
    }


def get_dns_proxy_init_commands(
    config_path: str,
    *,
    pid_file: str | None = None,
    script_path: Path | str | None = None,
    ready_file: str | None = None,
    ready_timeout_ticks: int = 500,
) -> str:
    """Generate shell commands to start ``dns_proxy_script.py`` and await UDP+TCP readiness."""
    quoted_py = shlex.quote(sys.executable)
    quoted_script = shlex.quote(str(script_path if script_path is not None else DNS_PROXY_SCRIPT_PATH))
    quoted_config = shlex.quote(config_path)
    effective_ready = ready_file if ready_file is not None else f"{config_path}.ready"
    quoted_ready = shlex.quote(effective_ready)
    max_ticks = max(1, int(ready_timeout_ticks))
    if pid_file:
        quoted_pid = shlex.quote(pid_file)
        pid_record = (
            '\n(\n'
            '  _bui_stat=$(cat "/proc/$DNS_PROXY_PID/stat" 2>/dev/null || true)\n'
            '  _bui_rest=${_bui_stat##*) }\n'
            '  _bui_start=""\n'
            '  if [ -n "$_bui_rest" ] && [ "$_bui_rest" != "$_bui_stat" ]; then\n'
            '    set -- $_bui_rest\n'
            '    if [ $# -ge 20 ]; then\n'
            '      shift 19\n'
            '      _bui_start="$1"\n'
            '    fi\n'
            '  fi\n'
            '  if [ -n "$_bui_start" ]; then\n'
            f'    printf "%s:%s\\n" "$DNS_PROXY_PID" "$_bui_start" > {quoted_pid}\n'
            '  else\n'
            f'    printf "%s\\n" "$DNS_PROXY_PID" > {quoted_pid}\n'
            '  fi\n'
            ')'
        )
    else:
        pid_record = ""
    return f'''
# DNS Proxy Setup
# Note: /etc/resolv.conf is ro-bind mounted by bwrap pointing to 127.0.0.1

# Remove any stale readiness marker before launching proxy
rm -f {quoted_ready}

# Start DNS proxy in background (isolated mode prevents PYTHONPATH/CWD shadowing, #217;
# --daemon detaches session & ignores SIGINT so foreground PTY Ctrl-C cannot kill it, #307)
{quoted_py} -I {quoted_script} --config {quoted_config} --ready-file {quoted_ready} --daemon </dev/null >/dev/null &
DNS_PROXY_PID=$!{pid_record}

# Wait (bounded) until both UDP and TCP listeners signal readiness (#207)
_bui_dns_wait=0
while [ ! -f {quoted_ready} ]; do
    if ! kill -0 $DNS_PROXY_PID 2>/dev/null; then
        echo "Error: DNS proxy failed to start" >&2
        exit 1
    fi
    if [ "$_bui_dns_wait" -ge {max_ticks} ]; then
        echo "Error: Timed out waiting for DNS proxy listeners" >&2
        kill $DNS_PROXY_PID 2>/dev/null || true
        exit 1
    fi
    sleep 0.01
    _bui_dns_wait=$((_bui_dns_wait + 1))
done
'''


def needs_dns_proxy(hostname_filter: "HostnameFilter") -> bool:
    """Return True if DNS proxy is needed for the given hostname filter."""
    from bui.core.model.network_filter import FilterMode

    if hostname_filter.mode == FilterMode.WHITELIST:
        return True
    if hostname_filter.deny_hosts:
        return True
    return hostname_filter.mode != FilterMode.OFF and len(hostname_filter.hosts) > 0
