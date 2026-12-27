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
    blocked_cidrs: list[str] | None = None,
    allowed_cidrs: list[str] | None = None,
) -> dict[str, Any]:
    """Build a JSON-serializable configuration dict for ``dns_proxy_script.py``."""
    from bui.core.model.network_filter import FilterMode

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
        "is_multicall": bool(is_multicall),
        "blocked_cidrs": list(blocked_cidrs or []),
        "allowed_cidrs": list(allowed_cidrs or []),
    }


def get_dns_proxy_init_commands(
    config_path: str,
    *,
    pid_file: str | None = None,
    script_path: Path | str | None = None,
) -> str:
    """Generate shell commands to start ``dns_proxy_script.py`` in the wrapper script."""
    quoted_py = shlex.quote(sys.executable)
    quoted_script = shlex.quote(str(script_path if script_path is not None else DNS_PROXY_SCRIPT_PATH))
    quoted_config = shlex.quote(config_path)
    pid_record = f'\necho "$DNS_PROXY_PID" > {shlex.quote(pid_file)}' if pid_file else ""
    return f'''
# DNS Proxy Setup
# Note: /etc/resolv.conf is ro-bind mounted by bwrap pointing to 127.0.0.1

# Start DNS proxy in background
{quoted_py} {quoted_script} --config {quoted_config} &
DNS_PROXY_PID=$!{pid_record}

# Give proxy time to bind (port 53 binding is fast)
sleep 0.1

# Verify proxy is running
if ! kill -0 $DNS_PROXY_PID 2>/dev/null; then
    echo "Error: DNS proxy failed to start" >&2
    exit 1
fi
'''


def needs_dns_proxy(hostname_filter: "HostnameFilter") -> bool:
    """Return True if DNS proxy is needed for the given hostname filter."""
    from bui.core.model.network_filter import FilterMode

    return hostname_filter.mode != FilterMode.OFF and len(hostname_filter.hosts) > 0
