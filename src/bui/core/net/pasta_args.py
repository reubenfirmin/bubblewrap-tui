"""pasta command argument generation."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING

from bui.core.net.utils import parse_expose_port_spec

if TYPE_CHECKING:
    from bui.core.model.network_filter import NetworkFilter
    from bui.core.net.dns_forward import DNSForwarding

logger = logging.getLogger(__name__)


def generate_pasta_args(
    nf: "NetworkFilter", pcap_path: Path | None = None,
    dns_forwarding: "DNSForwarding | None" = None,
) -> list[str]:
    """Generate pasta command arguments for spawn mode.

    In spawn mode, pasta creates a new user+network namespace and runs
    the given command inside. This is simpler than attach mode and
    doesn't require special privileges.

    Security: ``pasta`` defaults ``-t``, ``-u``, ``-T``, and ``-U`` to ``auto``
    (auto-forwarding every port bound in the namespace or on the host). We
    explicitly pass ``none`` whenever a direction/protocol has no configured
    forwards so nothing is ever exposed silently, and bind exposed ports to
    loopback (``127.0.0.1``) by default unless an explicit bind address is set.

    Args:
        nf: NetworkFilter configuration
        pcap_path: Path for pcap capture (audit mode only)
        dns_forwarding: Namespace DNS addresses and their host resolvers

    Returns:
        Command arguments for pasta (without the command to run).
    """
    args = [
        "pasta",
        "--config-net",  # Auto-configure networking
        "--foreground",  # Stay in foreground (default backgrounds, breaking terminal)
        "--quiet",  # Suppress output
    ]

    if dns_forwarding:
        for address, upstream in dns_forwarding.servers:
            args.extend(["--dns-forward", address, "--dns-host", upstream])

    # Audit mode: capture traffic to pcap file (--no-splice conflicts with --host-lo-to-ns-lo)
    is_audit = nf.is_audit_mode() and pcap_path is not None
    if is_audit:
        args.append("--no-splice")  # Force traffic through tap for capture
        args.extend(["--pcap", str(pcap_path)])
    else:
        # Always enable loopback translation in non-audit mode so host->sandbox
        # forwards reach services bound to 127.0.0.1/::1 inside the namespace.
        args.append("--host-lo-to-ns-lo")

    # Inbound TCP (sandbox -> host): explicit list or 'none' (override pasta's 'auto' default)
    if nf.port_forwarding.expose_ports:
        for entry in nf.port_forwarding.expose_ports:
            spec = parse_expose_port_spec(entry)
            args.extend(["-t", spec.to_pasta_spec()])
    else:
        args.extend(["-t", "none"])

    # Inbound UDP (sandbox -> host): disable pasta's 'auto' default
    args.extend(["-u", "none"])

    # Outbound TCP (host -> sandbox): explicit list or 'none' (override pasta's 'auto' default)
    if nf.port_forwarding.host_ports:
        for port in nf.port_forwarding.host_ports:
            args.extend(["-T", str(port)])
    else:
        args.extend(["-T", "none"])

    # Outbound UDP (host -> sandbox): disable pasta's 'auto' default
    args.extend(["-U", "none"])

    # The "--" separator and command will be added by caller
    return args


def prepare_bwrap_command(cmd: list[str], tmp_dir: str) -> list[str]:
    """Prepare bwrap command for pasta execution.

    Modifies the command to:
    - Remove ``--unshare-net`` (pasta provides the network namespace)
    - Add ``--ro-bind`` for ``resolv.conf`` if generated inside ``tmp_dir``

    Security: ``tmp_dir`` itself is NEVER bind-mounted into ``bwrap``. It holds
    host-trusted wrapper/control files (``wrapper.sh``, ``dns_proxy.pid``,
    ``dns_rules.json``, ``dns_log.jsonl``, ``net_state.json``) that must stay
    inaccessible to the sandboxed process.

    Note: We KEEP ``--unshare-user`` and ``--disable-userns`` for namespace isolation.
    """
    # Remove --unshare-net since pasta provides the network namespace
    cmd = [arg for arg in cmd if arg != "--unshare-net"]

    # If a generated resolv.conf exists in tmp_dir, ro-bind ONLY that single file
    resolv_conf_path = Path(tmp_dir) / "resolv.conf"
    if resolv_conf_path.exists():
        try:
            separator_idx = cmd.index("--")
            cmd.insert(separator_idx, "--ro-bind")
            cmd.insert(separator_idx + 1, str(resolv_conf_path))
            cmd.insert(separator_idx + 2, "/etc/resolv.conf")
        except ValueError:
            cmd.extend(["--ro-bind", str(resolv_conf_path), "/etc/resolv.conf"])

    return cmd
