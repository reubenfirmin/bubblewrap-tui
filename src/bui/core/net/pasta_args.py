"""pasta command argument generation."""

from __future__ import annotations

import functools
import logging
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Collection

from bui.core.net.utils import ExposePortSpec, parse_expose_port_spec

if TYPE_CHECKING:
    from bui.core.model.network_filter import NetworkFilter
    from bui.core.net.dns_forward import DNSForwarding

logger = logging.getLogger(__name__)


@functools.lru_cache(maxsize=1)
def pasta_supports_scoped_auto() -> bool:
    """Return True if the installed ``pasta`` binary supports port-scoped ``,auto`` specs.

    Modern ``pasta`` supports ``-t 127.0.0.1/8765,auto`` so ports are only bound
    on the host when a process inside the namespace actually listens on them
    (avoiding startup EADDRINUSE crashes and automatically binding/retrying once
    both the sandbox listener is up and the host port is free).
    """
    pasta_bin = shutil.which("pasta")
    if not pasta_bin:
        return False
    try:
        res = subprocess.run(
            [pasta_bin, "--help"],
            capture_output=True,
            text=True,
            timeout=2.0,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return ",auto" in (res.stdout + res.stderr)


def generate_pasta_args(
    nf: "NetworkFilter", pcap_path: Path | None = None,
    dns_forwarding: "DNSForwarding | None" = None,
    *,
    ipv4_only: bool = False,
    auto_expose: bool | None = None,
    skip_expose_specs: Collection[ExposePortSpec] = (),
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
        ipv4_only: Disable IPv6 in pasta (defense-in-depth when ip6tables unavailable)

    Returns:
        Command arguments for pasta (without the command to run).
    """
    args = [
        "pasta",
        "--config-net",  # Auto-configure networking
        "--foreground",  # Stay in foreground (default backgrounds, breaking terminal)
        "--quiet",  # Suppress output
        "--map-host-loopback", "none",  # Never translate gateway/address to host loopback
    ]
    if ipv4_only:
        args.append("--ipv4-only")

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

    # Inbound TCP (sandbox -> host): explicit list or 'none' (override pasta's 'auto' default).
    # Prefer port-scoped ',auto' when supported so pasta binds on demand once a
    # sandbox process listens (and retries automatically if the host port is
    # currently busy instead of failing at launch).
    use_auto_expose = pasta_supports_scoped_auto() if auto_expose is None else auto_expose
    skip_set = set(skip_expose_specs)
    active_expose: list[ExposePortSpec] = []
    for entry in nf.port_forwarding.expose_ports:
        spec = parse_expose_port_spec(entry)
        if not use_auto_expose and spec in skip_set:
            continue
        active_expose.append(spec)

    if active_expose:
        for spec in active_expose:
            args.extend(["-t", spec.to_pasta_spec(auto=use_auto_expose)])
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


def _has_cap_drop_all(bwrap_opts: list[str]) -> bool:
    """Return True if ``--cap-drop ALL`` appears in ``bwrap_opts``."""
    for i in range(len(bwrap_opts) - 1):
        if bwrap_opts[i] == "--cap-drop" and bwrap_opts[i + 1] == "ALL":
            return True
    return False


def prepare_bwrap_command(cmd: list[str], tmp_dir: str) -> list[str]:
    """Prepare bwrap command for pasta execution.

    Modifies the command to:
    - Remove ``--unshare-net`` from bwrap options (pasta provides the network namespace)
    - Enforce nested user-namespace isolation (``--unshare-user``) and ``--cap-drop ALL``
      so the sandbox NEVER inherits ``pasta``'s UID 0 / ``CAP_NET_ADMIN`` / ``CAP_SYS_ADMIN``
    - Add ``--ro-bind`` for ``resolv.conf`` if generated inside ``tmp_dir``

    Security: ``tmp_dir`` itself is NEVER bind-mounted into ``bwrap``. It holds
    host-trusted wrapper/control files (``wrapper.sh``, ``dns_proxy.pid``,
    ``dns_rules.json``, ``dns_log.jsonl``, ``net_state.json``) that must stay
    inaccessible to the sandboxed process.
    """
    if "--" in cmd:
        sep_idx = cmd.index("--")
        bwrap_opts = [arg for arg in cmd[:sep_idx] if arg != "--unshare-net"]
        tail = list(cmd[sep_idx:])
    else:
        bwrap_opts = [arg for arg in cmd if arg != "--unshare-net"]
        tail = []

    # Enforce --unshare-user and --cap-drop ALL inside pasta's userns so the
    # sandbox cannot flush iptables, forge SO_MARK, or retain CAP_SYS_ADMIN.
    injected: list[str] = []
    if "--unshare-user" not in bwrap_opts:
        injected.append("--unshare-user")
        if "--uid" not in bwrap_opts:
            injected.extend(["--uid", "1000"])
        if "--gid" not in bwrap_opts:
            injected.extend(["--gid", "1000"])
    if not _has_cap_drop_all(bwrap_opts):
        injected.extend(["--cap-drop", "ALL"])

    if injected and bwrap_opts:
        bwrap_opts = [bwrap_opts[0], *injected, *bwrap_opts[1:]]
    elif injected:
        bwrap_opts = [*injected, *bwrap_opts]

    # If a generated resolv.conf exists in tmp_dir, ro-bind ONLY that single file
    resolv_conf_path = Path(tmp_dir) / "resolv.conf"
    if resolv_conf_path.exists():
        bwrap_opts.extend(["--ro-bind", str(resolv_conf_path), "/etc/resolv.conf"])

    return bwrap_opts + tail
