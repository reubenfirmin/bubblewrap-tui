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
        from bui.core.net.iptables import validate_host_port

        for port in nf.port_forwarding.host_ports:
            args.extend(["-T", str(validate_host_port(port))])
    else:
        args.extend(["-T", "none"])

    # Outbound UDP (host -> sandbox): disable pasta's 'auto' default
    args.extend(["-U", "none"])

    # The "--" separator and command will be added by caller
    return args


def prepare_bwrap_command(cmd: list[str], tmp_dir: str) -> list[str]:
    """Prepare bwrap command for pasta execution using arity-aware option parsing (#307).

    Modifies the command to:
    - Remove real ``--unshare-net`` flags from bwrap options (pasta provides the network namespace)
      without touching option values such as ``--setenv FOO --unshare-net``
    - Enforce nested user-namespace isolation (``--unshare-user``), PID namespace isolation
      (``--unshare-pid``, #359), and ``--cap-drop ALL`` as real flags (never satisfied by
      option values) so the sandbox NEVER inherits ``pasta``'s UID 0 / ``CAP_NET_ADMIN`` /
      ``CAP_SYS_ADMIN`` and cannot see or signal ``control_server.py`` or ``dns_proxy_script.py``
    - Add ``--ro-bind`` for ``resolv.conf`` if generated inside ``tmp_dir``

    Security: ``tmp_dir`` itself is NEVER bind-mounted into ``bwrap``. It holds
    host-trusted launch-plan/control files (``launch.json``, ``dns_proxy.pid``,
    ``dns_rules.json``, ``dns_log.jsonl``, ``net_state.json``) that must stay
    inaccessible to the sandboxed process.
    """
    from bui.core.primitives.bwrap_argv import BwrapOption, ParsedBwrapArgv, parse_bwrap_argv

    parsed = parse_bwrap_argv(cmd)
    kept_opts = [opt for opt in parsed.options if opt.flag != "--unshare-net"]

    has_unshare_user = any(opt.flag == "--unshare-user" for opt in kept_opts)
    has_unshare_pid = any(opt.flag == "--unshare-pid" for opt in kept_opts)
    has_uid = any(opt.flag == "--uid" for opt in kept_opts)
    has_gid = any(opt.flag == "--gid" for opt in kept_opts)
    has_cap_drop_all = any(
        opt.flag == "--cap-drop" and opt.args == ("ALL",) for opt in kept_opts
    )

    # Enforce --unshare-user, --unshare-pid (#359), and --cap-drop ALL inside pasta's
    # userns so the sandbox cannot flush iptables, forge SO_MARK, retain CAP_SYS_ADMIN,
    # or see/signal pasta's control_server.py / dns_proxy_script.py daemons.
    injected: list[BwrapOption] = []
    if not has_unshare_user:
        injected.append(BwrapOption("--unshare-user"))
        if not has_uid:
            injected.append(BwrapOption("--uid", ("1000",)))
        if not has_gid:
            injected.append(BwrapOption("--gid", ("1000",)))
    if not has_unshare_pid:
        injected.append(BwrapOption("--unshare-pid"))
    if not has_cap_drop_all:
        injected.append(BwrapOption("--cap-drop", ("ALL",)))

    final_opts = [*injected, *kept_opts]

    # If a generated resolv.conf exists in tmp_dir, ro-bind ONLY that single file
    resolv_conf_path = Path(tmp_dir) / "resolv.conf"
    if resolv_conf_path.exists():
        final_opts.append(BwrapOption("--ro-bind", (str(resolv_conf_path), "/etc/resolv.conf")))

    return ParsedBwrapArgv(
        binary=parsed.binary,
        options=tuple(final_opts),
        tail=parsed.tail,
    ).to_argv()
