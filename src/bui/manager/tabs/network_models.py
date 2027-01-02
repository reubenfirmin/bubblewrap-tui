"""Pure data models, polling helpers, and formatters for the live Network tab."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rich.text import Text

from bui.core.compartments import Compartment
from bui.core.fileutils import sanitize_terminal_text
from bui.core.net import (
    ExposePortSpec,
    NetControlError,
    connect_instance_net_control,
    list_instance_forwards,
    parse_expose_port_spec,
)
from bui.core.runtime import (
    InstanceSnapshot,
    ListeningPort,
    format_byte_rate,
    format_bytes,
    inspect_compartment_ports,
)


@dataclass
class NetworkPollData:
    """Thread-safe snapshot of live firewall/DNS state, open ports, and host forwards."""

    net_statuses: list[tuple[InstanceSnapshot, dict[str, Any]]] = field(default_factory=list)
    dns_log_rows: list[tuple[InstanceSnapshot, dict[str, Any]]] = field(default_factory=list)
    listening_ports: list[ListeningPort] = field(default_factory=list)
    live_forwards: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    control_errors: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class PortRow:
    """Unified row displayed in the Network tab's Listening Ports & Forwards table."""

    proto: str
    sandbox_port: int
    sandbox_display: str
    dial_address: str
    process_label: str
    instance_id: str
    network_mode: str
    listening: ListeningPort | None = None
    live_forward: dict[str, Any] | None = None
    static_spec: ExposePortSpec | None = None
    persisted_spec: ExposePortSpec | None = None
    seen_seq: int = 0

    @property
    def row_key(self) -> tuple[str, str, str, int]:
        return (self.instance_id, self.proto, self.sandbox_display, self.sandbox_port)


def poll_network_data(
    snapshots: list[InstanceSnapshot],
    *,
    limit: int = 200,
    proc_root: Path = Path("/proc"),
    running_dir: Path | None = None,
) -> NetworkPollData:
    """Fetch live status, DNS log, listening ports, and active host forwards (thread-safe).

    Uses a single ``status_with_log`` round-trip per controllable instance and
    skips paused instances so frozen cgroups cannot stall.
    """
    net_statuses: list[tuple[InstanceSnapshot, dict[str, Any]]] = []
    dns_log_rows: list[tuple[InstanceSnapshot, dict[str, Any]]] = []
    live_forwards: dict[str, list[dict[str, Any]]] = {}
    control_errors: list[tuple[str, str]] = []

    controllable = [s for s in snapshots if s.instance.net_control_socket]
    for snap in controllable:
        try:
            client = connect_instance_net_control(snap.instance)
            client.timeout = 0.25 if snap.status == "paused" else 0.75
            st, entries = client.status_with_log(limit=limit)
            net_statuses.append((snap, st))
            for entry in entries:
                dns_log_rows.append((snap, entry))
        except NetControlError as exc:
            if snap.status != "paused":
                control_errors.append((snap.instance.instance_id, str(exc) or type(exc).__name__))

        fwds = list_instance_forwards(snap.instance, running_dir=running_dir, timeout=0.5)
        if fwds:
            live_forwards[snap.instance.instance_id] = fwds

    dns_log_rows.sort(key=lambda item: float(item[1].get("ts", 0.0)), reverse=True)
    listening_ports = inspect_compartment_ports(snapshots, proc_root=proc_root)
    return NetworkPollData(
        net_statuses=net_statuses,
        dns_log_rows=dns_log_rows,
        listening_ports=listening_ports,
        live_forwards=live_forwards,
        control_errors=control_errors,
    )


def parsed_persisted_specs(compartment: Compartment | None) -> list[ExposePortSpec]:
    """Parse valid ``expose_ports`` specs from a compartment configuration."""
    if compartment is None:
        return []
    specs: list[ExposePortSpec] = []
    for raw in compartment.network.expose_ports:
        try:
            specs.append(parse_expose_port_spec(raw))
        except ValueError:
            continue
    return specs


class PortOrderTracker:
    """Track live port discovery order so newly opened sockets float to row 0."""

    def __init__(self) -> None:
        self._initialized: bool = False
        self._seen_seq: int = 0
        self._first_seen: dict[tuple[str, str, str, int, int], int] = {}

    def build_rows(
        self,
        *,
        compartment: Compartment | None,
        has_snapshots: bool,
        net_statuses: list[tuple[InstanceSnapshot, dict[str, Any]]],
        listening_ports: list[ListeningPort],
        live_forwards: dict[str, list[dict[str, Any]]],
    ) -> list[PortRow]:
        """Combine live listening ports, active forwards, static forwards, and persisted specs."""
        persisted_specs = parsed_persisted_specs(compartment)
        persisted_by_sp: dict[int, ExposePortSpec] = {s.sandbox_port: s for s in persisted_specs}

        static_by_inst: dict[str, dict[int, ExposePortSpec]] = {}
        for snap, st in net_statuses:
            inst_map: dict[int, ExposePortSpec] = {}
            for raw in st.get("ports", {}).get("static_expose_ports", []):
                try:
                    sp = parse_expose_port_spec(raw)
                    inst_map[sp.sandbox_port] = sp
                except ValueError:
                    continue
            static_by_inst[snap.instance.instance_id] = inst_map

        live_by_inst: dict[str, dict[int, dict[str, Any]]] = {
            iid: {int(f["sandbox_port"]): f for f in fwds}
            for iid, fwds in live_forwards.items()
        }

        rows: list[PortRow] = []
        matched_live: set[tuple[str, int]] = set()
        matched_persisted: set[int] = set()
        active_seen_keys: set[tuple[str, str, str, int, int]] = set()

        for lp in listening_ports:
            iid = lp.instance_id
            live_fwd = live_by_inst.get(iid, {}).get(lp.port) if lp.base_proto == "tcp" else None
            static_sp = static_by_inst.get(iid, {}).get(lp.port) if lp.base_proto == "tcp" else None
            persisted_sp = persisted_by_sp.get(lp.port) if lp.base_proto == "tcp" else None
            if live_fwd is not None:
                matched_live.add((iid, lp.port))
            if persisted_sp is not None:
                matched_persisted.add(lp.port)

            seen_key = (iid, lp.proto, lp.address, lp.port, lp.inode)
            active_seen_keys.add(seen_key)
            if seen_key not in self._first_seen:
                if self._initialized:
                    self._seen_seq += 1
                    self._first_seen[seen_key] = self._seen_seq
                else:
                    self._first_seen[seen_key] = 0

            safe_proc = sanitize_terminal_text(lp.process_name)
            proc_label = f"{safe_proc} ({lp.pid})" if lp.pid is not None else safe_proc
            rows.append(
                PortRow(
                    proto=sanitize_terminal_text(lp.proto),
                    sandbox_port=lp.port,
                    sandbox_display=sanitize_terminal_text(lp.display_addr),
                    dial_address=sanitize_terminal_text(lp.dial_address),
                    process_label=proc_label,
                    instance_id=sanitize_terminal_text(iid),
                    network_mode=sanitize_terminal_text(lp.network_mode),
                    listening=lp,
                    live_forward=live_fwd,
                    static_spec=static_sp,
                    persisted_spec=persisted_sp,
                    seen_seq=self._first_seen[seen_key],
                )
            )

        # Prune closed sockets so a port that closes and reopens later floats to the top
        for stale_key in list(self._first_seen):
            if stale_key not in active_seen_keys:
                del self._first_seen[stale_key]
        if has_snapshots:
            self._initialized = True

        # Include active live forwards whose sandbox server isn't currently listening
        for iid, fwds in sorted(live_forwards.items()):
            for fwd in fwds:
                sp = int(fwd["sandbox_port"])
                if (iid, sp) in matched_live:
                    continue
                persisted_sp = persisted_by_sp.get(sp)
                if persisted_sp is not None:
                    matched_persisted.add(sp)
                rows.append(
                    PortRow(
                        proto="tcp",
                        sandbox_port=sp,
                        sandbox_display=f"sandbox:{sp}",
                        dial_address=sanitize_terminal_text(str(fwd.get("sandbox_addr", "auto"))),
                        process_label="(not listening)",
                        instance_id=sanitize_terminal_text(iid),
                        network_mode="filter",
                        live_forward=fwd,
                        persisted_spec=persisted_sp,
                    )
                )

        # Include persisted expose_ports not currently listening or live-forwarded
        for pspec in persisted_specs:
            if pspec.sandbox_port in matched_persisted:
                continue
            rows.append(
                PortRow(
                    proto="tcp",
                    sandbox_port=pspec.sandbox_port,
                    sandbox_display=f"sandbox:{pspec.sandbox_port}",
                    dial_address="auto",
                    process_label="(configured)",
                    instance_id="-",
                    network_mode="filter",
                    persisted_spec=pspec,
                )
            )

        def _port_sort_key(row: PortRow) -> tuple[Any, ...]:
            is_active = row.listening is not None or row.live_forward is not None
            tier = 0 if is_active else 1
            inode = row.listening.inode if row.listening is not None else -1
            created_at = float(row.live_forward.get("created_at", 0.0)) if row.live_forward is not None else 0.0
            if tier == 0:
                return (tier, -row.seen_seq, -inode, -created_at, row.sandbox_port, row.proto, row.instance_id)
            return (tier, row.sandbox_port, row.proto, row.instance_id)

        rows.sort(key=_port_sort_key)
        return rows


def format_exposure_cell(row: PortRow) -> Text:
    """Render the Host Exposure status cell for a port table row."""
    if row.network_mode == "full":
        return Text("● Shared (host net)", style="#38BDF8")
    if row.network_mode == "offline":
        return Text("○ Offline (isolated)", style="dim")
    if row.live_forward is not None:
        label = sanitize_terminal_text(str(row.live_forward.get("host_label", "")))
        tag = "live, persisted" if row.persisted_spec is not None else "live"
        return Text(f"● {label} ({tag})", style="bold #22C55E")
    if row.static_spec is not None:
        tag = "auto, persisted" if row.persisted_spec is not None else "auto"
        return Text(f"● {sanitize_terminal_text(row.static_spec.host_label())} ({tag})", style="#22C55E")
    if row.persisted_spec is not None:
        return Text(
            f"○ {sanitize_terminal_text(row.persisted_spec.host_label())} (persisted)",
            style="#F59E0B",
        )
    return Text("Not exposed", style="dim")


def format_network_summary(
    *,
    compartment: Compartment | None,
    snapshots: list[InstanceSnapshot],
    net_statuses: list[tuple[InstanceSnapshot, dict[str, Any]]],
    listening_count: int,
    exposed_count: int,
    control_errors: list[tuple[str, str]] | None = None,
) -> tuple[Text | str, bool]:
    """Build the top network status summary banner and return ``(renderable, is_net_cut)``."""
    has_paused_ctrl = any(s.instance.net_control_socket and s.status == "paused" for s in snapshots)

    rx_vals = [s.net_rx_bytes for s in snapshots if s.net_rx_bytes is not None]
    tx_vals = [s.net_tx_bytes for s in snapshots if s.net_tx_bytes is not None]
    rx_rates = [s.net_rx_rate for s in snapshots if s.net_rx_rate is not None]
    tx_rates = [s.net_tx_rate for s in snapshots if s.net_tx_rate is not None]
    traffic_line = ""
    if rx_vals and tx_vals:
        rx_rate_str = format_byte_rate(sum(rx_rates), pending="…") if rx_rates else "…"
        tx_rate_str = format_byte_rate(sum(tx_rates), pending="…") if tx_rates else "…"
        traffic_line = (
            f"\nTraffic: ↓ {rx_rate_str} (total {format_bytes(sum(rx_vals))})"
            f"   |   ↑ {tx_rate_str} (total {format_bytes(sum(tx_vals))})"
        )

    if net_statuses:
        from bui.core.net.control import is_status_partially_cut

        cut_count = sum(1 for _, st in net_statuses if bool(st.get("cut")))
        partial_inst_statuses = [
            st for _, st in net_statuses if is_status_partially_cut(st)
        ]
        partial_inst_count = len(partial_inst_statuses)
        any_unresolved = any(bool(st.get("policy_unresolved")) for _, st in net_statuses)
        online_snaps = [
            s for s in snapshots if getattr(s.instance, "network_mode", "filter") != "offline"
        ]
        total_online = max(len(online_snaps), len(net_statuses))
        all_cut = total_online > 0 and cut_count == total_online
        partial_cut = (not all_cut) and (cut_count > 0 or partial_inst_count > 0)

        first_st = net_statuses[0][1]
        fw = first_st.get("firewall", {})
        dns = first_st.get("dns", {})
        ip_mode = fw.get("ip_mode", "off")
        ip_cidrs = fw.get("ip_cidrs", [])
        dyn_cidrs = fw.get("dynamic_host_lan_cidrs") or []
        dns_mode = dns.get("mode", "off")
        dns_hosts = dns.get("hosts", [])

        ip_desc = (
            f"{ip_mode} ({', '.join(ip_cidrs[:4])}{'...' if len(ip_cidrs) > 4 else ''})"
            if ip_cidrs
            else ip_mode
        )
        if dyn_cidrs:
            dyn_preview = ", ".join(dyn_cidrs[:2]) + ("..." if len(dyn_cidrs) > 2 else "")
            ip_desc += f" [+ auto host/LAN: {dyn_preview}]"
        dns_desc = (
            f"{dns_mode} ({', '.join(dns_hosts[:4])}{'...' if len(dns_hosts) > 4 else ''})"
            if dns_hosts
            else dns_mode
        )

        text = Text()
        if all_cut:
            text.append("⛔ NETWORK CUT", style="bold #EF4444")
        elif partial_cut:
            if total_online == 1 and partial_inst_count == 1:
                fams = partial_inst_statuses[0].get("cut_families") or {}
                fam_desc = sanitize_terminal_text(
                    ", ".join(f"{k}={v}" for k, v in sorted(fams.items()))
                )
                label = f"⚠ PARTIAL CUT ({fam_desc})" if fam_desc else "⚠ PARTIAL CUT"
            else:
                affected = cut_count + partial_inst_count
                label = f"⚠ PARTIAL CUT ({affected}/{total_online})"
            text.append(label, style="bold #F59E0B")
        elif any_unresolved:
            text.append("⚠ POLICY UNRESOLVED", style="bold #F59E0B")
        else:
            text.append("● NETWORK ACTIVE", style="bold #22C55E")
        if any_unresolved and (all_cut or partial_cut):
            text.append(" [POLICY UNRESOLVED]", style="bold #F59E0B")
        text.append(
            sanitize_terminal_text(
                f"   |   DNS Filter: {dns_desc}   |   IP/CIDR Filter: {ip_desc}"
                f"   |   Ports: {listening_count} listening, {exposed_count} exposed"
                f"{traffic_line}",
                preserve_newlines=True,
            )
        )
        if dns_mode == "blacklist":
            text.append(
                "\nNote: Hostname blacklist severs active flows to known IPs via BUI_DNS_DENY, "
                "but cannot block DoH (:443) or hardcoded IPs — use whitelist mode for untrusted code.",
                style="dim #F59E0B",
            )
        if control_errors:
            err_preview = ", ".join(
                f"{sanitize_terminal_text(iid)}: {sanitize_terminal_text(err)}"
                for iid, err in control_errors[:2]
            )
            text.append(
                f"\n⚠ Controller degraded ({len(control_errors)} instance(s) unreachable: {err_preview})",
                style="bold #F59E0B",
            )
        return text, all_cut

    if control_errors:
        err_preview = ", ".join(
            f"{sanitize_terminal_text(iid)}: {sanitize_terminal_text(err)}"
            for iid, err in control_errors[:2]
        )
        text = Text()
        text.append("⚠ CONTROLLER DEGRADED", style="bold #F59E0B")
        text.append(
            sanitize_terminal_text(
                f" — live network controller unreachable for {len(control_errors)} instance(s) "
                f"({err_preview}){traffic_line}",
                preserve_newlines=True,
            )
        )
        return text, False

    if has_paused_ctrl:
        return (
            Text(
                sanitize_terminal_text(
                    f"⏸ Compartment is paused — resume to query or modify live network rules.{traffic_line}",
                    preserve_newlines=True,
                )
            ),
            False,
        )

    if compartment is not None:
        net = compartment.network
        mode_str = (
            "offline"
            if net.share_net is False
            else (net.network_mode or "policy default")
        )
        dns_str = (
            f"{net.hostname_mode or 'policy'} ({', '.join(net.extra_hosts)})"
            if net.extra_hosts
            else (net.hostname_mode or "policy")
        )
        ip_str = (
            f"{net.ip_mode or 'policy'} ({', '.join(net.extra_cidrs)})"
            if net.extra_cidrs
            else (net.ip_mode or "policy")
        )
        return (
            Text(
                sanitize_terminal_text(
                    f"○ Live network controller inactive (requires running pasta filter)   |   "
                    f"Configured: mode={mode_str}, DNS={dns_str}, IP={ip_str}{traffic_line}",
                    preserve_newlines=True,
                )
            ),
            False,
        )

    return Text(
        sanitize_terminal_text(
            f"○ Live network controller inactive.{traffic_line}",
            preserve_newlines=True,
        )
    ), False
