"""CLI handler for ``bui net`` live firewall/DNS/port-forwarding controls."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from bui.core.compartments import CompartmentError, update_compartment
from bui.core.fileutils import sanitize_terminal_text
from bui.core.net import (
    ExposePortSpec,
    NetControlError,
    PortForwardError,
    connect_instance_net_control,
    expose_instance_port,
    list_instance_forwards,
    parse_expose_port_spec,
)
from bui.core.net.port_forward_client import (
    PortForwardClient,
    PortForwardNotFoundError,
    PortForwardResult,
    extract_incomplete_drain_details,
    get_port_forward_socket_path,
    unexpose_instance_port_result,
)
from bui.core.net.port_selection import (
    AmbiguousPortSelectionError,
    select_and_unpersist_saved_port,
    select_specs_for_port,
    specs_from_removed_forwards,
    unpersist_expose_specs,
)
from bui.core.runtime import (
    RunningInstance,
    get_running_instances_for,
    inspect_instance,
    inspect_instance_ports,
)


def _persist_expose_port(
    compartment_name: str | None,
    spec: ExposePortSpec,
    *,
    base_dir: Path | None = None,
) -> bool:
    if not compartment_name:
        return False
    val = spec.to_config_value()

    def _mutate(comp) -> None:
        cleaned: list[int | str] = []
        for existing in comp.network.expose_ports:
            try:
                ex = parse_expose_port_spec(existing)
                if (ex.bind_addr == spec.bind_addr and ex.host_port == spec.host_port) or (
                    ex.sandbox_port == spec.sandbox_port and ex.bind_addr == spec.bind_addr
                ):
                    continue
            except ValueError:
                pass
            cleaned.append(existing)
        cleaned.append(val)
        comp.network.expose_ports = cleaned

    update_compartment(compartment_name, _mutate, base_dir=base_dir)
    return True


def _unpersist_expose_port(
    compartment_name: str | None,
    port: int,
    *,
    specs: list[ExposePortSpec] | None = None,
    bind_addr: str | None = None,
    base_dir: Path | None = None,
) -> bool:
    if not compartment_name:
        return False
    if specs is not None:
        if not specs:
            return False
        _updated, removed = unpersist_expose_specs(
            compartment_name, specs, base_dir=base_dir
        )
        return bool(removed)
    _updated, removed = select_and_unpersist_saved_port(
        compartment_name, port, bind_addr=bind_addr, base_dir=base_dir
    )
    return bool(removed)


def _create_net_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bui net",
        description="Live network kill switch, DNS rules, DNS query log, and port forwarding for running compartments.",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    p_status = sub.add_parser("status", help="Show live firewall/DNS state")
    p_status.add_argument("target", help="Compartment name or instance ID")
    p_status.add_argument("--json", action="store_true", dest="as_json")

    p_cut = sub.add_parser("cut", help="Cut all network egress immediately (kill switch)")
    p_cut.add_argument("target", help="Compartment name or instance ID")

    p_restore = sub.add_parser("restore", help="Restore network egress after cut")
    p_restore.add_argument("target", help="Compartment name or instance ID")

    p_allow = sub.add_parser("allow-host", help="Allow a hostname live in DNS proxy")
    p_allow.add_argument("target", help="Compartment name or instance ID")
    p_allow.add_argument("hostname", help="Hostname or wildcard (e.g. api.openai.com)")

    p_block = sub.add_parser("block-host", help="Block a hostname live in DNS proxy")
    p_block.add_argument("target", help="Compartment name or instance ID")
    p_block.add_argument("hostname", help="Hostname or wildcard (e.g. evil.com)")

    p_log = sub.add_parser("log", help="Show live DNS query log")
    p_log.add_argument("target", help="Compartment name or instance ID")
    p_log.add_argument("--limit", type=int, default=50, help="Maximum entries to show")
    p_log.add_argument("--json", action="store_true", dest="as_json")

    p_ports = sub.add_parser("ports", help="List listening compartment ports and active host forwards")
    p_ports.add_argument("target", help="Compartment name or instance ID")
    p_ports.add_argument("--json", action="store_true", dest="as_json")

    p_expose = sub.add_parser("expose", help="Expose a compartment TCP port to the host live")
    p_expose.add_argument("target", help="Compartment name or instance ID")
    p_expose.add_argument("port", type=int, help="Compartment listening TCP port (1-65535)")
    p_expose.add_argument("--host-port", type=int, default=None, help="Host port to bind (default: same as compartment port)")
    p_expose.add_argument("--bind", default="127.0.0.1", help="Host bind address (default: 127.0.0.1; use 0.0.0.0 for LAN)")
    p_expose.add_argument("--sandbox-addr", default="auto", help="Target IP inside compartment (default: auto -> 127.0.0.1/::1)")
    p_expose.add_argument("--persist", action="store_true", help="Also save to compartment.json for future launches")

    p_unexpose = sub.add_parser("unexpose", help="Stop forwarding an exposed port to the host")
    p_unexpose.add_argument("target", help="Compartment name or instance ID")
    p_unexpose.add_argument("port", type=int, help="Compartment or host port number to unexpose")
    p_unexpose.add_argument(
        "--bind",
        default=None,
        help="Optional host bind address to disambiguate multiple forwards on the same port",
    )
    p_unexpose.add_argument("--persist", action="store_true", help="Also remove from compartment.json")

    return parser


def _cmd_status(matches: list[RunningInstance], *, as_json: bool) -> None:
    results = []
    failed = 0
    for inst in matches:
        label = inst.compartment or inst.instance_id
        if not inst.net_control_socket:
            failed += 1
            entry = {
                "ok": False,
                "error": "No live network controller",
                "instance_id": inst.instance_id,
                "compartment": inst.compartment,
            }
            results.append(entry)
            if not as_json:
                print(
                    f"{sanitize_terminal_text(label)} ({inst.instance_id}): unmanaged (no live network controller)",
                    file=sys.stderr,
                )
            continue
        try:
            st = connect_instance_net_control(inst).status()
        except NetControlError as e:
            failed += 1
            entry = {
                "ok": False,
                "error": str(e),
                "instance_id": inst.instance_id,
                "compartment": inst.compartment,
            }
            results.append(entry)
            if not as_json:
                print(
                    f"{sanitize_terminal_text(label)} ({inst.instance_id}): error ({sanitize_terminal_text(str(e))})",
                    file=sys.stderr,
                )
            continue
        st["instance_id"] = inst.instance_id
        st["compartment"] = inst.compartment
        results.append(st)
    if as_json:
        print(json.dumps(results, indent=2))
    else:
        from bui.core.net.control import is_status_partially_cut

        for st in results:
            if not st.get("ok", True):
                continue
            if st.get("cut"):
                state = "CUT (blocked)"
            elif is_status_partially_cut(st):
                fams = st.get("cut_families") or {}
                fam_desc = sanitize_terminal_text(
                    ", ".join(f"{k}={v}" for k, v in sorted(fams.items()))
                )
                state = f"PARTIAL CUT ({fam_desc})" if fam_desc else "PARTIAL CUT"
            else:
                state = "active"
            if st.get("policy_unresolved"):
                state += " [POLICY UNRESOLVED]"
            dns = st["dns"]
            fw = st["firewall"]
            safe_comp = sanitize_terminal_text(str(st["compartment"] or st["instance_id"]))
            safe_ip_mode = sanitize_terminal_text(str(fw["ip_mode"]))
            safe_dns_mode = sanitize_terminal_text(str(dns["mode"]))
            print(
                f"{safe_comp} ({st['instance_id']}): "
                f"network={state}, ip={safe_ip_mode}({len(fw['ip_cidrs'])}), "
                f"dns={safe_dns_mode}({len(dns['hosts'])}), queries={st['log_count']}"
            )
    if failed:
        sys.exit(1)


def _cmd_cut_or_restore(matches: list[RunningInstance], *, cut: bool) -> None:
    failed = 0
    verb = "Cut" if cut else "Restored"
    for inst in matches:
        label = sanitize_terminal_text(inst.compartment or inst.instance_id)
        if not inst.net_control_socket:
            failed += 1
            print(f"Error: {label} ({inst.instance_id}) has no live network controller", file=sys.stderr)
            continue
        try:
            client = connect_instance_net_control(inst)
            if cut:
                client.cut_network()
            else:
                client.restore_network()
            print(f"{verb} network for {label} ({inst.instance_id})")
        except NetControlError as e:
            failed += 1
            print(f"Error: {label} ({inst.instance_id}): {sanitize_terminal_text(str(e))}", file=sys.stderr)
    if failed:
        sys.exit(1)


def _cmd_dns_host_rule(matches: list[RunningInstance], hostname: str, *, allow: bool) -> None:
    failed = 0
    verb = "Allowed" if allow else "Blocked"
    safe_hostname = sanitize_terminal_text(hostname)
    for inst in matches:
        label = sanitize_terminal_text(inst.compartment or inst.instance_id)
        if not inst.net_control_socket:
            failed += 1
            print(f"Error: {label} ({inst.instance_id}) has no live network controller", file=sys.stderr)
            continue
        try:
            client = connect_instance_net_control(inst)
            st = client.allow_host(hostname) if allow else client.block_host(hostname)
            dns_mode = sanitize_terminal_text(str(st["dns"]["mode"]))
            print(f"{verb} '{safe_hostname}' in {label} (dns mode={dns_mode})")
            if not allow and dns_mode == "blacklist":
                print(
                    "Note: Hostname blacklist blocks DNS and severs active flows to known IPs "
                    "via BUI_DNS_DENY, but cannot block DNS-over-HTTPS (:443) or hardcoded IPs. "
                    "Use hostname whitelist mode for untrusted code.",
                    file=sys.stderr,
                )
        except NetControlError as e:
            failed += 1
            print(f"Error: {label} ({inst.instance_id}): {sanitize_terminal_text(str(e))}", file=sys.stderr)
    if failed:
        sys.exit(1)


def _cmd_log(matches: list[RunningInstance], *, limit: int, as_json: bool) -> None:
    all_entries: list[dict[str, Any]] = []
    failed = 0
    managed_ok = 0
    for inst in matches:
        label = sanitize_terminal_text(inst.compartment or inst.instance_id)
        if not inst.net_control_socket:
            failed += 1
            if not as_json:
                print(
                    f"{label} ({inst.instance_id}): unmanaged (no live network controller)",
                    file=sys.stderr,
                )
            continue
        try:
            entries = (
                connect_instance_net_control(inst).get_dns_log(limit=limit)
                if limit > 0
                else []
            )
        except NetControlError as e:
            failed += 1
            if not as_json:
                print(
                    f"{label} ({inst.instance_id}): error ({sanitize_terminal_text(str(e))})",
                    file=sys.stderr,
                )
            continue
        managed_ok += 1
        for entry in entries:
            entry["instance_id"] = inst.instance_id
            all_entries.append(entry)

    all_entries.sort(key=lambda e: float(e.get("ts", 0.0)))
    all_entries = all_entries[-limit:] if limit > 0 else []
    if as_json:
        print(json.dumps(all_entries, indent=2))
    elif not all_entries:
        if managed_ok > 0 or not failed:
            print("No DNS queries recorded")
    else:
        for entry in all_entries:
            safe_action = sanitize_terminal_text(str(entry.get("action", "?")))
            safe_host = sanitize_terminal_text(str(entry.get("hostname", "")))
            safe_mode = sanitize_terminal_text(str(entry.get("mode", "?")))
            print(
                f"[{safe_action:<5}] {safe_host}  "
                f"(mode={safe_mode}, id={entry.get('instance_id', '')})"
            )
    if failed and managed_ok == 0:
        sys.exit(1)


def _cmd_ports(
    matches: list[RunningInstance],
    *,
    running_dir: Path | None,
    proc_root: Path,
    as_json: bool,
) -> None:
    report: list[dict[str, Any]] = []
    for inst in matches:
        snap = inspect_instance(inst, proc_root=proc_root)
        listening = inspect_instance_ports(snap, proc_root=proc_root)

        live_forwards: list[dict[str, Any]] = []
        live_state = "ok"
        live_error: str | None = None
        fwd_sock = get_port_forward_socket_path(inst.instance_id, running_dir=running_dir)
        if fwd_sock.exists():
            try:
                live_forwards = PortForwardClient(fwd_sock, timeout=0.75).list_forwards()
            except PortForwardError as e:
                live_state = "unavailable"
                live_error = str(e)
        else:
            live_forwards = list_instance_forwards(inst, running_dir=running_dir)

        static_specs: list[dict[str, Any]] = []
        static_state = "ok"
        static_error: str | None = None
        if inst.net_control_socket:
            try:
                st = connect_instance_net_control(inst).status()
                for raw_spec in st.get("ports", {}).get("static_expose_ports", []):
                    sp = parse_expose_port_spec(raw_spec)
                    static_specs.append({
                        "host_addr": sp.bind_addr,
                        "host_port": sp.host_port,
                        "host_label": sp.host_label(),
                        "sandbox_port": sp.sandbox_port,
                        "source": "static",
                    })
            except (NetControlError, ValueError) as e:
                static_state = "unavailable"
                static_error = str(e)
        elif inst.network_mode in ("off", "full"):
            static_state = "none"
        else:
            static_state = "unavailable"
            static_error = "no network control socket"

        report.append({
            "instance_id": inst.instance_id,
            "compartment": inst.compartment,
            "network_mode": inst.network_mode,
            "listening": [p.to_dict() for p in listening],
            "live_forwards": live_forwards,
            "live_state": live_state,
            "live_error": live_error,
            "static_forwards": static_specs,
            "static_state": static_state,
            "static_error": static_error,
        })

    if as_json:
        print(json.dumps(report, indent=2))
        return

    any_rows = False
    any_unavailable = False
    for item in report:
        live_by_sp: dict[int, list[dict[str, Any]]] = {}
        for f in item["live_forwards"]:
            live_by_sp.setdefault(int(f["sandbox_port"]), []).append(f)
        static_by_sp: dict[int, list[dict[str, Any]]] = {}
        for f in item["static_forwards"]:
            static_by_sp.setdefault(int(f["sandbox_port"]), []).append(f)
        listening_ports = {int(lp["port"]) for lp in item["listening"]}

        for lp in item["listening"]:
            any_rows = True
            sp = int(lp["port"])
            if item["network_mode"] == "full":
                exp = "shared (host net)"
            else:
                labels: list[str] = []
                for lf in live_by_sp.get(sp, []):
                    labels.append(f"{lf['host_label']} (live)")
                for sf in static_by_sp.get(sp, []):
                    labels.append(f"{sf['host_label']} (static)")
                unverified: list[str] = []
                if item["static_state"] == "unavailable":
                    unverified.append("static")
                if item["live_state"] == "unavailable":
                    unverified.append("live")
                if labels and unverified:
                    exp = f"exposed -> {', '.join(labels)} ({'/'.join(unverified)} unverified)"
                elif labels:
                    exp = f"exposed -> {', '.join(labels)}"
                elif unverified:
                    exp = f"unknown ({'/'.join(unverified)} unavailable)"
                else:
                    exp = "not exposed"
            safe_proc_name = sanitize_terminal_text(str(lp.get("process_name", "(unknown)")))
            proc_label = (
                f"{safe_proc_name} (pid {lp['pid']})"
                if lp.get("pid") is not None
                else safe_proc_name
            )
            safe_addr = sanitize_terminal_text(str(lp["address"]))
            addr_disp = (
                f"[{safe_addr}]:{sp}" if str(lp["proto"]).endswith("6") else f"{safe_addr}:{sp}"
            )
            print(
                f"{sanitize_terminal_text(str(lp['proto'])):<5} {addr_disp:<22} {proc_label:<24} "
                f"{sanitize_terminal_text(exp)}  (id={sanitize_terminal_text(str(item['instance_id']))})"
            )
        for fwd in item["live_forwards"]:
            sp = int(fwd["sandbox_port"])
            if sp not in listening_ports:
                any_rows = True
                print(
                    f"tcp   sandbox:{sp:<14} {'(not listening)':<24} "
                    f"exposed -> {sanitize_terminal_text(str(fwd['host_label']))} (live)  (id={sanitize_terminal_text(str(item['instance_id']))})"
                )
        for fwd in item["static_forwards"]:
            sp = int(fwd["sandbox_port"])
            if sp not in listening_ports:
                any_rows = True
                print(
                    f"tcp   sandbox:{sp:<14} {'(not listening)':<24} "
                    f"exposed -> {sanitize_terminal_text(str(fwd['host_label']))} (static, restart to remove)  (id={sanitize_terminal_text(str(item['instance_id']))})"
                )
        if item["static_state"] == "unavailable":
            any_unavailable = True
            print(
                f"Warning: static pasta forward state unavailable for {sanitize_terminal_text(str(item['instance_id']))}: "
                f"{sanitize_terminal_text(str(item['static_error']))}",
                file=sys.stderr,
            )
        if item["live_state"] == "unavailable":
            any_unavailable = True
            print(
                f"Warning: live port forwarder state unavailable for {sanitize_terminal_text(str(item['instance_id']))}: "
                f"{sanitize_terminal_text(str(item['live_error']))}",
                file=sys.stderr,
            )
    if not any_rows and not any_unavailable:
        print("No listening ports or active forwards")


def _cmd_expose(
    matches: list[RunningInstance],
    args: argparse.Namespace,
    *,
    running_dir: Path | None,
    base_dir: Path | None,
) -> None:
    host_port = args.host_port if args.host_port is not None else args.port
    spec = ExposePortSpec(sandbox_port=args.port, host_port=host_port, bind_addr=args.bind)
    if len(matches) > 1:
        print(
            f"Error: Multiple running instances match '{args.target}'; specify an exact instance ID to expose a port.",
            file=sys.stderr,
        )
        sys.exit(1)
    inst = matches[0]
    fwd = expose_instance_port(
        inst,
        spec.sandbox_port,
        host_port=spec.host_port,
        host_addr=spec.bind_addr,
        sandbox_addr=args.sandbox_addr,
        running_dir=running_dir,
    )
    persisted = _persist_expose_port(inst.compartment, spec, base_dir=base_dir) if args.persist else False
    suffix = " (persisted)" if persisted else " (live)"
    print(
        f"Exposed {sanitize_terminal_text(inst.compartment or inst.instance_id)}:{spec.sandbox_port} -> "
        f"{sanitize_terminal_text(str(fwd['host_label']))}{suffix}"
    )


def _cmd_unexpose(
    matches: list[RunningInstance],
    args: argparse.Namespace,
    *,
    running_dir: Path | None,
    base_dir: Path | None,
) -> None:
    removed_total = 0
    last_err: str | None = None
    active_static: list[tuple[RunningInstance, ExposePortSpec]] = []
    incomplete_drains: list[tuple[RunningInstance, str]] = []
    unverified_controllers: list[tuple[RunningInstance, str]] = []
    unverified_forwarders: list[tuple[RunningInstance, str]] = []
    ambiguous_warnings: list[str] = []
    persist_errors: list[tuple[str, str]] = []

    live_removed_by_comp: dict[str, list[ExposePortSpec]] = {}
    static_specs_by_comp: dict[str, list[ExposePortSpec]] = {}
    unverified_comps: set[str] = set()
    ambiguous_comps: set[str] = set()
    bind_addr: str | None = getattr(args, "bind", None)

    def _record_outcome(inst: RunningInstance, outcome: PortForwardResult) -> int:
        for detail in extract_incomplete_drain_details(outcome):
            incomplete_drains.append((inst, detail))
        removed_specs = specs_from_removed_forwards(outcome.removed)
        if inst.compartment and removed_specs:
            live_removed_by_comp.setdefault(inst.compartment, []).extend(removed_specs)
        return len(outcome.removed)

    for inst in matches:
        addr_kw: dict[str, Any] = {"host_addr": bind_addr} if bind_addr is not None else {}
        try:
            outcome = unexpose_instance_port_result(
                inst, sandbox_port=args.port, running_dir=running_dir, **addr_kw
            )
            removed_total += _record_outcome(inst, outcome)
        except AmbiguousPortSelectionError as e:
            last_err = str(e)
            ambiguous_warnings.append(str(e))
            if inst.compartment:
                ambiguous_comps.add(inst.compartment)
        except PortForwardNotFoundError as e:
            last_err = str(e)
            try:
                outcome = unexpose_instance_port_result(
                    inst, host_port=args.port, running_dir=running_dir, **addr_kw
                )
                removed_total += _record_outcome(inst, outcome)
            except AmbiguousPortSelectionError as e2:
                last_err = str(e2)
                ambiguous_warnings.append(str(e2))
                if inst.compartment:
                    ambiguous_comps.add(inst.compartment)
            except PortForwardNotFoundError as e2:
                last_err = str(e2)
            except PortForwardError as e2:
                last_err = str(e2)
                unverified_forwarders.append((inst, str(e2)))
                if inst.compartment:
                    unverified_comps.add(inst.compartment)
        except PortForwardError as e:
            last_err = str(e)
            unverified_forwarders.append((inst, str(e)))
            if inst.compartment:
                unverified_comps.add(inst.compartment)

        if inst.net_control_socket:
            try:
                st = connect_instance_net_control(inst).status()
                parsed_static: list[ExposePortSpec] = []
                for raw_spec in st.get("ports", {}).get("static_expose_ports", []):
                    sp = parse_expose_port_spec(raw_spec)
                    if bind_addr is not None and sp.bind_addr != bind_addr:
                        continue
                    parsed_static.append(sp)
                matched_static, static_ambiguous = select_specs_for_port(parsed_static, args.port)
                for sp in matched_static:
                    active_static.append((inst, sp))
                if inst.compartment and matched_static:
                    static_specs_by_comp.setdefault(inst.compartment, []).extend(matched_static)
                if static_ambiguous:
                    labels = ", ".join(
                        f"{s.host_label()} -> sandbox:{s.sandbox_port}" for s in matched_static
                    )
                    ambiguous_warnings.append(
                        f"Multiple launch-time static pasta forwards match port {args.port} on "
                        f"{inst.instance_id} ({labels}); saved rules were not modified."
                    )
                    if inst.compartment:
                        ambiguous_comps.add(inst.compartment)
            except (NetControlError, ValueError) as e:
                unverified_controllers.append((inst, str(e)))
                if inst.compartment:
                    unverified_comps.add(inst.compartment)
        else:
            if inst.network_mode not in ("off", "full"):
                unverified_controllers.append((inst, "no network control socket"))
                if inst.compartment:
                    unverified_comps.add(inst.compartment)

    persisted_removed = False
    if args.persist:
        comp_names = list(dict.fromkeys(i.compartment for i in matches if i.compartment))
        for comp_name in comp_names:
            # Never mutate saved rules when a forwarder/controller error prevented
            # verifying live state (e.g. timeout) or when live selection was ambiguous (#292).
            if comp_name in unverified_comps or comp_name in ambiguous_comps:
                continue

            live_specs = live_removed_by_comp.get(comp_name)
            if live_specs:
                try:
                    if _unpersist_expose_port(
                        comp_name, args.port, specs=live_specs, base_dir=base_dir
                    ):
                        persisted_removed = True
                except CompartmentError as e:
                    persist_errors.append((comp_name, str(e)))
                continue

            static_specs = static_specs_by_comp.get(comp_name)
            if static_specs:
                matched_static, static_ambiguous = select_specs_for_port(static_specs, args.port)
                if static_ambiguous:
                    continue
                try:
                    if _unpersist_expose_port(
                        comp_name, args.port, specs=matched_static, base_dir=base_dir
                    ):
                        persisted_removed = True
                except CompartmentError as e:
                    persist_errors.append((comp_name, str(e)))
                continue

            # Saved-only rule (neither live nor static active, and live checks verified cleanly)
            try:
                if _unpersist_expose_port(
                    comp_name, args.port, bind_addr=bind_addr, base_dir=base_dir
                ):
                    persisted_removed = True
            except AmbiguousPortSelectionError as e:
                ambiguous_warnings.append(str(e))
            except CompartmentError as e:
                persist_errors.append((comp_name, str(e)))

    if (
        removed_total == 0
        and not persisted_removed
        and not active_static
        and not unverified_controllers
        and not unverified_forwarders
        and not ambiguous_warnings
        and not persist_errors
    ):
        raise PortForwardError(last_err or f"No active forward found for port {args.port}")

    parts = []
    if removed_total:
        parts.append(f"stopped {removed_total} live forward(s)")
    if persisted_removed:
        parts.append("removed from compartment")
    if parts:
        print(f"Unexposed port {args.port}: {', '.join(parts)}")

    had_partial = False
    if active_static:
        had_partial = True
        targets = ", ".join(
            f"{inst.instance_id} ({sp.host_label()} -> sandbox:{sp.sandbox_port})"
            for inst, sp in active_static
        )
        persist_hint = "" if args.persist else " (pass --persist to remove it from compartment.json)"
        print(
            f"Warning: Port {args.port} is still open as a launch-time static pasta forward on: "
            f"{targets}. Static pasta -t forwards cannot be closed dynamically; stop/restart the "
            f"compartment to close the host listener{persist_hint}.",
            file=sys.stderr,
        )

    if incomplete_drains:
        had_partial = True
        details = ", ".join(
            f"{inst.instance_id} ({err})" for inst, err in incomplete_drains
        )
        print(
            f"Warning: Live port forward listener stopped, but active connections did not "
            f"finish draining cleanly for: {details}",
            file=sys.stderr,
        )

    if unverified_forwarders:
        had_partial = True
        details = ", ".join(
            f"{inst.instance_id} ({err})" for inst, err in unverified_forwarders
        )
        print(
            f"Warning: Could not check or stop live port forwarder for: {details}",
            file=sys.stderr,
        )

    if unverified_controllers:
        had_partial = True
        details = ", ".join(
            f"{inst.instance_id} ({err})" for inst, err in unverified_controllers
        )
        saved_note = "; saved rules were not modified." if args.persist else "."
        print(
            f"Warning: Could not verify launch-time static pasta forwards for: {details}{saved_note}",
            file=sys.stderr,
        )

    for warn in ambiguous_warnings:
        had_partial = True
        print(f"Warning: {warn}", file=sys.stderr)

    for comp_name, err in persist_errors:
        had_partial = True
        print(
            f"Warning: Failed to update saved port forwards for '{comp_name}': {err}",
            file=sys.stderr,
        )

    if had_partial:
        sys.exit(2)


def handle_net_command(
    argv: list[str],
    *,
    running_dir: Path | None = None,
    base_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
) -> None:
    """Handle ``bui net status|cut|restore|allow-host|block-host|log|ports|expose|unexpose <target>``."""
    args = _create_net_parser().parse_args(argv)
    matches = get_running_instances_for(args.target, running_dir=running_dir)
    if not matches:
        print(
            f"Error: No running compartment found matching '{sanitize_terminal_text(args.target)}'",
            file=sys.stderr,
        )
        sys.exit(1)

    try:
        if args.action == "status":
            _cmd_status(matches, as_json=args.as_json)
        elif args.action == "cut":
            _cmd_cut_or_restore(matches, cut=True)
        elif args.action == "restore":
            _cmd_cut_or_restore(matches, cut=False)
        elif args.action == "allow-host":
            _cmd_dns_host_rule(matches, args.hostname, allow=True)
        elif args.action == "block-host":
            _cmd_dns_host_rule(matches, args.hostname, allow=False)
        elif args.action == "log":
            _cmd_log(matches, limit=args.limit, as_json=args.as_json)
        elif args.action == "ports":
            _cmd_ports(matches, running_dir=running_dir, proc_root=proc_root, as_json=args.as_json)
        elif args.action == "expose":
            _cmd_expose(matches, args, running_dir=running_dir, base_dir=base_dir)
        elif args.action == "unexpose":
            _cmd_unexpose(matches, args, running_dir=running_dir, base_dir=base_dir)
    except (NetControlError, PortForwardError, CompartmentError, ValueError) as e:
        print(f"Error: {sanitize_terminal_text(str(e))}", file=sys.stderr)
        sys.exit(1)
