"""CLI handler for ``bui net`` live firewall/DNS/port-forwarding controls."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from bui.core.compartments import CompartmentError, load_compartment, save_compartment
from bui.core.fileutils import sanitize_terminal_text
from bui.core.net import (
    ExposePortSpec,
    NetControlError,
    PortForwardError,
    connect_instance_net_control,
    expose_instance_port,
    list_instance_forwards,
    parse_expose_port_spec,
    unexpose_instance_port,
)
from bui.core.runtime import (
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
    comp = load_compartment(compartment_name, base_dir=base_dir)
    val = spec.to_config_value()
    # Replace any existing entry targeting the same (bind_addr, host_port) or same sandbox_port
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
    save_compartment(comp, base_dir=base_dir)
    return True


def _unpersist_expose_port(
    compartment_name: str | None,
    port: int,
    *,
    base_dir: Path | None = None,
) -> bool:
    if not compartment_name:
        return False
    comp = load_compartment(compartment_name, base_dir=base_dir)
    kept: list[int | str] = []
    removed = False
    for existing in comp.network.expose_ports:
        try:
            ex = parse_expose_port_spec(existing)
            if ex.sandbox_port == port or ex.host_port == port:
                removed = True
                continue
        except ValueError:
            pass
        kept.append(existing)
    if removed:
        comp.network.expose_ports = kept
        save_compartment(comp, base_dir=base_dir)
    return removed


def handle_net_command(
    argv: list[str],
    *,
    running_dir: Path | None = None,
    base_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
) -> None:
    """Handle ``bui net status|cut|restore|allow-host|block-host|log|ports|expose|unexpose <target>``."""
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
    p_unexpose.add_argument("--persist", action="store_true", help="Also remove from compartment.json")

    args = parser.parse_args(argv)
    matches = get_running_instances_for(args.target, running_dir=running_dir)
    if not matches:
        print(f"Error: No running compartment found matching '{args.target}'", file=sys.stderr)
        sys.exit(1)

    try:
        if args.action == "status":
            results = []
            for inst in matches:
                st = connect_instance_net_control(inst).status()
                st["instance_id"] = inst.instance_id
                st["compartment"] = inst.compartment
                results.append(st)
            if args.as_json:
                print(json.dumps(results, indent=2))
                return
            for st in results:
                state = "CUT (blocked)" if st["cut"] else "active"
                dns = st["dns"]
                fw = st["firewall"]
                print(
                    f"{st['compartment'] or st['instance_id']} ({st['instance_id']}): "
                    f"network={state}, ip={fw['ip_mode']}({len(fw['ip_cidrs'])}), "
                    f"dns={dns['mode']}({len(dns['hosts'])}), queries={st['log_count']}"
                )

        elif args.action == "cut":
            for inst in matches:
                connect_instance_net_control(inst).cut_network()
                print(f"Cut network for {inst.compartment or inst.instance_id} ({inst.instance_id})")

        elif args.action == "restore":
            for inst in matches:
                connect_instance_net_control(inst).restore_network()
                print(f"Restored network for {inst.compartment or inst.instance_id} ({inst.instance_id})")

        elif args.action == "allow-host":
            for inst in matches:
                st = connect_instance_net_control(inst).allow_host(args.hostname)
                print(
                    f"Allowed '{args.hostname}' in {inst.compartment or inst.instance_id} "
                    f"(dns mode={st['dns']['mode']})"
                )

        elif args.action == "block-host":
            for inst in matches:
                st = connect_instance_net_control(inst).block_host(args.hostname)
                print(
                    f"Blocked '{args.hostname}' in {inst.compartment or inst.instance_id} "
                    f"(dns mode={st['dns']['mode']})"
                )

        elif args.action == "log":
            all_entries = []
            for inst in matches:
                for entry in connect_instance_net_control(inst).get_dns_log(limit=args.limit):
                    entry["instance_id"] = inst.instance_id
                    all_entries.append(entry)
            all_entries.sort(key=lambda e: float(e.get("ts", 0.0)))
            all_entries = all_entries[-args.limit :]
            if args.as_json:
                print(json.dumps(all_entries, indent=2))
                return
            if not all_entries:
                print("No DNS queries recorded")
                return
            for entry in all_entries:
                safe_action = sanitize_terminal_text(str(entry.get("action", "?")))
                safe_host = sanitize_terminal_text(str(entry.get("hostname", "")))
                safe_mode = sanitize_terminal_text(str(entry.get("mode", "?")))
                print(
                    f"[{safe_action:<5}] {safe_host}  "
                    f"(mode={safe_mode}, id={entry.get('instance_id', '')})"
                )

        elif args.action == "ports":
            report: list[dict[str, Any]] = []
            for inst in matches:
                snap = inspect_instance(inst, proc_root=proc_root)
                listening = inspect_instance_ports(snap, proc_root=proc_root)
                live_forwards = list_instance_forwards(inst, running_dir=running_dir)
                static_specs: list[dict[str, Any]] = []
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
                    except (NetControlError, ValueError):
                        pass
                report.append({
                    "instance_id": inst.instance_id,
                    "compartment": inst.compartment,
                    "network_mode": inst.network_mode,
                    "listening": [p.to_dict() for p in listening],
                    "live_forwards": live_forwards,
                    "static_forwards": static_specs,
                })

            if args.as_json:
                print(json.dumps(report, indent=2))
                return

            any_rows = False
            for item in report:
                live_by_sp = {int(f["sandbox_port"]): f for f in item["live_forwards"]}
                static_by_sp = {int(f["sandbox_port"]): f for f in item["static_forwards"]}
                for lp in item["listening"]:
                    any_rows = True
                    sp = int(lp["port"])
                    if item["network_mode"] == "full":
                        exp = "shared (host net)"
                    elif sp in live_by_sp:
                        exp = f"exposed -> {live_by_sp[sp]['host_label']} (live)"
                    elif sp in static_by_sp:
                        exp = f"exposed -> {static_by_sp[sp]['host_label']} (static)"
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
                        f"{lp['proto']:<5} {addr_disp:<22} {proc_label:<24} {exp}  (id={item['instance_id']})"
                    )
                for fwd in item["live_forwards"]:
                    if not any(int(lp["port"]) == int(fwd["sandbox_port"]) for lp in item["listening"]):
                        any_rows = True
                        print(
                            f"tcp   sandbox:{fwd['sandbox_port']:<14} {'(not listening)':<24} "
                            f"exposed -> {fwd['host_label']} (live)  (id={item['instance_id']})"
                        )
            if not any_rows:
                print("No listening ports or active forwards")

        elif args.action == "expose":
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
            persisted = False
            if args.persist:
                persisted = _persist_expose_port(inst.compartment, spec, base_dir=base_dir)
            suffix = " (persisted)" if persisted else " (live)"
            print(
                f"Exposed {inst.compartment or inst.instance_id}:{spec.sandbox_port} -> "
                f"{fwd['host_label']}{suffix}"
            )

        elif args.action == "unexpose":
            removed_total = 0
            last_err: str | None = None
            for inst in matches:
                try:
                    removed = unexpose_instance_port(
                        inst,
                        sandbox_port=args.port,
                        running_dir=running_dir,
                    )
                    removed_total += len(removed)
                except PortForwardError:
                    try:
                        removed = unexpose_instance_port(
                            inst,
                            host_port=args.port,
                            running_dir=running_dir,
                        )
                        removed_total += len(removed)
                    except PortForwardError as e:
                        last_err = str(e)

            persisted_removed = False
            if args.persist:
                comp_name = next((i.compartment for i in matches if i.compartment), None)
                persisted_removed = _unpersist_expose_port(comp_name, args.port, base_dir=base_dir)

            if removed_total == 0 and not persisted_removed:
                raise PortForwardError(last_err or f"No active forward found for port {args.port}")

            parts = []
            if removed_total:
                parts.append(f"stopped {removed_total} live forward(s)")
            if persisted_removed:
                parts.append("removed from compartment")
            print(f"Unexposed port {args.port}: {', '.join(parts)}")
    except (NetControlError, PortForwardError, CompartmentError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
