"""CLI handler for ``bui net`` live firewall/DNS controls."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from bui.core.net import NetControlError, connect_instance_net_control
from bui.core.runtime import get_running_instances_for


def handle_net_command(
    argv: list[str],
    *,
    running_dir: Path | None = None,
) -> None:
    """Handle ``bui net status|cut|restore|allow-host|block-host|log <target>``."""
    parser = argparse.ArgumentParser(
        prog="bui net",
        description="Live network kill switch, DNS rule updates, and DNS query log for running sandboxes.",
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

    args = parser.parse_args(argv)
    matches = get_running_instances_for(args.target, running_dir=running_dir)
    if not matches:
        print(f"Error: No running sandbox found matching '{args.target}'", file=sys.stderr)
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
                print(
                    f"[{entry.get('action', '?'):<5}] {entry.get('hostname', '')}  "
                    f"(mode={entry.get('mode', '?')}, id={entry.get('instance_id', '')})"
                )
    except NetControlError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
