"""CLI handler for ``bui media`` (PipeWire-only mediated media controls, #209)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from bui.core.compartments import CompartmentError, load_compartment
from bui.core.desktop.pipewire_media import (
    MEDIA_CLASSES,
    PipeWireMediaError,
    check_media_policy_status,
    install_wireplumber_policy,
    read_media_state,
    set_media_permission,
)


def handle_media_command(
    argv: list[str],
    *,
    base_dir: Path | None = None,
    config_home: Path | None = None,
    data_home: Path | None = None,
) -> None:
    """Handle ``bui media status|setup|set``."""
    parser = argparse.ArgumentParser(
        prog="bui media",
        description="Manage PipeWire-only mediated media controls (Speaker/Camera/Mic).",
    )
    sub = parser.add_subparsers(dest="action")

    p_status = sub.add_parser("status", help="Show PipeWire/WirePlumber enforcement and live mixer state")
    p_status.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    p_setup = sub.add_parser(
        "setup",
        help="Install WirePlumber 0.5.15+ bui media policy into ~/.config/wireplumber and reload wireplumber",
    )
    p_setup.add_argument(
        "--no-restart",
        action="store_true",
        help="Write policy files without restarting wireplumber.service",
    )

    p_set = sub.add_parser("set", help="Toggle Speaker, Camera, or Mic live (global or per-compartment)")
    p_set.add_argument("scope", help="'global' or compartment name")
    p_set.add_argument("media_class", choices=MEDIA_CLASSES, help="Media class: speaker, camera, or mic")
    p_set.add_argument("state", choices=("on", "off"), help="Desired state: on or off")

    args = parser.parse_args(argv)
    if not args.action:
        parser.print_help()
        return

    if args.action == "status":
        status = check_media_policy_status(config_home=config_home, data_home=data_home)
        media_state = read_media_state() if status.policy_active else None
        if args.as_json:
            payload = {
                "policy": status.to_dict(),
                "state": media_state.to_dict() if media_state is not None else None,
            }
            print(json.dumps(payload, indent=2))
            return

        print(f"PipeWire media enforcement: {'ACTIVE' if status.ready else 'INACTIVE (fail-closed)'}")
        if not status.ready:
            print(f"  Reason: {status.reason}")
        if status.wireplumber_version:
            ver = ".".join(str(x) for x in status.wireplumber_version)
            print(f"  WirePlumber: {ver}")
        if media_state is not None:
            g = media_state.global_perms
            print(
                f"  Global Master:  speaker={'ON' if g.speaker else 'OFF'}  "
                f"camera={'ON' if g.camera else 'OFF'}  mic={'ON' if g.mic else 'OFF'}"
            )
            if media_state.compartments:
                print("  Compartments:")
                for cname, perms in sorted(media_state.compartments.items()):
                    eff = media_state.effective(cname)
                    parts = []
                    for mc in MEDIA_CLASSES:
                        raw = perms.get(mc)
                        active = eff.get(mc)
                        label = "ON" if active else ("ARMED (global OFF)" if raw else "OFF")
                        parts.append(f"{mc}={label}")
                    print(f"    {cname}: {', '.join(parts)}")
            else:
                print("  Compartments: (all OFF)")
        return

    if args.action == "setup":
        try:
            conf_path, script_path, status = install_wireplumber_policy(
                config_home=config_home,
                data_home=data_home,
                restart_service=not args.no_restart,
            )
        except PipeWireMediaError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)

        print(f"Installed WirePlumber config: {conf_path}")
        print(f"Installed WirePlumber script: {script_path}")
        if args.no_restart:
            print("Restart WirePlumber (`systemctl --user restart wireplumber`) to activate.")
        elif status.ready:
            print("WirePlumber reloaded and bui PipeWire media policy is ACTIVE (all toggles start OFF).")
        else:
            print(f"Warning: Policy files installed, but enforcement is not yet active: {status.reason}", file=sys.stderr)
            sys.exit(1)
        return

    if args.action == "set":
        scope = args.scope
        if scope != "global":
            try:
                load_compartment(scope, base_dir=base_dir)
            except CompartmentError as e:
                print(f"Error: {e}", file=sys.stderr)
                sys.exit(1)
        enabled = args.state == "on"
        try:
            new_state = set_media_permission(scope, args.media_class, enabled)
        except PipeWireMediaError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)

        label = "ON" if enabled else "OFF"
        if scope == "global":
            print(f"Global {args.media_class}: {label}")
        else:
            eff = new_state.effective(scope).get(args.media_class)
            note = " (muted while Global master is OFF)" if (enabled and not eff) else ""
            print(f"{scope} {args.media_class}: {label}{note}")
