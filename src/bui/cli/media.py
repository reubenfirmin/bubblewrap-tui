"""CLI handler for ``bui media`` (PipeWire-only mediated media controls, #209)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from bui.core.compartments import CompartmentError, list_compartments, load_compartment
from bui.core.fileutils import sanitize_terminal_text
from bui.core.desktop.pipewire_media import (
    MEDIA_CLASSES,
    MediaReadError,
    PipeWireMediaError,
    check_media_policy_status,
    install_wireplumber_policy,
    read_media_state,
    set_compartment_media_permission,
    set_global_media_permission,
    validate_media_state_for_status,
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
    scope_group = p_set.add_mutually_exclusive_group()
    scope_group.add_argument(
        "--global",
        dest="is_global",
        action="store_true",
        help="Explicitly target the global master switch",
    )
    scope_group.add_argument(
        "--compartment",
        dest="compartment_name",
        metavar="NAME",
        default=None,
        help="Explicitly target a compartment by name (even if named 'global')",
    )
    p_set.add_argument("args", nargs="+", help="[scope] <media_class> <on|off>")

    args = parser.parse_args(argv)
    if not args.action:
        parser.print_help()
        return

    if args.action == "status":
        status = check_media_policy_status(config_home=config_home, data_home=data_home)
        media_state = None
        read_error: str | None = status.read_error
        if status.policy_active:
            try:
                candidate = (
                    status.state
                    if status.state is not None
                    else read_media_state(raise_on_error=True)
                )
                media_state = validate_media_state_for_status(status, candidate)
            except MediaReadError as e:
                media_state = None
                read_error = str(e)
                status.policy_active = False
                status.read_error = read_error
                status.state = None

        id_to_name = {
            c.media_id: c.name for c in list_compartments(base_dir=base_dir)
        }
        if args.as_json:
            state_dict = media_state.to_dict() if media_state is not None else None
            if state_dict is not None:
                state_dict["compartment_names"] = {
                    mid: id_to_name[mid]
                    for mid in state_dict["compartments"]
                    if mid in id_to_name
                }
            payload = {
                "policy": status.to_dict(),
                "state": state_dict,
                "read_error": read_error,
            }
            print(json.dumps(payload, indent=2))
            return

        print(f"PipeWire media enforcement: {'ACTIVE' if status.ready else 'INACTIVE (fail-closed)'}")
        if not status.ready:
            print(f"  Reason: {sanitize_terminal_text(status.reason)}")
        if status.wireplumber_version:
            ver = ".".join(str(x) for x in status.wireplumber_version)
            print(f"  WirePlumber: {ver}")
        if read_error and media_state is None:
            print(f"  State: UNKNOWN ({sanitize_terminal_text(read_error)})")
        elif media_state is not None:
            g = media_state.global_perms
            print(
                f"  Global Master:  speaker={'ON' if g.speaker else 'OFF'}  "
                f"camera={'ON' if g.camera else 'OFF'}  mic={'ON' if g.mic else 'OFF'}"
            )
            if media_state.compartments:
                print("  Compartments:")
                for mid, perms in sorted(media_state.compartments.items()):
                    display_name = sanitize_terminal_text(id_to_name.get(mid, mid))
                    eff = media_state.effective(mid)
                    parts = []
                    for mc in MEDIA_CLASSES:
                        raw = perms.get(mc)
                        active = eff.get(mc)
                        label = "ON" if active else ("ARMED (global OFF)" if raw else "OFF")
                        parts.append(f"{mc}={label}")
                    print(f"    {display_name}: {', '.join(parts)}")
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
            print(f"Error: {sanitize_terminal_text(str(e))}", file=sys.stderr)
            sys.exit(1)

        print(f"Installed WirePlumber config: {sanitize_terminal_text(str(conf_path))}")
        print(f"Installed WirePlumber script: {sanitize_terminal_text(str(script_path))}")
        if args.no_restart:
            print("Restart WirePlumber (`systemctl --user restart wireplumber`) to activate.")
        elif status.ready:
            print("WirePlumber reloaded and bui PipeWire media policy is ACTIVE (all toggles start OFF).")
        else:
            print(
                f"Warning: Policy files installed, but enforcement is not yet active: {sanitize_terminal_text(status.reason)}",
                file=sys.stderr,
            )
            sys.exit(1)
        return

    if args.action == "set":
        pos = list(args.args)
        if args.is_global:
            if len(pos) != 2:
                p_set.error("--global expects <media_class> <on|off>")
            target_global = True
            scope_name = "global"
            media_class, state_str = pos
        elif args.compartment_name is not None:
            if len(pos) != 2:
                p_set.error("--compartment NAME expects <media_class> <on|off>")
            target_global = False
            scope_name = args.compartment_name
            media_class, state_str = pos
        else:
            if len(pos) != 3:
                p_set.error("expected <scope> <media_class> <on|off>")
            scope_name, media_class, state_str = pos
            target_global = scope_name == "global"

        if media_class not in MEDIA_CLASSES:
            p_set.error(f"invalid media_class {media_class!r} (choose from {', '.join(MEDIA_CLASSES)})")
        if state_str not in ("on", "off"):
            p_set.error(f"invalid state {state_str!r} (choose from on, off)")

        enabled = state_str == "on"
        if target_global:
            try:
                load_compartment("global", base_dir=base_dir)
                print(
                    "Note: A compartment named 'global' exists; targeting the Global master switch. "
                    "Use `bui media set --compartment global ...` to toggle that compartment.",
                    file=sys.stderr,
                )
            except CompartmentError:
                pass
            try:
                set_global_media_permission(media_class, enabled)
            except PipeWireMediaError as e:
                print(f"Error: {sanitize_terminal_text(str(e))}", file=sys.stderr)
                sys.exit(1)
            print(f"Global {media_class}: {'ON' if enabled else 'OFF'}")
        else:
            try:
                comp = load_compartment(scope_name, base_dir=base_dir)
            except CompartmentError as e:
                print(f"Error: {sanitize_terminal_text(str(e))}", file=sys.stderr)
                sys.exit(1)
            try:
                new_state = set_compartment_media_permission(comp.media_id, media_class, enabled)
            except PipeWireMediaError as e:
                print(f"Error: {sanitize_terminal_text(str(e))}", file=sys.stderr)
                sys.exit(1)
            label = "ON" if enabled else "OFF"
            eff = new_state.effective(comp.media_id).get(media_class)
            note = " (muted while Global master is OFF)" if (enabled and not eff) else ""
            print(f"{sanitize_terminal_text(scope_name)} {media_class}: {label}{note}")
