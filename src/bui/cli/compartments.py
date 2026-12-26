"""CLI handler for ``bui compartment`` subcommands."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from bui.core.compartments import (
    COMPARTMENT_COLORS,
    CompartmentError,
    clone_compartment,
    create_compartment,
    destroy_compartment,
    list_compartment_secret_keys,
    list_compartments,
    load_compartment,
    reset_compartment,
)
from bui.core.model import BoundDirectory


def handle_compartment_command(argv: list[str], base_dir: Path | None = None) -> None:
    """Handle ``bui compartment <action> ...`` subcommands."""
    parser = argparse.ArgumentParser(
        prog="bui compartment",
        description="Manage Qubes-style isolated compartments.",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    p_create = sub.add_parser("create", help="Create a new compartment")
    p_create.add_argument("name", help="Compartment name")
    p_create.add_argument("--policy", default="untrusted", help="Base policy/profile name (default: untrusted)")
    p_create.add_argument("--color", default="blue", choices=COMPARTMENT_COLORS, help="Color tag (default: blue)")
    p_create.add_argument("--disposable", action="store_true", help="Use tmpfs home wiped on exit")
    p_create.add_argument("--bind", action="append", default=[], metavar="PATH", help="Extra read-only host path")
    p_create.add_argument("--bind-rw", action="append", default=[], metavar="PATH", help="Extra read-write host path")
    p_create.add_argument("--bind-env", action="append", default=[], metavar="VAR=VALUE", help="Extra env var")
    p_create.add_argument("--description", default="", help="Optional description")

    p_list = sub.add_parser("list", help="List compartments")
    p_list.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON")

    p_show = sub.add_parser("show", help="Show compartment details")
    p_show.add_argument("name", help="Compartment name")
    p_show.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON")

    p_clone = sub.add_parser("clone", help="Clone a compartment")
    p_clone.add_argument("src", help="Source compartment name")
    p_clone.add_argument("dst", help="Destination compartment name")
    p_clone.add_argument("--no-copy-home", action="store_true", help="Do not copy persistent home contents")

    p_reset = sub.add_parser("reset", help="Wipe a compartment's persistent home directory")
    p_reset.add_argument("name", help="Compartment name")

    p_destroy = sub.add_parser("destroy", help="Delete a compartment and its tracked launchers")
    p_destroy.add_argument("name", help="Compartment name")

    args = parser.parse_args(argv)

    try:
        if args.action == "create":
            bound_dirs = [
                BoundDirectory(path=Path(p).expanduser().resolve(), readonly=True)
                for p in args.bind
            ] + [
                BoundDirectory(path=Path(p).expanduser().resolve(), readonly=False)
                for p in args.bind_rw
            ]
            env_vars: dict[str, str] = {}
            for spec in args.bind_env:
                if "=" not in spec:
                    print(f"Error: Invalid --bind-env value {spec!r} (expected VAR=VALUE)", file=sys.stderr)
                    sys.exit(1)
                k, v = spec.split("=", 1)
                env_vars[k] = v
            comp = create_compartment(
                args.name,
                policy=args.policy,
                color=args.color,
                disposable=args.disposable,
                bound_dirs=bound_dirs,
                env_vars=env_vars,
                description=args.description,
                base_dir=base_dir,
            )
            mode = "disposable (tmpfs)" if comp.disposable else f"persistent ({comp.get_home_dir(base_dir)})"
            print(f"Created compartment '{comp.name}' [policy={comp.policy}, color={comp.color}, home={mode}]")

        elif args.action == "list":
            comps = list_compartments(base_dir=base_dir)
            if args.as_json:
                print(json.dumps([c.to_dict() for c in comps], indent=2))
                return
            if not comps:
                print("No compartments found")
                return
            print("Compartments:")
            for c in comps:
                kind = "disposable" if c.disposable else "persistent"
                print(f"  {c.name}  [{c.color}]  policy={c.policy}  ({kind})")

        elif args.action == "show":
            comp = load_compartment(args.name, base_dir=base_dir)
            secret_keys = list_compartment_secret_keys(comp.name, base_dir=base_dir)
            if args.as_json:
                payload = comp.to_dict()
                payload["secret_keys"] = secret_keys
                print(json.dumps(payload, indent=2))
                return
            print(f"Compartment: {comp.name}")
            print(f"  policy:      {comp.policy}")
            print(f"  color:       {comp.color}")
            print(f"  disposable:  {comp.disposable}")
            if not comp.disposable:
                print(f"  home:        {comp.get_home_dir(base_dir)}")
            if comp.description:
                print(f"  description: {comp.description}")
            if comp.bound_dirs:
                print("  bound_dirs:")
                for bd in comp.bound_dirs:
                    print(f"    - {bd}")
            if comp.env_vars:
                print(f"  env_vars:    {', '.join(sorted(comp.env_vars))}")
            if secret_keys:
                print(f"  secrets:     {', '.join(secret_keys)}")
            if comp.launchers.desktop_entries:
                print(f"  desktop:     {', '.join(comp.launchers.desktop_entries)}")
            if comp.launchers.shims:
                print(f"  shims:       {', '.join(comp.launchers.shims)}")

        elif args.action == "clone":
            comp = clone_compartment(
                args.src,
                args.dst,
                copy_home=not args.no_copy_home,
                base_dir=base_dir,
            )
            print(f"Cloned compartment '{args.src}' -> '{comp.name}'")

        elif args.action == "reset":
            reset_compartment(args.name, base_dir=base_dir)
            print(f"Reset home directory for compartment '{args.name}'")

        elif args.action == "destroy":
            summary = destroy_compartment(args.name, base_dir=base_dir)
            for item in (
                summary["removed_shims"]
                + summary["removed_desktop_entries"]
                + summary.get("removed_icons", [])
                + summary["removed_dir"]
            ):
                print(f"Removed: {item}")

    except CompartmentError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
