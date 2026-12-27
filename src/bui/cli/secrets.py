"""CLI handler for ``bui secret`` subcommands."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from bui.core.compartments import (
    CompartmentError,
    list_compartment_secret_keys,
    remove_compartment_secret,
    set_compartment_secret,
    validate_secret_key,
)


def handle_secret_command(argv: list[str], *, base_dir: Path | None = None) -> None:
    """Handle ``bui secret <set|list|remove> ...`` subcommands."""
    parser = argparse.ArgumentParser(
        prog="bui secret",
        description="Manage per-compartment secrets (stored 0600, never passed in bwrap argv).",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    p_set = sub.add_parser("set", help="Set a secret for a compartment (prompts hidden by default)")
    p_set.add_argument("compartment", help="Compartment name")
    p_set.add_argument("key", help="Environment variable name (e.g., GH_TOKEN, ANTHROPIC_API_KEY)")
    src = p_set.add_mutually_exclusive_group()
    src.add_argument(
        "--from-env",
        nargs="?",
        const="",
        default=None,
        metavar="HOST_VAR",
        help="Read secret value from host environment variable (defaults to KEY)",
    )
    src.add_argument(
        "--stdin",
        action="store_true",
        help="Read secret value from standard input (trailing newline stripped)",
    )

    p_list = sub.add_parser("list", help="List secret key names for a compartment (never prints values)")
    p_list.add_argument("compartment", help="Compartment name")
    p_list.add_argument("--json", action="store_true", dest="as_json", help="Output JSON list")

    p_rm = sub.add_parser("remove", aliases=["rm", "unset"], help="Remove a secret from a compartment")
    p_rm.add_argument("compartment", help="Compartment name")
    p_rm.add_argument("key", help="Secret key name to remove")

    args = parser.parse_args(argv)

    try:
        if args.action == "set":
            key = validate_secret_key(args.key)
            if args.from_env is not None:
                host_var = args.from_env or key
                value = os.environ.get(host_var)
                if value is None:
                    print(
                        f"Error: Host environment variable '{host_var}' is not set.",
                        file=sys.stderr,
                    )
                    sys.exit(1)
            elif args.stdin:
                value = sys.stdin.read().rstrip("\r\n")
            else:
                if not sys.stdin.isatty():
                    value = sys.stdin.read().rstrip("\r\n")
                else:
                    value = getpass.getpass(f"Enter value for {key} ({args.compartment}): ")
            if not value:
                print("Error: Secret value cannot be empty.", file=sys.stderr)
                sys.exit(1)
            path = set_compartment_secret(args.compartment, key, value, base_dir=base_dir)
            print(f"Saved secret '{key}' for compartment '{args.compartment}' ({path}, mode 0600)")

        elif args.action == "list":
            # Verify compartment exists via list/load
            from bui.core.compartments import load_compartment

            load_compartment(args.compartment, base_dir=base_dir)
            keys = list_compartment_secret_keys(args.compartment, base_dir=base_dir)
            if args.as_json:
                print(json.dumps(keys, indent=2))
                return
            if not keys:
                print(f"No secrets stored for compartment '{args.compartment}'")
                return
            print(f"Secrets for '{args.compartment}' (values hidden):")
            for k in keys:
                print(f"  {k}")

        elif args.action in ("remove", "rm", "unset"):
            removed = remove_compartment_secret(args.compartment, args.key, base_dir=base_dir)
            if not removed:
                print(
                    f"Secret '{args.key}' not found in compartment '{args.compartment}'",
                    file=sys.stderr,
                )
                sys.exit(1)
            print(f"Removed secret '{args.key}' from compartment '{args.compartment}'")

    except CompartmentError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
