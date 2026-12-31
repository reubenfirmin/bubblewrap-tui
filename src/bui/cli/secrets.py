"""CLI handler for ``bui secret`` subcommands (#236)."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from bui.core.compartments import (
    CompartmentError,
    detect_keyring_status,
    get_secrets_path,
    has_leftover_plaintext_secrets,
    list_compartment_secret_keys,
    load_compartment,
    migrate_compartment_secrets,
    remove_compartment_secret,
    set_compartment_secret,
    validate_secret_key,
)
from bui.core.fileutils import sanitize_terminal_text


def handle_secret_command(argv: list[str], *, base_dir: Path | None = None) -> None:
    """Handle ``bui secret <set|list|remove|status|migrate> ...`` subcommands."""
    parser = argparse.ArgumentParser(
        prog="bui secret",
        description=(
            "Manage per-compartment secrets (Secret Service keyring or 0600 secrets.env; "
            "delivered via anonymous memfd descriptor, never passed in bwrap argv)."
        ),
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
    p_set.add_argument(
        "--allow-plaintext",
        action="store_true",
        help="Confirm storing the first secret in unencrypted mode 0600 secrets.env when no unlocked keyring is available",
    )
    p_set.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Confirm plaintext secret storage without interactive prompt",
    )

    p_list = sub.add_parser("list", help="List secret key names for a compartment (never prints values)")
    p_list.add_argument("compartment", help="Compartment name")
    p_list.add_argument("--json", action="store_true", dest="as_json", help="Output JSON list")

    p_rm = sub.add_parser("remove", aliases=["rm", "unset"], help="Remove a secret from a compartment")
    p_rm.add_argument("compartment", help="Compartment name")
    p_rm.add_argument("key", help="Secret key name to remove")

    p_status = sub.add_parser("status", help="Show secret storage backend and host keyring status")
    p_status.add_argument("compartment", help="Compartment name")
    p_status.add_argument("--json", action="store_true", dest="as_json", help="Output JSON status")

    p_mig = sub.add_parser(
        "migrate",
        help="Migrate compartment secrets between plaintext (0600) and encrypted keyring",
    )
    p_mig.add_argument("compartment", help="Compartment name")
    p_mig.add_argument("backend", choices=("keyring", "plaintext"), help="Target secret storage backend")

    args = parser.parse_args(argv)

    try:
        if args.action == "set":
            key = validate_secret_key(args.key)
            # Capture compartment identity BEFORE interactive prompt / stdin read so
            # a destroy+recreate during input is rejected (#230).
            comp = load_compartment(args.compartment, base_dir=base_dir)
            if comp.secrets_backend == "plaintext":
                secrets_file = get_secrets_path(args.compartment, base_dir=base_dir)
                is_first_plaintext = not os.path.lexists(secrets_file)
                if is_first_plaintext:
                    kr = detect_keyring_status()
                    print(
                        f"Storage backend for '{sanitize_terminal_text(comp.name)}': "
                        f"plaintext secrets.env (mode 0600, unencrypted on disk; "
                        f"host keyring: {sanitize_terminal_text(kr.reason)}).",
                        file=sys.stderr,
                    )
                    if not (args.allow_plaintext or args.yes):
                        if not sys.stdin.isatty() or args.stdin:
                            print(
                                "Error: Refusing to store the first plaintext secret non-interactively "
                                "without --allow-plaintext (or --yes). Unlock your host keyring and "
                                f"run 'bui secret migrate {sanitize_terminal_text(comp.name)} keyring', "
                                "or re-run with --allow-plaintext.",
                                file=sys.stderr,
                            )
                            sys.exit(1)
                        try:
                            answer = input(
                                "Store secret unencrypted in mode 0600 secrets.env? [y/N]: "
                            )
                        except EOFError:
                            answer = ""
                        if answer.strip().lower() not in ("y", "yes"):
                            print("Aborted.", file=sys.stderr)
                            sys.exit(1)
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
            location = set_compartment_secret(
                args.compartment,
                key,
                value,
                base_dir=base_dir,
                expected_media_id=comp.media_id,
            )
            if str(location).startswith("keyring:"):
                print(f"Saved secret '{key}' for compartment '{args.compartment}' (encrypted keyring)")
            else:
                print(f"Saved secret '{key}' for compartment '{args.compartment}' ({location}, mode 0600)")

        elif args.action == "list":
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
            comp = load_compartment(args.compartment, base_dir=base_dir)
            removed = remove_compartment_secret(
                args.compartment,
                args.key,
                base_dir=base_dir,
                expected_media_id=comp.media_id,
            )
            if not removed:
                print(
                    f"Secret '{args.key}' not found in compartment '{args.compartment}'",
                    file=sys.stderr,
                )
                sys.exit(1)
            print(f"Removed secret '{args.key}' from compartment '{args.compartment}'")

        elif args.action == "status":
            comp = load_compartment(args.compartment, base_dir=base_dir)
            keys = list_compartment_secret_keys(args.compartment, base_dir=base_dir)
            kr = detect_keyring_status()
            leftover_plain = has_leftover_plaintext_secrets(args.compartment, base_dir=base_dir)
            if args.as_json:
                print(
                    json.dumps(
                        {
                            "compartment": comp.name,
                            "media_id": comp.media_id,
                            "backend": comp.secrets_backend,
                            "keys": keys,
                            "leftover_plaintext_file": leftover_plain,
                            "keyring": kr.to_dict(),
                        },
                        indent=2,
                    )
                )
                return
            backend_label = "Encrypted keyring (Secret Service)" if comp.secrets_backend == "keyring" else "Plaintext secrets.env (0600)"
            print(f"Compartment '{comp.name}' secrets backend: {backend_label}")
            print(f"  Stored keys: {len(keys)}" + (f" ({', '.join(keys)})" if keys else ""))
            kr_state = "ready" if kr.ready else ("locked" if kr.locked else "unavailable")
            print(f"  Host keyring: {kr_state} — {kr.reason}")
            if leftover_plain:
                print(
                    "  Warning: leftover plaintext secrets.env detected from an interrupted migration; "
                    f"re-run 'bui secret migrate {comp.name} keyring' to verify and remove it."
                )

        elif args.action == "migrate":
            comp = load_compartment(args.compartment, base_dir=base_dir)
            keys = migrate_compartment_secrets(
                args.compartment,
                args.backend,
                base_dir=base_dir,
                expected_media_id=comp.media_id,
            )
            print(
                f"Migrated {len(keys)} secret(s) for '{args.compartment}' to '{args.backend}' backend "
                "(readback verified)."
            )
            if args.backend == "keyring":
                print(
                    "Note: Any prior backups or filesystem snapshots created before migration may still "
                    "contain plaintext secrets.env copies. Rotate high-value credentials if exposed."
                )

    except CompartmentError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
