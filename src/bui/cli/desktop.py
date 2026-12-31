"""CLI handlers for ``bui desktop`` and ``bui shim`` subcommands."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from bui.core.desktop import (
    DesktopEntryError,
    ShimError,
    add_desktop_entry,
    add_shim,
    discover_host_desktop_entries,
    list_managed_desktop_entries,
    list_shims,
    remove_desktop_entry,
    remove_shim,
)
from bui.core.fileutils import sanitize_terminal_text


def handle_desktop_command(
    argv: list[str],
    *,
    base_dir: Path | None = None,
    applications_dir: Path | None = None,
    icons_dir: Path | None = None,
    search_dirs: list[Path] | None = None,
) -> None:
    """Handle ``bui desktop list-host|add|list|remove ...``."""
    parser = argparse.ArgumentParser(
        prog="bui desktop",
        description="Manage compartment .desktop application launchers.",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    p_host = sub.add_parser("list-host", help="List installed host .desktop applications")
    p_host.add_argument("--search", "-s", default=None, help="Filter by name, ID, or comment")
    p_host.add_argument("--all", action="store_true", dest="include_hidden", help="Include NoDisplay/Hidden entries")
    p_host.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON")

    p_add = sub.add_parser(
        "add",
        help="Clone a host .desktop entry into ~/.local/share/applications/bui-<comp>-<app>.desktop wrapping Exec= with bui-launch",
    )
    p_add.add_argument("compartment", help="Target compartment name")
    p_add.add_argument(
        "app",
        help="Existing host .desktop ID (e.g. google-chrome.desktop from `bui desktop list-host`), display name, or path",
    )
    p_add.add_argument("--name", default=None, help="Custom launcher display name")
    p_add.add_argument("--bind", action="append", default=[], metavar="PATH", help="Extra read-only host path")
    p_add.add_argument("--no-secrets", action="store_true", help="Suppress compartment secrets for this launcher")
    p_add.add_argument("--secret", action="append", default=[], metavar="KEY", help="Inject only named compartment secret (repeatable)")
    p_add.add_argument("--no-badge", action="store_true", help="Do not generate a color-badged icon")

    p_list = sub.add_parser("list", help="List bui-managed .desktop launchers")
    p_list.add_argument("compartment", nargs="?", default=None, help="Optional compartment filter")
    p_list.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON")

    p_rm = sub.add_parser("remove", help="Remove a managed .desktop launcher")
    p_rm.add_argument("entry_id", help="Managed desktop entry ID (e.g. bui-work-chrome)")

    args = parser.parse_args(argv)

    try:
        if args.action == "list-host":
            entries = discover_host_desktop_entries(
                search_dirs=search_dirs,
                include_hidden=args.include_hidden,
                query=args.search,
            )
            if args.as_json:
                print(json.dumps([e.to_dict() for e in entries], indent=2))
                return
            if not entries:
                print("No host desktop applications found")
                return
            for entry in entries:
                print(
                    f"  {sanitize_terminal_text(entry.desktop_id):<36} "
                    f"{sanitize_terminal_text(entry.name)}"
                )

        elif args.action == "add":
            if args.no_secrets and args.secret:
                print("Error: --no-secrets and --secret cannot be combined.", file=sys.stderr)
                sys.exit(1)
            extra_binds = [Path(p).expanduser().resolve() for p in args.bind]
            created = add_desktop_entry(
                args.compartment,
                args.app,
                custom_name=args.name,
                extra_binds=extra_binds,
                no_secrets=args.no_secrets,
                secret_names=args.secret or None,
                badge_icon=not args.no_badge,
                base_dir=base_dir,
                applications_dir=applications_dir,
                icons_dir=icons_dir,
                search_dirs=search_dirs,
            )
            print(f"Created launcher: {sanitize_terminal_text(str(created.path))}")
            print(f"  Name: {sanitize_terminal_text(created.name)}")
            print(f"  Exec: {sanitize_terminal_text(created.exec_line)}")
            if created.icon_path:
                print(f"  Icon: {sanitize_terminal_text(str(created.icon_path))}")

        elif args.action == "list":
            managed = list_managed_desktop_entries(
                compartment=args.compartment,
                applications_dir=applications_dir,
            )
            if args.as_json:
                print(json.dumps([m.to_dict() for m in managed], indent=2))
                return
            if not managed:
                print("No managed desktop launchers found")
                return
            for item in managed:
                print(
                    f"  {sanitize_terminal_text(item.entry_id):<36} "
                    f"[{sanitize_terminal_text(item.compartment)}]  "
                    f"{sanitize_terminal_text(item.name)}"
                )

        elif args.action == "remove":
            removed = remove_desktop_entry(
                args.entry_id,
                base_dir=base_dir,
                applications_dir=applications_dir,
                icons_dir=icons_dir,
            )
            for item in removed:
                print(f"Removed: {sanitize_terminal_text(str(item))}")

    except DesktopEntryError as e:
        print(f"Error: {sanitize_terminal_text(str(e))}", file=sys.stderr)
        sys.exit(1)


def handle_shim_command(
    argv: list[str],
    *,
    base_dir: Path | None = None,
    bin_dir: Path | None = None,
) -> None:
    """Handle ``bui shim add|list|remove ...``."""
    parser = argparse.ArgumentParser(
        prog="bui shim",
        description="Manage host-binary and compartment-local CLI shims in ~/.local/bin.",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    p_add = sub.add_parser("add", help="Create a CLI shim bound to a compartment")
    p_add.add_argument("compartment", help="Target compartment name")
    p_add.add_argument("binary", help="Host binary path/name or /home/sandbox/... path")
    p_add.add_argument("--as", dest="shim_name", default=None, help="Custom shim name in ~/.local/bin")
    p_add.add_argument("--no-bind-cwd", action="store_true", help="Do not automatically bind CWD read-write")
    p_add.add_argument("--bind", action="append", default=[], metavar="PATH", help="Extra read-only host path")
    p_add.add_argument("--bind-env", action="append", default=[], metavar="VAR=VALUE", help="Extra env var")
    p_add.add_argument("--no-secrets", action="store_true", help="Suppress compartment secrets for this shim")
    p_add.add_argument("--secret", action="append", default=[], metavar="KEY", help="Inject only named compartment secret (repeatable)")
    p_add.add_argument("--force", action="store_true", help="Overwrite an existing non-bui executable")

    p_list = sub.add_parser("list", help="List bui-managed CLI shims")
    p_list.add_argument("compartment", nargs="?", default=None, help="Optional compartment filter")
    p_list.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON")

    p_rm = sub.add_parser("remove", help="Remove a bui-managed CLI shim")
    p_rm.add_argument("shim_name", help="Name of the shim in ~/.local/bin")

    args = parser.parse_args(argv)

    try:
        if args.action == "add":
            if args.no_secrets and args.secret:
                print("Error: --no-secrets and --secret cannot be combined.", file=sys.stderr)
                sys.exit(1)
            extra_binds = [Path(p).expanduser().resolve() for p in args.bind]
            shim = add_shim(
                args.compartment,
                args.binary,
                shim_name=args.shim_name,
                bind_cwd=not args.no_bind_cwd,
                extra_binds=extra_binds,
                extra_env=args.bind_env,
                no_secrets=args.no_secrets,
                secret_names=args.secret or None,
                force=args.force,
                base_dir=base_dir,
                bin_dir=bin_dir,
            )
            print(f"Created shim: {sanitize_terminal_text(str(shim.path))}")
            print(f"  Compartment: {sanitize_terminal_text(shim.compartment)}")
            print(f"  Target:      {sanitize_terminal_text(shim.target_binary)}")
            print(f"  Bind CWD:    {shim.bind_cwd}")

        elif args.action == "list":
            shims = list_shims(compartment=args.compartment, bin_dir=bin_dir)
            if args.as_json:
                print(json.dumps([s.to_dict() for s in shims], indent=2))
                return
            if not shims:
                print("No managed CLI shims found")
                return
            for s in shims:
                cwd_tag = "bind-cwd" if s.bind_cwd else "no-cwd"
                print(
                    f"  {sanitize_terminal_text(s.name):<24} "
                    f"[{sanitize_terminal_text(s.compartment)}]  ({cwd_tag})  -> "
                    f"{sanitize_terminal_text(s.target_binary)}"
                )

        elif args.action == "remove":
            removed = remove_shim(args.shim_name, base_dir=base_dir, bin_dir=bin_dir)
            print(f"Removed: {sanitize_terminal_text(str(removed))}")

    except ShimError as e:
        print(f"Error: {sanitize_terminal_text(str(e))}", file=sys.stderr)
        sys.exit(1)
