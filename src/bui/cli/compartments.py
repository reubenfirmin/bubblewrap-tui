"""CLI handler for ``bui compartment`` subcommands."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from bui.core.compartments import (
    COMPARTMENT_COLORS,
    CompartmentError,
    NetworkOverrides,
    clone_compartment,
    create_compartment,
    destroy_compartment,
    list_compartment_secret_keys,
    list_compartments,
    load_compartment,
    reset_compartment,
)
from bui.core.fileutils import sanitize_terminal_text
from bui.core.model import BoundDirectory


def _create_compartment_parser() -> argparse.ArgumentParser:
    """Build the argument parser for ``bui compartment``."""
    parser = argparse.ArgumentParser(
        prog="bui compartment",
        description="Manage Qubes-style isolated compartments.",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    p_create = sub.add_parser("create", help="Create a new compartment")
    p_create.add_argument("name", help="Compartment name")
    p_create.add_argument("--policy", default="untrusted", help="Base policy name (default: untrusted)")
    p_create.add_argument("--color", default="blue", choices=COMPARTMENT_COLORS, help="Color tag (default: blue)")
    p_create.add_argument("--disposable", action="store_true", help="Use tmpfs home wiped on exit")
    p_create.add_argument(
        "--compact-header",
        action="store_true",
        help="Show a concise compartment reminder instead of full bwrap/pasta commands on launch",
    )
    p_create.add_argument("--bind", action="append", default=[], metavar="PATH", help="Extra read-only host path")
    p_create.add_argument("--bind-rw", action="append", default=[], metavar="PATH", help="Extra read-write host path")
    p_create.add_argument("--bind-env", action="append", default=[], metavar="VAR=VALUE", help="Extra env var")
    p_create.add_argument(
        "--allow-loopback",
        action="store_true",
        default=None,
        help="Allow intra-compartment 127.0.0.1 / ::1 loopback (host loopback stays isolated)",
    )
    p_create.add_argument(
        "--no-allow-loopback",
        dest="allow_loopback",
        action="store_false",
        help="Block intra-compartment 127.0.0.1 / ::1 loopback even if base policy allows it",
    )
    p_create.add_argument("--description", default="", help="Optional description")
    p_create.add_argument(
        "--secrets-backend",
        choices=("auto", "keyring", "plaintext"),
        default="auto",
        help="Secrets storage backend (default: auto — encrypted keyring when available, else 0600 plaintext)",
    )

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

    return parser


def _cmd_create(args: argparse.Namespace, base_dir: Path | None) -> None:
    from bui.core.profiles import check_protected_bind_path

    bound_dirs = [
        BoundDirectory(path=Path(p).expanduser().resolve(), readonly=True)
        for p in args.bind
    ] + [
        BoundDirectory(path=Path(p).expanduser().resolve(), readonly=False)
        for p in args.bind_rw
    ]
    for bd in bound_dirs:
        blocked = check_protected_bind_path(bd.path, bd.dest)
        if blocked:
            print(f"Error: {blocked}", file=sys.stderr)
            sys.exit(1)
    env_vars: dict[str, str] = {}
    for spec in args.bind_env:
        if "=" not in spec:
            print(f"Error: Invalid --bind-env value {spec!r} (expected VAR=VALUE)", file=sys.stderr)
            sys.exit(1)
        k, v = spec.split("=", 1)
        env_vars[k] = v
    network = (
        NetworkOverrides(allow_loopback=args.allow_loopback)
        if args.allow_loopback is not None
        else None
    )
    secrets_backend = None if args.secrets_backend == "auto" else args.secrets_backend
    comp = create_compartment(
        args.name,
        policy=args.policy,
        color=args.color,
        disposable=args.disposable,
        compact_header=args.compact_header,
        bound_dirs=bound_dirs,
        env_vars=env_vars,
        network=network,
        description=args.description,
        secrets_backend=secrets_backend,
        base_dir=base_dir,
    )
    from bui.core.default_profiles import describe_secret_delivery_default

    mode = "disposable (tmpfs)" if comp.disposable else f"persistent ({sanitize_terminal_text(str(comp.get_home_dir(base_dir)))})"
    sec_mode, _sec_desc = describe_secret_delivery_default(comp.policy, disposable=comp.disposable)
    print(
        f"Created compartment '{sanitize_terminal_text(comp.name)}' "
        f"[policy={sanitize_terminal_text(comp.policy)}, color={sanitize_terminal_text(comp.color)}, home={mode}, "
        f"secrets={sanitize_terminal_text(sec_mode)}, storage={sanitize_terminal_text(comp.secrets_backend)}]"
    )


def _cmd_list(args: argparse.Namespace, base_dir: Path | None) -> None:
    comps = list_compartments(base_dir=base_dir)
    if args.as_json:
        print(json.dumps([c.to_dict() for c in comps], indent=2))
        return
    if not comps:
        print("No compartments found")
        return
    print("Compartments:")
    for comp in comps:
        kind = "disposable" if comp.disposable else "persistent"
        print(
            f"  {sanitize_terminal_text(comp.name)}  [{sanitize_terminal_text(comp.color)}]  "
            f"policy={sanitize_terminal_text(comp.policy)}  ({kind})"
        )


def _cmd_show(args: argparse.Namespace, base_dir: Path | None) -> None:
    comp = load_compartment(args.name, base_dir=base_dir)
    secret_keys = list_compartment_secret_keys(comp.name, base_dir=base_dir)
    if args.as_json:
        payload = comp.to_dict()
        payload["secret_keys"] = secret_keys
        print(json.dumps(payload, indent=2))
        return
    from bui.core.default_profiles import describe_secret_delivery_default

    sec_mode, sec_desc = describe_secret_delivery_default(comp.policy, disposable=comp.disposable)
    print(f"Compartment: {sanitize_terminal_text(comp.name)}")
    print(f"  policy:      {sanitize_terminal_text(comp.policy)}")
    print(f"  color:       {sanitize_terminal_text(comp.color)}")
    print(f"  disposable:  {comp.disposable}")
    print(f"  secrets:     {sanitize_terminal_text(sec_mode)} ({sanitize_terminal_text(sec_desc)})")
    print(f"  storage:     {sanitize_terminal_text(comp.secrets_backend)}")
    print(f"  header:      {'compact' if comp.compact_header else 'verbose'}")
    if not comp.disposable:
        print(f"  home:        {sanitize_terminal_text(str(comp.get_home_dir(base_dir)))}")
    if comp.description:
        print(f"  description: {sanitize_terminal_text(comp.description)}")
    if comp.network.allow_loopback is not None:
        state = "allowed" if comp.network.allow_loopback else "blocked"
        print(f"  loopback:    {state} (override)")
    if comp.bound_dirs:
        print("  bound_dirs:")
        for bd in comp.bound_dirs:
            print(f"    - {sanitize_terminal_text(str(bd))}")
    if comp.env_vars:
        print(f"  env_vars:    {', '.join(sanitize_terminal_text(k) for k in sorted(comp.env_vars))}")
    if secret_keys:
        print(f"  secrets:     {', '.join(sanitize_terminal_text(k) for k in secret_keys)}")
    if comp.launchers.desktop_entries:
        print(
            f"  desktop:     {', '.join(sanitize_terminal_text(d) for d in comp.launchers.desktop_entries)}"
        )
    if comp.launchers.shims:
        print(f"  shims:       {', '.join(sanitize_terminal_text(s) for s in comp.launchers.shims)}")


def _cmd_clone(args: argparse.Namespace, base_dir: Path | None) -> None:
    if not args.no_copy_home:
        try:
            src_comp = load_compartment(args.src, base_dir=base_dir)
            src_home = src_comp.get_home_dir(base_dir)
            if not src_comp.disposable and src_home.is_dir() and any(src_home.iterdir()):
                print(
                    f"Warning: Cloning persistent home of '{sanitize_terminal_text(src_comp.name)}' "
                    "copies app data inside it (including any browser cookies, OAuth/session tokens, "
                    "or app credentials). Pass --no-copy-home to start with an empty home.",
                    file=sys.stderr,
                )
        except (CompartmentError, OSError):
            pass
    comp = clone_compartment(
        args.src,
        args.dst,
        copy_home=not args.no_copy_home,
        base_dir=base_dir,
    )
    print(
        f"Cloned compartment '{sanitize_terminal_text(args.src)}' -> '{sanitize_terminal_text(comp.name)}'"
    )


def _cmd_reset(args: argparse.Namespace, base_dir: Path | None) -> None:
    reset_compartment(args.name, base_dir=base_dir)
    print(f"Reset home directory for compartment '{sanitize_terminal_text(args.name)}'")


def _cmd_destroy(args: argparse.Namespace, base_dir: Path | None) -> None:
    summary = destroy_compartment(args.name, base_dir=base_dir)
    for item in (
        summary["removed_shims"]
        + summary["removed_desktop_entries"]
        + summary.get("removed_icons", [])
        + summary["removed_dir"]
    ):
        print(f"Removed: {sanitize_terminal_text(str(item))}")
    for skipped in summary.get("skipped_desktop_entries", []):
        print(
            f"Warning: skipped unverified desktop entry cleanup: {sanitize_terminal_text(str(skipped))}",
            file=sys.stderr,
        )


_COMPARTMENT_HANDLERS = {
    "create": _cmd_create,
    "list": _cmd_list,
    "show": _cmd_show,
    "clone": _cmd_clone,
    "reset": _cmd_reset,
    "destroy": _cmd_destroy,
}


def handle_compartment_command(argv: list[str], base_dir: Path | None = None) -> None:
    """Handle ``bui compartment <action> ...`` subcommands."""
    args = _create_compartment_parser().parse_args(argv)
    try:
        _COMPARTMENT_HANDLERS[args.action](args, base_dir)
    except CompartmentError as e:
        print(f"Error: {sanitize_terminal_text(str(e))}", file=sys.stderr)
        sys.exit(1)
