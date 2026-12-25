"""Command-line interface for bui."""

import argparse
import json
import os
import shlex
import signal
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from bui.core.model import SandboxConfig

from bui import BUI_VERSION
from bui.core.command_execution import execute_sandbox
from bui.core.compartments import (
    COMPARTMENT_COLORS,
    CompartmentError,
    clone_compartment,
    create_compartment,
    destroy_compartment,
    list_compartments,
    load_compartment,
    reset_compartment,
)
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
from bui.core.detection import bind_command_executable
from bui.core.installer import check_for_updates, do_install, do_update, show_update_notice
from bui.core.launch import run_compartment_command
from bui.core.runtime import (
    RuntimeControlError,
    format_bytes,
    format_cpu_usec,
    get_running_instances_for,
    inspect_all_running,
    kill_instance,
    kill_pid_in_instance,
    pause_instance,
    render_process_tree,
    resume_instance,
)
from bui.core.model import BoundDirectory, SandboxConfig
from bui.core.net import (
    NetControlError,
    check_pasta,
    connect_instance_net_control,
    get_install_instructions,
)
from bui.core.profiles import BUI_PROFILES_DIR, Profile
from bui.core.sandbox import (
    BUI_STATE_DIR,
    clean_temp_files,
    cleanup_orphaned_sandboxes,
    find_executables,
    get_overlay_write_dir,
    get_sandbox_dir,
    get_sandbox_work_dir,
    install_sandbox_binary,
    list_overlays,
    list_profiles,
    list_sandboxes,
    register_sandbox,
    uninstall_sandbox,
)

# Global to store update message for display after TUI exits
_update_available: str | None = None


@dataclass
class ParsedArgs:
    """Parsed command-line arguments."""

    command: list[str]
    profile_path: str | None
    sandbox_name: str | None
    bind_cwd: bool
    bind_paths: list[Path]
    bind_env: list[str]
    compartment_name: str | None = None
    bind_rw_paths: list[Path] = field(default_factory=list)
    detach: bool = False
    use_pty: bool = True
    quiet: bool = False
    enable_join: bool = False
    open_manager: bool = False


def print_error_box(title: str, *lines: str) -> None:
    """Print a formatted error box to stderr.

    Args:
        title: The error title (will be prefixed with "Error: ")
        *lines: Additional lines to print in the box
    """
    print("=" * 60, file=sys.stderr)
    print(f"Error: {title}", file=sys.stderr)
    print("", file=sys.stderr)
    for line in lines:
        print(line, file=sys.stderr)
    print("=" * 60, file=sys.stderr)


def load_profile(profile_name: str, command: list[str]) -> SandboxConfig:
    """Load a profile from the profiles directory.

    Args:
        profile_name: Profile name (without .json) or full path
        command: Command to run in sandbox
    """
    from bui.core.profiles import ProfileError, ProfileValidationError

    # If it's a simple name (no path separators), look in the default profiles dir
    if "/" not in profile_name and "\\" not in profile_name:
        # Add .json extension if not present
        if not profile_name.endswith(".json"):
            profile_name = f"{profile_name}.json"
        path = BUI_PROFILES_DIR / profile_name
    else:
        # Explicit path provided
        path = Path(profile_name).expanduser().resolve()

    if not path.exists():
        print(f"Error: Profile not found: {path}", file=sys.stderr)
        sys.exit(1)

    try:
        profile = Profile(path)
        config, warnings = profile.load(command)
        # Print any warnings
        for warning in warnings:
            print(f"Warning: {warning}", file=sys.stderr)
        return config
    except ProfileValidationError as e:
        print(f"Profile validation error: {e}", file=sys.stderr)
        sys.exit(1)
    except ProfileError as e:
        print(f"Profile error: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error loading profile: {e}", file=sys.stderr)
        sys.exit(1)


def needs_shell_wrap(command: list[str]) -> bool:
    """Check if command needs to be wrapped in a shell.

    Checks all arguments for shell metacharacters, not just single-arg commands.
    This handles cases like: /bin/bash -c "cmd | cmd"
    """
    shell_chars = ["|", "&&", "||", ";", ">", "<", "$(", "`"]
    # Check all arguments for shell metacharacters
    for arg in command:
        if any(c in arg for c in shell_chars):
            return True
    return False


class BuiHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Custom formatter that shows our structured help."""

    def format_help(self) -> str:
        lines = [
            "Bubblewrap TUI - A visual interface for configuring bubblewrap sandboxes.",
            f"Version: {BUI_VERSION}",
            "",
            "Core:",
            "  bui                                   Open Qubes-style Compartment Manager TUI",
            "  bui -- <command> [args...]            Configure and run a sandboxed command",
            "",
            "Bui Install/Update:",
            "  bui --install                         Install bui to ~/.local/bin",
            "  bui --update                          Download latest version and install",
            "",
            "Profile & Compartment Options:",
            "  bui --compartment <name> -- <cmd>     Run command inside a named compartment",
            "  bui --profile <name> -- <command>     Load profile and run command",
            "  bui --sandbox <name>                  Name for overlay storage (legacy; use --profile)",
            "  bui --bind[-dir] <path>               Bind path read-only (repeatable)",
            "  bui --bind-rw <path>                  Bind path read-write (repeatable)",
            "  bui --bind-cwd                        Bind CWD read-write",
            "  bui --bind-env <VAR=VALUE>            Set env var in sandbox (repeatable)",
            "  bui --detach, -d                      Launch detached without PTY (for GUI apps)",
            "  bui --no-pty                          Run foreground without allocating a PTY",
            "  bui --list-profiles                   List available profiles",
            "",
            "Compartment Management:",
            "  bui compartment create <name>         Create a compartment (--policy, --color, --disposable)",
            "  bui compartment list [--json]         List compartments",
            "  bui compartment show <name> [--json]  Show compartment details",
            "  bui compartment clone <src> <dst>     Clone a compartment (--no-copy-home)",
            "  bui compartment reset <name>          Wipe compartment home directory",
            "  bui compartment destroy <name>        Remove compartment and tracked launchers",
            "",
            "Desktop Launchers (.desktop) & CLI Shims:",
            "  bui desktop list-host [--search Q]    List installed host desktop applications",
            "  bui desktop add <comp> <app>          Create sandboxed .desktop launcher for app",
            "  bui desktop list [compartment]        List managed sandboxed .desktop launchers",
            "  bui desktop remove <id>               Remove a managed .desktop launcher",
            "  bui shim add <comp> <binary> [--as N] Wrap host/sandbox binary in ~/.local/bin",
            "  bui shim list [compartment] [--json]  List managed CLI shims",
            "  bui shim remove <name>                Remove a managed CLI shim",
            "",
            "Runtime Inspection & Control:",
            "  bui ps [--tree] [--json]              List running sandboxes & process trees",
            "  bui top [--interval N] [--once]       Live resource monitor for running sandboxes",
            "  bui pause <compartment|id>            Freeze all processes in a sandbox",
            "  bui resume <compartment|id>           Unfreeze a paused sandbox",
            "  bui kill <compartment|id> [--pid PID] Terminate a sandbox (or single PID inside it)",
            "  bui shell <compartment> [--join]      Open a shell in (or join a running) compartment",
            "  bui net cut|restore <target>          Live network kill switch for a running sandbox",
            "  bui net allow-host|block-host <t> <h> Live DNS rule update for a running sandbox",
            "  bui net log|status <target> [--json]  Inspect live DNS queries & firewall state",
            "",
            "Legacy Sandbox Management:",
            "  bui --sandbox <name> --install [--profile <p>]",
            "                                        Create wrapper script in ~/.local/bin",
            "                                        (uses 'untrusted' profile by default)",
            "  bui --sandbox <name> --uninstall      Remove sandbox and wrapper scripts",
            "  bui --list-sandboxes                  List installed sandboxes",
            "  bui --list-overlays                   List overlay directories",
            "  bui --clean                           Remove temporary network filter files",
            "",
            "Examples:",
            "",
            "  # Launch TUI to configure a sandbox interactively",
            "  bui -- /bin/bash",
            "  bui -- python script.py arg1 arg2",
            "",
            "  # Install Claude Code in a sandbox",
            "  bui --profile untrusted --sandbox claude -- 'curl -fsSL https://claude.ai/install.sh | bash'",
            "  bui --sandbox claude --install",
            "",
            "  # Install Vercel CLI in a sandbox (npm pattern for nvm users)",
            "  bui --profile untrusted --sandbox vercel --bind $(dirname $(which npm)) \\",
            "       --bind-env NPM_CONFIG_PREFIX=/home/sandbox/.npm-global \\",
            "       -- npm install -g vercel",
            "  bui --sandbox vercel --install",
            "",
            "Built-in Profiles:",
            "  untrusted             Safe sandbox blocking localhost/private networks",
            "",
            "  Example: bui --profile untrusted --sandbox myapp -- bash",
        ]
        return "\n".join(lines) + "\n"


def create_parser() -> argparse.ArgumentParser:
    """Create argument parser for bui CLI."""
    parser = argparse.ArgumentParser(
        prog="bui",
        formatter_class=BuiHelpFormatter,
        add_help=True,
    )

    # Bui install/update (mutually exclusive standalone actions)
    parser.add_argument("--install", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--update", action="store_true", help=argparse.SUPPRESS)

    # Profile & compartment options
    parser.add_argument("--compartment", "-c", metavar="NAME", help=argparse.SUPPRESS)
    parser.add_argument("--profile", metavar="NAME", help=argparse.SUPPRESS)
    parser.add_argument("--sandbox", metavar="NAME", help=argparse.SUPPRESS)
    parser.add_argument("--bind", "--bind-dir", metavar="PATH", action="append", default=[], help=argparse.SUPPRESS)
    parser.add_argument("--bind-rw", metavar="PATH", action="append", default=[], help=argparse.SUPPRESS)
    parser.add_argument("--bind-cwd", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--bind-env", metavar="VAR=VALUE", action="append", default=[], help=argparse.SUPPRESS)
    parser.add_argument("--detach", "-d", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--no-pty", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--quiet", "-q", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--enable-join", action="store_true", help=argparse.SUPPRESS)

    # Sandbox management
    parser.add_argument("--uninstall", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--list-sandboxes", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--list-overlays", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--list-profiles", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--clean", action="store_true", help=argparse.SUPPRESS)

    # Command to run (everything after --)
    parser.add_argument("command", nargs="*", help=argparse.SUPPRESS)

    return parser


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
            if args.as_json:
                print(json.dumps(comp.to_dict(), indent=2))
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


def _print_ps_table(snapshots, *, show_tree: bool = False) -> None:
    """Render running sandbox snapshots as a clean aligned table."""
    if not snapshots:
        print("No running sandboxes")
        return

    header = (
        f"{'ID':<10} {'COMPARTMENT':<16} {'STATUS':<8} {'PROCS':>5} "
        f"{'MEMORY':>10} {'CPU':>8} {'NET':<8} COMMAND"
    )
    print(header)
    print("-" * len(header))
    for snap in snapshots:
        inst = snap.instance
        comp = (inst.compartment or "-")[:16]
        cmd_str = " ".join(inst.command)
        print(
            f"{inst.instance_id:<10} {comp:<16} {snap.status:<8} {len(snap.processes):>5} "
            f"{format_bytes(snap.memory_bytes):>10} {format_cpu_usec(snap.cpu_usage_usec):>8} "
            f"{inst.network_mode:<8} {cmd_str}"
        )
        if show_tree and snap.process_tree:
            for line in render_process_tree(snap.process_tree, indent="  "):
                print(line)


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
        description="Manage sandboxed .desktop application launchers.",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    p_host = sub.add_parser("list-host", help="List installed host .desktop applications")
    p_host.add_argument("--search", "-s", default=None, help="Filter by name, ID, or comment")
    p_host.add_argument("--all", action="store_true", dest="include_hidden", help="Include NoDisplay/Hidden entries")
    p_host.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON")

    p_add = sub.add_parser("add", help="Create a sandboxed .desktop launcher in a compartment")
    p_add.add_argument("compartment", help="Target compartment name")
    p_add.add_argument("app", help="Host .desktop ID, display name, or path")
    p_add.add_argument("--name", default=None, help="Custom launcher display name")
    p_add.add_argument("--bind", action="append", default=[], metavar="PATH", help="Extra read-only host path")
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
                print(f"  {entry.desktop_id:<36} {entry.name}")

        elif args.action == "add":
            extra_binds = [Path(p).expanduser().resolve() for p in args.bind]
            created = add_desktop_entry(
                args.compartment,
                args.app,
                custom_name=args.name,
                extra_binds=extra_binds,
                badge_icon=not args.no_badge,
                base_dir=base_dir,
                applications_dir=applications_dir,
                icons_dir=icons_dir,
                search_dirs=search_dirs,
            )
            print(f"Created launcher: {created.path}")
            print(f"  Name: {created.name}")
            print(f"  Exec: {created.exec_line}")
            if created.icon_path:
                print(f"  Icon: {created.icon_path}")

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
                print(f"  {item.entry_id:<36} [{item.compartment}]  {item.name}")

        elif args.action == "remove":
            removed = remove_desktop_entry(
                args.entry_id,
                base_dir=base_dir,
                applications_dir=applications_dir,
                icons_dir=icons_dir,
            )
            for item in removed:
                print(f"Removed: {item}")

    except DesktopEntryError as e:
        print(f"Error: {e}", file=sys.stderr)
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
    p_add.add_argument("--force", action="store_true", help="Overwrite an existing non-bui executable")

    p_list = sub.add_parser("list", help="List bui-managed CLI shims")
    p_list.add_argument("compartment", nargs="?", default=None, help="Optional compartment filter")
    p_list.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON")

    p_rm = sub.add_parser("remove", help="Remove a bui-managed CLI shim")
    p_rm.add_argument("shim_name", help="Name of the shim in ~/.local/bin")

    args = parser.parse_args(argv)

    try:
        if args.action == "add":
            extra_binds = [Path(p).expanduser().resolve() for p in args.bind]
            shim = add_shim(
                args.compartment,
                args.binary,
                shim_name=args.shim_name,
                bind_cwd=not args.no_bind_cwd,
                extra_binds=extra_binds,
                extra_env=args.bind_env,
                force=args.force,
                base_dir=base_dir,
                bin_dir=bin_dir,
            )
            print(f"Created shim: {shim.path}")
            print(f"  Compartment: {shim.compartment}")
            print(f"  Target:      {shim.target_binary}")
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
                print(f"  {s.name:<24} [{s.compartment}]  ({cwd_tag})  -> {s.target_binary}")

        elif args.action == "remove":
            removed = remove_shim(args.shim_name, base_dir=base_dir, bin_dir=bin_dir)
            print(f"Removed: {removed}")

    except ShimError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


def handle_ps_command(
    argv: list[str],
    *,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
) -> None:
    """Handle ``bui ps [--tree] [--json]``."""
    parser = argparse.ArgumentParser(prog="bui ps", description="List running sandboxes.")
    parser.add_argument("--tree", "-t", action="store_true", help="Show host+inner process tree")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON")
    args = parser.parse_args(argv)

    snapshots = inspect_all_running(running_dir=running_dir, proc_root=proc_root)
    if args.as_json:
        print(json.dumps([s.to_dict() for s in snapshots], indent=2))
        return
    _print_ps_table(snapshots, show_tree=args.tree)


def handle_top_command(
    argv: list[str],
    *,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
) -> None:
    """Handle ``bui top [--interval N] [--once] [--json]``."""
    parser = argparse.ArgumentParser(prog="bui top", description="Live resource monitor for running sandboxes.")
    parser.add_argument("--interval", "-n", type=float, default=1.0, help="Refresh interval in seconds")
    parser.add_argument("--once", action="store_true", help="Print a single snapshot and exit")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output as JSON (implies --once)")
    args = parser.parse_args(argv)

    if args.as_json:
        snapshots = inspect_all_running(running_dir=running_dir, proc_root=proc_root)
        print(json.dumps([s.to_dict() for s in snapshots], indent=2))
        return

    try:
        while True:
            snapshots = inspect_all_running(running_dir=running_dir, proc_root=proc_root)
            if not args.once and sys.stdout.isatty():
                sys.stdout.write("\x1b[2J\x1b[H")
            _print_ps_table(snapshots, show_tree=True)
            sys.stdout.flush()
            if args.once:
                break
            time.sleep(max(0.1, args.interval))
    except KeyboardInterrupt:
        pass


def handle_lifecycle_command(
    action: str,
    argv: list[str],
    *,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
) -> None:
    """Handle ``bui pause|resume|kill <target>``."""
    parser = argparse.ArgumentParser(prog=f"bui {action}", description=f"{action.capitalize()} a running sandbox.")
    parser.add_argument("target", help="Compartment name or running instance ID")
    if action == "kill":
        parser.add_argument("--pid", type=int, default=None, help="Kill a single host PID inside the sandbox")
        parser.add_argument("--force", "-9", action="store_true", help="Send SIGKILL (with --pid)")
    args = parser.parse_args(argv)

    matches = get_running_instances_for(args.target, running_dir=running_dir)
    if not matches:
        print(f"Error: No running sandbox found matching '{args.target}'", file=sys.stderr)
        sys.exit(1)

    try:
        if action == "pause":
            for inst in matches:
                method = pause_instance(inst, proc_root=proc_root)
                print(f"Paused {inst.compartment or inst.instance_id} ({inst.instance_id}) via {method}")
        elif action == "resume":
            for inst in matches:
                method = resume_instance(inst, proc_root=proc_root)
                print(f"Resumed {inst.compartment or inst.instance_id} ({inst.instance_id}) via {method}")
        elif action == "kill":
            if args.pid is not None:
                sig = signal.SIGKILL if args.force else signal.SIGTERM
                killed = False
                last_err: Exception | None = None
                for inst in matches:
                    try:
                        kill_pid_in_instance(inst, args.pid, sig=sig, proc_root=proc_root)
                        print(f"Sent {sig.name} to PID {args.pid} in {inst.instance_id}")
                        killed = True
                        break
                    except RuntimeControlError as e:
                        last_err = e
                if not killed:
                    print(f"Error: {last_err}", file=sys.stderr)
                    sys.exit(1)
            else:
                for inst in matches:
                    kill_instance(inst, running_dir=running_dir, proc_root=proc_root)
                    print(f"Killed {inst.compartment or inst.instance_id} ({inst.instance_id})")
    except RuntimeControlError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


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


def handle_shell_command(
    argv: list[str],
    command_args: list[str],
    *,
    base_dir: Path | None = None,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
) -> None:
    """Handle ``bui shell <compartment> [options] [-- <shell-cmd>]``."""
    parser = argparse.ArgumentParser(prog="bui shell", description="Open an interactive shell inside a compartment.")
    parser.add_argument("compartment", help="Compartment name (or running instance ID with --join)")
    parser.add_argument(
        "--join",
        action="store_true",
        help="Join an already-running compartment's live namespaces (helper socket or nsenter)",
    )
    parser.add_argument("--no-pty", action="store_true", help="Do not allocate a PTY when joining")
    parser.add_argument("--profile", default=None, help="Optional profile override")
    parser.add_argument("--bind", action="append", default=[], metavar="PATH", help="Extra read-only host path")
    parser.add_argument("--bind-rw", action="append", default=[], metavar="PATH", help="Extra read-write host path")
    parser.add_argument("--bind-cwd", action="store_true", help="Bind current working directory read-write")
    parser.add_argument("--bind-env", action="append", default=[], metavar="VAR=VALUE", help="Extra env var")
    args = parser.parse_args(argv)

    shell_cmd = command_args if command_args else ["/bin/bash"]

    if args.join:
        from bui.core.runtime.join import NamespaceJoinError, join_running_instance

        matches = get_running_instances_for(args.compartment, running_dir=running_dir)
        if not matches:
            print(
                f"Error: No running compartment or instance found matching '{args.compartment}'",
                file=sys.stderr,
            )
            sys.exit(1)
        # Prefer an instance that has an active join helper socket
        target = next((m for m in matches if m.join_socket), matches[-1])
        try:
            code = join_running_instance(
                target,
                shell_cmd,
                use_pty=not args.no_pty,
                proc_root=proc_root,
            )
        except NamespaceJoinError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
        sys.exit(code)

    bind_paths = [Path(p).expanduser().resolve() for p in args.bind]
    bind_rw_paths = [Path(p).expanduser().resolve() for p in args.bind_rw]

    run_compartment_command(
        compartment_name=args.compartment,
        command=shell_cmd,
        profile_override=args.profile,
        bind_cwd=args.bind_cwd,
        bind_paths=bind_paths,
        bind_rw_paths=bind_rw_paths,
        bind_env=args.bind_env,
        base_dir=base_dir,
    )


def parse_args() -> ParsedArgs:
    """Parse command line arguments.

    Returns:
        ParsedArgs with command, profile, sandbox, compartment, and bind options.
    """
    parser = create_parser()

    # Handle -- separator: argparse treats it specially, but we want to capture
    # everything after -- as the command, including things that look like flags
    argv = sys.argv[1:]
    if not argv:
        return ParsedArgs(
            command=[],
            profile_path=None,
            sandbox_name=None,
            bind_cwd=False,
            bind_paths=[],
            bind_env=[],
            open_manager=True,
        )

    if "--" in argv:
        sep_idx = argv.index("--")
        bui_args = argv[:sep_idx]
        command_args = argv[sep_idx + 1 :]
    else:
        bui_args = argv
        command_args = []

    # Dispatch top-level subcommands (only when appearing before `--`)
    if bui_args:
        subcmd = bui_args[0]
        if subcmd == "compartment":
            handle_compartment_command(bui_args[1:])
            sys.exit(0)
        if subcmd == "desktop":
            handle_desktop_command(bui_args[1:])
            sys.exit(0)
        if subcmd == "shim":
            handle_shim_command(bui_args[1:])
            sys.exit(0)
        if subcmd == "ps":
            handle_ps_command(bui_args[1:])
            sys.exit(0)
        if subcmd == "top":
            handle_top_command(bui_args[1:])
            sys.exit(0)
        if subcmd in ("pause", "resume", "kill"):
            handle_lifecycle_command(subcmd, bui_args[1:])
            sys.exit(0)
        if subcmd == "shell":
            handle_shell_command(bui_args[1:], command_args)
            sys.exit(0)
        if subcmd == "net":
            handle_net_command(bui_args[1:])
            sys.exit(0)

    # Parse bui's own arguments
    args = parser.parse_args(bui_args)

    # Handle standalone actions first (these exit immediately)

    # bui --install (self-install, only when --sandbox is NOT present)
    if args.install and not args.sandbox:
        do_install(BUI_VERSION)
        sys.exit(0)

    if args.update:
        do_update(BUI_VERSION)
        sys.exit(0)

    if args.list_sandboxes:
        list_sandboxes()
        sys.exit(0)

    if args.list_overlays:
        list_overlays()
        sys.exit(0)

    if args.list_profiles:
        list_profiles()
        sys.exit(0)

    if args.clean:
        clean_temp_files()
        sys.exit(0)

    # Sandbox management actions (require --sandbox)
    if args.install and args.sandbox:
        profile = args.profile if args.profile else "untrusted"
        bind_paths = [str(Path(p).expanduser().resolve()) for p in args.bind] if args.bind else None
        bind_env = args.bind_env if args.bind_env else None
        install_sandbox_binary(args.sandbox, profile, bind_paths, bind_env)
        sys.exit(0)

    if args.uninstall:
        if not args.sandbox:
            print("Error: --uninstall requires --sandbox <name>", file=sys.stderr)
            sys.exit(1)
        uninstall_sandbox(args.sandbox)
        sys.exit(0)

    # Build the command to run
    # Command can come from after -- or from positional args
    command = command_args if command_args else args.command

    if not command:
        # No command specified - show help
        parser.print_help()
        sys.exit(0)

    # Wrap in shell if needed
    if needs_shell_wrap(command):
        if len(command) == 1:
            # Single string with shell metacharacters - pass directly to -c
            command = ["/bin/bash", "-c", command[0]]
        else:
            # Multiple arguments with shell metacharacters - join them
            command = ["/bin/bash", "-c", shlex.join(command)]

    # Resolve bind paths
    bind_paths = [Path(p).expanduser().resolve() for p in args.bind]
    bind_rw_paths = [Path(p).expanduser().resolve() for p in args.bind_rw]

    return ParsedArgs(
        command=command,
        profile_path=args.profile,
        sandbox_name=args.sandbox,
        bind_cwd=args.bind_cwd,
        bind_paths=bind_paths,
        bind_env=args.bind_env,
        compartment_name=args.compartment,
        bind_rw_paths=bind_rw_paths,
        detach=args.detach,
        use_pty=not args.no_pty,
        quiet=args.quiet,
        enable_join=args.enable_join,
    )


def setup_virtual_files(config: SandboxConfig) -> "VirtualFileManager":
    """Set up virtual files for the sandbox.

    Creates temp files for passwd/group and any other virtual files needed.
    This approach works consistently whether using pasta or not.

    Args:
        config: The sandbox configuration

    Returns:
        VirtualFileManager with all files created
    """
    from bui.core.virtual_files import create_virtual_files
    return create_virtual_files(config)


def execute_bwrap(config: SandboxConfig) -> None:
    """Execute bwrap with virtual user support.

    Sets up virtual files if needed, then execs bwrap.
    """
    vfiles = setup_virtual_files(config)
    file_map = vfiles.get_file_map()
    cmd = config.build_command(file_map if file_map else None)
    try:
        os.execvp("bwrap", cmd)
    except OSError as e:
        print(f"Error: Failed to execute bwrap: {e}", file=sys.stderr)
        sys.exit(1)


def apply_sandbox_to_overlays(config: SandboxConfig, sandbox_name: str) -> list[Path]:
    """Apply sandbox name to overlay write directories.

    Creates hierarchical structure:
        sandboxes/{sandbox_name}/overlays/{normalized_dest}/  - per-overlay write dir
        sandboxes/{sandbox_name}/.overlay-work/               - shared work dir

    Returns list of overlay write directories that may be written to.
    """
    overlay_dirs = []
    shared_work_dir = get_sandbox_work_dir(sandbox_name)

    for overlay in config.overlays:
        if overlay.mode == "persistent":
            # Compute overlay-specific write directory based on mount destination
            write_dir = get_overlay_write_dir(sandbox_name, overlay.dest)
            try:
                write_dir.mkdir(parents=True, exist_ok=True)
            except PermissionError:
                print(f"Error: Cannot create overlay directory: {write_dir}", file=sys.stderr)
                print("Check permissions on ~/.local/state/bui/", file=sys.stderr)
                sys.exit(1)
            except OSError as e:
                print(f"Error: Failed to create overlay directory: {e}", file=sys.stderr)
                sys.exit(1)
            overlay.write_dir = str(write_dir)
            overlay.work_dir = str(shared_work_dir)
            overlay_dirs.append(write_dir)

    # Create shared work directory
    if overlay_dirs:
        try:
            shared_work_dir.mkdir(parents=True, exist_ok=True)
        except PermissionError:
            print(f"Error: Cannot create work directory: {shared_work_dir}", file=sys.stderr)
            print("Check permissions on ~/.local/state/bui/", file=sys.stderr)
            sys.exit(1)
        except OSError as e:
            print(f"Error: Failed to create work directory: {e}", file=sys.stderr)
            sys.exit(1)

    return overlay_dirs


def validate_network_filter(config: SandboxConfig) -> bool:
    """Validate network filtering requirements.

    Returns True if network filtering can proceed, False if there's an error.
    """
    nf = config.network_filter
    if not nf.requires_pasta():
        return True

    if not check_pasta():
        print_error_box(
            "Network filtering requires pasta",
            f"Install with: {get_install_instructions()}",
            "",
            "Or disable network filtering in the profile.",
        )
        return False

    return True


def _build_bwrap_command(config: SandboxConfig, file_map: dict[str, str] | None) -> list[str]:
    """Helper to build bwrap command from config."""
    return config.build_command(file_map)


def main() -> None:
    """Main entry point."""
    global _update_available
    args = parse_args()

    # Clean up orphaned ephemeral sandboxes from previous runs
    cleanup_orphaned_sandboxes()

    # Check for updates in background (non-blocking, cached for 1 day)
    _update_available = check_for_updates(BUI_VERSION)

    # Bare `bui` with no arguments opens the Compartment Manager TUI
    if args.open_manager:
        from bui.manager.app import CompartmentManagerApp

        CompartmentManagerApp().run()
        if _update_available:
            show_update_notice(BUI_VERSION, _update_available)
        sys.exit(0)

    # If compartment specified, run directly inside compartment without TUI
    if args.compartment_name:
        comp_kwargs: dict[str, object] = {
            "compartment_name": args.compartment_name,
            "command": args.command,
            "profile_override": args.profile_path,
            "bind_cwd": args.bind_cwd,
            "bind_paths": args.bind_paths,
            "bind_rw_paths": args.bind_rw_paths,
            "bind_env": args.bind_env,
            "detach": args.detach,
            "use_pty": args.use_pty,
            "quiet": args.quiet,
        }
        if args.enable_join:
            comp_kwargs["enable_join"] = True
        run_compartment_command(**comp_kwargs)  # type: ignore[arg-type]
        return

    # If profile specified, run directly without TUI
    if args.profile_path:
        config = load_profile(args.profile_path, args.command)

        # Apply --bind: add paths as read-only bound directories
        for path in args.bind_paths:
            config.bound_dirs.append(BoundDirectory(path=path, readonly=True))

        # Apply --bind-rw: add paths as read-write bound directories
        for path in args.bind_rw_paths:
            config.bound_dirs.append(BoundDirectory(path=path, readonly=False))

        # Apply --bind-cwd: add current directory as read-write bound directory
        if args.bind_cwd:
            cwd = Path(os.getcwd())
            config.bound_dirs.append(BoundDirectory(path=cwd, readonly=False))

        # Honor explicit grants before adding read-only access to the executable.
        bind_command_executable(config)

        # Apply --bind-env: set environment variables in sandbox
        for env_spec in args.bind_env:
            if "=" in env_spec:
                var, value = env_spec.split("=", 1)
                config.environment.custom_env_vars[var] = value

        # Apply sandbox isolation to overlays
        overlay_dirs = []
        sandbox_name = args.sandbox_name
        user_provided_sandbox = sandbox_name is not None
        ephemeral_sandbox_dir = None
        if config.overlays:
            # Generate UUID if no sandbox name specified (ephemeral sandbox)
            if sandbox_name is None:
                sandbox_name = str(uuid.uuid4())[:8]
                ephemeral_sandbox_dir = get_sandbox_dir(sandbox_name)
            overlay_dirs = apply_sandbox_to_overlays(config, sandbox_name)

        # Register sandbox metadata (so --install can pick up binds later)
        if user_provided_sandbox:
            bind_paths_str = [str(p) for p in args.bind_paths] if args.bind_paths else None
            register_sandbox(sandbox_name, args.profile_path, bind_paths_str, args.bind_env)

        # Validate network filtering requirements
        if not validate_network_filter(config):
            sys.exit(1)

        vfiles = setup_virtual_files(config)
        file_map = vfiles.get_file_map()

        # Execute command (handles dispatch, cleanup, and exit)
        exec_kwargs: dict[str, bool] = {}
        if args.detach:
            exec_kwargs["detach"] = True
        if not args.use_pty:
            exec_kwargs["use_pty"] = False
        if args.quiet:
            exec_kwargs["quiet"] = True
        if args.enable_join:
            exec_kwargs["enable_join"] = True
        execute_sandbox(
            config,
            file_map if file_map else None,
            _build_bwrap_command,
            sandbox_name,
            overlay_dirs,
            ephemeral_sandbox_dir,
            **exec_kwargs,
        )

    # Otherwise show TUI for configuration (lazy-import textual only when needed)
    from bui.tui.app import BubblewrapTUI

    app = BubblewrapTUI(args.command, version=BUI_VERSION)
    app.run()

    # Show update notice after TUI exits
    if _update_available:
        show_update_notice(BUI_VERSION, _update_available)

    if app._execute_command:
        # Validate network filtering requirements
        if not validate_network_filter(app.config):
            sys.exit(1)

        vfiles = setup_virtual_files(app.config)
        file_map = vfiles.get_file_map()

        # Execute via shared dispatcher (handles network mode dispatch and cleanup)
        execute_sandbox(
            app.config,
            file_map if file_map else None,
            _build_bwrap_command,
            sandbox_name=None,
            overlay_dirs=[],
            ephemeral_sandbox_dir=None,
        )
    else:
        print("Cancelled.")
        sys.exit(0)


if __name__ == "__main__":
    main()
