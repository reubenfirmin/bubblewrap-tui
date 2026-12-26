"""Command-line interface for bui.

Subcommand handlers live in focused submodules:
- ``bui.cli.compartments``: ``bui compartment``
- ``bui.cli.desktop``: ``bui desktop`` & ``bui shim``
- ``bui.cli.runtime``: ``bui ps``, ``bui top``, ``bui pause|resume|kill``, ``bui shell``
- ``bui.cli.net``: ``bui net``

Profile & compartment execution delegates directly to ``bui.core.launch``.
"""

from __future__ import annotations

import argparse
import os
import shlex
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from bui import BUI_VERSION
from bui.cli.compartments import handle_compartment_command
from bui.cli.completion import handle_complete_internal, handle_completion_command
from bui.cli.desktop import handle_desktop_command, handle_shim_command
from bui.cli.net import handle_net_command
from bui.cli.runtime import (
    _print_ps_table,
    handle_lifecycle_command,
    handle_logs_command,
    handle_ps_command,
    handle_shell_command,
    handle_top_command,
)
from bui.cli.secrets import handle_secret_command
from bui.core.command_execution import execute_sandbox
from bui.core.default_profiles import list_profiles
from bui.core.fileutils import clean_temp_files
from bui.core.launch import (
    _build_bwrap_command,
    load_profile,
    needs_shell_wrap,
    print_error_box,
    run_compartment_command,
    run_profile_command,
    setup_virtual_files,
    validate_network_filter,
)

if TYPE_CHECKING:
    from bui.core.model import SandboxConfig

__all__ = [
    "BuiHelpFormatter",
    "ParsedArgs",
    "_build_bwrap_command",
    "_print_ps_table",
    "clean_temp_files",
    "create_parser",
    "execute_bwrap",
    "handle_compartment_command",
    "handle_complete_internal",
    "handle_completion_command",
    "handle_desktop_command",
    "handle_lifecycle_command",
    "handle_logs_command",
    "handle_net_command",
    "handle_ps_command",
    "handle_secret_command",
    "handle_shell_command",
    "handle_shim_command",
    "handle_top_command",
    "list_profiles",
    "load_profile",
    "main",
    "needs_shell_wrap",
    "parse_args",
    "print_error_box",
    "run_compartment_command",
    "run_profile_command",
    "setup_virtual_files",
    "validate_network_filter",
]


@dataclass
class ParsedArgs:
    """Parsed command-line arguments."""

    command: list[str]
    profile_path: str | None
    bind_cwd: bool
    bind_paths: list[Path]
    bind_env: list[str]
    compartment_name: str | None = None
    bind_cwd_explicit: bool | None = None
    bind_rw_paths: list[Path] = field(default_factory=list)
    detach: bool = False
    use_pty: bool = True
    quiet: bool = False
    enable_join: bool = False
    open_manager: bool = False


class BuiHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Custom formatter that shows our structured help."""

    def format_help(self) -> str:
        lines = [
            "bui - Qubes-style Compartment Manager & Bubblewrap Sandbox TUI.",
            f"Version: {BUI_VERSION}",
            "",
            "Core:",
            "  bui                                   Open Qubes-style Compartment Manager TUI",
            "  bui -- <command> [args...]            Open interactive policy TUI for a one-off command",
            "",
            "Compartment & Profile Execution:",
            "  bui --compartment <name> -- <cmd>     Run command inside a named compartment",
            "  bui --profile <name> -- <command>     Run ephemeral sandbox using a saved/built-in profile",
            "  bui --bind[-dir] <path>               Bind host path read-only (repeatable)",
            "  bui --bind-rw <path>                  Bind host path read-write (repeatable)",
            "  bui --bind-cwd                        Bind CWD read-write (default for compartments)",
            "  bui --no-bind-cwd                     Disable automatic CWD bind in compartments",
            "  bui --bind-env <VAR=VALUE>            Set env var in sandbox (repeatable)",
            "  bui --detach, -d                      Launch detached without PTY (for GUI apps)",
            "  bui --no-pty                          Run foreground without allocating a PTY",
            "  bui --list-profiles                   List available profiles",
            "  bui --clean                           Remove temporary runtime files in /tmp",
            "",
            "Compartment Management:",
            "  bui compartment create <name>         Create a compartment (--policy, --color, --disposable)",
            "  bui compartment list [--json]         List compartments",
            "  bui compartment show <name> [--json]  Show compartment details",
            "  bui compartment clone <src> <dst>     Clone a compartment (--no-copy-home)",
            "  bui compartment reset <name>          Wipe compartment home directory",
            "  bui compartment destroy <name>        Remove compartment and tracked launchers",
            "  bui secret set <comp> <KEY>           Store a per-compartment secret (hidden prompt, 0600)",
            "  bui secret list <comp>                List secret key names (values hidden)",
            "  bui secret remove <comp> <KEY>        Remove a stored secret",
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
            "  bui shell [compartment] [--join]      Open a shell (shows picker if no compartment given)",
            "  bui logs <compartment> [-n N] [-f]    View detached launch logs for a compartment",
            "  bui completion bash|zsh|fish          Output shell tab-completion script",
            "  bui net cut|restore <target>          Live network kill switch for a running sandbox",
            "  bui net allow-host|block-host <t> <h> Live DNS rule update for a running sandbox",
            "  bui net log|status <target> [--json]  Inspect live DNS queries & firewall state",
            "  bui net ports <target> [--json]       List open sandbox ports & active host forwards",
            "  bui net expose|unexpose <t> <port>    Live host port forwarding (--host-port, --bind, --persist)",
            "",
            "Built-in Starter Profiles:",
            "  untrusted         Safe CLI sandbox blocking localhost/private networks",
            "  ai-cli            Coding agents (host PATH bins, terminal colors, .git protection)",
            "  ai-gui-electron   Electron/Chromium desktop apps (Wayland, GPU, audio, filtered D-Bus)",
            "  browser           Sandboxed web browsers (Wayland, GPU, audio, filtered D-Bus, /opt apps)",
            "",
            "Examples:",
            "  # Open the Compartment Manager dashboard",
            "  bui",
            "",
            "  # Create a persistent compartment for an AI CLI tool and expose a shim",
            "  bui compartment create work-ai --policy ai-cli --color purple",
            "  bui shim add work-ai claude",
            "",
            "  # Create a browser compartment and add a sandboxed desktop launcher",
            "  bui compartment create chrome --policy browser --color orange",
            "  bui desktop add chrome google-chrome.desktop",
            "",
            "  # Run a quick ephemeral command with a profile (in-memory home)",
            "  bui --profile untrusted -- bash",
            "",
            "  # Open the interactive policy TUI for a one-off command",
            "  bui -- /bin/bash",
        ]
        return "\n".join(lines) + "\n"


def create_parser() -> argparse.ArgumentParser:
    """Create argument parser for bui CLI."""
    parser = argparse.ArgumentParser(
        prog="bui",
        formatter_class=BuiHelpFormatter,
        add_help=True,
    )

    parser.add_argument("--compartment", "-c", metavar="NAME", help=argparse.SUPPRESS)
    parser.add_argument("--profile", metavar="NAME", help=argparse.SUPPRESS)
    parser.add_argument("--bind", "--bind-dir", metavar="PATH", action="append", default=[], help=argparse.SUPPRESS)
    parser.add_argument("--bind-rw", metavar="PATH", action="append", default=[], help=argparse.SUPPRESS)
    parser.add_argument("--bind-cwd", action="store_true", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--no-bind-cwd", dest="bind_cwd", action="store_false", help=argparse.SUPPRESS)
    parser.add_argument("--bind-env", metavar="VAR=VALUE", action="append", default=[], help=argparse.SUPPRESS)
    parser.add_argument("--detach", "-d", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--no-pty", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--quiet", "-q", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--enable-join", action="store_true", help=argparse.SUPPRESS)

    parser.add_argument("--list-profiles", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--clean", action="store_true", help=argparse.SUPPRESS)

    parser.add_argument("command", nargs="*", help=argparse.SUPPRESS)
    return parser


def parse_args() -> ParsedArgs:
    """Parse command-line arguments and dispatch standalone subcommands."""
    parser = create_parser()

    argv = sys.argv[1:]
    if not argv:
        return ParsedArgs(
            command=[],
            profile_path=None,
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
        if subcmd == "logs":
            handle_logs_command(bui_args[1:])
            sys.exit(0)
        if subcmd == "net":
            handle_net_command(bui_args[1:])
            sys.exit(0)
        if subcmd == "secret":
            handle_secret_command(bui_args[1:])
            sys.exit(0)
        if subcmd == "completion":
            handle_completion_command(bui_args[1:])
            sys.exit(0)
        if subcmd == "__complete":
            handle_complete_internal(bui_args[1:])
            sys.exit(0)

    args = parser.parse_args(bui_args)

    if args.list_profiles:
        list_profiles()
        sys.exit(0)

    if args.clean:
        clean_temp_files()
        sys.exit(0)

    command = command_args if command_args else args.command
    if not command:
        parser.print_help()
        sys.exit(0)

    if needs_shell_wrap(command):
        if len(command) == 1:
            command = ["/bin/bash", "-c", command[0]]
        else:
            command = ["/bin/bash", "-c", shlex.join(command)]

    bind_paths = [Path(p).expanduser().resolve() for p in args.bind]
    bind_rw_paths = [Path(p).expanduser().resolve() for p in args.bind_rw]

    return ParsedArgs(
        command=command,
        profile_path=args.profile,
        bind_cwd=bool(args.bind_cwd),
        bind_paths=bind_paths,
        bind_env=args.bind_env,
        compartment_name=args.compartment,
        bind_cwd_explicit=args.bind_cwd,
        bind_rw_paths=bind_rw_paths,
        detach=args.detach,
        use_pty=not args.no_pty,
        quiet=args.quiet,
        enable_join=args.enable_join,
    )


def execute_bwrap(config: SandboxConfig) -> None:
    """Execute bwrap directly via ``os.execvp`` with virtual files."""
    vfiles = setup_virtual_files(config)
    file_map = vfiles.get_file_map()
    cmd = config.build_command(file_map if file_map else None)
    try:
        os.execvp(cmd[0], cmd)
    except OSError as e:
        print(f"Error: Failed to execute bwrap: {e}", file=sys.stderr)
        sys.exit(1)


def main() -> None:
    """Main entry point for ``bui``."""
    args = parse_args()

    if args.open_manager:
        from bui.manager.app import CompartmentManagerApp

        CompartmentManagerApp().run()
        sys.exit(0)

    if args.compartment_name:
        comp_kwargs: dict[str, object] = {
            "compartment_name": args.compartment_name,
            "command": args.command,
            "profile_override": args.profile_path,
            "bind_cwd": args.bind_cwd_explicit,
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

    if args.profile_path:
        prof_kwargs: dict[str, object] = {
            "profile_path": args.profile_path,
            "command": args.command,
            "bind_cwd": args.bind_cwd,
            "bind_paths": args.bind_paths,
            "bind_rw_paths": args.bind_rw_paths,
            "bind_env": args.bind_env,
            "detach": args.detach,
            "use_pty": args.use_pty,
            "quiet": args.quiet,
            "execute_fn": execute_sandbox,
        }
        if args.enable_join:
            prof_kwargs["enable_join"] = True
        run_profile_command(**prof_kwargs)  # type: ignore[arg-type]
        return

    # Otherwise show TUI for configuration (lazy-import textual only when needed)
    from bui.tui.app import BubblewrapTUI

    app = BubblewrapTUI(args.command, version=BUI_VERSION)
    app.run()

    if app._execute_command:
        if not validate_network_filter(app.config):
            sys.exit(1)

        vfiles = setup_virtual_files(app.config)
        file_map = vfiles.get_file_map()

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
