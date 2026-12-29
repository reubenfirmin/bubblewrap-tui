"""Command-line interface for bui.

Subcommand handlers live in focused submodules:
- ``bui.cli.compartments``: ``bui compartment``
- ``bui.cli.completion``: ``bui completion`` & ``bui __complete``
- ``bui.cli.desktop``: ``bui desktop`` & ``bui shim``
- ``bui.cli.net``: ``bui net``
- ``bui.cli.profiles``: ``bui profile``
- ``bui.cli.runtime``: ``bui ps``, ``bui top``, ``bui pause|resume|kill``, ``bui shell``, ``bui logs``
- ``bui.cli.secrets``: ``bui secret``

Profile & compartment execution delegates directly to ``bui.core.launch``.
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from bui import BUI_VERSION
from bui.cli.compartments import handle_compartment_command
from bui.cli.completion import handle_complete_internal, handle_completion_command
from bui.cli.desktop import handle_desktop_command, handle_shim_command
from bui.cli.media import handle_media_command
from bui.cli.net import handle_net_command
from bui.cli.profiles import handle_profile_command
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
    add_common_launch_args,
    load_profile,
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
    "handle_media_command",
    "handle_net_command",
    "handle_profile_command",
    "handle_ps_command",
    "handle_secret_command",
    "handle_shell_command",
    "handle_shim_command",
    "handle_top_command",
    "list_profiles",
    "load_profile",
    "main",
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
    no_secrets: bool = False
    secret_names: list[str] = field(default_factory=list)
    compact_header: bool | None = None
    open_manager: bool = False
    refresh_interval: float = 2.0


class BuiHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Custom formatter that shows our structured help."""

    def format_help(self) -> str:
        lines = [
            "bui - Qubes-style Compartment Manager built on Bubblewrap.",
            f"Version: {BUI_VERSION}",
            "",
            "Core:",
            "  bui [--refresh SEC]                   Open Qubes-style Compartment Manager TUI",
            "  bui shell [compartment]               Open a shell in a compartment (picker if omitted)",
            "  bui policy [name|list|show|delete]    Open Policy Editor TUI or manage policies",
            "  bui -- <command> [args...]            Open interactive policy TUI for an ephemeral command",
            "",
            "Compartment & Policy Execution:",
            "  bui --compartment <name> -- <cmd>     Run command inside a named compartment",
            "  bui --policy <name> -- <command>      Run ephemeral command using a saved/built-in policy",
            "  bui --bind[-dir] <path>               Bind host path read-only (repeatable)",
            "  bui --bind-rw <path>                  Bind host path read-write (repeatable)",
            "  bui --bind-cwd                        Bind CWD read-write (default for compartments)",
            "  bui --no-bind-cwd                     Disable automatic CWD bind in compartments",
            "  bui --bind-env <VAR=VALUE>            Set env var inside compartment (repeatable)",
            "  bui --no-secrets                      Suppress compartment secrets for this launch",
            "  bui --secret <KEY>                    Inject only the named compartment secret (repeatable)",
            "  bui --detach, -d                      Launch detached without PTY (for GUI apps)",
            "  bui --no-pty                          Run foreground without allocating a PTY",
            "  bui --list-policies                   List available policies (alias for `bui policy list`)",
            "  bui --clean                           Remove temporary runtime files in /tmp",
            "",
            "Compartment Management:",
            "  bui compartment create <name>         Create a compartment (--policy, --color, --disposable)",
            "  bui compartment list [--json]         List compartments",
            "  bui compartment show <name> [--json]  Show compartment details",
            "  bui compartment clone <src> <dst>     Clone a compartment (--no-copy-home)",
            "  bui compartment reset <name>          Wipe compartment home directory",
            "  bui compartment destroy <name>        Remove compartment and tracked launchers",
            "  bui secret set <comp> <KEY>           Store a per-compartment secret (keyring or 0600)",
            "  bui secret list <comp>                List secret key names (values hidden)",
            "  bui secret remove <comp> <KEY>        Remove a stored secret",
            "  bui secret status <comp> [--json]     Show secret backend and host keyring status",
            "  bui secret migrate <comp> <backend>   Migrate secrets between plaintext and keyring",
            "",
            "Desktop Launchers (.desktop) & CLI Shims:",
            "  bui desktop list-host [--search Q]    List installed host desktop applications",
            "  bui desktop add <comp> <app>          Create .desktop launcher running app in compartment",
            "  bui desktop list [compartment]        List managed compartment .desktop launchers",
            "  bui desktop remove <id>               Remove a managed .desktop launcher",
            "  bui shim add <comp> <binary> [--as N] Create ~/.local/bin wrapper running binary in compartment",
            "  bui shim list [compartment] [--json]  List managed CLI shims",
            "  bui shim remove <name>                Remove a managed CLI shim",
            "",
            "Runtime Inspection & Control:",
            "  bui ps [--tree] [--json]              List running compartments & process trees",
            "  bui top [--interval N] [--once]       Live resource monitor for running compartments",
            "  bui pause <compartment|id>            Freeze all processes in a compartment",
            "  bui resume <compartment|id>           Unfreeze a paused compartment",
            "  bui kill <compartment|id> [--pid PID] Terminate a compartment (or single PID inside it)",
            "  bui logs <compartment> [-n N] [-f]    View detached launch logs for a compartment",
            "  bui completion bash|zsh|fish          Output shell tab-completion script",
            "  bui net cut|restore <target>          Live network kill switch for a running compartment",
            "  bui net allow-host|block-host <t> <h> Live DNS rule update for a running compartment",
            "  bui net log|status <target> [--json]  Inspect live DNS queries & firewall state",
            "  bui net ports <target> [--json]       List open compartment ports & active host forwards",
            "  bui net expose|unexpose <t> <port>    Live host port forwarding (--host-port, --bind, --persist)",
            "  bui media status|setup|set ...        PipeWire-only Speaker/Camera/Mic controls (OFF by default)",
            "",
            "Built-in Starter Policies:",
            "  untrusted         General-purpose isolated CLI policy blocking localhost/private networks",
            "  ai-cli            Coding agents (host PATH bins, terminal colors, .git protection)",
            "  ai-gui-electron   Electron/Chromium desktop apps (Wayland, GPU, audio, filtered D-Bus)",
            "  browser           Web browsers (Wayland, GPU, audio, filtered D-Bus, /opt apps)",
            "",
            "Examples:",
            "  # Open the interactive Compartment Manager dashboard",
            "  bui",
            "",
            "  # Open an interactive shell inside a compartment (shows picker if no name given)",
            "  bui shell work-ai",
            "",
            "  # Open the standalone Policy Editor TUI to inspect or customize the 'browser' policy",
            "  bui policy browser",
            "",
            "  # Create a persistent compartment with its own home dir under ~/.local/state/bui/compartments/work-ai",
            "  bui compartment create work-ai --policy ai-cli --color purple",
            "",
            "  # Create a wrapper script at ~/.local/bin/claude so running `claude` transparently executes inside work-ai",
            "  bui shim add work-ai claude",
            "",
            "  # Create a browser compartment with Wayland, GPU, audio, and filtered D-Bus",
            "  bui compartment create chrome --policy browser --color orange",
            "",
            "  # Clone host google-chrome.desktop into ~/.local/share/applications/bui-chrome-google-chrome.desktop",
            "  # (appears in your app menu as 'Google Chrome [chrome]' with an orange-badged icon, Exec=bui-launch chrome ...)",
            "  bui desktop add chrome google-chrome.desktop",
            "",
            "  # Run a quick one-off command using a policy with an ephemeral in-memory home",
            "  bui --policy untrusted -- bash",
        ]
        return "\n".join(lines) + "\n"


def create_parser() -> argparse.ArgumentParser:
    """Create argument parser for bui CLI."""
    parser = argparse.ArgumentParser(
        prog="bui",
        formatter_class=BuiHelpFormatter,
        add_help=True,
        allow_abbrev=False,
    )

    add_common_launch_args(parser, suppress_help=True)

    parser.add_argument("--version", action="version", version=f"bui {BUI_VERSION}", help=argparse.SUPPRESS)
    parser.add_argument("--refresh", type=float, default=None, metavar="SECONDS", help=argparse.SUPPRESS)
    parser.add_argument(
        "--list-policies",
        "--list-profiles",
        dest="list_profiles",
        action="store_true",
        help=argparse.SUPPRESS,
    )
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
        if subcmd in ("policy", "profile"):
            handle_profile_command(bui_args[1:])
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
        if subcmd == "media":
            handle_media_command(bui_args[1:])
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
        if args.refresh is not None and not args.compartment and not args.profile:
            return ParsedArgs(
                command=[],
                profile_path=None,
                bind_cwd=False,
                bind_paths=[],
                bind_env=[],
                open_manager=True,
                refresh_interval=args.refresh,
            )
        parser.print_help()
        sys.exit(0)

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
        no_secrets=args.no_secrets,
        secret_names=args.secret,
        compact_header=getattr(args, "compact_header", None),
    )


def execute_bwrap(config: SandboxConfig) -> None:
    """Execute bwrap via ``os.execvp`` after validation, git protection, and FD prep (#206)."""
    from bui.core.git_protect import GitProtectionError, apply_git_protection
    from bui.core.process_runner import prepare_secrets_fd, prepare_seccomp_fd
    from bui.core.profiles import ProfileValidationError, validate_config

    try:
        validate_config(config)
    except ProfileValidationError as e:
        print(f"Policy validation error: {e}", file=sys.stderr)
        sys.exit(1)

    if config.process.protect_git:
        try:
            apply_git_protection(config)
        except GitProtectionError as e:
            print(f"Error: Git protection failed: {e}", file=sys.stderr)
            sys.exit(1)

    vfiles = setup_virtual_files(config)
    file_map = vfiles.get_file_map()
    cmd = config.build_command(file_map if file_map else None)
    seccomp_fd: int | None = None
    secrets_fd: int | None = None
    try:
        cmd, seccomp_fd = prepare_seccomp_fd(cmd, file_map if file_map else None)
        bindings = getattr(config, "runtime_bindings", None)
        cmd, secrets_fd = prepare_secrets_fd(
            cmd,
            secrets_payload=getattr(bindings, "secrets_payload", None) if bindings else None,
        )
        os.execvp(cmd[0], cmd)
    except OSError as e:
        for fd in (seccomp_fd, secrets_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        print(f"Error: Failed to execute bwrap: {e}", file=sys.stderr)
        sys.exit(1)


_CLI_SUBCOMMANDS = frozenset(
    {
        "compartment",
        "policy",
        "profile",
        "desktop",
        "shim",
        "ps",
        "top",
        "pause",
        "resume",
        "kill",
        "shell",
        "logs",
        "media",
        "net",
        "secret",
        "completion",
        "__complete",
    }
)


def _is_tui_invocation(argv: list[str]) -> bool:
    """Return True if ``argv`` will open a full-screen Textual TUI."""
    own_args = argv[: argv.index("--")] if "--" in argv else list(argv)
    if any(flag in own_args for flag in ("-h", "--help", "--version", "-V", "--list-policies", "--list-profiles", "--clean")):
        return False
    if not own_args:
        # `bui` (manager) or `bui -- <cmd>` (BubblewrapTUI)
        return True
    subcmd = own_args[0]
    if subcmd in ("policy", "profile"):
        # `bui policy` / `bui policy <name>` opens Policy Editor TUI; list/show/delete are CLI.
        rest = own_args[1:]
        return not (rest and rest[0] in ("list", "show", "delete"))
    if subcmd in _CLI_SUBCOMMANDS:
        return False
    if any(
        a in ("--policy", "--profile", "--compartment")
        or a.startswith(("--policy=", "--profile=", "--compartment="))
        for a in own_args
    ):
        return False
    if "--refresh" in own_args or any(a.startswith("--refresh=") for a in own_args):
        return True
    # Bare `bui <cmd>` without --profile/--compartment opens BubblewrapTUI.
    return "--" in argv or not own_args[0].startswith("-")


def main() -> None:
    """Main entry point for ``bui``."""
    from bui.core.update_check import format_update_banner, maybe_check_and_notify

    argv = sys.argv[1:]
    if not (argv and argv[0] == "__complete") and not any(
        flag in argv for flag in ("-h", "--help", "--version", "-V")
    ):
        from bui.core.desktop import ensure_manager_desktop_entry

        ensure_manager_desktop_entry()

    is_tui = _is_tui_invocation(argv)
    update_available = maybe_check_and_notify(
        BUI_VERSION,
        argv,
        print_now=not is_tui,
    )

    try:
        args = parse_args()

        if args.open_manager:
            from bui.manager.app import CompartmentManagerApp

            manager_kwargs: dict[str, object] = {"refresh_interval": args.refresh_interval}
            if update_available:
                manager_kwargs["update_available"] = update_available
            CompartmentManagerApp(**manager_kwargs).run()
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
                "no_secrets": args.no_secrets,
                "secret_names": args.secret_names,
            }
            if args.compact_header is not None:
                comp_kwargs["compact_header"] = args.compact_header
            run_compartment_command(**comp_kwargs)  # type: ignore[arg-type]
            return

        if args.secret_names:
            print("Error: --secret requires --compartment.", file=sys.stderr)
            sys.exit(1)

        if args.profile_path:
            run_profile_command(
                profile_path=args.profile_path,
                command=args.command,
                bind_cwd=args.bind_cwd,
                bind_paths=args.bind_paths,
                bind_rw_paths=args.bind_rw_paths,
                bind_env=args.bind_env,
                detach=args.detach,
                use_pty=args.use_pty,
                quiet=args.quiet,
                execute_fn=execute_sandbox,
            )
            return

        # Otherwise show TUI for configuration (lazy-import textual only when needed)
        from bui.tui.app import BubblewrapTUI

        app = BubblewrapTUI(args.command, version=BUI_VERSION)
        app.run()

        if app._execute_command:
            from bui.core.launch import prepare_ephemeral_config

            overlay_dirs = prepare_ephemeral_config(app.config)

            if not validate_network_filter(app.config):
                sys.exit(1)

            vfiles = setup_virtual_files(app.config)
            file_map = vfiles.get_file_map()

            execute_sandbox(
                app.config,
                file_map if file_map else None,
                _build_bwrap_command,
                sandbox_name=None,
                overlay_dirs=overlay_dirs,
            )
        else:
            print("Cancelled.")
            sys.exit(0)
    finally:
        if is_tui and update_available:
            print(format_update_banner(BUI_VERSION, update_available), file=sys.stderr)


if __name__ == "__main__":
    main()
