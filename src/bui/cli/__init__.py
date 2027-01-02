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
import importlib
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from bui import BUI_VERSION
from bui.cli.registry import (
    CLI_SUBCOMMANDS,
    LaunchRequest,
    SUBCOMMAND_DISPATCH,
    add_common_launch_args,
    create_shell_parser,
    extract_leading_subcommand,
    split_bui_argv,
    validate_launch_options,
)

if TYPE_CHECKING:
    from bui.core.model import SandboxConfig

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "_build_bwrap_command": ("bui.core.launch", "_build_bwrap_command"),
    "_print_ps_table": ("bui.cli.runtime", "_print_ps_table"),
    "clean_temp_files": ("bui.core.runtime.cleanup", "clean_temp_files"),
    "maybe_run_first_run_setup": ("bui.core.install_lifecycle", "maybe_run_first_run_setup"),
    "run_uninstall": ("bui.core.install_lifecycle", "run_uninstall"),
    "execute_sandbox": ("bui.core.command_execution", "execute_sandbox"),
    "handle_compartment_command": ("bui.cli.compartments", "handle_compartment_command"),
    "handle_complete_internal": ("bui.cli.completion", "handle_complete_internal"),
    "handle_completion_command": ("bui.cli.completion", "handle_completion_command"),
    "handle_desktop_command": ("bui.cli.desktop", "handle_desktop_command"),
    "handle_lifecycle_command": ("bui.cli.runtime", "handle_lifecycle_command"),
    "handle_logs_command": ("bui.cli.runtime", "handle_logs_command"),
    "handle_media_command": ("bui.cli.media", "handle_media_command"),
    "handle_net_command": ("bui.cli.net", "handle_net_command"),
    "handle_profile_command": ("bui.cli.profiles", "handle_profile_command"),
    "handle_ps_command": ("bui.cli.runtime", "handle_ps_command"),
    "handle_secret_command": ("bui.cli.secrets", "handle_secret_command"),
    "handle_shell_command": ("bui.cli.runtime", "handle_shell_command"),
    "handle_shim_command": ("bui.cli.desktop", "handle_shim_command"),
    "handle_top_command": ("bui.cli.runtime", "handle_top_command"),
    "list_profiles": ("bui.core.default_profiles", "list_profiles"),
    "load_profile": ("bui.core.launch", "load_profile"),
    "print_error_box": ("bui.core.launch", "print_error_box"),
    "run_compartment_command": ("bui.core.launch", "run_compartment_command"),
    "run_profile_command": ("bui.core.launch", "run_profile_command"),
    "setup_virtual_files": ("bui.core.launch", "setup_virtual_files"),
    "validate_network_filter": ("bui.core.launch", "validate_network_filter"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is not None:
        mod_name, attr_name = target
        mod = importlib.import_module(mod_name)
        return getattr(mod, attr_name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _resolve(name: str) -> Any:
    """Resolve a lazy export while respecting ``unittest.mock.patch('bui.cli.<name>')``."""
    g = globals()
    if name in g:
        return g[name]
    return __getattr__(name)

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
    sanitize_output: bool = False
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
            "  bui --sanitize-output                 Strip ANSI/OSC/CSI escapes from untrusted output",
            "  bui --list-policies                   List available policies (alias for `bui policy list`)",
            "  bui --clean [--dry-run]               Remove (or preview) temporary runtime files in /tmp",
            "  bui --uninstall [--keep-data] [--dry-run] Preview and cleanly remove all bui host files",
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
    parser.add_argument("--uninstall", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--keep-data", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--dry-run", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("-y", "--yes", action="store_true", help=argparse.SUPPRESS)

    parser.add_argument("command", nargs="*", help=argparse.SUPPRESS)
    return parser


def _has_launch_options(args: argparse.Namespace) -> bool:
    return bool(
        args.profile
        or args.compartment
        or args.bind
        or args.bind_rw
        or args.bind_cwd is not None
        or args.bind_env
        or args.detach
        or args.no_pty
        or args.sanitize_output
        or args.no_secrets
        or args.secret
        or getattr(args, "compact_header", None) is not None
    )


def _validate_top_level_args(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
    command_args: list[str],
    has_sep: bool,
) -> None:
    """Validate top-level action and modifier combinations before setup or dispatch (#284, #285)."""
    actions: list[str] = []
    if args.list_profiles:
        actions.append("--list-policies")
    if args.clean:
        actions.append("--clean")
    if args.uninstall:
        actions.append("--uninstall")

    if len(actions) > 1:
        parser.error(f"Conflicting actions: {' and '.join(actions)} cannot be used together.")

    if args.dry_run and not (args.clean or args.uninstall):
        parser.error("--dry-run is only supported with --clean or --uninstall.")

    if args.keep_data and not args.uninstall:
        parser.error("--keep-data is only supported with --uninstall.")

    if actions and (
        _has_launch_options(args)
        or args.refresh is not None
        or bool(args.command)
        or bool(command_args)
        or has_sep
    ):
        parser.error(f"{actions[0]} cannot be combined with launch or manager options.")

    if args.refresh is not None and (_has_launch_options(args) or bool(args.command) or bool(command_args) or has_sep):
        parser.error("--refresh can only be used when opening the Compartment Manager.")

    validate_launch_options(parser, args, has_compartment=bool(args.compartment))


def _will_open_manager(
    args: argparse.Namespace,
    command_args: list[str],
    has_sep: bool,
) -> bool:
    """Return True if parsed top-level arguments select the Compartment Manager TUI."""
    if args.list_profiles or args.clean or args.uninstall:
        return False
    if args.command or command_args or has_sep:
        return False
    if _has_launch_options(args) or args.quiet:
        return False
    return True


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

    # Dispatch shell completion BEFORE split_bui_argv() so raw `--` boundaries
    # in the user's command line are never altered (#315 / L-04).
    if argv and argv[0] == "__complete":
        _resolve("handle_complete_internal")(argv[1:])
        sys.exit(0)

    own_args, command_args, has_sep = split_bui_argv(argv)
    subcmd, sub_args, _leading_yes = extract_leading_subcommand(own_args)
    if subcmd is not None:
        handler_name, call_style = SUBCOMMAND_DISPATCH[subcmd]
        handler = _resolve(handler_name)
        if call_style == "raw_args":
            raw_sub_args = [*sub_args, "--", *command_args] if has_sep else sub_args
            handler(raw_sub_args)
        elif call_style == "args_cmd":
            handler(sub_args, command_args)
        elif call_style == "subcmd_args":
            handler(subcmd, sub_args)
        else:
            handler(sub_args)
        sys.exit(0)

    args = parser.parse_args(own_args)
    _validate_top_level_args(parser, args, command_args, has_sep)

    if args.list_profiles:
        _resolve("list_profiles")()
        sys.exit(0)

    if args.clean:
        if args.dry_run:
            _resolve("clean_temp_files")(dry_run=True)
        else:
            _resolve("clean_temp_files")()
        sys.exit(0)

    if args.uninstall:
        from bui.core.install_lifecycle import UninstallError

        try:
            rc = _resolve("run_uninstall")(
                keep_data=bool(args.keep_data),
                dry_run=bool(args.dry_run),
                assume_yes=bool(args.yes),
            )
        except UninstallError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
        sys.exit(rc)

    command = command_args if command_args else args.command
    if not command:
        if _will_open_manager(args, command_args, has_sep):
            return ParsedArgs(
                command=[],
                profile_path=None,
                bind_cwd=False,
                bind_paths=[],
                bind_env=[],
                open_manager=True,
                refresh_interval=args.refresh if args.refresh is not None else 2.0,
            )
        parser.print_help()
        sys.exit(0)

    bind_paths = [Path(p).expanduser().resolve() for p in args.bind]
    bind_rw_paths = [Path(p).expanduser().resolve() for p in args.bind_rw]

    sanitize_output = bool(args.sanitize_output)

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
        use_pty=not (args.no_pty or sanitize_output),
        sanitize_output=sanitize_output,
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

    from bui.cli.launch_cli import format_launch_error
    from bui.core.model.errors import BuiError

    try:
        vfiles = _resolve("setup_virtual_files")(config)
    except (BuiError, OSError) as e:
        format_launch_error(e)
        sys.exit(1)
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


_CLI_SUBCOMMANDS = CLI_SUBCOMMANDS


def _has_own_flag(
    own_args: list[str],
    *,
    long_flags: tuple[str, ...] = (),
    short_chars: tuple[str, ...] = (),
) -> bool:
    """Inspect leading ``own_args`` flags while respecting value-taking flags (#352)."""
    from bui.cli.registry import BUI_BOOL_FLAGS, BUI_VALUE_FLAGS

    i = 0
    n = len(own_args)
    while i < n:
        tok = own_args[i]
        if tok in long_flags:
            return True
        if "=" in tok and tok.split("=", 1)[0] in long_flags:
            return True
        if tok in BUI_VALUE_FLAGS:
            if tok.startswith("-") and not tok.startswith("--") and tok[1:] in short_chars:
                return True
            i += 2
            continue
        if "=" in tok and tok.split("=", 1)[0] in BUI_VALUE_FLAGS:
            i += 1
            continue
        if tok.startswith("-") and not tok.startswith("--") and "=" not in tok and len(tok) >= 2:
            consumes_next = False
            for j, ch in enumerate(tok[1:], start=1):
                if ch in short_chars:
                    return True
                short = f"-{ch}"
                if short in BUI_BOOL_FLAGS:
                    continue
                if short in BUI_VALUE_FLAGS:
                    if j == len(tok) - 1:
                        consumes_next = True
                    break
                break
            i += 2 if consumes_next else 1
            continue
        i += 1
    return False


def _is_tui_invocation(argv: list[str]) -> bool:
    """Return True if ``argv`` will open a full-screen Textual TUI."""
    if argv and argv[0] == "__complete":
        return False

    own_args, command_args, has_sep = split_bui_argv(argv)
    if _has_own_flag(
        own_args,
        long_flags=(
            "--help",
            "--version",
            "--list-policies",
            "--list-profiles",
            "--clean",
            "--uninstall",
            "--dry-run",
        ),
        short_chars=("h", "V"),
    ):
        return False
    if not own_args:
        # `bui` (manager) or `bui -- <cmd>` (BubblewrapTUI)
        return True
    subcmd, sub_args, _leading_yes = extract_leading_subcommand(own_args)
    if subcmd is not None:
        if subcmd in ("policy", "profile"):
            # `bui policy` / `bui policy <name>` opens Policy Editor TUI; list/show/delete are CLI.
            return not (sub_args and sub_args[0] in ("list", "show", "delete"))
        return False
    if _has_own_flag(
        own_args,
        long_flags=("--policy", "--profile", "--compartment"),
        short_chars=("c",),
    ):
        return False
    if _has_own_flag(own_args, long_flags=("--refresh",)):
        return True
    if not has_sep and all(a in ("-y", "--yes") for a in own_args):
        return True
    # Bare `bui <cmd>` without --profile/--compartment opens BubblewrapTUI.
    return bool(command_args) or not own_args[0].startswith("-")


def _is_machine_readable_invocation(argv: list[str]) -> bool:
    """Return True if ``argv`` requests machine-readable output (e.g. ``--json``) before ``--`` (#300)."""
    own_args, _command_args, _has_sep = split_bui_argv(argv)
    return "--json" in own_args


def _preflight_invocation(argv: list[str]) -> tuple[bool, bool, bool]:
    """Validate requested action and modifiers BEFORE setup, desktop install, or update checks (#284, #285, #287).

    Returns ``(skip_setup, assume_yes, skip_update_check)``. Exits immediately
    via ``argparse`` or ``sys.exit`` on invalid flag combinations, ``--help``,
    ``--version``, or help-only invocations without touching the host.
    """
    if argv and argv[0] == "__complete":
        return True, False, True

    own_args, command_args, has_sep = split_bui_argv(argv)
    subcmd, sub_args, leading_yes = extract_leading_subcommand(own_args)

    if subcmd is not None:
        is_help_or_version = any(f in sub_args for f in ("-h", "--help", "--version", "-V"))
        is_completion = subcmd in ("__complete", "completion")
        if (
            subcmd != "__complete"
            and not is_help_or_version
            and any(tok == "--dry-run" or tok.startswith("--dry-run=") for tok in sub_args)
        ):
            argparse.ArgumentParser(prog=f"bui {subcmd}", add_help=False).error(
                "--dry-run is only supported with --clean or --uninstall."
            )
        if subcmd == "shell" and not is_help_or_version:
            shell_parser = create_shell_parser()
            shell_args = shell_parser.parse_args(sub_args)
            validate_launch_options(shell_parser, shell_args, has_compartment=True)
        skip_setup = is_completion or is_help_or_version
        skip_update = is_completion or is_help_or_version
        return skip_setup, leading_yes, skip_update

    parser = create_parser()
    args = parser.parse_args(own_args)
    _validate_top_level_args(parser, args, command_args, has_sep)

    # Help-only fallthrough (e.g. `bui --` or `bui --quiet` with no command):
    # print help and exit before setup, desktop creation, or update checks.
    command = command_args if command_args else args.command
    if (
        not args.list_profiles
        and not args.clean
        and not args.uninstall
        and not command
        and not _will_open_manager(args, command_args, has_sep)
    ):
        parser.print_help()
        sys.exit(0)

    skip_setup = bool(args.clean or args.uninstall or args.dry_run)
    skip_update = bool(args.clean or args.uninstall or args.dry_run)
    return skip_setup, bool(args.yes), skip_update


def main() -> None:
    """Main entry point for ``bui``."""
    from bui.core.update_check import format_update_banner, maybe_check_and_notify

    argv = sys.argv[1:]
    skip_setup, assume_yes, skip_update = _preflight_invocation(argv)

    if not skip_setup:
        setup_kwargs: dict[str, object] = {"assume_yes": assume_yes}
        if _is_machine_readable_invocation(argv):
            setup_kwargs["machine_readable"] = True
        if not _resolve("maybe_run_first_run_setup")(**setup_kwargs):
            sys.exit(0)

    is_tui = _is_tui_invocation(argv)
    update_available = (
        None
        if skip_update
        else maybe_check_and_notify(
            BUI_VERSION,
            argv,
            print_now=not is_tui,
        )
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

        launch_request = LaunchRequest(
            command=tuple(args.command),
            compartment_name=args.compartment_name,
            profile_path=args.profile_path,
            bind_cwd=(
                args.bind_cwd_explicit
                if args.bind_cwd_explicit is not None
                else (True if args.bind_cwd else None)
            ),
            bind_paths=tuple(args.bind_paths),
            bind_rw_paths=tuple(args.bind_rw_paths),
            bind_env=tuple(args.bind_env),
            detach=args.detach,
            use_pty=args.use_pty,
            sanitize_output=args.sanitize_output,
            quiet=args.quiet,
            no_secrets=args.no_secrets,
            secret_names=tuple(args.secret_names),
            compact_header=args.compact_header,
        )

        if launch_request.compartment_name:
            from bui.cli.launch_cli import invoke_launch_and_exit

            invoke_launch_and_exit(
                _resolve("run_compartment_command"),
                **launch_request.compartment_kwargs(),
            )
            return

        if launch_request.secret_names:
            print("Error: --secret requires --compartment.", file=sys.stderr)
            sys.exit(2)
        if launch_request.no_secrets:
            print("Error: --no-secrets requires --compartment.", file=sys.stderr)
            sys.exit(2)

        if launch_request.profile_path:
            from bui.cli.launch_cli import invoke_launch_and_exit

            prof_kwargs = launch_request.profile_kwargs()
            prof_kwargs["execute_fn"] = _resolve("execute_sandbox")
            invoke_launch_and_exit(_resolve("run_profile_command"), **prof_kwargs)
            return

        # Otherwise show TUI for configuration (lazy-import textual only when needed)
        from bui.core.launch import LaunchOverrides, execute_ephemeral_config
        from bui.tui.app import BubblewrapTUI

        editor_overrides = LaunchOverrides(
            bind_cwd=launch_request.bind_cwd,
            bind_paths=launch_request.bind_paths,
            bind_rw_paths=launch_request.bind_rw_paths,
            bind_env=launch_request.bind_env,
            detach=launch_request.detach,
            use_pty=launch_request.use_pty,
            sanitize_output=launch_request.sanitize_output,
            quiet=launch_request.quiet,
            compact_header=launch_request.compact_header,
        )
        app = BubblewrapTUI(
            list(launch_request.command),
            version=BUI_VERSION,
            launch_overrides=editor_overrides,
        )
        app.run()

        if app._execute_command:
            from bui.cli.launch_cli import invoke_launch_and_exit

            invoke_launch_and_exit(
                execute_ephemeral_config,
                app.config,
                detach=editor_overrides.detach,
                use_pty=editor_overrides.use_pty,
                sanitize_output=editor_overrides.sanitize_output,
                quiet=editor_overrides.quiet,
                compact_header=editor_overrides.compact_header,
                bind_host_command=False,
                execute_fn=_resolve("execute_sandbox"),
                validate_net_fn=_resolve("validate_network_filter"),
                setup_vfiles_fn=_resolve("setup_virtual_files"),
                build_cmd_fn=_resolve("_build_bwrap_command"),
                pass_positional_args=False,
            )
        else:
            print("Cancelled.")
            sys.exit(0)
    finally:
        if is_tui and update_available:
            print(format_update_banner(BUI_VERSION, update_available), file=sys.stderr)


if __name__ == "__main__":
    main()
