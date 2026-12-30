"""CLI parser and entrypoint for ``bui-launch`` (#270).

Separated from ``bui.core.launch`` so argument parsing and ``sys.exit()`` live
at the CLI boundary while ``bui-launch`` keeps fast cold-start latency.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from bui.cli.registry import (
    add_common_launch_args,
    build_launch_request,
    validate_launch_options,
)


def create_parser() -> argparse.ArgumentParser:
    """Create argument parser for ``bui-launch``."""
    parser = argparse.ArgumentParser(
        prog="bui-launch",
        usage="bui-launch [compartment] [options] -- <command> [args...]",
        description="Fast headless launcher for bui compartments and policies.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "target",
        nargs="?",
        metavar="COMPARTMENT",
        help="Compartment name (positional shorthand for --compartment)",
    )
    add_common_launch_args(parser)
    return parser


def parse_launch_args(raw_argv: list[str]) -> tuple[argparse.Namespace, list[str], str | None]:
    """Parse ``bui-launch`` arguments, supporting ``bui-launch <compartment> ... -- <cmd>``."""
    has_sep = "--" in raw_argv
    if has_sep:
        sep_idx = raw_argv.index("--")
        launch_args = raw_argv[:sep_idx]
        command_args = raw_argv[sep_idx + 1 :]
    else:
        launch_args = raw_argv
        command_args = []

    parser = create_parser()
    if has_sep:
        args = parser.parse_args(launch_args)
        if args.target and args.compartment and args.target != args.compartment:
            parser.error("Cannot specify both positional compartment and --compartment.")
        compartment = args.compartment or args.target
        command = command_args
    else:
        # Without `--`: parse known flags; any remaining positionals form the command
        args, extra = parser.parse_known_args(launch_args)
        compartment = args.compartment
        if args.target is not None:
            command = [args.target, *extra]
        else:
            command = extra

    validate_launch_options(parser, args, has_compartment=bool(compartment))
    return args, command, compartment


def format_launch_error(exc: BaseException) -> None:
    """Format core launch/setup errors for stderr at the CLI boundary (#273)."""
    from bui.core.commandoutput import print_error_box
    from bui.core.git_protect import GitProtectionError
    from bui.core.launch import PastaRequirementError
    from bui.core.net import get_install_instructions
    from bui.core.profiles import (
        LegacyPolicyMigrationError,
        ProfileError,
        ProfileNotFoundError,
        ProfileValidationError,
    )
    from bui.core.seccomp_filter import SeccompError

    if isinstance(exc, LegacyPolicyMigrationError):
        print_error_box("Policy directory migration failed", str(exc))
    elif isinstance(exc, GitProtectionError):
        print_error_box(
            "Git protection failed (fail-closed)",
            str(exc),
            "",
            "Fix the repository layout or disable protect_git in the policy if trusted.",
        )
    elif isinstance(exc, SeccompError):
        print_error_box("Seccomp syscall filtering unavailable", str(exc))
    elif isinstance(exc, PastaRequirementError):
        print_error_box(
            "Network filtering requires pasta",
            f"Install with: {get_install_instructions()}",
            "",
            "Or disable network filtering in the policy.",
        )
    elif isinstance(exc, ProfileValidationError):
        print(f"Policy validation error: {exc}", file=sys.stderr)
    elif isinstance(exc, ProfileNotFoundError):
        print(f"Error: {exc}", file=sys.stderr)
    elif isinstance(exc, ProfileError):
        print(f"Policy error: {exc}", file=sys.stderr)
    else:
        print(f"Error: {exc}", file=sys.stderr)


def invoke_launch_and_exit(fn, /, *args, **kwargs) -> None:
    """Invoke a core launch function, formatting typed errors and exiting with its status (#273)."""
    from bui.core.model.errors import BuiError

    try:
        rc = fn(*args, **kwargs)
    except (BuiError, OSError) as exc:
        format_launch_error(exc)
        sys.exit(1)
    if isinstance(rc, int) and not isinstance(rc, bool):
        sys.exit(rc)


def main(argv: list[str] | None = None) -> None:
    """Main entry point for ``bui-launch``."""
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    args, command, compartment = parse_launch_args(raw_argv)

    if not command:
        create_parser().print_help()
        sys.exit(0)

    from bui.core.launch import run_compartment_command, run_profile_command

    request = build_launch_request(args, command, compartment_name=compartment)
    if request.compartment_name:
        invoke_launch_and_exit(run_compartment_command, **request.compartment_kwargs())
    else:
        invoke_launch_and_exit(run_profile_command, **request.profile_kwargs())


if __name__ == "__main__":
    main()
