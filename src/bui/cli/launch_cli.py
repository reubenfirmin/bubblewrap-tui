"""CLI parser and entrypoint for ``bui-launch`` (#270).

Separated from ``bui.core.launch`` so argument parsing and ``sys.exit()`` live
at the CLI boundary while ``bui-launch`` keeps fast cold-start latency.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from bui.cli.registry import (
    LAUNCH_BOOL_FLAGS,
    LAUNCH_VALUE_FLAGS,
    add_common_launch_args,
    build_launch_request,
    split_leading_flags_before_command,
    validate_launch_options,
)

_LAUNCH_BOOL_FLAGS = LAUNCH_BOOL_FLAGS


def _split_launch_flags_before_command(raw_argv: list[str]) -> tuple[list[str], list[str]]:
    """Split ``bui-launch`` leading flags from the inner command without ``--`` (#317, #352).

    Delegates to the shared pre-splitter in ``bui.cli.registry`` so option
    scanning stops at the very first positional command token.
    """
    flag_tokens, command_tokens, _has_sep = split_leading_flags_before_command(
        raw_argv,
        value_flags=LAUNCH_VALUE_FLAGS,
        bool_flags=LAUNCH_BOOL_FLAGS,
        stop_at_sep=False,
    )
    return flag_tokens, command_tokens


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


def _has_compartment_flag(flag_tokens: list[str]) -> bool:
    for tok in flag_tokens:
        if tok in ("-c", "--compartment") or tok.startswith("--compartment="):
            return True
        if tok.startswith("-") and not tok.startswith("--") and "=" not in tok and "c" in tok[1:]:
            return True
    return False


def parse_launch_args(raw_argv: list[str]) -> tuple[argparse.Namespace, list[str], str | None]:
    """Parse ``bui-launch`` arguments, supporting ``bui-launch <compartment> ... -- <cmd>``."""
    parser = create_parser()
    flag_tokens, command_tokens, hit_sep = split_leading_flags_before_command(
        raw_argv,
        value_flags=LAUNCH_VALUE_FLAGS,
        bool_flags=LAUNCH_BOOL_FLAGS,
        stop_at_sep=True,
    )
    if hit_sep:
        args = parser.parse_args(flag_tokens)
        if args.target and args.compartment:
            parser.error("Cannot specify both positional compartment and --compartment.")
        compartment = args.compartment or args.target
        command = command_tokens
    elif "--" in command_tokens and not _has_compartment_flag(flag_tokens):
        # Support documented `bui-launch <compartment> [options] -- <cmd>` shorthand.
        sep_idx = raw_argv.index("--")
        launch_args = raw_argv[:sep_idx]
        command_args = raw_argv[sep_idx + 1 :]
        args = parser.parse_args(launch_args)
        if args.target and args.compartment:
            parser.error("Cannot specify both positional compartment and --compartment.")
        compartment = args.compartment or args.target
        command = command_args
    else:
        # Without `--` before command (or after `-c`): stop parsing sandbox flags at
        # the first positional command token so trailing flags cannot be smuggled (#317, #352).
        args = parser.parse_args(flag_tokens)
        if args.target and args.compartment:
            parser.error("Cannot specify both positional compartment and --compartment.")
        compartment = args.compartment
        command = command_tokens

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
