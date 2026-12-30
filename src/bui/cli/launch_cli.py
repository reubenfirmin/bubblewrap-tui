"""CLI parser and entrypoint for ``bui-launch`` (#270).

Separated from ``bui.core.launch`` so argument parsing and ``sys.exit()`` live
at the CLI boundary while ``bui-launch`` keeps fast cold-start latency.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from bui.cli.registry import add_common_launch_args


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

    return args, command, compartment


def main(argv: list[str] | None = None) -> None:
    """Main entry point for ``bui-launch``."""
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    args, command, compartment = parse_launch_args(raw_argv)

    if not command:
        create_parser().print_help()
        sys.exit(0)

    from bui.core.launch import run_compartment_command, run_profile_command

    bind_paths = [Path(p).expanduser().resolve() for p in args.bind]
    bind_rw_paths = [Path(p).expanduser().resolve() for p in args.bind_rw]
    use_pty = not args.no_pty

    if compartment:
        comp_kwargs: dict[str, object] = {
            "compartment_name": compartment,
            "command": command,
            "profile_override": args.profile,
            "bind_cwd": args.bind_cwd,
            "bind_paths": bind_paths,
            "bind_rw_paths": bind_rw_paths,
            "bind_env": args.bind_env,
            "detach": args.detach,
            "use_pty": use_pty,
            "quiet": args.quiet,
            "no_secrets": args.no_secrets,
            "secret_names": args.secret,
        }
        if args.compact_header is not None:
            comp_kwargs["compact_header"] = args.compact_header
        run_compartment_command(**comp_kwargs)  # type: ignore[arg-type]
    else:
        if args.secret:
            print("Error: --secret requires a compartment.", file=sys.stderr)
            sys.exit(1)
        run_profile_command(
            profile_path=args.profile or "untrusted",
            command=command,
            bind_cwd=bool(args.bind_cwd),
            bind_paths=bind_paths,
            bind_rw_paths=bind_rw_paths,
            bind_env=args.bind_env,
            detach=args.detach,
            use_pty=use_pty,
            quiet=args.quiet,
        )


if __name__ == "__main__":
    main()
