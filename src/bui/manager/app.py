"""Entrypoint for the Qubes-style Compartment Manager TUI (`bui-manager`).

Placeholder scaffold introduced in T1; full dashboard implementation arrives in T10.
"""

from __future__ import annotations

import argparse
import sys

from bui import BUI_VERSION


def create_parser() -> argparse.ArgumentParser:
    """Create argument parser for bui-manager."""
    parser = argparse.ArgumentParser(
        prog="bui-manager",
        description="Qubes-style Compartment Manager TUI for bui.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"bui-manager {BUI_VERSION}",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    """Main entry point for ``bui-manager``."""
    parser = create_parser()
    parser.parse_args(argv)
    print(
        f"bui-manager v{BUI_VERSION}: Compartment Manager TUI is not yet implemented "
        "(tracked in bui 2.0 T10). Use 'bui -- <command>' to configure a sandbox.",
        file=sys.stderr,
    )
    sys.exit(0)


if __name__ == "__main__":
    main()
