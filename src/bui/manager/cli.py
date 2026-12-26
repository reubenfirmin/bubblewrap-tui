"""CLI entrypoint and desktop launcher installer for ``bui-manager``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from bui import BUI_VERSION
from bui.core.desktop import BUI_APPLICATIONS_DIR


def install_manager_desktop_entry(
    *,
    applications_dir: Path | None = None,
    exec_cmd: str = "bui-manager",
) -> Path:
    """Create a ``.desktop`` launcher so the Host Admin TUI can be launched from desktop menus."""
    apps_dir = applications_dir if applications_dir is not None else BUI_APPLICATIONS_DIR
    apps_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
    desktop_path = apps_dir / "bui-manager.desktop"
    content = (
        "[Desktop Entry]\n"
        "Version=1.0\n"
        "Type=Application\n"
        "Name=bui Compartment Manager\n"
        "Comment=Qubes-style sandbox and compartment manager for Bubblewrap\n"
        f"Exec={exec_cmd}\n"
        "Terminal=true\n"
        "Categories=System;Security;Utility;\n"
        "Keywords=sandbox;bubblewrap;qubes;bui;compartments;\n"
    )
    desktop_path.write_text(content, encoding="utf-8")
    return desktop_path


def create_parser() -> argparse.ArgumentParser:
    """Create argument parser for ``bui-manager``."""
    parser = argparse.ArgumentParser(
        prog="bui-manager",
        description="Qubes-style Compartment Manager TUI for bui.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"bui-manager {BUI_VERSION}",
    )
    parser.add_argument(
        "--refresh",
        type=float,
        default=2.0,
        metavar="SECONDS",
        help="Live refresh interval in seconds (default: 2.0)",
    )
    parser.add_argument(
        "--install-desktop",
        action="store_true",
        help="Install a .desktop launcher for bui Compartment Manager in ~/.local/share/applications",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    """Main entry point for ``bui-manager``."""
    parser = create_parser()
    args = parser.parse_args(argv)

    if args.install_desktop:
        path = install_manager_desktop_entry()
        print(f"Installed desktop entry: {path}")
        sys.exit(0)

    from bui.manager.app import CompartmentManagerApp

    app = CompartmentManagerApp(refresh_interval=args.refresh)
    app.run()


if __name__ == "__main__":
    main()
