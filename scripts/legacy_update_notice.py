#!/usr/bin/env python3
"""Migration notice stub published as the legacy ``bui`` release asset.

Prior-generation installs (v0.6.x) check GitHub Releases daily and run
``bui --update``, which downloads ``releases/latest/download/bui``, verifies
``bui.sha256``, and executes it with ``--install`` (v0.6.7) or copies it over
``~/.local/bin/bui`` (v0.6.6 and earlier).

Shipping this small stdlib stub as the legacy ``bui`` asset ensures existing
users receive a clear, checksum-verified notice about the non-backwards-compatible
2.0 upgrade instead of an HTTP 404, without silently mutating their system.
"""

from __future__ import annotations

import sys

RELEASE_TAG = "__BUI_RELEASE_TAG__"
DEFAULT_PINNED_TAG = "v2.0.0"
INSTALL_CMD_PREFIX = "uv tool install --force git+https://github.com/reubenfirmin/bubblewrap-tui@"
UPGRADE_CMD = "uv tool install --force git+https://github.com/reubenfirmin/bubblewrap-tui@v<version>"
RELEASES_URL = "https://github.com/reubenfirmin/bubblewrap-tui/releases/latest#release-notes"


def format_migration_notice(release_tag: str = RELEASE_TAG, *, via_install: bool = True) -> str:
    """Return the human-readable v0.6.x -> 2.0 migration notice."""
    resolved_tag = release_tag if release_tag and not release_tag.startswith("__") else DEFAULT_PINNED_TAG
    label = resolved_tag
    install_cmd = f"{INSTALL_CMD_PREFIX}{resolved_tag}"
    bar = "=" * 74
    install_status = (
        "Your existing v0.6.x install was NOT modified by this notice."
        if via_install
        else "Your previous v0.6.x updater replaced ~/.local/bin/bui with this notice."
    )
    return "\n".join(
        [
            "",
            bar,
            f"bui {label} is a major, non-backwards-compatible upgrade!",
            bar,
            "",
            "What changed:",
            "  - Legacy sandboxes have been replaced by Qubes-style compartments.",
            "  - bui now installs as a Python package via `uv` instead of a single",
            "    standalone script, so `bui --update` can no longer self-replace.",
            "",
            install_status,
            "",
            "When you are ready to upgrade, run:",
            f"  {install_cmd}",
            "",
            "Future releases upgrade to a pinned tag with:",
            f"  {UPGRADE_CMD}",
            "",
            "Full release notes and breaking changes:",
            f"  {RELEASES_URL}",
            bar,
            "",
        ]
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if "--install" in args:
        # Invoked by v0.6.7's `bui --update`: print notice and exit 0 so the
        # updater cleans up its temp file without printing a bogus failure.
        print(format_migration_notice(via_install=True))
        return 0
    # Invoked directly (e.g. if v0.6.6 copied this stub to ~/.local/bin/bui):
    # print to stderr and exit non-zero so callers know migration is required.
    print(format_migration_notice(via_install=False), file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
