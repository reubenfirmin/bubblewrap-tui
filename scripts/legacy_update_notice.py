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
INSTALL_CMD = "uv tool install --force git+https://github.com/reubenfirmin/bubblewrap-tui@release"
UPGRADE_CMD = "uv tool upgrade bubblewrap-tui"
RELEASES_URL = "https://github.com/reubenfirmin/bubblewrap-tui/releases/latest#release-notes"


def format_migration_notice(release_tag: str = RELEASE_TAG) -> str:
    """Return the human-readable v0.6.x -> 2.0 migration notice."""
    label = release_tag if release_tag and not release_tag.startswith("__") else "2.0"
    bar = "=" * 74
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
            "Your existing v0.6.x install was NOT modified by this notice.",
            "",
            "When you are ready to upgrade, run:",
            f"  {INSTALL_CMD}",
            "",
            "Future releases will upgrade cleanly with:",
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
    notice = format_migration_notice()
    if "--install" in args:
        # Invoked by v0.6.7's `bui --update`: print notice and exit 0 so the
        # updater cleans up its temp file without printing a bogus failure.
        print(notice)
        return 0
    # Invoked directly (e.g. if v0.6.6 copied this stub to ~/.local/bin/bui):
    # print to stderr and exit non-zero so callers know migration is required.
    print(notice, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
