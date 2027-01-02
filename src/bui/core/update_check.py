"""Daily GitHub release update check and upgrade notice banner for ``bui``.

Stdlib-only (no Textual imports) so it stays lightweight for all CLI commands.
Headless ``bui-launch`` does not invoke this module.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable, Mapping, Sequence, TextIO

from bui.core.fileutils import atomic_write_json, ensure_private_dir, sanitize_terminal_text
from bui.core.paths import get_cache_dir, get_state_dir

BUI_RELEASES_API_URL = "https://api.github.com/repos/reubenfirmin/bubblewrap-tui/releases/latest"
BUI_RELEASES_PAGE_URL = "https://github.com/reubenfirmin/bubblewrap-tui/releases/latest#release-notes"
BUI_UPGRADE_CMD = "uv tool install --force bubblewrap-tui=="
UPDATE_CHECK_INTERVAL = 86400.0  # 24 hours
UPDATE_CHECK_TIMEOUT = 2.0  # seconds
UPDATE_CHECK_DISABLED_ENV = "BUI_NO_UPDATE_CHECK"
CACHE_FILENAME = "update_check.json"
UPDATE_CHECK_OPTOUT_FILENAME = ".no-update-check"
MAX_RELEASE_RESPONSE_BYTES = 256 * 1024  # 256 KiB cap for GitHub releases/latest JSON (#385)

_VERSION_RE = re.compile(r"^v?([0-9]{1,8}(?:\.[0-9]{1,8}){1,3})$", re.ASCII)
_PEP440_VERSION_RE = re.compile(
    r"^v?([0-9]{1,8}(?:\.[0-9]{1,8}){1,3})(?:(a|b|rc)([0-9]{1,6}))?$",
    re.ASCII,
)
_PRE_STAGE_RANK = {"a": 0, "b": 1, "rc": 2}
_FINAL_STAGE_RANK = 3
_TRUTHY_ENV = frozenset({"1", "true", "yes", "on"})
_SKIP_SUBCOMMANDS = frozenset({"__complete", "completion"})
_SKIP_FLAGS = frozenset({
    "--json",
    "--quiet",
    "-q",
    "--version",
    "-V",
    "--uninstall",
    "--clean",
    "--dry-run",
    "--help",
    "-h",
})


def parse_version(version: str) -> tuple[int, ...] | None:
    """Parse a final release version like ``'v2.0.0'`` or ``'0.6.7'`` into an integer tuple.

    Returns ``None`` for malformed strings, pre-release suffixes, or untrusted input.
    """
    if not isinstance(version, str):
        return None
    m = _VERSION_RE.match(version.strip())
    if not m:
        return None
    return tuple(int(part) for part in m.group(1).split("."))


def parse_pep440_version(version: str) -> tuple[tuple[int, ...], int, int] | None:
    """Parse a PEP 440 final or pre-release version (e.g. ``'2.0.0a5'``, ``'v2.0.0'``) (#382).

    Returns ``(release_tuple, stage_rank, pre_num)`` where ``stage_rank`` orders
    ``a (0) < b (1) < rc (2) < final (3)``, so ``2.0.0a5 < 2.0.0``.
    """
    if not isinstance(version, str):
        return None
    m = _PEP440_VERSION_RE.match(version.strip())
    if not m:
        return None
    release = tuple(int(part) for part in m.group(1).split("."))
    pre_kind = m.group(2)
    if pre_kind is None:
        return release, _FINAL_STAGE_RANK, 0
    return release, _PRE_STAGE_RANK[pre_kind], int(m.group(3))


def normalize_version(version: str) -> str:
    """Return a sanitized version string without a leading ``v``."""
    return sanitize_terminal_text(version).strip().lstrip("v")


def is_newer_version(latest: str, current: str) -> bool:
    """Return True iff ``latest`` parses strictly newer than ``current`` (PEP 440 aware, #382)."""
    latest_p = parse_pep440_version(latest)
    current_p = parse_pep440_version(current)
    if latest_p is None or current_p is None:
        return False
    l_rel, l_stage, l_pre = latest_p
    c_rel, c_stage, c_pre = current_p
    width = max(len(l_rel), len(c_rel))
    l_norm = l_rel + (0,) * (width - len(l_rel))
    c_norm = c_rel + (0,) * (width - len(c_rel))
    return (l_norm, l_stage, l_pre) > (c_norm, c_stage, c_pre)


def get_update_check_optout_path(state_dir: Path | None = None) -> Path:
    """Return the persistent opt-out marker path for daily GitHub update checks (#385)."""
    root = state_dir if state_dir is not None else get_state_dir()
    return root / UPDATE_CHECK_OPTOUT_FILENAME


def is_update_check_opted_out(*, state_dir: Path | None = None) -> bool:
    """Return True if the user persistently opted out of GitHub update checks (#385)."""
    optout = get_update_check_optout_path(state_dir)
    try:
        st = os.lstat(optout)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()


def should_skip_update_check(
    argv: Sequence[str],
    env: Mapping[str, str] | None = None,
    *,
    state_dir: Path | None = None,
) -> bool:
    """Return True when the update check should be suppressed for this invocation."""
    environ = env if env is not None else os.environ
    if environ.get(UPDATE_CHECK_DISABLED_ENV, "").strip().lower() in _TRUTHY_ENV:
        return True
    if is_update_check_opted_out(state_dir=state_dir):
        return True

    # Only inspect bui's own args before '--' so sandboxed command flags don't interfere.
    own_args = list(argv)
    if "--" in own_args:
        own_args = own_args[: own_args.index("--")]

    idx = 0
    while idx < len(own_args) and own_args[idx] in ("-y", "--yes"):
        idx += 1
    if idx < len(own_args) and own_args[idx] in _SKIP_SUBCOMMANDS:
        return True
    if any(arg in _SKIP_FLAGS for arg in own_args):
        return True
    return False


def _read_cache(cache_path: Path) -> tuple[float | None, str | None]:
    """Read ``(checked_at, latest_version)`` from the JSON cache file without following symlinks (#315 / L-03)."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(cache_path), flags)
    except OSError:
        return None, None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            return None, None
        raw_bytes = os.read(fd, 65536)
        raw = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(raw, dict):
            return None, None
        checked_at = raw.get("checked_at")
        latest = raw.get("latest_version")
        ts = float(checked_at) if isinstance(checked_at, (int, float)) else None
        ver = str(latest) if isinstance(latest, str) and parse_version(latest) is not None else None
        return ts, ver
    except (OSError, ValueError, TypeError):
        return None, None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _write_cache(cache_path: Path, checked_at: float, latest_version: str | None) -> None:
    """Atomically persist the update check cache (overwriting any expired cache) (#207)."""
    try:
        ensure_private_dir(cache_path.parent)
        payload = {
            "checked_at": checked_at,
            "latest_version": latest_version or "",
        }
        atomic_write_json(cache_path, payload, mode=0o600)
    except OSError:
        pass


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all 3xx redirects so update checks cannot be redirected or downgraded (#315 / L-03)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url, code, f"Redirects disabled for update check ({msg})", headers, fp
        )


def _fetch_latest_release_tag(timeout: float = UPDATE_CHECK_TIMEOUT) -> str | None:
    """Fetch the latest GitHub release tag over HTTPS without following redirects. Returns None on any error."""
    try:
        req = urllib.request.Request(
            BUI_RELEASES_API_URL,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "bui-update-check",
            },
        )
        opener = urllib.request.build_opener(_NoRedirectHandler())
        with opener.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read(MAX_RELEASE_RESPONSE_BYTES).decode("utf-8", errors="replace"))
        if not isinstance(data, dict) or data.get("draft") or data.get("prerelease"):
            return None
        tag = data.get("tag_name")
        if isinstance(tag, str) and parse_version(tag) is not None:
            return normalize_version(tag)
    except Exception:
        pass
    return None


def check_for_update(
    current_version: str,
    *,
    cache_dir: Path | None = None,
    now: float | None = None,
    interval: float = UPDATE_CHECK_INTERVAL,
    fetch_fn: Callable[[], str | None] | None = None,
) -> str | None:
    """Check whether a newer GitHub release is available.

    Queries GitHub at most once per ``interval`` seconds and caches both the
    timestamp and the discovered version so subsequent commands can display
    the upgrade banner with zero network latency until the user upgrades.

    Returns the normalized newer version string (e.g. ``'2.0.0'``) or ``None``.
    """
    if parse_pep440_version(current_version) is None:
        return None

    now_ts = time.time() if now is None else float(now)
    cdir = cache_dir if cache_dir is not None else get_cache_dir()
    cache_path = cdir / CACHE_FILENAME

    checked_at, cached_latest = _read_cache(cache_path)
    cache_fresh = checked_at is not None and 0.0 <= (now_ts - checked_at) < interval

    if cache_fresh:
        latest = cached_latest
    else:
        fetcher = fetch_fn if fetch_fn is not None else _fetch_latest_release_tag
        fetched = fetcher()
        if isinstance(fetched, str) and parse_version(fetched) is not None:
            latest = normalize_version(fetched)
        else:
            # Record failed check timestamp so offline invocations don't stall repeatedly,
            # while keeping any previously known latest version.
            latest = cached_latest
        _write_cache(cache_path, now_ts, latest)

    if latest and is_newer_version(latest, current_version):
        return latest
    return None


def format_upgrade_command(new_version: str) -> str:
    """Return the PyPI upgrade command pinned to ``new_version``."""
    return f"{BUI_UPGRADE_CMD}{normalize_version(new_version)}"


def format_update_banner(current_version: str, new_version: str) -> str:
    """Render a clean terminal upgrade-available banner."""
    cur = normalize_version(current_version)
    new = normalize_version(new_version)
    upgrade_cmd = format_upgrade_command(new)
    lines = [
        f"Upgrade available: v{cur} -> v{new}",
        f"Run: {upgrade_cmd}",
        f"Notes: {BUI_RELEASES_PAGE_URL}",
    ]
    inner_width = max(len(line) for line in lines) + 4
    top = f"┌{'─' * inner_width}┐"
    bot = f"└{'─' * inner_width}┘"
    body = [f"│  {line.ljust(inner_width - 2)}│" for line in lines]
    return "\n".join([top, *body, bot])


def format_update_status_line(current_version: str, new_version: str) -> str:
    """Render a concise single-line upgrade notice for TUI status bars."""
    cur = normalize_version(current_version)
    new = normalize_version(new_version)
    return f"Upgrade available: v{cur} -> v{new} (run: {format_upgrade_command(new)})"


def maybe_check_and_notify(
    current_version: str,
    argv: Sequence[str],
    *,
    stream: TextIO | None = None,
    print_now: bool = True,
    cache_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    fetch_fn: Callable[[], str | None] | None = None,
) -> str | None:
    """Check for a newer release and optionally print the banner to ``stderr``."""
    if should_skip_update_check(argv, env=env):
        return None
    newer = check_for_update(current_version, cache_dir=cache_dir, fetch_fn=fetch_fn)
    if newer and print_now:
        out = stream if stream is not None else sys.stderr
        try:
            print(format_update_banner(current_version, newer), file=out)
        except OSError:
            pass
    return newer


__all__ = [
    "BUI_RELEASES_API_URL",
    "BUI_RELEASES_PAGE_URL",
    "BUI_UPGRADE_CMD",
    "CACHE_FILENAME",
    "MAX_RELEASE_RESPONSE_BYTES",
    "UPDATE_CHECK_DISABLED_ENV",
    "UPDATE_CHECK_INTERVAL",
    "UPDATE_CHECK_OPTOUT_FILENAME",
    "check_for_update",
    "format_update_banner",
    "format_update_status_line",
    "format_upgrade_command",
    "get_update_check_optout_path",
    "is_newer_version",
    "is_update_check_opted_out",
    "maybe_check_and_notify",
    "normalize_version",
    "parse_pep440_version",
    "parse_version",
    "should_skip_update_check",
]
