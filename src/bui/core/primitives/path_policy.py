"""Canonical POSIX path normalization and shared sensitive host-path lists (stdlib-only)."""

from __future__ import annotations

import os
from pathlib import Path

# Standard system roots already covered by base profile RO binds.
STANDARD_SYSTEM_ROOTS: tuple[Path, ...] = (
    Path("/usr"),
    Path("/bin"),
    Path("/sbin"),
    Path("/lib"),
    Path("/lib64"),
)

# Sensitive system subtrees that must never be auto-mounted RW or bound via host $PATH.
SENSITIVE_SYSTEM_SUBTREES: tuple[Path, ...] = (
    Path("/etc"),
    Path("/proc"),
    Path("/dev"),
    Path("/sys"),
    Path("/root"),
    Path("/boot"),
    Path("/run"),
)

# System directories blocked from host $PATH RO binds (includes /var, /tmp, and /home, #377).
HOST_PATH_BLOCKED_SYSTEM_ROOTS: tuple[Path, ...] = (
    *SENSITIVE_SYSTEM_SUBTREES,
    Path("/var"),
    Path("/tmp"),
    Path("/home"),
)

# Exact system directories that must never be auto-bound RW as a working directory.
AUTO_CWD_BLOCKED_EXACT_SYSTEM_DIRS: tuple[Path, ...] = (
    Path("/"),
    Path("/tmp"),
    Path("/var"),
    Path("/var/tmp"),
    Path("/usr"),
    Path("/opt"),
    Path("/home"),
    Path("/mnt"),
    Path("/media"),
    Path("/srv"),
)

# Relative paths under $HOME holding secrets/state that must never be bound (including subtrees).
SENSITIVE_HOME_SUBDIRS: tuple[Path, ...] = (
    Path(".ssh"),
    Path(".gnupg"),
    Path(".aws"),
    Path(".gcloud"),
    Path(".azure"),
    Path(".terraform.d"),
    Path(".kube"),
    Path(".docker"),
    Path(".config"),
    Path(".password-store"),
    Path(".mozilla"),
    Path(".pki"),
    Path(".claude"),
    Path(".codex"),
    Path(".gemini"),
    Path(".opencode"),
    Path(".npm"),
    Path(".gem"),
    Path(".local/state/bui"),
    Path(".local/share/keyrings"),
    Path(".local/share/gnupg"),
    Path(".local/share/kwalletd"),
    Path(".local/share/applications"),
    Path(".local/share/systemd"),
    Path(".local/share/flatpak"),
    Path(".cargo/credentials.toml"),
    Path(".cargo/credentials"),
    Path(".npmrc"),
    Path(".netrc"),
    Path(".git-credentials"),
    Path(".vault-token"),
)

# Exact relative directories under $HOME that hold mixed state and must never be bound as a whole
# by host $PATH discovery, though narrow tool subdirectories remain eligible.
SENSITIVE_HOME_EXACT: tuple[Path, ...] = (
    Path(".local"),
    Path(".local/share"),
    Path(".local/state"),
    Path(".cargo"),
)

# Exact relative directories under $HOME that must never be auto-bound RW as a working directory.
AUTO_CWD_BLOCKED_HOME_EXACT: tuple[Path, ...] = (
    Path("."),
    Path(".local"),
    Path(".local/share"),
    Path(".local/state"),
    Path(".cache"),
)


def canonical_posix_path(raw: str | os.PathLike[str], *, abspath: bool = False) -> Path:
    """Normalize a POSIX path lexically without resolving symlinks, collapsing leading ``//``.

    Python's ``os.path.normpath()`` intentionally preserves two leading slashes
    (``//foo``) per POSIX, which can cause prefix comparisons against ``/foo``
    to drift across serializers, git protection, and bind ordering.
    """
    text = os.fspath(raw)
    norm = os.path.normpath(os.path.abspath(text) if abspath else text)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return Path(norm)


def is_within_path(path: Path, root: Path) -> bool:
    """Return True if ``path`` equals ``root`` or is nested underneath it."""
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def validate_canonical_absolute_posix_path(raw: object, *, field_label: str) -> str:
    """Require ``raw`` to be an absolute, canonical, ``.``/``..``-free POSIX path string (#356).

    Raises ``ValueError`` if ``raw`` is not a non-empty NUL-free string starting
    with ``/``, contains ``.`` or ``..`` components, or differs from its
    lexically canonicalized form (e.g., repeated ``//`` or trailing ``/``).
    """
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        raise ValueError(
            f"invalid {field_label} {raw!r}: must be a non-empty path string without NUL bytes"
        )
    if not raw.startswith("/") or any(part in (".", "..") for part in raw.split("/")):
        raise ValueError(
            f"invalid {field_label} {raw!r}: must be an absolute path without '.' or '..' components"
        )
    canon = str(canonical_posix_path(raw, abspath=False))
    if raw != canon:
        raise ValueError(
            f"non-canonical {field_label} {raw!r} "
            f"(use normalized path {canon!r} without repeated or trailing slashes)"
        )
    return raw
