"""Command executable resolution and narrow ``/opt`` app-bundle read-only binding (#283)."""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from bui.core.model import BoundDirectory, SandboxConfig


def resolve_command_executable(command: list[str]) -> Path | None:
    """Resolve a command to its absolute executable path.

    Args:
        command: Command list where command[0] is the executable

    Returns:
        Resolved Path to executable, or None if not found
    """
    if not command:
        return None

    cmd = command[0]

    if os.path.isabs(cmd):
        if os.path.isfile(cmd) and os.access(cmd, os.X_OK):
            return Path(cmd).resolve()
        return None

    # Search PATH
    resolved = shutil.which(cmd)
    return Path(resolved).resolve() if resolved else None


def is_path_covered(path: Path, bound_dirs: list[BoundDirectory]) -> bool:
    """Check if a path is already covered by existing binds.

    Args:
        path: Path to check
        bound_dirs: Bound files and directories (including system path shortcuts)

    Returns:
        True if path is covered by an existing bind
    """
    for bd in bound_dirs:
        try:
            path.relative_to(bd.path)
            return True
        except ValueError:
            pass
    return False


def resolve_opt_app_bundle(
    resolved_path: Path,
    *,
    opt_root: Path = Path("/opt"),
    require_root_owned: bool = True,
) -> Path | None:
    """Return the read-only app bundle directory for an executable under ``/opt/``.

    Maps system-packaged ``/opt`` layouts to their narrowest app bundle directory:
    - ``/opt/google/chrome/google-chrome`` -> ``/opt/google/chrome``
    - ``/opt/discord/Discord`` -> ``/opt/discord``
    - ``/opt/antigravity/bin/antigravity`` -> ``/opt/antigravity``

    Safety invariants:
    - Never returns ``/opt`` itself (executables directly in ``/opt/<bin>`` return None).
    - Never touches paths outside ``opt_root`` (preserving ``#119`` for ``$HOME``/``/tmp``).
    - Requires every directory component from ``opt_root`` through the bundle dir to be
      root-owned (when ``require_root_owned=True``) and not world-writable.
    """
    try:
        opt_resolved = opt_root.resolve()
        rel = resolved_path.relative_to(opt_resolved)
    except (ValueError, OSError):
        return None

    # Need at least /opt/<app>/<executable>
    if len(rel.parts) < 2:
        return None

    bundle_dir = resolved_path.parent
    if bundle_dir.name == "bin" and bundle_dir.parent != opt_resolved:
        bundle_dir = bundle_dir.parent

    if bundle_dir == opt_resolved:
        return None

    # Verify every directory from opt_resolved down to bundle_dir is safe & root-owned
    try:
        rel_bundle = bundle_dir.relative_to(opt_resolved)
    except ValueError:
        return None

    cur = opt_resolved
    for part in ("", *rel_bundle.parts):
        if part:
            cur = cur / part
        try:
            st = cur.stat()
        except OSError:
            return None
        if not cur.is_dir():
            return None
        if require_root_owned and st.st_uid != 0:
            return None
        if st.st_mode & 0o002:  # Refuse world-writable directories
            return None

    return bundle_dir


def bind_command_executable(
    config: SandboxConfig,
    *,
    allow_opt_bundle: bool = False,
) -> None:
    """Make the executable available read-only inside the sandbox.

    By default binds only the resolved executable file (never granting its parent
    directory). When ``allow_opt_bundle=True`` (profile ``bind_opt_apps``),
    root-owned system app bundles under ``/opt/`` (e.g. ``/opt/google/chrome``)
    are bound read-only so multi-file desktop apps can load their libraries and
    resources. Commands installed only inside a sandbox cannot be resolved on
    the host and are left unchanged.
    """
    from bui.core.model import BoundDirectory

    resolved_path = resolve_command_executable(config.command)
    if resolved_path is None:
        return

    bind_target = resolved_path
    if allow_opt_bundle:
        bundle_dir = resolve_opt_app_bundle(resolved_path)
        if bundle_dir is not None:
            bind_target = bundle_dir

    if not is_path_covered(bind_target, config.bound_dirs):
        config.bound_dirs.append(
            BoundDirectory(path=bind_target, readonly=True, layer_after_overlays=True)
        )
    config.command[0] = str(resolved_path)
