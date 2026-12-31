"""Command executable resolution and narrow ``/opt`` app-bundle read-only binding (#283)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from bui.core.model import BoundDirectory, SandboxConfig


def resolve_command_executable(command: list[str]) -> Path | None:
    """Resolve a command to its absolute executable path, skipping ``bui``-managed shims (#317 / M-15).

    Args:
        command: Command list where command[0] is the executable

    Returns:
        Resolved Path to executable, or None if not found (or only a bui shim)
    """
    from bui.core.desktop.shims import is_bui_shim

    if not command:
        return None

    cmd = command[0]
    if not cmd:
        return None

    if os.path.isabs(cmd) or os.sep in cmd:
        if os.path.isfile(cmd) and os.access(cmd, os.X_OK):
            cand = Path(cmd)
            resolved = cand.resolve()
            if is_bui_shim(cand) or is_bui_shim(resolved):
                return None
            return resolved
        return None

    # Search host PATH, skipping any bui-managed shim so cross-compartment shim
    # scripts (which embed --bind/--bind-env metadata) are never bound into another sandbox.
    raw_path = os.environ.get("PATH")
    if raw_path is None:
        raw_path = os.defpath
    for entry in raw_path.split(os.pathsep):
        if not entry:
            continue
        candidate = Path(entry) / cmd
        try:
            if not candidate.is_file() or not os.access(candidate, os.X_OK):
                continue
            resolved = candidate.resolve()
            if is_bui_shim(candidate) or is_bui_shim(resolved):
                continue
            return resolved
        except OSError:
            continue
    return None


def is_path_covered(path: Path, bound_dirs: list[BoundDirectory]) -> bool:
    """Check if ``path`` is already covered read-only at its own destination (#317 / M-15).

    Requires ``bd.readonly and not bd.empty_tmpfs`` and matching destination
    (``bd.dest is None`` or canonical ``bd.dest == bd.path``) so writable,
    empty-tmpfs, or remapped binds never suppress the narrow read-only executable bind.
    """
    from bui.core.primitives.path_policy import canonical_posix_path

    for bd in bound_dirs:
        if not bd.readonly or bd.empty_tmpfs:
            continue
        if bd.dest is not None and canonical_posix_path(bd.dest) != canonical_posix_path(bd.path):
            continue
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
    from bui.core.profiles import ProfileValidationError, check_protected_bind_path

    resolved_path = resolve_command_executable(config.command)
    if resolved_path is None:
        return

    bind_target = resolved_path
    if allow_opt_bundle:
        bundle_dir = resolve_opt_app_bundle(resolved_path)
        if bundle_dir is not None:
            bind_target = bundle_dir

    blocked_reason = check_protected_bind_path(bind_target)
    if blocked_reason is not None:
        raise ProfileValidationError(
            f"Refusing to auto-bind command executable '{bind_target}': {blocked_reason}"
        )

    if not is_path_covered(bind_target, config.bound_dirs):
        config.bound_dirs.append(
            BoundDirectory(path=bind_target, readonly=True, layer_after_overlays=True)
        )
    config.command[0] = str(resolved_path)
