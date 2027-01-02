"""Safe read-only discovery and binding of user-space host ``$PATH`` tools.

Allows interactive profiles such as ``ai-cli`` to discover host-installed CLI
tools and AI harnesses (``~/.local/bin``, ``~/.npm-global/bin``,
``~/.cargo/bin``, ``~/go/bin``, etc.) without hardcoding tool names and without
weakening sandbox isolation:

- Every bound tool directory or symlink target is strictly **read-only**.
- ``/``, ``$HOME``, relative entries, sensitive directories (``~/.ssh``,
  ``~/.gnupg``, ``~/.aws``, ``~/.config``, ``~/.kube``, etc.), and directories
  containing Unix domain sockets are unconditionally skipped.
- Symlink targets inside a bound ``bin/`` directory are resolved narrowly
  (only the resolved file itself, or a narrow ``node_modules`` / Python venv /
  ``/nix/store`` root) — never walking up into sensitive parent state dirs
  like ``~/.gemini/antigravity-cli/``.
- Read-only binds are appended *after* any read-write mounts so RW binds cannot
  shadow tool directories as writable.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import TYPE_CHECKING

from bui.core.model.bound_directory import BoundDirectory
from bui.core.primitives.path_policy import (
    HOST_PATH_BLOCKED_SYSTEM_ROOTS as _BLOCKED_SYSTEM_ROOTS,
    SENSITIVE_HOME_EXACT as _BLOCKED_HOME_EXACT,
    SENSITIVE_HOME_SUBDIRS as _BLOCKED_HOME_SUBDIRS,
    STANDARD_SYSTEM_ROOTS as _SYSTEM_ROOTS,
    canonical_posix_path,
    is_within_path as _is_within,
)

if TYPE_CHECKING:
    from bui.core.model.sandbox_config import SandboxConfig

_DEFAULT_SANDBOX_PATH = "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin"


def _is_system_path(path: Path) -> bool:
    return any(_is_within(path, root) for root in _SYSTEM_ROOTS)


def _dynamic_blocked_roots() -> tuple[list[Path], list[Path]]:
    """Return ``(blocked_subtrees, blocked_exact)`` derived from live XDG env vars (#199)."""
    from bui.core.paths import (
        get_cache_dir,
        get_config_dir,
        get_state_dir,
        get_xdg_config_home,
        get_xdg_data_home,
        get_xdg_state_home,
    )

    subtrees: list[Path] = []
    exact: list[Path] = []
    raw_subtrees: list[Path] = [
        get_xdg_config_home(),
        get_xdg_state_home(),
        get_config_dir(),
        get_state_dir(),
        get_cache_dir(),
    ]
    raw_rt = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if raw_rt:
        rt_p = Path(raw_rt)
        if rt_p.is_absolute():
            raw_subtrees.append(rt_p)

    data_home = get_xdg_data_home()
    try:
        exact.append(data_home.resolve())
    except OSError:
        pass
    for sensitive in ("keyrings", "gnupg", "kwalletd", "applications", "systemd", "bui"):
        raw_subtrees.append(data_home / sensitive)

    for p in raw_subtrees:
        try:
            subtrees.append(p.resolve())
        except OSError:
            continue
    return subtrees, exact


def _is_blocked_path(
    path: Path,
    home_dir: Path | None,
    *,
    dynamic_subtrees: list[Path] | None = None,
    dynamic_exact: list[Path] | None = None,
) -> bool:
    from bui.core.profiles import check_protected_bind_path

    if path == Path("/"):
        return True
    if check_protected_bind_path(path) is not None:
        return True
    # Reject any path that equals or is an ancestor of $HOME or XDG roots (#377).
    if home_dir is not None and _is_within(home_dir, path):
        return True
    if dynamic_exact and any(path == d or _is_within(d, path) for d in dynamic_exact):
        return True
    if dynamic_subtrees and any(
        _is_within(path, root) or _is_within(root, path) for root in dynamic_subtrees
    ):
        return True
    if home_dir is not None and _is_within(path, home_dir):
        if path == home_dir:
            return True
        if any(path == home_dir / sub for sub in _BLOCKED_HOME_EXACT):
            return True
        return any(_is_within(path, home_dir / sub) for sub in _BLOCKED_HOME_SUBDIRS)
    return any(_is_within(path, root) for root in _BLOCKED_SYSTEM_ROOTS)


_SOCKET_SCAN_MAX_DEPTH = 16
_SOCKET_SCAN_MAX_ENTRIES = 10_000


def _scan_dir_for_sockets(
    directory: Path,
    *,
    max_depth: int | None = None,
    max_entries: int | None = None,
) -> str:
    """Scan ``directory`` within depth and entry budgets for Unix domain sockets (#377).

    Returns ``"clean"`` only when the entire directory tree was readable and
    exhaustively scanned within budget with zero sockets found; returns
    ``"socket"`` if any socket is found, or ``"incomplete"`` on depth/entry
    budget exhaustion or any unreadable subdirectory/entry so callers fail closed.
    """
    depth_limit = _SOCKET_SCAN_MAX_DEPTH if max_depth is None else max_depth
    entry_limit = _SOCKET_SCAN_MAX_ENTRIES if max_entries is None else max_entries
    queue: list[tuple[Path, int]] = [(directory, 0)]
    scanned = 0
    while queue:
        cur, depth = queue.pop(0)
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    scanned += 1
                    if scanned > entry_limit:
                        return "incomplete"
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        return "incomplete"
                    if stat.S_ISSOCK(st.st_mode):
                        return "socket"
                    if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                        if depth >= depth_limit:
                            return "incomplete"
                        queue.append((Path(entry.path), depth + 1))
        except OSError:
            return "incomplete"
    return "clean"


def _dir_contains_socket(
    directory: Path,
    *,
    max_depth: int | None = None,
    max_entries: int | None = None,
) -> bool:
    """Return True if ``directory`` contains a Unix socket or cannot be verified completely clean (#377)."""
    return (
        _scan_dir_for_sockets(
            directory,
            max_depth=max_depth,
            max_entries=max_entries,
        )
        != "clean"
    )


def _narrow_target_bind(
    resolved: Path,
    home_dir: Path | None,
    *,
    dynamic_subtrees: list[Path] | None = None,
    dynamic_exact: list[Path] | None = None,
) -> Path | None:
    """Choose the narrowest safe read-only bind path for a resolved symlink/shebang target."""
    if _is_system_path(resolved) or _is_blocked_path(
        resolved, home_dir, dynamic_subtrees=dynamic_subtrees, dynamic_exact=dynamic_exact
    ):
        return None

    # Nix binaries dynamically link against sibling /nix/store paths.
    if _is_within(resolved, Path("/nix/store")):
        return Path("/nix/store")

    # Node/npm packages: bind the enclosing node_modules directory (read-only),
    # verifying it is not blocked and completely socket-free within budget (#377).
    parts = resolved.parts
    if "node_modules" in parts:
        idx = parts.index("node_modules")
        nm_dir = Path(*parts[: idx + 1])
        if (
            nm_dir.is_dir()
            and not _is_blocked_path(
                nm_dir, home_dir, dynamic_subtrees=dynamic_subtrees, dynamic_exact=dynamic_exact
            )
            and not _dir_contains_socket(nm_dir)
        ):
            return nm_dir
        return None

    # Python virtualenvs (uv tools, pipx, venv): bind only that single venv root,
    # verifying it is not blocked and completely socket-free within budget (#377).
    if len(resolved.parents) >= 2:
        venv_root = resolved.parent.parent
        if (venv_root / "pyvenv.cfg").is_file():
            if not _is_blocked_path(
                venv_root, home_dir, dynamic_subtrees=dynamic_subtrees, dynamic_exact=dynamic_exact
            ) and not _dir_contains_socket(venv_root):
                return venv_root
            return None

    # Fallback: bind ONLY the single resolved file, never its parent directory.
    if resolved.is_file():
        return resolved
    return None


def _parse_shebang_interpreter(file_path: Path) -> Path | None:
    """Return absolute interpreter path if ``file_path`` is a regular file with a non-env shebang."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(file_path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        head = os.read(fd, 256)
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    if not head.startswith(b"#!"):
        return None
    first_line = head.splitlines()[0][2:].decode("utf-8", errors="ignore").strip()
    if not first_line:
        return None
    tokens = first_line.split()
    if not tokens:
        return None
    interp = Path(tokens[0])
    if not interp.is_absolute():
        return None
    return interp


def _discover_host_path_details(
    host_path_env: str | None = None,
    *,
    home_dir: Path | None = None,
) -> tuple[list[Path], list[str], list[Path]]:
    """Return ``(ro_binds, path_entries, masked_shims)`` discovered from host ``$PATH``.

    ``masked_shims`` lists every ``bui``-managed shim file inside the bound host
    ``$PATH`` directories so ``apply_host_path_binds()`` can overlay them with
    ``/dev/null`` (preventing cross-compartment leakage of shim ``--bind`` /
    ``--bind-env`` metadata, #199).
    """
    from bui.core.desktop.shims import is_bui_shim

    raw_path = host_path_env if host_path_env is not None else os.environ.get("PATH", "")
    if home_dir is None:
        try:
            home_dir = Path.home().resolve()
        except RuntimeError:
            home_dir = None
    else:
        home_dir = home_dir.resolve()

    dynamic_subtrees, dynamic_exact = _dynamic_blocked_roots()

    ro_binds: list[Path] = []
    ro_seen: set[Path] = set()
    path_entries: list[str] = []
    path_seen: set[str] = set()
    masked_shims: list[Path] = []
    masked_seen: set[Path] = set()

    def _add_ro_bind(target: Path) -> None:
        if target in ro_seen:
            return
        if _is_system_path(target) or _is_blocked_path(
            target, home_dir, dynamic_subtrees=dynamic_subtrees, dynamic_exact=dynamic_exact
        ):
            return
        # Skip if already covered by an earlier RO bind in this list.
        if any(_is_within(target, existing) for existing in ro_binds):
            return
        ro_seen.add(target)
        ro_binds.append(target)

    for raw_entry in raw_path.split(os.pathsep):
        entry_str = raw_entry.strip()
        if not entry_str:
            continue
        if not os.path.isabs(entry_str):
            continue
        # Canonicalize lexical traversal/redundant slashes in $PATH entries (#317 / M-15).
        norm_entry = os.path.normpath(entry_str)
        if norm_entry.startswith("//"):
            norm_entry = "/" + norm_entry.lstrip("/")
        p = Path(norm_entry)
        try:
            if not p.is_dir():
                continue
            resolved_dir = p.resolve()
        except OSError:
            continue

        if _is_blocked_path(
            p, home_dir, dynamic_subtrees=dynamic_subtrees, dynamic_exact=dynamic_exact
        ) or _is_blocked_path(
            resolved_dir, home_dir, dynamic_subtrees=dynamic_subtrees, dynamic_exact=dynamic_exact
        ):
            continue

        if _is_system_path(p) and _is_system_path(resolved_dir):
            continue

        if _dir_contains_socket(resolved_dir):
            continue

        _add_ro_bind(p)
        if resolved_dir != p:
            _add_ro_bind(resolved_dir)

        if norm_entry not in path_seen:
            path_seen.add(norm_entry)
            path_entries.append(norm_entry)

        # Inspect direct entries for symlinks and venv shebangs so wrapped tools work.
        # Mask bui-managed shims with /dev/null so they never leak other compartments'
        # names, --bind paths, or --bind-env KEY=VALUE specs (#199).
        try:
            with os.scandir(resolved_dir) as it:
                for item in it:
                    item_path = Path(item.path)
                    try:
                        if item.name in ("bui", "bui-launch"):
                            continue
                        if is_bui_shim(item_path):
                            for candidate_dir in (p, resolved_dir):
                                mask_dest = candidate_dir / item.name
                                if mask_dest not in masked_seen:
                                    masked_seen.add(mask_dest)
                                    masked_shims.append(mask_dest)
                            continue
                        if item.is_symlink():
                            target = item_path.resolve()
                            if is_bui_shim(target):
                                for candidate_dir in (p, resolved_dir):
                                    mask_dest = candidate_dir / item.name
                                    if mask_dest not in masked_seen:
                                        masked_seen.add(mask_dest)
                                        masked_shims.append(mask_dest)
                                continue
                            if target.exists():
                                bind_target = _narrow_target_bind(
                                    target,
                                    home_dir,
                                    dynamic_subtrees=dynamic_subtrees,
                                    dynamic_exact=dynamic_exact,
                                )
                                if bind_target is not None:
                                    _add_ro_bind(bind_target)
                        elif item.is_file(follow_symlinks=False):
                            interp = _parse_shebang_interpreter(item_path)
                            if interp is not None:
                                # Block if lexical, parent-resolved, or symlink-resolved interpreter
                                # hits any blocked path (#317 / M-15, #339).
                                lexical_interp = canonical_posix_path(interp, abspath=False)
                                resolved_interp = lexical_interp.resolve()
                                parent_resolved_interp = (
                                    (lexical_interp.parent.resolve() / lexical_interp.name)
                                    if lexical_interp.parent.exists()
                                    else lexical_interp
                                )
                                if any(
                                    _is_blocked_path(
                                        cand,
                                        home_dir,
                                        dynamic_subtrees=dynamic_subtrees,
                                        dynamic_exact=dynamic_exact,
                                    )
                                    for cand in (lexical_interp, parent_resolved_interp, resolved_interp)
                                ):
                                    continue
                                # Preserve lexical interpreter path binding (e.g. symlinked venv/pipx/uv
                                # tool python) and also bind resolved target when distinct (#339).
                                if lexical_interp.exists():
                                    interp_bind = _narrow_target_bind(
                                        lexical_interp,
                                        home_dir,
                                        dynamic_subtrees=dynamic_subtrees,
                                        dynamic_exact=dynamic_exact,
                                    )
                                    if interp_bind is not None:
                                        _add_ro_bind(interp_bind)
                                if resolved_interp != lexical_interp and resolved_interp.exists():
                                    resolved_bind = _narrow_target_bind(
                                        resolved_interp,
                                        home_dir,
                                        dynamic_subtrees=dynamic_subtrees,
                                        dynamic_exact=dynamic_exact,
                                    )
                                    if resolved_bind is not None:
                                        _add_ro_bind(resolved_bind)
                    except OSError:
                        continue
        except OSError:
            continue

    return ro_binds, path_entries, masked_shims


def discover_host_path_binds(
    host_path_env: str | None = None,
    *,
    home_dir: Path | None = None,
) -> tuple[list[Path], list[str]]:
    """Discover safe read-only bind paths and PATH entries from host ``$PATH``.

    Returns:
        ``(ro_binds, path_entries)`` where ``ro_binds`` are directories/files to
        mount read-only and ``path_entries`` are directory strings to add to the
        sandbox ``PATH``.
    """
    ro_binds, path_entries, _masked_shims = _discover_host_path_details(
        host_path_env=host_path_env,
        home_dir=home_dir,
    )
    return ro_binds, path_entries


def apply_host_path_binds(
    config: SandboxConfig,
    *,
    host_path_env: str | None = None,
    home_dir: Path | None = None,
) -> list[str]:
    """Append read-only host ``$PATH`` binds (with ``/dev/null`` masks on ``bui`` shims) and update ``PATH``.

    Must be called *after* read-write binds (such as ``bind_cwd`` and
    compartment mounts) so read-only tool binds layer on top of any overlapping
    read-write mount.

    Returns:
        The list of user-space ``PATH`` directories added to the sandbox.
    """
    ro_binds, path_entries, masked_shims = _discover_host_path_details(
        host_path_env=host_path_env,
        home_dir=home_dir,
    )
    if not ro_binds and not path_entries:
        return []

    existing_ro = [bd.path for bd in config.bound_dirs if bd.readonly and bd.dest is None]
    for bind_path in ro_binds:
        if any(_is_within(bind_path, ro) for ro in existing_ro):
            continue
        config.bound_dirs.append(
            BoundDirectory(
                path=bind_path,
                readonly=True,
                layer_after_overlays=True,
                internal_system=True,
            )
        )
        existing_ro.append(bind_path)

    existing_masks = {
        bd.dest for bd in config.bound_dirs if bd.readonly and bd.path == Path("/dev/null") and bd.dest is not None
    }
    for shim_dest in masked_shims:
        if shim_dest in existing_masks:
            continue
        config.bound_dirs.append(
            BoundDirectory(
                path=Path("/dev/null"),
                dest=shim_dest,
                readonly=True,
                layer_after_overlays=True,
                internal_system=True,
            )
        )
        existing_masks.add(shim_dest)

    if path_entries:
        current_path = config.environment.custom_env_vars.get("PATH") or _DEFAULT_SANDBOX_PATH
        combined: list[str] = []
        for entry in [*path_entries, *current_path.split(os.pathsep)]:
            if entry and entry not in combined:
                combined.append(entry)
        config.environment.custom_env_vars["PATH"] = os.pathsep.join(combined)

    return path_entries
