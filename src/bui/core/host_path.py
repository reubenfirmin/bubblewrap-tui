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

if TYPE_CHECKING:
    from bui.core.model.sandbox_config import SandboxConfig

# Standard system roots already covered by base profile RO binds.
_SYSTEM_ROOTS = (
    Path("/usr"),
    Path("/bin"),
    Path("/sbin"),
    Path("/lib"),
    Path("/lib64"),
)

# System directories that must never be bound via host $PATH.
_BLOCKED_SYSTEM_ROOTS = (
    Path("/etc"),
    Path("/var"),
    Path("/run"),
    Path("/tmp"),
    Path("/proc"),
    Path("/dev"),
    Path("/sys"),
    Path("/root"),
    Path("/boot"),
)

# Relative paths under $HOME that hold secrets/state and must never be bound (including subtrees).
_BLOCKED_HOME_SUBDIRS = (
    Path(".ssh"),
    Path(".gnupg"),
    Path(".aws"),
    Path(".kube"),
    Path(".docker"),
    Path(".config"),
    Path(".password-store"),
    Path(".mozilla"),
    Path(".pki"),
    Path(".claude"),
    Path(".codex"),
    Path(".local/state/bui"),
    Path(".local/share/keyrings"),
    Path(".local/share/gnupg"),
    Path(".local/share/kwalletd"),
    Path(".cargo/credentials.toml"),
    Path(".cargo/credentials"),
    Path(".npmrc"),
    Path(".netrc"),
    Path(".git-credentials"),
    Path(".vault-token"),
)

# Exact relative directories under $HOME that hold mixed state and must never be bound as a whole,
# though narrow tool subdirectories (e.g. ~/.local/share/uv/tools/<app>, ~/.gemini/<tool>/bin)
# remain eligible via narrow resolution.
_BLOCKED_HOME_EXACT = (
    Path(".local"),
    Path(".local/share"),
    Path(".local/state"),
    Path(".gemini"),
    Path(".cargo"),
)

_DEFAULT_SANDBOX_PATH = "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin"


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _is_system_path(path: Path) -> bool:
    return any(_is_within(path, root) for root in _SYSTEM_ROOTS)


def _is_blocked_path(path: Path, home_dir: Path | None) -> bool:
    if path == Path("/"):
        return True
    if home_dir is not None and _is_within(path, home_dir):
        if path == home_dir:
            return True
        if any(path == home_dir / sub for sub in _BLOCKED_HOME_EXACT):
            return True
        return any(_is_within(path, home_dir / sub) for sub in _BLOCKED_HOME_SUBDIRS)
    return any(_is_within(path, root) for root in _BLOCKED_SYSTEM_ROOTS)


def _dir_contains_socket(directory: Path) -> bool:
    try:
        with os.scandir(directory) as it:
            for entry in it:
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISSOCK(st.st_mode):
                    return True
    except OSError:
        return True
    return False


def _narrow_target_bind(resolved: Path, home_dir: Path | None) -> Path | None:
    """Choose the narrowest safe read-only bind path for a resolved symlink/shebang target."""
    if _is_system_path(resolved) or _is_blocked_path(resolved, home_dir):
        return None

    # Nix binaries dynamically link against sibling /nix/store paths.
    if _is_within(resolved, Path("/nix/store")):
        return Path("/nix/store")

    # Node/npm packages: bind the enclosing node_modules directory (read-only).
    parts = resolved.parts
    if "node_modules" in parts:
        idx = parts.index("node_modules")
        nm_dir = Path(*parts[: idx + 1])
        if not _is_blocked_path(nm_dir, home_dir) and nm_dir.is_dir():
            return nm_dir

    # Python virtualenvs (uv tools, pipx, venv): bind only that single venv root.
    if len(resolved.parents) >= 2:
        venv_root = resolved.parent.parent
        if (venv_root / "pyvenv.cfg").is_file() and not _is_blocked_path(venv_root, home_dir):
            return venv_root

    # Fallback: bind ONLY the single resolved file, never its parent directory.
    if resolved.is_file():
        return resolved
    return None


def _parse_shebang_interpreter(file_path: Path) -> Path | None:
    """Return absolute interpreter path if ``file_path`` has a non-env shebang."""
    try:
        with file_path.open("rb") as f:
            head = f.read(256)
    except OSError:
        return None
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
    raw_path = host_path_env if host_path_env is not None else os.environ.get("PATH", "")
    if home_dir is None:
        try:
            home_dir = Path.home().resolve()
        except RuntimeError:
            home_dir = None
    else:
        home_dir = home_dir.resolve()

    ro_binds: list[Path] = []
    ro_seen: set[Path] = set()
    path_entries: list[str] = []
    path_seen: set[str] = set()

    def _add_ro_bind(target: Path) -> None:
        if target in ro_seen:
            return
        if _is_system_path(target) or _is_blocked_path(target, home_dir):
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
        p = Path(entry_str)
        if not p.is_absolute():
            continue
        try:
            if not p.is_dir():
                continue
            resolved_dir = p.resolve()
        except OSError:
            continue

        if _is_blocked_path(p, home_dir) or _is_blocked_path(resolved_dir, home_dir):
            continue

        if _is_system_path(p) and _is_system_path(resolved_dir):
            continue

        if _dir_contains_socket(resolved_dir):
            continue

        _add_ro_bind(p)
        if resolved_dir != p:
            _add_ro_bind(resolved_dir)

        if entry_str not in path_seen:
            path_seen.add(entry_str)
            path_entries.append(entry_str)

        # Inspect direct entries for symlinks and venv shebangs so wrapped tools work.
        try:
            with os.scandir(resolved_dir) as it:
                for item in it:
                    item_path = Path(item.path)
                    try:
                        if item.is_symlink():
                            target = item_path.resolve()
                            if target.exists():
                                bind_target = _narrow_target_bind(target, home_dir)
                                if bind_target is not None:
                                    _add_ro_bind(bind_target)
                        elif item.is_file(follow_symlinks=False):
                            interp = _parse_shebang_interpreter(item_path)
                            if interp is not None and interp.exists():
                                bind_target = _narrow_target_bind(interp, home_dir)
                                if bind_target is not None:
                                    _add_ro_bind(bind_target)
                    except OSError:
                        continue
        except OSError:
            continue

    return ro_binds, path_entries


def apply_host_path_binds(
    config: SandboxConfig,
    *,
    host_path_env: str | None = None,
    home_dir: Path | None = None,
) -> list[str]:
    """Append read-only host ``$PATH`` binds to ``config`` and update sandbox ``PATH``.

    Must be called *after* read-write binds (such as ``bind_cwd`` and
    compartment mounts) so read-only tool binds layer on top of any overlapping
    read-write mount.

    Returns:
        The list of user-space ``PATH`` directories added to the sandbox.
    """
    ro_binds, path_entries = discover_host_path_binds(
        host_path_env=host_path_env,
        home_dir=home_dir,
    )
    if not ro_binds and not path_entries:
        return []

    existing_ro = [bd.path for bd in config.bound_dirs if bd.readonly]
    for bind_path in ro_binds:
        if any(_is_within(bind_path, ro) for ro in existing_ro):
            continue
        config.bound_dirs.append(
            BoundDirectory(path=bind_path, readonly=True, layer_after_overlays=True)
        )
        existing_ro.append(bind_path)

    if path_entries:
        current_path = config.environment.custom_env_vars.get("PATH") or _DEFAULT_SANDBOX_PATH
        combined: list[str] = []
        for entry in [*path_entries, *current_path.split(os.pathsep)]:
            if entry and entry not in combined:
                combined.append(entry)
        config.environment.custom_env_vars["PATH"] = os.pathsep.join(combined)

    return path_entries
