"""Read-only protection for ``.git/config`` and ``.git/hooks`` on RW workspace mounts.

When a git repository is mounted read-write into a sandbox, a compromised or
misbehaving tool can otherwise plant ``core.fsmonitor`` / ``core.sshCommand`` /
``core.pager`` in ``.git/config`` or drop executable scripts into ``.git/hooks/``,
which execute unsandboxed on the host the next time the user runs ``git``.

Overlaying ``--ro-bind`` on those paths uses bubblewrap's native mount layering
and Linux VFS immutability (``EROFS`` on writes, ``EBUSY`` on ``rename`` /
``unlink`` of active mountpoints) while preserving normal ``git status``,
``git diff``, ``git add``, and ``git commit`` inside the sandbox.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from bui.core.model.bound_directory import BoundDirectory

if TYPE_CHECKING:
    from bui.core.model.sandbox_config import SandboxConfig

_MAX_SUBMODULE_DEPTH = 3


def _collect_git_protected_paths(repo_root: Path) -> list[Path]:
    """Return existing git config/hook paths inside ``repo_root`` to protect RO."""
    git_entry = repo_root / ".git"
    try:
        if not git_entry.exists():
            return []
    except OSError:
        return []

    # Git worktree / submodule pointer file: `gitdir: ...`
    if git_entry.is_file():
        return [git_entry]

    if not git_entry.is_dir():
        return []

    protected: list[Path] = []
    for name in ("config", "hooks"):
        candidate = git_entry / name
        if candidate.exists():
            protected.append(candidate)

    # Also protect submodule configs/hooks under .git/modules/ (bounded depth).
    modules_dir = git_entry / "modules"
    if modules_dir.is_dir():
        stack: list[tuple[Path, int]] = [(modules_dir, 0)]
        while stack:
            current, depth = stack.pop()
            if depth > _MAX_SUBMODULE_DEPTH:
                continue
            try:
                children = list(current.iterdir())
            except OSError:
                continue
            for child in children:
                if child.name in ("config", "hooks"):
                    protected.append(child)
                elif child.is_dir() and not child.is_symlink() and depth < _MAX_SUBMODULE_DEPTH:
                    stack.append((child, depth + 1))

    return protected


def apply_git_protection(config: SandboxConfig) -> list[Path]:
    """Append read-only binds for ``.git/config`` and ``.git/hooks`` on all RW mounts.

    Must be called *after* read-write binds (such as ``bind_cwd`` and
    compartment mounts) so bubblewrap layers the read-only mounts on top.

    Returns:
        List of paths newly protected read-only.
    """
    existing_ro = {bd.path for bd in config.bound_dirs if bd.readonly}
    rw_dirs = [bd.path for bd in config.bound_dirs if not bd.readonly and not bd.device]

    added: list[Path] = []
    for rw_path in rw_dirs:
        try:
            if not rw_path.is_dir():
                continue
        except OSError:
            continue

        for target in _collect_git_protected_paths(rw_path):
            if target in existing_ro:
                continue
            config.bound_dirs.append(BoundDirectory(path=target, readonly=True))
            existing_ro.add(target)
            added.append(target)

    return added
