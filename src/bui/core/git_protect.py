"""Read-only protection for ``.git`` configs and hooks on RW workspace mounts.

When a git repository is mounted read-write into a sandbox, a compromised or
misbehaving tool can otherwise plant ``core.fsmonitor`` / ``core.sshCommand`` /
``core.pager`` in ``.git/config`` (or ``.git/config.worktree``) or drop
executable scripts into ``.git/hooks/``, which execute unsandboxed on the host
the next time the user (or a shell prompt/IDE) runs ``git``.

Security invariants enforced here:
1. **Anchor ``.git`` as a mountpoint** (``--bind repo/.git repo/.git``) BEFORE
   overlaying read-only children. In Linux VFS, ``vfs_rename()`` only returns
   ``EBUSY`` when renaming a mountpoint itself—not an ancestor of a mountpoint.
   Anchoring ``.git`` prevents ``rename(".git", ".git.orig")`` + forging a fresh
   writable ``.git/`` directory while still allowing normal ``git status``,
   ``git diff``, ``git add``, and ``git commit``.
2. **Protect missing ``.git/hooks``**: if ``.git/hooks`` does not exist yet,
   overlay an empty read-only tmpfs (``--tmpfs ... --remount-ro ...``) so the
   sandbox cannot create hooks.
3. **Protect worktree configs & submodules**: cover ``.git/config.worktree``,
   ``.git/worktrees/*/{config.worktree,gitdir}``, and ``.git/modules/*``.
4. **Scan nested repositories** within bounded depth (without following
   symlinks) and emit all protection binds with ``layer_after_overlays=True`` so
   overlays cannot shadow them.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from bui.core.model.bound_directory import BoundDirectory

if TYPE_CHECKING:
    from bui.core.model.sandbox_config import SandboxConfig

_MAX_SUBMODULE_DEPTH = 3
_MAX_REPO_SCAN_DEPTH = 3
_SKIP_SCAN_DIRS = frozenset({
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "target",
    "dist",
    "build",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
})


def _enables_worktree_config(config_file: Path) -> bool:
    """Return True if a ``.git/config`` enables ``extensions.worktreeConfig``."""
    try:
        text = config_file.read_text(encoding="utf-8", errors="replace").lower()
    except OSError:
        return True  # Fail closed if unreadable
    return "worktreeconfig" in text


def _protect_git_dir(git_dir: Path, binds: list[BoundDirectory]) -> list[Path]:
    """Append mountpoint anchor + RO child binds for a single real ``.git`` directory."""
    added_targets: list[Path] = []
    if git_dir.is_symlink() or not git_dir.is_dir():
        return added_targets

    # Anchor the git dir itself as an RW mountpoint so rename()/rmdir() fails with EBUSY.
    binds.append(BoundDirectory(path=git_dir, readonly=False, layer_after_overlays=True))

    # Protect config (if regular file / non-symlink)
    cfg_path = git_dir / "config"
    has_wt_config = False
    if not cfg_path.is_symlink() and cfg_path.exists():
        binds.append(BoundDirectory(path=cfg_path, readonly=True, layer_after_overlays=True))
        added_targets.append(cfg_path)
        has_wt_config = _enables_worktree_config(cfg_path)

    # Protect hooks (RO bind if present, or empty RO tmpfs if absent so sandbox cannot create hooks).
    # Note: when absent, bwrap creates an empty mountpoint dir on the underlying RW .git dir,
    # which is benign for git and required by Linux VFS to anchor the read-only tmpfs overlay.
    hooks_path = git_dir / "hooks"
    if not hooks_path.is_symlink():
        if hooks_path.exists():
            binds.append(BoundDirectory(path=hooks_path, readonly=True, layer_after_overlays=True))
        else:
            binds.append(
                BoundDirectory(
                    path=hooks_path,
                    readonly=True,
                    layer_after_overlays=True,
                    empty_tmpfs=True,
                )
            )
        added_targets.append(hooks_path)

    # Protect config.worktree (always if present; bind /dev/null RO if worktreeConfig enabled)
    wt_cfg = git_dir / "config.worktree"
    if not wt_cfg.is_symlink():
        if wt_cfg.exists():
            binds.append(BoundDirectory(path=wt_cfg, readonly=True, layer_after_overlays=True))
            added_targets.append(wt_cfg)
        elif has_wt_config:
            binds.append(
                BoundDirectory(
                    path=Path("/dev/null"),
                    dest=wt_cfg,
                    readonly=True,
                    layer_after_overlays=True,
                )
            )
            added_targets.append(wt_cfg)

    # Protect .git/worktrees/<name>/{config.worktree,gitdir}
    worktrees_dir = git_dir / "worktrees"
    if not worktrees_dir.is_symlink() and worktrees_dir.is_dir():
        binds.append(BoundDirectory(path=worktrees_dir, readonly=False, layer_after_overlays=True))
        try:
            wt_children = sorted(worktrees_dir.iterdir())
        except OSError:
            wt_children = []
        for wt in wt_children:
            if wt.is_symlink() or not wt.is_dir():
                continue
            binds.append(BoundDirectory(path=wt, readonly=False, layer_after_overlays=True))
            for fname in ("gitdir", "config.worktree"):
                target = wt / fname
                if not target.is_symlink() and target.exists():
                    binds.append(BoundDirectory(path=target, readonly=True, layer_after_overlays=True))
                    added_targets.append(target)
                elif fname == "config.worktree" and has_wt_config and not target.is_symlink():
                    binds.append(
                        BoundDirectory(
                            path=Path("/dev/null"),
                            dest=target,
                            readonly=True,
                            layer_after_overlays=True,
                        )
                    )
                    added_targets.append(target)

    # Protect submodule git dirs under .git/modules/ (bounded depth, no symlink following).
    modules_dir = git_dir / "modules"
    if not modules_dir.is_symlink() and modules_dir.is_dir():
        binds.append(BoundDirectory(path=modules_dir, readonly=False, layer_after_overlays=True))
        stack: list[tuple[Path, int]] = [(modules_dir, 0)]
        while stack:
            current, depth = stack.pop()
            if depth > _MAX_SUBMODULE_DEPTH:
                continue
            try:
                children = sorted(current.iterdir())
            except OSError:
                continue
            child_names = {c.name for c in children}
            if "config" in child_names or "hooks" in child_names or "HEAD" in child_names:
                # Anchor submodule git dir and protect its config/hooks/config.worktree
                binds.append(BoundDirectory(path=current, readonly=False, layer_after_overlays=True))
                sub_cfg = current / "config"
                sub_wt_enabled = False
                if not sub_cfg.is_symlink() and sub_cfg.exists():
                    binds.append(BoundDirectory(path=sub_cfg, readonly=True, layer_after_overlays=True))
                    added_targets.append(sub_cfg)
                    sub_wt_enabled = _enables_worktree_config(sub_cfg)
                sub_hooks = current / "hooks"
                if not sub_hooks.is_symlink():
                    if sub_hooks.exists():
                        binds.append(BoundDirectory(path=sub_hooks, readonly=True, layer_after_overlays=True))
                    else:
                        binds.append(
                            BoundDirectory(
                                path=sub_hooks,
                                readonly=True,
                                layer_after_overlays=True,
                                empty_tmpfs=True,
                            )
                        )
                    added_targets.append(sub_hooks)
                sub_wt_cfg = current / "config.worktree"
                if not sub_wt_cfg.is_symlink():
                    if sub_wt_cfg.exists():
                        binds.append(BoundDirectory(path=sub_wt_cfg, readonly=True, layer_after_overlays=True))
                        added_targets.append(sub_wt_cfg)
                    elif sub_wt_enabled:
                        binds.append(
                            BoundDirectory(
                                path=Path("/dev/null"),
                                dest=sub_wt_cfg,
                                readonly=True,
                                layer_after_overlays=True,
                            )
                        )
                        added_targets.append(sub_wt_cfg)
            if depth < _MAX_SUBMODULE_DEPTH:
                for child in children:
                    if child.name in ("hooks", "objects", "refs", "logs", "info", "worktrees"):
                        continue
                    if not child.is_symlink() and child.is_dir():
                        stack.append((child, depth + 1))

    return added_targets


def _find_git_entries(root_dir: Path, *, max_depth: int = _MAX_REPO_SCAN_DEPTH) -> list[Path]:
    """Find top-level and nested ``.git`` files/directories within ``root_dir``."""
    found: list[Path] = []
    stack: list[tuple[Path, int]] = [(root_dir, 0)]
    while stack:
        current, depth = stack.pop()
        git_entry = current / ".git"
        try:
            if not git_entry.is_symlink() and git_entry.exists():
                found.append(git_entry)
        except OSError:
            pass
        if depth >= max_depth:
            continue
        try:
            children = sorted(current.iterdir())
        except OSError:
            continue
        for child in children:
            if child.name in _SKIP_SCAN_DIRS:
                continue
            try:
                if not child.is_symlink() and child.is_dir():
                    stack.append((child, depth + 1))
            except OSError:
                continue
    return found


def _collect_git_protected_binds(repo_root: Path) -> tuple[list[BoundDirectory], list[Path]]:
    """Return ``(binds_to_add, protected_ro_targets)`` for repos inside ``repo_root``."""
    binds: list[BoundDirectory] = []
    protected_targets: list[Path] = []

    for git_entry in _find_git_entries(repo_root):
        if git_entry.is_symlink():
            continue
        if git_entry.is_file():
            # Git worktree / submodule pointer file: `gitdir: ...`
            binds.append(BoundDirectory(path=git_entry, readonly=True, layer_after_overlays=True))
            protected_targets.append(git_entry)
        elif git_entry.is_dir():
            protected_targets.extend(_protect_git_dir(git_entry, binds))

    return binds, protected_targets


def _collect_git_protected_paths(repo_root: Path) -> list[Path]:
    """Return existing/protected git config/hook paths inside ``repo_root``."""
    _binds, targets = _collect_git_protected_binds(repo_root)
    return targets


def apply_git_protection(config: SandboxConfig) -> list[Path]:
    """Append mountpoint anchors and RO binds for git configs/hooks on all RW mounts.

    Must be called *after* read-write binds (such as ``bind_cwd`` and
    compartment mounts). All generated binds are marked ``layer_after_overlays=True``
    so bubblewrap layers them strictly after overlays as well.

    Returns:
        List of target paths newly protected read-only.
    """
    existing_keys = {
        (bd.dest or bd.path, bd.readonly, bd.empty_tmpfs) for bd in config.bound_dirs
    }
    rw_dirs = [bd.path for bd in config.bound_dirs if not bd.readonly and not bd.device]

    added: list[Path] = []
    seen_targets: set[Path] = set()
    for rw_path in rw_dirs:
        try:
            if rw_path.is_symlink() or not rw_path.is_dir():
                continue
        except OSError:
            continue

        binds, targets = _collect_git_protected_binds(rw_path)
        for bd in binds:
            key = (bd.dest or bd.path, bd.readonly, bd.empty_tmpfs)
            if key in existing_keys:
                continue
            config.bound_dirs.append(bd)
            existing_keys.add(key)

        for target in targets:
            if target not in seen_targets:
                seen_targets.add(target)
                added.append(target)

    return added
