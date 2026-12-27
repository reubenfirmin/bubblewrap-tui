"""Read-only protection for ``.git`` directories, configs, and hooks on RW mounts.

When a git repository is mounted read-write into a sandbox, a compromised or
misbehaving tool can otherwise plant ``.git/commondir``, ``core.fsmonitor`` /
``core.sshCommand`` / ``core.pager`` in ``.git/config`` (or ``config.worktree``
/ ``[include]`` targets), or executable scripts in ``.git/hooks/``, which run
unsandboxed on the host the next time the user (or a shell prompt/IDE) runs
``git``.

Security invariants enforced here:
1. **Mount ``.git`` itself read-only** (``--ro-bind repo/.git repo/.git``) with
   ``layer_after_overlays=True``. Making ``.git`` a read-only mountpoint closes
   ``.git/commondir``, ``config``, ``hooks``, ``config.worktree``, ``modules``,
   ``worktrees``, and ``info/attributes`` in one step without creating mountpoint
   stubs on the host repo, while still allowing read-only git commands
   (``git status``, ``git diff``, ``git log``, ``git rev-parse``) and ``gh``
   API/issue/project commands.
2. **Anchor every intermediate ancestor directory** between an RW bind root and
   any nested ``.git`` / protected config file. In Linux VFS, ``vfs_rename()``
   only returns ``EBUSY`` when renaming a mountpoint itself—not an ancestor of a
   mountpoint—so every directory along the chain must be anchored top-down.
3. **Protect ``[include]`` / ``[includeIf]`` and ``gitdir:`` / ``commondir``
   targets inside RW mounts**: existing in-workspace included configs are bound
   read-only (with ancestor anchors); missing in-workspace included configs and
   symlinked ``.git`` entries fail closed by raising ``GitProtectionError``.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from bui.core.model.bound_directory import BoundDirectory

if TYPE_CHECKING:
    from bui.core.model.sandbox_config import SandboxConfig

_MAX_SCAN_DIRS = 200_000
_MAX_SUBMODULE_DIRS = 5_000
_MAX_INCLUDE_DEPTH = 5

_SECTION_RE = re.compile(r"^\s*\[\s*([A-Za-z0-9-]+)(?:\s+\"([^\"]*)\")?\s*\]")
_KEYVAL_RE = re.compile(r"^\s*([A-Za-z0-9-]+)\s*=\s*(.*)$")
_SUSPICIOUS_GIT_KEYS = ("fsmonitor", "sshcommand", "hookspath", "pager", "core.editor", "credential.helper")


class GitProtectionError(Exception):
    """Raised when ``.git`` protection encounters an unsafe layout it must fail closed on."""


@dataclass(frozen=True)
class GitProtectionSnapshot:
    """Pre-launch snapshot of RW roots and known ``.git`` entries for post-exit quarantine."""

    rw_roots: tuple[Path, ...]
    known_git_entries: frozenset[Path]

    def to_dict(self) -> dict[str, list[str]]:
        return {
            "rw_roots": [str(p) for p in self.rw_roots],
            "known_git_entries": sorted(str(p) for p in self.known_git_entries),
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> GitProtectionSnapshot:
        raw_roots = data.get("rw_roots")
        raw_known = data.get("known_git_entries")
        roots = tuple(Path(str(p)) for p in raw_roots) if isinstance(raw_roots, list) else ()
        known = frozenset(Path(str(p)) for p in raw_known) if isinstance(raw_known, list) else frozenset()
        return cls(rw_roots=roots, known_git_entries=known)


def write_git_snapshot_file(snapshot: GitProtectionSnapshot) -> Path:
    """Persist ``snapshot`` to a private ``0o600`` temporary JSON file for detached exit quarantine."""
    fd, raw_path = tempfile.mkstemp(prefix="bui-git-snap-", suffix=".json")
    path = Path(raw_path)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(snapshot.to_dict(), fh)
    except Exception:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return path


def load_git_snapshot_file(path: Path) -> GitProtectionSnapshot:
    """Load a ``GitProtectionSnapshot`` serialized by ``write_git_snapshot_file()``."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Invalid git snapshot payload in {path}")
    return GitProtectionSnapshot.from_dict(data)


def _normalize_lexical(path: Path) -> Path:
    """Normalize ``.`` and ``..`` components lexically without resolving symlinks."""
    return Path(os.path.normpath(str(path)))


def _dest_for(host_target: Path, host_root: Path, sandbox_root: Path) -> Path | None:
    """Return sandbox destination path, or ``None`` when identical to ``host_target``."""
    if sandbox_root == host_root:
        return None
    return sandbox_root / host_target.relative_to(host_root)


def _find_rw_mounts_for(
    target: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
) -> list[tuple[Path, Path, Path, Path]]:
    """Return deepest matching ``(host_root, sandbox_root, resolved_root, canonical_host_target)``
    for each distinct sandbox destination containing ``target``.

    Returning one entry per unique sandbox destination ensures that if the same
    host directory is bind-mounted at multiple destinations (e.g. both directly
    and through a symlinked RW bind root), every writable view is protected.
    """
    norm_target = _normalize_lexical(target)
    best_by_dest: dict[Path, tuple[int, Path, Path, Path, Path]] = {}

    for host_root, sandbox_root, resolved_root in rw_mounts:
        norm_root = _normalize_lexical(host_root)
        rel: Path | None = None
        if norm_target == norm_root or norm_root in norm_target.parents:
            rel = norm_target.relative_to(norm_root)
        else:
            # Also check resolved parent when host_root/target traverses a host symlink
            try:
                resolved_parent = norm_target.parent.resolve()
                resolved_candidate = resolved_parent / norm_target.name
                if resolved_candidate == resolved_root or resolved_root in resolved_candidate.parents:
                    rel = resolved_candidate.relative_to(resolved_root)
            except OSError:
                pass
        if rel is None:
            continue

        canonical_host = norm_root if rel == Path(".") else (norm_root / rel)
        sandbox_dest = sandbox_root if rel == Path(".") else (sandbox_root / rel)
        depth = len(norm_root.parts)
        prev = best_by_dest.get(sandbox_dest)
        if prev is None or depth > prev[0]:
            best_by_dest[sandbox_dest] = (depth, host_root, sandbox_root, resolved_root, canonical_host)

    return [
        (host_root, sandbox_root, resolved_root, canonical_host)
        for _depth, host_root, sandbox_root, resolved_root, canonical_host in best_by_dest.values()
    ]


def _ensure_no_symlink_components(host_root: Path, host_target: Path) -> None:
    """Raise ``GitProtectionError`` if ``host_target`` or any component under ``host_root`` is a symlink."""
    norm_root = _normalize_lexical(host_root)
    norm_target = _normalize_lexical(host_target)
    try:
        rel = norm_target.relative_to(norm_root)
    except ValueError:
        # Map via resolved root if host_root had an external symlink prefix
        resolved_root = norm_root.resolve()
        resolved_parent = norm_target.parent.resolve()
        rel = (resolved_parent / norm_target.name).relative_to(resolved_root)

    cur = norm_root
    for part in rel.parts:
        cur = cur / part
        try:
            if cur.is_symlink():
                raise GitProtectionError(
                    f"Refusing to mount symlinked path along protected git target: {cur}"
                )
        except OSError as e:
            raise GitProtectionError(f"Cannot inspect git path {cur}: {e}") from e


def _anchor_ancestors(
    host_root: Path,
    sandbox_root: Path,
    host_target: Path,
    binds: list[BoundDirectory],
) -> None:
    """Emit RW mountpoint anchors top-down for every directory strictly between ``host_root`` and ``host_target``."""
    norm_root = _normalize_lexical(host_root)
    norm_target = _normalize_lexical(host_target)
    try:
        rel = norm_target.relative_to(norm_root)
    except ValueError:
        return

    cur = host_root
    for part in rel.parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise GitProtectionError(
                f"Refusing to anchor symlinked ancestor directory: {cur}"
            )
        binds.append(
            BoundDirectory(
                path=cur,
                dest=_dest_for(cur, host_root, sandbox_root),
                readonly=False,
                layer_after_overlays=True,
            )
        )


def _strip_git_config_value(raw: str) -> str:
    """Parse a git-config scalar value, handling quotes and unquoted inline comments."""
    s = raw.strip()
    if not s:
        return ""
    out: list[str] = []
    in_quotes = False
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            nxt = s[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "t":
                out.append("\t")
            else:
                out.append(nxt)
            i += 2
            continue
        if ch == '"':
            in_quotes = not in_quotes
            i += 1
            continue
        if not in_quotes and ch in ("#", ";"):
            break
        out.append(ch)
        i += 1
    return "".join(out).strip()


def _parse_git_config_includes(config_file: Path) -> list[Path]:
    """Return resolved target paths for all ``[include]`` and ``[includeIf]`` directives."""
    try:
        text = config_file.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        raise GitProtectionError(f"Unable to read git config {config_file}: {e}") from e

    includes: list[Path] = []
    in_include_section = False

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue

        sec_match = _SECTION_RE.match(stripped)
        if sec_match:
            section_name = sec_match.group(1).lower()
            in_include_section = section_name in ("include", "includeif")
            continue

        if not in_include_section:
            continue

        kv_match = _KEYVAL_RE.match(stripped)
        if not kv_match:
            continue
        key = kv_match.group(1).lower()
        if key != "path":
            continue
        val = _strip_git_config_value(kv_match.group(2))
        if not val:
            continue

        if val == "~" or val.startswith("~/"):
            try:
                home = Path.home()
            except RuntimeError as e:
                raise GitProtectionError(
                    f"Cannot expand '~' in git config include {val!r} ({config_file}): {e}"
                ) from e
            target = home if val == "~" else home / val[2:]
        else:
            p = Path(val)
            target = p if p.is_absolute() else (config_file.parent / p)
        includes.append(_normalize_lexical(target))

    return includes


def _is_under_any(path: Path, roots: set[Path]) -> bool:
    norm = _normalize_lexical(path)
    return any(norm == r or r in norm.parents for r in roots)


def _validate_git_dir_symlinks(git_dir: Path) -> None:
    """Fail closed if sensitive entries inside ``git_dir`` are symlinks."""
    sensitive_direct = (
        "config",
        "hooks",
        "config.worktree",
        "commondir",
        "info",
        "worktrees",
        "modules",
    )
    for name in sensitive_direct:
        candidate = git_dir / name
        if candidate.is_symlink():
            raise GitProtectionError(
                f"Refusing to mount repository with symlinked git control entry: {candidate}"
            )

    for info_name in ("attributes", "exclude"):
        info_target = git_dir / "info" / info_name
        if info_target.is_symlink():
            raise GitProtectionError(
                f"Refusing to mount repository with symlinked git info file: {info_target}"
            )

    worktrees_dir = git_dir / "worktrees"
    if worktrees_dir.is_dir():
        try:
            wt_children = sorted(worktrees_dir.iterdir())
        except OSError as e:
            raise GitProtectionError(f"Unable to inspect {worktrees_dir}: {e}") from e
        for wt in wt_children:
            if wt.is_symlink():
                raise GitProtectionError(f"Refusing symlinked git worktree entry: {wt}")
            if not wt.is_dir():
                continue
            for fname in ("gitdir", "config.worktree", "commondir"):
                target = wt / fname
                if target.is_symlink():
                    raise GitProtectionError(f"Refusing symlinked git worktree file: {target}")

    modules_dir = git_dir / "modules"
    if modules_dir.is_dir():
        stack: list[Path] = [modules_dir]
        visited_mods = 0
        while stack:
            current = stack.pop()
            visited_mods += 1
            if visited_mods > _MAX_SUBMODULE_DIRS:
                raise GitProtectionError(
                    f"Git submodule inspection of {modules_dir} exceeded {_MAX_SUBMODULE_DIRS} directories."
                )
            try:
                with os.scandir(current) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError as e:
                raise GitProtectionError(f"Unable to inspect {current}: {e}") from e
            for entry in entries:
                child = current / entry.name
                if entry.name in ("config", "hooks", "config.worktree", "commondir"):
                    if entry.is_symlink():
                        raise GitProtectionError(f"Refusing symlinked submodule git entry: {child}")
                elif entry.name not in ("objects", "refs", "logs", "info", "worktrees"):
                    if entry.is_symlink():
                        raise GitProtectionError(f"Refusing symlinked submodule directory: {child}")
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(child)


def _collect_config_files_in_git_dir(git_dir: Path) -> list[Path]:
    """Return existing git config files inside ``git_dir`` (including worktrees and submodules)."""
    configs: list[Path] = []
    for fname in ("config", "config.worktree"):
        candidate = git_dir / fname
        if candidate.is_file():
            configs.append(candidate)

    worktrees_dir = git_dir / "worktrees"
    if worktrees_dir.is_dir():
        try:
            for wt in sorted(worktrees_dir.iterdir()):
                if wt.is_dir():
                    wt_cfg = wt / "config.worktree"
                    if wt_cfg.is_file():
                        configs.append(wt_cfg)
        except OSError as e:
            raise GitProtectionError(f"Unable to inspect {worktrees_dir}: {e}") from e

    modules_dir = git_dir / "modules"
    if modules_dir.is_dir():
        stack: list[Path] = [modules_dir]
        visited_mods = 0
        while stack:
            current = stack.pop()
            visited_mods += 1
            if visited_mods > _MAX_SUBMODULE_DIRS:
                raise GitProtectionError(
                    f"Git submodule config scan of {modules_dir} exceeded {_MAX_SUBMODULE_DIRS} directories."
                )
            for fname in ("config", "config.worktree"):
                candidate = current / fname
                if candidate.is_file():
                    configs.append(candidate)
            try:
                with os.scandir(current) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError as e:
                raise GitProtectionError(f"Unable to inspect {current}: {e}") from e
            for entry in entries:
                if entry.name in ("hooks", "objects", "refs", "logs", "info", "worktrees"):
                    continue
                if not entry.is_symlink() and entry.is_dir(follow_symlinks=False):
                    stack.append(current / entry.name)

    return configs


def _protect_config_includes(
    config_file: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    binds: list[BoundDirectory],
    added_targets: list[Path],
    visited_configs: set[Path],
    *,
    depth: int = 0,
) -> None:
    """Protect ``[include]`` / ``[includeIf]`` targets that fall inside any RW mount."""
    norm_cfg = _normalize_lexical(config_file)
    if norm_cfg in visited_configs or depth > _MAX_INCLUDE_DEPTH:
        return
    visited_configs.add(norm_cfg)

    for inc_path in _parse_git_config_includes(config_file):
        matches = _find_rw_mounts_for(inc_path, rw_mounts)
        if not matches:
            # Included file is outside all RW mounts (not writable inside sandbox)
            continue

        for host_root, sandbox_root, _resolved_root, canonical_inc in matches:
            _ensure_no_symlink_components(host_root, canonical_inc)

            if not canonical_inc.exists():
                raise GitProtectionError(
                    f"Git config {config_file} includes non-existent in-workspace file {canonical_inc}. "
                    "Refusing RW mount because sandboxed code could create this file and inject host git config."
                )
            if not canonical_inc.is_file():
                raise GitProtectionError(
                    f"Git config {config_file} includes non-regular in-workspace path {canonical_inc}."
                )

            sandbox_target = _dest_for(canonical_inc, host_root, sandbox_root) or canonical_inc
            if not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
                _anchor_ancestors(host_root, sandbox_root, canonical_inc, binds)
                binds.append(
                    BoundDirectory(
                        path=canonical_inc,
                        dest=_dest_for(canonical_inc, host_root, sandbox_root),
                        readonly=True,
                        layer_after_overlays=True,
                    )
                )
                added_targets.append(canonical_inc)

        _protect_config_includes(
            matches[0][3],
            rw_mounts,
            protected_ro_sandbox_dirs,
            binds,
            added_targets,
            visited_configs,
            depth=depth + 1,
        )


def _protect_git_dir(
    git_dir: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    inspected_git_dirs: set[Path],
    binds: list[BoundDirectory],
    added_targets: list[Path],
    visited_configs: set[Path],
) -> None:
    """Mount ``git_dir`` read-only on every matching RW view, anchor ancestors, validate symlinks, and guard includes/commondir."""
    if git_dir.is_symlink():
        raise GitProtectionError(f"Refusing to mount symlinked .git directory: {git_dir}")
    if not git_dir.is_dir():
        return

    norm_git_dir = _normalize_lexical(git_dir)
    if norm_git_dir in inspected_git_dirs:
        return
    inspected_git_dirs.add(norm_git_dir)

    for host_root, sandbox_root, _resolved_root, canonical_git in _find_rw_mounts_for(norm_git_dir, rw_mounts):
        _ensure_no_symlink_components(host_root, canonical_git)
        sandbox_target = _dest_for(canonical_git, host_root, sandbox_root) or canonical_git
        if not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
            _anchor_ancestors(host_root, sandbox_root, canonical_git, binds)
            binds.append(
                BoundDirectory(
                    path=canonical_git,
                    dest=_dest_for(canonical_git, host_root, sandbox_root),
                    readonly=True,
                    layer_after_overlays=True,
                )
            )
            added_targets.append(canonical_git)
        protected_ro_sandbox_dirs.add(_normalize_lexical(sandbox_target))

    _validate_git_dir_symlinks(norm_git_dir)

    # Follow existing commondir if it redirects to another directory inside an RW mount
    commondir_file = norm_git_dir / "commondir"
    if commondir_file.is_file():
        try:
            raw_common = commondir_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError as e:
            raise GitProtectionError(f"Unable to read {commondir_file}: {e}") from e
        if raw_common:
            common_p = Path(raw_common)
            common_target = _normalize_lexical(
                common_p if common_p.is_absolute() else (norm_git_dir / common_p)
            )
            common_matches = _find_rw_mounts_for(common_target, rw_mounts)
            if common_matches:
                canonical_common = common_matches[0][3]
                if not canonical_common.is_dir():
                    raise GitProtectionError(
                        f"Git commondir {commondir_file} points to missing/invalid in-workspace path {canonical_common}."
                    )
                _protect_git_dir(
                    canonical_common,
                    rw_mounts,
                    protected_ro_sandbox_dirs,
                    inspected_git_dirs,
                    binds,
                    added_targets,
                    visited_configs,
                )

    for cfg_file in _collect_config_files_in_git_dir(norm_git_dir):
        _protect_config_includes(
            cfg_file,
            rw_mounts,
            protected_ro_sandbox_dirs,
            binds,
            added_targets,
            visited_configs,
        )


def _protect_git_pointer_file(
    git_file: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    inspected_git_dirs: set[Path],
    binds: list[BoundDirectory],
    added_targets: list[Path],
    visited_configs: set[Path],
) -> None:
    """Protect a ``.git`` pointer file (``gitdir: ...``) and its in-workspace target gitdir."""
    norm_file = _normalize_lexical(git_file)
    for host_root, sandbox_root, _resolved_root, canonical_file in _find_rw_mounts_for(norm_file, rw_mounts):
        _ensure_no_symlink_components(host_root, canonical_file)
        sandbox_target = _dest_for(canonical_file, host_root, sandbox_root) or canonical_file
        if not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
            _anchor_ancestors(host_root, sandbox_root, canonical_file, binds)
            binds.append(
                BoundDirectory(
                    path=canonical_file,
                    dest=_dest_for(canonical_file, host_root, sandbox_root),
                    readonly=True,
                    layer_after_overlays=True,
                )
            )
            added_targets.append(canonical_file)

    try:
        content = norm_file.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        raise GitProtectionError(f"Unable to read git pointer file {norm_file}: {e}") from e

    lines = content.splitlines()
    if not lines:
        # Empty sentinel `.git` file (e.g. build/uv-cache/sdists-v11/.git):
        # already mounted RO above with anchored ancestors, and host git follows
        # no target gitdir from an empty file.
        return

    first_line = lines[0].strip()
    if not first_line.lower().startswith("gitdir:"):
        # Regular non-pointer file named `.git`: already mounted RO above, and
        # git's read_gitfile_gently() only follows files beginning with `gitdir:`.
        return

    raw_target = first_line[len("gitdir:") :].strip()
    if not raw_target:
        return

    target_p = Path(raw_target)
    resolved_gitdir = _normalize_lexical(
        target_p if target_p.is_absolute() else (norm_file.parent / target_p)
    )
    gitdir_matches = _find_rw_mounts_for(resolved_gitdir, rw_mounts)
    if gitdir_matches:
        canonical_gitdir = gitdir_matches[0][3]
        if canonical_gitdir.is_symlink() or not canonical_gitdir.is_dir():
            raise GitProtectionError(
                f"Git pointer file {norm_file} references invalid/missing in-workspace gitdir {canonical_gitdir}."
            )
        _protect_git_dir(
            canonical_gitdir,
            rw_mounts,
            protected_ro_sandbox_dirs,
            inspected_git_dirs,
            binds,
            added_targets,
            visited_configs,
        )


def _find_git_entries(root_dir: Path, *, max_dirs: int = _MAX_SCAN_DIRS) -> list[Path]:
    """Exhaustively find ``.git`` files/directories within ``root_dir`` using ``os.scandir``.

    Scans all subdirectories (no depth cutoff and no skipped directories except
    ``.git`` itself, which is mounted RO). Fails closed by raising
    ``GitProtectionError`` if any ``.git`` entry is a symlink, if any directory
    cannot be scanned, or if the scan exceeds ``max_dirs`` (#188).
    """
    found: list[Path] = []
    stack: list[str] = [str(root_dir)]
    dirs_scanned = 0

    while stack:
        current = stack.pop()
        dirs_scanned += 1
        if dirs_scanned > max_dirs:
            raise GitProtectionError(
                f"Git protection scan of {root_dir} exceeded {max_dirs} directories; "
                "refusing incomplete RW mount while protect_git=true. "
                "Mount a narrower project directory or disable protect_git."
            )
        try:
            with os.scandir(current) as it:
                for entry in it:
                    if entry.name == ".git":
                        if entry.is_symlink():
                            raise GitProtectionError(
                                f"Refusing to mount workspace containing symlinked .git entry: {entry.path}"
                            )
                        found.append(Path(entry.path))
                        # Do not recurse into .git itself (mounted RO & inspected separately)
                    elif entry.is_dir(follow_symlinks=False):
                        stack.append(entry.path)
        except OSError as e:
            raise GitProtectionError(
                f"Unable to scan directory {current} during git protection (fail-closed): {e}"
            ) from e

    found.sort()
    return found


def _collect_git_protected_binds(
    repo_root: Path,
    rw_mounts: list[tuple[Path, Path, Path]] | None = None,
    *,
    max_dirs: int = _MAX_SCAN_DIRS,
) -> tuple[list[BoundDirectory], list[Path], list[Path]]:
    """Return ``(binds_to_add, protected_ro_targets, discovered_git_entries)``."""
    binds: list[BoundDirectory] = []
    protected_targets: list[Path] = []
    protected_ro_sandbox_dirs: set[Path] = set()
    inspected_git_dirs: set[Path] = set()
    visited_configs: set[Path] = set()

    if rw_mounts is None:
        rw_mounts = [(repo_root, repo_root, repo_root.resolve())]

    entries = _find_git_entries(repo_root, max_dirs=max_dirs)
    # Process directories first so nested pointer targets under an already-RO .git are recognized.
    dir_entries = [e for e in entries if e.is_dir()]
    file_entries = [e for e in entries if e.is_file()]

    for git_dir in dir_entries:
        _protect_git_dir(
            git_dir,
            rw_mounts,
            protected_ro_sandbox_dirs,
            inspected_git_dirs,
            binds,
            protected_targets,
            visited_configs,
        )

    for git_file in file_entries:
        _protect_git_pointer_file(
            git_file,
            rw_mounts,
            protected_ro_sandbox_dirs,
            inspected_git_dirs,
            binds,
            protected_targets,
            visited_configs,
        )

    return binds, protected_targets, entries


def _collect_git_protected_paths(repo_root: Path) -> list[Path]:
    """Return existing/protected git paths inside ``repo_root``."""
    _binds, targets, _entries = _collect_git_protected_binds(repo_root)
    return targets


def apply_git_protection(
    config: SandboxConfig,
    *,
    max_dirs: int = _MAX_SCAN_DIRS,
) -> list[Path]:
    """Append ancestor mountpoint anchors and RO ``.git`` binds on all RW mounts.

    Must be called *after* read-write binds (such as ``bind_cwd`` and
    compartment mounts). Resolves symlinked RW bind roots so bwrap's symlink
    dereference never bypasses protection, scans exhaustively (failing closed
    if incomplete), and records ``config.git_protection_snapshot`` for post-exit
    quarantine of newly created ``.git`` entries (#188).

    Raises:
        GitProtectionError: On symlinked ``.git`` entries, dangling symlink RW
            roots, incomplete/unreadable scans, malformed pointer files, or
            missing/symlinked in-workspace ``[include]`` targets.

    Returns:
        List of target paths newly protected read-only.
    """
    existing_keys = {
        (bd.dest or bd.path, bd.readonly, bd.empty_tmpfs) for bd in config.bound_dirs
    }
    rw_mounts: list[tuple[Path, Path, Path]] = []
    for bd in config.bound_dirs:
        if bd.readonly or bd.device:
            continue
        try:
            is_link = bd.path.is_symlink()
            if is_link:
                resolved = bd.path.resolve(strict=True)
                if not resolved.is_dir():
                    raise GitProtectionError(
                        f"Symlinked RW bind root {bd.path} resolves to non-directory {resolved}."
                    )
                host_root = resolved
                sandbox_root = bd.dest or bd.path
                rw_mounts.append((host_root, sandbox_root, resolved))
            else:
                if not bd.path.is_dir():
                    continue
                resolved = bd.path.resolve()
                rw_mounts.append((bd.path, bd.dest or bd.path, resolved))
        except GitProtectionError:
            raise
        except OSError as e:
            if bd.path.is_symlink():
                raise GitProtectionError(
                    f"Cannot resolve symlinked RW bind root {bd.path}: {e}"
                ) from e
            continue

    added: list[Path] = []
    seen_targets: set[Path] = set()
    known_entries: set[Path] = set()
    scanned_roots: set[Path] = set()
    for host_root, _sandbox_root, _resolved_root in rw_mounts:
        norm_root = _normalize_lexical(host_root)
        if norm_root in scanned_roots:
            continue
        scanned_roots.add(norm_root)
        binds, targets, entries = _collect_git_protected_binds(
            host_root,
            rw_mounts=rw_mounts,
            max_dirs=max_dirs,
        )
        for entry in entries:
            known_entries.add(_normalize_lexical(entry))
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

    config.git_protection_snapshot = GitProtectionSnapshot(
        rw_roots=tuple(dict.fromkeys(hr for hr, _, _ in rw_mounts)),
        known_git_entries=frozenset(known_entries),
    )
    return added


def _inspect_quarantined_git_notes(quarantined_path: Path) -> list[str]:
    """Return short risk notes describing suspicious artifacts inside a newly created ``.git``."""
    notes: list[str] = []
    try:
        if quarantined_path.is_symlink():
            return ["symlinked .git"]
        if quarantined_path.is_file():
            return ["gitdir pointer file"]
        if not quarantined_path.is_dir():
            return notes
        if (quarantined_path / "commondir").exists() or (quarantined_path / "commondir").is_symlink():
            notes.append("has commondir")
        cfg = quarantined_path / "config"
        if cfg.is_file() and not cfg.is_symlink():
            lower = cfg.read_text(encoding="utf-8", errors="replace").lower()
            found_keys = [k for k in _SUSPICIOUS_GIT_KEYS if k in lower]
            if found_keys:
                notes.append(f"config sets {', '.join(found_keys)}")
        hooks_dir = quarantined_path / "hooks"
        if hooks_dir.is_dir() and not hooks_dir.is_symlink():
            hook_files = [
                e.name for e in os.scandir(hooks_dir)
                if not e.name.endswith(".sample")
            ]
            if hook_files:
                notes.append(f"hooks: {', '.join(sorted(hook_files)[:4])}")
    except OSError:
        pass
    return notes


def quarantine_new_git_entries(
    snapshot: GitProtectionSnapshot,
    *,
    max_dirs: int = _MAX_SCAN_DIRS,
) -> list[tuple[Path, Path, list[str]]]:
    """Auto-quarantine any ``.git`` entries created inside RW mounts during a sandbox session (#188).

    Renames each newly discovered ``.git`` (directory, file, or symlink) atomically
    via ``dir_fd`` to ``.git.bui-quarantined`` (with numeric suffix if needed) so
    the host shell prompt or IDE cannot immediately trigger ``core.fsmonitor`` or
    hooks upon exit. Temporarily adds owner permissions to ``chmod 0111``/``0555``
    directories created by the sandbox and restores their original mode afterward.

    Returns:
        List of ``(original_git_path, quarantined_path, risk_notes)`` tuples.
    """
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    my_uid = os.geteuid()
    quarantined: list[tuple[Path, Path, list[str]]] = []
    seen_new: set[str] = set()
    known_strs = {str(p) for p in snapshot.known_git_entries}
    restore_modes: list[tuple[str, int]] = []

    try:
        for root in snapshot.rw_roots:
            if not root.exists() or not root.is_dir():
                continue
            stack: list[str] = [str(root)]
            dirs_scanned = 0
            while stack:
                current = stack.pop()
                dirs_scanned += 1
                if dirs_scanned > max_dirs:
                    print(
                        f"Warning: post-exit .git quarantine scan of {root} exceeded {max_dirs} directories; "
                        "inspect newly created subdirectories manually before running git.",
                        file=sys.stderr,
                    )
                    break

                git_entry_path: str | None = None
                subdirs: list[str] = []
                try:
                    with os.scandir(current) as it:
                        for entry in it:
                            if entry.name == ".git":
                                git_entry_path = entry.path
                            elif entry.is_dir(follow_symlinks=False):
                                subdirs.append(entry.path)
                except PermissionError:
                    # A sandboxed process can chmod 0111/0000 a newly created dir to hide .git
                    # from scandir while still allowing host `cd dir && git status`.
                    try:
                        st = os.lstat(current)
                        if stat.S_ISDIR(st.st_mode) and st.st_uid == my_uid:
                            orig_mode = stat.S_IMODE(st.st_mode)
                            os.chmod(current, orig_mode | 0o700)
                            restore_modes.append((current, orig_mode))
                            with os.scandir(current) as it:
                                for entry in it:
                                    if entry.name == ".git":
                                        git_entry_path = entry.path
                                    elif entry.is_dir(follow_symlinks=False):
                                        subdirs.append(entry.path)
                        else:
                            continue
                    except OSError:
                        continue
                except OSError:
                    continue

                if subdirs:
                    stack.extend(subdirs)

                if git_entry_path is not None:
                    norm_str = os.path.normpath(git_entry_path)
                    if norm_str in known_strs or norm_str in seen_new:
                        continue
                    seen_new.add(norm_str)
                    git_path = Path(git_entry_path)
                    try:
                        parent_fd = os.open(current, os.O_RDONLY | o_dir | o_nofollow)
                    except OSError as e:
                        print(
                            f"Warning: could not quarantine new .git created in sandbox ({git_path}): {e}",
                            file=sys.stderr,
                        )
                        continue
                    parent_orig_mode: int | None = None
                    try:
                        pst = os.fstat(parent_fd)
                        if pst.st_uid == my_uid and (pst.st_mode & 0o200) == 0:
                            parent_orig_mode = stat.S_IMODE(pst.st_mode)
                            os.fchmod(parent_fd, parent_orig_mode | 0o700)
                        dst_name = ".git.bui-quarantined"
                        suffix = 1
                        while True:
                            try:
                                os.lstat(dst_name, dir_fd=parent_fd)
                                dst_name = f".git.bui-quarantined.{suffix}"
                                suffix += 1
                            except FileNotFoundError:
                                break
                        os.rename(".git", dst_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                        q_path = Path(current) / dst_name
                        notes = _inspect_quarantined_git_notes(q_path)
                        quarantined.append((git_path, q_path, notes))
                    except OSError as e:
                        print(
                            f"Warning: could not quarantine new .git created in sandbox ({git_path}): {e}",
                            file=sys.stderr,
                        )
                    finally:
                        if parent_orig_mode is not None:
                            try:
                                os.fchmod(parent_fd, parent_orig_mode)
                            except OSError:
                                pass
                        os.close(parent_fd)
    finally:
        for path, orig_mode in reversed(restore_modes):
            try:
                os.chmod(path, orig_mode)
            except OSError:
                pass

    quarantined.sort(key=lambda item: item[0])
    return quarantined
