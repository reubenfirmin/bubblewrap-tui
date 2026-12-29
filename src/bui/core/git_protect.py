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

from collections import OrderedDict, deque
from dataclasses import dataclass
import json
import os
import re
import shlex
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

_SECTION_RE = re.compile(r'^\s*\[\s*([A-Za-z0-9-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]')
_KEYVAL_RE = re.compile(r"^\s*([A-Za-z0-9-]+)\s*=\s*(.*)$")
_SUSPICIOUS_GIT_KEYS = ("fsmonitor", "sshcommand", "hookspath", "pager", "core.editor", "credential.helper")
_GIT_BOOL_LITERALS = frozenset({"true", "false", "1", "0", "yes", "no", "on", "off"})
_EXEC_WRAPPERS = frozenset({"env", "sh", "bash", "dash", "zsh", "python", "python3", "node", "perl", "ruby"})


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
            # Also check resolved parent AND resolved target itself when traversing a host symlink (#247)
            try:
                resolved_parent = norm_target.parent.resolve()
                resolved_candidate = resolved_parent / norm_target.name
                if resolved_candidate == resolved_root or resolved_root in resolved_candidate.parents:
                    rel = resolved_candidate.relative_to(resolved_root)
            except OSError:
                pass
            if rel is None:
                try:
                    resolved_target = norm_target.resolve(strict=False)
                    if resolved_target == resolved_root or resolved_root in resolved_target.parents:
                        rel = resolved_target.relative_to(resolved_root)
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
    protected_non_rw_dests: set[Path] | frozenset[Path] = frozenset(),
) -> None:
    """Emit RW mountpoint anchors top-down for every directory strictly between ``host_root`` and ``host_target``.

    Skips emitting an RW anchor if the destination lies on or beneath an
    explicit read-only bind or overlay mount so neither is ever upgraded to a
    direct RW host bind (#188).
    """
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
        dest_path = _dest_for(cur, host_root, sandbox_root)
        dest_norm = _normalize_lexical(dest_path or cur)
        if protected_non_rw_dests and _is_under_any(dest_norm, set(protected_non_rw_dests)):
            continue
        binds.append(
            BoundDirectory(
                path=cur,
                dest=dest_path,
                readonly=False,
                layer_after_overlays=True,
            )
        )


def _strip_git_config_value(raw: str) -> str:
    """Parse a git-config scalar value, handling quotes, escapes, and unquoted inline comments."""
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
            elif nxt == "b":
                out.append("\b")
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


def _has_trailing_continuation(line: str) -> bool:
    """Return True if ``line`` ends with an unescaped backslash continuation."""
    count = 0
    i = len(line) - 1
    while i >= 0 and line[i] == "\\":
        count += 1
        i -= 1
    return (count % 2) == 1


def _iter_git_config_items(config_file: Path) -> list[tuple[str, str, str]]:
    """Parse ``config_file`` into ``(section, key, value)`` tuples.

    Supports backslash line continuations, single-line ``[section] key = value``
    syntax, escaped quotes in subsections and values, and inline comments.
    """
    try:
        text = config_file.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        raise GitProtectionError(f"Unable to read git config {config_file}: {e}") from e

    logical_lines: list[str] = []
    pending = ""
    for raw_line in text.splitlines():
        if not pending and raw_line.lstrip().startswith(("#", ";")):
            continue
        if _has_trailing_continuation(raw_line):
            pending += raw_line[:-1]
            continue
        logical_lines.append(pending + raw_line)
        pending = ""
    if pending:
        logical_lines.append(pending)

    items: list[tuple[str, str, str]] = []
    current_section = ""
    for line in logical_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue

        sec_match = _SECTION_RE.match(stripped)
        if sec_match:
            current_section = sec_match.group(1).lower()
            rest = stripped[sec_match.end() :].strip()
            if not rest or rest.startswith(("#", ";")):
                continue
            item_text = rest
        else:
            item_text = stripped

        kv_match = _KEYVAL_RE.match(item_text)
        if not kv_match:
            continue
        key = kv_match.group(1).lower()
        val = _strip_git_config_value(kv_match.group(2))
        items.append((current_section, key, val))

    return items


def _resolve_git_config_path(raw: str, base_dir: Path, config_file: Path) -> Path:
    """Resolve a git-config path value (handling ``~``, absolute, and relative paths)."""
    if raw == "~" or raw.startswith("~/"):
        try:
            home = Path.home()
        except RuntimeError as e:
            raise GitProtectionError(
                f"Cannot expand '~' in git config path {raw!r} ({config_file}): {e}"
            ) from e
        target = home if raw == "~" else home / raw[2:]
    else:
        p = Path(raw)
        target = p if p.is_absolute() else (base_dir / p)
    return _normalize_lexical(target)


def _parse_git_config_includes(config_file: Path) -> list[Path]:
    """Return resolved target paths for all ``[include]`` and ``[includeIf]`` directives."""
    return [
        _resolve_git_config_path(val, config_file.parent, config_file)
        for sec, key, val in _iter_git_config_items(config_file)
        if sec in ("include", "includeif") and key == "path" and val
    ]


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


def _collect_config_files_in_git_dir(git_dir: Path) -> list[tuple[Path, Path | None]]:
    """Return ``(config_file, specific_repo_root_or_None)`` inside ``git_dir`` (including worktrees and submodules)."""
    configs: list[tuple[Path, Path | None]] = []
    for fname in ("config", "config.worktree"):
        candidate = git_dir / fname
        if candidate.is_file():
            configs.append((candidate, None))

    worktrees_dir = git_dir / "worktrees"
    if worktrees_dir.is_dir():
        try:
            for wt in sorted(worktrees_dir.iterdir()):
                if wt.is_dir():
                    wt_cfg = wt / "config.worktree"
                    if wt_cfg.is_file():
                        wt_root: Path | None = None
                        wt_gitdir = wt / "gitdir"
                        if wt_gitdir.is_file() and not wt_gitdir.is_symlink():
                            try:
                                raw_wt = wt_gitdir.read_text(encoding="utf-8", errors="replace").strip()
                                if raw_wt:
                                    wt_p = Path(raw_wt)
                                    wt_resolved = _normalize_lexical(
                                        wt_p if wt_p.is_absolute() else (wt / wt_p)
                                    )
                                    wt_root = wt_resolved.parent
                            except OSError:
                                pass
                        if wt_root is not None:
                            configs.append((wt_cfg, wt_root))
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
            mod_root: Path | None = None
            mod_cfg = current / "config"
            if mod_cfg.is_file():
                try:
                    for sec, key, val in _iter_git_config_items(mod_cfg):
                        if sec == "core" and key == "worktree" and val:
                            mod_root = _resolve_git_config_path(val, current, mod_cfg)
                            break
                except GitProtectionError:
                    pass
            if mod_root is not None:
                for fname in ("config", "config.worktree"):
                    candidate = current / fname
                    if candidate.is_file():
                        configs.append((candidate, mod_root))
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


def _collect_hooks_dirs_in_git_dir(git_dir: Path) -> list[Path]:
    """Return ``hooks`` directories inside ``git_dir`` and its ``modules/**`` (#247)."""
    hooks_dirs: list[Path] = []
    root_hooks = git_dir / "hooks"
    if root_hooks.exists() or root_hooks.is_symlink():
        hooks_dirs.append(root_hooks)

    modules_dir = git_dir / "modules"
    if modules_dir.is_dir() and not modules_dir.is_symlink():
        stack: list[Path] = [modules_dir]
        visited_mods = 0
        while stack:
            current = stack.pop()
            visited_mods += 1
            if visited_mods > _MAX_SUBMODULE_DIRS:
                raise GitProtectionError(
                    f"Git submodule hooks scan of {modules_dir} exceeded {_MAX_SUBMODULE_DIRS} directories."
                )
            mod_hooks = current / "hooks"
            if mod_hooks.exists() or mod_hooks.is_symlink():
                hooks_dirs.append(mod_hooks)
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

    return hooks_dirs


def _collect_commondir_files_in_git_dir(git_dir: Path) -> list[Path]:
    """Return ``commondir`` files in ``git_dir``, its ``worktrees/*``, and ``modules/**``."""
    commondirs: list[Path] = []
    root_common = git_dir / "commondir"
    if root_common.is_file():
        commondirs.append(root_common)

    worktrees_dir = git_dir / "worktrees"
    if worktrees_dir.is_dir():
        try:
            for wt in sorted(worktrees_dir.iterdir()):
                if wt.is_symlink() or not wt.is_dir():
                    continue
                wt_common = wt / "commondir"
                if wt_common.is_file():
                    commondirs.append(wt_common)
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
                    f"Git submodule commondir scan of {modules_dir} exceeded {_MAX_SUBMODULE_DIRS} directories."
                )
            mod_common = current / "commondir"
            if mod_common.is_file():
                commondirs.append(mod_common)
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

    return commondirs


def _extract_command_path_candidates(raw_cmd: str, *, _depth: int = 0) -> list[tuple[str, bool]]:
    """Extract ``(token, is_primary_local)`` candidates from ``core.fsmonitor`` / ``core.sshCommand``."""
    try:
        tokens = shlex.split(raw_cmd)
    except ValueError:
        tokens = raw_cmd.split()

    candidates: list[tuple[str, bool]] = []
    idx = 0
    # Skip leading VAR=val environment assignments
    while idx < len(tokens) and "=" in tokens[idx] and not tokens[idx].startswith(("/", ".", "~")):
        idx += 1
    if idx >= len(tokens):
        return candidates

    first = tokens[idx]
    first_base = Path(first).name
    is_first_pathlike = "/" in first or first.startswith((".", "~"))
    if first_base in _EXEC_WRAPPERS:
        # Inspect script/path arguments passed to wrapper interpreters (including `sh -c "..."`
        # and flags with arguments like `bash -o errexit ./script.sh`, #247).
        pos = idx + 1
        found_primary = False
        while pos < len(tokens):
            tok = tokens[pos]
            if tok == "-c" and pos + 1 < len(tokens) and _depth < 2:
                candidates.extend(
                    _extract_command_path_candidates(tokens[pos + 1], _depth=_depth + 1)
                )
                pos += 2
                continue
            if tok in ("-o", "+o", "-C", "-u", "-S") and pos + 1 < len(tokens):
                pos += 2
                continue
            if tok.startswith("-") or ("=" in tok and not tok.startswith(("/", ".", "~"))):
                pos += 1
                continue
            if "/" in tok or tok.startswith((".", "~")):
                candidates.append((tok, not found_primary))
                found_primary = True
            elif not found_primary:
                candidates.append((tok, False))
            pos += 1
    else:
        if is_first_pathlike:
            candidates.append((first, True))
        for tok in tokens[idx + 1 :]:
            if tok.startswith("-"):
                continue
            if "/" in tok or tok.startswith((".", "~")):
                candidates.append((tok, False))
    return candidates


def _protect_hooks_dir_symlinks(
    hooks_dir: Path,
    *,
    label: str,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    protected_non_rw_dests: set[Path] | frozenset[Path],
    empty_tmpfs_dests: set[Path] | frozenset[Path],
    binds: list[BoundDirectory],
    added_targets: list[Path],
) -> None:
    """Protect in-workspace targets of symlinked hook scripts inside ``hooks_dir`` (#247)."""
    if hooks_dir.is_symlink():
        try:
            target = hooks_dir.resolve(strict=False)
        except OSError:
            return
        _protect_single_target_ro(
            target,
            config_file=hooks_dir,
            label=f"{label} symlink",
            require_exists=True,
            rw_mounts=rw_mounts,
            protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            binds=binds,
            added_targets=added_targets,
        )
        if target.is_dir():
            hooks_dir = target
        else:
            return

    if not hooks_dir.is_dir():
        return

    try:
        entries = sorted(hooks_dir.iterdir())
    except OSError:
        return

    for entry in entries:
        try:
            if not entry.is_symlink():
                continue
            target = entry.resolve(strict=False)
        except OSError:
            continue
        _protect_single_target_ro(
            target,
            config_file=entry,
            label=f"{label} hook symlink ({entry.name})",
            require_exists=True,
            rw_mounts=rw_mounts,
            protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            binds=binds,
            added_targets=added_targets,
        )


def _protect_single_target_ro(
    target_path: Path,
    *,
    config_file: Path,
    label: str,
    require_exists: bool,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    protected_non_rw_dests: set[Path] | frozenset[Path],
    empty_tmpfs_dests: set[Path] | frozenset[Path] = frozenset(),
    binds: list[BoundDirectory],
    added_targets: list[Path],
) -> None:
    """Bind ``target_path`` read-only on every matching RW mount view."""
    matches = _find_rw_mounts_for(target_path, rw_mounts)
    if not matches:
        return

    for host_root, sandbox_root, _resolved_root, canonical in matches:
        _ensure_no_symlink_components(host_root, canonical)
        if not canonical.exists():
            if require_exists:
                raise GitProtectionError(
                    f"Git config {config_file} sets {label} to non-existent in-workspace path {canonical}. "
                    "Refusing RW mount because sandboxed code could create it and execute host code."
                )
            return
        sandbox_target = _dest_for(canonical, host_root, sandbox_root) or canonical
        if empty_tmpfs_dests and _is_under_any(_normalize_lexical(sandbox_target), set(empty_tmpfs_dests)):
            continue
        if not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
            _anchor_ancestors(
                host_root,
                sandbox_root,
                canonical,
                binds,
                protected_non_rw_dests=protected_non_rw_dests,
            )
            binds.append(
                BoundDirectory(
                    path=canonical,
                    dest=_dest_for(canonical, host_root, sandbox_root),
                    readonly=True,
                    layer_after_overlays=True,
                )
            )
            added_targets.append(canonical)
        if canonical.is_dir():
            protected_ro_sandbox_dirs.add(_normalize_lexical(sandbox_target))


def _protect_config_exec_targets(
    config_file: Path,
    repo_root: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    protected_non_rw_dests: set[Path] | frozenset[Path],
    binds: list[BoundDirectory],
    added_targets: list[Path],
    *,
    empty_tmpfs_dests: set[Path] | frozenset[Path] = frozenset(),
) -> None:
    """Protect in-workspace ``core.hooksPath``, ``core.fsmonitor``, and ``core.sshCommand`` targets (#188)."""
    for sec, key, val in _iter_git_config_items(config_file):
        if sec != "core" or not val:
            continue
        if key == "hookspath":
            target = _resolve_git_config_path(val, repo_root, config_file)
            _protect_single_target_ro(
                target,
                config_file=config_file,
                label="core.hooksPath",
                require_exists=True,
                rw_mounts=rw_mounts,
                protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
                protected_non_rw_dests=protected_non_rw_dests,
                empty_tmpfs_dests=empty_tmpfs_dests,
                binds=binds,
                added_targets=added_targets,
            )
            _protect_hooks_dir_symlinks(
                target,
                label="core.hooksPath",
                rw_mounts=rw_mounts,
                protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
                protected_non_rw_dests=protected_non_rw_dests,
                empty_tmpfs_dests=empty_tmpfs_dests,
                binds=binds,
                added_targets=added_targets,
            )
        elif key in ("fsmonitor", "sshcommand"):
            if key == "fsmonitor" and val.lower() in _GIT_BOOL_LITERALS:
                continue
            for cand, is_primary_local in _extract_command_path_candidates(val):
                target = _resolve_git_config_path(cand, repo_root, config_file)
                _protect_single_target_ro(
                    target,
                    config_file=config_file,
                    label=f"core.{key}",
                    require_exists=is_primary_local,
                    rw_mounts=rw_mounts,
                    protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
                    protected_non_rw_dests=protected_non_rw_dests,
                    empty_tmpfs_dests=empty_tmpfs_dests,
                    binds=binds,
                    added_targets=added_targets,
                )


def _protect_config_includes(
    config_file: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    binds: list[BoundDirectory],
    added_targets: list[Path],
    visited_configs: set[tuple[Path, Path]],
    *,
    repo_root: Path | None = None,
    protected_non_rw_dests: set[Path] | frozenset[Path] = frozenset(),
    empty_tmpfs_dests: set[Path] | frozenset[Path] = frozenset(),
    depth: int = 0,
) -> None:
    """Protect ``[include]`` / ``[includeIf]`` targets and exec targets that fall inside any RW mount."""
    norm_cfg = _normalize_lexical(config_file)
    effective_root = _normalize_lexical(repo_root if repo_root is not None else config_file.parent)
    visit_key = (norm_cfg, effective_root)
    if visit_key in visited_configs or depth > _MAX_INCLUDE_DEPTH:
        return
    visited_configs.add(visit_key)

    _protect_config_exec_targets(
        config_file,
        effective_root,
        rw_mounts,
        protected_ro_sandbox_dirs,
        protected_non_rw_dests,
        binds,
        added_targets,
        empty_tmpfs_dests=empty_tmpfs_dests,
    )

    for inc_path in _parse_git_config_includes(config_file):
        matches = _find_rw_mounts_for(inc_path, rw_mounts)
        if not matches:
            # Included file is outside RW mounts; still inspect it read-only in case it sets
            # hooks/fsmonitor/includes pointing back into an RW mount (#247).
            try:
                can_read = inc_path.is_file() and os.access(inc_path, os.R_OK)
            except OSError:
                can_read = False
            if can_read:
                _protect_config_includes(
                    inc_path,
                    rw_mounts,
                    protected_ro_sandbox_dirs,
                    binds,
                    added_targets,
                    visited_configs,
                    repo_root=effective_root,
                    protected_non_rw_dests=protected_non_rw_dests,
                    empty_tmpfs_dests=empty_tmpfs_dests,
                    depth=depth + 1,
                )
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
            if empty_tmpfs_dests and _is_under_any(_normalize_lexical(sandbox_target), set(empty_tmpfs_dests)):
                continue
            if not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
                _anchor_ancestors(
                    host_root,
                    sandbox_root,
                    canonical_inc,
                    binds,
                    protected_non_rw_dests=protected_non_rw_dests,
                )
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
            repo_root=effective_root,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            depth=depth + 1,
        )


def _protect_git_dir(
    git_dir: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    inspected_git_dirs: set[tuple[Path, Path]],
    binds: list[BoundDirectory],
    added_targets: list[Path],
    visited_configs: set[tuple[Path, Path]],
    *,
    repo_root: Path | None = None,
    protected_non_rw_dests: set[Path] | frozenset[Path] = frozenset(),
    empty_tmpfs_dests: set[Path] | frozenset[Path] = frozenset(),
) -> None:
    """Mount ``git_dir`` read-only on every matching RW view, anchor ancestors, validate symlinks, and guard includes/commondir."""
    norm_git_dir = _normalize_lexical(git_dir)
    gitdir_rw_matches = _find_rw_mounts_for(norm_git_dir, rw_mounts)
    if gitdir_rw_matches and git_dir.is_symlink():
        raise GitProtectionError(f"Refusing to mount symlinked .git directory: {git_dir}")
    if not git_dir.is_dir():
        return

    effective_root = _normalize_lexical(repo_root if repo_root is not None else norm_git_dir.parent)
    inspect_key = (norm_git_dir, effective_root)
    if inspect_key in inspected_git_dirs:
        return
    inspected_git_dirs.add(inspect_key)

    for host_root, sandbox_root, _resolved_root, canonical_git in gitdir_rw_matches:
        _ensure_no_symlink_components(host_root, canonical_git)
        sandbox_target = _dest_for(canonical_git, host_root, sandbox_root) or canonical_git
        if empty_tmpfs_dests and _is_under_any(_normalize_lexical(sandbox_target), set(empty_tmpfs_dests)):
            continue
        if not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
            _anchor_ancestors(
                host_root,
                sandbox_root,
                canonical_git,
                binds,
                protected_non_rw_dests=protected_non_rw_dests,
            )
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

    if gitdir_rw_matches:
        _validate_git_dir_symlinks(norm_git_dir)

    # Protect targets of symlinked hook scripts inside .git/hooks and .git/modules/*/hooks (#247)
    for hooks_dir in _collect_hooks_dirs_in_git_dir(norm_git_dir):
        _protect_hooks_dir_symlinks(
            hooks_dir,
            label=str(hooks_dir),
            rw_mounts=rw_mounts,
            protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            binds=binds,
            added_targets=added_targets,
        )

    # Follow commondir in git_dir, worktrees/*, and modules/** (both inside and outside RW mounts, #247)
    for commondir_file in _collect_commondir_files_in_git_dir(norm_git_dir):
        try:
            raw_common = commondir_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError as e:
            raise GitProtectionError(f"Unable to read {commondir_file}: {e}") from e
        if not raw_common:
            continue
        common_p = Path(raw_common)
        common_target = _normalize_lexical(
            common_p if common_p.is_absolute() else (commondir_file.parent / common_p)
        )
        common_matches = _find_rw_mounts_for(common_target, rw_mounts)
        if common_matches:
            canonical_common = common_matches[0][3]
            if canonical_common.is_symlink() or not canonical_common.is_dir():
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
                repo_root=effective_root,
                protected_non_rw_dests=protected_non_rw_dests,
                empty_tmpfs_dests=empty_tmpfs_dests,
            )
            if canonical_common.parent != effective_root:
                _protect_git_dir(
                    canonical_common,
                    rw_mounts,
                    protected_ro_sandbox_dirs,
                    inspected_git_dirs,
                    binds,
                    added_targets,
                    visited_configs,
                    repo_root=canonical_common.parent,
                    protected_non_rw_dests=protected_non_rw_dests,
                    empty_tmpfs_dests=empty_tmpfs_dests,
                )
        elif common_target.is_dir():
            _protect_git_dir(
                common_target,
                rw_mounts,
                protected_ro_sandbox_dirs,
                inspected_git_dirs,
                binds,
                added_targets,
                visited_configs,
                repo_root=effective_root,
                protected_non_rw_dests=protected_non_rw_dests,
                empty_tmpfs_dests=empty_tmpfs_dests,
            )

    for cfg_file, cfg_repo_root in _collect_config_files_in_git_dir(norm_git_dir):
        _protect_config_includes(
            cfg_file,
            rw_mounts,
            protected_ro_sandbox_dirs,
            binds,
            added_targets,
            visited_configs,
            repo_root=cfg_repo_root if cfg_repo_root is not None else effective_root,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
        )


def _protect_git_pointer_file(
    git_file: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    inspected_git_dirs: set[tuple[Path, Path]],
    binds: list[BoundDirectory],
    added_targets: list[Path],
    visited_configs: set[tuple[Path, Path]],
    *,
    protected_non_rw_dests: set[Path] | frozenset[Path] = frozenset(),
    empty_tmpfs_dests: set[Path] | frozenset[Path] = frozenset(),
) -> None:
    """Protect a ``.git`` pointer file (``gitdir: ...``) and its in-workspace target gitdir."""
    norm_file = _normalize_lexical(git_file)
    for host_root, sandbox_root, _resolved_root, canonical_file in _find_rw_mounts_for(norm_file, rw_mounts):
        _ensure_no_symlink_components(host_root, canonical_file)
        sandbox_target = _dest_for(canonical_file, host_root, sandbox_root) or canonical_file
        if empty_tmpfs_dests and _is_under_any(_normalize_lexical(sandbox_target), set(empty_tmpfs_dests)):
            continue
        if not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
            _anchor_ancestors(
                host_root,
                sandbox_root,
                canonical_file,
                binds,
                protected_non_rw_dests=protected_non_rw_dests,
            )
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
        return

    first_line = lines[0].strip()
    if not first_line.lower().startswith("gitdir:"):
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
            repo_root=norm_file.parent,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
        )
    elif resolved_gitdir.is_dir():
        # Linked worktree / submodule gitdir lives outside RW mounts; inspect read-only
        # so in-worktree hooksPath/fsmonitor/sshCommand/includes/hook symlinks are still locked RO (#247).
        _protect_git_dir(
            resolved_gitdir,
            rw_mounts,
            protected_ro_sandbox_dirs,
            inspected_git_dirs,
            binds,
            added_targets,
            visited_configs,
            repo_root=norm_file.parent,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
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
    protected_non_rw_dests: set[Path] | frozenset[Path] = frozenset(),
    empty_tmpfs_dests: set[Path] | frozenset[Path] = frozenset(),
) -> tuple[list[BoundDirectory], list[Path], list[Path]]:
    """Return ``(binds_to_add, protected_ro_targets, discovered_git_entries)``."""
    binds: list[BoundDirectory] = []
    protected_targets: list[Path] = []
    protected_ro_sandbox_dirs: set[Path] = set()
    inspected_git_dirs: set[tuple[Path, Path]] = set()
    visited_configs: set[tuple[Path, Path]] = set()

    if rw_mounts is None:
        rw_mounts = [(repo_root, repo_root, repo_root.resolve())]

    # Walk upward across canonical AND lexical ancestors of repo_root to inspect any
    # enclosing parent repo's .git config/hooks so mounting a subdirectory (even via a
    # symlinked ancestor directory) still protects targets inside it (#247).
    try:
        canonical_root = repo_root.resolve(strict=True)
    except OSError as e:
        raise GitProtectionError(f"Cannot resolve writable mount root {repo_root}: {e}") from e

    candidate_ancestors: list[Path] = []
    seen_ancestors: set[Path] = set()
    for base in (canonical_root, _normalize_lexical(repo_root)):
        for anc in base.parents:
            if anc == Path("/"):
                break
            if anc not in seen_ancestors:
                seen_ancestors.add(anc)
                candidate_ancestors.append(anc)

    for ancestor in candidate_ancestors:
        parent_git = ancestor / ".git"
        try:
            exists_lstat = os.path.lexists(parent_git)
        except OSError as e:
            raise GitProtectionError(
                f"Cannot inspect enclosing ancestor git metadata {parent_git}: {e}"
            ) from e
        if not exists_lstat:
            continue
        try:
            if parent_git.is_symlink():
                raise GitProtectionError(
                    f"Refusing symlinked enclosing .git entry at {parent_git}."
                )
            if parent_git.is_dir():
                _protect_git_dir(
                    parent_git,
                    rw_mounts,
                    protected_ro_sandbox_dirs,
                    inspected_git_dirs,
                    binds,
                    protected_targets,
                    visited_configs,
                    repo_root=ancestor,
                    protected_non_rw_dests=protected_non_rw_dests,
                    empty_tmpfs_dests=empty_tmpfs_dests,
                )
                # Keep walking outer ancestors so a parent repository's core.hooksPath
                # or includes mapping into a nested repo/submodule mount are also guarded (#247).
                continue
            if parent_git.is_file():
                _protect_git_pointer_file(
                    parent_git,
                    rw_mounts,
                    protected_ro_sandbox_dirs,
                    inspected_git_dirs,
                    binds,
                    protected_targets,
                    visited_configs,
                    protected_non_rw_dests=protected_non_rw_dests,
                    empty_tmpfs_dests=empty_tmpfs_dests,
                )
                continue
        except GitProtectionError:
            raise
        except OSError as e:
            raise GitProtectionError(
                f"Failed to inspect enclosing git metadata {parent_git}: {e}"
            ) from e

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
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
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
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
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
                rw_mounts.append((resolved, bd.dest or bd.path, resolved))
            else:
                if not bd.path.is_dir():
                    continue
                resolved = bd.path.resolve(strict=True)
                # Always use canonical host path for discovery/ancestor inspection while
                # preserving the exact guest destination (bd.dest or bd.path) (#247).
                rw_mounts.append((resolved, bd.dest or bd.path, resolved))
        except GitProtectionError:
            raise
        except OSError as e:
            if bd.path.is_symlink():
                raise GitProtectionError(
                    f"Cannot resolve symlinked RW bind root {bd.path}: {e}"
                ) from e
            if os.path.lexists(bd.path):
                raise GitProtectionError(
                    f"Cannot resolve RW bind root {bd.path}: {e}"
                ) from e
            continue

    # Include ALL explicit RO and empty_tmpfs restrictions (including post-overlay
    # binds) so Git ancestor anchors never shadow a restriction or descend into an
    # empty RO tmpfs (#186, #188).
    ro_dests = {
        _normalize_lexical(bd.dest or bd.path)
        for bd in config.bound_dirs
        if bd.readonly or bd.empty_tmpfs
    }
    empty_tmpfs_dests = {
        _normalize_lexical(bd.dest or bd.path)
        for bd in config.bound_dirs
        if bd.empty_tmpfs
    }
    overlay_dests = {
        _normalize_lexical(Path(ov.dest))
        for ov in config.overlays
        if ov.dest
    }
    protected_non_rw_dests = ro_dests | overlay_dests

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
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
        )
        for entry in entries:
            known_entries.add(_normalize_lexical(entry))
        for bd in binds:
            if bd.layer_after_overlays and not bd.readonly and not bd.empty_tmpfs and overlay_dests:
                dest_norm = _normalize_lexical(bd.dest or bd.path)
                if any(dest_norm in ov.parents for ov in overlay_dests):
                    bd.layer_after_overlays = False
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


def _open_dir_fd_for_scan(
    parent_fd: int | None,
    name: str,
    my_uid: int,
) -> tuple[int, int | None] | None:
    """Open a non-symlink directory FD, temporarily relaxing owner mode via pinned FD if needed.

    Uses ``O_PATH | O_DIRECTORY | O_NOFOLLOW`` + ``/proc/self/fd/<ofd>`` so mode
    changes always target the exact opened directory inode and can never follow
    a concurrently swapped symlink (#188).
    """
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_path = getattr(os, "O_PATH", 0)

    def _open_rel(path_name: str, flags: int) -> int:
        if parent_fd is not None:
            return os.open(path_name, flags, dir_fd=parent_fd)
        return os.open(path_name, flags)

    try:
        return _open_rel(name, os.O_RDONLY | o_dir | o_nofollow), None
    except PermissionError:
        if not o_path:
            return None
        try:
            ofd = _open_rel(name, o_path | o_dir | o_nofollow)
        except OSError:
            return None
        try:
            st = os.fstat(ofd)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != my_uid:
                return None
            orig_mode = stat.S_IMODE(st.st_mode)
            os.chmod(f"/proc/self/fd/{ofd}", orig_mode | 0o700)
            try:
                rfd = os.open(f"/proc/self/fd/{ofd}", os.O_RDONLY | o_dir)
            except OSError:
                try:
                    os.chmod(f"/proc/self/fd/{ofd}", orig_mode)
                except OSError:
                    pass
                return None
            return rfd, orig_mode
        except OSError:
            return None
        finally:
            os.close(ofd)
    except OSError:
        return None


def quarantine_new_git_entries(
    snapshot: GitProtectionSnapshot,
    *,
    max_dirs: int = _MAX_SCAN_DIRS,
    diagnostics: list[str] | None = None,
) -> list[tuple[Path, Path, list[str]]]:
    """Auto-quarantine any ``.git`` entries created inside RW mounts during a sandbox session (#188).

    Traverses directories strictly via pinned ``dir_fd`` handles opened with
    ``O_DIRECTORY | O_NOFOLLOW``, quarantines newly discovered ``.git`` entries
    with ``os.rename(..., src_dir_fd=..., dst_dir_fd=...)``, and restores any
    temporarily relaxed owner permissions via ``os.fchmod(dir_fd, orig_mode)``
    to eliminate symlink-swap TOCTOU races.

    Returns:
        List of ``(original_git_path, quarantined_path, risk_notes)`` tuples.
    """
    my_uid = os.geteuid()
    quarantined: list[tuple[Path, Path, list[str]]] = []
    seen_new: set[str] = set()
    known_strs = {str(p) for p in snapshot.known_git_entries}

    def _record_diag(message: str) -> None:
        if diagnostics is not None:
            diagnostics.append(message)
        print(f"Warning: {message}", file=sys.stderr)

    for root in snapshot.rw_roots:
        if not root.exists() or not root.is_dir():
            continue
        dirs_scanned = 0
        limit_warned = False

        opened_root = _open_dir_fd_for_scan(None, str(root), my_uid)
        if opened_root is None:
            _record_diag(
                f"post-exit .git quarantine scan could not open mount root {root}"
            )
            continue

        root_fd, root_orig_mode = opened_root
        # Iterative BFS with a bounded LRU cache of pinned dir_fds (<= 32 open FDs)
        # so deep directory chains (>1000 levels) cannot trigger RecursionError/EMFILE
        # or starve shallow sibling .git quarantine (#251).
        max_cached_fds = 32
        fd_cache: OrderedDict[tuple[str, ...], int] = OrderedDict()
        modes_to_restore: list[tuple[tuple[str, ...], int]] = []
        if root_orig_mode is not None:
            modes_to_restore.append(((), root_orig_mode))

        def _get_or_open_rel(rel_parts: tuple[str, ...]) -> int | None:
            if not rel_parts:
                return root_fd
            cached = fd_cache.get(rel_parts)
            if cached is not None:
                fd_cache.move_to_end(rel_parts)
                return cached

            # Find longest already-open prefix (always at least () -> root_fd)
            prefix_len = len(rel_parts) - 1
            cur_fd = root_fd
            while prefix_len > 0:
                pref = rel_parts[:prefix_len]
                hit = fd_cache.get(pref)
                if hit is not None:
                    fd_cache.move_to_end(pref)
                    cur_fd = hit
                    break
                prefix_len -= 1

            temp_fd: int | None = None
            try:
                for step_idx in range(prefix_len, len(rel_parts)):
                    step_name = rel_parts[step_idx]
                    step_rel = rel_parts[: step_idx + 1]
                    opened = _open_dir_fd_for_scan(cur_fd, step_name, my_uid)
                    if opened is None:
                        try:
                            cst = os.lstat(step_name, dir_fd=cur_fd)
                            if not stat.S_ISLNK(cst.st_mode):
                                _record_diag(
                                    f"post-exit .git quarantine scan could not enter directory {root.joinpath(*step_rel)}"
                                )
                        except FileNotFoundError:
                            pass
                        except OSError as e:
                            _record_diag(
                                f"post-exit .git quarantine scan could not inspect {root.joinpath(*step_rel)}: {e}"
                            )
                        return None
                    nxt_fd, nxt_orig_mode = opened
                    if nxt_orig_mode is not None:
                        modes_to_restore.append((step_rel, nxt_orig_mode))
                    if temp_fd is not None:
                        os.close(temp_fd)
                    temp_fd = nxt_fd
                    cur_fd = nxt_fd
            except BaseException:
                if temp_fd is not None:
                    try:
                        os.close(temp_fd)
                    except OSError:
                        pass
                raise

            assert temp_fd is not None
            while len(fd_cache) >= max_cached_fds:
                _old_key, old_fd = fd_cache.popitem(last=False)
                try:
                    os.close(old_fd)
                except OSError:
                    pass
            fd_cache[rel_parts] = temp_fd
            return temp_fd

        queue: deque[tuple[str, ...]] = deque([()])
        try:
            while queue:
                rel_parts = queue.popleft()
                dirs_scanned += 1
                if dirs_scanned > max_dirs:
                    if not limit_warned:
                        limit_warned = True
                        _record_diag(
                            f"post-exit .git quarantine scan of {root} exceeded {max_dirs} directories; "
                            "inspect newly created subdirectories manually before running git."
                        )
                    break

                dir_fd = _get_or_open_rel(rel_parts)
                if dir_fd is None:
                    continue

                current_path = root.joinpath(*rel_parts) if rel_parts else root
                has_git = False
                subdir_names: list[str] = []
                try:
                    with os.scandir(dir_fd) as it:
                        for entry in it:
                            if entry.name == ".git":
                                has_git = True
                            elif entry.is_dir(follow_symlinks=False):
                                subdir_names.append(entry.name)
                except OSError as e:
                    _record_diag(
                        f"post-exit .git quarantine scan could not list {current_path}: {e}"
                    )
                    continue

                if has_git:
                    git_path = current_path / ".git"
                    norm_str = os.path.normpath(str(git_path))
                    if norm_str not in known_strs and norm_str not in seen_new:
                        seen_new.add(norm_str)
                        try:
                            pst = os.fstat(dir_fd)
                            if pst.st_uid == my_uid and (pst.st_mode & 0o200) == 0:
                                cur_mode = stat.S_IMODE(pst.st_mode)
                                modes_to_restore.append((rel_parts, cur_mode))
                                os.fchmod(dir_fd, cur_mode | 0o700)
                            dst_name = ".git.bui-quarantined"
                            suffix = 1
                            while True:
                                try:
                                    os.lstat(dst_name, dir_fd=dir_fd)
                                    dst_name = f".git.bui-quarantined.{suffix}"
                                    suffix += 1
                                except FileNotFoundError:
                                    break
                            os.rename(".git", dst_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                            q_path = current_path / dst_name
                            notes = _inspect_quarantined_git_notes(q_path)
                            quarantined.append((git_path, q_path, notes))
                        except OSError as e:
                            _record_diag(
                                f"could not quarantine new .git created in sandbox ({git_path}): {e}"
                            )

                for child_name in sorted(subdir_names):
                    queue.append((*rel_parts, child_name))
        finally:
            for cached_fd in fd_cache.values():
                try:
                    os.close(cached_fd)
                except OSError:
                    pass
            fd_cache.clear()
            # Restore any relaxed directory modes deepest-first using O_DIRECTORY|O_NOFOLLOW
            restored_seen: set[tuple[str, ...]] = set()
            o_dir = getattr(os, "O_DIRECTORY", 0)
            o_nofollow = getattr(os, "O_NOFOLLOW", 0)
            for rel_parts, orig_mode in reversed(modes_to_restore):
                if rel_parts in restored_seen:
                    continue
                restored_seen.add(rel_parts)
                if not rel_parts:
                    try:
                        os.fchmod(root_fd, orig_mode)
                    except OSError:
                        pass
                    continue
                cur = root_fd
                owned = False
                try:
                    for part in rel_parts:
                        nxt = os.open(part, os.O_RDONLY | o_dir | o_nofollow, dir_fd=cur)
                        if owned:
                            os.close(cur)
                        cur = nxt
                        owned = True
                    os.fchmod(cur, orig_mode)
                except OSError:
                    pass
                finally:
                    if owned:
                        try:
                            os.close(cur)
                        except OSError:
                            pass
            try:
                os.close(root_fd)
            except OSError:
                pass

    quarantined.sort(key=lambda item: item[0])
    return quarantined
