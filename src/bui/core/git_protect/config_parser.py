"""Git config, ``[include]`` / ``[includeIf]``, hook, and control-file inspection (#277)."""

from __future__ import annotations

import os
import re
import shlex
from pathlib import Path

from bui.core.model.errors import BuiError
from bui.core.primitives.path_policy import canonical_posix_path

_MAX_SUBMODULE_DIRS = 5_000
_MAX_INCLUDE_DEPTH = 5

_SECTION_RE = re.compile(r'^\s*\[\s*([A-Za-z0-9-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]')
_KEYVAL_RE = re.compile(r"^\s*([A-Za-z0-9-]+)\s*=\s*(.*)$")
_SUSPICIOUS_GIT_KEYS = (
    "fsmonitor",
    "sshcommand",
    "hookspath",
    "pager",
    "core.editor",
    "credential.helper",
)
_GIT_BOOL_LITERALS = frozenset({"true", "false", "1", "0", "yes", "no", "on", "off"})
_EXEC_WRAPPERS = frozenset(
    {"env", "sh", "bash", "dash", "zsh", "python", "python3", "node", "perl", "ruby"}
)


class GitProtectionError(BuiError):
    """Raised when ``.git`` protection encounters an unsafe layout it must fail closed on."""


def _normalize_lexical(path: Path) -> Path:
    """Normalize ``.`` and ``..`` components lexically without resolving symlinks."""
    return canonical_posix_path(path)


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
