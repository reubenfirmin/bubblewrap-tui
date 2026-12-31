"""Git config, ``[include]`` / ``[includeIf]``, hook, and control-file inspection (#277, #312)."""

from __future__ import annotations

import os
import pwd
import re
import shlex
from pathlib import Path

from bui.core.model.errors import BuiError
from bui.core.primitives.path_policy import canonical_posix_path

_MAX_SUBMODULE_DIRS = 5_000
_MAX_INCLUDE_DEPTH = 10  # Match Git's MAX_INCLUDE_DEPTH in config.c (#312)
_MAX_COMMAND_NESTING_DEPTH = 4  # Fail closed when shell/wrapper nesting exceeds bound (#312)
_MAX_CONFIG_FILE_BYTES = 4 * 1024 * 1024
_MAX_SYMLINK_HOPS = 40

_SUSPICIOUS_GIT_KEYS = (
    "fsmonitor",
    "sshcommand",
    "hookspath",
    "pager",
    "editor",
    "askpass",
    "gitproxy",
    "textconv",
    "external",
    "clean",
    "smudge",
    "process",
    "driver",
    "credential.helper",
    "gpg.program",
)
_GIT_BOOL_LITERALS = frozenset({"true", "false", "1", "0", "yes", "no", "on", "off"})
_SHELL_BINARIES = frozenset({"sh", "bash", "dash", "zsh", "ash", "ksh", "mksh"})
_PREFIX_WRAPPERS = frozenset({"exec", "command", "builtin", "nohup", "eval", "time", "nice", "timeout"})
_EXEC_WRAPPERS = frozenset(
    {"env", "python", "python3", "node", "perl", "ruby", *_SHELL_BINARIES, *_PREFIX_WRAPPERS}
)


class GitProtectionError(BuiError):
    """Raised when ``.git`` protection encounters an unsafe layout it must fail closed on."""


def _normalize_lexical(path: Path) -> Path:
    """Normalize ``.`` and ``..`` components lexically without resolving symlinks."""
    return canonical_posix_path(path)


def _resolve_symlink_hops(path: Path, *, max_hops: int = _MAX_SYMLINK_HOPS) -> tuple[list[Path], Path]:
    """Resolve ``path`` component-by-component and hop-by-hop via ``os.readlink`` (#312).

    Returns ``(symlink_hops, final_target)`` where ``symlink_hops`` lists every
    actual symlink path dereferenced along the chain so callers can fail closed on
    any intermediate hop inside an RW mount without tripping on outside-RW system
    symlinks (e.g. ``/home -> /var/home``). Raises :class:`GitProtectionError` if
    symlink resolution exceeds ``max_hops``.
    """
    symlink_hops: list[Path] = []
    seen_hops: set[Path] = set()

    cur_target = _normalize_lexical(path)
    hops = 0
    while True:
        # Walk from root downward to find the first symlink component in cur_target
        parts = cur_target.parts
        if not parts:
            break
        prefix = Path(parts[0])
        symlink_idx: int | None = None
        for idx in range(1, len(parts)):
            prefix = prefix / parts[idx]
            try:
                if prefix.is_symlink():
                    symlink_idx = idx
                    break
            except OSError:
                break
        if symlink_idx is None:
            break

        hops += 1
        if hops > max_hops:
            raise GitProtectionError(
                f"Symlink resolution exceeded {max_hops} hops starting from {path} (possible symlink loop)."
            )
        norm_prefix = _normalize_lexical(prefix)
        if norm_prefix not in seen_hops:
            seen_hops.add(norm_prefix)
            symlink_hops.append(norm_prefix)
        try:
            raw_link = os.readlink(prefix)
        except OSError as e:
            raise GitProtectionError(f"Unable to readlink {prefix}: {e}") from e
        link_p = Path(raw_link)
        resolved_prefix = _normalize_lexical(
            link_p if link_p.is_absolute() else (prefix.parent / link_p)
        )
        remaining = parts[symlink_idx + 1 :]
        cur_target = _normalize_lexical(
            resolved_prefix.joinpath(*remaining) if remaining else resolved_prefix
        )

    return symlink_hops, cur_target


def _parse_git_config_text(text: str) -> list[tuple[str, str, str]]:
    """Character-level state-machine parser matching Git's ``config.c`` (#312).

    Handles:
    - UTF-8 BOM (``\\ufeff``) stripping at start of file
    - Comments (``#`` / ``;``) terminating strictly at EOL (ignoring trailing ``\\``)
    - Multiple ``[section]`` headers on one line (``[foo] [core]``)
    - ``[section "subsection"]`` and legacy ``[section.subsection]`` headers
    - Exact quoted-value whitespace preservation (never strips spaces inside ``"..."``)
    - Backslash line continuations (both inside and outside quotes) and escapes
    - Implicit boolean variables (``key`` without ``=``)
    """
    if text.startswith("\ufeff"):
        text = text[1:]
    # Real git config only treats CRLF (\r\n) as EOL; bare \r is preserved inside
    # quoted values/subsections and treated as horizontal whitespace unquoted (#342).
    text = text.replace("\r\n", "\n")

    n = len(text)
    i = 0
    current_section = ""
    items: list[tuple[str, str, str]] = []

    def _skip_comment(pos: int) -> int:
        while pos < n and text[pos] != "\n":
            pos += 1
        return pos

    def _is_sec_char(ch: str) -> bool:
        return ch.isascii() and (ch.isalnum() or ch in ("-", "."))

    def _is_key_char(ch: str) -> bool:
        return ch.isascii() and (ch.isalnum() or ch == "-")

    while i < n:
        ch = text[i]
        # Skip whitespace
        if ch in (" ", "\t", "\r", "\n", "\f", "\v"):
            i += 1
            continue
        # Comments terminate at EOL — a trailing backslash in a comment is NOT a continuation
        if ch in ("#", ";"):
            i = _skip_comment(i)
            continue
        # Section header: [section] or [section "subsection"] or [section.sub]
        if ch == "[":
            i += 1
            while i < n and text[i] in (" ", "\t", "\r"):
                i += 1
            sec_start = i
            while i < n and _is_sec_char(text[i]):
                i += 1
            raw_sec = text[sec_start:i]
            while i < n and text[i] in (" ", "\t", "\r"):
                i += 1
            # Optional quoted subsection
            if i < n and text[i] == '"':
                i += 1
                while i < n:
                    sc = text[i]
                    if sc == "\\" and i + 1 < n and text[i + 1] != "\n":
                        i += 2
                        continue
                    if sc == '"':
                        i += 1
                        break
                    if sc == "\n":
                        break
                    i += 1
                while i < n and text[i] in (" ", "\t", "\r"):
                    i += 1
            if i < n and text[i] == "]":
                i += 1
                if raw_sec:
                    # Legacy [section.subsection] uses the leading token as section name
                    current_section = raw_sec.split(".", 1)[0].lower()
            else:
                # Malformed header: advance to EOL
                i = _skip_comment(i)
            continue

        # Variable name: starts with ASCII letter, continues with [A-Za-z0-9-]
        if ch.isascii() and ch.isalpha():
            key_start = i
            while i < n and _is_key_char(text[i]):
                i += 1
            key = text[key_start:i].lower()
            while i < n and text[i] in (" ", "\t", "\r"):
                i += 1

            # Implicit boolean key (no '=')
            if i >= n or text[i] in ("\n", "#", ";"):
                if current_section:
                    items.append((current_section, key, "true"))
                if i < n and text[i] in ("#", ";"):
                    i = _skip_comment(i)
                continue

            if text[i] != "=":
                i = _skip_comment(i)
                continue

            # Parse value following Git's config.c parse_value() semantics
            i += 1  # consume '='
            while i < n and text[i] in (" ", "\t", "\r"):
                i += 1

            out: list[str] = []
            pending_space: list[str] = []
            in_quotes = False
            while i < n:
                vc = text[i]
                if not in_quotes:
                    if vc in (" ", "\t", "\r"):
                        pending_space.append(vc)
                        i += 1
                        continue
                    if vc == "\n":
                        i += 1
                        break
                    if vc in ("#", ";"):
                        i = _skip_comment(i)
                        break
                    if vc == "\\":
                        if i + 1 < n and text[i + 1] == "\n":
                            # Line continuation outside quotes
                            i += 2
                            continue
                        if pending_space:
                            out.extend(pending_space)
                            pending_space.clear()
                        if i + 1 < n:
                            nxt = text[i + 1]
                            if nxt == "n":
                                out.append("\n")
                            elif nxt == "t":
                                out.append("\t")
                            elif nxt == "b":
                                out.append("\b")
                            else:
                                out.append(nxt)
                            i += 2
                        else:
                            i += 1
                        continue
                    if vc == '"':
                        if pending_space:
                            out.extend(pending_space)
                            pending_space.clear()
                        in_quotes = True
                        i += 1
                        continue
                    if pending_space:
                        out.extend(pending_space)
                        pending_space.clear()
                    out.append(vc)
                    i += 1
                else:
                    if vc == "\\":
                        if i + 1 < n and text[i + 1] == "\n":
                            # Line continuation inside quotes
                            i += 2
                            continue
                        if i + 1 < n:
                            nxt = text[i + 1]
                            if nxt == "n":
                                out.append("\n")
                            elif nxt == "t":
                                out.append("\t")
                            elif nxt == "b":
                                out.append("\b")
                            else:
                                out.append(nxt)
                            i += 2
                        else:
                            i += 1
                        continue
                    if vc == '"':
                        in_quotes = False
                        i += 1
                        continue
                    if vc == "\n":
                        # Unterminated quote ends at EOL
                        i += 1
                        break
                    # Inside quotes: spaces/tabs/#/; are emitted verbatim (never stripped!)
                    out.append(vc)
                    i += 1

            if current_section:
                items.append((current_section, key, "".join(out)))
            continue

        # Unexpected character: skip to EOL
        i = _skip_comment(i)

    return items


def _strip_git_config_value(raw: str) -> str:
    """Parse a single git-config scalar value via the ``config.c`` parser (#312)."""
    parsed = _parse_git_config_text(f"[s]\nk = {raw}\n")
    return parsed[0][2] if parsed else ""


def _iter_git_config_items(config_file: Path) -> list[tuple[str, str, str]]:
    """Parse ``config_file`` into ``(section, key, value)`` tuples matching Git's ``config.c`` (#312)."""
    try:
        st = config_file.stat()
        if st.st_size > _MAX_CONFIG_FILE_BYTES:
            raise GitProtectionError(
                f"Git config {config_file} exceeds {_MAX_CONFIG_FILE_BYTES} bytes; refusing fail-closed."
            )
        # Read raw bytes so Python universal-newlines translation never converts bare \r into \n (#342).
        text = config_file.read_bytes().decode("utf-8", errors="replace")
    except GitProtectionError:
        raise
    except OSError as e:
        raise GitProtectionError(f"Unable to read git config {config_file}: {e}") from e

    return _parse_git_config_text(text)


def _resolve_git_config_path(raw: str, base_dir: Path, config_file: Path) -> Path:
    """Resolve a git-config path value (handling ``~``, ``~/``, ``~user/``, absolute, and relative paths, #312)."""
    if raw == "~" or raw.startswith("~/"):
        try:
            home = Path.home()
        except RuntimeError as e:
            raise GitProtectionError(
                f"Cannot expand '~' in git config path {raw!r} ({config_file}): {e}"
            ) from e
        target = home if raw == "~" else home / raw[2:]
    elif raw.startswith("~"):
        slash = raw.find("/")
        username = raw[1:] if slash == -1 else raw[1:slash]
        rest = "" if slash == -1 else raw[slash + 1 :]
        if username:
            try:
                pw_home = Path(pwd.getpwnam(username).pw_dir)
                target = pw_home / rest if rest else pw_home
            except KeyError:
                target = base_dir / raw
        else:
            target = base_dir / raw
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


def _iter_git_dir_control_entries(git_dir: Path) -> list[tuple[Path, str]]:
    """Enumerate sensitive git control paths inside ``git_dir`` (direct, info, worktrees, modules)."""
    entries_out: list[tuple[Path, str]] = []
    for name in ("config", "hooks", "config.worktree", "commondir", "info", "worktrees", "modules"):
        entries_out.append((git_dir / name, "git control entry"))

    for info_name in ("attributes", "exclude"):
        entries_out.append((git_dir / "info" / info_name, "git info file"))

    worktrees_dir = git_dir / "worktrees"
    if worktrees_dir.is_dir() and not worktrees_dir.is_symlink():
        try:
            wt_children = sorted(worktrees_dir.iterdir())
        except OSError as e:
            raise GitProtectionError(f"Unable to inspect {worktrees_dir}: {e}") from e
        for wt in wt_children:
            entries_out.append((wt, "git worktree entry"))
            if wt.is_symlink() or not wt.is_dir():
                continue
            for fname in ("gitdir", "config.worktree", "commondir"):
                entries_out.append((wt / fname, "git worktree file"))

    modules_dir = git_dir / "modules"
    if modules_dir.is_dir() and not modules_dir.is_symlink():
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
                    entries_out.append((child, "submodule git entry"))
                elif entry.name not in ("objects", "refs", "logs", "info", "worktrees"):
                    if entry.is_symlink():
                        entries_out.append((child, "submodule directory"))
                    elif entry.is_dir(follow_symlinks=False):
                        stack.append(child)

    return entries_out


def _validate_git_dir_symlinks(git_dir: Path) -> None:
    """Fail closed if sensitive entries inside an in-workspace ``git_dir`` are symlinks."""
    for candidate, desc in _iter_git_dir_control_entries(git_dir):
        if candidate.is_symlink():
            raise GitProtectionError(
                f"Refusing to mount repository with symlinked {desc}: {candidate}"
            )


def _collect_config_files_in_git_dir(git_dir: Path) -> list[tuple[Path, Path | None, bool]]:
    """Return ``(config_file, specific_repo_root_or_None, allow_relative_when_root_none)`` (#312).

    Direct configs of ``git_dir`` resolve relative targets against ``git_dir``'s own
    repo root (``allow_relative_when_root_none=True``). Nested worktree/submodule
    configs whose own root could not be determined are still returned (never dropped)
    with ``allow_relative_when_root_none=False`` so their ``[include]`` directives and
    absolute/``~`` execution targets are always inspected without falsely resolving
    submodule-relative paths against the parent repository root.
    """
    configs: list[tuple[Path, Path | None, bool]] = []
    for fname in ("config", "config.worktree"):
        candidate = git_dir / fname
        if candidate.is_file():
            configs.append((candidate, None, True))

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
                                raw_content = wt_gitdir.read_bytes().decode("utf-8", errors="replace")
                                raw_wt = raw_content.split("\n", 1)[0].rstrip("\r") if raw_content else ""
                                if raw_wt:
                                    wt_p = Path(raw_wt)
                                    wt_resolved = _normalize_lexical(
                                        wt_p if wt_p.is_absolute() else (wt / wt_p)
                                    )
                                    wt_root = wt_resolved.parent
                            except OSError:
                                pass
                        # Always include wt_cfg even when wt_root is None (#312)
                        configs.append((wt_cfg, wt_root, wt_root is not None))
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
                # Never swallow GitProtectionError (#312)
                for sec, key, val in _iter_git_config_items(mod_cfg):
                    if sec == "core" and key == "worktree" and val:
                        mod_root = _resolve_git_config_path(val, current, mod_cfg)
                        break
            # Always include submodule configs even when core.worktree is absent (#312)
            for fname in ("config", "config.worktree"):
                candidate = current / fname
                if candidate.is_file():
                    configs.append((candidate, mod_root, mod_root is not None))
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


def _split_shell_segments(raw_cmd: str) -> list[str]:
    """Split a shell command string on top-level unquoted ``;``, ``&&``, ``||``, ``|``, ``&``, and ``\\n`` (#312, #342).

    Tracks single/double quotes, backticks, and nested ``$(...)`` subshells so
    compound commands inside command substitutions (e.g. ``echo $(./evil.sh && true)``)
    stay intact within their enclosing segment.
    """
    segments: list[str] = []
    buf: list[str] = []
    # Stack frames track nested $(...) subshell quoting separately from outer quoting.
    # Each frame is [in_single, in_double, in_backtick, extra_paren_depth].
    frames: list[list[int | bool]] = [[False, False, False, 0]]
    i = 0
    n = len(raw_cmd)
    while i < n:
        in_single, in_double, in_backtick, extra_parens = frames[-1]
        ch = raw_cmd[i]
        if ch == "\\" and not in_single and i + 1 < n:
            buf.append(ch)
            buf.append(raw_cmd[i + 1])
            i += 2
            continue
        if not in_single and not in_backtick and ch == "$" and i + 1 < n and raw_cmd[i + 1] == "(":
            buf.append("$(")
            frames.append([False, False, False, 0])
            i += 2
            continue
        if ch == "'" and not in_double and not in_backtick:
            frames[-1][0] = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single and not in_backtick:
            frames[-1][1] = not in_double
            buf.append(ch)
            i += 1
            continue
        if ch == "`" and not in_single:
            frames[-1][2] = not in_backtick
            buf.append(ch)
            i += 1
            continue
        if len(frames) > 1 and not in_single and not in_double and not in_backtick:
            if ch == "(":
                frames[-1][3] = int(extra_parens) + 1
                buf.append(ch)
                i += 1
                continue
            if ch == ")":
                if int(extra_parens) > 0:
                    frames[-1][3] = int(extra_parens) - 1
                else:
                    frames.pop()
                buf.append(ch)
                i += 1
                continue
        if len(frames) == 1 and not in_single and not in_double and not in_backtick:
            if ch in (";", "\n"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                i += 1
                continue
            if ch in ("&", "|"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                if i + 1 < n and raw_cmd[i + 1] == ch:
                    i += 2
                else:
                    i += 1
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _extract_subshell_inners(segment: str) -> list[str]:
    """Extract top-level ``$(...)`` and `` `...` `` command substitution bodies (#312, #342).

    Respects single/double quoting and backslash escapes, and fails closed with
    :class:`GitProtectionError` on unterminated ``$(...)`` or backticks.
    """
    inners: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if ch == "\\" and not in_single and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        if not in_single and ch == "$" and i + 1 < n and segment[i + 1] == "(":
            start = i + 2
            j = start
            sub_frames: list[list[int | bool]] = [[False, False, False, 0]]
            while j < n and sub_frames:
                s_single, s_double, s_bt, s_paren = sub_frames[-1]
                c = segment[j]
                if c == "\\" and not s_single and j + 1 < n:
                    j += 2
                    continue
                if not s_single and not s_bt and c == "$" and j + 1 < n and segment[j + 1] == "(":
                    sub_frames.append([False, False, False, 0])
                    j += 2
                    continue
                if c == "'" and not s_double and not s_bt:
                    sub_frames[-1][0] = not s_single
                    j += 1
                    continue
                if c == '"' and not s_single and not s_bt:
                    sub_frames[-1][1] = not s_double
                    j += 1
                    continue
                if c == "`" and not s_single:
                    sub_frames[-1][2] = not s_bt
                    j += 1
                    continue
                if not s_single and not s_double and not s_bt:
                    if c == "(":
                        sub_frames[-1][3] = int(s_paren) + 1
                        j += 1
                        continue
                    if c == ")":
                        if int(s_paren) > 0:
                            sub_frames[-1][3] = int(s_paren) - 1
                        else:
                            sub_frames.pop()
                            if not sub_frames:
                                inners.append(segment[start:j])
                                j += 1
                                break
                        j += 1
                        continue
                j += 1
            if sub_frames:
                raise GitProtectionError(
                    "Unable to parse Git execution directive safely: unterminated $(...) subshell."
                )
            i = j
            continue
        if not in_single and ch == "`":
            start = i + 1
            j = start
            closed = False
            while j < n:
                if segment[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if segment[j] == "`":
                    inners.append(segment[start:j])
                    closed = True
                    j += 1
                    break
                j += 1
            if not closed:
                raise GitProtectionError(
                    "Unable to parse Git execution directive safely: unterminated backtick subshell."
                )
            i = j
            continue
        i += 1
    return inners


def _is_shell_dash_c_flag(tok: str) -> bool:
    """Return True if ``tok`` is a shell short-option cluster containing ``-c`` (e.g. ``-c``, ``-lc``, ``-ec``)."""
    return tok.startswith("-") and not tok.startswith("--") and len(tok) >= 2 and "c" in tok[1:]


def _extract_single_segment_candidates(segment: str, *, _depth: int) -> list[tuple[str, bool]]:
    try:
        tokens = shlex.split(segment)
    except ValueError as e:
        raise GitProtectionError(
            f"Unable to parse Git execution directive safely (malformed quoting): {e}"
        ) from e

    candidates: list[tuple[str, bool]] = []
    idx = 0
    # Skip leading VAR=val assignments and prefix wrappers (exec, command, nohup, nice, timeout, ...)
    while idx < len(tokens):
        tok = tokens[idx]
        if "=" in tok and not tok.startswith(("/", ".", "~")):
            idx += 1
            continue
        base = Path(tok).name
        if base in _PREFIX_WRAPPERS:
            idx += 1
            # Handle options/args to prefix wrappers
            if base == "eval" and idx < len(tokens):
                candidates.extend(
                    _extract_command_path_candidates(" ".join(tokens[idx:]), _depth=_depth + 1)
                )
                return candidates
            if base == "nice":
                while idx < len(tokens) and tokens[idx].startswith("-"):
                    if tokens[idx] in ("-n", "--adjustment") and idx + 1 < len(tokens):
                        idx += 2
                    else:
                        idx += 1
                continue
            if base == "timeout":
                while idx < len(tokens) and tokens[idx].startswith("-"):
                    if tokens[idx] in ("-k", "-s", "--kill-after", "--signal") and idx + 1 < len(tokens):
                        idx += 2
                    else:
                        idx += 1
                if idx < len(tokens):
                    idx += 1  # duration argument
                continue
            while idx < len(tokens) and tokens[idx].startswith("-"):
                if tokens[idx] == "--":
                    idx += 1
                    break
                if tokens[idx] in ("-a",) and idx + 1 < len(tokens):
                    idx += 2
                else:
                    idx += 1
            continue
        break

    if idx >= len(tokens):
        return candidates

    first = tokens[idx]
    first_base = Path(first).name
    is_first_pathlike = "/" in first or first.startswith((".", "~"))

    if first_base == "env":
        pos = idx + 1
        while pos < len(tokens):
            tok = tokens[pos]
            if tok == "--":
                pos += 1
                if pos < len(tokens):
                    candidates.extend(
                        _extract_command_path_candidates(shlex.join(tokens[pos:]), _depth=_depth + 1)
                    )
                break
            if tok in ("-S", "--split-string") and pos + 1 < len(tokens):
                candidates.extend(
                    _extract_command_path_candidates(tokens[pos + 1], _depth=_depth + 1)
                )
                pos += 2
                continue
            if tok.startswith("--split-string="):
                candidates.extend(
                    _extract_command_path_candidates(tok.split("=", 1)[1], _depth=_depth + 1)
                )
                pos += 1
                continue
            if tok.startswith("-S") and len(tok) > 2:
                candidates.extend(
                    _extract_command_path_candidates(tok[2:], _depth=_depth + 1)
                )
                pos += 1
                continue
            if tok in ("-u", "-C", "--unset", "--chdir") and pos + 1 < len(tokens):
                pos += 2
                continue
            if tok.startswith("-") or ("=" in tok and not tok.startswith(("/", ".", "~"))):
                pos += 1
                continue
            # Delegate remaining command argv recursively so primary local flag is preserved
            candidates.extend(
                _extract_command_path_candidates(shlex.join(tokens[pos:]), _depth=_depth + 1)
            )
            break
        return candidates

    if first_base in _SHELL_BINARIES:
        pos = idx + 1
        found_primary = False
        while pos < len(tokens):
            tok = tokens[pos]
            if tok == "--":
                pos += 1
                continue
            if _is_shell_dash_c_flag(tok) and pos + 1 < len(tokens):
                candidates.extend(
                    _extract_command_path_candidates(tokens[pos + 1], _depth=_depth + 1)
                )
                pos += 2
                continue
            if tok in ("-o", "+o") and pos + 1 < len(tokens):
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
        return candidates

    if first_base in _EXEC_WRAPPERS:
        pos = idx + 1
        found_primary = False
        while pos < len(tokens):
            tok = tokens[pos]
            if tok == "-c" and pos + 1 < len(tokens):
                candidates.extend(
                    _extract_command_path_candidates(tokens[pos + 1], _depth=_depth + 1)
                )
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
        return candidates

    if is_first_pathlike:
        candidates.append((first, True))
    for tok in tokens[idx + 1 :]:
        if tok.startswith("-"):
            continue
        if "/" in tok or tok.startswith((".", "~")):
            candidates.append((tok, False))
    return candidates


def _extract_command_path_candidates(raw_cmd: str, *, _depth: int = 0) -> list[tuple[str, bool]]:
    """Extract ``(token, is_primary_local)`` candidates from Git execution directives (#247, #312, #342).

    Handles shell separators (``;``, ``&&``, ``||``, ``|``), subshells (``$(...)``,
    backticks), ``env -S`` / ``env --``, combined shell flags (``bash -lc``), and
    prefix wrappers (``exec``, ``command``, ``nohup``, ``timeout``).

    Fails closed with :class:`GitProtectionError` on malformed quoting,
    unterminated subshells, or exhausted nesting depth.
    """
    if _depth > _MAX_COMMAND_NESTING_DEPTH:
        raise GitProtectionError(
            f"Git execution directive exceeds maximum nesting depth ({_MAX_COMMAND_NESTING_DEPTH}); "
            "refusing to leave potentially nested command targets unprotected."
        )
    if not raw_cmd:
        return []
    candidates: list[tuple[str, bool]] = []
    for seg in _split_shell_segments(raw_cmd):
        candidates.extend(_extract_single_segment_candidates(seg, _depth=_depth))
        for inner in _extract_subshell_inners(seg):
            if inner:
                candidates.extend(
                    _extract_command_path_candidates(inner, _depth=_depth + 1)
                )
    return candidates
