"""Git config, ``[include]`` / ``[includeIf]``, hook, and control-file inspection (#277, #312)."""

from __future__ import annotations

import os
import pwd
import re
import shlex
import stat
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
    "difffilter",
    "recentobjectshook",
    "packobjectshook",
    "alternaterefscommand",
    "templatedir",
    "imap.tunnel",
    "smtpserver",
    "trailer",
    "browser",
)
BARE_GIT_CONTROL_NAMES = (
    "HEAD",
    "config",
    "config.worktree",
    "commondir",
    "hooks",
    "info",
    "modules",
    "worktrees",
)
BARE_GIT_QUARANTINE_NAMES = (
    "HEAD",
    "config",
    "config.worktree",
    "commondir",
    "hooks",
)
_BARE_GIT_CONFIG_READ_CAP = 65_536
_BARE_GIT_CONFIG_SECTION_RE = re.compile(
    r"(?m)^\s*\[\s*(?:core|remote|branch|include|includeif|filter|diff|merge|"
    r"mergetool|difftool|credential|gpg|alias|user|init|submodule|pack|gc|"
    r"http|url|fetch|push|pull|receive|uploadpack|sendemail|pager|interactive|"
    r"trailer|imap|browser|man|web|gui|sequence)\b[^\]]*\]",
    re.IGNORECASE,
)
_INLINE_PATH_LITERAL_RE = re.compile(
    r"""(?<![A-Za-z0-9_])((?:\.\.?/|~/|/)[^\s'"`();,&|<>]+)""",
)
_GIT_BOOL_LITERALS = frozenset({"true", "false", "1", "0", "yes", "no", "on", "off"})
_SHELL_BINARIES = frozenset({"sh", "bash", "dash", "zsh", "ash", "ksh", "mksh"})
_PREFIX_WRAPPERS = frozenset({"exec", "command", "builtin", "nohup", "eval", "time", "nice", "timeout"})
_SCRIPT_RUNTIMES = frozenset({"python", "python3", "node", "perl", "ruby"})
_EXEC_WRAPPERS = frozenset({"env", *_SCRIPT_RUNTIMES, *_SHELL_BINARIES, *_PREFIX_WRAPPERS})
_COLON_PATH_ENV_VARS = frozenset({"LD_LIBRARY_PATH", "PYTHONPATH", "GIT_EXEC_PATH"})
_SINGLE_PATH_ENV_VARS = frozenset({
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "LD_PRELOAD",
    "GIT_TEMPLATE_DIR",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_SSH",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
})
_SSH_EXEC_OPTION_NAMES = frozenset({
    "proxycommand",
    "localcommand",
    "knownhostscommand",
    "remotecommand",
})
_GITDIR_INTERNAL_SKIP_SUBDIRS = frozenset({
    "hooks",
    "objects",
    "refs",
    "logs",
    "info",
    "worktrees",
    "branches",
    "rr-cache",
})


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
                        # Match Git config.c:parse_value(): never accumulate leading
                        # whitespace before the first emitted character (including
                        # after line continuations or leading empty "" quotes, #350).
                        if out:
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


def _looks_like_git_config_bytes(raw: bytes) -> bool:
    """Return True if ``raw`` contains a Git-structured ``[section]`` header."""
    if not raw:
        return False
    text = raw.decode("utf-8", errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    return _BARE_GIT_CONFIG_SECTION_RE.search(text) is not None


def _read_bounded_file_fd(dir_fd: int, name: str, max_bytes: int = _BARE_GIT_CONFIG_READ_CAP) -> bytes | None:
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    fd: int | None = None
    try:
        fd = os.open(name, os.O_RDONLY | o_nofollow | o_nonblock, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(fd, min(8192, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


_GIT_HEAD_OID_PREFIX_RE = re.compile(rb"^[0-9a-fA-F]{40}")
_GIT_REFLOG_LINE_RE = re.compile(rb"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})? [0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})? ")


def _looks_like_git_head_bytes(raw: bytes) -> bool:
    """Return True if ``raw`` matches Git's ``setup.c:validate_headref()`` (#347).

    Matches ``ref:`` followed by any ASCII whitespace (including ``\\n``/``\\r``) and
    a non-empty target, or a 40/64-hex OID prefix (matching ``get_oid_hex_any()``
    regardless of trailing whitespace or extra lines).
    """
    if not raw:
        return False
    if raw.startswith(b"ref:"):
        return bool(raw[4:].strip())
    return bool(_GIT_HEAD_OID_PREFIX_RE.match(raw))


def _looks_like_git_reflog_bytes(raw: bytes) -> bool:
    """Return True if ``raw`` begins with a Git reflog entry (``<old-oid> <new-oid> ...``, #347)."""
    return bool(_GIT_REFLOG_LINE_RE.match(raw))


def is_bare_git_dir_fd(dir_fd: int, *, dir_name: str = "") -> bool:
    """Return True if pinned ``dir_fd`` has a bare Git repository layout (#347).

    Matches directories (other than ``.git`` itself) containing a ``validate_headref()``-
    compatible (or symlinked/unreadable) ``HEAD`` alongside:
    - unconditionally any strong Git marker (``objects/``, ``hooks/``, ``commondir``, or
      Git-structured/symlinked/unreadable ``config``), catching weaponized ``<bare>/logs/``
      as well as planted bare repos with non-canonical ``HEAD`` formatting; or
    - ``refs/`` alone when ``HEAD`` is not a reflog entry (avoiding false positives on
      legitimate ``<bare>/logs/`` reflog directories containing ``logs/HEAD`` + ``logs/refs/``).
    """
    if dir_name == ".git":
        return False
    try:
        hst = os.lstat("HEAD", dir_fd=dir_fd)
    except OSError:
        return False
    if not (stat.S_ISREG(hst.st_mode) or stat.S_ISLNK(hst.st_mode)):
        return False
    head_is_reflog = False
    if stat.S_ISREG(hst.st_mode):
        head_raw = _read_bounded_file_fd(dir_fd, "HEAD")
        # Fail closed if HEAD is unreadable (e.g. chmod 000 planted repo); reject non-HEAD text/empty.
        if head_raw is not None:
            if not _looks_like_git_head_bytes(head_raw):
                return False
            head_is_reflog = _looks_like_git_reflog_bytes(head_raw)

    # Strong structural markers: treat as bare repo even if HEAD is reflog-formatted
    # (catches attacker weaponizing writable <bare>/logs/ by planting objects/ or config).
    for sub in ("objects", "hooks"):
        try:
            sst = os.lstat(sub, dir_fd=dir_fd)
            if stat.S_ISDIR(sst.st_mode) or stat.S_ISLNK(sst.st_mode):
                return True
        except OSError:
            pass

    try:
        cst = os.lstat("commondir", dir_fd=dir_fd)
        if stat.S_ISREG(cst.st_mode) or stat.S_ISLNK(cst.st_mode):
            return True
    except OSError:
        pass

    try:
        cfg_st = os.lstat("config", dir_fd=dir_fd)
        if stat.S_ISLNK(cfg_st.st_mode):
            return True
        if stat.S_ISREG(cfg_st.st_mode):
            raw = _read_bounded_file_fd(dir_fd, "config")
            if raw is None or _looks_like_git_config_bytes(raw):
                return True
    except OSError:
        pass

    # Weak refs/-only heuristic: skip legitimate reflog dirs (logs/HEAD + logs/refs/).
    if not head_is_reflog:
        try:
            rst = os.lstat("refs", dir_fd=dir_fd)
            if stat.S_ISDIR(rst.st_mode) or stat.S_ISLNK(rst.st_mode):
                return True
        except OSError:
            pass

    return False


def is_bare_git_dir(dir_path: Path) -> bool:
    """Return True if ``dir_path`` has a bare Git repository layout (#347)."""
    if dir_path.name == ".git":
        return False
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd: int | None = None
    try:
        fd = os.open(str(dir_path), os.O_RDONLY | o_dir | o_nofollow)
        return is_bare_git_dir_fd(fd, dir_name=dir_path.name)
    except OSError:
        return False
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _is_git_dir_layout(path: Path) -> bool:
    """Return True if ``path`` looks like a gitdir (used to scope internal-dir skips under ``modules/``, #380)."""
    for marker in ("HEAD", "config", "commondir"):
        try:
            if os.path.lexists(path / marker):
                return True
        except OSError:
            continue
    return False


def _iter_submodule_git_dirs(modules_dir: Path) -> tuple[list[Path], list[tuple[Path, str]]]:
    """Walk ``modules_dir`` returning ``(submodule_git_dirs, symlinked_entries)`` (#380).

    Only skips Git internal storage subdirs (``objects``, ``refs``, ``logs``,
    ``info``, ``hooks``, ``worktrees``, ``branches``) when ``current`` is itself
    a submodule gitdir, so submodules literally named ``logs``/``info``/``hooks``
    are never skipped.
    """
    git_dirs: list[Path] = []
    symlink_entries: list[tuple[Path, str]] = []
    if not modules_dir.is_dir() or modules_dir.is_symlink():
        return git_dirs, symlink_entries

    stack: list[Path] = [modules_dir]
    visited = 0
    while stack:
        current = stack.pop()
        visited += 1
        if visited > _MAX_SUBMODULE_DIRS:
            raise GitProtectionError(
                f"Git submodule inspection of {modules_dir} exceeded {_MAX_SUBMODULE_DIRS} directories."
            )
        is_sub_gitdir = current != modules_dir and _is_git_dir_layout(current)
        if is_sub_gitdir:
            git_dirs.append(current)
        try:
            with os.scandir(current) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as e:
            raise GitProtectionError(f"Unable to inspect {current}: {e}") from e
        for entry in entries:
            child = current / entry.name
            if is_sub_gitdir:
                if entry.name in ("HEAD", "config", "hooks", "config.worktree", "commondir", "info", "worktrees", "modules"):
                    if entry.is_symlink():
                        symlink_entries.append((child, "submodule git entry"))
                    elif entry.name == "modules" and entry.is_dir(follow_symlinks=False):
                        stack.append(child)
                    continue
                if entry.name in _GITDIR_INTERNAL_SKIP_SUBDIRS:
                    continue
                continue
            # Namespace container directory (e.g. .git/modules or .git/modules/vendor):
            # NEVER skip submodule names like logs/info/hooks/objects/refs/worktrees (#380).
            if entry.is_symlink():
                symlink_entries.append((child, "submodule directory"))
            elif entry.is_dir(follow_symlinks=False):
                stack.append(child)
    return git_dirs, symlink_entries


def _iter_worktrees_control_entries(worktrees_dir: Path, entries_out: list[tuple[Path, str]]) -> None:
    if not worktrees_dir.is_dir() or worktrees_dir.is_symlink():
        return
    try:
        wt_children = sorted(worktrees_dir.iterdir())
    except OSError as e:
        raise GitProtectionError(f"Unable to inspect {worktrees_dir}: {e}") from e
    for wt in wt_children:
        entries_out.append((wt, "git worktree entry"))
        if wt.is_symlink() or not wt.is_dir():
            continue
        for fname in ("HEAD", "gitdir", "config.worktree", "commondir"):
            entries_out.append((wt / fname, "git worktree file"))


def _iter_git_dir_control_entries(git_dir: Path) -> list[tuple[Path, str]]:
    """Enumerate sensitive git control paths inside ``git_dir`` (direct, info, worktrees, modules)."""
    entries_out: list[tuple[Path, str]] = []
    for name in BARE_GIT_CONTROL_NAMES:
        entries_out.append((git_dir / name, "git control entry"))

    for info_name in ("attributes", "exclude"):
        entries_out.append((git_dir / "info" / info_name, "git info file"))

    _iter_worktrees_control_entries(git_dir / "worktrees", entries_out)

    sub_git_dirs, sub_symlinks = _iter_submodule_git_dirs(git_dir / "modules")
    entries_out.extend(sub_symlinks)
    for sub_gd in sub_git_dirs:
        for fname in ("HEAD", "config", "hooks", "config.worktree", "commondir", "info", "worktrees"):
            entries_out.append((sub_gd / fname, "submodule git entry"))
        for info_name in ("attributes", "exclude"):
            entries_out.append((sub_gd / "info" / info_name, "submodule git info file"))
        _iter_worktrees_control_entries(sub_gd / "worktrees", entries_out)

    return entries_out


def _validate_git_dir_symlinks(git_dir: Path) -> None:
    """Fail closed if sensitive entries inside an in-workspace ``git_dir`` are symlinks."""
    for candidate, desc in _iter_git_dir_control_entries(git_dir):
        if candidate.is_symlink():
            raise GitProtectionError(
                f"Refusing to mount repository with symlinked {desc}: {candidate}"
            )


def _collect_worktree_configs(
    worktrees_dir: Path,
    configs: list[tuple[Path, Path | None, bool]],
) -> None:
    if not worktrees_dir.is_dir() or worktrees_dir.is_symlink():
        return
    try:
        for wt in sorted(worktrees_dir.iterdir()):
            if wt.is_dir() and not wt.is_symlink():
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


def _collect_config_files_in_git_dir(git_dir: Path) -> list[tuple[Path, Path | None, bool]]:
    """Return ``(config_file, specific_repo_root_or_None, allow_relative_when_root_none)`` (#312, #380)."""
    configs: list[tuple[Path, Path | None, bool]] = []
    for fname in ("config", "config.worktree"):
        candidate = git_dir / fname
        if candidate.is_file():
            configs.append((candidate, None, True))

    _collect_worktree_configs(git_dir / "worktrees", configs)

    sub_git_dirs, _ = _iter_submodule_git_dirs(git_dir / "modules")
    for current in sub_git_dirs:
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
        # Traverse submodule worktrees/* too (#380)
        _collect_worktree_configs(current / "worktrees", configs)

    return configs


def _collect_hooks_dirs_in_git_dir(git_dir: Path) -> list[Path]:
    """Return ``hooks`` directories inside ``git_dir`` and its ``modules/**`` (#247, #380)."""
    hooks_dirs: list[Path] = []
    root_hooks = git_dir / "hooks"
    if root_hooks.exists() or root_hooks.is_symlink():
        hooks_dirs.append(root_hooks)

    sub_git_dirs, _ = _iter_submodule_git_dirs(git_dir / "modules")
    for current in sub_git_dirs:
        mod_hooks = current / "hooks"
        if mod_hooks.exists() or mod_hooks.is_symlink():
            hooks_dirs.append(mod_hooks)

    return hooks_dirs


def _collect_commondir_files_in_git_dir(git_dir: Path) -> list[Path]:
    """Return ``commondir`` files in ``git_dir``, its ``worktrees/*``, and ``modules/**`` (#380)."""
    commondirs: list[Path] = []
    root_common = git_dir / "commondir"
    if root_common.is_file():
        commondirs.append(root_common)

    def _add_worktree_commondirs(worktrees_dir: Path) -> None:
        if not worktrees_dir.is_dir() or worktrees_dir.is_symlink():
            return
        try:
            for wt in sorted(worktrees_dir.iterdir()):
                if wt.is_symlink() or not wt.is_dir():
                    continue
                wt_common = wt / "commondir"
                if wt_common.is_file():
                    commondirs.append(wt_common)
        except OSError as e:
            raise GitProtectionError(f"Unable to inspect {worktrees_dir}: {e}") from e

    _add_worktree_commondirs(git_dir / "worktrees")

    sub_git_dirs, _ = _iter_submodule_git_dirs(git_dir / "modules")
    for current in sub_git_dirs:
        mod_common = current / "commondir"
        if mod_common.is_file():
            commondirs.append(mod_common)
        _add_worktree_commondirs(current / "worktrees")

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


def _extract_env_assignment_candidates(
    tok: str,
    *,
    _depth: int,
) -> list[tuple[str, bool]]:
    """Inspect ``VAR=VALUE`` assignments in Git exec directives for PATH/loader/shell hijacks (#380)."""
    var, val = tok.split("=", 1)
    out: list[tuple[str, bool]] = []
    if var == "PATH":
        for comp in val.split(":"):
            stripped = comp.strip()
            if stripped in ("", "."):
                raise GitProtectionError(
                    f"Git execution directive adds current directory to PATH ({tok!r}); refusing fail-closed."
                )
            if stripped in ("$PATH", "${PATH}"):
                continue
            if "$" in stripped or "`" in stripped:
                raise GitProtectionError(
                    f"Git execution directive uses dynamic PATH component ({tok!r}); refusing fail-closed."
                )
            if "/" in stripped or stripped.startswith((".", "~")):
                out.append((stripped, True))
        return out
    if var == "GIT_SSH_COMMAND" and val:
        return _extract_command_path_candidates(val, _depth=_depth + 1)
    if var in _COLON_PATH_ENV_VARS:
        for comp in val.split(":"):
            stripped = comp.strip()
            if not stripped or stripped in (f"${var}", f"${{{var}}}"):
                continue
            if stripped == "." or "$" in stripped or "`" in stripped:
                raise GitProtectionError(
                    f"Git execution directive sets dynamic/CWD {var} ({tok!r}); refusing fail-closed."
                )
            if "/" in stripped or stripped.startswith((".", "~")):
                out.append((stripped, True))
        return out
    if var in _SINGLE_PATH_ENV_VARS and val:
        if "$" in val or "`" in val:
            raise GitProtectionError(
                f"Git execution directive sets dynamic {var} ({tok!r}); refusing fail-closed."
            )
        if "/" in val or val.startswith((".", "~")):
            out.append((val, True))
    return out


def _extract_inline_code_candidates(code: str, *, _depth: int) -> list[tuple[str, bool]]:
    """Extract pathlike literals and embedded commands from inline ``-e``/``-c`` scripts (#380)."""
    out: list[tuple[str, bool]] = []
    seen: set[str] = set()
    for m in _INLINE_PATH_LITERAL_RE.finditer(code):
        lit = m.group(1).rstrip(".,;:")
        if lit and lit not in seen:
            seen.add(lit)
            out.append((lit, True))
    try:
        for cand, is_primary in _extract_command_path_candidates(code, _depth=_depth + 1):
            if any(ch in cand for ch in "()[]{}"):
                continue
            if cand not in seen:
                seen.add(cand)
                out.append((cand, is_primary))
    except GitProtectionError:
        # Inline Perl/Python/Node code may contain non-shell quoting; path literals above still apply.
        pass
    return out


def _extract_arg_path_candidates(
    tok: str,
    *,
    _depth: int,
    first_base: str = "",
) -> list[tuple[str, bool]]:
    """Extract pathlike targets from regular args, ``Option=path``, and attached flags (``-F/path``) (#380)."""
    out: list[tuple[str, bool]] = []
    if "=" in tok and not tok.startswith(("/", ".", "~")):
        key_part, val_part = tok.split("=", 1)
        norm_key = key_part.lstrip("-").lower()
        ssh_key = norm_key[1:] if norm_key.startswith("o") and norm_key[1:] in _SSH_EXEC_OPTION_NAMES else norm_key
        if ssh_key in _SSH_EXEC_OPTION_NAMES and val_part:
            out.extend(_extract_command_path_candidates(val_part, _depth=_depth + 1))
            return out
        if val_part and ("/" in val_part or val_part.startswith((".", "~"))):
            out.append((val_part, False))
        return out

    if tok.startswith("-") and not tok.startswith("--") and len(tok) > 2:
        suffix = tok[2:]
        if suffix.startswith(("/", ".", "~")) or "/" in suffix:
            if tok[1] == "e" and first_base in ("ssh", "rsync", "git"):
                out.extend(_extract_command_path_candidates(suffix, _depth=_depth + 1))
            else:
                out.append((suffix, False))
        return out

    if not tok.startswith("-") and ("/" in tok or tok.startswith((".", "~"))):
        out.append((tok, False))
    return out


def _rebase_relative_candidates(
    items: list[tuple[str, bool]],
    chdir_target: str,
) -> list[tuple[str, bool]]:
    rebased: list[tuple[str, bool]] = []
    for cand, is_primary in items:
        if cand.startswith(("/", "~")):
            rebased.append((cand, is_primary))
        else:
            rebased.append((os.path.join(chdir_target, cand), is_primary))
    return rebased


def _extract_single_segment_candidates(segment: str, *, _depth: int) -> list[tuple[str, bool]]:
    try:
        tokens = shlex.split(segment)
    except ValueError as e:
        raise GitProtectionError(
            f"Unable to parse Git execution directive safely (malformed quoting): {e}"
        ) from e

    candidates: list[tuple[str, bool]] = []
    idx = 0
    # Inspect leading VAR=val assignments and prefix wrappers (exec, command, nohup, nice, timeout, ...)
    while idx < len(tokens):
        tok = tokens[idx]
        if "=" in tok and not tok.startswith(("/", ".", "~")):
            candidates.extend(_extract_env_assignment_candidates(tok, _depth=_depth))
            idx += 1
            continue
        base = Path(tok).name
        if base in _PREFIX_WRAPPERS:
            idx += 1
            # Handle options/args to prefix wrappers
            if base == "eval" and idx < len(tokens):
                joined_eval = " ".join(tokens[idx:])
                if "$" in joined_eval:
                    raise GitProtectionError(
                        f"Git execution directive uses dynamic eval ({joined_eval!r}); refusing fail-closed."
                    )
                candidates.extend(
                    _extract_command_path_candidates(joined_eval, _depth=_depth + 1)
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

    # Shell source builtins: `. <file>` or `source <file>` (#380)
    if first in (".", "source"):
        pos = idx + 1
        if pos < len(tokens) and tokens[pos] == "--":
            pos += 1
        if pos < len(tokens):
            src_target = tokens[pos]
            if "$" in src_target or "`" in src_target:
                raise GitProtectionError(
                    f"Git execution directive sources dynamic path ({src_target!r}); refusing fail-closed."
                )
            candidates.append((src_target, True))
            for extra in tokens[pos + 1 :]:
                candidates.extend(_extract_arg_path_candidates(extra, _depth=_depth))
        return candidates

    # Dynamic command execution in primary command position (e.g. ./$HOOK or $CMD) (#380)
    if "$" in first:
        raise GitProtectionError(
            f"Git execution directive uses dynamic command token ({first!r}); refusing fail-closed."
        )

    if first_base == "env":
        pos = idx + 1
        chdir_target: str | None = None
        sub_candidates: list[tuple[str, bool]] = []
        while pos < len(tokens):
            tok = tokens[pos]
            if tok == "--":
                pos += 1
                if pos < len(tokens):
                    sub_candidates.extend(
                        _extract_command_path_candidates(shlex.join(tokens[pos:]), _depth=_depth + 1)
                    )
                break
            if tok in ("-S", "--split-string") and pos + 1 < len(tokens):
                sub_candidates.extend(
                    _extract_command_path_candidates(tokens[pos + 1], _depth=_depth + 1)
                )
                pos += 2
                continue
            if tok.startswith("--split-string="):
                sub_candidates.extend(
                    _extract_command_path_candidates(tok.split("=", 1)[1], _depth=_depth + 1)
                )
                pos += 1
                continue
            if tok.startswith("-S") and len(tok) > 2:
                sub_candidates.extend(
                    _extract_command_path_candidates(tok[2:], _depth=_depth + 1)
                )
                pos += 1
                continue
            if tok in ("-C", "--chdir") and pos + 1 < len(tokens):
                chdir_target = tokens[pos + 1]
                pos += 2
                continue
            if tok.startswith("--chdir="):
                chdir_target = tok.split("=", 1)[1]
                pos += 1
                continue
            if tok.startswith("-C") and len(tok) > 2:
                chdir_target = tok[2:]
                pos += 1
                continue
            if tok in ("-u", "--unset") and pos + 1 < len(tokens):
                pos += 2
                continue
            if "=" in tok and not tok.startswith(("-", "/", ".", "~")):
                candidates.extend(_extract_env_assignment_candidates(tok, _depth=_depth))
                pos += 1
                continue
            if tok.startswith("-"):
                pos += 1
                continue
            # Delegate remaining command argv recursively so primary local flag is preserved
            sub_candidates.extend(
                _extract_command_path_candidates(shlex.join(tokens[pos:]), _depth=_depth + 1)
            )
            break
        if chdir_target is not None:
            if "$" in chdir_target or "`" in chdir_target:
                raise GitProtectionError(
                    f"Git execution directive uses dynamic env -C directory ({chdir_target!r}); refusing fail-closed."
                )
            sub_candidates = _rebase_relative_candidates(sub_candidates, chdir_target)
        candidates.extend(sub_candidates)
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
                candidates.extend(_extract_arg_path_candidates(tok, _depth=_depth, first_base=first_base))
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
            if tok in ("-c", "-e", "--eval") and pos + 1 < len(tokens):
                candidates.extend(_extract_inline_code_candidates(tokens[pos + 1], _depth=_depth))
                pos += 2
                continue
            if tok.startswith("--eval="):
                candidates.extend(_extract_inline_code_candidates(tok.split("=", 1)[1], _depth=_depth))
                pos += 1
                continue
            if tok.startswith(("-e", "-c")) and len(tok) > 2:
                candidates.extend(_extract_inline_code_candidates(tok[2:], _depth=_depth))
                pos += 1
                continue
            if tok.startswith("-") or ("=" in tok and not tok.startswith(("/", ".", "~"))):
                candidates.extend(_extract_arg_path_candidates(tok, _depth=_depth, first_base=first_base))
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
    pos = idx + 1
    while pos < len(tokens):
        tok = tokens[pos]
        if tok == "-o" and pos + 1 < len(tokens):
            opt_val = tokens[pos + 1]
            # Handle both `-o ProxyCommand=/rw/x` and `-o "ProxyCommand /rw/x"`
            opt_low = opt_val.lstrip().lower()
            matched_ssh = False
            for opt_name in _SSH_EXEC_OPTION_NAMES:
                if opt_low.startswith(opt_name + "=") or opt_low.startswith(opt_name + " ") or opt_low.startswith(opt_name + "\t"):
                    rhs = opt_val.lstrip()[len(opt_name) + 1 :].lstrip()
                    if rhs:
                        candidates.extend(_extract_command_path_candidates(rhs, _depth=_depth + 1))
                    matched_ssh = True
                    break
            if not matched_ssh:
                candidates.extend(_extract_arg_path_candidates(opt_val, _depth=_depth, first_base=first_base))
            pos += 2
            continue
        if tok == "-e" and pos + 1 < len(tokens):
            candidates.extend(_extract_command_path_candidates(tokens[pos + 1], _depth=_depth + 1))
            pos += 2
            continue
        candidates.extend(_extract_arg_path_candidates(tok, _depth=_depth, first_base=first_base))
        pos += 1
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
