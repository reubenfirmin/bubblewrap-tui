"""File utilities for secure file operations."""

from __future__ import annotations

import itertools
import json
import os
import re
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bui.core.primitives.fs_tree import (
    MAX_OPEN_TREE_FDS as _MAX_OPEN_TREE_FDS,
    chmod_nofollow,
    open_dir_nofollow as _open_dir_nofollow,
    reopen_dir_chain as _reopen_dir_chain,
    safe_rmtree,
    safe_rmtree_fd as _safe_rmtree_fd,
    select_eviction_index as _select_eviction_index,
)


_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:"
    r"\[[0-?]*[ -/]*[@-~]"  # 7-bit CSI sequences
    r"|\][^\x07\x1b]*(?:\x07|\x1b\\|$)"  # 7-bit OSC sequences (BEL, ST, or unterminated)
    r"|[PX^_].*?(?:\x1b\\|$)"  # DCS/SOS/PM/APC sequences
    r"|[@-Z\\-_]"  # 2-byte Fe/Fp/Fs sequences
    r")"
    r"|\x9b[0-?]*[ -/]*[@-~]"  # 8-bit C1 CSI
    r"|\x9d[^\x07\x9c\x1b]*(?:\x07|\x9c|\x1b\\|$)"  # 8-bit C1 OSC
    r"|[\x90\x98\x9e\x9f].*?(?:\x9c|\x1b\\|$)",  # 8-bit C1 DCS/SOS/PM/APC
    re.DOTALL,
)
_CTRL_KEEP_NL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_CTRL_ALL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")


def sanitize_terminal_text(text: str, *, preserve_newlines: bool = False) -> str:
    """Strip ANSI/OSC/CSI escape sequences and C0/C1 control characters from untrusted text.

    Prevents sandboxed processes from injecting terminal escape sequences (such as
    OSC 52 clipboard writes, title changes, or CSI screen manipulation) when host
    CLI/TUI commands display process cmdlines, DNS queries, audit hostnames, or logs.
    """
    if not text:
        return ""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    if preserve_newlines:
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
        return _CTRL_KEEP_NL_RE.sub("", cleaned)
    return _CTRL_ALL_RE.sub(" ", cleaned)


DEFAULT_DIR_USAGE_MAX_ENTRIES = 200_000


def _read_bounded_dir_entries(dir_fd: int, limit: int) -> list[str]:
    """Read at most ``limit`` entry names from ``dir_fd`` without materializing a full directory (#317).

    In Python, ``os.scandir(fd)`` duplicates ``fd`` internally and does not
    close the caller's ``dir_fd`` on exit.
    """
    if limit <= 0:
        return []
    with os.scandir(dir_fd) as it:
        return [entry.name for entry in itertools.islice(it, limit)]


def dir_usage(path: Path, *, max_entries: int = DEFAULT_DIR_USAGE_MAX_ENTRIES) -> tuple[int, int]:
    """Return ``(total_bytes, file_count)`` for a directory without following symlinks (#317 / M-13).

    Uses an iterative, bounded-FD ``dir_fd`` + ``O_NOFOLLOW`` traversal and never
    calls ``follow_symlinks=True``, preventing TOCTOU symlink-swap escapes out of
    live writable compartment homes, symlink loops, recursion exhaustion, and
    unbounded host scans (bounding enumeration itself to ``max_entries``).
    """
    if max_entries <= 0:
        return 0, 0

    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)

    try:
        root_fd = _open_dir_nofollow(path)
    except OSError:
        return 0, 0

    try:
        root_entries = _read_bounded_dir_entries(root_fd, max_entries)
    except BaseException as exc:
        try:
            os.close(root_fd)
        except OSError:
            pass
        if isinstance(exc, OSError):
            return 0, 0
        raise

    total_bytes = 0
    file_count = 0
    scanned = 0
    max_open = min(_MAX_OPEN_TREE_FDS, 24)
    window_size = max(4, max_open // 2)

    # Frame: [entry_name, fd_or_None, entries_list, next_idx]
    stack: list[list[Any]] = [["", root_fd, root_entries, 0]]
    open_fds = 1

    def _close_frame_fd(idx: int) -> None:
        nonlocal open_fds
        fd = stack[idx][1]
        if fd is not None:
            stack[idx][1] = None
            open_fds -= 1
            try:
                os.close(fd)
            except OSError:
                pass

    def _evict_for_budget(target_max: int, *, protect_from: int, exclude: int = -1) -> None:
        while open_fds > target_max:
            open_idxs = [j for j in range(len(stack)) if stack[j][1] is not None]
            victim = _select_eviction_index(
                open_idxs, len(stack), protect_from=protect_from, exclude=exclude
            )
            if victim is None:
                return
            _close_frame_fd(victim)

    def _ensure_frame_fd(idx: int) -> int | None:
        nonlocal open_fds
        if stack[idx][1] is not None:
            return stack[idx][1]
        anchor = idx - 1
        while anchor > 0 and stack[anchor][1] is None:
            anchor -= 1
        cur_fd = stack[anchor][1]
        if cur_fd is None:
            return None
        retain_start = max(anchor + 1, idx - window_size + 1)
        checkpoint_stride = max(1, (idx - anchor) // max(1, max_open - window_size - 1))
        cur_owned = False
        try:
            for i in range(anchor + 1, idx + 1):
                nxt_fd = os.open(stack[i][0], os.O_RDONLY | o_dir | o_nofollow, dir_fd=cur_fd)
                if cur_owned:
                    os.close(cur_fd)
                    cur_owned = False
                should_cache = (
                    i >= retain_start
                    or (i > anchor and ((i - anchor) % checkpoint_stride == 0))
                )
                if should_cache:
                    _evict_for_budget(max_open - 1, protect_from=retain_start, exclude=anchor)
                    if open_fds < max_open:
                        stack[i][1] = nxt_fd
                        open_fds += 1
                        cur_fd = nxt_fd
                    else:
                        cur_fd = nxt_fd
                        cur_owned = True
                else:
                    cur_fd = nxt_fd
                    cur_owned = True
            if cur_owned:
                _evict_for_budget(max_open - 1, protect_from=retain_start)
                stack[idx][1] = cur_fd
                open_fds += 1
                cur_owned = False
            return cur_fd
        except BaseException as exc:
            if cur_owned:
                try:
                    os.close(cur_fd)
                except OSError:
                    pass
            if isinstance(exc, OSError):
                return None
            raise

    try:
        while stack and scanned < max_entries:
            top_idx = len(stack) - 1
            frame = stack[top_idx]
            entries: list[str] = frame[2]
            next_idx: int = frame[3]

            if next_idx >= len(entries):
                _close_frame_fd(top_idx)
                stack.pop()
                continue

            entry = entries[next_idx]
            frame[3] = next_idx + 1
            scanned += 1

            cur_fd = _ensure_frame_fd(top_idx)
            if cur_fd is None:
                _close_frame_fd(top_idx)
                stack.pop()
                continue

            try:
                est = os.lstat(entry, dir_fd=cur_fd)
            except OSError:
                continue

            if stat.S_ISLNK(est.st_mode):
                # Count symlinks as entries without ever dereferencing targets (#317 / M-13).
                file_count += 1
                continue

            if stat.S_ISDIR(est.st_mode):
                remaining = max_entries - scanned
                if remaining <= 0:
                    continue
                try:
                    child_fd = os.open(entry, os.O_RDONLY | o_dir | o_nofollow, dir_fd=cur_fd)
                except OSError:
                    continue
                open_fds += 1
                try:
                    child_entries = _read_bounded_dir_entries(child_fd, remaining)
                except BaseException as exc:
                    open_fds -= 1
                    try:
                        os.close(child_fd)
                    except OSError:
                        pass
                    if isinstance(exc, OSError):
                        continue
                    raise
                stack.append([entry, child_fd, child_entries, 0])
                _evict_for_budget(max_open, protect_from=max(1, len(stack) - window_size))
            else:
                file_count += 1
                total_bytes += est.st_size
    finally:
        for i in range(len(stack) - 1, -1, -1):
            if stack[i][1] is not None:
                try:
                    os.close(stack[i][1])
                except OSError:
                    pass
                stack[i][1] = None

    return total_bytes, file_count


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format (second precision)."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _trusted_dir_owner_uids() -> frozenset[int]:
    """Return UIDs trusted to own system/user path ancestors (root + current UID + overflow)."""
    uids = {0, os.getuid()}
    try:
        usr_uid = os.stat("/usr").st_uid
    except OSError:
        usr_uid = 0
    if usr_uid not in uids:
        try:
            overflow_uid = int(
                Path("/proc/sys/kernel/overflowuid").read_text(encoding="utf-8").strip()
            )
        except (OSError, ValueError):
            overflow_uid = 65534
        if usr_uid == overflow_uid:
            uids.add(overflow_uid)
    return frozenset(uids)


def verify_owned_dir_chain(
    target_dir: Path,
    *,
    allow_missing_leaf: bool = True,
    create_mode: int | None = None,
) -> Path:
    """Verify ``target_dir`` and its ancestor chain have no untrusted symlinks or owners (#383).

    Walks each component from ``/`` down to ``target_dir`` using ``os.lstat()``:
    - Refuses any symlink anywhere in the chain (except root-owned canonical OS
      mountpoint symlinks strictly above ``target_dir``: ``/home -> var/home``
      and ``/var/run -> ../run``).
    - Refuses non-directories, non-trusted owners, and non-sticky world-writable
      ancestors.
    - Requires the target directory itself (and any directories created via
      ``create_mode``) to be owned by ``os.getuid()``, non-symlink, and not
      world-writable (re-verified via ``O_DIRECTORY | O_NOFOLLOW`` + ``fstat``).
    """
    my_uid = os.getuid()
    trusted_uids = _trusted_dir_owner_uids()
    abs_target = Path(os.path.abspath(str(target_dir)))
    parts = abs_target.parts
    if not parts or parts[0] != "/":
        raise PermissionError(f"Refusing non-absolute directory path: {target_dir}")

    cur = Path("/")
    missing_from: int | None = None
    for idx, part in enumerate(parts):
        cur = Path("/") if idx == 0 else cur / part
        is_leaf = idx == len(parts) - 1
        if not os.path.lexists(cur):
            if not allow_missing_leaf:
                raise FileNotFoundError(f"Directory does not exist: {cur}")
            missing_from = idx
            break
        st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode):
            allow_os_symlink = False
            if not is_leaf and st.st_uid in trusted_uids and (st.st_uid == 0 or st.st_uid != my_uid):
                try:
                    link_target = os.readlink(cur)
                except OSError:
                    link_target = ""
                if (cur == Path("/home") and link_target in ("var/home", "/var/home")) or (
                    cur == Path("/var/run") and link_target in ("../run", "/run")
                ):
                    try:
                        rst = os.stat(cur)
                        if (
                            stat.S_ISDIR(rst.st_mode)
                            and rst.st_uid in trusted_uids
                            and not (rst.st_mode & stat.S_IWOTH)
                        ):
                            allow_os_symlink = True
                    except OSError:
                        allow_os_symlink = False
            if not allow_os_symlink:
                raise PermissionError(f"Refusing symlink in directory chain: {cur}")
            continue

        if not stat.S_ISDIR(st.st_mode):
            raise PermissionError(f"Refusing non-directory in directory chain: {cur}")
        if st.st_uid not in trusted_uids:
            raise PermissionError(
                f"Refusing directory owned by untrusted uid {st.st_uid}: {cur}"
            )
        if is_leaf:
            if st.st_uid != my_uid:
                raise PermissionError(
                    f"Refusing directory not owned by uid {my_uid}: {cur}"
                )
            if st.st_mode & stat.S_IWOTH:
                raise PermissionError(f"Refusing world-writable directory: {cur}")
        else:
            if (st.st_mode & stat.S_IWOTH) and not (st.st_mode & stat.S_ISVTX):
                raise PermissionError(f"Refusing world-writable ancestor directory: {cur}")

    if missing_from is not None and create_mode is not None:
        cur = Path(*parts[:missing_from]) if missing_from > 0 else Path("/")
        for part in parts[missing_from:]:
            cur = cur / part
            try:
                os.mkdir(cur, create_mode)
            except FileExistsError:
                pass
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise PermissionError(f"Refusing symlink/non-directory created at: {cur}")
            if st.st_uid != my_uid:
                raise PermissionError(f"Refusing directory not owned by uid {my_uid}: {cur}")
            if st.st_mode & stat.S_IWOTH:
                raise PermissionError(f"Refusing world-writable directory: {cur}")

    if os.path.lexists(abs_target):
        flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open(str(abs_target), flags)
        except OSError as exc:
            raise PermissionError(f"Refusing symlink/untrusted directory: {abs_target}") from exc
        try:
            fst = os.fstat(fd)
            if not stat.S_ISDIR(fst.st_mode):
                raise PermissionError(f"Refusing non-directory: {abs_target}")
            if fst.st_uid != my_uid:
                raise PermissionError(
                    f"Refusing directory not owned by uid {my_uid}: {abs_target}"
                )
            if fst.st_mode & stat.S_IWOTH:
                raise PermissionError(f"Refusing world-writable directory: {abs_target}")
        finally:
            os.close(fd)

    return abs_target


def ensure_private_dir(path: Path) -> Path:
    """Create or verify a user-owned, non-symlink directory with mode ``0o700`` (#372).

    Re-verifies ``os.fstat(fd).st_uid`` on the pinned ``O_DIRECTORY | O_NOFOLLOW``
    descriptor before any ``fchmod`` to prevent symlink-swap/ownership races.

    Raises:
        PermissionError: If ``path`` is a symlink, not a directory, or owned by
            another user.
    """
    my_uid = os.getuid()
    try:
        pre_st = os.lstat(path)
    except FileNotFoundError:
        pre_st = None
    if pre_st is not None and (stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISDIR(pre_st.st_mode)):
        raise PermissionError(f"Refusing to use non-directory/symlink runtime path: {path}")
    try:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
    except FileExistsError as exc:
        raise PermissionError(f"Refusing to use non-directory/symlink runtime path: {path}") from exc
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"Refusing to use non-directory/symlink runtime path: {path}")
    if st.st_uid != my_uid:
        raise PermissionError(f"Refusing to use runtime directory owned by another user: {path}")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(str(path), flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISDIR(fst.st_mode):
            raise PermissionError(f"Refusing to use non-directory runtime path: {path}")
        if fst.st_uid != my_uid:
            raise PermissionError(f"Refusing to use runtime directory owned by another user: {path}")
        if stat.S_IMODE(fst.st_mode) & 0o077:
            os.fchmod(fd, 0o700)
    finally:
        os.close(fd)
    return path


def get_private_runtime_fallback_dir(subdir: str) -> Path:
    """Return a private ``0o700`` fallback runtime dir under ``$XDG_STATE_HOME/bui/runtime``.

    Avoids predictable shared ``/tmp/bui-*-<uid>`` directories that another local
    user could pre-create on multi-user hosts.
    """
    from bui.core.paths import get_state_dir

    bui_state = ensure_private_dir(get_state_dir())
    rt_root = ensure_private_dir(bui_state / "runtime")
    return ensure_private_dir(rt_root / subdir)


def write_file_atomic(path: Path, content: str, mode: int) -> None:
    """Write file with permissions set atomically to prevent TOCTOU races.

    Uses os.open() with O_CREAT | O_EXCL to atomically create the file
    with the correct permissions, avoiding a race window between write and chmod.

    Args:
        path: Path to write to
        content: File content
        mode: File permission mode (e.g., 0o755, 0o444)

    Raises:
        FileExistsError: If the file already exists
        OSError: If file creation fails
    """
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        data = content.encode("utf-8")
        view = memoryview(data)
        total = 0
        while total < len(data):
            written = os.write(fd, view[total:])
            if written <= 0:
                raise OSError("Short write: os.write returned 0 bytes")
            total += written
    finally:
        os.close(fd)


def write_text_atomic_replace(
    path: Path,
    content: str,
    mode: int = 0o600,
    *,
    private_dir: bool = True,
) -> None:
    """Atomically write/replace ``path`` with ``content`` at ``mode`` via temp file + ``os.replace``.

    Enforces a ``0o700`` non-symlink parent directory when ``private_dir=True``
    (default, for profiles/state). Pass ``private_dir=False`` for shared desktop
    entry/icon directories that must keep ``0o755`` permissions. Removes the temp
    file on any ``BaseException`` (including ``KeyboardInterrupt``) so interrupted
    writes always leave the prior file intact (#218, #222, #224).
    """
    if private_dir:
        ensure_private_dir(path.parent)
    else:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    tmp_path = path.parent / f".{path.name}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        write_file_atomic(tmp_path, content, mode)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_json(path: Path, data: dict[str, Any], mode: int = 0o600) -> None:
    """Atomically write JSON with secure permissions via temp file + ``os.replace``."""
    ensure_private_dir(path.parent)
    tmp_path = path.parent / f".{path.name}.{uuid.uuid4().hex[:8]}.tmp"
    content = json.dumps(data, indent=2) + "\n"
    try:
        write_file_atomic(tmp_path, content, mode)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
