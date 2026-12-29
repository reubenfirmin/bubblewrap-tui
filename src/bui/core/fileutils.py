"""File utilities for secure file operations."""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:"
    r"\[[0-?]*[ -/]*[@-~]"  # CSI sequences
    r"|\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC sequences (BEL or ST terminated)
    r"|[PX^_].*?(?:\x1b\\|$)"  # DCS/SOS/PM/APC sequences
    r"|[@-Z\\-_]"  # 2-byte Fe/Fp/Fs sequences
    r")",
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


def dir_usage(path: Path) -> tuple[int, int]:
    """Return ``(total_bytes, file_count)`` for a directory without following symlinks.

    Uses an iterative ``os.scandir()`` traversal so deep directory trees cannot
    hit Python's recursion limit and symlink loops are never traversed.
    """
    if not path.exists():
        return 0, 0
    total_bytes = 0
    file_count = 0
    stack: list[str] = [os.fspath(path)]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            if not entry.is_dir(follow_symlinks=True):
                                file_count += 1
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        else:
                            st = entry.stat(follow_symlinks=False)
                            file_count += 1
                            total_bytes += st.st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total_bytes, file_count


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format (second precision)."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def ensure_private_dir(path: Path) -> Path:
    """Create or verify a user-owned, non-symlink directory with mode ``0o700``.

    Raises:
        PermissionError: If ``path`` is a symlink, not a directory, or owned by
            another user.
    """
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"Refusing to use non-directory/symlink runtime path: {path}")
    if st.st_uid != os.getuid():
        raise PermissionError(f"Refusing to use runtime directory owned by another user: {path}")
    if stat.S_IMODE(st.st_mode) & 0o077:
        fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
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
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_path = path.parent / f".{path.name}.{uuid.uuid4().hex[:8]}.tmp"
    content = json.dumps(data, indent=2) + "\n"
    try:
        write_file_atomic(tmp_path, content, mode)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def chmod_nofollow(
    target: Path | str,
    mode_fn: Callable[[int], int],
    *,
    dir_fd: int | None = None,
) -> bool:
    """Change permissions on a non-symlink file/dir without TOCTOU symlink races.

    Pins the inode using ``O_NOFOLLOW`` (falling back to ``O_PATH | O_NOFOLLOW``
    + ``/proc/self/fd/<fd>`` for ``0o000`` entries) so a concurrent symlink swap
    cannot redirect ``chmod`` outside the target tree.

    Returns True if permissions were updated or already satisfied, False if skipped.
    """
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    o_path = getattr(os, "O_PATH", 0)

    try:
        fd = os.open(str(target), os.O_RDONLY | o_nofollow | o_nonblock, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOENT):
            return False
        if exc.errno == errno.EACCES and o_path:
            # Handle mode-000 files/dirs without following symlinks via O_PATH
            try:
                pfd = os.open(str(target), o_path | o_nofollow, dir_fd=dir_fd)
            except OSError:
                return False
            try:
                st = os.fstat(pfd)
                if stat.S_ISLNK(st.st_mode):
                    return False
                new_mode = mode_fn(stat.S_IMODE(st.st_mode))
                if new_mode != stat.S_IMODE(st.st_mode):
                    os.chmod(f"/proc/self/fd/{pfd}", new_mode)
                return True
            except OSError:
                return False
            finally:
                os.close(pfd)
        return False

    try:
        st = os.fstat(fd)
        if stat.S_ISLNK(st.st_mode):
            return False
        cur_mode = stat.S_IMODE(st.st_mode)
        new_mode = mode_fn(cur_mode)
        if new_mode != cur_mode:
            os.fchmod(fd, new_mode)
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


_MAX_OPEN_TREE_FDS = 64


def _reopen_dir_chain(root_fd: int, names: list[str]) -> int:
    """Walk ``names`` from ``root_fd`` using ``O_DIRECTORY | O_NOFOLLOW`` with O(1) open FDs."""
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    cur_fd = root_fd
    owned = False
    try:
        for part in names:
            nxt_fd = os.open(part, os.O_RDONLY | o_dir | o_nofollow, dir_fd=cur_fd)
            if owned:
                os.close(cur_fd)
            cur_fd = nxt_fd
            owned = True
        return cur_fd
    except BaseException:
        if owned:
            os.close(cur_fd)
        raise


def _safe_rmtree_fd(parent_fd: int, name: str) -> None:
    """Iteratively unlink ``name`` under ``parent_fd`` without following symlinks (#251).

    Uses an explicit stack with bounded open ``dir_fd`` depth so deeply nested
    directories (>1000 levels) cannot trigger ``RecursionError`` or ``EMFILE``.
    """
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)

    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return

    if not stat.S_ISDIR(st.st_mode):
        if stat.S_ISREG(st.st_mode):
            chmod_nofollow(name, lambda m: m | 0o600, dir_fd=parent_fd)
        os.unlink(name, dir_fd=parent_fd)
        return

    # Ensure root directory is readable/searchable/writable before descending (without following symlinks)
    chmod_nofollow(name, lambda m: m | 0o700, dir_fd=parent_fd)
    root_fd = os.open(name, os.O_RDONLY | o_directory | o_nofollow, dir_fd=parent_fd)

    # Frame: [entry_name, fd_or_None, entries_list, next_idx]
    stack: list[list[Any]] = [[name, root_fd, os.listdir(root_fd), 0]]
    open_fds = 1
    max_open = min(_MAX_OPEN_TREE_FDS, 24)
    window_size = max(4, max_open // 2)

    def _close_frame_fd(idx: int) -> None:
        nonlocal open_fds
        fd = stack[idx][1]
        if fd is not None:
            stack[idx][1] = None
            open_fds -= 1
            os.close(fd)

    def _evict_for_budget(target_max: int, *, protect_from: int, exclude: int = -1) -> None:
        """Close non-root cached dir_fds until ``open_fds <= target_max`` (#251).

        Evicts the cached checkpoint that creates the smallest gap between its
        surrounding open ancestors so checkpoints stay evenly distributed across
        arbitrarily deep trees without collapsing back to the root on unwind.
        """
        while open_fds > target_max:
            open_idxs = [j for j in range(len(stack)) if stack[j][1] is not None]
            evictable = [
                pos
                for pos, j in enumerate(open_idxs)
                if 0 < j < protect_from and j != exclude
            ]
            if not evictable:
                evictable = [
                    pos for pos, j in enumerate(open_idxs) if j > 0 and j != exclude
                ]
            if not evictable:
                return
            best_pos = min(
                evictable,
                key=lambda pos: (
                    (open_idxs[pos + 1] if pos + 1 < len(open_idxs) else len(stack))
                    - open_idxs[pos - 1]
                ),
            )
            _close_frame_fd(open_idxs[best_pos])

    def _ensure_frame_fd(idx: int) -> int:
        nonlocal open_fds
        if stack[idx][1] is not None:
            return stack[idx][1]
        anchor = idx - 1
        while anchor > 0 and stack[anchor][1] is None:
            anchor -= 1
        cur_fd = stack[anchor][1]
        assert cur_fd is not None
        retain_start = max(anchor + 1, idx - window_size + 1)
        checkpoint_stride = max(1, (idx - anchor) // max(1, max_open - window_size - 1))
        cur_owned = False
        try:
            for i in range(anchor + 1, idx + 1):
                nxt_fd = os.open(stack[i][0], os.O_RDONLY | o_directory | o_nofollow, dir_fd=cur_fd)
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
        except BaseException:
            if cur_owned:
                os.close(cur_fd)
            raise

    try:
        while stack:
            top_idx = len(stack) - 1
            frame = stack[top_idx]
            entries: list[str] = frame[2]
            next_idx: int = frame[3]

            if next_idx >= len(entries):
                _close_frame_fd(top_idx)
                finished_name: str = frame[0]
                stack.pop()
                if stack:
                    p_fd = _ensure_frame_fd(len(stack) - 1)
                    os.rmdir(finished_name, dir_fd=p_fd)
                else:
                    os.rmdir(finished_name, dir_fd=parent_fd)
                continue

            entry = entries[next_idx]
            frame[3] = next_idx + 1
            cur_fd = _ensure_frame_fd(top_idx)

            try:
                est = os.lstat(entry, dir_fd=cur_fd)
            except FileNotFoundError:
                continue

            if not stat.S_ISDIR(est.st_mode):
                if stat.S_ISREG(est.st_mode):
                    chmod_nofollow(entry, lambda m: m | 0o600, dir_fd=cur_fd)
                os.unlink(entry, dir_fd=cur_fd)
                continue

            chmod_nofollow(entry, lambda m: m | 0o700, dir_fd=cur_fd)
            child_fd = os.open(entry, os.O_RDONLY | o_directory | o_nofollow, dir_fd=cur_fd)
            open_fds += 1
            try:
                child_entries = os.listdir(child_fd)
            except BaseException:
                open_fds -= 1
                os.close(child_fd)
                raise

            stack.append([entry, child_fd, child_entries, 0])
            # Strictly enforce FD budget during descent, keeping root + trailing window (#251).
            _evict_for_budget(max_open, protect_from=max(1, len(stack) - window_size))
    finally:
        for i in range(len(stack) - 1, -1, -1):
            if stack[i][1] is not None:
                try:
                    os.close(stack[i][1])
                except OSError:
                    pass
                stack[i][1] = None


def safe_rmtree(path: Path) -> None:
    """Remove a file, symlink, or directory tree without TOCTOU symlink races.

    Uses ``dir_fd`` + ``O_NOFOLLOW`` traversal and ``fchmod`` so a concurrent
    process inside a live compartment cannot swap a file/dir for a symlink to
    redirect ``chmod`` or deletion outside ``path``.
    """
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        if stat.S_ISREG(st.st_mode):
            chmod_nofollow(path, lambda m: m | 0o600)
        path.unlink(missing_ok=True)
        return

    parent_fd = os.open(str(path.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        _safe_rmtree_fd(parent_fd, path.name)
    finally:
        os.close(parent_fd)


_TMP_PREFIX_RE = re.compile(r"(bui-(?:net|audit|vfiles|dbus)-[^/\s\x00]+)")


def _collect_active_temp_dir_names(
    *,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
) -> set[str]:
    """Return basenames of ``/tmp/bui-*`` directories currently used by live sandboxes.

    Fails closed by propagating registry-read errors instead of returning an
    empty set so ``clean_temp_files()`` never deletes live runtime directories (#191).
    """
    from bui.core.runtime.inspector import get_instance_pids
    from bui.core.runtime.registry import list_running_instances

    active: set[str] = set()
    instances = list_running_instances(
        prune_stale=False,
        strict=True,
        running_dir=running_dir,
        proc_root=proc_root,
    )

    for inst in instances:
        for sock_str in (inst.dbus_proxy_socket, inst.net_control_socket):
            if sock_str:
                for m in _TMP_PREFIX_RE.finditer(sock_str):
                    active.add(m.group(1))
        for bd in inst.bound_dirs:
            p = str(bd.get("path", ""))
            for m in _TMP_PREFIX_RE.finditer(p):
                active.add(m.group(1))
        try:
            pids = get_instance_pids(inst, proc_root=proc_root)
        except OSError:
            pids = [inst.root_pid]
        for pid in pids:
            try:
                raw_cmd = (proc_root / str(pid) / "cmdline").read_bytes()
                text = raw_cmd.decode("utf-8", errors="ignore")
                for m in _TMP_PREFIX_RE.finditer(text):
                    active.add(m.group(1))
            except OSError:
                continue
    return active


def clean_temp_files(
    *,
    tmp_dir: Path | None = None,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
) -> None:
    """Remove stale, user-owned temporary bui runtime directories from /tmp.

    Skips symlinks, foreign-owned entries, and any directory currently in use
    by a live registered sandbox instance.
    """
    removed = 0
    skipped_active = 0
    errors = 0

    target_tmp = tmp_dir if tmp_dir is not None else Path(tempfile.gettempdir())
    my_uid = os.getuid()
    active_names = _collect_active_temp_dir_names(running_dir=running_dir, proc_root=proc_root)

    for pattern in ("bui-net-*", "bui-audit-*", "bui-vfiles-*", "bui-dbus-*"):
        for item in sorted(target_tmp.glob(pattern)):
            try:
                st = os.lstat(item)
            except OSError:
                continue
            # Never touch symlinks, non-directories, or entries owned by other users
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                continue
            if st.st_uid != my_uid:
                continue
            if item.name in active_names:
                print(f"  Skipped (in use): {item}")
                skipped_active += 1
                continue
            if item.name.startswith("bui-audit-") and (item / "audit.pcap").exists():
                print(f"  Skipped (retained audit capture): {item}")
                skipped_active += 1
                continue
            try:
                safe_rmtree(item)
                print(f"  Removed: {item}")
                removed += 1
            except OSError as e:
                print(f"  Error removing {item}: {e}")
                errors += 1

    if removed == 0 and errors == 0 and skipped_active == 0:
        print("No temporary files found.")
    else:
        if removed:
            print(f"\nCleaned up {removed} temporary director{'y' if removed == 1 else 'ies'}.")
        elif skipped_active:
            print(f"\nNo stale temporary files removed ({skipped_active} active).")
        if errors:
            print(f"Failed to remove {errors} director{'y' if errors == 1 else 'ies'}.")

    # Non-destructive migration hint if legacy pre-2.0 sandbox state still exists
    legacy_state = Path.home() / ".local" / "state" / "bui"
    legacy_paths = [
        p for p in (legacy_state / "sandboxes", legacy_state / "installed.json") if p.exists()
    ]
    if legacy_paths:
        print("\nNote: Legacy pre-2.0 sandbox data was left untouched:")
        for p in legacy_paths:
            print(f"  {p}")
        print("Remove manually once migrated to compartments (`bui compartment` / `bui shim`).")
