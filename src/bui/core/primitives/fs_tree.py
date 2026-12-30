"""Bounded-FD, TOCTOU-resistant directory-tree primitives (stdlib-only)."""

from __future__ import annotations

import errno
import os
import stat
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

MAX_OPEN_TREE_FDS = 64


def open_dir_nofollow(name: str | Path, *, dir_fd: int | None = None) -> int:
    """Open ``name`` as a read-only directory FD without following symlinks."""
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    flags = os.O_RDONLY | o_dir | o_nofollow
    if dir_fd is None:
        return os.open(os.fspath(name), flags)
    return os.open(os.fspath(name), flags, dir_fd=dir_fd)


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


def reopen_dir_chain(root_fd: int, names: Sequence[str]) -> int:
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


def select_eviction_index(
    open_idxs: Sequence[int],
    total_len: int,
    *,
    protect_from: int,
    exclude: int = -1,
) -> int | None:
    """Choose a cached ancestor index to evict while keeping checkpoints evenly spaced.

    Prefers non-root indices strictly before ``protect_from`` (and not equal to
    ``exclude``), falling back to any non-root index != ``exclude``. Returns the
    stack index (element of ``open_idxs``) whose removal creates the smallest gap
    between surrounding open ancestors, or ``None`` if no entry is evictable.
    """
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
        return None
    best_pos = min(
        evictable,
        key=lambda pos: (
            (open_idxs[pos + 1] if pos + 1 < len(open_idxs) else total_len)
            - open_idxs[pos - 1]
        ),
    )
    return open_idxs[best_pos]


def open_dir_fd_relaxing_mode(
    parent_fd: int | None,
    name: str,
    my_uid: int,
) -> tuple[int, int | None] | None:
    """Open a non-symlink directory FD, temporarily relaxing owner mode via pinned FD if needed.

    Uses ``O_PATH | O_DIRECTORY | O_NOFOLLOW`` + ``/proc/self/fd/<ofd>`` so mode
    changes always target the exact opened directory inode and can never follow
    a concurrently swapped symlink.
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


def safe_rmtree_fd(parent_fd: int, name: str) -> None:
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
    max_open = min(MAX_OPEN_TREE_FDS, 24)
    window_size = max(4, max_open // 2)

    def _close_frame_fd(idx: int) -> None:
        nonlocal open_fds
        fd = stack[idx][1]
        if fd is not None:
            stack[idx][1] = None
            open_fds -= 1
            os.close(fd)

    def _evict_for_budget(target_max: int, *, protect_from: int, exclude: int = -1) -> None:
        while open_fds > target_max:
            open_idxs = [j for j in range(len(stack)) if stack[j][1] is not None]
            victim = select_eviction_index(
                open_idxs, len(stack), protect_from=protect_from, exclude=exclude
            )
            if victim is None:
                return
            _close_frame_fd(victim)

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
        safe_rmtree_fd(parent_fd, path.name)
    finally:
        os.close(parent_fd)
