"""Pre-launch snapshot persistence and post-exit bounded-FD ``.git`` quarantine (#188, #277)."""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

from bui.core.fileutils import sanitize_terminal_text
from bui.core.git_protect.config_parser import (
    BARE_GIT_QUARANTINE_NAMES,
    _SUSPICIOUS_GIT_KEYS,
    is_bare_git_dir_fd,
)
from bui.core.primitives.fs_tree import open_dir_fd_relaxing_mode, reopen_dir_chain

_MAX_SCAN_DIRS = 200_000
_MAX_INSPECT_CONFIG_BYTES = 65_536
_MAX_INSPECT_HOOK_ENTRIES = 256


@dataclass(frozen=True)
class GitProtectionSnapshot:
    """Pre-launch snapshot of RW roots and known ``.git`` / bare-repo entries for post-exit quarantine."""

    rw_roots: tuple[Path, ...]
    known_git_entries: frozenset[Path]
    known_entry_inodes: tuple[tuple[str, int, int], ...] = ()
    ro_git_dirs: frozenset[Path] = frozenset()

    def inode_map(self) -> dict[str, tuple[int, int]]:
        return {
            os.path.normpath(path): (dev, ino)
            for path, dev, ino in self.known_entry_inodes
        }

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "rw_roots": [str(p) for p in self.rw_roots],
            "known_git_entries": sorted(str(p) for p in self.known_git_entries),
        }
        if self.known_entry_inodes:
            payload["known_entry_inodes"] = {
                path: [dev, ino]
                for path, dev, ino in sorted(self.known_entry_inodes)
            }
        if self.ro_git_dirs:
            payload["ro_git_dirs"] = sorted(str(p) for p in self.ro_git_dirs)
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> GitProtectionSnapshot:
        raw_roots = data.get("rw_roots")
        raw_known = data.get("known_git_entries")
        raw_inodes = data.get("known_entry_inodes")
        raw_ro_dirs = data.get("ro_git_dirs")
        roots = tuple(Path(str(p)) for p in raw_roots) if isinstance(raw_roots, list) else ()
        known = frozenset(Path(str(p)) for p in raw_known) if isinstance(raw_known, list) else frozenset()
        ro_dirs = frozenset(Path(str(p)) for p in raw_ro_dirs) if isinstance(raw_ro_dirs, list) else frozenset()
        inodes: list[tuple[str, int, int]] = []
        if isinstance(raw_inodes, dict):
            for k, v in sorted(raw_inodes.items()):
                if (
                    isinstance(v, list)
                    and len(v) == 2
                    and isinstance(v[0], int)
                    and isinstance(v[1], int)
                    and not isinstance(v[0], bool)
                    and not isinstance(v[1], bool)
                ):
                    inodes.append((str(k), v[0], v[1]))
        return cls(
            rw_roots=roots,
            known_git_entries=known,
            known_entry_inodes=tuple(inodes),
            ro_git_dirs=ro_dirs,
        )


def write_git_snapshot_file(snapshot: GitProtectionSnapshot) -> Path:
    """Persist ``snapshot`` to a private ``0o600`` JSON file under private helpers dir (#372)."""
    from bui.core.net.secrets_handoff import get_private_helpers_dir

    helpers_dir = get_private_helpers_dir()
    fd, raw_path = tempfile.mkstemp(
        prefix="bui-git-snap-",
        suffix=".json",
        dir=str(helpers_dir),
    )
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


_MAX_GIT_SNAPSHOT_BYTES = 16 * 1024 * 1024


def load_git_snapshot_file(path: Path) -> GitProtectionSnapshot:
    """Load a ``GitProtectionSnapshot`` safely with ``O_NOFOLLOW | O_CLOEXEC`` and regular-file/UID checks (#372)."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular git snapshot path: {path}")
        if st.st_uid != os.getuid():
            raise PermissionError(f"Refusing git snapshot owned by another user: {path}")
        if st.st_size > _MAX_GIT_SNAPSHOT_BYTES:
            raise ValueError(f"Git snapshot exceeds size limit ({st.st_size} bytes): {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_GIT_SNAPSHOT_BYTES:
                raise ValueError(f"Git snapshot exceeds size limit: {path}")
            chunks.append(chunk)
    finally:
        os.close(fd)
    data = json.loads(b"".join(chunks).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Invalid git snapshot payload in {path}")
    return GitProtectionSnapshot.from_dict(data)


def _inspect_quarantined_git_notes_fd(dir_fd: int, dst_name: str) -> list[str]:
    """Inspect a quarantined ``.git`` strictly via ``(dir_fd, dst_name)`` with bounded reads (#312).

    Uses ``O_NOFOLLOW | O_NONBLOCK`` and ``S_ISREG`` verification with a 64 KiB read
    cap so sparse multi-GiB files, FIFOs, or concurrent symlink swaps can never OOM,
    hang, or escape the pinned directory.
    """
    notes: list[str] = []
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)

    try:
        st = os.lstat(dst_name, dir_fd=dir_fd)
    except OSError:
        return notes

    if stat.S_ISLNK(st.st_mode):
        return ["symlinked .git"]
    if stat.S_ISREG(st.st_mode):
        return ["gitdir pointer file"]
    if not stat.S_ISDIR(st.st_mode):
        return notes

    qfd: int | None = None
    try:
        qfd = os.open(dst_name, os.O_RDONLY | o_dir | o_nofollow, dir_fd=dir_fd)
        try:
            os.lstat("commondir", dir_fd=qfd)
            notes.append("has commondir")
        except OSError:
            pass

        cfd: int | None = None
        try:
            cfd = os.open("config", os.O_RDONLY | o_nofollow | o_nonblock, dir_fd=qfd)
            cst = os.fstat(cfd)
            if stat.S_ISREG(cst.st_mode):
                chunks: list[bytes] = []
                remaining = _MAX_INSPECT_CONFIG_BYTES
                while remaining > 0:
                    chunk = os.read(cfd, min(8192, remaining))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                lower = b"".join(chunks).decode("utf-8", errors="replace").lower()
                found_keys = [k for k in _SUSPICIOUS_GIT_KEYS if k in lower]
                if found_keys:
                    notes.append(f"config sets {', '.join(found_keys)}")
                if cst.st_size > _MAX_INSPECT_CONFIG_BYTES:
                    notes.append("oversized config (truncated)")
        except OSError:
            pass
        finally:
            if cfd is not None:
                try:
                    os.close(cfd)
                except OSError:
                    pass

        hfd: int | None = None
        try:
            hfd = os.open("hooks", os.O_RDONLY | o_dir | o_nofollow, dir_fd=qfd)
            hook_files: list[str] = []
            with os.scandir(hfd) as it:
                for idx, entry in enumerate(it):
                    if idx >= _MAX_INSPECT_HOOK_ENTRIES:
                        break
                    if not entry.name.endswith(".sample"):
                        hook_files.append(sanitize_terminal_text(entry.name))
            if hook_files:
                notes.append(f"hooks: {', '.join(sorted(hook_files)[:4])}")
        except OSError:
            pass
        finally:
            if hfd is not None:
                try:
                    os.close(hfd)
                except OSError:
                    pass
    except OSError:
        pass
    finally:
        if qfd is not None:
            try:
                os.close(qfd)
            except OSError:
                pass
    return notes


def _inspect_quarantined_git_notes(quarantined_path: Path) -> list[str]:
    """Return short risk notes describing suspicious artifacts inside a newly created ``.git``."""
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    parent_fd: int | None = None
    try:
        parent_fd = os.open(str(quarantined_path.parent), os.O_RDONLY | o_dir | o_nofollow)
        return _inspect_quarantined_git_notes_fd(parent_fd, quarantined_path.name)
    except OSError:
        return []
    finally:
        if parent_fd is not None:
            try:
                os.close(parent_fd)
            except OSError:
                pass


def _open_dir_fd_for_scan(
    parent_fd: int | None,
    name: str,
    my_uid: int,
) -> tuple[int, int | None] | None:
    """Open a non-symlink directory FD, temporarily relaxing owner mode via pinned FD if needed."""
    return open_dir_fd_relaxing_mode(parent_fd, name, my_uid)


def _inspect_bare_control_notes_fd(dir_fd: int, dst_name: str, orig_name: str) -> list[str]:
    """Inspect a quarantined bare-repo control entry strictly via ``(dir_fd, dst_name)`` (#347)."""
    notes: list[str] = ["bare git repository"]
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)

    try:
        st = os.lstat(dst_name, dir_fd=dir_fd)
    except OSError:
        return notes

    if stat.S_ISLNK(st.st_mode):
        notes.append(f"symlinked {orig_name}")
        return notes

    if orig_name in ("config", "config.worktree") and stat.S_ISREG(st.st_mode):
        cfd: int | None = None
        try:
            cfd = os.open(dst_name, os.O_RDONLY | o_nofollow | o_nonblock, dir_fd=dir_fd)
            cst = os.fstat(cfd)
            if stat.S_ISREG(cst.st_mode):
                chunks: list[bytes] = []
                remaining = _MAX_INSPECT_CONFIG_BYTES
                while remaining > 0:
                    chunk = os.read(cfd, min(8192, remaining))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                lower = b"".join(chunks).decode("utf-8", errors="replace").lower()
                found_keys = [k for k in _SUSPICIOUS_GIT_KEYS if k in lower]
                if "worktree" in lower:
                    found_keys.append("worktree")
                if found_keys:
                    notes.append(f"config sets {', '.join(found_keys)}")
                if cst.st_size > _MAX_INSPECT_CONFIG_BYTES:
                    notes.append("oversized config (truncated)")
        except OSError:
            pass
        finally:
            if cfd is not None:
                try:
                    os.close(cfd)
                except OSError:
                    pass
    elif orig_name == "hooks" and stat.S_ISDIR(st.st_mode):
        hfd: int | None = None
        try:
            hfd = os.open(dst_name, os.O_RDONLY | o_dir | o_nofollow, dir_fd=dir_fd)
            hook_files: list[str] = []
            with os.scandir(hfd) as it:
                for idx, entry in enumerate(it):
                    if idx >= _MAX_INSPECT_HOOK_ENTRIES:
                        break
                    if not entry.name.endswith(".sample"):
                        hook_files.append(sanitize_terminal_text(entry.name))
            if hook_files:
                notes.append(f"hooks: {', '.join(sorted(hook_files)[:4])}")
        except OSError:
            pass
        finally:
            if hfd is not None:
                try:
                    os.close(hfd)
                except OSError:
                    pass
    elif orig_name == "commondir":
        notes.append("has commondir")
    return notes


def _quarantine_single_entry_fd(
    dir_fd: int,
    rel_parts: tuple[str, ...],
    orig_name: str,
    my_uid: int,
    modes_to_restore: list[tuple[tuple[str, ...], int]],
) -> str:
    """Rename ``orig_name`` inside pinned ``dir_fd`` to a unique ``*.bui-quarantined`` name."""
    pst = os.fstat(dir_fd)
    if pst.st_uid == my_uid and (pst.st_mode & 0o700) != 0o700:
        cur_mode = stat.S_IMODE(pst.st_mode)
        modes_to_restore.append((rel_parts, cur_mode))
        os.fchmod(dir_fd, cur_mode | 0o700)
    dst_name = f"{orig_name}.bui-quarantined"
    suffix = 1
    while True:
        try:
            os.lstat(dst_name, dir_fd=dir_fd)
            dst_name = f"{orig_name}.bui-quarantined.{suffix}"
            suffix += 1
        except FileNotFoundError:
            break
    os.rename(orig_name, dst_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    return dst_name


def quarantine_new_git_entries(
    snapshot: GitProtectionSnapshot,
    *,
    max_dirs: int = _MAX_SCAN_DIRS,
    diagnostics: list[str] | None = None,
) -> list[tuple[Path, Path, list[str]]]:
    """Auto-quarantine new or inode-swapped ``.git`` and bare-repo entries inside RW mounts (#188, #347, #349).

    Traverses directories strictly via pinned ``dir_fd`` handles opened with
    ``O_DIRECTORY | O_NOFOLLOW``, quarantines newly discovered or inode-replaced
    ``.git`` and bare Git repository control entries with ``os.rename(..., src_dir_fd=..., dst_dir_fd=...)``,
    and restores any temporarily relaxed owner permissions via ``os.fchmod(dir_fd, orig_mode)``
    to eliminate symlink-swap TOCTOU races.

    Returns:
        List of ``(original_git_path, quarantined_path, risk_notes)`` tuples.
    """
    my_uid = os.geteuid()
    quarantined: list[tuple[Path, Path, list[str]]] = []
    seen_new: set[str] = set()
    known_strs = {os.path.normpath(str(p)) for p in snapshot.known_git_entries}
    known_inodes = snapshot.inode_map()
    ro_git_dir_strs = {os.path.normpath(str(p)) for p in snapshot.ro_git_dirs}

    def _record_diag(message: str) -> None:
        safe_msg = sanitize_terminal_text(message)
        if diagnostics is not None:
            diagnostics.append(safe_msg)
        print(f"Warning: {safe_msg}", file=sys.stderr)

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
                norm_cur = os.path.normpath(str(current_path))
                # Do not descend into an unchanged whole-RO-bound git_dir (e.g. separate-git-dir
                # protected via _protect_git_dir(), matching .git/), while still descending into
                # writable subdirs of standalone bare repos (#347).
                if norm_cur in ro_git_dir_strs:
                    expected_dir_id = known_inodes.get(norm_cur)
                    if expected_dir_id is not None:
                        try:
                            dst = os.fstat(dir_fd)
                            if (dst.st_dev, dst.st_ino) == expected_dir_id:
                                continue
                        except OSError:
                            pass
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
                    inode_changed = False
                    if norm_str in known_strs:
                        expected_id = known_inodes.get(norm_str)
                        if expected_id is not None:
                            try:
                                gst = os.lstat(".git", dir_fd=dir_fd)
                                inode_changed = (gst.st_dev, gst.st_ino) != expected_id
                            except OSError:
                                inode_changed = False
                    if (norm_str not in known_strs or inode_changed) and norm_str not in seen_new:
                        seen_new.add(norm_str)
                        try:
                            dst_name = _quarantine_single_entry_fd(
                                dir_fd, rel_parts, ".git", my_uid, modes_to_restore
                            )
                            q_path = current_path / dst_name
                            try:
                                notes = _inspect_quarantined_git_notes_fd(dir_fd, dst_name)
                            except Exception:
                                notes = ["inspection failed"]
                            if inode_changed:
                                notes.insert(0, "replaced pre-launch .git (inode changed)")
                            quarantined.append((git_path, q_path, notes))
                        except OSError as e:
                            _record_diag(
                                f"could not quarantine new .git created in sandbox ({git_path}): {e}"
                            )

                # Detect newly planted or inode-replaced bare Git repository layouts (#347, #349)
                if is_bare_git_dir_fd(dir_fd, dir_name=current_path.name):
                    quarantined_bare_any = False
                    for ctrl_name in BARE_GIT_QUARANTINE_NAMES:
                        try:
                            cst = os.lstat(ctrl_name, dir_fd=dir_fd)
                        except OSError:
                            continue
                        ctrl_path = current_path / ctrl_name
                        norm_ctrl = os.path.normpath(str(ctrl_path))
                        expected_id = known_inodes.get(norm_ctrl)
                        inode_changed = (
                            norm_ctrl in known_strs
                            and expected_id is not None
                            and (cst.st_dev, cst.st_ino) != expected_id
                        )
                        if (norm_ctrl not in known_strs or inode_changed) and norm_ctrl not in seen_new:
                            seen_new.add(norm_ctrl)
                            try:
                                dst_name = _quarantine_single_entry_fd(
                                    dir_fd, rel_parts, ctrl_name, my_uid, modes_to_restore
                                )
                                q_path = current_path / dst_name
                                try:
                                    notes = _inspect_bare_control_notes_fd(dir_fd, dst_name, ctrl_name)
                                except Exception:
                                    notes = ["bare git repository", "inspection failed"]
                                if inode_changed:
                                    notes.insert(0, f"replaced pre-launch bare {ctrl_name} (inode changed)")
                                quarantined.append((ctrl_path, q_path, notes))
                                quarantined_bare_any = True
                                if ctrl_name in subdir_names:
                                    subdir_names.remove(ctrl_name)
                            except OSError as e:
                                _record_diag(
                                    f"could not quarantine bare git control entry ({ctrl_path}): {e}"
                                )
                    # Skip descending into pre-existing, unchanged RO-protected bare control subdirs
                    # (matching _find_git_entries) so nested worktrees/* and modules/* aren't corrupted (#347).
                    for sub_name in ("hooks", "info", "worktrees", "modules"):
                        if sub_name not in subdir_names:
                            continue
                        norm_sub = os.path.normpath(str(current_path / sub_name))
                        if norm_sub not in known_strs:
                            continue
                        expected_id = known_inodes.get(norm_sub)
                        inode_changed = False
                        if expected_id is not None:
                            try:
                                sst = os.lstat(sub_name, dir_fd=dir_fd)
                                inode_changed = (sst.st_dev, sst.st_ino) != expected_id
                            except OSError:
                                inode_changed = True
                        if not inode_changed:
                            subdir_names.remove(sub_name)
                    if quarantined_bare_any:
                        _record_diag(
                            f"quarantined bare Git repository control entries planted in {current_path}; "
                            "inspect before running git in this directory."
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
            # Restore any relaxed directory modes deepest-first (preserving earliest original mode)
            # using O_DIRECTORY|O_NOFOLLOW so parent modes are never re-tightened before children (#312).
            first_orig_by_rel: dict[tuple[str, ...], int] = {}
            for rel_parts, orig_mode in modes_to_restore:
                if rel_parts not in first_orig_by_rel:
                    first_orig_by_rel[rel_parts] = orig_mode
            for rel_parts, orig_mode in sorted(
                first_orig_by_rel.items(), key=lambda item: len(item[0]), reverse=True
            ):
                if not rel_parts:
                    try:
                        os.fchmod(root_fd, orig_mode)
                    except OSError:
                        pass
                    continue
                fd: int | None = None
                try:
                    fd = reopen_dir_chain(root_fd, rel_parts)
                    os.fchmod(fd, orig_mode)
                except OSError:
                    pass
                finally:
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
            try:
                os.close(root_fd)
            except OSError:
                pass

    quarantined.sort(key=lambda item: item[0])
    return quarantined
