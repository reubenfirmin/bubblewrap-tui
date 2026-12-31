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
from bui.core.git_protect.config_parser import _SUSPICIOUS_GIT_KEYS
from bui.core.primitives.fs_tree import open_dir_fd_relaxing_mode, reopen_dir_chain

_MAX_SCAN_DIRS = 200_000
_MAX_INSPECT_CONFIG_BYTES = 65_536
_MAX_INSPECT_HOOK_ENTRIES = 256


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
                            if pst.st_uid == my_uid and (pst.st_mode & 0o700) != 0o700:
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
                            try:
                                notes = _inspect_quarantined_git_notes_fd(dir_fd, dst_name)
                            except Exception:
                                notes = ["inspection failed"]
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
