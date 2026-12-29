"""Compartment persistence, lifecycle CRUD, and launcher cleanup."""

from __future__ import annotations

import contextlib
import copy
import fcntl
import json
import os
import shutil
import stat
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

from bui.core.compartments.model import (
    Compartment,
    CompartmentError,
    CompartmentExistsError,
    CompartmentNotFoundError,
    CompartmentValidationError,
    NetworkOverrides,
    get_compartment_dir,
    new_media_id,
    resolve_base_dir,
    validate_compartment_name,
)
from bui.core.fileutils import _reopen_dir_chain, atomic_write_json, safe_rmtree
from bui.core.model.bound_directory import BoundDirectory
from bui.core.paths import get_applications_dir, get_bin_dir, get_icons_dir


_lock_state = threading.local()


def _thread_held_locks() -> dict[Path, bool]:
    """Return per-thread map of ``lock_path -> is_exclusive`` for deadlock-free re-entry."""
    held = getattr(_lock_state, "held", None)
    if held is None:
        held = {}
        _lock_state.held = held
    return held


def _open_compartment_lock_fd(name: str, *, base_dir: Path | None = None) -> tuple[int, Path]:
    validate_compartment_name(name)
    root = resolve_base_dir(base_dir)
    locks_dir = root / ".locks"
    locks_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if locks_dir.is_symlink():
        raise CompartmentError(f"Refusing to use symlinked lock directory: {locks_dir}")
    lock_path = (locks_dir / f"{name}.lock").resolve(strict=False)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except OSError:
        pass
    return fd, lock_path


@contextlib.contextmanager
def compartment_lock(
    name: str,
    *,
    base_dir: Path | None = None,
    shared: bool = False,
) -> Iterator[None]:
    """Acquire an advisory ``flock`` for ``name`` under ``<base_dir>/.locks/<name>.lock`` (#191).

    Stored outside ``<base_dir>/<name>/`` so ``destroy_compartment`` and
    ``clone_compartment`` renames never unlink the locked inode, and opened with
    ``O_CLOEXEC`` so sandboxed child processes never inherit the lock FD.
    """
    fd, lock_path = _open_compartment_lock_fd(name, base_dir=base_dir)
    held = _thread_held_locks()
    prev = held.get(lock_path)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        held[lock_path] = not shared
        try:
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        if prev is None:
            held.pop(lock_path, None)
        else:
            held[lock_path] = prev
        os.close(fd)


@contextlib.contextmanager
def compartment_lock_if_unheld(
    name: str,
    *,
    base_dir: Path | None = None,
    shared: bool = False,
) -> Iterator[None]:
    """Acquire ``compartment_lock`` unless the current thread already holds an adequate lock (#230).

    Prevents self-deadlock when a locked operation (such as migration, import,
    or compound update) invokes a helper that also serializes on the lock.
    """
    validate_compartment_name(name)
    root = resolve_base_dir(base_dir)
    lock_path = (root / ".locks" / f"{name}.lock").resolve(strict=False)
    held = _thread_held_locks().get(lock_path)
    if held is True or (shared and held is False):
        yield
        return
    with compartment_lock(name, base_dir=base_dir, shared=shared):
        yield


def load_and_lock_compartment_for_launch(
    name: str,
    *,
    base_dir: Path | None = None,
) -> tuple[Compartment, Callable[[], None]]:
    """Load a compartment and hold a shared launch ``flock`` through registration (#191, #209).

    Migrates legacy metadata lacking ``media_id`` under an exclusive lock on the
    **same** open file description before atomically downgrading to ``LOCK_SH``,
    eliminating the shared->exclusive self-deadlock on direct first launch and
    ensuring concurrent first launches observe the same migrated ``media_id``.
    """
    fd, lock_path = _open_compartment_lock_fd(name, base_dir=base_dir)
    held = _thread_held_locks()
    released = False

    def _release() -> None:
        nonlocal released
        if released:
            return
        released = True
        held.pop(lock_path, None)
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass

    try:
        fcntl.flock(fd, fcntl.LOCK_SH)
        held[lock_path] = False
        comp, needs_migration = _load_compartment_unlocked(name, base_dir=base_dir)
        if needs_migration:
            # Release SH, acquire EX on the same FD, re-read + migrate, then atomically downgrade to SH.
            fcntl.flock(fd, fcntl.LOCK_UN)
            fcntl.flock(fd, fcntl.LOCK_EX)
            held[lock_path] = True
            comp, _ = _load_compartment_unlocked(
                name,
                base_dir=base_dir,
                migrate_media_id=True,
            )
            fcntl.flock(fd, fcntl.LOCK_SH)
            held[lock_path] = False
        return comp, _release
    except BaseException:
        _release()
        raise


def _resolve_policy_network_modes(policy: str) -> tuple[str | None, str | None]:
    """Best-effort lookup of ``(hostname_mode, ip_mode)`` for a base profile/policy."""
    from bui.core.default_profiles import build_starter_profiles
    from bui.core.profiles import BUI_PROFILES_DIR, resolve_legacy_policy_path

    data: dict[str, Any] | None = None
    is_bare = "/" not in policy and "\\" not in policy
    if is_bare:
        stem = policy[:-5] if policy.endswith(".json") else policy
        candidate = BUI_PROFILES_DIR / f"{stem}.json"
        if not candidate.is_file():
            legacy = resolve_legacy_policy_path(BUI_PROFILES_DIR, stem)
            if legacy is not None:
                candidate = legacy
        if candidate.is_file():
            try:
                loaded = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except (OSError, ValueError):
                pass
        if data is None:
            starters = build_starter_profiles()
            raw = starters.get(stem)
            if isinstance(raw, dict):
                data = raw
    else:
        candidate = Path(policy).expanduser()
        if candidate.is_file():
            try:
                loaded = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except (OSError, ValueError):
                pass

    if not data:
        return None, None
    net_vals = data.get("_network_group", {}).get("_values", {})
    if not isinstance(net_vals, dict):
        return None, None
    h_mode = net_vals.get("hostname_mode")
    ip_mode = net_vals.get("ip_mode")
    return (
        h_mode if isinstance(h_mode, str) else None,
        ip_mode if isinstance(ip_mode, str) else None,
    )


def _stamp_one_addition_mode(
    current_items: list[Any],
    current_override_mode: str | None,
    current_replace: bool,
    current_tag: str | None,
    current_policy_mode: str | None,
    *,
    existing_items: list[Any] | None = None,
    existing_tag: str | None = None,
    existing_policy: str | None = None,
    existing_policy_mode: str | None = None,
    current_policy: str = "",
    is_existing_file: bool = False,
) -> str | None:
    """Determine the mode tag to persist for inherited ``extra_*`` additions (#216)."""
    if not current_items:
        return None
    if current_override_mode is not None or current_tag is not None:
        return current_tag

    if not is_existing_file:
        if current_policy_mode in ("off", "blacklist", "whitelist"):
            return current_policy_mode
        return None

    # Existing compartment file could not be parsed: never authorize as whitelist.
    if existing_items is None:
        return None

    # Pre-existing untagged entries (e.g. legacy alpha1 or prior off-mode saves):
    # preserve blacklist/off meaning, never promote untagged entries to whitelist.
    if existing_items and existing_tag is None:
        if existing_policy_mode in ("blacklist", "off"):
            return existing_policy_mode
        return None

    # Newly added entries on an existing compartment: only stamp whitelist when
    # the base policy did not change during this save.
    if current_policy == existing_policy:
        if current_policy_mode in ("off", "blacklist", "whitelist"):
            return current_policy_mode
        return None
    if current_policy_mode in ("blacklist", "off"):
        return current_policy_mode
    return None


def _stamp_saved_addition_modes(
    compartment: Compartment,
    *,
    existing: Compartment | None = None,
    is_existing_file: bool = False,
) -> None:
    """Record the base policy's filter mode when saving inherited ``extra_*`` additions (#216)."""
    net = compartment.network
    if not net.extra_hosts:
        net.extra_hosts_mode = None
    if not net.extra_cidrs:
        net.extra_cidrs_mode = None

    need_host = (
        bool(net.extra_hosts)
        and net.hostname_mode is None
        and net.extra_hosts_mode is None
    )
    need_ip = (
        bool(net.extra_cidrs)
        and net.ip_mode is None
        and net.extra_cidrs_mode is None
    )
    if not need_host and not need_ip:
        return

    h_mode, ip_mode = _resolve_policy_network_modes(compartment.policy)
    orig_h_mode: str | None = None
    orig_ip_mode: str | None = None
    if existing is not None:
        orig_h_mode, orig_ip_mode = _resolve_policy_network_modes(existing.policy)

    if need_host:
        net.extra_hosts_mode = _stamp_one_addition_mode(
            net.extra_hosts,
            net.hostname_mode,
            net.replace_hosts,
            net.extra_hosts_mode,
            h_mode,
            existing_items=existing.network.extra_hosts if existing is not None else None,
            existing_tag=existing.network.extra_hosts_mode if existing is not None else None,
            existing_policy=existing.policy if existing is not None else None,
            existing_policy_mode=orig_h_mode,
            current_policy=compartment.policy,
            is_existing_file=is_existing_file,
        )
    if need_ip:
        net.extra_cidrs_mode = _stamp_one_addition_mode(
            net.extra_cidrs,
            net.ip_mode,
            net.replace_cidrs,
            net.extra_cidrs_mode,
            ip_mode,
            existing_items=existing.network.extra_cidrs if existing is not None else None,
            existing_tag=existing.network.extra_cidrs_mode if existing is not None else None,
            existing_policy=existing.policy if existing is not None else None,
            existing_policy_mode=orig_ip_mode,
            current_policy=compartment.policy,
            is_existing_file=is_existing_file,
        )


def create_compartment(
    name: str,
    *,
    policy: str = "untrusted",
    color: str = "blue",
    disposable: bool = False,
    compact_header: bool = False,
    bound_dirs: list[BoundDirectory] | None = None,
    env_vars: dict[str, str] | None = None,
    network: NetworkOverrides | None = None,
    dbus_talk: list[str] | None = None,
    dbus_own: list[str] | None = None,
    dbus_see: list[str] | None = None,
    description: str = "",
    secrets_backend: str = "plaintext",
    base_dir: Path | None = None,
) -> Compartment:
    """Create and persist a new compartment."""
    compartment = Compartment(
        name=name,
        policy=policy,
        color=color,
        disposable=disposable,
        compact_header=compact_header,
        bound_dirs=list(bound_dirs) if bound_dirs else [],
        env_vars=dict(env_vars) if env_vars else {},
        network=copy.deepcopy(network) if network else NetworkOverrides(),
        dbus_talk=list(dbus_talk) if dbus_talk else [],
        dbus_own=list(dbus_own) if dbus_own else [],
        dbus_see=list(dbus_see) if dbus_see else [],
        description=description,
        secrets_backend=secrets_backend,
    )

    with compartment_lock(name, base_dir=base_dir, shared=False):
        comp_dir = compartment.get_dir(base_dir)
        meta_path = compartment.get_metadata_path(base_dir)
        if meta_path.exists() or comp_dir.exists():
            raise CompartmentExistsError(f"Compartment '{name}' already exists")

        comp_dir.mkdir(parents=True, mode=0o700)
        if not compartment.disposable:
            compartment.get_home_dir(base_dir).mkdir(mode=0o700)

        _stamp_saved_addition_modes(compartment, existing=None, is_existing_file=False)
        atomic_write_json(meta_path, compartment.to_dict())
    return compartment


def _load_compartment_unlocked(
    name: str,
    base_dir: Path | None = None,
    *,
    migrate_media_id: bool = False,
) -> tuple[Compartment, bool]:
    """Load a compartment without acquiring ``compartment_lock``; returns ``(comp, needs_migration)``."""
    validate_compartment_name(name)
    meta_path = get_compartment_dir(name, base_dir) / "compartment.json"
    if not meta_path.exists():
        raise CompartmentNotFoundError(f"Compartment '{name}' not found")

    try:
        data = json.loads(meta_path.read_text())
    except json.JSONDecodeError as e:
        raise CompartmentError(f"Corrupted compartment metadata {meta_path}: {e}") from e
    except OSError as e:
        raise CompartmentError(f"Failed to read compartment {meta_path}: {e}") from e

    needs_migration = not isinstance(data, dict) or not data.get("media_id")
    compartment = Compartment.from_dict(data)
    if compartment.name != name:
        raise CompartmentValidationError(
            f"Compartment metadata name {compartment.name!r} does not match directory {name!r}"
        )

    if needs_migration and migrate_media_id:
        compartment.media_id = new_media_id()
        try:
            atomic_write_json(meta_path, compartment.to_dict())
        except OSError:
            # Read-only metadata directory: keep deterministic fallback ID from from_dict()
            compartment = Compartment.from_dict(data)
        needs_migration = False
    return compartment, needs_migration


def load_compartment(name: str, base_dir: Path | None = None) -> Compartment:
    """Load an existing compartment from disk (safely migrating legacy missing ``media_id``)."""
    comp, needs_migration = _load_compartment_unlocked(name, base_dir=base_dir)
    if needs_migration:
        lock_path = (resolve_base_dir(base_dir) / ".locks" / f"{name}.lock").resolve(strict=False)
        held = _thread_held_locks().get(lock_path)
        if held is True:
            comp, _ = _load_compartment_unlocked(
                name,
                base_dir=base_dir,
                migrate_media_id=True,
            )
        elif held is False:
            # Current thread holds a shared lock (e.g. launch read path); avoid
            # LOCK_SH -> LOCK_EX self-deadlock on a second FD (#230, #236).
            return comp
        else:
            with compartment_lock(name, base_dir=base_dir, shared=False):
                comp, _ = _load_compartment_unlocked(
                    name,
                    base_dir=base_dir,
                    migrate_media_id=True,
                )
    return comp


def update_compartment(
    name: str,
    mutate: Callable[[Compartment], None],
    *,
    base_dir: Path | None = None,
    expected_media_id: str | None = None,
) -> Compartment:
    """Atomically apply field-scoped mutations to the latest compartment record under lock (#225)."""
    with compartment_lock(name, base_dir=base_dir, shared=False):
        compartment, _ = _load_compartment_unlocked(name, base_dir=base_dir)
        if expected_media_id is not None and compartment.media_id != expected_media_id:
            raise CompartmentError(
                f"Compartment '{name}' was replaced on disk — refresh before saving"
            )
        mutate(compartment)
        save_compartment(compartment, base_dir=base_dir)
        return compartment


def save_compartment(compartment: Compartment, base_dir: Path | None = None) -> None:
    """Persist changes to an existing compartment."""
    meta_path = compartment.get_metadata_path(base_dir)
    if not compartment.get_dir(base_dir).exists():
        raise CompartmentNotFoundError(f"Compartment '{compartment.name}' not found")
    if not compartment.disposable:
        compartment.get_home_dir(base_dir).mkdir(parents=True, exist_ok=True, mode=0o700)
    is_existing_file = meta_path.exists()
    existing: Compartment | None = None
    if is_existing_file:
        try:
            existing_raw = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(existing_raw, dict):
                existing = Compartment.from_dict(existing_raw)
        except (OSError, ValueError, CompartmentError):
            existing = None
    if (
        existing is not None
        and existing.media_id
        and compartment.media_id
        and existing.media_id != compartment.media_id
    ):
        raise CompartmentError(
            f"Refusing to overwrite compartment '{compartment.name}': compartment identity changed on disk"
        )
    _stamp_saved_addition_modes(
        compartment,
        existing=existing,
        is_existing_file=is_existing_file,
    )
    atomic_write_json(meta_path, compartment.to_dict())


def list_compartments(base_dir: Path | None = None) -> list[Compartment]:
    """Return all valid compartments sorted by name."""
    root = resolve_base_dir(base_dir)
    if not root.exists():
        return []

    compartments: list[Compartment] = []
    for entry in sorted(root.iterdir()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        meta_path = entry / "compartment.json"
        if not meta_path.exists():
            continue
        try:
            compartments.append(load_compartment(entry.name, base_dir=base_dir))
        except CompartmentError:
            continue
    return compartments


def _safe_copy_tree_fd(src_dir: Path, dst_dir: Path) -> None:
    """Iteratively copy a directory tree using ``dir_fd`` + ``O_NOFOLLOW`` (#191, #251).

    Preserves symlinks verbatim, skips special files (FIFOs, sockets, devices),
    guards against TOCTOU symlink-swap races, and bounds open ``dir_fd`` count
    so deeply nested directories cannot trigger ``RecursionError`` or ``EMFILE``.
    """
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    max_open_pairs = 16
    window_pairs = 8

    dst_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    root_src_fd = os.open(str(src_dir), os.O_RDONLY | o_dir | o_nofollow)
    try:
        root_dst_fd = os.open(str(dst_dir), os.O_RDONLY | o_dir | o_nofollow)
    except BaseException:
        os.close(root_src_fd)
        raise

    # Frame: [name, src_fd_or_None, dst_fd_or_None, entry_names, next_idx, dir_mode_or_None]
    stack: list[list] = [
        ["", root_src_fd, root_dst_fd, sorted(os.listdir(root_src_fd)), 0, None]
    ]
    open_pairs = 1

    def _close_pair(idx: int) -> None:
        nonlocal open_pairs
        closed = False
        if stack[idx][1] is not None:
            os.close(stack[idx][1])
            stack[idx][1] = None
            closed = True
        if stack[idx][2] is not None:
            os.close(stack[idx][2])
            stack[idx][2] = None
            closed = True
        if closed:
            open_pairs -= 1

    def _evict_pairs_for_budget(target_max: int, *, protect_from: int, exclude: int = -1) -> None:
        """Close non-root cached (src_fd, dst_fd) pairs until ``open_pairs <= target_max`` (#251).

        Evicts the cached checkpoint creating the smallest gap between surrounding
        open ancestors so checkpoints stay evenly distributed across deep trees.
        """
        while open_pairs > target_max:
            open_idxs = [
                j
                for j in range(len(stack))
                if stack[j][1] is not None or stack[j][2] is not None
            ]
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
            _close_pair(open_idxs[best_pos])

    def _ensure_pair(idx: int) -> tuple[int, int]:
        nonlocal open_pairs
        s_fd = stack[idx][1]
        d_fd = stack[idx][2]
        if s_fd is not None and d_fd is not None:
            return s_fd, d_fd
        anchor = idx - 1
        while anchor > 0 and (stack[anchor][1] is None or stack[anchor][2] is None):
            anchor -= 1
        cur_s: int = stack[anchor][1]
        cur_d: int = stack[anchor][2]
        retain_start = max(anchor + 1, idx - window_pairs + 1)
        checkpoint_stride = max(1, (idx - anchor) // max(1, max_open_pairs - window_pairs - 1))
        cur_owned = False
        try:
            for i in range(anchor + 1, idx + 1):
                part = stack[i][0]
                nxt_s = os.open(part, os.O_RDONLY | o_dir | o_nofollow, dir_fd=cur_s)
                try:
                    nxt_d = os.open(part, os.O_RDONLY | o_dir | o_nofollow, dir_fd=cur_d)
                except BaseException:
                    os.close(nxt_s)
                    raise
                if cur_owned:
                    os.close(cur_s)
                    os.close(cur_d)
                    cur_owned = False
                should_cache = (
                    i >= retain_start
                    or (i > anchor and ((i - anchor) % checkpoint_stride == 0))
                )
                if should_cache:
                    _evict_pairs_for_budget(max_open_pairs - 1, protect_from=retain_start, exclude=anchor)
                    if open_pairs < max_open_pairs:
                        if stack[i][1] is not None:
                            os.close(stack[i][1])
                        if stack[i][2] is not None:
                            os.close(stack[i][2])
                        stack[i][1] = nxt_s
                        stack[i][2] = nxt_d
                        open_pairs += 1
                        cur_s, cur_d = nxt_s, nxt_d
                    else:
                        cur_s, cur_d = nxt_s, nxt_d
                        cur_owned = True
                else:
                    cur_s, cur_d = nxt_s, nxt_d
                    cur_owned = True
            if cur_owned:
                _evict_pairs_for_budget(max_open_pairs - 1, protect_from=retain_start)
                if stack[idx][1] is not None:
                    os.close(stack[idx][1])
                if stack[idx][2] is not None:
                    os.close(stack[idx][2])
                stack[idx][1] = cur_s
                stack[idx][2] = cur_d
                open_pairs += 1
                cur_owned = False
            return stack[idx][1], stack[idx][2]
        except BaseException:
            if cur_owned:
                os.close(cur_s)
                os.close(cur_d)
            raise

    try:
        while stack:
            top_idx = len(stack) - 1
            frame = stack[top_idx]
            names: list[str] = frame[3]
            next_idx: int = frame[4]

            if next_idx >= len(names):
                _close_pair(top_idx)
                stack.pop()
                continue

            name = names[next_idx]
            frame[4] = next_idx + 1
            src_fd, dst_fd = _ensure_pair(top_idx)

            try:
                st = os.lstat(name, dir_fd=src_fd)
            except FileNotFoundError:
                continue
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                target = os.readlink(name, dir_fd=src_fd)
                os.symlink(target, name, dir_fd=dst_fd)
            elif stat.S_ISDIR(mode):
                child_src_fd = os.open(name, os.O_RDONLY | o_dir | o_nofollow, dir_fd=src_fd)
                try:
                    os.mkdir(name, 0o700, dir_fd=dst_fd)
                    child_dst_fd = os.open(name, os.O_RDONLY | o_dir | o_nofollow, dir_fd=dst_fd)
                except BaseException:
                    os.close(child_src_fd)
                    raise
                try:
                    try:
                        os.fchmod(child_dst_fd, stat.S_IMODE(mode) | 0o700)
                    except OSError:
                        pass
                    child_names = sorted(os.listdir(child_src_fd))
                except BaseException:
                    os.close(child_dst_fd)
                    os.close(child_src_fd)
                    raise
                open_pairs += 1
                stack.append([name, child_src_fd, child_dst_fd, child_names, 0, None])
                _evict_pairs_for_budget(max_open_pairs, protect_from=max(1, len(stack) - window_pairs))
            elif stat.S_ISREG(mode):
                in_fd = os.open(name, os.O_RDONLY | o_nofollow, dir_fd=src_fd)
                try:
                    out_fd = os.open(
                        name,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow,
                        stat.S_IMODE(mode) | 0o600,
                        dir_fd=dst_fd,
                    )
                    try:
                        while True:
                            chunk = os.read(in_fd, 65536)
                            if not chunk:
                                break
                            view = memoryview(chunk)
                            written = 0
                            while written < len(view):
                                written += os.write(out_fd, view[written:])
                        try:
                            os.fchmod(out_fd, stat.S_IMODE(mode))
                        except OSError:
                            pass
                    finally:
                        os.close(out_fd)
                finally:
                    os.close(in_fd)
            # FIFOs, sockets, and device nodes are skipped safely.
    finally:
        for i in range(len(stack) - 1, -1, -1):
            for slot in (1, 2):
                if stack[i][slot] is not None:
                    try:
                        os.close(stack[i][slot])
                    except OSError:
                        pass
                    stack[i][slot] = None


def _stop_running_compartment_instances(
    name: str,
    *,
    running_dir: Path | None = None,
) -> None:
    """Stop any live running instances of ``name`` before destructive reset/destroy.

    Fails closed by raising ``CompartmentError`` if instance state cannot be
    verified or if running instances cannot be stopped (#191).
    """
    from bui.core.detection import RuntimeDirError
    from bui.core.runtime.lifecycle import RuntimeControlError, kill_instance
    from bui.core.runtime.registry import get_running_instances_for_compartment

    try:
        matches = get_running_instances_for_compartment(
            name,
            prune_stale=False,
            strict=True,
            running_dir=running_dir,
        )
    except (OSError, RuntimeDirError, ValueError) as e:
        raise CompartmentError(
            f"Cannot verify running instances for compartment '{name}': {e}"
        ) from e
    for inst in matches:
        try:
            kill_instance(inst, running_dir=running_dir)
        except (RuntimeControlError, OSError) as e:
            raise CompartmentError(
                f"Failed to stop running instance '{inst.instance_id}' of '{name}': {e}"
            ) from e


def clone_compartment(
    src_name: str,
    dst_name: str,
    *,
    copy_home: bool = True,
    base_dir: Path | None = None,
    running_dir: Path | None = None,
) -> Compartment:
    """Clone an existing compartment atomically (policy, overrides, and optionally home data).

    Refuses to copy the home directory of a running compartment (preventing live
    sandbox TOCTOU symlink races), serializes with launch/lifecycle operations
    via per-compartment advisory locks, assigns a fresh ``media_id``, and stages
    all files in a hidden temporary directory using ``dir_fd`` + ``O_NOFOLLOW``
    before publishing (#191, #209).
    """
    import tempfile

    from bui.core.detection import RuntimeDirError
    from bui.core.runtime.registry import get_running_instances_for_compartment

    validate_compartment_name(src_name)
    validate_compartment_name(dst_name)

    with contextlib.ExitStack() as stack:
        for lock_name in sorted({src_name, dst_name}):
            is_shared = (lock_name == src_name) and (lock_name != dst_name) and (not copy_home)
            stack.enter_context(compartment_lock(lock_name, base_dir=base_dir, shared=is_shared))

        src, _ = _load_compartment_unlocked(src_name, base_dir=base_dir)
        root = resolve_base_dir(base_dir)
        dst_dir = root / dst_name
        if dst_dir.exists() or dst_dir.is_symlink():
            raise CompartmentExistsError(f"Compartment '{dst_name}' already exists")

        copying_home = copy_home and not src.disposable
        if copying_home:
            try:
                live = get_running_instances_for_compartment(
                    src.name,
                    prune_stale=False,
                    strict=True,
                    running_dir=running_dir,
                )
            except (OSError, RuntimeDirError, ValueError) as e:
                raise CompartmentError(
                    f"Cannot verify running instances of '{src.name}' before cloning home: {e}"
                ) from e
            if live:
                raise CompartmentError(
                    f"Compartment '{src.name}' has {len(live)} running instance(s). "
                    "Stop running instances before cloning its home directory (or clone without home)."
                )

        dst = Compartment(
            name=dst_name,
            policy=src.policy,
            color=src.color,
            disposable=src.disposable,
            compact_header=src.compact_header,
            bound_dirs=copy.deepcopy(src.bound_dirs),
            env_vars=dict(src.env_vars),
            network=copy.deepcopy(src.network),
            dbus_talk=list(src.dbus_talk),
            dbus_own=list(src.dbus_own),
            dbus_see=list(src.dbus_see),
            description=src.description,
            secrets_backend=src.secrets_backend,
            secret_keys=[],
        )

        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        stage_dir = Path(tempfile.mkdtemp(prefix=f".clone-{dst_name}-", dir=str(root)))
        try:
            os.chmod(stage_dir, 0o700)
            if not dst.disposable:
                stage_home = stage_dir / "home"
                stage_home.mkdir(mode=0o700)
                if copy_home:
                    src_home = src.get_home_dir(base_dir)
                    if src_home.exists():
                        _safe_copy_tree_fd(src_home, stage_home)

            atomic_write_json(stage_dir / "compartment.json", dst.to_dict(), mode=0o600)
            os.rename(stage_dir, dst_dir)
        except Exception:
            safe_rmtree(stage_dir)
            raise

    return dst


def reset_compartment(
    name: str,
    base_dir: Path | None = None,
    *,
    running_dir: Path | None = None,
) -> None:
    """Wipe a compartment's persistent home directory while keeping its config.

    Stops any live running instances first to avoid deleting files under active sandboxes.
    """
    with compartment_lock(name, base_dir=base_dir, shared=False):
        compartment, _ = _load_compartment_unlocked(name, base_dir=base_dir)
        _stop_running_compartment_instances(compartment.name, running_dir=running_dir)
        home_dir = compartment.get_home_dir(base_dir)
        if home_dir.exists() or home_dir.is_symlink():
            safe_rmtree(home_dir)
        if not compartment.disposable:
            home_dir.mkdir(parents=True, exist_ok=True, mode=0o700)


def destroy_compartment(
    name: str,
    *,
    base_dir: Path | None = None,
    bin_dir: Path | None = None,
    applications_dir: Path | None = None,
    icons_dir: Path | None = None,
    running_dir: Path | None = None,
) -> dict[str, list[str]]:
    """Destroy a compartment, stopping running instances and removing launchers and state."""
    from bui.core.desktop.entries import DesktopEntryError, _verify_existing_desktop_ownership
    from bui.core.desktop.pipewire_media import PipeWireMediaError, clear_compartment_media_permissions
    from bui.core.desktop.shims import _parse_shim_metadata

    with compartment_lock(name, base_dir=base_dir, shared=False):
        compartment, _ = _load_compartment_unlocked(name, base_dir=base_dir)
        _stop_running_compartment_instances(compartment.name, running_dir=running_dir)
        bin_root = bin_dir if bin_dir is not None else get_bin_dir()
        apps_root = applications_dir if applications_dir is not None else get_applications_dir()
        icons_root = icons_dir if icons_dir is not None else get_icons_dir()

        removed_shims: list[str] = []
        for shim_name in compartment.launchers.shims:
            if "/" in shim_name or "\\" in shim_name or shim_name in ("", ".", ".."):
                continue
            shim_path = bin_root / shim_name
            if not shim_path.exists() or shim_path.is_symlink():
                continue
            parsed_shim = _parse_shim_metadata(shim_path)
            if parsed_shim is not None and parsed_shim.compartment == compartment.name:
                shim_path.unlink()
                removed_shims.append(str(shim_path))

        removed_desktop: list[str] = []
        removed_icons: list[str] = []
        skipped_desktop: list[str] = []
        for desktop_id in compartment.launchers.desktop_entries:
            if "/" in desktop_id or "\\" in desktop_id or desktop_id in ("", ".", ".."):
                continue
            filename = desktop_id if desktop_id.endswith(".desktop") else f"{desktop_id}.desktop"
            stem = filename[:-8]
            desktop_path = apps_root / filename
            if not desktop_path.exists() and not desktop_path.is_symlink():
                continue
            icon_path = icons_root / f"{stem}.svg"
            try:
                _verify_existing_desktop_ownership(
                    desktop_path,
                    action="remove",
                    expected_compartment=compartment.name,
                    entry_id=stem,
                    expected_icon_path=icon_path,
                )
            except (DesktopEntryError, OSError) as e:
                skipped_desktop.append(f"{desktop_path}: {e}")
                continue
            desktop_path.unlink()
            removed_desktop.append(str(desktop_path))
            if icon_path.is_file() and not icon_path.is_symlink():
                icon_path.unlink()
                removed_icons.append(str(icon_path))

        # Purge keyring secrets BEFORE deleting comp_dir (so media_id & pending purge
        # state are preserved if the keyring is locked or unavailable during an outage, #236).
        if (
            compartment.secrets_backend == "keyring"
            or compartment.secret_keys
            or compartment.pending_keyring_purge
            or compartment.pending_keyring_unresolved_keys
        ):
            from bui.core.compartments.secrets import (
                detect_keyring_status,
                purge_compartment_keyring_secrets,
            )

            kr = detect_keyring_status()
            if not kr.ready:
                raise CompartmentError(
                    f"Cannot purge keyring secrets for compartment '{name}': {kr.reason}. "
                    "Restore/unlock the keyring before destroying this compartment."
                )
            keys_to_purge = sorted(
                set(compartment.secret_keys)
                | set(compartment.pending_keyring_purge_keys)
                | set(compartment.pending_keyring_unresolved_keys)
            )
            purge_compartment_keyring_secrets(compartment.media_id, keys_to_purge)

        comp_dir = compartment.get_dir(base_dir)
        safe_rmtree(comp_dir)

    try:
        clear_compartment_media_permissions(compartment.media_id)
    except (PipeWireMediaError, OSError):
        pass

    return {
        "removed_shims": removed_shims,
        "removed_desktop_entries": removed_desktop,
        "removed_icons": removed_icons,
        "skipped_desktop_entries": skipped_desktop,
        "removed_dir": [str(comp_dir)],
    }
