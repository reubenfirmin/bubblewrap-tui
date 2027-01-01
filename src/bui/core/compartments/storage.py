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
from bui.core.fileutils import atomic_write_json, ensure_private_dir
from bui.core.model.bound_directory import BoundDirectory
from bui.core.primitives.fs_tree import (
    open_dir_fd_relaxing_mode,
    safe_rmtree,
    select_eviction_index,
)


_lock_state = threading.local()


def _thread_held_locks() -> dict[Path, bool]:
    """Return per-thread map of ``lock_path -> is_exclusive`` for deadlock-free re-entry."""
    held = getattr(_lock_state, "held", None)
    if held is None:
        held = {}
        _lock_state.held = held
    return held


def _ensure_private_compartment_dir(path: Path, label: str = "directory") -> Path:
    """Create or verify a user-owned, non-symlink ``0o700`` compartment dir (#384)."""
    try:
        return ensure_private_dir(path)
    except PermissionError as e:
        raise CompartmentError(f"Refusing untrusted/symlinked {label} {path}: {e}") from e


def _ensure_compartment_tree_dirs(base_dir: Path | None = None) -> Path:
    """Verify/create private ``0o700`` state_dir (when default) and compartments_dir (#384)."""
    root = resolve_base_dir(base_dir)
    if base_dir is None:
        from bui.core.paths import get_state_dir

        _ensure_private_compartment_dir(get_state_dir(), "state directory")
    return _ensure_private_compartment_dir(root, "compartments directory")


def _open_inventory_lock_fd(*, base_dir: Path | None = None) -> tuple[int, Path]:
    root = _ensure_compartment_tree_dirs(base_dir)
    locks_dir = _ensure_private_compartment_dir(root / ".locks", "lock directory")
    lock_path = (locks_dir / ".inventory.lock").resolve(strict=False)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except OSError:
        pass
    return fd, lock_path


@contextlib.contextmanager
def compartments_inventory_lock(
    *,
    base_dir: Path | None = None,
    shared: bool = False,
) -> Iterator[None]:
    """Coordinate compartment creation/cloning (shared) with whole-tree uninstall (exclusive) (#261).

    Always acquire before any per-compartment ``compartment_lock`` to maintain a
    strict lock ordering (inventory -> per-compartment) with zero deadlock risk.
    Re-verifies inode identity after ``flock`` so waiters retry cleanly if a
    concurrent uninstall unlinked the previous lock file before releasing it.
    """
    root = resolve_base_dir(base_dir)
    expected_lock_path = (root / ".locks" / ".inventory.lock").resolve(strict=False)
    held = _thread_held_locks()
    prev = held.get(expected_lock_path)
    if prev is True or (shared and prev is False):
        yield
        return
    if prev is False and not shared:
        raise CompartmentError(
            f"Cannot upgrade held shared inventory lock to exclusive on the same thread ({expected_lock_path.name})"
        )

    while True:
        fd, lock_path = _open_inventory_lock_fd(base_dir=base_dir)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
            fd_st = os.fstat(fd)
            try:
                path_st = os.lstat(lock_path)
            except FileNotFoundError:
                path_st = None
            if (
                path_st is not None
                and stat.S_ISREG(path_st.st_mode)
                and (fd_st.st_dev, fd_st.st_ino) == (path_st.st_dev, path_st.st_ino)
            ):
                break
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)

    try:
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


def _open_compartment_lock_fd(name: str, *, base_dir: Path | None = None) -> tuple[int, Path]:
    validate_compartment_name(name)
    root = _ensure_compartment_tree_dirs(base_dir)
    locks_dir = _ensure_private_compartment_dir(root / ".locks", "lock directory")
    lock_path = (locks_dir / f"{name}.lock").resolve(strict=False)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except OSError:
        pass
    return fd, lock_path


def _acquire_verified_compartment_lock_fd(
    name: str,
    *,
    base_dir: Path | None = None,
    shared: bool = False,
) -> tuple[int, Path]:
    """Acquire ``flock`` on ``<base_dir>/.locks/<name>.lock`` with post-lock ``(st_dev, st_ino)`` retry (#374)."""
    while True:
        fd, lock_path = _open_compartment_lock_fd(name, base_dir=base_dir)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
            fd_st = os.fstat(fd)
            try:
                path_st = os.lstat(lock_path)
            except FileNotFoundError:
                path_st = None
            if (
                path_st is not None
                and stat.S_ISREG(path_st.st_mode)
                and (fd_st.st_dev, fd_st.st_ino) == (path_st.st_dev, path_st.st_ino)
            ):
                return fd, lock_path
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


@contextlib.contextmanager
def compartment_lock(
    name: str,
    *,
    base_dir: Path | None = None,
    shared: bool = False,
) -> Iterator[None]:
    """Acquire an advisory ``flock`` for ``name`` under ``<base_dir>/.locks/<name>.lock`` (#191, #374).

    Stored outside ``<base_dir>/<name>/`` so ``destroy_compartment`` and
    ``clone_compartment`` renames never unlink the locked inode, opened with
    ``O_CLOEXEC`` so sandboxed child processes never inherit the lock FD, and
    re-verifies ``(st_dev, st_ino)`` after ``flock`` so waiters retry cleanly if
    a concurrent cleanup/uninstall unlinked the previous lock file mid-wait.
    """
    validate_compartment_name(name)
    root = resolve_base_dir(base_dir)
    expected_lock_path = (root / ".locks" / f"{name}.lock").resolve(strict=False)
    held = _thread_held_locks()
    prev = held.get(expected_lock_path)
    if prev is True or (shared and prev is False):
        yield
        return
    if prev is False and not shared:
        raise CompartmentError(
            f"Cannot upgrade held shared compartment lock to exclusive on the same thread ({expected_lock_path.name})"
        )

    fd, lock_path = _acquire_verified_compartment_lock_fd(
        name, base_dir=base_dir, shared=shared
    )
    try:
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
    """Load a compartment and hold shared inventory + compartment ``flock`` through registration (#191, #209, #314).

    Acquires ``compartments_inventory_lock(shared=True)`` BEFORE the per-compartment
    lock so lock ordering matches ``run_uninstall()`` (inventory -> compartment)
    and serializes every compartment launch against both full and ``--keep-data``
    uninstalls. Migrates legacy metadata lacking ``media_id`` under an exclusive
    per-compartment lock on the **same** open file description before atomically
    downgrading to ``LOCK_SH``.
    """
    inv_cm = compartments_inventory_lock(base_dir=base_dir, shared=True)
    inv_cm.__enter__()
    inv_released = False
    fd: int | None = None
    lock_path: Path | None = None
    held = _thread_held_locks()
    released = False

    def _release() -> None:
        nonlocal released, inv_released
        if released:
            return
        released = True
        if lock_path is not None:
            held.pop(lock_path, None)
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass
        if not inv_released:
            inv_released = True
            inv_cm.__exit__(None, None, None)

    try:
        fd, lock_path = _acquire_verified_compartment_lock_fd(
            name, base_dir=base_dir, shared=True
        )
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
    from bui.core.profiles import BUI_PROFILES_DIR, resolve_policy_path

    data: dict[str, Any] | None = None
    stem, candidate, is_bare, _expected = resolve_policy_path(
        policy,
        profiles_dir=BUI_PROFILES_DIR,
        initialize=False,
        materialize_builtin=False,
    )
    if candidate is not None and candidate.is_file():
        try:
            loaded = json.loads(candidate.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, ValueError):
            pass
    if data is None and is_bare:
        starters = build_starter_profiles()
        raw = starters.get(stem)
        if isinstance(raw, dict):
            data = raw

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
    """Create and persist a new compartment (low-level storage helper; see ``lifecycle.create_compartment``)."""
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

    with compartments_inventory_lock(base_dir=base_dir, shared=True):
        with compartment_lock(name, base_dir=base_dir, shared=False):
            _ensure_compartment_tree_dirs(base_dir)
            comp_dir = compartment.get_dir(base_dir)
            meta_path = compartment.get_metadata_path(base_dir)
            if os.path.lexists(meta_path) or os.path.lexists(comp_dir):
                raise CompartmentExistsError(f"Compartment '{name}' already exists")

            _ensure_private_compartment_dir(comp_dir, "compartment directory")
            if not compartment.disposable:
                _ensure_private_compartment_dir(
                    compartment.get_home_dir(base_dir), "compartment home directory"
                )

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
            with compartments_inventory_lock(base_dir=base_dir, shared=True):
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
    """Atomically apply field-scoped mutations to the latest compartment record under lock (#225, #374)."""
    with compartments_inventory_lock(base_dir=base_dir, shared=True):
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
    """Persist changes to an existing compartment under inventory + compartment locks (#374)."""
    validate_compartment_name(compartment.name)
    root = resolve_base_dir(base_dir)
    lock_path = (root / ".locks" / f"{compartment.name}.lock").resolve(strict=False)
    already_holds_comp_lock = _thread_held_locks().get(lock_path) is True

    with contextlib.ExitStack() as stack:
        if not already_holds_comp_lock:
            stack.enter_context(compartments_inventory_lock(base_dir=base_dir, shared=True))
            stack.enter_context(
                compartment_lock(compartment.name, base_dir=base_dir, shared=False)
            )
        meta_path = compartment.get_metadata_path(base_dir)
        comp_dir = compartment.get_dir(base_dir)
        if not os.path.lexists(comp_dir):
            raise CompartmentNotFoundError(f"Compartment '{compartment.name}' not found")
        _ensure_private_compartment_dir(comp_dir, "compartment directory")
        if not compartment.disposable:
            _ensure_private_compartment_dir(
                compartment.get_home_dir(base_dir), "compartment home directory"
            )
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


def list_compartments(base_dir: Path | None = None, *, migrate: bool = True) -> list[Compartment]:
    """Return all valid compartments sorted by name.

    When ``migrate=False``, discovers compartments strictly read-only without
    creating ``.locks/`` or rewriting legacy ``compartment.json`` files lacking
    ``media_id`` (#261).
    """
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
            if migrate:
                compartments.append(load_compartment(entry.name, base_dir=base_dir))
            else:
                comp, _ = _load_compartment_unlocked(
                    entry.name, base_dir=base_dir, migrate_media_id=False
                )
                compartments.append(comp)
        except CompartmentError:
            continue
    return compartments


def _safe_copy_tree_fd(src_dir: Path, dst_dir: Path) -> None:
    """Iteratively copy a directory tree using ``dir_fd`` + ``O_NOFOLLOW`` (#191, #251, #317 / M-20).

    Preserves symlinks verbatim, skips special files (FIFOs, sockets, devices),
    temporarily relaxes and restores owner-owned ``0o000`` directories/files via
    pinned ``O_PATH`` FDs, opens regular files with ``O_NONBLOCK`` + ``S_ISREG``
    post-open verification, guards against TOCTOU symlink-swap races, and bounds
    open ``dir_fd`` count so deeply nested directories cannot trigger
    ``RecursionError`` or ``EMFILE``.
    """
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    o_path = getattr(os, "O_PATH", 0)
    my_uid = os.getuid()
    max_open_pairs = 16
    window_pairs = 8

    dst_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    root_opened = open_dir_fd_relaxing_mode(None, str(src_dir), my_uid)
    if root_opened is None:
        raise PermissionError(f"Cannot safely open source directory: {src_dir}")
    root_src_fd, root_orig_src_mode = root_opened
    try:
        root_dst_fd = os.open(str(dst_dir), os.O_RDONLY | o_dir | o_nofollow)
    except BaseException:
        if root_orig_src_mode is not None:
            try:
                os.fchmod(root_src_fd, root_orig_src_mode)
            except OSError:
                pass
        os.close(root_src_fd)
        raise

    try:
        root_names = sorted(os.listdir(root_src_fd))
    except BaseException:
        if root_orig_src_mode is not None:
            try:
                os.fchmod(root_src_fd, root_orig_src_mode)
            except OSError:
                pass
        os.close(root_dst_fd)
        os.close(root_src_fd)
        raise

    # Frame: [name, src_fd_or_None, dst_fd_or_None, entry_names, next_idx, orig_src_mode_or_None, orig_dst_mode_or_None]
    stack: list[list] = [
        ["", root_src_fd, root_dst_fd, root_names, 0, root_orig_src_mode, None]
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
        """Close non-root cached (src_fd, dst_fd) pairs until ``open_pairs <= target_max`` (#251)."""
        while open_pairs > target_max:
            open_idxs = [
                j
                for j in range(len(stack))
                if stack[j][1] is not None or stack[j][2] is not None
            ]
            victim = select_eviction_index(
                open_idxs, len(stack), protect_from=protect_from, exclude=exclude
            )
            if victim is None:
                return
            _close_pair(victim)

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
                orig_src_mode: int | None = frame[5]
                orig_dst_mode: int | None = frame[6]
                if orig_src_mode is not None or orig_dst_mode is not None:
                    try:
                        s_fd, d_fd = _ensure_pair(top_idx)
                        if orig_src_mode is not None:
                            try:
                                os.fchmod(s_fd, orig_src_mode)
                            except OSError:
                                pass
                            frame[5] = None
                        if orig_dst_mode is not None:
                            try:
                                os.fchmod(d_fd, orig_dst_mode)
                            except OSError:
                                pass
                            frame[6] = None
                    except OSError:
                        pass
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
                orig_dir_mode = stat.S_IMODE(mode)
                opened_child = open_dir_fd_relaxing_mode(src_fd, name, my_uid)
                if opened_child is None:
                    raise PermissionError(f"Cannot safely open source subdirectory: {name!r}")
                child_src_fd, child_orig_src_mode = opened_child
                try:
                    os.mkdir(name, 0o700, dir_fd=dst_fd)
                    child_dst_fd = os.open(name, os.O_RDONLY | o_dir | o_nofollow, dir_fd=dst_fd)
                except BaseException:
                    if child_orig_src_mode is not None:
                        try:
                            os.fchmod(child_src_fd, child_orig_src_mode)
                        except OSError:
                            pass
                    os.close(child_src_fd)
                    raise
                try:
                    try:
                        os.fchmod(child_dst_fd, orig_dir_mode | 0o700)
                    except OSError:
                        pass
                    child_names = sorted(os.listdir(child_src_fd))
                except BaseException:
                    if child_orig_src_mode is not None:
                        try:
                            os.fchmod(child_src_fd, child_orig_src_mode)
                        except OSError:
                            pass
                    os.close(child_dst_fd)
                    os.close(child_src_fd)
                    raise
                open_pairs += 1
                restore_dst = orig_dir_mode if (orig_dir_mode | 0o700) != orig_dir_mode else None
                stack.append(
                    [name, child_src_fd, child_dst_fd, child_names, 0, child_orig_src_mode, restore_dst]
                )
                _evict_pairs_for_budget(max_open_pairs, protect_from=max(1, len(stack) - window_pairs))
            elif stat.S_ISREG(mode):
                orig_file_mode = stat.S_IMODE(mode)
                restored_src_file_mode: int | None = None
                try:
                    in_fd = os.open(name, os.O_RDONLY | o_nofollow | o_nonblock, dir_fd=src_fd)
                except PermissionError:
                    if not o_path or st.st_uid != my_uid:
                        raise
                    pfd = os.open(name, o_path | o_nofollow, dir_fd=src_fd)
                    try:
                        pst = os.fstat(pfd)
                        if not stat.S_ISREG(pst.st_mode):
                            continue
                        if pst.st_uid != my_uid:
                            raise PermissionError(f"Cannot read file owned by uid {pst.st_uid}: {name!r}")
                        orig_file_mode = stat.S_IMODE(pst.st_mode)
                        os.chmod(f"/proc/self/fd/{pfd}", orig_file_mode | 0o400)
                        try:
                            in_fd = os.open(f"/proc/self/fd/{pfd}", os.O_RDONLY | o_nonblock)
                        except BaseException:
                            try:
                                os.chmod(f"/proc/self/fd/{pfd}", orig_file_mode)
                            except OSError:
                                pass
                            raise
                        restored_src_file_mode = orig_file_mode
                    finally:
                        os.close(pfd)

                try:
                    in_st = os.fstat(in_fd)
                    if not stat.S_ISREG(in_st.st_mode):
                        continue
                    out_fd = os.open(
                        name,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow,
                        orig_file_mode | 0o600,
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
                            os.fchmod(out_fd, orig_file_mode)
                        except OSError:
                            pass
                    finally:
                        os.close(out_fd)
                finally:
                    if restored_src_file_mode is not None:
                        try:
                            os.fchmod(in_fd, restored_src_file_mode)
                        except OSError:
                            pass
                    os.close(in_fd)
            # FIFOs, sockets, and device nodes are skipped safely.
    finally:
        # Restore any temporarily relaxed source directory modes deepest-first before closing FDs.
        for i in range(len(stack) - 1, -1, -1):
            orig_src_mode = stack[i][5]
            if orig_src_mode is not None:
                s_fd = stack[i][1]
                if s_fd is not None:
                    try:
                        os.fchmod(s_fd, orig_src_mode)
                    except OSError:
                        pass
                elif i > 0 and stack[0][1] is not None:
                    # Re-walk from still-open root_src_fd via O_PATH to restore evicted dir
                    cur = stack[0][1]
                    cur_owned = False
                    try:
                        for j in range(1, i + 1):
                            nxt = os.open(stack[j][0], (o_path or os.O_RDONLY) | o_dir | o_nofollow, dir_fd=cur)
                            if cur_owned:
                                os.close(cur)
                            cur = nxt
                            cur_owned = True
                        if cur_owned:
                            os.chmod(f"/proc/self/fd/{cur}", orig_src_mode)
                    except OSError:
                        pass
                    finally:
                        if cur_owned:
                            try:
                                os.close(cur)
                            except OSError:
                                pass
                stack[i][5] = None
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
        stack.enter_context(compartments_inventory_lock(base_dir=base_dir, shared=True))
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

        _ensure_compartment_tree_dirs(base_dir)
        stage_dir = Path(tempfile.mkdtemp(prefix=f".clone-{dst_name}-", dir=str(root)))
        try:
            _ensure_private_compartment_dir(stage_dir, "clone staging directory")
            if not dst.disposable:
                stage_home = _ensure_private_compartment_dir(
                    stage_dir / "home", "clone staging home directory"
                )
                if copy_home:
                    src_home = src.get_home_dir(base_dir)
                    if src_home.is_symlink():
                        raise CompartmentError(
                            f"Refusing to clone symlinked compartment home directory: {src_home}"
                        )
                    if src_home.exists():
                        try:
                            _safe_copy_tree_fd(src_home, stage_home)
                        except OSError as e:
                            raise CompartmentError(
                                f"Failed to copy home directory while cloning '{src.name}': {e}"
                            ) from e

            atomic_write_json(stage_dir / "compartment.json", dst.to_dict(), mode=0o600)
            os.rename(stage_dir, dst_dir)
        except BaseException:
            safe_rmtree(stage_dir)
            raise

    return dst


def reset_compartment(
    name: str,
    base_dir: Path | None = None,
    *,
    running_dir: Path | None = None,
) -> None:
    """Wipe a compartment's persistent home and overlay directories while keeping its config (#374).

    Stops any live running instances first to avoid deleting files under active sandboxes.
    """
    with compartments_inventory_lock(base_dir=base_dir, shared=True):
        with compartment_lock(name, base_dir=base_dir, shared=False):
            compartment, _ = _load_compartment_unlocked(name, base_dir=base_dir)
            _stop_running_compartment_instances(compartment.name, running_dir=running_dir)
            comp_dir = compartment.get_dir(base_dir)
            my_uid = os.getuid()
            for wipe_target in (
                compartment.get_home_dir(base_dir),
                comp_dir / "overlays",
                comp_dir / ".overlay-work",
            ):
                if wipe_target.exists() or wipe_target.is_symlink():
                    safe_rmtree(wipe_target, expected_uid=my_uid)
            if not compartment.disposable:
                _ensure_private_compartment_dir(
                    compartment.get_home_dir(base_dir), "compartment home directory"
                )
