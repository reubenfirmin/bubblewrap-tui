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
from bui.core.fileutils import atomic_write_json, safe_rmtree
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


def create_compartment(
    name: str,
    *,
    policy: str = "untrusted",
    color: str = "blue",
    disposable: bool = False,
    bound_dirs: list[BoundDirectory] | None = None,
    env_vars: dict[str, str] | None = None,
    network: NetworkOverrides | None = None,
    dbus_talk: list[str] | None = None,
    dbus_own: list[str] | None = None,
    dbus_see: list[str] | None = None,
    description: str = "",
    base_dir: Path | None = None,
) -> Compartment:
    """Create and persist a new compartment."""
    compartment = Compartment(
        name=name,
        policy=policy,
        color=color,
        disposable=disposable,
        bound_dirs=list(bound_dirs) if bound_dirs else [],
        env_vars=dict(env_vars) if env_vars else {},
        network=copy.deepcopy(network) if network else NetworkOverrides(),
        dbus_talk=list(dbus_talk) if dbus_talk else [],
        dbus_own=list(dbus_own) if dbus_own else [],
        dbus_see=list(dbus_see) if dbus_see else [],
        description=description,
    )

    with compartment_lock(name, base_dir=base_dir, shared=False):
        comp_dir = compartment.get_dir(base_dir)
        meta_path = compartment.get_metadata_path(base_dir)
        if meta_path.exists() or comp_dir.exists():
            raise CompartmentExistsError(f"Compartment '{name}' already exists")

        comp_dir.mkdir(parents=True, mode=0o700)
        if not compartment.disposable:
            compartment.get_home_dir(base_dir).mkdir(mode=0o700)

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
        if _thread_held_locks().get(lock_path) is True:
            comp, _ = _load_compartment_unlocked(
                name,
                base_dir=base_dir,
                migrate_media_id=True,
            )
        else:
            with compartment_lock(name, base_dir=base_dir, shared=False):
                comp, _ = _load_compartment_unlocked(
                    name,
                    base_dir=base_dir,
                    migrate_media_id=True,
                )
    return comp


def save_compartment(compartment: Compartment, base_dir: Path | None = None) -> None:
    """Persist changes to an existing compartment."""
    meta_path = compartment.get_metadata_path(base_dir)
    if not compartment.get_dir(base_dir).exists():
        raise CompartmentNotFoundError(f"Compartment '{compartment.name}' not found")
    if not compartment.disposable:
        compartment.get_home_dir(base_dir).mkdir(parents=True, exist_ok=True, mode=0o700)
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
    """Copy a directory tree using ``dir_fd`` + ``O_NOFOLLOW`` so symlinks are never dereferenced (#191).

    Preserves symlinks verbatim, skips special files (FIFOs, sockets, devices),
    and guards against TOCTOU symlink-swap races.
    """
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)

    def _copy_dir(src_fd: int, dst_fd: int) -> None:
        with os.scandir(src_fd) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            name = entry.name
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
                    try:
                        _copy_dir(child_src_fd, child_dst_fd)
                        try:
                            os.fchmod(child_dst_fd, stat.S_IMODE(mode) | 0o700)
                        except OSError:
                            pass
                    finally:
                        os.close(child_dst_fd)
                finally:
                    os.close(child_src_fd)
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

    dst_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    src_fd = os.open(str(src_dir), os.O_RDONLY | o_dir | o_nofollow)
    try:
        dst_fd = os.open(str(dst_dir), os.O_RDONLY | o_dir | o_nofollow)
        try:
            _copy_dir(src_fd, dst_fd)
        finally:
            os.close(dst_fd)
    finally:
        os.close(src_fd)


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
            bound_dirs=copy.deepcopy(src.bound_dirs),
            env_vars=dict(src.env_vars),
            network=copy.deepcopy(src.network),
            dbus_talk=list(src.dbus_talk),
            dbus_own=list(src.dbus_own),
            dbus_see=list(src.dbus_see),
            description=src.description,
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
    from bui.core.desktop.entries import DesktopEntryError, parse_desktop_file
    from bui.core.desktop.parser import section_to_dict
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
        for desktop_id in compartment.launchers.desktop_entries:
            if "/" in desktop_id or "\\" in desktop_id or desktop_id in ("", ".", ".."):
                continue
            filename = desktop_id if desktop_id.endswith(".desktop") else f"{desktop_id}.desktop"
            stem = filename[:-8]
            desktop_path = apps_root / filename
            owned_desktop = False
            if desktop_path.is_file() and not desktop_path.is_symlink():
                try:
                    sections = parse_desktop_file(desktop_path)
                    main_items = next((items for sname, items in sections if sname == "Desktop Entry"), None)
                    if main_items and section_to_dict(main_items).get("X-Bui-Compartment") == compartment.name:
                        owned_desktop = True
                except (DesktopEntryError, OSError):
                    pass
            if owned_desktop:
                desktop_path.unlink()
                removed_desktop.append(str(desktop_path))
                icon_path = icons_root / f"{stem}.svg"
                if icon_path.is_file() and not icon_path.is_symlink():
                    icon_path.unlink()
                    removed_icons.append(str(icon_path))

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
        "removed_dir": [str(comp_dir)],
    }
