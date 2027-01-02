"""Stale temporary runtime directory cleanup (`bui --clean`).

Lives under ``bui.core.runtime`` (above ``bui.core.fileutils``) so low-level
file utilities never import ``runtime.registry`` or ``runtime.inspector``.
"""

from __future__ import annotations

import os
import re
import stat
import tempfile
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from bui.core.primitives.fs_tree import open_dir_nofollow, safe_rmtree
from bui.core.runtime.inspector import get_instance_pids
from bui.core.runtime.launch_log import TRANSIENT_HELPER_FILENAMES
from bui.core.runtime.registry import list_running_instances

_TMP_PREFIX_RE = re.compile(r"(bui-(?:net|audit|vfiles|dbus)-[^/\s\x00]+)")
_GIT_SNAP_RE = re.compile(r"(bui-git-snap-[^/\s\x00]+\.json)")

# Default grace window so concurrent `bui --clean` never deletes a /tmp/bui-*
# directory created by a sandbox that is still starting up before
# `register_running_instance()` runs (#314 / M-12).
DEFAULT_CLEANUP_MIN_AGE_SECONDS = 15.0

# Strict allowlists of known filenames created by bui inside /tmp/bui-*-* dirs.
# Any directory containing unrecognized entries or lacking positive bui-specific
# proof artifacts is skipped rather than recursively deleted (#261, #314 / M-12).
# Generic names like `resolv.conf`, `passwd`, `group`, `run.sh`, or `secrets.env`
# are allowed alongside a bui-specific artifact, never sufficient proof on their own.
_GENERIC_TMP_FILES = frozenset({
    "resolv.conf",
    "passwd",
    "group",
    "run.sh",
    "secrets.env",
})
_BUI_NET_PROOF_FILES = (frozenset(TRANSIENT_HELPER_FILENAMES) - _GENERIC_TMP_FILES) | frozenset({
    "dns_config.json",
    "dns_rules.json",
    "dns_rules.json.tmp",
    "dns_rules.json.ack",
    "dns_log.jsonl",
    "dns.pid",
    "dns.ready",
    "dns.ack",
    "dns.ack.tmp",
    "net_control.sock",
    "secrets.sock",
    "secrets_handoff.sock",
    "iptables.rules",
    "ip6tables.rules",
})
_BUI_NET_TRANSIENT_PREFIXES = (
    "bui-seccomp-",
    ".dns-rules-",
    "dns_rules.json.ack.tmp.",
    "dns_config.json.ready.tmp.",
)
_BUI_NET_TMP_FILES = _BUI_NET_PROOF_FILES | frozenset({
    "run.sh",
    "resolv.conf",
    "secrets.env",
})
_BUI_AUDIT_PROOF_FILES = _BUI_NET_PROOF_FILES | frozenset({
    "audit.pcap",
    "audit.log",
})
_BUI_AUDIT_TMP_FILES = _BUI_NET_TMP_FILES | frozenset({
    "audit.pcap",
    "audit.log",
})
_BUI_VFILES_PROOF_FILES = frozenset({
    "seccomp.bpf",
})
_BUI_VFILES_TMP_FILES = _BUI_VFILES_PROOF_FILES | frozenset({
    "passwd",
    "group",
    "resolv.conf",
})
_BUI_DBUS_TMP_FILES = frozenset({
    "bus",
    "proxy.sock",
})


def _is_recognized_tmp_entry(dir_name: str, entry_name: str) -> bool:
    if dir_name.startswith("bui-net-"):
        return entry_name in _BUI_NET_TMP_FILES or entry_name.startswith(_BUI_NET_TRANSIENT_PREFIXES)
    if dir_name.startswith("bui-audit-"):
        return entry_name in _BUI_AUDIT_TMP_FILES or entry_name.startswith(_BUI_NET_TRANSIENT_PREFIXES)
    if dir_name.startswith("bui-vfiles-"):
        return entry_name in _BUI_VFILES_TMP_FILES or entry_name.startswith("bui-seccomp-")
    if dir_name.startswith("bui-dbus-"):
        return entry_name in _BUI_DBUS_TMP_FILES
    return False


def _is_bui_proof_tmp_entry(dir_name: str, entry_name: str, entry_mode: int) -> bool:
    """Return True only for bui-specific artifacts (not generic files like ``resolv.conf``)."""
    if dir_name.startswith("bui-net-"):
        return entry_name in _BUI_NET_PROOF_FILES or entry_name.startswith("bui-seccomp-")
    if dir_name.startswith("bui-audit-"):
        return entry_name in _BUI_AUDIT_PROOF_FILES or entry_name.startswith("bui-seccomp-")
    if dir_name.startswith("bui-vfiles-"):
        return entry_name in _BUI_VFILES_PROOF_FILES or entry_name.startswith("bui-seccomp-")
    if dir_name.startswith("bui-dbus-"):
        return entry_name in _BUI_DBUS_TMP_FILES and stat.S_ISSOCK(entry_mode)
    return False


def _classify_bui_tmp_dir_with_stat(
    item: Path, my_uid: int
) -> tuple[str, os.stat_result | None]:
    """Verify positive ``bui`` ownership evidence for a ``/tmp/bui-*-*`` candidate via pinned FD (#261, #314).

    Opens ``item`` with ``O_RDONLY | O_DIRECTORY | O_NOFOLLOW``, checks owner
    and ``0o700`` mode via ``os.fstat(fd)``, and inspects entries relative to
    that FD so concurrent symlink swaps cannot deceive classification.

    Returns ``(verdict, stat_result_or_none)`` where ``verdict`` is one of:
    - ``"remove"``: private 0o700 user-owned directory containing only recognized
      ``bui`` artifacts and at least one ``bui``-specific proof artifact.
    - ``"preserve_audit"``: verified ``bui-audit-*`` directory containing a
      regular (non-symlink) ``audit.pcap``.
    - ``"untrusted"``: symlink, wrong owner/mode, empty/ambiguous, lacks a
      ``bui``-specific proof artifact, or contains any unrecognized entry.
    """
    try:
        dir_fd = open_dir_nofollow(item)
    except OSError:
        return "untrusted", None

    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode):
            return "untrusted", None
        if st.st_uid != my_uid or (st.st_mode & 0o077) != 0:
            return "untrusted", None

        has_proof = False
        has_audit_pcap = False
        with os.scandir(dir_fd) as it:
            for entry in it:
                try:
                    est = os.lstat(entry.name, dir_fd=dir_fd)
                except OSError:
                    return "untrusted", None
                if stat.S_ISLNK(est.st_mode) or stat.S_ISDIR(est.st_mode):
                    return "untrusted", None
                if est.st_uid != my_uid:
                    return "untrusted", None
                if not _is_recognized_tmp_entry(item.name, entry.name):
                    return "untrusted", None
                if item.name.startswith("bui-audit-") and entry.name == "audit.pcap":
                    if not stat.S_ISREG(est.st_mode):
                        return "untrusted", None
                    has_audit_pcap = True
                if _is_bui_proof_tmp_entry(item.name, entry.name, est.st_mode):
                    has_proof = True
    except OSError:
        return "untrusted", None
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass

    if not has_proof:
        return "untrusted", None
    if has_audit_pcap:
        return "preserve_audit", st
    return "remove", st


def _classify_bui_tmp_dir(item: Path, my_uid: int) -> str:
    """Verify positive ``bui`` ownership evidence for a ``/tmp/bui-*-*`` candidate (#261)."""
    verdict, _st = _classify_bui_tmp_dir_with_stat(item, my_uid)
    return verdict


@dataclass(frozen=True)
class TempCleanupPlan:
    """Read-only selection plan shared by ``bui --clean``, ``bui --clean --dry-run``, and ``plan_uninstall()`` (#284, #314, #372)."""

    to_remove: tuple[Path, ...] = ()
    to_remove_files: tuple[Path, ...] = ()
    active_retained: tuple[Path, ...] = ()
    fresh_retained: tuple[Path, ...] = ()
    audit_retained: tuple[Path, ...] = ()
    untrusted: tuple[Path, ...] = ()
    legacy_paths: tuple[Path, ...] = ()
    to_remove_identities: dict[Path, tuple[int, int]] = field(default_factory=dict)
    to_remove_file_identities: dict[Path, tuple[int, int]] = field(default_factory=dict)


def _collect_active_git_snapshot_names(
    *,
    my_uid: int,
    proc_root: Path = Path("/proc"),
) -> set[str]:
    """Return basenames of ``bui-git-snap-*.json`` files referenced by live user-owned processes (#372)."""
    active: set[str] = set()
    if not proc_root.is_dir():
        return active
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return active
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            st = os.lstat(entry)
        except OSError:
            continue
        if st.st_uid != my_uid:
            continue
        try:
            with open(entry / "cmdline", "rb") as f:
                raw_cmd = f.read(16384)
        except OSError:
            continue
        if b"bui-git-snap-" not in raw_cmd:
            continue
        text = raw_cmd.decode("utf-8", errors="ignore")
        for m in _GIT_SNAP_RE.finditer(text):
            active.add(m.group(1))
    return active


def _safe_unlink_pinned_file(
    path: Path,
    my_uid: int,
    expected_dev_ino: tuple[int, int] | None,
) -> None:
    """Unlink a regular owned file via pinned parent ``dir_fd`` + ``(st_dev, st_ino)`` check (#372)."""
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    parent_fd = os.open(str(path.parent), os.O_RDONLY | o_dir | o_nofollow | o_cloexec)
    try:
        st = os.lstat(path.name, dir_fd=parent_fd)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_uid != my_uid:
            raise PermissionError(f"Refusing to unlink non-owned or non-regular file: {path}")
        if expected_dev_ino is not None and (st.st_dev, st.st_ino) != expected_dev_ino:
            raise FileNotFoundError(f"File identity changed before unlink: {path}")
        os.unlink(path.name, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)


def _collect_active_temp_dir_names(
    *,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
) -> set[str]:
    """Return basenames of ``/tmp/bui-*`` directories currently used by live sandboxes.

    Fails closed by propagating registry-read errors instead of returning an
    empty set so ``clean_temp_files()`` never deletes live runtime directories (#191).
    """
    active: set[str] = set()
    instances = list_running_instances(
        prune_stale=False,
        strict=True,
        running_dir=running_dir,
        proc_root=proc_root,
    )

    for inst in instances:
        for tracked_path in (inst.dbus_proxy_socket, inst.net_control_socket, inst.vfiles_dir):
            if tracked_path:
                for m in _TMP_PREFIX_RE.finditer(tracked_path):
                    active.add(m.group(1))
                leaf = Path(tracked_path).name
                if leaf.startswith("bui-vfiles-"):
                    active.add(leaf)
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
                # Cap /proc/<pid>/cmdline reads at 16 KiB (#317 / M-20).
                with open(proc_root / str(pid) / "cmdline", "rb") as f:
                    raw_cmd = f.read(16384)
                text = raw_cmd.decode("utf-8", errors="ignore")
                for m in _TMP_PREFIX_RE.finditer(text):
                    active.add(m.group(1))
            except OSError:
                continue
    return active


def _discover_private_helper_roots(my_uid: int) -> list[Path]:
    """Return existing user-owned private ``bui/helpers`` directories without creating them (#308)."""
    from bui.core.detection import RuntimeDirError, get_runtime_dir
    from bui.core.paths import get_state_dir

    candidates: list[Path] = []
    try:
        candidates.append(get_runtime_dir() / "bui" / "helpers")
    except (RuntimeDirError, OSError):
        pass
    try:
        candidates.append(get_state_dir() / "runtime" / "helpers")
    except OSError:
        pass

    roots: list[Path] = []
    seen: set[Path] = set()
    for cand in candidates:
        try:
            st = os.lstat(cand)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != my_uid:
            continue
        resolved = cand.resolve()
        if resolved not in seen:
            seen.add(resolved)
            roots.append(cand)
    return roots


def plan_temp_cleanup(
    *,
    tmp_dir: Path | None = None,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    min_age_seconds: float = DEFAULT_CLEANUP_MIN_AGE_SECONDS,
    extra_helper_dirs: Sequence[Path] | None = None,
) -> TempCleanupPlan:
    """Compute a read-only selection plan for ``bui --clean`` and ``plan_uninstall()`` without modifying anything (#284, #314).

    Skips symlinks, non-directories, non-0700/unproven/foreign-owned entries,
    directories younger than ``min_age_seconds`` (protecting sandboxes still in
    startup prior to registry write, #314 / M-12), directories in use by a live
    registered sandbox instance, and ``bui-audit-*`` directories containing a
    verified regular ``audit.pcap`` capture.
    """
    to_remove: list[Path] = []
    to_remove_files: list[Path] = []
    to_remove_identities: dict[Path, tuple[int, int]] = {}
    to_remove_file_identities: dict[Path, tuple[int, int]] = {}
    active_retained: list[Path] = []
    fresh_retained: list[Path] = []
    audit_retained: list[Path] = []
    untrusted: list[Path] = []

    target_tmp = tmp_dir if tmp_dir is not None else Path(tempfile.gettempdir())
    my_uid = os.getuid()
    active_names = _collect_active_temp_dir_names(running_dir=running_dir, proc_root=proc_root)
    active_snaps = _collect_active_git_snapshot_names(my_uid=my_uid, proc_root=proc_root)
    now = time.time()

    scan_roots: list[Path] = [target_tmp]
    if extra_helper_dirs is not None:
        scan_roots.extend(extra_helper_dirs)
    elif tmp_dir is None:
        scan_roots.extend(_discover_private_helper_roots(my_uid))

    seen_items: set[Path] = set()
    for root in scan_roots:
        if not root.is_dir():
            continue
        for pattern in ("bui-net-*", "bui-audit-*", "bui-vfiles-*", "bui-dbus-*"):
            for item in sorted(root.glob(pattern)):
                if item in seen_items:
                    continue
                seen_items.add(item)
                try:
                    st_quick = os.lstat(item)
                except OSError:
                    continue
                # Never touch symlinks, non-directories, or entries owned by other users
                if stat.S_ISLNK(st_quick.st_mode) or not stat.S_ISDIR(st_quick.st_mode):
                    untrusted.append(item)
                    continue
                if st_quick.st_uid != my_uid:
                    untrusted.append(item)
                    continue
                if item.name in active_names:
                    active_retained.append(item)
                    continue
                verdict, verified_st = _classify_bui_tmp_dir_with_stat(item, my_uid)
                if verdict == "preserve_audit":
                    audit_retained.append(item)
                    continue
                if verdict != "remove" or verified_st is None:
                    untrusted.append(item)
                    continue
                if min_age_seconds > 0 and (now - verified_st.st_mtime) < min_age_seconds:
                    fresh_retained.append(item)
                    active_retained.append(item)
                    continue
                to_remove.append(item)
                to_remove_identities[item] = (verified_st.st_dev, verified_st.st_ino)

        for snap_item in sorted(root.glob("bui-git-snap-*.json")):
            if snap_item in seen_items:
                continue
            seen_items.add(snap_item)
            try:
                st_snap = os.lstat(snap_item)
            except OSError:
                continue
            if (
                stat.S_ISLNK(st_snap.st_mode)
                or not stat.S_ISREG(st_snap.st_mode)
                or st_snap.st_uid != my_uid
                or (st_snap.st_mode & 0o077) != 0
            ):
                untrusted.append(snap_item)
                continue
            if snap_item.name in active_snaps:
                active_retained.append(snap_item)
                continue
            if min_age_seconds > 0 and (now - st_snap.st_mtime) < min_age_seconds:
                fresh_retained.append(snap_item)
                active_retained.append(snap_item)
                continue
            to_remove_files.append(snap_item)
            to_remove_file_identities[snap_item] = (st_snap.st_dev, st_snap.st_ino)

    # Non-destructive migration hint if legacy pre-2.0 sandbox state still exists (#385)
    from bui.core.paths import get_state_dir

    legacy_state = get_state_dir()
    legacy_paths = tuple(
        p for p in (legacy_state / "sandboxes", legacy_state / "installed.json") if p.exists()
    )

    return TempCleanupPlan(
        to_remove=tuple(to_remove),
        to_remove_files=tuple(to_remove_files),
        active_retained=tuple(active_retained),
        fresh_retained=tuple(fresh_retained),
        audit_retained=tuple(audit_retained),
        untrusted=tuple(untrusted),
        legacy_paths=legacy_paths,
        to_remove_identities=to_remove_identities,
        to_remove_file_identities=to_remove_file_identities,
    )


def clean_temp_files(
    *,
    tmp_dir: Path | None = None,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    dry_run: bool = False,
    min_age_seconds: float = DEFAULT_CLEANUP_MIN_AGE_SECONDS,
) -> None:
    """Remove (or preview when ``dry_run=True``) stale user-owned ``/tmp/bui-*`` directories.

    Skips symlinks, foreign-owned/unproven entries, recently created startup
    directories, active sandbox runtime directories, and retained ``audit.pcap``
    captures, pinning UID and ``(st_dev, st_ino)`` through deletion (#314 / M-12).
    """
    my_uid = os.getuid()
    plan = plan_temp_cleanup(
        tmp_dir=tmp_dir,
        running_dir=running_dir,
        proc_root=proc_root,
        min_age_seconds=min_age_seconds,
    )

    if dry_run:
        for item in plan.to_remove:
            print(f"  Would remove: {item}")
        for item in plan.to_remove_files:
            print(f"  Would remove: {item}")
        for item in plan.active_retained:
            print(f"  Retained (in use): {item}")
        for item in plan.audit_retained:
            print(f"  Retained (audit capture): {item}")

        retained_count = len(plan.active_retained) + len(plan.audit_retained)
        remove_count = len(plan.to_remove) + len(plan.to_remove_files)
        if remove_count == 0 and retained_count == 0:
            print("Dry run: no temporary files found (no files were removed).")
        elif remove_count:
            extra = f" ({retained_count} retained)" if retained_count else ""
            print(
                f"\nDry run: would remove {remove_count} temporary "
                f"{'item' if plan.to_remove_files else ('directory' if remove_count == 1 else 'directories')}{extra} — no files were removed."
            )
        else:
            print(
                f"\nDry run: no stale temporary files would be removed "
                f"({retained_count} retained) — no files were removed."
            )
    else:
        removed = 0
        errors = 0
        skipped_active = len(plan.active_retained) + len(plan.audit_retained)

        for item in plan.active_retained:
            print(f"  Skipped (in use): {item}")
        for item in plan.audit_retained:
            print(f"  Skipped (retained audit capture): {item}")
        for item in plan.to_remove:
            try:
                safe_rmtree(
                    item,
                    expected_uid=my_uid,
                    expected_dev_ino=plan.to_remove_identities.get(item),
                )
                print(f"  Removed: {item}")
                removed += 1
            except OSError as e:
                print(f"  Error removing {item}: {e}")
                errors += 1
        for item in plan.to_remove_files:
            try:
                _safe_unlink_pinned_file(
                    item,
                    my_uid,
                    plan.to_remove_file_identities.get(item),
                )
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

    if plan.legacy_paths:
        print("\nNote: Legacy pre-2.0 sandbox data was left untouched:")
        for p in plan.legacy_paths:
            print(f"  {p}")
        print("Remove manually once migrated to compartments (`bui compartment` / `bui shim`).")
