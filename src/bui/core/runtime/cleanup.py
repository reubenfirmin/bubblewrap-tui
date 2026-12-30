"""Stale temporary runtime directory cleanup (`bui --clean`).

Lives under ``bui.core.runtime`` (above ``bui.core.fileutils``) so low-level
file utilities never import ``runtime.registry`` or ``runtime.inspector``.
"""

from __future__ import annotations

import os
import re
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from bui.core.primitives.fs_tree import safe_rmtree
from bui.core.runtime.inspector import get_instance_pids
from bui.core.runtime.registry import list_running_instances

_TMP_PREFIX_RE = re.compile(r"(bui-(?:net|audit|vfiles|dbus)-[^/\s\x00]+)")


@dataclass(frozen=True)
class TempCleanupPlan:
    """Read-only selection plan shared by ``bui --clean`` and ``bui --clean --dry-run`` (#284)."""

    to_remove: tuple[Path, ...] = ()
    active_retained: tuple[Path, ...] = ()
    audit_retained: tuple[Path, ...] = ()
    legacy_paths: tuple[Path, ...] = ()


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


def plan_temp_cleanup(
    *,
    tmp_dir: Path | None = None,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
) -> TempCleanupPlan:
    """Compute a read-only selection plan for ``bui --clean`` without modifying anything (#284).

    Skips symlinks, non-directories, and foreign-owned entries. Retains any
    directory in use by a live registered sandbox instance and any ``bui-audit-*``
    directory containing a retained ``audit.pcap`` capture.
    """
    to_remove: list[Path] = []
    active_retained: list[Path] = []
    audit_retained: list[Path] = []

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
                active_retained.append(item)
                continue
            if item.name.startswith("bui-audit-") and (item / "audit.pcap").exists():
                audit_retained.append(item)
                continue
            to_remove.append(item)

    # Non-destructive migration hint if legacy pre-2.0 sandbox state still exists
    legacy_state = Path.home() / ".local" / "state" / "bui"
    legacy_paths = tuple(
        p for p in (legacy_state / "sandboxes", legacy_state / "installed.json") if p.exists()
    )

    return TempCleanupPlan(
        to_remove=tuple(to_remove),
        active_retained=tuple(active_retained),
        audit_retained=tuple(audit_retained),
        legacy_paths=legacy_paths,
    )


def clean_temp_files(
    *,
    tmp_dir: Path | None = None,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    dry_run: bool = False,
) -> None:
    """Remove (or preview when ``dry_run=True``) stale user-owned ``/tmp/bui-*`` directories.

    Skips symlinks, foreign-owned entries, active sandbox runtime directories,
    and retained ``audit.pcap`` captures.
    """
    plan = plan_temp_cleanup(tmp_dir=tmp_dir, running_dir=running_dir, proc_root=proc_root)

    if dry_run:
        for item in plan.to_remove:
            print(f"  Would remove: {item}")
        for item in plan.active_retained:
            print(f"  Retained (in use): {item}")
        for item in plan.audit_retained:
            print(f"  Retained (audit capture): {item}")

        retained_count = len(plan.active_retained) + len(plan.audit_retained)
        remove_count = len(plan.to_remove)
        if remove_count == 0 and retained_count == 0:
            print("Dry run: no temporary files found (no files were removed).")
        elif remove_count:
            extra = f" ({retained_count} retained)" if retained_count else ""
            print(
                f"\nDry run: would remove {remove_count} temporary "
                f"director{'y' if remove_count == 1 else 'ies'}{extra} — no files were removed."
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

    if plan.legacy_paths:
        print("\nNote: Legacy pre-2.0 sandbox data was left untouched:")
        for p in plan.legacy_paths:
            print(f"  {p}")
        print("Remove manually once migrated to compartments (`bui compartment` / `bui shim`).")
