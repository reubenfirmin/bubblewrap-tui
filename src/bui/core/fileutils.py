"""File utilities for secure file operations."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format (second precision)."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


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
        os.write(fd, content.encode())
    finally:
        os.close(fd)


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


def safe_rmtree(path: Path) -> None:
    """Remove a file, symlink, or directory tree without following symlinks outside it.

    Ensures owner rwx permissions on real directories (and owner rw on real files)
    before deletion so read-only trees created inside a sandbox can always be removed.
    """
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or path.is_file():
        if not path.is_symlink():
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        path.unlink()
        return

    for root, dirs, files in os.walk(path, topdown=True, followlinks=False):
        root_path = Path(root)
        try:
            st = root_path.lstat()
            if st.st_mode & 0o700 != 0o700:
                os.chmod(root_path, (st.st_mode & 0o7777) | 0o700)
        except OSError:
            pass
        for name in files:
            fp = root_path / name
            if not fp.is_symlink():
                try:
                    fst = fp.lstat()
                    if fst.st_mode & 0o600 != 0o600:
                        os.chmod(fp, (fst.st_mode & 0o7777) | 0o600)
                except OSError:
                    pass
        # Never descend into symlinked directories
        dirs[:] = [d for d in dirs if not (root_path / d).is_symlink()]

    shutil.rmtree(path)


def clean_temp_files() -> None:
    """Remove temporary bui runtime directories from /tmp."""
    removed = 0
    errors = 0

    tmp_dir = Path(tempfile.gettempdir())
    for pattern in ("bui-net-*", "bui-audit-*", "bui-vfiles-*", "bui-dbus-*"):
        for item in tmp_dir.glob(pattern):
            if item.is_dir():
                try:
                    shutil.rmtree(item)
                    print(f"  Removed: {item}")
                    removed += 1
                except OSError as e:
                    print(f"  Error removing {item}: {e}")
                    errors += 1

    if removed == 0 and errors == 0:
        print("No temporary files found.")
    else:
        print(f"\nCleaned up {removed} temporary director{'y' if removed == 1 else 'ies'}.")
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
