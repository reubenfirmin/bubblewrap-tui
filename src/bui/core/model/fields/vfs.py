"""UIField definitions for Virtual Filesystems group."""

from bui.core.model.ui_field import UIField


def _validate_tmpfs_size(value: str) -> str | None:
    """Lazy import wrapper for validate_tmpfs_size to avoid circular imports."""
    from bui.core.validators import validate_tmpfs_size
    return validate_tmpfs_size(value)


dev_mode = UIField(
    str, "minimal", "dev-mode-btn",
    "/dev mode", "Device access level",
    name="dev_mode",
    bwrap_args=lambda v: ["--dev", "/dev"] if v == "minimal" else
                         ["--bind", "/dev", "/dev"] if v == "full" else [],
)

mount_proc = UIField(
    bool, True, "opt-proc",
    "/proc", "New procfs for sandbox",
    name="mount_proc",
    bwrap_args=lambda v: ["--proc", "/proc"] if v else [],
)

mount_tmp = UIField(
    bool, True, "opt-tmp",
    "/tmp", "Private temp filesystem",
    name="mount_tmp",
    # Note: bwrap_args handled by group's custom to_args due to tmpfs_size dependency
)

mount_shm = UIField(
    bool, False, "opt-shm",
    "/dev/shm", "Private shared memory (needed by browsers/Electron)",
    name="mount_shm",
    # Note: bwrap_args handled by group's custom to_args
)

tmpfs_size = UIField(
    str, "", "opt-tmpfs-size",
    "Tmpfs size", "Size limit for /tmp (e.g., 100M, 1G)",
    name="tmpfs_size",
    value_transform=_validate_tmpfs_size,
)
