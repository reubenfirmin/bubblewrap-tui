"""UIField definitions for Virtual Filesystems group."""

from bui.core.model.ui_field import UIField


def _named(name: str, field: UIField) -> UIField:
    """Set the name attribute on a UIField and return it."""
    field.name = name
    return field


def _validate_tmpfs_size(value: str) -> str | None:
    """Lazy import wrapper for validate_tmpfs_size to avoid circular imports."""
    from bui.core.validators import validate_tmpfs_size
    return validate_tmpfs_size(value)


dev_mode = _named("dev_mode", UIField(
    str, "minimal", "dev-mode-btn",
    "/dev mode", "Device access level",
    bwrap_args=lambda v: ["--dev", "/dev"] if v == "minimal" else
                         ["--bind", "/dev", "/dev"] if v == "full" else [],
))

mount_proc = _named("mount_proc", UIField(
    bool, True, "opt-proc",
    "/proc", "New procfs for sandbox",
    bwrap_args=lambda v: ["--proc", "/proc"] if v else [],
))

mount_tmp = _named("mount_tmp", UIField(
    bool, True, "opt-tmp",
    "/tmp", "Private temp filesystem",
    # Note: bwrap_args handled by group's custom to_args due to tmpfs_size dependency
))

mount_shm = _named("mount_shm", UIField(
    bool, False, "opt-shm",
    "/dev/shm", "Private shared memory (needed by browsers/Electron)",
    # Note: bwrap_args handled by group's custom to_args
))

tmpfs_size = _named("tmpfs_size", UIField(
    str, "", "opt-tmpfs-size",
    "Tmpfs size", "Size limit for /tmp (e.g., 100M, 1G)",
    value_transform=_validate_tmpfs_size,
))
