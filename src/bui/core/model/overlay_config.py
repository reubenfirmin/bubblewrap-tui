"""Overlay filesystem configuration model."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class OverlayConfig:
    """An overlay filesystem configuration.

    Modes:
        tmpfs: Empty writable directory (no source needed)
        overlay: Writable layer on existing dir, changes in RAM
        persistent: Writable layer on existing dir, changes saved to disk
    """

    source: str  # Real directory to overlay (required for overlay/persistent modes)
    dest: str  # Mount point in sandbox
    mode: str = "tmpfs"  # "tmpfs", "overlay", or "persistent"
    write_dir: str = ""  # For persistent mode - where changes are stored
    work_dir: str = ""  # Explicit work dir (overrides auto-generated)
    # Trusted internal origin flag for compartment-managed home/overlay storage
    # under bui's state dir (NEVER deserialized from user/saved policy JSON, #308)
    internal_compartment_storage: bool = field(default=False, repr=False, compare=False)

    @classmethod
    def from_dict(cls, entry: Any) -> OverlayConfig:
        """Strictly deserialize an ``OverlayConfig`` from JSON, ignoring internal flags (#308, #356)."""
        from bui.core.primitives.path_policy import validate_canonical_absolute_posix_path

        if not isinstance(entry, dict) or "dest" not in entry:
            raise ValueError(f"Invalid overlays entry: {entry!r}")

        def _req_str(key: str, default: str = "") -> str:
            val = entry.get(key, default)
            if not isinstance(val, str) or "\x00" in val:
                raise ValueError(
                    f"overlays entry '{key}' must be a string without NUL bytes, got {val!r}"
                )
            return val

        source = _req_str("source", "")
        dest = _req_str("dest", "")
        mode = _req_str("mode", "tmpfs")
        write_dir = _req_str("write_dir", "")
        work_dir = _req_str("work_dir", "")

        validate_canonical_absolute_posix_path(dest, field_label="overlays entry 'dest'")
        for field_name, val in (("source", source), ("write_dir", write_dir), ("work_dir", work_dir)):
            if val:
                validate_canonical_absolute_posix_path(
                    val,
                    field_label=f"overlays entry '{field_name}'",
                )

        return cls(
            source=source,
            dest=dest,
            mode=mode,
            write_dir=write_dir,
            work_dir=work_dir,
        )

    def get_work_dir(self) -> str:
        """Get work directory, using explicit value if set, otherwise auto-generate."""
        if self.work_dir:
            return self.work_dir
        if self.write_dir:
            return str(Path(self.write_dir).parent / ".overlay-work")
        return ""

    def to_args(self, *, tmpfs_size_bytes: int | str | None = None) -> list[str]:
        """Convert to bwrap arguments."""
        if not self.dest:
            return []

        if self.mode == "tmpfs":
            # Empty writable directory (RAM storage), honoring configured tmpfs_size (#385)
            if tmpfs_size_bytes is not None and str(tmpfs_size_bytes):
                return ["--size", str(tmpfs_size_bytes), "--tmpfs", self.dest]
            return ["--tmpfs", self.dest]
        elif self.mode == "overlay":
            # Writable layer on existing dir, changes in RAM
            if not self.source:
                return []  # overlay mode requires source
            return ["--overlay-src", self.source, "--tmp-overlay", self.dest]
        elif self.mode == "persistent":
            # Writable layer, changes saved to disk
            if not self.write_dir:
                return []  # persistent mode requires write_dir
            work_dir = self.get_work_dir()
            if self.source:
                # With source: overlay on existing dir
                return ["--overlay-src", self.source, "--overlay", self.write_dir, work_dir, self.dest]
            else:
                # Without source: bind write_dir directly (empty persistent home)
                return ["--bind", self.write_dir, self.dest]
        return []
