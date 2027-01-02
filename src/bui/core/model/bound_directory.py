"""Host path bind model."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class BoundDirectory:
    """A file or directory bound into the sandbox (legacy profile type name)."""

    path: Path
    readonly: bool = True
    device: bool = False  # Use --dev-bind for device nodes
    dest: Path | None = None  # Optional sandbox destination path (defaults to path)
    layer_after_overlays: bool = False  # Emit after overlays so overlays cannot shadow RO guards
    empty_tmpfs: bool = False  # Mount an empty read-only tmpfs at target path
    # Trusted internal origin flag (NEVER deserialized from user/saved policy JSON, #248)
    internal_system: bool = field(default=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Strictly validate field types, canonical absolute paths, and flag combinations (#203, #356)."""
        from bui.core.primitives.path_policy import validate_canonical_absolute_posix_path

        if not isinstance(self.path, Path):
            raise ValueError(f"BoundDirectory.path must be a Path, got {type(self.path).__name__}")
        validate_canonical_absolute_posix_path(str(self.path), field_label="BoundDirectory.path")

        if self.dest is not None:
            if not isinstance(self.dest, Path):
                raise ValueError(
                    f"BoundDirectory.dest must be a Path or None, got {type(self.dest).__name__}"
                )
            validate_canonical_absolute_posix_path(str(self.dest), field_label="BoundDirectory.dest")

        for flag_name in ("readonly", "device", "layer_after_overlays", "empty_tmpfs"):
            val = getattr(self, flag_name)
            if not isinstance(val, bool):
                raise ValueError(
                    f"BoundDirectory.{flag_name} must be a boolean, got {type(val).__name__} ({val!r})"
                )

        if self.device and self.readonly:
            raise ValueError(
                "BoundDirectory cannot combine device=True with readonly=True (--dev-bind is read-write)"
            )
        if self.device and self.empty_tmpfs:
            raise ValueError("BoundDirectory cannot combine device=True with empty_tmpfs=True")
        if self.empty_tmpfs and not self.readonly:
            raise ValueError("BoundDirectory cannot combine empty_tmpfs=True with readonly=False")

    @classmethod
    def from_dict(cls, entry: Any) -> BoundDirectory:
        """Strictly deserialize a ``BoundDirectory`` from a JSON dict without coercing flags (#356)."""
        from bui.core.primitives.path_policy import validate_canonical_absolute_posix_path

        if not isinstance(entry, dict) or "path" not in entry:
            raise ValueError(f"Invalid bound_dirs entry: {entry!r}")

        raw_path = validate_canonical_absolute_posix_path(
            entry["path"],
            field_label="path",
        )

        raw_dest = entry.get("dest")
        dest: Path | None = None
        if raw_dest is not None:
            dest = Path(
                validate_canonical_absolute_posix_path(
                    raw_dest,
                    field_label="dest",
                )
            )

        defaults: dict[str, bool] = {
            "readonly": True,
            "device": False,
            "layer_after_overlays": False,
            "empty_tmpfs": False,
        }
        flags: dict[str, bool] = {}
        for key, default in defaults.items():
            if key in entry:
                raw_val = entry[key]
                if not isinstance(raw_val, bool):
                    raise ValueError(
                        f"bound_dirs entry '{key}' must be a boolean, got {type(raw_val).__name__} ({raw_val!r})"
                    )
                flags[key] = raw_val
            else:
                flags[key] = default

        return cls(
            path=Path(raw_path),
            dest=dest,
            **flags,
        )

    def __str__(self) -> str:
        target = self.dest if self.dest is not None else self.path
        if self.empty_tmpfs:
            return f"{target} (ro tmpfs)"
        if self.device:
            return f"{self.path} (dev)"
        mode = "ro" if self.readonly else "rw"
        if self.dest is not None and self.dest != self.path:
            return f"{self.path} -> {self.dest} ({mode})"
        return f"{self.path} ({mode})"

    def to_args(self) -> list[str]:
        """Convert to bwrap arguments."""
        import os

        self.validate()
        src_str = str(self.path)
        dst_raw = str(self.dest if self.dest is not None else self.path)
        if dst_raw.startswith("/"):
            dst_str = os.path.normpath(dst_raw)
            if dst_str.startswith("//"):
                dst_str = "/" + dst_str.lstrip("/")
        else:
            dst_str = dst_raw

        if self.empty_tmpfs:
            return ["--tmpfs", dst_str, "--remount-ro", dst_str]

        if self.device:
            return ["--dev-bind", src_str, dst_str]

        flag = "--ro-bind" if self.readonly else "--bind"
        return [flag, src_str, dst_str]
