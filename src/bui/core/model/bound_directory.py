"""Host path bind model."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass
class BoundDirectory:
    """A file or directory bound into the sandbox (legacy profile type name)."""

    path: Path
    readonly: bool = True
    device: bool = False  # Use --dev-bind for device nodes
    dest: Path | None = None  # Optional sandbox destination path (defaults to path)
    layer_after_overlays: bool = False  # Emit after overlays so overlays cannot shadow RO guards
    empty_tmpfs: bool = False  # Mount an empty read-only tmpfs at target path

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
        src_str = str(self.path)
        dst_str = str(self.dest if self.dest is not None else self.path)

        if self.empty_tmpfs:
            return ["--tmpfs", dst_str, "--remount-ro", dst_str]

        if self.device:
            return ["--dev-bind", src_str, dst_str]

        flag = "--ro-bind" if self.readonly else "--bind"
        return [flag, src_str, dst_str]
