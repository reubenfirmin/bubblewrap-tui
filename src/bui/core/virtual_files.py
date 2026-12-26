"""Virtual file management for sandbox injection.

This module consolidates the creation and management of virtual files
that are injected into the sandbox via --ro-bind, including:
- /etc/passwd and /etc/group for synthetic users
- /etc/resolv.conf for DNS proxy

All virtual files are written to a temp directory and bound read-only.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from bui.core.fileutils import write_file_atomic

if TYPE_CHECKING:
    from bui.core.model.sandbox_config import SandboxConfig


@dataclass
class VirtualFile:
    """A virtual file to inject into the sandbox."""

    source_path: str  # Path on host (temp file)
    dest_path: str  # Path in sandbox
    description: str  # Human-readable description


@dataclass
class VirtualFileManager:
    """Manages virtual files for sandbox injection.

    Creates temp files and tracks what will be injected into the sandbox.
    """

    tmp_dir: str = field(default_factory=lambda: tempfile.mkdtemp(prefix="bui-vfiles-"))
    files: list[VirtualFile] = field(default_factory=list)

    def add_file(self, content: str, dest_path: str, description: str) -> str:
        """Add a virtual file to be injected.

        Args:
            content: File content
            dest_path: Destination path in sandbox (e.g., /etc/passwd)
            description: Human-readable description

        Returns:
            Path to the created temp file

        Raises:
            OSError: If file creation fails (temp dir is cleaned up)
        """
        # Create filename from dest_path (e.g., /etc/passwd -> passwd)
        filename = Path(dest_path).name
        file_path = Path(self.tmp_dir) / filename
        try:
            write_file_atomic(file_path, content, 0o444)  # Read-only
        except OSError:
            # Clean up temp directory on failure to avoid leaking
            shutil.rmtree(self.tmp_dir, ignore_errors=True)
            raise

        self.files.append(VirtualFile(
            source_path=str(file_path),
            dest_path=dest_path,
            description=description,
        ))

        return str(file_path)

    def add_binary_file(self, content: bytes, dest_path: str, description: str) -> str:
        """Add a binary file (like BPF filter) to be injected.

        Args:
            content: Binary file content
            dest_path: Destination path in sandbox (e.g., /seccomp.bpf)
            description: Human-readable description

        Returns:
            Path to the created temp file

        Raises:
            OSError: If file creation fails (temp dir is cleaned up)
        """
        filename = Path(dest_path).name
        file_path = Path(self.tmp_dir) / filename
        try:
            fd = os.open(str(file_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
            try:
                os.write(fd, content)
            finally:
                os.close(fd)
        except OSError:
            shutil.rmtree(self.tmp_dir, ignore_errors=True)
            raise

        self.files.append(VirtualFile(
            source_path=str(file_path),
            dest_path=dest_path,
            description=description,
        ))

        return str(file_path)

    def get_file_map(self) -> dict[str, str]:
        """Get mapping of dest_path -> source_path for bwrap args."""
        return {vf.dest_path: vf.source_path for vf in self.files}

    def get_summary(self) -> list[str]:
        """Get human-readable summary of virtual files."""
        return [f"{vf.dest_path}: {vf.description}" for vf in self.files]

    def get_bwrap_args(self) -> list[str]:
        """Get bwrap args for all virtual files."""
        args = []
        for vf in self.files:
            args.extend(["--ro-bind", vf.source_path, vf.dest_path])
        return args

    def cleanup(self) -> None:
        """Remove the temporary virtual-files directory."""
        shutil.rmtree(self.tmp_dir, ignore_errors=True)


def create_virtual_files(config: "SandboxConfig") -> VirtualFileManager:
    """Create all virtual files needed for a sandbox config.

    This is the main entry point - call this to get a VirtualFileManager
    with all necessary files created.

    Args:
        config: The sandbox configuration

    Returns:
        VirtualFileManager with all files created
    """
    manager = VirtualFileManager()

    # Add synthetic passwd/group if enabled
    _add_user_files(manager, config)

    # Add seccomp filter if enabled
    _add_seccomp_filter(manager, config)

    return manager


def _add_user_files(manager: VirtualFileManager, config: "SandboxConfig") -> None:
    """Add synthetic passwd/group files if enabled."""
    from bui.core.bwrap import BubblewrapSerializer

    virtual_user_data = BubblewrapSerializer(config).get_virtual_user_data()

    for content, dest_path in virtual_user_data:
        if dest_path == "/etc/passwd":
            desc = "Synthetic user identity"
        elif dest_path == "/etc/group":
            desc = "Synthetic group"
        else:
            desc = "Virtual file"

        manager.add_file(content, dest_path, desc)


def _add_seccomp_filter(manager: VirtualFileManager, config: "SandboxConfig") -> None:
    """Add seccomp BPF filter if enabled; fail closed if libseccomp is unavailable (#168)."""
    base_enabled = bool(config._isolation_group.get("enable_seccomp"))
    strict_enabled = bool(config._isolation_group.get("seccomp_strict"))

    if not base_enabled and not strict_enabled:
        return

    from bui.core.seccomp_filter import (
        BLOCKED_SYSCALLS_BASE,
        BLOCKED_SYSCALLS_STRICT,
        SeccompError,
        check_seccomp,
        generate_seccomp_filter,
        get_seccomp_status,
    )

    if not check_seccomp():
        _, hint = get_seccomp_status()
        manager.cleanup()
        raise SeccompError(
            "Seccomp syscall filtering is enabled, but libseccomp Python bindings are "
            f"not available. Install with: {hint} (or disable seccomp in the profile)."
        )

    blocked: list[str] = []
    if base_enabled:
        disable_userns = bool(config._isolation_group.get("disable_userns"))
        for sc in BLOCKED_SYSCALLS_BASE:
            # Allow chroot only when nested user namespaces are explicitly enabled
            # (required by Chromium/Electron's internal namespace renderer sandbox).
            if sc == "chroot" and not disable_userns:
                continue
            blocked.append(sc)
    if strict_enabled:
        blocked.extend(BLOCKED_SYSCALLS_STRICT)

    bpf_data = generate_seccomp_filter(blocked=blocked)
    if not bpf_data:
        manager.cleanup()
        raise SeccompError("Failed to generate seccomp BPF filter.")

    manager.add_binary_file(bpf_data, "/seccomp.bpf", "Seccomp syscall filter")
