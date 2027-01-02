"""Virtual file management for sandbox injection.

This module consolidates the creation and management of virtual files
that are injected into the sandbox via --ro-bind, including:
- /etc/passwd and /etc/group for synthetic users
- /etc/resolv.conf for DNS proxy

All virtual files are written to a temp directory and bound read-only.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from bui.core.fileutils import write_file_atomic
from bui.core.primitives.fs_tree import safe_rmtree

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

    Allocates its ``bui-vfiles-*`` temporary directory lazily on the first write
    so configs that need no virtual files never create empty temp dirs (#267).
    """

    tmp_dir: str | None = None
    files: list[VirtualFile] = field(default_factory=list)

    def _ensure_tmp_dir(self) -> str:
        """Allocate the backing private ``bui-vfiles-*`` directory on first write (#372)."""
        if self.tmp_dir is None:
            from bui.core.net.secrets_handoff import create_private_helper_dir

            self.tmp_dir = str(create_private_helper_dir("bui-vfiles-"))
        return self.tmp_dir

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
        file_path = Path(self._ensure_tmp_dir()) / filename
        try:
            write_file_atomic(file_path, content, 0o444)  # Read-only
        except OSError:
            # Clean up temp directory on failure to avoid leaking
            self.cleanup()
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
        file_path = Path(self._ensure_tmp_dir()) / filename
        try:
            flags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            fd = os.open(str(file_path), flags, 0o444)
            try:
                view = memoryview(content)
                total = 0
                while total < len(content):
                    written = os.write(fd, view[total:])
                    if written <= 0:
                        raise OSError("Short write: os.write returned 0 bytes")
                    total += written
            finally:
                os.close(fd)
        except OSError:
            self.cleanup()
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
        """Remove the temporary virtual-files directory safely if it was allocated (#372)."""
        if self.tmp_dir is not None:
            tmp = self.tmp_dir
            self.tmp_dir = None
            try:
                safe_rmtree(Path(tmp), expected_uid=os.getuid())
            except OSError:
                pass


def create_virtual_files(config: "SandboxConfig") -> VirtualFileManager:
    """Create all virtual files needed for a sandbox config.

    This is the main entry point - call this to get a VirtualFileManager
    with all necessary files created. Cleans up the temporary directory if
    any step raises (#267).

    Args:
        config: The sandbox configuration

    Returns:
        VirtualFileManager with all files created
    """
    manager = VirtualFileManager()
    try:
        # Add synthetic passwd/group if enabled
        _add_user_files(manager, config)

        # Add seccomp filter if enabled
        _add_seccomp_filter(manager, config)
    except BaseException:
        manager.cleanup()
        raise

    return manager


def _describe_user_file(dest_path: str) -> str:
    if dest_path == "/etc/passwd":
        return "Synthetic user identity"
    if dest_path == "/etc/group":
        return "Synthetic group"
    return "Virtual file"


def _get_seccomp_blocked_syscalls(config: "SandboxConfig") -> list[str]:
    """Build the ordered list of syscalls to block for the current seccomp settings (#353)."""
    from bui.core.seccomp_filter import BLOCKED_SYSCALLS_BASE, BLOCKED_SYSCALLS_STRICT

    base_enabled = bool(config.namespace.enable_seccomp)
    strict_enabled = bool(config.namespace.seccomp_strict)
    blocked: list[str] = []
    # Strict mode is a superset of base seccomp so enable_seccomp=False + seccomp_strict=True
    # never leaves mount/kexec_load/module syscalls unblocked (#353).
    if base_enabled or strict_enabled:
        disable_userns = bool(config.namespace.disable_userns)
        for sc in BLOCKED_SYSCALLS_BASE:
            # Allow chroot only when nested user namespaces are explicitly enabled
            # (required by Chromium/Electron's internal namespace renderer sandbox).
            if sc == "chroot" and not disable_userns:
                continue
            blocked.append(sc)
    if strict_enabled:
        blocked.extend(BLOCKED_SYSCALLS_STRICT)
    return blocked


def describe_virtual_files(config: "SandboxConfig") -> list[str]:
    """Describe virtual files that would be injected without writing temp files (#267)."""
    from bui.core.bwrap import BubblewrapSerializer

    summary: list[str] = []
    for _content, dest_path in BubblewrapSerializer(config).get_virtual_user_data():
        summary.append(f"{dest_path}: {_describe_user_file(dest_path)}")

    base_enabled = bool(config.namespace.enable_seccomp)
    strict_enabled = bool(config.namespace.seccomp_strict)
    if not base_enabled and not strict_enabled:
        return summary

    from bui.core.seccomp_filter import (
        SeccompError,
        build_seccomp_filter,
        check_seccomp,
        get_seccomp_status,
    )

    if not check_seccomp():
        _, hint = get_seccomp_status()
        summary.append(
            "/seccomp.bpf: UNAVAILABLE — Seccomp syscall filtering is enabled, but "
            f"libseccomp Python bindings are not available. Install with: {hint} "
            "(or disable seccomp in the profile)."
        )
        return summary

    blocked = _get_seccomp_blocked_syscalls(config)
    block_userns = bool(config.namespace.disable_userns)
    try:
        # Validate and build rules purely in memory — never touch the filesystem (#267).
        seccomp_filter = build_seccomp_filter(blocked=blocked, block_userns=block_userns)
    except SeccompError as e:
        summary.append(f"/seccomp.bpf: UNAVAILABLE — {e}")
        return summary

    if seccomp_filter is None:
        summary.append("/seccomp.bpf: UNAVAILABLE — Failed to generate seccomp BPF filter.")
        return summary

    summary.append("/seccomp.bpf: Seccomp syscall filter")
    return summary


def _add_user_files(manager: VirtualFileManager, config: "SandboxConfig") -> None:
    """Add synthetic passwd/group files if enabled."""
    from bui.core.bwrap import BubblewrapSerializer

    virtual_user_data = BubblewrapSerializer(config).get_virtual_user_data()

    for content, dest_path in virtual_user_data:
        manager.add_file(content, dest_path, _describe_user_file(dest_path))


def _add_seccomp_filter(manager: VirtualFileManager, config: "SandboxConfig") -> None:
    """Add seccomp BPF filter if enabled; fail closed if libseccomp is unavailable (#168)."""
    base_enabled = bool(config.namespace.enable_seccomp)
    strict_enabled = bool(config.namespace.seccomp_strict)

    if not base_enabled and not strict_enabled:
        return

    from bui.core.seccomp_filter import (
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

    blocked = _get_seccomp_blocked_syscalls(config)
    block_userns = bool(config.namespace.disable_userns)
    bpf_data = generate_seccomp_filter(blocked=blocked, block_userns=block_userns)
    if not bpf_data:
        manager.cleanup()
        raise SeccompError("Failed to generate seccomp BPF filter.")

    manager.add_binary_file(bpf_data, "/seccomp.bpf", "Seccomp syscall filter")
