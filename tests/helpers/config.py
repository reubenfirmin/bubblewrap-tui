"""Shared ``SandboxConfig`` factory helper for unit tests."""

from __future__ import annotations

from bui.core.model import SandboxConfig


def make_config(
    command=None,
    filesystem=None,
    network=None,
    user=None,
    namespace=None,
    hostname=None,
    process=None,
    environment=None,
    desktop=None,
    bound_dirs=None,
    overlays=None,
    drop_caps=None,
) -> SandboxConfig:
    """Create a ``SandboxConfig`` using group-level override dicts."""
    config = SandboxConfig(
        command=command or ["bash"],
        bound_dirs=bound_dirs or [],
        overlays=overlays or [],
        drop_caps=drop_caps or set(),
    )

    if filesystem:
        for key, value in filesystem.items():
            target = (
                config.vfs
                if key in ("dev_mode", "mount_proc", "mount_tmp", "mount_shm", "tmpfs_size")
                else config.system_paths
            )
            setattr(target, key, value)

    if network:
        for key, value in network.items():
            setattr(config.network, key, value)

    if user:
        for key, value in user.items():
            setattr(config.user, key, value)

    if namespace:
        for key, value in namespace.items():
            setattr(config.namespace, key, value)

    if hostname:
        for key, value in hostname.items():
            setattr(config.hostname, key, value)

    if process:
        for key, value in process.items():
            setattr(config.process, key, value)

    if environment:
        for key, value in environment.items():
            setattr(config.environment, key, value)

    if desktop:
        for key, value in desktop.items():
            setattr(config.desktop, key, value)

    return config
