"""Immutable UI metadata, palette colors, and Quick Shortcut field mappings.

Runtime configuration state lives exclusively in typed section dataclasses
under ``bui.core.model.sections`` (no mutable module-level defaults).
"""

from __future__ import annotations

from bui.core.model.fields import (
    # VFS fields
    dev_mode, mount_proc, mount_tmp, mount_shm, tmpfs_size,
    # System path fields
    bind_usr, bind_bin, bind_lib, bind_lib64, bind_sbin, bind_etc,
    # User fields
    unshare_user, synthetic_passwd, overlay_home,
    uid_field, gid_field, username_field,
    # Isolation fields
    unshare_pid, unshare_ipc, unshare_uts, unshare_cgroup, disable_userns, enable_seccomp, seccomp_strict,
    # Process fields
    die_with_parent, new_session, as_pid_1, chdir, bind_cwd, bind_host_path, bind_opt_apps,
    protect_git, tasks_max, memory_max, cpu_quota,
    # Network fields
    share_net, bind_resolv_conf, bind_ssl_certs,
    network_mode, hostname_mode, hostname_hosts, ip_mode, ip_cidrs, expose_ports, host_ports,
    # Desktop fields
    allow_dbus, dbus_raw, allow_display, prefer_wayland, require_wayland_security_context,
    allow_x11, allow_gpu, allow_audio, allow_speaker, allow_camera, allow_mic,
    allow_pipewire_raw, bind_fonts, bind_user_config,
    # Environment fields
    clear_env, custom_hostname,
)
from bui.core.model.ui_field import UIField

# =============================================================================
# Color Scheme
# =============================================================================
# Tailwind CSS 400-level palette - designed for dark backgrounds
# Tetradic scheme avoiding blue (app's primary)

COLORS = [
    "#F472B6",  # pink-400 (warm)
    "#FBBF24",  # amber-400 (warm)
    "#34D399",  # emerald-400 (cool)
    "#A78BFA",  # violet-400 (cool)
]
DEFAULT_COLOR = "#6B7280"  # gray-500 (clearly inactive)

# Quick shortcuts - UIField objects with shortcut_path attribute
QUICK_SHORTCUTS: tuple[UIField, ...] = (
    bind_usr,
    bind_bin,
    bind_lib,
    bind_lib64,
    bind_sbin,
    bind_etc,
    bind_user_config,
)

# Build widget_id -> UIField mapping for quick shortcuts
QUICK_SHORTCUT_BY_CHECKBOX_ID: dict[str, UIField] = {
    field.widget_id: field for field in QUICK_SHORTCUTS
}

__all__ = [
    "COLORS",
    "DEFAULT_COLOR",
    "QUICK_SHORTCUTS",
    "QUICK_SHORTCUT_BY_CHECKBOX_ID",
    # VFS fields
    "dev_mode", "mount_proc", "mount_tmp", "mount_shm", "tmpfs_size",
    # System path fields
    "bind_usr", "bind_bin", "bind_lib", "bind_lib64", "bind_sbin", "bind_etc",
    # User fields
    "unshare_user", "synthetic_passwd", "overlay_home",
    "uid_field", "gid_field", "username_field",
    # Isolation fields
    "unshare_pid", "unshare_ipc", "unshare_uts", "unshare_cgroup",
    "disable_userns", "enable_seccomp", "seccomp_strict",
    # Process fields
    "die_with_parent", "new_session", "as_pid_1", "chdir", "bind_cwd",
    "bind_host_path", "bind_opt_apps", "protect_git", "tasks_max", "memory_max", "cpu_quota",
    # Network fields
    "share_net", "bind_resolv_conf", "bind_ssl_certs",
    "network_mode", "hostname_mode", "hostname_hosts",
    "ip_mode", "ip_cidrs", "expose_ports", "host_ports",
    # Desktop fields
    "allow_dbus", "dbus_raw", "allow_display", "prefer_wayland",
    "require_wayland_security_context", "allow_x11", "allow_gpu", "allow_audio",
    "allow_speaker", "allow_camera", "allow_mic",
    "allow_pipewire_raw", "bind_fonts", "bind_user_config",
    # Environment / hostname fields
    "clear_env", "custom_hostname",
]
