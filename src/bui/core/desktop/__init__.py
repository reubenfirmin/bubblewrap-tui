"""Desktop integration: launchers, CLI shims, D-Bus proxy, and Wayland security (lazy PEP 562 barrel, #270)."""

from __future__ import annotations

import importlib
from typing import Any

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    # dbus_proxy
    "DEFAULT_DBUS_BROADCAST": ("bui.core.desktop.dbus_proxy", "DEFAULT_DBUS_BROADCAST"),
    "DEFAULT_DBUS_CALL": ("bui.core.desktop.dbus_proxy", "DEFAULT_DBUS_CALL"),
    "DEFAULT_DBUS_TALK": ("bui.core.desktop.dbus_proxy", "DEFAULT_DBUS_TALK"),
    "DBusProxyError": ("bui.core.desktop.dbus_proxy", "DBusProxyError"),
    "DBusProxySession": ("bui.core.desktop.dbus_proxy", "DBusProxySession"),
    "build_dbus_proxy_args": ("bui.core.desktop.dbus_proxy", "build_dbus_proxy_args"),
    "check_dbus_proxy": ("bui.core.desktop.dbus_proxy", "check_dbus_proxy"),
    "find_dbus_proxy": ("bui.core.desktop.dbus_proxy", "find_dbus_proxy"),
    "get_dbus_proxy_install_instructions": ("bui.core.desktop.dbus_proxy", "get_dbus_proxy_install_instructions"),
    # entries
    "BUI_APPLICATIONS_DIR": ("bui.core.desktop.entries", "BUI_APPLICATIONS_DIR"),
    "BUI_ICONS_DIR": ("bui.core.desktop.entries", "BUI_ICONS_DIR"),
    "COLOR_HEX": ("bui.core.desktop.entries", "COLOR_HEX"),
    "DesktopEntryError": ("bui.core.desktop.entries", "DesktopEntryError"),
    "DesktopEntryInfo": ("bui.core.desktop.entries", "DesktopEntryInfo"),
    "ManagedDesktopEntry": ("bui.core.desktop.entries", "ManagedDesktopEntry"),
    "add_desktop_entry": ("bui.core.desktop.entries", "add_desktop_entry"),
    "discover_host_desktop_entries": ("bui.core.desktop.entries", "discover_host_desktop_entries"),
    "ensure_manager_desktop_entry": ("bui.core.desktop.entries", "ensure_manager_desktop_entry"),
    "find_host_desktop_entry": ("bui.core.desktop.entries", "find_host_desktop_entry"),
    "install_manager_desktop_entry": ("bui.core.desktop.entries", "install_manager_desktop_entry"),
    "list_managed_desktop_entries": ("bui.core.desktop.entries", "list_managed_desktop_entries"),
    "parse_desktop_file": ("bui.core.desktop.entries", "parse_desktop_file"),
    "remove_desktop_entry": ("bui.core.desktop.entries", "remove_desktop_entry"),
    "rewrite_desktop_exec": ("bui.core.desktop.entries", "rewrite_desktop_exec"),
    # pipewire_media (read-only discovery vs policy vs metadata writes, #304)
    "BUI_MEDIA_METADATA_NAME": ("bui.core.desktop.media_discovery", "BUI_MEDIA_METADATA_NAME"),
    "BUI_MEDIA_POLICY_VERSION": ("bui.core.desktop.media_discovery", "BUI_MEDIA_POLICY_VERSION"),
    "MEDIA_CLASSES": ("bui.core.desktop.media_discovery", "MEDIA_CLASSES"),
    "MediaPermissions": ("bui.core.desktop.media_discovery", "MediaPermissions"),
    "MediaPolicyStatus": ("bui.core.desktop.media_discovery", "MediaPolicyStatus"),
    "MediaReadError": ("bui.core.desktop.media_discovery", "MediaReadError"),
    "MediaState": ("bui.core.desktop.media_discovery", "MediaState"),
    "PipeWireMediaError": ("bui.core.desktop.media_discovery", "PipeWireMediaError"),
    "PipeWireMediaSession": ("bui.core.desktop.media_session", "PipeWireMediaSession"),
    "check_media_policy_status": ("bui.core.desktop.media_policy", "check_media_policy_status"),
    "clear_compartment_media_permissions": ("bui.core.desktop.media_metadata", "clear_compartment_media_permissions"),
    "detect_pipewire_socket": ("bui.core.desktop.media_discovery", "detect_pipewire_socket"),
    "detect_wireplumber_version": ("bui.core.desktop.media_discovery", "detect_wireplumber_version"),
    "find_alsa_paths": ("bui.core.desktop.media_discovery", "find_alsa_paths"),
    "install_wireplumber_policy": ("bui.core.desktop.media_policy", "install_wireplumber_policy"),
    "read_media_state": ("bui.core.desktop.media_discovery", "read_media_state"),
    "seed_compartment_media_defaults": ("bui.core.desktop.media_metadata", "seed_compartment_media_defaults"),
    "set_compartment_media_permission": ("bui.core.desktop.media_metadata", "set_compartment_media_permission"),
    "set_global_media_permission": ("bui.core.desktop.media_metadata", "set_global_media_permission"),
    "set_media_permission": ("bui.core.desktop.media_metadata", "set_media_permission"),
    # shims
    "BUI_BIN_DIR": ("bui.core.desktop.shims", "BUI_BIN_DIR"),
    "LauncherScope": ("bui.core.desktop.shims", "LauncherScope"),
    "SHIM_MARKER_PREFIX": ("bui.core.desktop.shims", "SHIM_MARKER_PREFIX"),
    "SHIM_META_PREFIX": ("bui.core.desktop.shims", "SHIM_META_PREFIX"),
    "ManagedShim": ("bui.core.desktop.shims", "ManagedShim"),
    "ShimError": ("bui.core.desktop.shims", "ShimError"),
    "add_shim": ("bui.core.desktop.shims", "add_shim"),
    "is_bui_shim": ("bui.core.desktop.shims", "is_bui_shim"),
    "list_shims": ("bui.core.desktop.shims", "list_shims"),
    "parse_launcher_scope_json": ("bui.core.desktop.shims", "parse_launcher_scope_json"),
    "remove_shim": ("bui.core.desktop.shims", "remove_shim"),
    "render_shim_script": ("bui.core.desktop.shims", "render_shim_script"),
    "resolve_target_binary": ("bui.core.desktop.shims", "resolve_target_binary"),
    "serialize_launcher_scope": ("bui.core.desktop.shims", "serialize_launcher_scope"),
    "unverified_fail_closed_scope": ("bui.core.desktop.shims", "unverified_fail_closed_scope"),
    "validate_shim_name": ("bui.core.desktop.shims", "validate_shim_name"),
    # wayland_security
    "SECURITY_CONTEXT_INTERFACE": ("bui.core.desktop.wayland_security", "SECURITY_CONTEXT_INTERFACE"),
    "WaylandSecurityContextError": ("bui.core.desktop.wayland_security", "WaylandSecurityContextError"),
    "WaylandSecurityContextSession": ("bui.core.desktop.wayland_security", "WaylandSecurityContextSession"),
    "detect_wayland_security_context": ("bui.core.desktop.wayland_security", "detect_wayland_security_context"),
    "get_host_wayland_socket": ("bui.core.desktop.wayland_security", "get_host_wayland_socket"),
}

__all__ = sorted(_LAZY_EXPORTS)


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is not None:
        mod_name, attr_name = target
        val = getattr(importlib.import_module(mod_name), attr_name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
