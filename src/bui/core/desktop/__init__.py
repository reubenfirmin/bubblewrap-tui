"""Desktop launcher (.desktop entries) and host-binary CLI shim management."""

from bui.core.desktop.entries import (
    BUI_APPLICATIONS_DIR,
    BUI_ICONS_DIR,
    COLOR_HEX,
    DesktopEntryError,
    DesktopEntryInfo,
    ManagedDesktopEntry,
    add_desktop_entry,
    discover_host_desktop_entries,
    find_host_desktop_entry,
    list_managed_desktop_entries,
    parse_desktop_file,
    remove_desktop_entry,
    rewrite_desktop_exec,
)

__all__ = [
    "BUI_APPLICATIONS_DIR",
    "BUI_ICONS_DIR",
    "COLOR_HEX",
    "DesktopEntryError",
    "DesktopEntryInfo",
    "ManagedDesktopEntry",
    "add_desktop_entry",
    "discover_host_desktop_entries",
    "find_host_desktop_entry",
    "list_managed_desktop_entries",
    "parse_desktop_file",
    "remove_desktop_entry",
    "rewrite_desktop_exec",
]
