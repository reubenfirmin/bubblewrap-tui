"""UIField definitions for System Paths group."""

from pathlib import Path

from bui.core.model.ui_field import UIField


bind_usr = UIField(
    bool, True, "opt-usr",
    "/usr", "Programs and libraries",
    name="bind_usr",
    # bwrap_args handled via bound_dirs sync in Quick Shortcuts
)
bind_usr.shortcut_path = Path("/usr")

bind_bin = UIField(
    bool, True, "opt-bin",
    "/bin", "Essential binaries",
    name="bind_bin",
    # bwrap_args handled via bound_dirs sync in Quick Shortcuts
)
bind_bin.shortcut_path = Path("/bin")

bind_lib = UIField(
    bool, True, "opt-lib",
    "/lib", "Shared libraries",
    name="bind_lib",
    # bwrap_args handled via bound_dirs sync in Quick Shortcuts
)
bind_lib.shortcut_path = Path("/lib")

bind_lib64 = UIField(
    bool, True, "opt-lib64",
    "/lib64", "64-bit libraries",
    name="bind_lib64",
    # bwrap_args handled via bound_dirs sync in Quick Shortcuts
)
bind_lib64.shortcut_path = Path("/lib64")

bind_sbin = UIField(
    bool, True, "opt-sbin",
    "/sbin", "System binaries",
    name="bind_sbin",
    # bwrap_args handled via bound_dirs sync in Quick Shortcuts
)
bind_sbin.shortcut_path = Path("/sbin")

bind_etc = UIField(
    bool, False, "opt-etc",
    "/etc", "Config files - use caution",
    name="bind_etc",
    # bwrap_args handled via bound_dirs sync in Quick Shortcuts
)
bind_etc.shortcut_path = Path("/etc")
