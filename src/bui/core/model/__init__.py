"""Model classes for bubblewrap-tui."""

from bui.core.model.ui_field import ConfigBase, Field, UIField
from bui.core.model.config_group import ConfigGroup
from bui.core.model.config import Config
from bui.core.model.bound_directory import BoundDirectory
from bui.core.model.overlay_config import OverlayConfig
from bui.core.model.sandbox_config import SandboxConfig
from bui.core.model.network_filter import (
    FilterMode,
    HostnameFilter,
    IPFilter,
    NetworkFilter,
    NetworkMode,
    PortForwarding,
)

# Re-export groups module for easy access
from bui.core.model import groups

__all__ = [
    "ConfigBase",
    "Field",
    "UIField",
    "ConfigGroup",
    "Config",
    "BoundDirectory",
    "OverlayConfig",
    "SandboxConfig",
    "FilterMode",
    "HostnameFilter",
    "IPFilter",
    "NetworkFilter",
    "NetworkMode",
    "PortForwarding",
    "groups",
]
