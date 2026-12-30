"""Model classes for bubblewrap-tui."""

from bui.core.model.errors import (
    BuiError,
    ProfileError,
    ProfileNotFoundError,
    ProfileValidationError,
)
from bui.core.model.ui_field import UIField
from bui.core.model.bound_directory import BoundDirectory
from bui.core.model.overlay_config import OverlayConfig
from bui.core.model.sections import (
    DesktopConfig,
    EnvironmentConfig,
    HostnameConfig,
    IsolationConfig,
    NetworkConfig,
    ProcessConfig,
    SectionBase,
    SystemPathsConfig,
    UserConfig,
    VfsConfig,
)
from bui.core.model.sandbox_config import SandboxConfig
from bui.core.model.network_filter import (
    FilterMode,
    HostnameFilter,
    IPFilter,
    NetworkFilter,
    NetworkMode,
    PortForwarding,
)

# Re-export groups module for UI metadata / colors / quick shortcuts
from bui.core.model import groups

__all__ = [
    "BoundDirectory",
    "BuiError",
    "DesktopConfig",
    "EnvironmentConfig",
    "FilterMode",
    "HostnameConfig",
    "HostnameFilter",
    "IPFilter",
    "IsolationConfig",
    "NetworkConfig",
    "NetworkFilter",
    "NetworkMode",
    "OverlayConfig",
    "PortForwarding",
    "ProcessConfig",
    "ProfileError",
    "ProfileNotFoundError",
    "ProfileValidationError",
    "SandboxConfig",
    "SectionBase",
    "SystemPathsConfig",
    "UIField",
    "UserConfig",
    "VfsConfig",
    "groups",
]
