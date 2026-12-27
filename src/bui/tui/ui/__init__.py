"""UI module containing widgets, self-contained tabs, messages, and ProfileEditorTabs."""

from bui.tui.ui import ids
from bui.tui.ui.editor import ProfileEditorTabs
from bui.tui.ui.messages import (
    ConfigChanged,
    EditorStatus,
    HomeOverlayRemoved,
    HomeOverlayToggled,
)
from bui.tui.ui.tabs import (
    DirectoriesTab,
    EnvironmentTab,
    NetworkConfigTab,
    OverlaysTab,
    SandboxTab,
    SummaryTab,
    env_column_count_for_width,
)
from bui.tui.ui.widgets import (
    AddEnvDialog,
    BoundDirItem,
    DevModeCard,
    EnvVarItem,
    EnvVarRow,
    FilteredDirectoryTree,
    FilterList,
    FilterListItem,
    FilterModeRadio,
    OptionCard,
    OverlayItem,
    PastaStatus,
    PortList,
    PortListItem,
    is_user_owned,
)

__all__ = [
    # Editor & messages
    "ProfileEditorTabs",
    "ConfigChanged",
    "EditorStatus",
    "HomeOverlayRemoved",
    "HomeOverlayToggled",
    # Self-contained tab widgets
    "DirectoriesTab",
    "EnvironmentTab",
    "NetworkConfigTab",
    "OverlaysTab",
    "SandboxTab",
    "SummaryTab",
    "env_column_count_for_width",
    # Widgets
    "AddEnvDialog",
    "BoundDirItem",
    "DevModeCard",
    "EnvVarItem",
    "EnvVarRow",
    "FilteredDirectoryTree",
    "FilterList",
    "FilterListItem",
    "FilterModeRadio",
    "OptionCard",
    "OverlayItem",
    "PortList",
    "PortListItem",
    "PastaStatus",
    "is_user_owned",
    "ids",
]
