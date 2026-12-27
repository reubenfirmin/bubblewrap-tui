"""Self-contained tab widgets for ProfileEditorTabs."""

from bui.tui.ui.tabs.directories import DirectoriesTab
from bui.tui.ui.tabs.environment import EnvironmentTab, env_column_count_for_width
from bui.tui.ui.tabs.network import NetworkConfigTab
from bui.tui.ui.tabs.overlays import OverlaysTab
from bui.tui.ui.tabs.sandbox import SandboxTab
from bui.tui.ui.tabs.summary import SummaryTab

__all__ = [
    "DirectoriesTab",
    "EnvironmentTab",
    "NetworkConfigTab",
    "OverlaysTab",
    "SandboxTab",
    "SummaryTab",
    "env_column_count_for_width",
]
