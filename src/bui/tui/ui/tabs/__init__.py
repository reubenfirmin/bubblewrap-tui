"""Tab modules for the Bubblewrap TUI."""

from bui.tui.ui.tabs.directories import compose_directories_tab
from bui.tui.ui.tabs.environment import compose_environment_tab
from bui.tui.ui.tabs.network import compose_network_tab
from bui.tui.ui.tabs.overlays import compose_overlays_tab
from bui.tui.ui.tabs.profiles import compose_profiles_tab
from bui.tui.ui.tabs.sandbox import compose_sandbox_tab
from bui.tui.ui.tabs.summary import compose_summary_tab

__all__ = [
    "compose_directories_tab",
    "compose_environment_tab",
    "compose_network_tab",
    "compose_overlays_tab",
    "compose_profiles_tab",
    "compose_sandbox_tab",
    "compose_summary_tab",
]
