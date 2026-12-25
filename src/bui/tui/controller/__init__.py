"""Controller layer: mediates between UI widgets and config model.

This package contains:
- sync: ConfigSyncManager for bidirectional UI ↔ Config sync
- Event handler mixins for different UI areas
"""

from bui.tui.controller.sync import ConfigSyncManager
from bui.tui.controller.directories import DirectoryEventsMixin
from bui.tui.controller.overlays import OverlayEventsMixin
from bui.tui.controller.environment import EnvironmentEventsMixin
from bui.tui.controller.execute import ExecuteEventsMixin
from bui.tui.controller.network import NetworkEventsMixin

__all__ = [
    # Sync
    "ConfigSyncManager",
    # Event mixins
    "DirectoryEventsMixin",
    "EnvironmentEventsMixin",
    "ExecuteEventsMixin",
    "NetworkEventsMixin",
    "OverlayEventsMixin",
]
