"""Self-contained tab widgets for CompartmentInspectorScreen."""

from bui.manager.tabs.apps import AppsTab
from bui.manager.tabs.media import MediaTab
from bui.manager.tabs.messages import (
    CompartmentUpdated,
    InspectorStatus,
    LivePollRequested,
    LiveStateMutated,
    RefreshRequested,
    RestartRequired,
)
from bui.manager.tabs.network import NetworkPollData, NetworkTab, PortRow, poll_network_data
from bui.manager.tabs.policy import PolicyTab
from bui.manager.tabs.processes import ProcessesTab, flatten_process_tree
from bui.manager.tabs.secrets import SecretsTab
from bui.manager.tabs.storage import StorageTab, dir_usage

__all__ = [
    "AppsTab",
    "CompartmentUpdated",
    "InspectorStatus",
    "LivePollRequested",
    "LiveStateMutated",
    "MediaTab",
    "NetworkPollData",
    "NetworkTab",
    "PolicyTab",
    "PortRow",
    "ProcessesTab",
    "RefreshRequested",
    "RestartRequired",
    "SecretsTab",
    "StorageTab",
    "dir_usage",
    "flatten_process_tree",
    "poll_network_data",
]
