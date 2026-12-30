"""Mediated PipeWire-only media controls via SecurityContext + WirePlumber 0.5 (#209, #268).

Backwards-compatible public facade over:
- ``bui.core.desktop.media_policy`` (policy asset rendering, detection, installer)
- ``bui.core.desktop.media_metadata`` (live ``pw-metadata`` state store)
- ``bui.core.desktop.media_session`` (``PipeWireMediaSession`` / ``pw-container``)
"""

from __future__ import annotations

import shutil
import subprocess

from bui.core.desktop.media_metadata import (
    clear_compartment_media_permissions,
    parse_media_metadata_output,
    read_media_state,
    seed_compartment_media_defaults,
    set_compartment_media_permission,
    set_global_media_permission,
    set_media_permission,
    validate_media_state_for_status,
)
from bui.core.desktop.media_policy import (
    BUI_MEDIA_METADATA_NAME,
    BUI_MEDIA_POLICY_VERSION,
    BUI_MEDIA_VERSION_KEY,
    MEDIA_CLASSES,
    MIN_WIREPLUMBER_VERSION,
    WIREPLUMBER_CONF_NAME,
    WIREPLUMBER_SCRIPT_REL,
    MediaPermissions,
    MediaPolicyStatus,
    MediaReadError,
    MediaState,
    PipeWireMediaError,
    _validate_media_class,
    check_media_policy_status,
    check_wireplumber_access_scripts,
    detect_pipewire_socket,
    detect_wireplumber_version,
    find_alsa_paths,
    find_pw_container,
    find_pw_metadata,
    get_wireplumber_policy_paths,
    install_wireplumber_policy,
    render_wireplumber_conf,
    render_wireplumber_lua_script,
)
from bui.core.desktop.media_session import PipeWireMediaSession

__all__ = [
    "BUI_MEDIA_METADATA_NAME",
    "BUI_MEDIA_POLICY_VERSION",
    "BUI_MEDIA_VERSION_KEY",
    "MEDIA_CLASSES",
    "MIN_WIREPLUMBER_VERSION",
    "WIREPLUMBER_CONF_NAME",
    "WIREPLUMBER_SCRIPT_REL",
    "MediaPermissions",
    "MediaPolicyStatus",
    "MediaReadError",
    "MediaState",
    "PipeWireMediaError",
    "PipeWireMediaSession",
    "check_media_policy_status",
    "check_wireplumber_access_scripts",
    "clear_compartment_media_permissions",
    "detect_pipewire_socket",
    "detect_wireplumber_version",
    "find_alsa_paths",
    "find_pw_container",
    "find_pw_metadata",
    "get_wireplumber_policy_paths",
    "install_wireplumber_policy",
    "parse_media_metadata_output",
    "read_media_state",
    "render_wireplumber_conf",
    "render_wireplumber_lua_script",
    "seed_compartment_media_defaults",
    "set_compartment_media_permission",
    "set_global_media_permission",
    "set_media_permission",
    "shutil",
    "subprocess",
    "validate_media_state_for_status",
]
