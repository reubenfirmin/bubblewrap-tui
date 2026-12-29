"""Mediated PipeWire-only media controls via SecurityContext + WirePlumber 0.5 (#209).

Replaces removed PulseAudio (``pulse/native``) support with fail-closed,
per-compartment and global master controls for:

- **Speaker** (``Audio/Sink``, explicitly blocking ``.monitor`` capture ports)
- **Camera** (``Video/Source``)
- **Microphone** (``Audio/Source``, ``Audio/Source/Virtual``, ``Audio/Duplex``)

Architecture:
1. Each sandbox with mediated media enabled receives a per-instance PipeWire
   ``SecurityContext`` socket created by ``pw-container`` with immutable
   server-stamped properties (``pipewire.sec.engine="bui"``,
   ``pipewire.sec.app-id=<compartment>``, ``pipewire.sec.instance-id=<id>``,
   ``pipewire.access="restricted"``), bound at ``$XDG_RUNTIME_DIR/pipewire-0``.
   ALSA config dirs (``/etc/alsa``, ``/usr/share/alsa``) are bound read-only so
   Chromium/Electron route through ``pipewire-alsa`` without PulseAudio.
2. A WirePlumber 0.5 policy drop-in (``50-bui-media.conf`` +
   ``client/bui-media-access.lua``) attaches both a ``PermissionManager`` (hiding
   disallowed media nodes, monitor ports, other clients, devices, and writable
   metadata) AND a ``select-target`` linking guard (blocking monitor/cross-stream
   eavesdropping and immediately severing active links when toggled OFF).
3. Runtime toggle state lives exclusively in the volatile ``bui-media`` PipeWire
   metadata table (never persisted to disk), so all toggles reset to OFF on
   session restart. Effective access requires BOTH Global Master ON and
   Compartment ON.
4. Fail closed: ``bui`` checks the live ``bui.media.policy.version`` marker on
   PipeWire before mounting any SecurityContext socket or enabling mixer toggles.
"""

from __future__ import annotations

import json
import logging
import os
import pty
import re
import select
import shutil
import stat
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bui.core.compartments.model import validate_compartment_name, validate_media_id
from bui.core.detection import RuntimeDirError, format_package_install_hint, get_runtime_dir
from bui.core.fileutils import write_file_atomic
from bui.core.paths import get_xdg_config_home, get_xdg_data_home

log = logging.getLogger(__name__)

MEDIA_CLASSES: tuple[str, ...] = ("speaker", "camera", "mic")
BUI_MEDIA_METADATA_NAME = "bui-media"
BUI_MEDIA_POLICY_VERSION = "2"
BUI_MEDIA_VERSION_KEY = "bui.media.policy.version"
WIREPLUMBER_CONF_NAME = "50-bui-media.conf"
WIREPLUMBER_SCRIPT_REL = Path("client") / "bui-media-access.lua"
MIN_WIREPLUMBER_VERSION: tuple[int, int, int] = (0, 5, 15)
_REQUIRED_WP_SCRIPTS: tuple[str, ...] = (
    "client/select-access.lua",
    "client/apply-access.lua",
)

_META_LINE_RE = re.compile(r"key:'([^']+)'\s+value:'([^']*)'")
_WP_VERSION_RE = re.compile(r"libwireplumber\s+(\d+)\.(\d+)(?:\.(\d+))?")


class PipeWireMediaError(Exception):
    """Raised when mediated PipeWire media setup or control fails."""


class MediaReadError(PipeWireMediaError):
    """Raised when live ``bui-media`` PipeWire metadata cannot be read (#209)."""


@dataclass
class MediaPermissions:
    """Boolean toggle state for Speaker, Camera, and Microphone."""

    speaker: bool = False
    camera: bool = False
    mic: bool = False

    def get(self, media_class: str) -> bool:
        _validate_media_class(media_class)
        return bool(getattr(self, media_class))

    def set(self, media_class: str, enabled: bool) -> None:
        _validate_media_class(media_class)
        setattr(self, media_class, bool(enabled))

    def any_enabled(self) -> bool:
        return self.speaker or self.camera or self.mic

    def to_dict(self) -> dict[str, bool]:
        return {
            "speaker": self.speaker,
            "camera": self.camera,
            "mic": self.mic,
        }


@dataclass
class MediaState:
    """Live session-wide PipeWire media toggle state (resets to OFF on reboot)."""

    global_perms: MediaPermissions = field(default_factory=MediaPermissions)
    compartments: dict[str, MediaPermissions] = field(default_factory=dict)
    policy_version: str | None = None

    def compartment_perms(self, compartment: str) -> MediaPermissions:
        return self.compartments.get(compartment, MediaPermissions())

    def effective(self, compartment: str) -> MediaPermissions:
        """Effective access requires Global Master ON and Compartment ON."""
        comp = self.compartment_perms(compartment)
        return MediaPermissions(
            speaker=self.global_perms.speaker and comp.speaker,
            camera=self.global_perms.camera and comp.camera,
            mic=self.global_perms.mic and comp.mic,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_version": self.policy_version,
            "global": self.global_perms.to_dict(),
            "compartments": {name: perms.to_dict() for name, perms in sorted(self.compartments.items())},
        }


@dataclass
class MediaPolicyStatus:
    """Empirical readiness check for mediated PipeWire + WirePlumber enforcement."""

    pipewire_available: bool = False
    pw_container_available: bool = False
    pw_metadata_available: bool = False
    wireplumber_version: tuple[int, ...] | None = None
    wireplumber_hooks_available: bool = True
    policy_files_installed: bool = False
    policy_active: bool = False
    policy_version: str | None = None
    read_error: str | None = None
    state: MediaState | None = field(default=None, repr=False, compare=False)

    @property
    def wireplumber_supported(self) -> bool:
        if self.wireplumber_version is None or not self.wireplumber_hooks_available:
            return False
        padded = self.wireplumber_version + (0,) * max(0, 3 - len(self.wireplumber_version))
        return padded[:3] >= MIN_WIREPLUMBER_VERSION

    @property
    def ready(self) -> bool:
        return (
            self.pipewire_available
            and self.pw_container_available
            and self.pw_metadata_available
            and self.wireplumber_supported
            and self.policy_active
        )

    @property
    def reason(self) -> str:
        if not self.pipewire_available:
            return "PipeWire socket ($XDG_RUNTIME_DIR/pipewire-0) not found (PulseAudio is unsupported)"
        if not self.pw_container_available or not self.pw_metadata_available:
            missing = []
            if not self.pw_container_available:
                missing.append("pw-container")
            if not self.pw_metadata_available:
                missing.append("pw-metadata")
            hint = format_package_install_hint("pipewire-utils")
            return f"Missing PipeWire tool(s): {', '.join(missing)} ({hint})"
        if not self.wireplumber_supported:
            ver_str = (
                ".".join(str(x) for x in self.wireplumber_version)
                if self.wireplumber_version
                else "not found"
            )
            min_str = ".".join(str(x) for x in MIN_WIREPLUMBER_VERSION)
            if self.wireplumber_version is not None and not self.wireplumber_hooks_available:
                return (
                    f"WirePlumber >= {min_str} with client/select-access.lua required "
                    f"(detected {ver_str}, missing client access scripts)"
                )
            return f"WirePlumber >= {min_str} required for mediated media controls (detected: {ver_str})"
        if not self.policy_files_installed:
            return "WirePlumber bui media policy not installed (run `bui media setup`)"
        if self.read_error:
            return f"Failed to read WirePlumber bui-media state: {self.read_error}"
        if not self.policy_active:
            if self.policy_version is not None and self.policy_version != BUI_MEDIA_POLICY_VERSION:
                return (
                    f"Outdated WirePlumber bui media policy active (version {self.policy_version}, "
                    f"requires {BUI_MEDIA_POLICY_VERSION}; run `bui media setup` to upgrade and reload wireplumber)"
                )
            return "WirePlumber bui media policy installed but not loaded (run `bui media setup` to reload wireplumber)"
        return "Active"

    def to_dict(self) -> dict[str, Any]:
        return {
            "ready": self.ready,
            "reason": self.reason,
            "pipewire_available": self.pipewire_available,
            "pw_container_available": self.pw_container_available,
            "pw_metadata_available": self.pw_metadata_available,
            "wireplumber_version": (
                ".".join(str(x) for x in self.wireplumber_version)
                if self.wireplumber_version
                else None
            ),
            "wireplumber_hooks_available": self.wireplumber_hooks_available,
            "policy_files_installed": self.policy_files_installed,
            "policy_active": self.policy_active,
            "policy_version": self.policy_version,
            "read_error": self.read_error,
        }


def _validate_media_class(media_class: str) -> str:
    if media_class not in MEDIA_CLASSES:
        raise PipeWireMediaError(
            f"Invalid media class {media_class!r}: expected one of {', '.join(MEDIA_CLASSES)}"
        )
    return media_class


def find_pw_container() -> str | None:
    """Return path to ``pw-container`` binary, or None if unavailable."""
    return shutil.which("pw-container")


def find_pw_metadata() -> str | None:
    """Return path to ``pw-metadata`` binary, or None if unavailable."""
    return shutil.which("pw-metadata")


def detect_pipewire_socket() -> Path | None:
    """Return host ``$XDG_RUNTIME_DIR/pipewire-0`` if present, else None."""
    try:
        runtime_dir = get_runtime_dir()
    except RuntimeDirError:
        return None
    sock = runtime_dir / "pipewire-0"
    return sock if sock.exists() else None


def find_alsa_paths() -> list[str]:
    """Return existing read-only ALSA configuration directories for pipewire-alsa."""
    return [p for p in ("/etc/alsa", "/usr/share/alsa") if Path(p).exists()]


def detect_wireplumber_version() -> tuple[int, ...] | None:
    """Return parsed WirePlumber version tuple (e.g. ``(0, 5, 19)``), or None."""
    wp_bin = shutil.which("wireplumber")
    if not wp_bin:
        return None
    try:
        res = subprocess.run(
            [wp_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    combined = f"{res.stdout}\n{res.stderr}"
    match = _WP_VERSION_RE.search(combined)
    if not match:
        return None
    parts = [int(match.group(1)), int(match.group(2))]
    if match.group(3) is not None:
        parts.append(int(match.group(3)))
    return tuple(parts)


def check_wireplumber_access_scripts(
    *,
    system_data_dirs: list[Path] | tuple[Path, ...] | None = None,
) -> bool:
    """Verify WirePlumber's built-in ``client/select-access.lua`` and ``apply-access.lua`` exist."""
    if system_data_dirs is not None:
        roots = list(system_data_dirs)
    else:
        raw = os.environ.get("XDG_DATA_DIRS", "/usr/local/share:/usr/share")
        roots = [Path(p) for p in raw.split(os.pathsep) if p.strip()]
        for fallback in (Path("/usr/share"), Path("/usr/local/share")):
            if fallback not in roots:
                roots.append(fallback)

    for rel in _REQUIRED_WP_SCRIPTS:
        if not any((root / "wireplumber" / "scripts" / rel).is_file() for root in roots):
            return False
    return True


def get_wireplumber_policy_paths(
    *,
    config_home: Path | None = None,
    data_home: Path | None = None,
) -> tuple[Path, Path]:
    """Return ``(conf_path, lua_script_path)`` for the user WirePlumber drop-in."""
    cfg_root = config_home if config_home is not None else get_xdg_config_home()
    dat_root = data_home if data_home is not None else get_xdg_data_home()
    conf_path = cfg_root / "wireplumber" / "wireplumber.conf.d" / WIREPLUMBER_CONF_NAME
    script_path = dat_root / "wireplumber" / "scripts" / WIREPLUMBER_SCRIPT_REL
    return conf_path, script_path


def render_wireplumber_conf() -> str:
    """Render ``50-bui-media.conf`` registering ``bui-media-access.lua`` in WirePlumber 0.5."""
    return """# Managed by bui (PipeWire-only mediated media controls, #209)
wireplumber.components = [
  {
    name = client/bui-media-access.lua, type = script/lua
    provides = script.bui.media-access
    requires = [
      script.client.select-access,
      script.client.access-config,
      script.client.access-default,
      script.client.apply-access
    ]
  }
]

wireplumber.profiles = {
  main = {
    script.bui.media-access = required
  }
}
"""


def render_wireplumber_lua_script() -> str:
    """Render WirePlumber 0.5.15+ Lua enforcement script (strict allowlist + linking guard)."""
    return f"""-- Managed by bui (PipeWire-only mediated media controls, #209)
-- Enforces independent Speaker / Camera / Microphone permissions per compartment
-- with Global Master kill switches using a strict ALLOWLIST PermissionManager,
-- blocks link-factory / .monitor eavesdropping / metadata tampering, and
-- immediately severs active links when toggled OFF.

cutils = require ("common-utils")
lutils = require ("linking-utils")
log = Log.open_topic ("s-bui-media")

local POLICY_VERSION = "{BUI_MEDIA_POLICY_VERSION}"
local METADATA_NAME = "{BUI_MEDIA_METADATA_NAME}"
local VERSION_KEY = "{BUI_MEDIA_VERSION_KEY}"

-- Volatile in-memory runtime state (always starts all OFF on session restart)
local policy_state = {{}}

local function is_truthy (val)
  return val == "1" or val == "true"
end

local function is_allowed (app_id, media_class)
  if app_id == nil or app_id == "" then
    return false
  end
  if not policy_state["global:" .. media_class] then
    return false
  end
  return policy_state["comp:" .. app_id .. ":" .. media_class] == true
end

local function obj_prop (obj, key)
  if obj == nil then
    return nil
  end
  local props = obj.properties
  if props ~= nil then
    local v = props[key]
    if v ~= nil then
      return v
    end
  end
  local gprops = obj["global-properties"]
  if gprops ~= nil then
    return gprops[key]
  end
  return nil
end

local function is_bui_client (client)
  if client == nil then
    return false
  end
  return obj_prop (client, "pipewire.sec.engine") == "bui"
end

local function client_app_id (client)
  if not is_bui_client (client) then
    return nil
  end
  return obj_prop (client, "pipewire.sec.app-id")
end

local function is_speaker_class (mc)
  return mc == "Audio/Sink"
      or mc == "Audio/Sink/Virtual"
      or mc == "Audio/Sink/Internal"
end

local function is_mic_class (mc)
  return mc == "Audio/Source"
      or mc == "Audio/Source/Virtual"
      or mc == "Audio/Source/Internal"
end

local function is_camera_class (mc)
  return mc == "Video/Source"
      or mc == "Video/Source/Virtual"
end

local function is_stream_target_allowed (app_id, dir, mtype, tmc, capture_sink, is_monitor)
  if capture_sink or is_monitor then
    return false
  end
  if dir == "output" and mtype == "Audio" then
    return is_allowed (app_id, "speaker") and (is_speaker_class (tmc) or tmc == "Audio/Duplex")
  elseif dir == "input" and mtype == "Audio" then
    return is_allowed (app_id, "mic") and (is_mic_class (tmc) or tmc == "Audio/Duplex")
  elseif dir == "input" and mtype == "Video" then
    return is_allowed (app_id, "camera") and is_camera_class (tmc)
  end
  return false
end

-- ObjectManagers for resolving port owners and tearing down disallowed active links
local clients_om = ObjectManager {{
  Interest {{ type = "client" }},
}}
local nodes_om = ObjectManager {{
  Interest {{ type = "node" }},
}}
local links_om = ObjectManager {{
  Interest {{ type = "link" }},
}}
clients_om:activate ()
nodes_om:activate ()
links_om:activate ()

local function find_client_by_id (cid)
  if cid == nil then
    return nil
  end
  return clients_om:lookup {{
    Constraint {{ "bound-id", "=", tonumber (cid), type = "gobject" }},
  }}
end

local function find_node_by_id (nid)
  if nid == nil then
    return nil
  end
  return nodes_om:lookup {{
    Constraint {{ "bound-id", "=", tonumber (nid), type = "gobject" }},
  }}
end

local function is_raw_link_allowed (out_node, in_node)
  local out_client = out_node and find_client_by_id (out_node.properties["client.id"]) or nil
  local in_client = in_node and find_client_by_id (in_node.properties["client.id"]) or nil
  local out_is_bui = is_bui_client (out_client)
  local in_is_bui = is_bui_client (in_client)
  local out_app = client_app_id (out_client)
  local in_app = client_app_id (in_client)

  -- Ignore links unrelated to bui clients
  if not out_is_bui and not in_is_bui then
    return true
  end

  -- Never allow intra- or cross-compartment links between two bui clients
  if out_is_bui and in_is_bui then
    return false
  end

  if out_is_bui then
    -- bui client is outputting (playback) -> must be a Stream/Output/Audio to an allowed host sink
    if out_app == nil then
      return false
    end
    local omc = out_node.properties["media.class"] or ""
    local imc = in_node and (in_node.properties["media.class"] or "") or ""
    local is_audio = (omc == "Stream/Output/Audio")
    return is_audio
        and not cutils.parseBool (out_node.properties["stream.monitor"])
        and is_allowed (out_app, "speaker")
        and (is_speaker_class (imc) or imc == "Audio/Duplex")
  else
    -- bui client is receiving (capture) -> must be a Stream/Input/* from an allowed host source
    if in_app == nil then
      return false
    end
    local imc = in_node.properties["media.class"] or ""
    local omc = out_node and (out_node.properties["media.class"] or "") or ""
    if cutils.parseBool (in_node.properties["stream.capture.sink"])
        or cutils.parseBool (in_node.properties["stream.monitor"]) then
      return false
    end
    if imc == "Stream/Input/Audio" then
      return is_allowed (in_app, "mic") and (is_mic_class (omc) or omc == "Audio/Duplex")
    elseif imc == "Stream/Input/Video" then
      return is_allowed (in_app, "camera") and is_camera_class (omc)
    end
    return false
  end
end

-- Immediately destroy non-Stream nodes (e.g. fake Audio/Sink or Audio/Source)
-- created by a bui client via client-node (#209).
nodes_om:connect ("object-added", function (_, node)
  local cid = obj_prop (node, "client.id")
  local client = find_client_by_id (cid)
  if not is_bui_client (client) then
    return
  end
  local mc = obj_prop (node, "media.class") or ""
  if mc ~= "" and not mc:match ("^Stream/") then
    log:warning (node, "Destroying disallowed non-stream node created by bui client: " .. tostring (mc))
    node:request_destroy ()
  end
end)

-- Immediately sever any disallowed link as soon as it appears in the graph (#209).
links_om:connect ("object-added", function (_, link)
  local lp = link.properties
  local out_node = find_node_by_id (lp["link.output.node"])
  local in_node = find_node_by_id (lp["link.input.node"])
  if not is_raw_link_allowed (out_node, in_node) then
    log:info (link, "Severing disallowed bui media link on object-added")
    link:request_destroy ()
  end
end)

local function sever_disallowed_links ()
  for link in links_om:iterate () do
    local lp = link.properties
    local out_node = find_node_by_id (lp["link.output.node"])
    local in_node = find_node_by_id (lp["link.input.node"])
    if not is_raw_link_allowed (out_node, in_node) then
      log:info (link, "Severing disallowed bui media link")
      link:request_destroy ()
    end
  end

  local si_om = cutils.get_object_manager ("session-item")
  if si_om ~= nil then
    for silink in si_om:iterate {{ type = "SiLink" }} do
      local lp = silink.properties
      local out_si = si_om:lookup {{
        type = "SiLinkable",
        Constraint {{ "id", "=", lp:get_int ("out.item.id"), type = "gobject" }},
      }}
      local in_si = si_om:lookup {{
        type = "SiLinkable",
        Constraint {{ "id", "=", lp:get_int ("in.item.id"), type = "gobject" }},
      }}
      local out_node = out_si and out_si:get_associated_proxy ("node") or nil
      local in_node = in_si and in_si:get_associated_proxy ("node") or nil
      if not is_raw_link_allowed (out_node, in_node) then
        if lp:get_boolean ("is.role.policy.link") then
          lutils.clearPriorityMediaRoleLink (silink)
        end
        local out_flags = out_si and lutils:get_flags (out_si.id) or nil
        local in_flags = in_si and lutils:get_flags (in_si.id) or nil
        if out_flags and in_si and out_flags.peer_id == in_si.id then
          out_flags.peer_id = nil
        end
        if in_flags and out_si and in_flags.peer_id == out_si.id then
          in_flags.peer_id = nil
        end
        silink:remove ()
      end
    end
  end
end

-- 1. Strict ALLOWLIST PermissionManager: default Perm.NONE on everything;
--    explicitly allow only Core, client-node factory (no adapter/link-factory),
--    own client/nodes, read-only default/settings metadata, and toggled media classes/ports.
bui_pm = PermissionManager ()
bui_pm:set_default_permissions (Perm.NONE)
bui_pm:set_core_permissions (Perm.RX)

-- Factories: allow ONLY client-node (blocks adapter, link-factory, metadata, spa-device-factory, etc.)
bui_pm:add_interest_match_simple (Perm.RX,
  Interest {{
    type = "factory",
    Constraint {{ "factory.name", "=", "client-node" }},
  }}
)

-- Clients: allow ONLY the client's own object (hides host & all other compartments)
bui_pm:add_interest_match (
  function (_, client, object)
    if client["bound-id"] == object["bound-id"] then
      return Perm.ALL
    end
    return Perm.NONE
  end,
  Interest {{ type = "client" }}
)

-- Metadata (single allowlist rule): read-only default/settings only; bui-media & sm-objects stay Perm.NONE
bui_pm:add_interest_match_simple (Perm.R,
  Interest {{
    type = "metadata",
    Constraint {{ "metadata.name", "c", "default", "settings" }},
  }}
)

-- Nodes (single non-overlapping callback): own nodes + explicitly toggled host media classes only
bui_pm:add_interest_match (
  function (_, client, object)
    local cid = tostring (client["bound-id"])
    local oid = obj_prop (object, "client.id")
    if cid == oid then
      return Perm.ALL
    end
    if is_bui_client (find_client_by_id (oid)) then
      return Perm.NONE
    end
    local app_id = client_app_id (client)
    local mc = obj_prop (object, "media.class") or ""
    if is_speaker_class (mc) then
      return is_allowed (app_id, "speaker") and Perm.RX or Perm.NONE
    elseif is_mic_class (mc) then
      return is_allowed (app_id, "mic") and Perm.RX or Perm.NONE
    elseif mc == "Audio/Duplex" then
      return (is_allowed (app_id, "speaker") or is_allowed (app_id, "mic")) and Perm.RX or Perm.NONE
    elseif is_camera_class (mc) then
      return is_allowed (app_id, "camera") and Perm.RX or Perm.NONE
    end
    return Perm.NONE
  end,
  Interest {{ type = "node" }}
)

-- Ports (single non-overlapping callback): unconditionally deny .monitor ports;
-- allow only ports of own nodes or allowed direction on toggled host media nodes.
bui_pm:add_interest_match (
  function (_, client, object)
    if cutils.parseBool (obj_prop (object, "port.monitor")) then
      return Perm.NONE
    end
    local owner = find_node_by_id (obj_prop (object, "node.id"))
    if not owner then
      return Perm.NONE
    end
    local cid = tostring (client["bound-id"])
    local oid = obj_prop (owner, "client.id")
    if oid == cid then
      return Perm.ALL
    end
    if is_bui_client (find_client_by_id (oid)) then
      return Perm.NONE
    end
    local app_id = client_app_id (client)
    local mc = obj_prop (owner, "media.class") or ""
    local pdir = obj_prop (object, "port.direction") or ""
    if is_speaker_class (mc) then
      return (pdir == "in" and is_allowed (app_id, "speaker")) and Perm.RX or Perm.NONE
    elseif is_mic_class (mc) then
      return (pdir == "out" and is_allowed (app_id, "mic")) and Perm.RX or Perm.NONE
    elseif mc == "Audio/Duplex" then
      if pdir == "in" then
        return is_allowed (app_id, "speaker") and Perm.RX or Perm.NONE
      elseif pdir == "out" then
        return is_allowed (app_id, "mic") and Perm.RX or Perm.NONE
      end
      return Perm.NONE
    elseif is_camera_class (mc) then
      return (pdir == "out" and is_allowed (app_id, "camera")) and Perm.RX or Perm.NONE
    end
    return Perm.NONE
  end,
  Interest {{ type = "port" }}
)

-- 2. Attach bui_pm before default/config access hooks for all bui SecurityContext clients
SimpleEventHook {{
  name = "client/bui-media-access",
  before = {{ "client/find-config-access", "client/find-default-access", "client/apply-access" }},
  interests = {{
    EventInterest {{
      Constraint {{ "event.type", "=", "select-access" }},
    }},
  }},
  execute = function (event)
    local client = event:get_subject ()
    if client:get_property ("pipewire.sec.engine") ~= "bui" then
      return
    end
    event:set_data ("effective-access", "bui-restricted")
    event:set_data ("permission-manager", bui_pm)
  end,
}}:register ()

-- 2b. Default-node guard: exclude all nodes owned by bui clients so sandboxed
--     client-node sinks/sources can never hijack default.audio.sink / default.audio.source (#209).
SimpleEventHook {{
  name = "default-nodes/bui-exclude-sandbox-nodes",
  before = {{
    "default-nodes/find-selected-default-node",
    "default-nodes/find-stored-default-node",
    "default-nodes/find-best-default-node",
  }},
  interests = {{
    EventInterest {{
      Constraint {{ "event.type", "=", "select-default-node" }},
    }},
  }},
  execute = function (event)
    local available_nodes = event:get_data ("available-nodes")
    local parsed = available_nodes and available_nodes:parse ()
    if not parsed then
      return
    end
    local source = event:get_source ()
    local src_clients_om = source:call ("get-object-manager", "client")
    local filtered = {{}}
    local removed = false
    for _, node_props in ipairs (parsed) do
      local cid = node_props["client.id"]
      local client = (cid and src_clients_om and src_clients_om:lookup {{
        Constraint {{ "bound-id", "=", tonumber (cid), type = "gobject" }},
      }}) or find_client_by_id (cid)
      if is_bui_client (client) then
        removed = true
      else
        table.insert (filtered, Json.Object (node_props))
      end
    end
    if removed then
      event:set_data ("available-nodes", Json.Array (filtered))
    end
  end,
}}:register ()

-- 3. Linking guard: enforce policy on WirePlumber auto-linking (both initiator AND
--    target clients), block sink-monitor capture even if stream.capture.sink=true,
--    and immediately sever active links when toggled OFF (#209).
SimpleEventHook {{
  name = "linking/bui-media-guard",
  before = "linking/prepare-link",
  after = {{
    "linking/find-defined-target",
    "linking/find-audio-group-target",
    "linking/find-filter-target",
    "linking/find-media-role-target",
    "linking/find-media-role-sink-target",
    "linking/find-default-target",
    "linking/find-best-target",
  }},
  interests = {{
    EventInterest {{
      Constraint {{ "event.type", "=", "select-target" }},
    }},
  }},
  execute = function (event)
    local source, _, si, si_props, si_flags, target =
        lutils:unwrap_select_target_event (event)
    local src_clients_om = source:call ("get-object-manager", "client")
    local function lookup_client (cid)
      if not cid then
        return nil
      end
      return (src_clients_om and src_clients_om:lookup {{
        Constraint {{ "bound-id", "=", tonumber (cid), type = "gobject" }},
      }}) or find_client_by_id (cid)
    end

    local node = si:get_associated_proxy ("node")
    local si_client = node and lookup_client (node.properties["client.id"]) or nil
    local si_is_bui = is_bui_client (si_client)

    local target_node = target and target:get_associated_proxy ("node") or nil
    local target_client = target_node and lookup_client (target_node.properties["client.id"]) or nil
    local target_is_bui = is_bui_client (target_client)

    if not si_is_bui and not target_is_bui then
      return
    end

    local allowed = false
    if not target_is_bui and si_is_bui and target ~= nil then
      local app_id = client_app_id (si_client)
      allowed = is_stream_target_allowed (
        app_id,
        si_props["item.node.direction"],
        si_props["media.type"],
        target.properties["media.class"] or "",
        cutils.parseBool (si_props["stream.capture.sink"]),
        cutils.parseBool (si_props["stream.monitor"])
      )
    end

    if not allowed then
      event:set_data ("target", nil)
      if si_flags.peer_id ~= nil then
        local link = lutils.lookupLink (si.id, si_flags.peer_id)
        if link ~= nil then
          if link.properties:get_boolean ("is.role.policy.link") then
            lutils.clearPriorityMediaRoleLink (link)
          end
          link:remove ()
        end
        si_flags.peer_id = nil
      end
    end
  end,
}}:register ()

-- 4. Trigger linking rescan whenever bui-media metadata changes
SimpleEventHook {{
  name = "linking/bui-media-rescan",
  interests = {{
    EventInterest {{
      Constraint {{ "event.type", "=", "metadata-changed" }},
      Constraint {{ "metadata.name", "=", METADATA_NAME }},
    }},
  }},
  execute = function (event)
    sever_disallowed_links ()
    local source = event:get_source ()
    source:call ("schedule-rescan", "linking")
  end,
}}:register ()

-- 5. Export volatile bui-media metadata object and publish readiness version
--    ONLY after BOTH bui_meta and bui_pm activate successfully (#209).
local meta_obj = nil
local meta_ready = false
local pm_ready = false
local policy_failed = false

local function publish_readiness ()
  if meta_obj == nil then
    return
  end
  if meta_ready and pm_ready and not policy_failed then
    meta_obj:set (0, VERSION_KEY, "Spa:String", POLICY_VERSION)
  else
    meta_obj:set (0, VERSION_KEY, nil, nil)
  end
end

bui_meta = ImplMetadata (METADATA_NAME)
bui_meta:activate (Features.ALL, function (m, e)
  if e then
    policy_failed = true
    meta_ready = false
    log:warning ("failed to activate bui-media metadata: " .. tostring (e))
    return
  end
  meta_obj = m
  meta_ready = true
  m:connect ("changed", function (_, subject, key, _, value)
    if subject ~= 0 then
      return
    end
    if key == nil then
      policy_state = {{}}
      publish_readiness ()
    elseif key ~= VERSION_KEY then
      if value == nil or value == "" then
        policy_state[key] = nil
      else
        policy_state[key] = is_truthy (value)
      end
    end
    bui_pm:update_permissions ()
    sever_disallowed_links ()
  end)
  publish_readiness ()
end)

bui_pm:activate (Features.ALL, function (_, e)
  if e then
    policy_failed = true
    pm_ready = false
    log:warning ("failed to activate bui media permission manager: " .. tostring (e))
    publish_readiness ()
    return
  end
  pm_ready = true
  publish_readiness ()
end)
"""


def parse_media_metadata_output(output: str) -> MediaState:
    """Parse ``pw-metadata -n bui-media 0`` output into a ``MediaState``."""
    state = MediaState()
    for match in _META_LINE_RE.finditer(output):
        key, value = match.group(1), match.group(2)
        if key == BUI_MEDIA_VERSION_KEY:
            state.policy_version = value
            continue
        enabled = value in ("1", "true")
        if key.startswith("global:"):
            mclass = key[len("global:") :]
            if mclass in MEDIA_CLASSES:
                state.global_perms.set(mclass, enabled)
        elif key.startswith("comp:"):
            rest = key[len("comp:") :]
            if ":" in rest:
                comp_name, mclass = rest.rsplit(":", 1)
                if mclass in MEDIA_CLASSES and comp_name:
                    perms = state.compartments.setdefault(comp_name, MediaPermissions())
                    perms.set(mclass, enabled)
    return state


def read_media_state(*, timeout: float = 2.0, raise_on_error: bool = False) -> MediaState:
    """Query live ``bui-media`` PipeWire metadata.

    When ``raise_on_error=True``, raises :class:`MediaReadError` instead of
    returning a fake empty all-OFF ``MediaState`` (#209).
    """
    pw_meta = find_pw_metadata()
    if not pw_meta:
        if raise_on_error:
            raise MediaReadError("pw-metadata not found")
        return MediaState()
    try:
        res = subprocess.run(
            [pw_meta, "-n", BUI_MEDIA_METADATA_NAME, "0"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        if raise_on_error:
            raise MediaReadError(f"Failed to query pw-metadata: {e}") from e
        return MediaState()
    if res.returncode != 0:
        if raise_on_error:
            detail = (res.stderr or res.stdout).strip()
            raise MediaReadError(
                f"pw-metadata exited {res.returncode}" + (f": {detail}" if detail else "")
            )
        return MediaState()
    return parse_media_metadata_output(res.stdout)


def check_media_policy_status(
    *,
    config_home: Path | None = None,
    data_home: Path | None = None,
) -> MediaPolicyStatus:
    """Empirically verify PipeWire, ``pw-container``, WirePlumber >= 0.5.15, and active policy."""
    pw_sock = detect_pipewire_socket()
    pw_container = find_pw_container()
    pw_meta = find_pw_metadata()
    wp_ver = detect_wireplumber_version()
    wp_hooks = check_wireplumber_access_scripts() if wp_ver is not None else False
    conf_path, script_path = get_wireplumber_policy_paths(
        config_home=config_home,
        data_home=data_home,
    )
    files_installed = conf_path.is_file() and script_path.is_file()

    policy_version: str | None = None
    policy_active = False
    read_error: str | None = None
    validated_state: MediaState | None = None
    if pw_sock is not None and pw_meta is not None:
        try:
            state = read_media_state(raise_on_error=True)
            policy_version = state.policy_version
            policy_active = policy_version == BUI_MEDIA_POLICY_VERSION
            if policy_active:
                validated_state = state
        except MediaReadError as e:
            read_error = str(e)
            policy_active = False

    return MediaPolicyStatus(
        pipewire_available=pw_sock is not None,
        pw_container_available=pw_container is not None,
        pw_metadata_available=pw_meta is not None,
        wireplumber_version=wp_ver,
        wireplumber_hooks_available=wp_hooks,
        policy_files_installed=files_installed,
        policy_active=policy_active,
        policy_version=policy_version,
        read_error=read_error,
        state=validated_state,
    )


def validate_media_state_for_status(status: MediaPolicyStatus, state: MediaState) -> MediaState:
    """Reject empty or version-mismatched metadata snapshots instead of showing fake Off (#234)."""
    if state.policy_version is None:
        raise MediaReadError("bui-media metadata missing policy version")
    if state.policy_version != BUI_MEDIA_POLICY_VERSION:
        raise MediaReadError(
            f"bui-media policy version mismatch (got {state.policy_version!r}, expected {BUI_MEDIA_POLICY_VERSION!r})"
        )
    if status.policy_version is not None and state.policy_version != status.policy_version:
        raise MediaReadError(
            f"bui-media policy version changed during read ({status.policy_version!r} -> {state.policy_version!r})"
        )
    return state


def _write_and_verify_media_key(
    meta_key: str,
    *,
    media_class: str,
    enabled: bool,
    is_global: bool,
    scope_id: str,
    timeout: float = 2.0,
) -> MediaState:
    status = check_media_policy_status()
    if not status.ready:
        raise PipeWireMediaError(status.reason)

    pw_meta = find_pw_metadata()
    assert pw_meta is not None
    try:
        res = subprocess.run(
            [
                pw_meta,
                "-n",
                BUI_MEDIA_METADATA_NAME,
                "0",
                meta_key,
                "1" if enabled else "0",
                "Spa:String",
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise PipeWireMediaError(f"Failed to update PipeWire media metadata: {e}") from e

    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()
        raise PipeWireMediaError(
            f"pw-metadata failed (exit {res.returncode})" + (f": {detail}" if detail else "")
        )

    new_state = read_media_state(timeout=timeout, raise_on_error=True)
    if new_state.policy_version != BUI_MEDIA_POLICY_VERSION:
        raise PipeWireMediaError(
            "WirePlumber bui media policy became inactive during permission update"
        )
    actual = (
        new_state.global_perms.get(media_class)
        if is_global
        else new_state.compartment_perms(scope_id).get(media_class)
    )
    if actual != bool(enabled):
        raise PipeWireMediaError(
            f"PipeWire metadata readback mismatch for {meta_key}: "
            f"expected {'1' if enabled else '0'}, got {'1' if actual else '0'}"
        )
    return new_state


def set_global_media_permission(
    media_class: str,
    enabled: bool,
    *,
    timeout: float = 2.0,
) -> MediaState:
    """Update a Global Master media permission in PipeWire ``bui-media`` and verify readback."""
    _validate_media_class(media_class)
    return _write_and_verify_media_key(
        f"global:{media_class}",
        media_class=media_class,
        enabled=enabled,
        is_global=True,
        scope_id="global",
        timeout=timeout,
    )


def set_compartment_media_permission(
    media_id: str,
    media_class: str,
    enabled: bool,
    *,
    timeout: float = 2.0,
) -> MediaState:
    """Update a compartment media permission keyed by ``media_id`` (even if named ``'global'``)."""
    _validate_media_class(media_class)
    validate_media_id(media_id)
    return _write_and_verify_media_key(
        f"comp:{media_id}:{media_class}",
        media_class=media_class,
        enabled=enabled,
        is_global=False,
        scope_id=media_id,
        timeout=timeout,
    )


def clear_compartment_media_permissions(
    media_id: str,
    *,
    timeout: float = 2.0,
) -> None:
    """Revoke/clear all volatile ``comp:<media_id>:*`` grants from ``bui-media`` on destroy."""
    validate_media_id(media_id)
    pw_meta = find_pw_metadata()
    if not pw_meta:
        return
    for mclass in MEDIA_CLASSES:
        key = f"comp:{media_id}:{mclass}"
        try:
            subprocess.run(
                [pw_meta, "-d", "-n", BUI_MEDIA_METADATA_NAME, "0", key],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass


def set_media_permission(
    scope: str,
    media_class: str,
    enabled: bool,
    *,
    is_global: bool | None = None,
    timeout: float = 2.0,
) -> MediaState:
    """Update a live global or per-compartment media permission in PipeWire ``bui-media``.

    Prefer :func:`set_global_media_permission` or :func:`set_compartment_media_permission`
    (or pass ``is_global=False``) so a compartment literally named ``'global'`` can
    never collide with the global master switch (#209).
    """
    target_global = (scope == "global") if is_global is None else bool(is_global)
    if target_global:
        return set_global_media_permission(media_class, enabled, timeout=timeout)
    return set_compartment_media_permission(scope, media_class, enabled, timeout=timeout)


def seed_compartment_media_defaults(
    compartment: str,
    defaults: MediaPermissions,
    *,
    timeout: float = 2.0,
) -> None:
    """Seed explicitly-enabled profile media defaults into ``bui-media`` if unset."""
    if not defaults.any_enabled():
        return
    validate_media_id(compartment)
    try:
        current = read_media_state(timeout=timeout, raise_on_error=True)
    except MediaReadError:
        return
    if current.policy_version != BUI_MEDIA_POLICY_VERSION:
        return
    # Only seed when this compartment has no explicit runtime entry yet so
    # an active user toggle in the mixer is never overwritten on relaunch.
    if compartment in current.compartments:
        return
    pw_meta = find_pw_metadata()
    if not pw_meta:
        return
    for mclass in MEDIA_CLASSES:
        if defaults.get(mclass):
            try:
                subprocess.run(
                    [
                        pw_meta,
                        "-n",
                        BUI_MEDIA_METADATA_NAME,
                        "0",
                        f"comp:{compartment}:{mclass}",
                        "1",
                        "Spa:String",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                pass


def _restore_or_unlink(path: Path, previous_content: str | None) -> None:
    try:
        if previous_content is None:
            path.unlink(missing_ok=True)
        else:
            write_file_atomic(path, previous_content, 0o644)
    except OSError:
        pass


def install_wireplumber_policy(
    *,
    config_home: Path | None = None,
    data_home: Path | None = None,
    restart_service: bool = True,
    verify_timeout: float = 5.0,
) -> tuple[Path, Path, MediaPolicyStatus]:
    """Install ``50-bui-media.conf`` + ``bui-media-access.lua`` and reload WirePlumber with rollback.

    Checks WirePlumber >= 0.5.15 and required access scripts before restarting.
    If restarting WirePlumber fails or the live ``bui.media.policy.version`` marker
    does not become active, rolls back the installed files and reloads WirePlumber
    so host audio is never left broken.
    """
    pre_status = check_media_policy_status(config_home=config_home, data_home=data_home)
    if restart_service and not pre_status.wireplumber_supported:
        raise PipeWireMediaError(pre_status.reason)

    conf_path, script_path = get_wireplumber_policy_paths(
        config_home=config_home,
        data_home=data_home,
    )
    prev_conf = conf_path.read_text(encoding="utf-8") if conf_path.is_file() else None
    prev_script = script_path.read_text(encoding="utf-8") if script_path.is_file() else None

    conf_path.parent.mkdir(parents=True, exist_ok=True)
    script_path.parent.mkdir(parents=True, exist_ok=True)
    write_file_atomic(conf_path, render_wireplumber_conf(), 0o644)
    write_file_atomic(script_path, render_wireplumber_lua_script(), 0o644)

    if restart_service:
        systemctl = shutil.which("systemctl")
        if not systemctl:
            _restore_or_unlink(conf_path, prev_conf)
            _restore_or_unlink(script_path, prev_script)
            raise PipeWireMediaError(
                "systemctl not found; restart WirePlumber manually to activate the bui media policy."
            )

        def _rollback_and_raise(message: str) -> None:
            _restore_or_unlink(conf_path, prev_conf)
            _restore_or_unlink(script_path, prev_script)
            try:
                subprocess.run(
                    [systemctl, "--user", "restart", "wireplumber.service"],
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                pass
            raise PipeWireMediaError(f"{message} (rolled back WirePlumber policy files)")

        try:
            res = subprocess.run(
                [systemctl, "--user", "restart", "wireplumber.service"],
                capture_output=True,
                text=True,
                timeout=10.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as e:
            _rollback_and_raise(f"Failed to restart wireplumber.service: {e}")
        if res.returncode != 0:
            detail = (res.stderr or res.stdout).strip()
            _rollback_and_raise(
                f"Failed to restart wireplumber.service (exit {res.returncode})"
                + (f": {detail}" if detail else "")
            )

        deadline = time.monotonic() + max(0.5, verify_timeout)
        status = check_media_policy_status(config_home=config_home, data_home=data_home)
        while not status.policy_active and time.monotonic() < deadline:
            time.sleep(0.15)
            status = check_media_policy_status(config_home=config_home, data_home=data_home)
        if not status.policy_active:
            _rollback_and_raise(
                f"WirePlumber restarted but bui media policy did not activate: {status.reason}"
            )
        return conf_path, script_path, status

    status = check_media_policy_status(config_home=config_home, data_home=data_home)
    return conf_path, script_path, status


def _read_fd_line_with_timeout(fd: int, proc: subprocess.Popen[bytes], timeout: float) -> str:
    """Read the first line printed by ``pw-container`` on ``fd`` within ``timeout`` seconds."""
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        remaining = max(0.01, deadline - time.monotonic())
        ready, _, _ = select.select([fd], [], [], min(0.1, remaining))
        if ready:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in buf:
                break
        elif proc.poll() is not None:
            break
    if not buf:
        return ""
    for line in buf.decode("utf-8", errors="replace").splitlines():
        cleaned = line.strip()
        if cleaned:
            return cleaned
    return ""


@dataclass
class PipeWireMediaSession:
    """Per-sandbox PipeWire ``SecurityContext`` socket managed via ``pw-container``."""

    socket_path: Path
    sandbox_socket_path: str
    process: subprocess.Popen[bytes]
    app_id: str
    instance_id: str
    pid_starttime: int | None = None
    _handed_over: bool = False

    @classmethod
    def start(
        cls,
        *,
        app_id: str,
        instance_id: str,
        sandbox_engine: str = "bui",
        pw_container_bin: str | None = None,
        startup_timeout: float = 3.0,
    ) -> PipeWireMediaSession:
        """Spawn ``pw-container`` to create an isolated PipeWire SecurityContext socket."""
        binary = pw_container_bin or find_pw_container()
        if not binary:
            hint = format_package_install_hint("pipewire-utils")
            raise PipeWireMediaError(f"pw-container not found ({hint})")

        try:
            runtime_dir = get_runtime_dir()
        except RuntimeDirError as e:
            raise PipeWireMediaError(str(e)) from e

        props = {
            "pipewire.sec.engine": sandbox_engine,
            "pipewire.sec.app-id": app_id,
            "pipewire.sec.instance-id": instance_id,
            "pipewire.access": "restricted",
        }
        cmd = [binary, "-P", json.dumps(props, separators=(",", ":"))]
        master_fd: int | None = None
        slave_fd: int | None = None
        try:
            # pw-container prints "new socket: /tmp/pipewire-XXXXXX\n" using stdio
            # without fflush(), which block-buffers on a pipe; a PTY forces line
            # buffering so the socket address arrives immediately.
            try:
                master_fd, slave_fd = pty.openpty()
            except OSError:
                master_fd, slave_fd = None, None

            # Set umask 0077 so pw-container creates its socket 0600/0700 atomically (no race in /tmp)
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=slave_fd if slave_fd is not None else subprocess.PIPE,
                stderr=slave_fd if slave_fd is not None else subprocess.PIPE,
                start_new_session=True,
                close_fds=True,
                umask=0o077,
            )
        except OSError as e:
            for fd in (master_fd, slave_fd):
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            raise PipeWireMediaError(f"Failed to start pw-container: {e}") from e
        finally:
            if slave_fd is not None:
                try:
                    os.close(slave_fd)
                except OSError:
                    pass

        try:
            read_fd = master_fd if master_fd is not None else (
                proc.stdout.fileno() if proc.stdout is not None else -1
            )
            raw_addr = _read_fd_line_with_timeout(read_fd, proc, startup_timeout) if read_fd >= 0 else ""
        finally:
            if master_fd is not None:
                try:
                    os.close(master_fd)
                except OSError:
                    pass

        if not raw_addr:
            err = ""
            if proc.poll() is not None and proc.stderr is not None:
                err = proc.stderr.read().decode("utf-8", errors="replace").strip()
            proc.terminate()
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            raise PipeWireMediaError(
                "pw-container did not output a SecurityContext socket path"
                + (f": {err}" if err else "")
            )

        # pw-container prints either an absolute socket path or a runtime-dir-relative name
        addr_token = raw_addr.split()[-1].strip()
        sock_path = Path(addr_token)
        if not sock_path.is_absolute():
            sock_path = runtime_dir / sock_path

        deadline = time.monotonic() + 1.0
        while not sock_path.exists() and time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            time.sleep(0.02)

        try:
            st = sock_path.stat()
            if not stat.S_ISSOCK(st.st_mode):
                raise PipeWireMediaError(f"pw-container path is not a Unix socket: {sock_path}")
            os.chmod(sock_path, 0o600)
        except OSError as e:
            proc.terminate()
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            raise PipeWireMediaError(f"PipeWire SecurityContext socket unavailable: {e}") from e

        from bui.core.runtime.registry import read_pid_starttime

        sandbox_dest = str(runtime_dir / "pipewire-0")
        return cls(
            socket_path=sock_path,
            sandbox_socket_path=sandbox_dest,
            process=proc,
            app_id=app_id,
            instance_id=instance_id,
            pid_starttime=read_pid_starttime(proc.pid),
        )

    def detach_handover(self) -> int | None:
        """Hand ownership of the ``pw-container`` helper PID to ``detach_holder``."""
        if self._handed_over:
            return None
        self._handed_over = True
        for pipe in (self.process.stdout, self.process.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        return self.process.pid

    def stop(self) -> None:
        """Terminate ``pw-container`` (foreground exit) so PipeWire destroys the context."""
        if self._handed_over:
            return
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        for pipe in (self.process.stdout, self.process.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        try:
            self.socket_path.unlink(missing_ok=True)
        except OSError:
            pass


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
    "validate_media_state_for_status",
    "render_wireplumber_conf",
    "render_wireplumber_lua_script",
    "seed_compartment_media_defaults",
    "set_compartment_media_permission",
    "set_global_media_permission",
    "set_media_permission",
]
