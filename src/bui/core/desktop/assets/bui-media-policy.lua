
-- Volatile in-memory runtime state (always starts all OFF on session restart)
local policy_state = {}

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

local function is_allowed_bui_node_class (mc)
  return mc == "Stream/Output/Audio"
      or mc == "Stream/Input/Audio"
      or mc == "Stream/Input/Video"
end

local function is_audio_group_node (node)
  if node == nil then
    return false
  end
  local ag = obj_prop (node, "session.audio-group")
  return ag ~= nil and ag ~= ""
end

local function is_monitor_eavesdrop_port (port, owner_node)
  if port == nil then
    return false
  end
  if not cutils.parseBool (obj_prop (port, "port.monitor")) then
    return false
  end
  -- Virtual microphones built with support.null-audio-sink (Audio/Source/Virtual)
  -- tag their capture_* output ports with port.monitor=true; real speaker monitors
  -- live on Audio/Sink* / Audio/Duplex or carry monitor* port names.
  local omc = owner_node and (obj_prop (owner_node, "media.class") or "") or ""
  local pname = obj_prop (port, "port.name") or ""
  if omc == "Audio/Source/Virtual" and not pname:match ("^monitor") then
    return false
  end
  return true
end

local function is_stream_target_allowed (app_id, dir, mtype, tmc, capture_sink, is_monitor, target_audio_group)
  if capture_sink or is_monitor then
    return false
  end
  if target_audio_group ~= nil and target_audio_group ~= "" then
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

-- Synchronized standard-event-source ObjectManagers (replaces unsynchronized
-- local ObjectManager instances to eliminate object-visibility races, #361).
local function get_sync_om (name, source)
  if source ~= nil then
    local ok, om = pcall (function ()
      return source:call ("get-object-manager", name)
    end)
    if ok and om ~= nil then
      return om
    end
  end
  local ok, om = pcall (cutils.get_object_manager, name)
  if ok and om ~= nil then
    return om
  end
  return nil
end

local function find_client_by_id (cid, source)
  if cid == nil then
    return nil
  end
  local clients_om = get_sync_om ("client", source)
  if clients_om == nil then
    return nil
  end
  return clients_om:lookup {
    Constraint { "bound-id", "=", tonumber (cid), type = "gobject" },
  }
end

local function find_node_by_id (nid, source)
  if nid == nil then
    return nil
  end
  local nodes_om = get_sync_om ("node", source)
  if nodes_om == nil then
    return nil
  end
  return nodes_om:lookup {
    Constraint { "bound-id", "=", tonumber (nid), type = "gobject" },
  }
end

local function find_port_by_id (pid, source)
  if pid == nil then
    return nil
  end
  local ports_om = get_sync_om ("port", source)
  if ports_om == nil then
    return nil
  end
  return ports_om:lookup {
    Constraint { "bound-id", "=", tonumber (pid), type = "gobject" },
  }
end

local function has_any_bui_client (source)
  local clients_om = get_sync_om ("client", source)
  if clients_om == nil then
    return true
  end
  for client in clients_om:iterate () do
    if is_bui_client (client) then
      return true
    end
  end
  return false
end

local function is_raw_link_allowed (out_node, in_node, out_port, in_port, source, opts)
  local require_ports = (opts == nil or opts.require_ports ~= false)

  if out_node == nil and out_port ~= nil then
    out_node = find_node_by_id (obj_prop (out_port, "node.id"), source)
  end
  if in_node == nil and in_port ~= nil then
    in_node = find_node_by_id (obj_prop (in_port, "node.id"), source)
  end

  local out_cid = out_node and obj_prop (out_node, "client.id") or nil
  local in_cid = in_node and obj_prop (in_node, "client.id") or nil
  local out_client = find_client_by_id (out_cid, source)
  local in_client = find_client_by_id (in_cid, source)
  local out_is_bui = is_bui_client (out_client)
  local in_is_bui = is_bui_client (in_client)
  local out_app = client_app_id (out_client)
  local in_app = client_app_id (in_client)

  local out_client_missing = (out_cid ~= nil and out_client == nil)
  local in_client_missing = (in_cid ~= nil and in_client == nil)

  -- Ignore links unrelated to bui clients ONLY when both endpoints resolve cleanly;
  -- fail closed on unresolved nodes/clients whenever any bui client exists (#361).
  if not out_is_bui and not in_is_bui then
    if out_node == nil or in_node == nil or out_client_missing or in_client_missing then
      return not has_any_bui_client (source)
    end
    return true
  end

  -- Fail closed whenever node, client, or (for raw links) port metadata is nil (#361).
  if out_node == nil or in_node == nil then
    return false
  end
  if out_client_missing or in_client_missing then
    return false
  end
  if require_ports and (out_port == nil or in_port == nil) then
    return false
  end

  -- Never allow intra- or cross-compartment links between two bui clients
  if out_is_bui and in_is_bui then
    return false
  end

  -- Never allow links involving audio-group loopbacks or monitor ports (#309)
  if is_audio_group_node (out_node) or is_audio_group_node (in_node) then
    return false
  end
  if out_port ~= nil and is_monitor_eavesdrop_port (out_port, out_node) then
    return false
  end
  if in_port ~= nil and is_monitor_eavesdrop_port (in_port, in_node) then
    return false
  end

  if out_is_bui then
    -- bui client is outputting (playback) -> must be a Stream/Output/Audio to an allowed host sink
    if out_app == nil then
      return false
    end
    local omc = obj_prop (out_node, "media.class") or ""
    local imc = obj_prop (in_node, "media.class") or ""
    local is_audio = (omc == "Stream/Output/Audio")
    return is_audio
        and not cutils.parseBool (obj_prop (out_node, "stream.monitor"))
        and is_allowed (out_app, "speaker")
        and (is_speaker_class (imc) or imc == "Audio/Duplex")
  else
    -- bui client is receiving (capture) -> must be a Stream/Input/* from an allowed host source
    if in_app == nil then
      return false
    end
    local imc = obj_prop (in_node, "media.class") or ""
    local omc = obj_prop (out_node, "media.class") or ""
    if cutils.parseBool (obj_prop (in_node, "stream.capture.sink"))
        or cutils.parseBool (obj_prop (in_node, "stream.monitor")) then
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

local function has_role_based_policy_prop (tbl)
  if tbl == nil then
    return nil
  end
  for k, v in pairs (tbl) do
    if type (k) == "string"
        and k:match ("^policy%.role%-based%.")
        and v ~= nil and v ~= "" then
      return k
    end
  end
  return nil
end

local function has_disallowed_bui_node_prop (node)
  if node == nil then
    return false, nil
  end
  if is_audio_group_node (node) then
    return true, "session.audio-group"
  end
  if cutils.parseBool (obj_prop (node, "node.exclusive")) then
    return true, "node.exclusive"
  end
  if cutils.parseBool (obj_prop (node, "item.node.encoded-only")) then
    return true, "item.node.encoded-only"
  end
  if cutils.parseBool (obj_prop (node, "filter.smart")) then
    return true, "filter.smart"
  end
  local lg = obj_prop (node, "node.link-group")
  if lg ~= nil and lg ~= "" then
    return true, "node.link-group"
  end
  local role_key = has_role_based_policy_prop (node.properties)
      or has_role_based_policy_prop (node["global-properties"])
  if role_key ~= nil then
    return true, role_key
  end
  return false, nil
end

local function enforce_bui_node_class (node, source)
  local cid = obj_prop (node, "client.id")
  local client = find_client_by_id (cid, source)
  if not is_bui_client (client) then
    return false
  end
  local mc = obj_prop (node, "media.class") or ""
  local bad_prop, bad_key = has_disallowed_bui_node_prop (node)
  if not is_allowed_bui_node_class (mc) or bad_prop then
    log:warning (node, "Destroying disallowed node created by bui client: class="
        .. tostring (mc) .. " prop=" .. tostring (bad_key))
    node:request_destroy ()
    return true
  end
  return false
end

local watched_bui_nodes = {}

local function watch_and_enforce_bui_node (node, source)
  local cid = obj_prop (node, "client.id")
  local client = find_client_by_id (cid, source)
  if not is_bui_client (client) then
    return false
  end
  if enforce_bui_node_class (node, source) then
    return true
  end
  local nid = node["bound-id"]
  if nid ~= nil and not watched_bui_nodes[nid] then
    watched_bui_nodes[nid] = true
    node:connect ("notify::properties", function (n)
      enforce_bui_node_class (n)
    end)
  end
  return false
end

local function sever_disallowed_links (source)
  local links_om = get_sync_om ("link", source)
  if links_om ~= nil then
    for link in links_om:iterate () do
      local lp = link.properties
      local out_node = find_node_by_id (lp["link.output.node"], source)
      local in_node = find_node_by_id (lp["link.input.node"], source)
      local out_port = find_port_by_id (lp["link.output.port"], source)
      local in_port = find_port_by_id (lp["link.input.port"], source)
      if not is_raw_link_allowed (out_node, in_node, out_port, in_port, source, { require_ports = true }) then
        log:info (link, "Severing disallowed bui media link")
        link:request_destroy ()
      end
    end
  end

  local si_om = get_sync_om ("session-item", source)
  if si_om ~= nil then
    for silink in si_om:iterate { type = "SiLink" } do
      local lp = silink.properties
      local out_si = si_om:lookup {
        type = "SiLinkable",
        Constraint { "id", "=", lp:get_int ("out.item.id"), type = "gobject" },
      }
      local in_si = si_om:lookup {
        type = "SiLinkable",
        Constraint { "id", "=", lp:get_int ("in.item.id"), type = "gobject" },
      }
      local out_node = out_si and out_si:get_associated_proxy ("node") or nil
      local in_node = in_si and in_si:get_associated_proxy ("node") or nil
      local disallowed = false
      if out_si == nil or in_si == nil or out_node == nil or in_node == nil then
        -- Fail closed on incomplete SiLink endpoints whenever a bui client is involved/present (#361)
        local out_c = out_node and find_client_by_id (obj_prop (out_node, "client.id"), source) or nil
        local in_c = in_node and find_client_by_id (obj_prop (in_node, "client.id"), source) or nil
        if is_bui_client (out_c) or is_bui_client (in_c) or has_any_bui_client (source) then
          disallowed = true
        end
      else
        disallowed = not is_raw_link_allowed (
          out_node, in_node, nil, nil, source, { require_ports = false }
        )
      end
      if disallowed then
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

local function enforce_existing_bui_nodes (source)
  local nodes_om = get_sync_om ("node", source)
  if nodes_om == nil then
    return
  end
  for node in nodes_om:iterate () do
    watch_and_enforce_bui_node (node, source)
  end
end

-- Synchronized SimpleEventHook on node-added BEFORE node/create-item:
-- immediately destroys disallowed bui nodes and halts processing so no SessionItem
-- or auto-link is ever created for pipelined disallowed nodes (#361).
SimpleEventHook {
  name = "node/bui-enforce-node-class",
  before = {
    "node/create-item",
    "node/suspend-node",
    "node/suspend-node-fast-start",
  },
  interests = {
    EventInterest {
      Constraint { "event.type", "=", "node-added" },
    },
  },
  execute = function (event)
    local node = event:get_subject ()
    local source = event:get_source ()
    if watch_and_enforce_bui_node (node, source) then
      event:stop_processing ()
    end
  end,
}:register ()

SimpleEventHook {
  name = "node/bui-cleanup-watched-node",
  interests = {
    EventInterest {
      Constraint { "event.type", "=", "node-removed" },
    },
  },
  execute = function (event)
    local node = event:get_subject ()
    local nid = node["bound-id"]
    if nid ~= nil then
      watched_bui_nodes[nid] = nil
    end
  end,
}:register ()

-- Synchronized SimpleEventHook on link-added: fails closed on any disallowed or
-- incomplete link involving a bui client (#361).
SimpleEventHook {
  name = "link/bui-enforce-link",
  interests = {
    EventInterest {
      Constraint { "event.type", "=", "link-added" },
    },
  },
  execute = function (event)
    local link = event:get_subject ()
    local source = event:get_source ()
    local lp = link.properties
    local out_node = find_node_by_id (lp["link.output.node"], source)
    local in_node = find_node_by_id (lp["link.input.node"], source)
    local out_port = find_port_by_id (lp["link.output.port"], source)
    local in_port = find_port_by_id (lp["link.input.port"], source)
    if not is_raw_link_allowed (out_node, in_node, out_port, in_port, source, { require_ports = true }) then
      log:info (link, "Severing disallowed bui media link on link-added")
      link:request_destroy ()
      event:stop_processing ()
    end
  end,
}:register ()

-- Synchronized SimpleEventHook on client-added: enforces nodes/links if any objects
-- raced client visibility (#361).
SimpleEventHook {
  name = "client/bui-enforce-client-added",
  after = "client/select-access-trigger",
  interests = {
    EventInterest {
      Constraint { "event.type", "=", "client-added" },
    },
  },
  execute = function (event)
    local client = event:get_subject ()
    local source = event:get_source ()
    if is_bui_client (client) then
      enforce_existing_bui_nodes (source)
      sever_disallowed_links (source)
    end
  end,
}:register ()

-- 1. Strict ALLOWLIST PermissionManager: default Perm.NONE on everything;
--    explicitly allow only Core, client-node factory (no adapter/link-factory),
--    own client/nodes, read-only default/settings metadata, and toggled media classes/ports.
bui_pm = PermissionManager ()
bui_pm:set_default_permissions (Perm.NONE)
bui_pm:set_core_permissions (Perm.RX)

-- Factories: allow ONLY client-node, and ONLY when at least one media class is allowed (#309)
bui_pm:add_interest_match (
  function (_, client, _)
    local app_id = client_app_id (client)
    if is_allowed (app_id, "speaker")
        or is_allowed (app_id, "mic")
        or is_allowed (app_id, "camera") then
      return Perm.RX
    end
    return Perm.NONE
  end,
  Interest {
    type = "factory",
    Constraint { "factory.name", "=", "client-node" },
  }
)

-- Clients: allow ONLY the client's own object (hides host & all other compartments)
bui_pm:add_interest_match (
  function (_, client, object)
    if client["bound-id"] == object["bound-id"] then
      return Perm.ALL
    end
    return Perm.NONE
  end,
  Interest { type = "client" }
)

-- Metadata (single allowlist rule): read-only default/settings ONLY when at least one
-- media class is allowed (muted clients get Perm.NONE, #379); bui-media & sm-objects stay Perm.NONE
bui_pm:add_interest_match (
  function (_, client, _)
    local app_id = client_app_id (client)
    if is_allowed (app_id, "speaker")
        or is_allowed (app_id, "mic")
        or is_allowed (app_id, "camera") then
      return Perm.R
    end
    return Perm.NONE
  end,
  Interest {
    type = "metadata",
    Constraint { "metadata.name", "c", "default", "settings" },
  }
)

-- Nodes (single non-overlapping callback): own nodes + explicitly toggled host media classes only;
-- unconditionally deny WirePlumber audio-group loopback nodes and fail closed on unknown owner clients (#309, #361).
bui_pm:add_interest_match (
  function (_, client, object)
    if is_audio_group_node (object) then
      return Perm.NONE
    end
    local cid = tostring (client["bound-id"])
    local oid = obj_prop (object, "client.id")
    if cid == oid then
      return Perm.ALL
    end
    if oid ~= nil then
      local owner_client = find_client_by_id (oid)
      if owner_client == nil or is_bui_client (owner_client) then
        return Perm.NONE
      end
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
  Interest { type = "node" }
)

-- Ports (single non-overlapping callback): unconditionally deny .monitor ports, audio-group nodes,
-- and unresolved owner nodes/clients; allow only ports of own nodes or allowed direction on toggled host media nodes (#361).
bui_pm:add_interest_match (
  function (_, client, object)
    if cutils.parseBool (obj_prop (object, "port.monitor")) then
      return Perm.NONE
    end
    local owner = find_node_by_id (obj_prop (object, "node.id"))
    if not owner or is_audio_group_node (owner) then
      return Perm.NONE
    end
    local cid = tostring (client["bound-id"])
    local oid = obj_prop (owner, "client.id")
    if oid == cid then
      return Perm.ALL
    end
    if oid ~= nil then
      local owner_client = find_client_by_id (oid)
      if owner_client == nil or is_bui_client (owner_client) then
        return Perm.NONE
      end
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
  Interest { type = "port" }
)

-- 2. Attach bui_pm AFTER all built-in/config access finders and BEFORE client/apply-access,
--    explicitly clearing default-permissions so access.rules cannot override bui_pm (#309).
SimpleEventHook {
  name = "client/bui-media-access",
  after = {
    "client/find-config-access",
    "client/find-flatpak-access",
    "client/find-snap-access",
    "client/find-portal-access",
    "client/find-default-access",
  },
  before = "client/apply-access",
  interests = {
    EventInterest {
      Constraint { "event.type", "=", "select-access" },
    },
  },
  execute = function (event)
    local client = event:get_subject ()
    if client:get_property ("pipewire.sec.engine") ~= "bui" then
      return
    end
    event:set_data ("effective-access", "bui-restricted")
    event:set_data ("default-permissions", nil)
    event:set_data ("permission-manager", bui_pm)
  end,
}:register ()

-- 2a. Block WirePlumber's audio-group loopback creation and stream-state restore/store
--     for bui-owned nodes so sandboxed argv/application.name cannot spawn host monitor
--     loopbacks or poison ~/.local/state/wireplumber/stream-properties (#309).
SimpleEventHook {
  name = "node/bui-block-audio-group-and-state",
  after = {
    "node/create-item",
    "node/suspend-node",
    "node/suspend-node-fast-start",
  },
  before = {
    "lib/audio-group-utils/create-audio-group-loopback",
    "node/restore-stream",
  },
  interests = {
    EventInterest {
      Constraint { "event.type", "=", "node-added" },
    },
  },
  execute = function (event)
    local node = event:get_subject ()
    local source = event:get_source ()
    local src_clients_om = source:call ("get-object-manager", "client")
    local cid = obj_prop (node, "client.id")
    local client = (cid and src_clients_om and src_clients_om:lookup {
      Constraint { "bound-id", "=", tonumber (cid), type = "gobject" },
    }) or find_client_by_id (cid)
    if is_bui_client (client) then
      event:stop_processing ()
    end
  end,
}:register ()

SimpleEventHook {
  name = "node/bui-block-store-stream-props",
  before = "node/store-stream-props",
  interests = {
    EventInterest {
      Constraint { "event.type", "=", "node-params-changed" },
      Constraint { "event.subject.param-id", "=", "Props" },
    },
  },
  execute = function (event)
    local node = event:get_subject ()
    local source = event:get_source ()
    local src_clients_om = source:call ("get-object-manager", "client")
    local cid = obj_prop (node, "client.id")
    local client = (cid and src_clients_om and src_clients_om:lookup {
      Constraint { "bound-id", "=", tonumber (cid), type = "gobject" },
    }) or find_client_by_id (cid)
    if is_bui_client (client) then
      event:stop_processing ()
    end
  end,
}:register ()

SimpleEventHook {
  name = "node/bui-block-store-stream-target",
  after = "linking/rescan-trigger-on-target-metadata-changed",
  before = "node/store-stream-target-metadata-changed",
  interests = {
    EventInterest {
      Constraint { "event.type", "=", "metadata-changed" },
      Constraint { "metadata.name", "=", "default" },
      Constraint { "event.subject.key", "c", "target.object", "target.node" },
    },
  },
  execute = function (event)
    local source = event:get_source ()
    local src_nodes_om = source:call ("get-object-manager", "node")
    local src_clients_om = source:call ("get-object-manager", "client")
    local props = event:get_properties ()
    local subject_id = props["event.subject.id"]
    local node = (subject_id and src_nodes_om and src_nodes_om:lookup {
      Constraint { "bound-id", "=", subject_id, type = "gobject" },
    }) or find_node_by_id (subject_id)
    if not node then
      return
    end
    local cid = obj_prop (node, "client.id")
    local client = (cid and src_clients_om and src_clients_om:lookup {
      Constraint { "bound-id", "=", tonumber (cid), type = "gobject" },
    }) or find_client_by_id (cid)
    if is_bui_client (client) then
      event:stop_processing ()
    end
  end,
}:register ()

-- 2b. Default-node guard: exclude all nodes owned by bui clients so sandboxed
--     client-node sinks/sources can never hijack default.audio.sink / default.audio.source (#209).
SimpleEventHook {
  name = "default-nodes/bui-exclude-sandbox-nodes",
  before = {
    "default-nodes/find-selected-default-node",
    "default-nodes/find-stored-default-node",
    "default-nodes/find-best-default-node",
  },
  interests = {
    EventInterest {
      Constraint { "event.type", "=", "select-default-node" },
    },
  },
  execute = function (event)
    local available_nodes = event:get_data ("available-nodes")
    local parsed = available_nodes and available_nodes:parse ()
    if not parsed then
      return
    end
    local source = event:get_source ()
    local src_clients_om = source:call ("get-object-manager", "client")
    local filtered = {}
    local removed = false
    for _, node_props in ipairs (parsed) do
      local cid = node_props["client.id"]
      local client = (cid and src_clients_om and src_clients_om:lookup {
        Constraint { "bound-id", "=", tonumber (cid), type = "gobject" },
      }) or find_client_by_id (cid)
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
}:register ()

-- 3. Linking guard: enforce policy on WirePlumber auto-linking (both initiator AND
--    target clients), block sink-monitor capture even if stream.capture.sink=true,
--    and immediately sever active links when toggled OFF (#209).
SimpleEventHook {
  name = "linking/bui-media-guard",
  before = "linking/prepare-link",
  after = {
    "linking/find-defined-target",
    "linking/find-audio-group-target",
    "linking/find-filter-target",
    "linking/get-filter-from-target",
    "linking/find-media-role-target",
    "linking/find-media-role-sink-target",
    "linking/find-default-target",
    "linking/find-best-target",
  },
  interests = {
    EventInterest {
      Constraint { "event.type", "=", "select-target" },
    },
  },
  execute = function (event)
    local source, _, si, si_props, si_flags, target =
        lutils:unwrap_select_target_event (event)
    local src_clients_om = source:call ("get-object-manager", "client")
    local function lookup_client (cid)
      if not cid then
        return nil
      end
      return (src_clients_om and src_clients_om:lookup {
        Constraint { "bound-id", "=", tonumber (cid), type = "gobject" },
      }) or find_client_by_id (cid)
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
    if not target_is_bui and si_is_bui and target ~= nil and target_node ~= nil then
      local target_cid = obj_prop (target_node, "client.id")
      if target_cid == nil or target_client ~= nil then
        local app_id = client_app_id (si_client)
        local target_ag = (target_node and obj_prop (target_node, "session.audio-group"))
            or target.properties["session.audio-group"]
        allowed = is_stream_target_allowed (
          app_id,
          si_props["item.node.direction"],
          si_props["media.type"],
          target.properties["media.class"] or "",
          cutils.parseBool (si_props["stream.capture.sink"]),
          cutils.parseBool (si_props["stream.monitor"]),
          target_ag
        )
      end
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
}:register ()

-- 4. Trigger linking rescan whenever bui-media metadata changes
SimpleEventHook {
  name = "linking/bui-media-rescan",
  interests = {
    EventInterest {
      Constraint { "event.type", "=", "metadata-changed" },
      Constraint { "metadata.name", "=", METADATA_NAME },
    },
  },
  execute = function (event)
    sever_disallowed_links ()
    local source = event:get_source ()
    source:call ("schedule-rescan", "linking")
  end,
}:register ()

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
      policy_state = {}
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

local function attach_existing_bui_clients (source)
  if not pm_ready then
    return
  end
  local clients_om = get_sync_om ("client", source)
  if clients_om == nil then
    return
  end
  for client in clients_om:iterate () do
    if is_bui_client (client) then
      client:update_properties {
        ["pipewire.access.effective"] = "bui-restricted",
      }
      client:attach_permission_manager (bui_pm)
    end
  end
end

local sync_om_signals_attached = {
  client = false,
  node = false,
  port = false,
  link = false,
}

local function attach_sync_om_signals (source)
  local clients_om = get_sync_om ("client", source)
  if clients_om ~= nil and not sync_om_signals_attached.client then
    sync_om_signals_attached.client = true
    clients_om:connect ("object-added", function (_, client)
      if is_bui_client (client) then
        if pm_ready then
          client:update_properties {
            ["pipewire.access.effective"] = "bui-restricted",
          }
          client:attach_permission_manager (bui_pm)
        end
        enforce_existing_bui_nodes (source)
        sever_disallowed_links (source)
      end
    end)
    clients_om:connect ("installed", function ()
      attach_existing_bui_clients (source)
      enforce_existing_bui_nodes (source)
      sever_disallowed_links (source)
    end)
  end

  local ports_om = get_sync_om ("port", source)
  if ports_om ~= nil and not sync_om_signals_attached.port then
    sync_om_signals_attached.port = true
    ports_om:connect ("object-added", function ()
      if pm_ready then
        bui_pm:update_permissions ()
      end
      sever_disallowed_links (source)
    end)
    ports_om:connect ("installed", function ()
      if pm_ready then
        bui_pm:update_permissions ()
      end
      sever_disallowed_links (source)
    end)
  end

  local nodes_om = get_sync_om ("node", source)
  if nodes_om ~= nil and not sync_om_signals_attached.node then
    sync_om_signals_attached.node = true
    nodes_om:connect ("installed", function ()
      enforce_existing_bui_nodes (source)
      sever_disallowed_links (source)
    end)
  end

  local links_om = get_sync_om ("link", source)
  if links_om ~= nil and not sync_om_signals_attached.link then
    sync_om_signals_attached.link = true
    links_om:connect ("installed", function ()
      sever_disallowed_links (source)
    end)
  end
end

-- Attach synchronized OM signals as soon as standard-event-source starts emitting events (#361)
SimpleEventHook {
  name = "client/bui-attach-sync-om-signals",
  before = "client/bui-enforce-client-added",
  interests = {
    EventInterest {
      Constraint { "event.type", "c", "client-added", "node-added", "link-added" },
    },
  },
  execute = function (event)
    attach_sync_om_signals (event:get_source ())
  end,
}:register ()

bui_pm:activate (Features.ALL, function (_, e)
  if e then
    policy_failed = true
    pm_ready = false
    log:warning ("failed to activate bui media permission manager: " .. tostring (e))
    publish_readiness ()
    return
  end
  pm_ready = true
  attach_sync_om_signals ()
  attach_existing_bui_clients ()
  enforce_existing_bui_nodes ()
  sever_disallowed_links ()
  publish_readiness ()
end)
