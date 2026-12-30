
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
local clients_om = ObjectManager {
  Interest { type = "client" },
}
local nodes_om = ObjectManager {
  Interest { type = "node" },
}
local links_om = ObjectManager {
  Interest { type = "link" },
}
clients_om:activate ()
nodes_om:activate ()
links_om:activate ()

local function find_client_by_id (cid)
  if cid == nil then
    return nil
  end
  return clients_om:lookup {
    Constraint { "bound-id", "=", tonumber (cid), type = "gobject" },
  }
end

local function find_node_by_id (nid)
  if nid == nil then
    return nil
  end
  return nodes_om:lookup {
    Constraint { "bound-id", "=", tonumber (nid), type = "gobject" },
  }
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

-- Metadata (single allowlist rule): read-only default/settings only; bui-media & sm-objects stay Perm.NONE
bui_pm:add_interest_match_simple (Perm.R,
  Interest {
    type = "metadata",
    Constraint { "metadata.name", "c", "default", "settings" },
  }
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
  Interest { type = "node" }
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
  Interest { type = "port" }
)

-- 2. Attach bui_pm before default/config access hooks for all bui SecurityContext clients
SimpleEventHook {
  name = "client/bui-media-access",
  before = { "client/find-config-access", "client/find-default-access", "client/apply-access" },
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
    event:set_data ("permission-manager", bui_pm)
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
