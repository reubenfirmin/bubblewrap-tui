"""UIField definitions for Network group."""

from bui.core.model.ui_field import UIField


share_net = UIField(
    bool, False, "opt-net",
    "Allow network", "Enable host network access",
    name="share_net",
    bwrap_flag="--share-net",
)

bind_resolv_conf = UIField(
    bool, False, "opt-resolv-conf",
    "DNS config", "/etc/resolv.conf for hostname resolution",
    name="bind_resolv_conf",
    # bwrap_args handled by group's custom to_args
)

bind_ssl_certs = UIField(
    bool, False, "opt-ssl-certs",
    "SSL certificates", "Trust store & OpenSSL config (RO) for HTTPS & cert generation",
    name="bind_ssl_certs",
    # bwrap_args handled by group's custom to_args
)

# --- Network filter fields (synced to FilterList/PortList/FilterModeRadio widgets) ---
# Widget IDs are string literals to avoid circular import with ui.ids

network_mode = UIField(
    str, "off", "network-mode-radio",
    "Network mode", "Off/Filter/Audit",
    name="network_mode",
)

hostname_mode = UIField(
    str, "off", "hostname-mode-radio",
    "Hostname filter mode", "Off/Whitelist/Blacklist",
    name="hostname_mode",
)

hostname_hosts = UIField(
    list, None, "hostname-list",
    "Filtered hostnames", "Hostnames to filter",
    name="hostname_hosts",
    default_factory=list,
)

ip_mode = UIField(
    str, "off", "ip-mode-radio",
    "IP filter mode", "Off/Whitelist/Blacklist",
    name="ip_mode",
)

ip_cidrs = UIField(
    list, None, "cidr-list",
    "Filtered CIDRs", "IP/CIDR ranges to filter",
    name="ip_cidrs",
    default_factory=list,
)

expose_ports = UIField(
    list, None, "expose-port-list",
    "Expose ports", "Sandbox ports accessible to host",
    name="expose_ports",
    default_factory=list,
)

host_ports = UIField(
    list, None, "host-port-list",
    "Host ports", "Host ports accessible from sandbox",
    name="host_ports",
    default_factory=list,
)
