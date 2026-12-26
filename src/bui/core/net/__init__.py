"""Network module for filtering and auditing.

This module provides network capabilities using pasta for user-mode networking:
- FILTER mode: iptables rules for traffic filtering
- AUDIT mode: pcap capture for traffic analysis

Architecture:
    pasta (spawn mode) creates a network namespace and runs bwrap inside.
    For filtering, iptables rules are applied within the namespace.
    For auditing, traffic is captured to pcap and analyzed after exit.
"""

from bui.core.net.audit import (
    AuditResult,
    parse_pcap,
    print_audit_summary,
)
from bui.core.net.iptables import (
    check_iptables,
    find_iptables,
    generate_init_script,
    generate_iptables_rules,
)
from bui.core.net.pasta_args import (
    generate_pasta_args,
)
from bui.core.net.pasta_exec import (
    execute_with_audit,
    execute_with_pasta,
)
from bui.core.net.pasta_install import (
    check_pasta,
    get_install_instructions,
    get_pasta_status,
)
from bui.core.net.utils import (
    ExposePortSpec,
    HostnameResolutionError,
    PORT_FORWARD_MARK,
    get_www_variant,
    is_ipv6,
    parse_expose_port_spec,
    resolve_hostname,
    validate_cidr,
    validate_port,
)
from bui.core.net.filtering import uses_dns_proxy
from bui.core.net.control import (
    NetControlClient,
    NetControlError,
    connect_instance_net_control,
    get_net_control_socket_path,
)
from bui.core.net.port_forwarder import (
    PortForwardClient,
    PortForwardError,
    ensure_port_forwarder,
    expose_instance_port,
    get_port_forward_socket_path,
    list_instance_forwards,
    stop_instance_forwarder,
    unexpose_instance_port,
)
from bui.core.net.dns_proxy import (
    DNS_PROXY_SCRIPT_PATH,
    build_dns_proxy_config,
    get_dns_proxy_init_commands,
    get_host_nameservers,
    has_host_dns,
    needs_dns_proxy,
)

__all__ = [
    # pasta
    "check_pasta",
    "execute_with_audit",
    "execute_with_pasta",
    "generate_pasta_args",
    "get_install_instructions",
    "get_pasta_status",
    # audit
    "AuditResult",
    "parse_pcap",
    "print_audit_summary",
    # iptables
    "check_iptables",
    "find_iptables",
    "generate_init_script",
    "generate_iptables_rules",
    # live control
    "NetControlClient",
    "NetControlError",
    "connect_instance_net_control",
    "get_net_control_socket_path",
    # live port forwarder
    "PortForwardClient",
    "PortForwardError",
    "ensure_port_forwarder",
    "expose_instance_port",
    "get_port_forward_socket_path",
    "list_instance_forwards",
    "stop_instance_forwarder",
    "unexpose_instance_port",
    # dns proxy
    "DNS_PROXY_SCRIPT_PATH",
    "build_dns_proxy_config",
    "get_dns_proxy_init_commands",
    "get_host_nameservers",
    "has_host_dns",
    "needs_dns_proxy",
    "uses_dns_proxy",
    # utils
    "ExposePortSpec",
    "HostnameResolutionError",
    "PORT_FORWARD_MARK",
    "get_www_variant",
    "is_ipv6",
    "parse_expose_port_spec",
    "resolve_hostname",
    "validate_cidr",
    "validate_port",
]
