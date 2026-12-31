"""Network module for filtering and auditing (lazy PEP 562 barrel, #270)."""

from __future__ import annotations

import importlib
from typing import Any

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    # pasta
    "check_pasta": ("bui.core.net.pasta_install", "check_pasta"),
    "execute_with_audit": ("bui.core.net.pasta_exec", "execute_with_audit"),
    "execute_with_pasta": ("bui.core.net.pasta_exec", "execute_with_pasta"),
    "generate_pasta_args": ("bui.core.net.pasta_args", "generate_pasta_args"),
    "get_install_instructions": ("bui.core.net.pasta_install", "get_install_instructions"),
    "get_pasta_status": ("bui.core.net.pasta_install", "get_pasta_status"),
    # audit
    "AuditResult": ("bui.core.net.audit", "AuditResult"),
    "parse_pcap": ("bui.core.net.audit", "parse_pcap"),
    "print_audit_summary": ("bui.core.net.audit", "print_audit_summary"),
    # iptables
    "check_iptables": ("bui.core.net.iptables", "check_iptables"),
    "find_iptables": ("bui.core.net.iptables", "find_iptables"),
    "generate_init_script": ("bui.core.net.iptables", "generate_init_script"),
    "generate_iptables_arg_lists": ("bui.core.net.iptables", "generate_iptables_arg_lists"),
    "generate_iptables_rules": ("bui.core.net.iptables", "generate_iptables_rules"),
    # bootstrap & launch plans
    "PASTA_BOOTSTRAP_SCRIPT": ("bui.core.net.filtering", "PASTA_BOOTSTRAP_SCRIPT"),
    "build_pasta_bootstrap_cmd": ("bui.core.net.filtering", "build_pasta_bootstrap_cmd"),
    "create_launch_plan": ("bui.core.net.filtering", "create_launch_plan"),
    # live control
    "NetControlClient": ("bui.core.net.control", "NetControlClient"),
    "NetControlError": ("bui.core.net.control", "NetControlError"),
    "connect_instance_net_control": ("bui.core.net.control", "connect_instance_net_control"),
    "get_net_control_socket_path": ("bui.core.net.control", "get_net_control_socket_path"),
    # live port forwarder
    "PortForwardClient": ("bui.core.net.port_forward_client", "PortForwardClient"),
    "PortForwardError": ("bui.core.net.port_forward_client", "PortForwardError"),
    "PortForwardResult": ("bui.core.net.port_forward_client", "PortForwardResult"),
    "ensure_port_forwarder": ("bui.core.net.port_forward_client", "ensure_port_forwarder"),
    "expose_instance_port": ("bui.core.net.port_forward_client", "expose_instance_port"),
    "get_port_forward_socket_path": ("bui.core.net.port_forward_client", "get_port_forward_socket_path"),
    "list_instance_forwards": ("bui.core.net.port_forward_client", "list_instance_forwards"),
    "stop_instance_forwarder": ("bui.core.net.port_forward_client", "stop_instance_forwarder"),
    "unexpose_instance_port": ("bui.core.net.port_forward_client", "unexpose_instance_port"),
    "unexpose_instance_port_result": ("bui.core.net.port_forward_client", "unexpose_instance_port_result"),
    "AmbiguousPortSelectionError": ("bui.core.net.port_selection", "AmbiguousPortSelectionError"),
    "select_and_unpersist_saved_port": ("bui.core.net.port_selection", "select_and_unpersist_saved_port"),
    "select_specs_for_port": ("bui.core.net.port_selection", "select_specs_for_port"),
    "specs_from_removed_forwards": ("bui.core.net.port_selection", "specs_from_removed_forwards"),
    "unpersist_expose_specs": ("bui.core.net.port_selection", "unpersist_expose_specs"),
    # dns proxy
    "DNS_PROXY_SCRIPT_PATH": ("bui.core.net.dns_proxy", "DNS_PROXY_SCRIPT_PATH"),
    "build_dns_proxy_config": ("bui.core.net.dns_proxy", "build_dns_proxy_config"),
    "get_dns_proxy_init_commands": ("bui.core.net.dns_proxy", "get_dns_proxy_init_commands"),
    "get_host_nameservers": ("bui.core.net.dns_proxy", "get_host_nameservers"),
    "has_host_dns": ("bui.core.net.dns_proxy", "has_host_dns"),
    "needs_dns_proxy": ("bui.core.net.dns_proxy", "needs_dns_proxy"),
    "uses_dns_proxy": ("bui.core.net.filtering", "uses_dns_proxy"),
    # utils
    "ExposePortSpec": ("bui.core.net.utils", "ExposePortSpec"),
    "HostnameResolutionError": ("bui.core.net.utils", "HostnameResolutionError"),
    "PORT_FORWARD_MARK": ("bui.core.net.utils", "PORT_FORWARD_MARK"),
    "get_www_variant": ("bui.core.net.utils", "get_www_variant"),
    "is_ipv6": ("bui.core.net.utils", "is_ipv6"),
    "parse_expose_port_spec": ("bui.core.net.utils", "parse_expose_port_spec"),
    "resolve_hostname": ("bui.core.net.utils", "resolve_hostname"),
    "validate_cidr": ("bui.core.net.utils", "validate_cidr"),
    "validate_port": ("bui.core.net.utils", "validate_port"),
}

__all__ = list(_LAZY_EXPORTS)


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is not None:
        mod_name, attr_name = target
        val = getattr(importlib.import_module(mod_name), attr_name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
