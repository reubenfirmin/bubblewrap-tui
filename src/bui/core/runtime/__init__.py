"""Runtime tracking, systemd user scopes, and cgroup v2 process registry (lazy PEP 562 barrel, #270)."""

from __future__ import annotations

import importlib
from typing import Any

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    # cleanup
    "clean_temp_files": ("bui.core.runtime.cleanup", "clean_temp_files"),
    # inspector
    "InstanceSnapshot": ("bui.core.runtime.inspector", "InstanceSnapshot"),
    "ProcessInfo": ("bui.core.runtime.inspector", "ProcessInfo"),
    "build_process_tree": ("bui.core.runtime.inspector", "build_process_tree"),
    "get_instance_pids": ("bui.core.runtime.inspector", "get_instance_pids"),
    "inspect_all_running": ("bui.core.runtime.inspector", "inspect_all_running"),
    "inspect_instance": ("bui.core.runtime.inspector", "inspect_instance"),
    "parse_proc_net_dev": ("bui.core.runtime.inspector", "parse_proc_net_dev"),
    "read_instance_net_bytes": ("bui.core.runtime.inspector", "read_instance_net_bytes"),
    "read_process_info": ("bui.core.runtime.inspector", "read_process_info"),
    # lifecycle
    "RuntimeControlError": ("bui.core.runtime.lifecycle", "RuntimeControlError"),
    "kill_instance": ("bui.core.runtime.lifecycle", "kill_instance"),
    "kill_pid_in_instance": ("bui.core.runtime.lifecycle", "kill_pid_in_instance"),
    "pause_instance": ("bui.core.runtime.lifecycle", "pause_instance"),
    "resume_instance": ("bui.core.runtime.lifecycle", "resume_instance"),
    # metrics
    "CpuRateTracker": ("bui.core.runtime.metrics", "CpuRateTracker"),
    "NetRateTracker": ("bui.core.runtime.metrics", "NetRateTracker"),
    "format_byte_rate": ("bui.core.runtime.metrics", "format_byte_rate"),
    "format_bytes": ("bui.core.runtime.metrics", "format_bytes"),
    "format_cpu_percent": ("bui.core.runtime.metrics", "format_cpu_percent"),
    "format_cpu_usec": ("bui.core.runtime.metrics", "format_cpu_usec"),
    "render_process_tree": ("bui.core.runtime.metrics", "render_process_tree"),
    # ports
    "ListeningPort": ("bui.core.runtime.ports", "ListeningPort"),
    "decode_proc_net_address": ("bui.core.runtime.ports", "decode_proc_net_address"),
    "inspect_compartment_ports": ("bui.core.runtime.ports", "inspect_compartment_ports"),
    "inspect_instance_ports": ("bui.core.runtime.ports", "inspect_instance_ports"),
    "parse_proc_net_file": ("bui.core.runtime.ports", "parse_proc_net_file"),
    # registry
    "RegistryStateError": ("bui.core.runtime.registry", "RegistryStateError"),
    "RunningInstance": ("bui.core.runtime.registry", "RunningInstance"),
    "RuntimeRegistrationError": ("bui.core.runtime.registry", "RuntimeRegistrationError"),
    "get_running_dir": ("bui.core.runtime.registry", "get_running_dir"),
    "get_running_instances_for": ("bui.core.runtime.registry", "get_running_instances_for"),
    "get_running_instances_for_compartment": ("bui.core.runtime.registry", "get_running_instances_for_compartment"),
    "is_instance_alive": ("bui.core.runtime.registry", "is_instance_alive"),
    "list_running_instances": ("bui.core.runtime.registry", "list_running_instances"),
    "register_running_instance": ("bui.core.runtime.registry", "register_running_instance"),
    "unregister_running_instance": ("bui.core.runtime.registry", "unregister_running_instance"),
    "update_running_instance": ("bui.core.runtime.registry", "update_running_instance"),
    # scope
    "find_scope_cgroup_path": ("bui.core.runtime.scope", "find_scope_cgroup_path"),
    "find_systemd_run": ("bui.core.runtime.scope", "find_systemd_run"),
    "has_systemd_user_session": ("bui.core.runtime.scope", "has_systemd_user_session"),
    "make_scope_unit_name": ("bui.core.runtime.scope", "make_scope_unit_name"),
    "parse_bwrap_info": ("bui.core.runtime.scope", "parse_bwrap_info"),
    "prepare_info_fd": ("bui.core.runtime.scope", "prepare_info_fd"),
    "read_info_fd": ("bui.core.runtime.scope", "read_info_fd"),
    "wrap_with_systemd_scope": ("bui.core.runtime.scope", "wrap_with_systemd_scope"),
}

__all__ = sorted(_LAZY_EXPORTS)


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
