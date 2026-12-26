"""Custom to_args and to_summary functions for ConfigGroups.

These functions handle complex serialization logic that depends on multiple
fields or requires special processing beyond simple flag mapping.
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from bui.core.model.config_group import ConfigGroup
    from bui.core.model.network_filter import NetworkFilter


# =============================================================================
# Virtual Filesystems Serializers
# =============================================================================

def vfs_to_args(group: ConfigGroup) -> list[str]:
    """Custom to_args for virtual filesystems (handles /tmp + size)."""
    args = []

    # /dev mode
    dev_mode_val = group.get("dev_mode")
    if dev_mode_val == "minimal":
        args.extend(["--dev", "/dev"])
    elif dev_mode_val == "full":
        args.extend(["--bind", "/dev", "/dev"])

    # /proc
    if group.get("mount_proc"):
        args.extend(["--proc", "/proc"])

    # /tmp with optional size
    if group.get("mount_tmp"):
        size = group.get("tmpfs_size")
        if size:
            args.extend(["--size", size, "--tmpfs", "/tmp"])
        else:
            args.extend(["--tmpfs", "/tmp"])

    # Isolated /dev/shm (shared memory for browsers/Electron)
    if group.get("mount_shm"):
        args.extend(["--tmpfs", "/dev/shm"])

    return args


def vfs_to_summary(group: ConfigGroup) -> str | None:
    """Custom summary for virtual filesystems."""
    lines = []
    dev_mode_val = group.get("dev_mode")
    if dev_mode_val == "minimal":
        lines.append("/dev: Basic device nodes (null, zero, random, tty) — no real hardware access")
    elif dev_mode_val == "full":
        lines.append("/dev: Full host device access including GPU, USB, and other hardware")

    if group.get("mount_proc"):
        lines.append("/proc: New process filesystem — with PID isolation, only sandbox processes visible")

    if group.get("mount_tmp"):
        size = group.get("tmpfs_size")
        if size:
            lines.append(f"/tmp: Temporary filesystem ({size} max) — files discarded on exit")
        else:
            lines.append("/tmp: Temporary filesystem — files discarded on exit")

    if group.get("mount_shm"):
        lines.append("/dev/shm: Private shared memory — isolated from host IPC")

    return "\n".join(lines) if lines else None


# =============================================================================
# Network Serializers
# =============================================================================

def network_to_args(group: ConfigGroup, network_filter: "NetworkFilter | None" = None) -> list[str]:
    """Custom to_args for network (handles DNS/SSL path detection and filtering).

    Args:
        group: The network ConfigGroup
        network_filter: Optional NetworkFilter config for pasta filtering
    """
    from bui.core.detection import find_dns_paths, find_ssl_cert_paths
    from bui.core.net import uses_dns_proxy

    args = []

    # Check if network filtering is active (uses pasta)
    filtering_active = network_filter and network_filter.requires_pasta()

    if filtering_active:
        # Network filtering requires isolated network namespace (pasta provides filtered network)
        args.append("--unshare-net")
    elif group.get("share_net"):
        # Full network access
        args.append("--share-net")
    else:
        # Bubblewrap shares the host network unless isolation is explicit.
        args.append("--unshare-net")

    # Filtered DNS uses a generated resolv.conf. Retain nsswitch.conf, but do
    # not mount the host stub file or its systemd directory over our resolver.
    dns_proxy_active = network_filter and uses_dns_proxy(network_filter)
    generated_resolver = dns_proxy_active or (filtering_active and network_filter.is_filter_mode())
    if group.get("bind_resolv_conf"):
        for dns_path in find_dns_paths():
            if generated_resolver and dns_path != "/etc/nsswitch.conf":
                continue
            args.extend(["--ro-bind", dns_path, dns_path])

    # SSL bindings are always needed for both full access and filtered network
    if group.get("bind_ssl_certs"):
        for cert_path in find_ssl_cert_paths():
            args.extend(["--ro-bind", cert_path, cert_path])

    return args


def network_to_summary(group: ConfigGroup, network_filter: "NetworkFilter | None" = None) -> str | None:
    """Custom summary for network."""
    # Match command generation: pasta takes precedence over direct host access.
    if network_filter and network_filter.requires_pasta():
        if network_filter.is_audit_mode():
            return "Network: Audited access via pasta — traffic captured without filtering"
        return "Network: Filtered access via pasta — see filtering rules below"
    if group.get("share_net"):
        extras = []
        if group.get("bind_resolv_conf"):
            extras.append("DNS config")
        if group.get("bind_ssl_certs"):
            extras.append("SSL certs")
        if extras:
            return f"Network: Full access — can reach internet and local services ({', '.join(extras)} bound)"
        return "Network: Full access — WARNING: missing DNS/SSL, connections may fail"
    return "Network: Completely offline — no network access at all"


# =============================================================================
# Desktop Integration Serializers
# =============================================================================

def desktop_to_args(
    group: ConfigGroup,
    dbus_proxy_socket: str | None = None,
    dbus_sandbox_path: str | None = None,
    *,
    wayland_security_socket: str | None = None,
    wayland_sandbox_path: str | None = None,
    wayland_display_name: str | None = None,
) -> list[str]:
    """Custom to_args for desktop integration.

    When ``allow_dbus`` is enabled, binds a filtered ``xdg-dbus-proxy`` socket
    by default so sandboxed apps cannot talk to ``org.freedesktop.systemd1`` or
    arbitrary host services. Raw host D-Bus is only bound when ``dbus_raw`` is
    explicitly enabled.
    """
    from bui.core.detection import (
        detect_audio_server,
        detect_dbus_session,
        detect_display_server,
        filter_display_for_wayland,
        find_font_paths,
        find_gpu_paths,
    )

    args = []
    bound_paths: set[str] = set()
    set_env_vars: set[str] = set()

    if group.get("allow_dbus"):
        if group.get("dbus_raw"):
            dbus_paths = detect_dbus_session()
            if not dbus_paths:
                raise ValueError(
                    "D-Bus access enabled but no D-Bus session socket found. "
                    "Check that $XDG_RUNTIME_DIR/bus exists or $DBUS_SESSION_BUS_ADDRESS is valid."
                )
            for dbus_path in dbus_paths:
                args.extend(["--bind", dbus_path, dbus_path])
                bound_paths.add(dbus_path)
        else:
            if dbus_proxy_socket:
                sandbox_bus = dbus_sandbox_path
                if not sandbox_bus:
                    dbus_paths = detect_dbus_session()
                    sandbox_bus = dbus_paths[0] if dbus_paths else "/run/user/1000/bus"
                args.extend([
                    "--bind", dbus_proxy_socket, sandbox_bus,
                    "--setenv", "DBUS_SESSION_BUS_ADDRESS", f"unix:path={sandbox_bus}",
                ])
                bound_paths.add(sandbox_bus)
                set_env_vars.add("DBUS_SESSION_BUS_ADDRESS")
            else:
                dbus_paths = detect_dbus_session()
                if not dbus_paths:
                    raise ValueError(
                        "D-Bus access enabled but no D-Bus session socket found. "
                        "Check that $XDG_RUNTIME_DIR/bus exists or $DBUS_SESSION_BUS_ADDRESS is valid."
                    )
                sandbox_bus = dbus_paths[0]
                args.extend([
                    "--bind", "<xdg-dbus-proxy>", sandbox_bus,
                    "--setenv", "DBUS_SESSION_BUS_ADDRESS", f"unix:path={sandbox_bus}",
                ])
                bound_paths.add(sandbox_bus)
                set_env_vars.add("DBUS_SESSION_BUS_ADDRESS")

    if group.get("allow_display"):
        display_info = detect_display_server()
        if group.get("prefer_wayland") is not False:
            display_info = filter_display_for_wayland(display_info)
        host_wayland = os.environ.get("WAYLAND_DISPLAY")
        if wayland_security_socket and wayland_sandbox_path:
            # Bind compositor-enforced wp_security_context_v1 socket instead of raw host Wayland socket
            args.extend(["--bind", wayland_security_socket, wayland_sandbox_path])
            bound_paths.add(wayland_sandbox_path)
            if wayland_display_name:
                args.extend(["--setenv", "WAYLAND_DISPLAY", wayland_display_name])
                set_env_vars.add("WAYLAND_DISPLAY")
            for display_path in display_info.paths:
                if host_wayland and (
                    display_path.endswith(f"/{host_wayland}")
                    or display_path.endswith(f"/{host_wayland}.lock")
                ):
                    continue
                if display_path not in bound_paths:
                    flag = "--ro-bind" if display_path.endswith((".Xauthority", ".lock")) else "--bind"
                    args.extend([flag, display_path, display_path])
                    bound_paths.add(display_path)
        else:
            for display_path in display_info.paths:
                if display_path not in bound_paths:
                    flag = "--ro-bind" if display_path.endswith((".Xauthority", ".lock")) else "--bind"
                    args.extend([flag, display_path, display_path])
                    bound_paths.add(display_path)
        for env_var in display_info.env_vars:
            if env_var in os.environ and env_var not in set_env_vars:
                args.extend(["--setenv", env_var, os.environ[env_var]])
                set_env_vars.add(env_var)

    if group.get("allow_gpu"):
        dev_paths, sys_ro_paths = find_gpu_paths()
        for dev_path in dev_paths:
            if dev_path not in bound_paths:
                args.extend(["--dev-bind", dev_path, dev_path])
                bound_paths.add(dev_path)
        for sys_path in sys_ro_paths:
            if sys_path not in bound_paths:
                args.extend(["--ro-bind", sys_path, sys_path])
                bound_paths.add(sys_path)

    if group.get("allow_audio"):
        include_pw = bool(group.get("allow_pipewire_raw"))
        audio_info = detect_audio_server(include_pipewire_raw=include_pw)
        for audio_path in audio_info.paths:
            if audio_path not in bound_paths:
                args.extend(["--bind", audio_path, audio_path])
                bound_paths.add(audio_path)
        for env_var, env_val in audio_info.env_vars.items():
            if env_var not in set_env_vars:
                args.extend(["--setenv", env_var, env_val])
                set_env_vars.add(env_var)

    if group.get("bind_fonts"):
        for font_path in find_font_paths():
            if font_path not in bound_paths:
                args.extend(["--ro-bind", font_path, font_path])
                bound_paths.add(font_path)

    # Note: bind_user_config is now handled via Quick Shortcuts -> bound_dirs

    return args


def desktop_to_summary(group: ConfigGroup) -> str | None:
    """Custom summary for desktop integration."""
    from bui.core.detection import (
        detect_audio_server,
        detect_display_server,
        filter_display_for_wayland,
    )

    lines = []

    if group.get("allow_display"):
        display_info = detect_display_server()
        if group.get("prefer_wayland") is not False:
            display_info = filter_display_for_wayland(display_info)
        display_type = display_info.type
        if display_type == "x11":
            lines.append("Display: X11 — WARNING: X11 provides NO isolation, sandbox can keylog other apps")
        elif display_type == "both":
            lines.append("Display: Wayland + X11 — WARNING: X11/XWayland exposes host apps to keylogging")
        elif display_type == "wayland":
            sec_note = (
                " (requires wp_security_context_v1 — fail closed)"
                if group.get("require_wayland_security_context")
                else " (uses wp_security_context_v1 when supported, warns on raw fallback)"
            )
            lines.append(f"Display: Wayland — apps isolated from each other{sec_note}")
        elif display_type:
            lines.append(f"Display: {display_type.upper()}")

    if group.get("allow_gpu"):
        lines.append("GPU: Selective /dev/dri access (no full /dev exposure)")

    if group.get("allow_audio"):
        include_pw = bool(group.get("allow_pipewire_raw"))
        audio_info = detect_audio_server(include_pipewire_raw=include_pw)
        if include_pw and audio_info.type in ("both", "pipewire"):
            lines.append(
                "Audio: WARNING — Raw PipeWire (pipewire-0) + PulseAudio access "
                "(exposes full PipeWire graph/mic/camera control)"
            )
        elif audio_info.type == "pulse":
            lines.append("Audio: PulseAudio socket access (pulse/native)")
        elif audio_info.type == "both":
            lines.append("Audio: PipeWire + PulseAudio socket access")
        elif audio_info.type == "pipewire":
            lines.append("Audio: PipeWire socket access")
        else:
            lines.append("Audio: Enabled (no PulseAudio socket detected)")

    if group.get("bind_fonts"):
        lines.append("Fonts: Read-only system fonts and fontconfig")

    if group.get("allow_dbus"):
        if group.get("dbus_raw"):
            lines.append(
                "D-Bus: WARNING — Raw unfiltered host session bus (can escape sandbox via systemd1)"
            )
        else:
            extras = []
            extra_talk = group.get("dbus_talk") or []
            extra_call = group.get("dbus_call") or []
            extra_own = group.get("dbus_own") or []
            extra_see = group.get("dbus_see") or []
            if extra_talk:
                extras.append(f"+talk: {', '.join(extra_talk)}")
            if extra_call:
                extras.append(f"+call: {', '.join(extra_call)}")
            if extra_own:
                extras.append(f"+own: {', '.join(extra_own)}")
            if extra_see:
                extras.append(f"+see: {', '.join(extra_see)}")
            suffix = f" ({'; '.join(extras)})" if extras else ""
            lines.append(
                f"D-Bus: Filtered via xdg-dbus-proxy (scoped portal --call, notifications, tray){suffix}"
            )

    # Note: bind_user_config is now shown via Quick Shortcuts in directories tab

    return "\n".join(lines) if lines else None


# =============================================================================
# User Identity Serializers
# =============================================================================

def user_to_args(group: ConfigGroup) -> list[str]:
    """Custom to_args for user identity.

    Note: Virtual user (passwd/group generation) is handled separately in bwrap.py
    via FD-based injection. This only handles the basic --unshare-user and --uid/--gid.
    """
    args = []

    if group.get("unshare_user"):
        args.append("--unshare-user")
        args.extend(["--uid", str(group.get("uid"))])
        args.extend(["--gid", str(group.get("gid"))])

    return args


def user_to_summary(group: ConfigGroup) -> str | None:
    """Custom summary for user identity."""
    if not group.get("unshare_user"):
        return None

    lines = []
    uid = group.get("uid")
    gid = group.get("gid")
    username = group.get("username")

    if username and uid > 0:
        lines.append(f"Identity: {username} (UID {uid}, GID {gid}) with generated /etc/passwd")
    else:
        lines.append(f"Identity: Runs as UID {uid}, GID {gid} inside sandbox")

    return "\n".join(lines) if lines else None


# =============================================================================
# Isolation Serializers
# =============================================================================

def isolation_to_args(group: ConfigGroup) -> list[str]:
    """Custom to_args for isolation (handles seccomp)."""
    args = []

    # Standard bwrap flags from items
    for item in group.items:
        if hasattr(item, 'bwrap_flag') and item.bwrap_flag and group.get(item.name):
            args.append(item.bwrap_flag)

    return args


def isolation_to_summary(group: ConfigGroup, network_filter: "NetworkFilter | None" = None) -> str | None:
    """Custom summary for isolation namespaces.

    Args:
        group: The isolation ConfigGroup
        network_filter: Optional NetworkFilter (unused, kept for API compatibility)
    """
    from bui.core.model.fields.isolation import unshare_pid, unshare_ipc, unshare_cgroup, disable_userns, enable_seccomp, seccomp_strict

    items = []
    # Note: unshare_user is now in user_group, not here
    # Note: unshare_uts is now in hostname_group, not here
    ns_items = [
        ("unshare_pid", unshare_pid),
        ("unshare_ipc", unshare_ipc),
        ("unshare_cgroup", unshare_cgroup),
    ]
    for name, field in ns_items:
        if group.get(name):
            items.append(field.summary)

    lines = []
    if items:
        lines.append("Namespace isolation:")
        for item in items:
            lines.append(f"  - {item}")

    # Handle nested sandboxing blocking
    if group.get("disable_userns"):
        lines.append(f"Nested sandboxing: DISABLED — {disable_userns.summary}")

    # Handle seccomp filtering
    if group.get("enable_seccomp"):
        lines.append(f"Syscall filtering: {enable_seccomp.summary}")
    if group.get("seccomp_strict"):
        lines.append(f"Syscall filtering: {seccomp_strict.summary}")

    return "\n".join(lines) if lines else None


# =============================================================================
# Hostname Serializers
# =============================================================================

def hostname_to_summary(group: ConfigGroup) -> str | None:
    """Custom summary for hostname configuration."""
    lines = []

    if group.get("unshare_uts"):
        custom = group.get("custom_hostname")
        if custom:
            lines.append(f"Hostname: '{custom}' — isolated from host")
        else:
            lines.append("Hostname: Isolated — gets random hostname, cannot see host's")

    return "\n".join(lines) if lines else None


# =============================================================================
# Process Serializers
# =============================================================================

def process_to_args(group: ConfigGroup, isolation_group: ConfigGroup) -> list[str]:
    """Custom to_args for process (needs isolation group for PID namespace check)."""
    args = []

    if group.get("die_with_parent"):
        args.append("--die-with-parent")

    if group.get("new_session"):
        args.append("--new-session")

    if group.get("as_pid_1"):
        # --as-pid-1 requires --unshare-pid
        if not isolation_group.get("unshare_pid"):
            args.append("--unshare-pid")
        args.append("--as-pid-1")

    chdir_val = group.get("chdir")
    if chdir_val:
        args.extend(["--chdir", chdir_val])

    # Note: uid/gid handling moved to user_group

    return args


def process_to_summary(group: ConfigGroup, env_group: ConfigGroup, isolation_group: ConfigGroup | None = None) -> str | None:
    """Custom summary for process behavior."""
    lines = []

    if group.get("die_with_parent"):
        lines.append("Lifecycle: Killed if launcher exits — prevents orphaned sandboxes")

    if group.get("new_session"):
        lines.append("Session: New terminal session — prevents keystroke injection (CVE-2017-5226)")

    if group.get("as_pid_1"):
        # Check if PID namespace was auto-enabled
        pid_ns_auto = isolation_group and not isolation_group.get("unshare_pid")
        if pid_ns_auto:
            lines.append("PID 1: App handles zombie process cleanup (PID namespace auto-enabled)")
        else:
            lines.append("PID 1: App handles zombie process cleanup itself (advanced)")

    chdir_val = group.get("chdir")
    if chdir_val:
        lines.append(f"Working dir: Starts in {chdir_val}")

    # Note: Identity summary moved to user_group
    # Note: Hostname summary moved to hostname_group

    return "\n".join(lines) if lines else None


# =============================================================================
# Environment Serializers
# =============================================================================

def environment_to_args(group: ConfigGroup) -> list[str]:
    """Custom to_args for environment variables."""
    args = []

    if group.get("clear_env"):
        args.append("--clearenv")
        # Re-set kept vars
        keep_vars = group.get("keep_env_vars") or set()
        for var in keep_vars:
            if var in os.environ:
                args.extend(["--setenv", var, os.environ[var]])
    else:
        # Unset specific vars
        unset_vars = group.get("unset_env_vars") or set()
        for var in unset_vars:
            args.extend(["--unsetenv", var])

    # Custom env vars
    custom_vars = group.get("custom_env_vars") or {}
    for name, value in custom_vars.items():
        args.extend(["--setenv", name, value])

    return args


def environment_to_summary(group: ConfigGroup) -> str | None:
    """Custom summary for environment."""
    lines = []
    keep_vars = group.get("keep_env_vars") or set()
    custom_vars = group.get("custom_env_vars") or {}

    if group.get("clear_env"):
        if keep_vars:
            lines.append(f"Environment: CLEARED, passing through {len(keep_vars)} vars from parent")
        else:
            lines.append("Environment: CLEARED — secrets like API keys won't leak to sandbox")
    else:
        unset_vars = group.get("unset_env_vars") or set()
        if unset_vars:
            lines.append(f"Environment: Inherited minus {len(unset_vars)} removed vars")
        else:
            lines.append("Environment: Fully inherited — sandbox sees all parent env vars including secrets")

    if custom_vars:
        lines.append(f"Custom vars set: {', '.join(custom_vars.keys())}")

    return "\n".join(lines) if lines else None
