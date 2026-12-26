"""Typed bwrap argument and summary serializers for ``SandboxConfig`` sections."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from bui.core.model.network_filter import NetworkFilter
    from bui.core.model.sections import (
        DesktopConfig,
        EnvironmentConfig,
        HostnameConfig,
        IsolationConfig,
        NetworkConfig,
        ProcessConfig,
        UserConfig,
        VfsConfig,
    )


# =============================================================================
# Virtual Filesystems Serializers
# =============================================================================

def vfs_to_args(section: VfsConfig) -> list[str]:
    """Serialize virtual filesystems (``/dev``, ``/proc``, ``/tmp``, ``/dev/shm``)."""
    args: list[str] = []

    if section.dev_mode == "minimal":
        args.extend(["--dev", "/dev"])
    elif section.dev_mode == "full":
        args.extend(["--bind", "/dev", "/dev"])

    if section.mount_proc:
        args.extend(["--proc", "/proc"])

    if section.mount_tmp:
        if section.tmpfs_size:
            args.extend(["--size", section.tmpfs_size, "--tmpfs", "/tmp"])
        else:
            args.extend(["--tmpfs", "/tmp"])

    if section.mount_shm:
        args.extend(["--tmpfs", "/dev/shm"])

    return args


def vfs_to_summary(section: VfsConfig) -> str | None:
    """Summarize virtual filesystems."""
    lines: list[str] = []
    if section.dev_mode == "minimal":
        lines.append("/dev: Basic device nodes (null, zero, random, tty) — no real hardware access")
    elif section.dev_mode == "full":
        lines.append("/dev: Full host device access including GPU, USB, and other hardware")

    if section.mount_proc:
        lines.append("/proc: New process filesystem — with PID isolation, only sandbox processes visible")

    if section.mount_tmp:
        if section.tmpfs_size:
            lines.append(f"/tmp: Temporary filesystem ({section.tmpfs_size} max) — files discarded on exit")
        else:
            lines.append("/tmp: Temporary filesystem — files discarded on exit")

    if section.mount_shm:
        lines.append("/dev/shm: Private shared memory — isolated from host IPC")

    return "\n".join(lines) if lines else None


# =============================================================================
# Network Serializers
# =============================================================================

def network_to_args(section: NetworkConfig, network_filter: NetworkFilter | None = None) -> list[str]:
    """Serialize network namespace flags and DNS/SSL bind mounts."""
    from bui.core.detection import find_dns_paths, find_ssl_cert_paths
    from bui.core.net import uses_dns_proxy

    args: list[str] = []
    filtering_active = bool(network_filter and network_filter.requires_pasta())

    if filtering_active:
        args.append("--unshare-net")
    elif section.share_net:
        args.append("--share-net")
    else:
        args.append("--unshare-net")

    dns_proxy_active = bool(network_filter and uses_dns_proxy(network_filter))
    generated_resolver = dns_proxy_active or (
        filtering_active and network_filter is not None and network_filter.is_filter_mode()
    )
    if section.bind_resolv_conf:
        for dns_path in find_dns_paths():
            if generated_resolver and dns_path != "/etc/nsswitch.conf":
                continue
            args.extend(["--ro-bind", dns_path, dns_path])

    if section.bind_ssl_certs:
        for cert_path in find_ssl_cert_paths():
            args.extend(["--ro-bind", cert_path, cert_path])

    return args


def network_to_summary(section: NetworkConfig, network_filter: NetworkFilter | None = None) -> str | None:
    """Summarize network configuration."""
    if network_filter and network_filter.requires_pasta():
        if network_filter.is_audit_mode():
            return "Network: Audited access via pasta — traffic captured without filtering"
        return "Network: Filtered access via pasta — see filtering rules below"
    if section.share_net:
        extras = []
        if section.bind_resolv_conf:
            extras.append("DNS config")
        if section.bind_ssl_certs:
            extras.append("SSL certs")
        if extras:
            return f"Network: Full access — can reach internet and local services ({', '.join(extras)} bound)"
        return "Network: Full access — WARNING: missing DNS/SSL, connections may fail"
    return "Network: Completely offline — no network access at all"


# =============================================================================
# Desktop Integration Serializers
# =============================================================================

def desktop_to_args(
    section: DesktopConfig,
    dbus_proxy_socket: str | None = None,
    dbus_sandbox_path: str | None = None,
    *,
    wayland_security_socket: str | None = None,
    wayland_sandbox_path: str | None = None,
    wayland_display_name: str | None = None,
) -> list[str]:
    """Serialize desktop integration mounts and env vars (D-Bus, Wayland/X11, GPU, audio, fonts)."""
    from bui.core.detection import (
        detect_audio_server,
        detect_dbus_session,
        detect_display_server,
        filter_display_for_wayland,
        find_font_paths,
        find_gpu_paths,
    )

    args: list[str] = []
    bound_paths: set[str] = set()
    set_env_vars: set[str] = set()

    if section.allow_dbus:
        if section.dbus_raw:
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

    if section.allow_display:
        display_info = detect_display_server()
        if section.prefer_wayland is not False:
            display_info = filter_display_for_wayland(display_info)
        host_wayland = os.environ.get("WAYLAND_DISPLAY")
        if wayland_security_socket and wayland_sandbox_path:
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

    if section.allow_gpu:
        dev_paths, sys_ro_paths = find_gpu_paths()
        for dev_path in dev_paths:
            if dev_path not in bound_paths:
                args.extend(["--dev-bind", dev_path, dev_path])
                bound_paths.add(dev_path)
        for sys_path in sys_ro_paths:
            if sys_path not in bound_paths:
                args.extend(["--ro-bind", sys_path, sys_path])
                bound_paths.add(sys_path)

    if section.allow_audio:
        audio_info = detect_audio_server(include_pipewire_raw=bool(section.allow_pipewire_raw))
        for audio_path in audio_info.paths:
            if audio_path not in bound_paths:
                args.extend(["--bind", audio_path, audio_path])
                bound_paths.add(audio_path)
        for env_var, env_val in audio_info.env_vars.items():
            if env_var not in set_env_vars:
                args.extend(["--setenv", env_var, env_val])
                set_env_vars.add(env_var)

    if section.bind_fonts:
        for font_path in find_font_paths():
            if font_path not in bound_paths:
                args.extend(["--ro-bind", font_path, font_path])
                bound_paths.add(font_path)

    return args


def desktop_to_summary(section: DesktopConfig) -> str | None:
    """Summarize desktop integration settings."""
    from bui.core.detection import (
        detect_audio_server,
        detect_display_server,
        filter_display_for_wayland,
    )

    lines: list[str] = []

    if section.allow_display:
        display_info = detect_display_server()
        if section.prefer_wayland is not False:
            display_info = filter_display_for_wayland(display_info)
        display_type = display_info.type
        if display_type == "x11":
            lines.append("Display: X11 — WARNING: X11 provides NO isolation, sandbox can keylog other apps")
        elif display_type == "both":
            lines.append("Display: Wayland + X11 — WARNING: X11/XWayland exposes host apps to keylogging")
        elif display_type == "wayland":
            sec_note = (
                " (requires wp_security_context_v1 — fail closed)"
                if section.require_wayland_security_context
                else " (uses wp_security_context_v1 when supported, warns on raw fallback)"
            )
            lines.append(f"Display: Wayland — apps isolated from each other{sec_note}")
        elif display_type:
            lines.append(f"Display: {display_type.upper()}")

    if section.allow_gpu:
        lines.append("GPU: Selective /dev/dri access (no full /dev exposure)")

    if section.allow_audio:
        include_pw = bool(section.allow_pipewire_raw)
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

    if section.bind_fonts:
        lines.append("Fonts: Read-only system fonts and fontconfig")

    if section.allow_dbus:
        if section.dbus_raw:
            lines.append(
                "D-Bus: WARNING — Raw unfiltered host session bus (can escape sandbox via systemd1)"
            )
        else:
            extras = []
            if section.dbus_talk:
                extras.append(f"+talk: {', '.join(section.dbus_talk)}")
            if section.dbus_call:
                extras.append(f"+call: {', '.join(section.dbus_call)}")
            if section.dbus_own:
                extras.append(f"+own: {', '.join(section.dbus_own)}")
            if section.dbus_see:
                extras.append(f"+see: {', '.join(section.dbus_see)}")
            suffix = f" ({'; '.join(extras)})" if extras else ""
            lines.append(
                f"D-Bus: Filtered via xdg-dbus-proxy (scoped portal --call, notifications, tray){suffix}"
            )

    return "\n".join(lines) if lines else None


# =============================================================================
# User Identity Serializers
# =============================================================================

def user_to_args(section: UserConfig) -> list[str]:
    """Serialize user namespace identity flags."""
    args: list[str] = []
    if section.unshare_user:
        args.append("--unshare-user")
        args.extend(["--uid", str(section.uid)])
        args.extend(["--gid", str(section.gid)])
    return args


def user_to_summary(section: UserConfig) -> str | None:
    """Summarize user namespace identity."""
    if not section.unshare_user:
        return None
    if section.username and section.uid > 0:
        return f"Identity: {section.username} (UID {section.uid}, GID {section.gid}) with generated /etc/passwd"
    return f"Identity: Runs as UID {section.uid}, GID {section.gid} inside sandbox"


# =============================================================================
# Isolation Serializers
# =============================================================================

def isolation_to_args(section: IsolationConfig) -> list[str]:
    """Serialize namespace isolation flags (seccomp is injected via FD at launch)."""
    args: list[str] = []
    for item in section.ui_fields:
        if item.bwrap_flag and item.name and getattr(section, item.name):
            args.append(item.bwrap_flag)
    return args


def isolation_to_summary(section: IsolationConfig) -> str | None:
    """Summarize namespace isolation and seccomp settings."""
    from bui.core.model.fields.isolation import (
        disable_userns,
        enable_seccomp,
        seccomp_strict,
        unshare_cgroup,
        unshare_ipc,
        unshare_pid,
    )

    ns_items = [
        ("unshare_pid", unshare_pid),
        ("unshare_ipc", unshare_ipc),
        ("unshare_cgroup", unshare_cgroup),
    ]
    items = [field.summary for name, field in ns_items if getattr(section, name)]

    lines: list[str] = []
    if items:
        lines.append("Namespace isolation:")
        for item in items:
            lines.append(f"  - {item}")

    if section.disable_userns:
        lines.append(f"Nested sandboxing: DISABLED — {disable_userns.summary}")
    if section.enable_seccomp:
        lines.append(f"Syscall filtering: {enable_seccomp.summary}")
    if section.seccomp_strict:
        lines.append(f"Syscall filtering: {seccomp_strict.summary}")

    return "\n".join(lines) if lines else None


# =============================================================================
# Hostname Serializers
# =============================================================================

def hostname_to_summary(section: HostnameConfig) -> str | None:
    """Summarize hostname configuration."""
    if not section.unshare_uts:
        return None
    if section.custom_hostname:
        return f"Hostname: '{section.custom_hostname}' — isolated from host"
    return "Hostname: Isolated — gets random hostname, cannot see host's"


# =============================================================================
# Process Serializers
# =============================================================================

def process_to_args(section: ProcessConfig, isolation: IsolationConfig) -> list[str]:
    """Serialize process flags (auto-enabling ``--unshare-pid`` for ``--as-pid-1``)."""
    args: list[str] = []

    if section.die_with_parent:
        args.append("--die-with-parent")
    if section.new_session:
        args.append("--new-session")
    if section.as_pid_1:
        if not isolation.unshare_pid:
            args.append("--unshare-pid")
        args.append("--as-pid-1")
    if section.chdir:
        args.extend(["--chdir", section.chdir])

    return args


def process_to_summary(
    section: ProcessConfig,
    _env: EnvironmentConfig | None = None,
    isolation: IsolationConfig | None = None,
) -> str | None:
    """Summarize process lifecycle and working directory."""
    lines: list[str] = []

    if section.die_with_parent:
        lines.append("Lifecycle: Killed if launcher exits — prevents orphaned sandboxes")
    if section.new_session:
        lines.append("Session: New terminal session — prevents keystroke injection (CVE-2017-5226)")
    if section.as_pid_1:
        pid_ns_auto = isolation is not None and not isolation.unshare_pid
        if pid_ns_auto:
            lines.append("PID 1: App handles zombie process cleanup (PID namespace auto-enabled)")
        else:
            lines.append("PID 1: App handles zombie process cleanup itself (advanced)")
    if section.chdir:
        lines.append(f"Working dir: Starts in {section.chdir}")

    return "\n".join(lines) if lines else None


# =============================================================================
# Environment Serializers
# =============================================================================

def environment_to_args(section: EnvironmentConfig) -> list[str]:
    """Serialize environment variable flags."""
    args: list[str] = []

    if section.clear_env:
        args.append("--clearenv")
        for var in section.keep_env_vars:
            if var in os.environ:
                args.extend(["--setenv", var, os.environ[var]])
    else:
        for var in section.unset_env_vars:
            args.extend(["--unsetenv", var])

    for name, value in section.custom_env_vars.items():
        args.extend(["--setenv", name, value])

    return args


def environment_to_summary(section: EnvironmentConfig) -> str | None:
    """Summarize environment variable handling."""
    lines: list[str] = []

    if section.clear_env:
        if section.keep_env_vars:
            lines.append(f"Environment: CLEARED, passing through {len(section.keep_env_vars)} vars from parent")
        else:
            lines.append("Environment: CLEARED — secrets like API keys won't leak to sandbox")
    else:
        if section.unset_env_vars:
            lines.append(f"Environment: Inherited minus {len(section.unset_env_vars)} removed vars")
        else:
            lines.append("Environment: Fully inherited — sandbox sees all parent env vars including secrets")

    if section.custom_env_vars:
        lines.append(f"Custom vars set: {', '.join(section.custom_env_vars.keys())}")

    return "\n".join(lines) if lines else None
