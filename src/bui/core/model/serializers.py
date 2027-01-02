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

    size_arg: str | None = None
    if section.tmpfs_size:
        from bui.core.validators import parse_tmpfs_size_bytes

        size_bytes = parse_tmpfs_size_bytes(section.tmpfs_size)
        size_arg = str(size_bytes) if size_bytes is not None else section.tmpfs_size

    if section.mount_tmp:
        if size_arg is not None:
            args.extend(["--size", size_arg, "--tmpfs", "/tmp"])
        else:
            args.extend(["--tmpfs", "/tmp"])

    if section.mount_shm:
        if size_arg is not None:
            args.extend(["--size", size_arg, "--tmpfs", "/dev/shm"])
        else:
            args.extend(["--tmpfs", "/dev/shm"])

    return args


def vfs_to_summary(section: VfsConfig) -> str | None:
    """Summarize virtual filesystems."""
    lines: list[str] = []
    if section.dev_mode == "minimal":
        lines.append("/dev: Basic device nodes (null, zero, random, tty) — no real hardware access")
    elif section.dev_mode == "full":
        lines.append(
            "/dev: Host /dev bind-mounted with --bind (MS_NODEV; exposes host /dev "
            "layout and non-device files without allowing device-node opens)"
        )

    if section.mount_proc:
        lines.append("/proc: New process filesystem — with PID isolation, only sandbox processes visible")

    if section.mount_tmp:
        if section.tmpfs_size:
            lines.append(f"/tmp: Temporary filesystem ({section.tmpfs_size} max) — files discarded on exit")
        else:
            lines.append("/tmp: Temporary filesystem — files discarded on exit")

    if section.mount_shm:
        if section.tmpfs_size:
            lines.append(
                f"/dev/shm: Private shared memory ({section.tmpfs_size} max) — isolated from host IPC"
            )
        else:
            lines.append("/dev/shm: Private shared memory — isolated from host IPC")

    return "\n".join(lines) if lines else None


# =============================================================================
# Network Serializers
# =============================================================================

def network_to_args(section: NetworkConfig, network_filter: NetworkFilter | None = None) -> list[str]:
    """Serialize network namespace flags and DNS/SSL bind mounts."""
    from bui.core.detection import find_dns_paths
    from bui.core.net import uses_dns_proxy
    from bui.core.ssl_certs import find_ssl_cert_paths

    args: list[str] = []
    filtering_active = bool(section.share_net and network_filter and network_filter.requires_pasta())

    if filtering_active:
        args.append("--unshare-net")
    elif section.share_net:
        args.append("--share-net")
    else:
        args.append("--unshare-net")

    dns_proxy_active = bool(filtering_active and network_filter and uses_dns_proxy(network_filter))
    generated_resolver = dns_proxy_active or (
        filtering_active
        and network_filter is not None
        and (network_filter.is_filter_mode() or network_filter.is_audit_mode())
    )
    if section.share_net and section.bind_resolv_conf:
        for dns_path in find_dns_paths():
            if generated_resolver and dns_path != "/etc/nsswitch.conf":
                continue
            args.extend(["--ro-bind", dns_path, dns_path])

    if section.bind_ssl_certs:
        for cert_path in find_ssl_cert_paths():
            args.extend(["--ro-bind", cert_path, cert_path])

    return args


def network_to_summary(section: NetworkConfig, network_filter: NetworkFilter | None = None) -> str | None:
    """Summarize network configuration, including effective read-only SSL/OpenSSL paths (#238)."""
    from bui.core.ssl_certs import inspect_ssl_cert_paths

    ssl_lines: list[str] = []
    if section.bind_ssl_certs:
        ssl_paths, ssl_diags = inspect_ssl_cert_paths()
        if ssl_paths:
            ssl_lines.append(f"  SSL/OpenSSL (read-only): {', '.join(ssl_paths)}")
        for diag in ssl_diags:
            ssl_lines.append(f"  SSL/OpenSSL note: {diag}")

    def _with_ssl(base: str) -> str:
        return "\n".join([base, *ssl_lines]) if ssl_lines else base

    if not section.share_net:
        return _with_ssl("Network: Completely offline — no network access at all")
    if network_filter and network_filter.requires_pasta():
        if network_filter.is_audit_mode():
            return _with_ssl(
                "Network: Audited access via pasta — traffic captured to PCAP "
                "(host/LAN/metadata IPs auto-blocked at launch)"
            )
        from bui.core.net.utils import should_auto_block_host_lan

        if should_auto_block_host_lan(network_filter):
            return _with_ssl(
                "Network: Filtered access via pasta — rules below "
                "(+ host interface IPs & on-link IPv4/IPv6 LAN subnets auto-blocked at launch)"
            )
        return _with_ssl(
            "Network: Filtered access via pasta — isolated network namespace (see filtering rules below)"
        )
    extras = []
    if section.bind_resolv_conf:
        extras.append("DNS config")
    if section.bind_ssl_certs:
        extras.append("SSL certs")
    if extras:
        return _with_ssl(
            f"Network: Full access — WARNING: shares host network namespace and abstract Unix sockets "
            f"({', '.join(extras)} bound)"
        )
    return _with_ssl(
        "Network: Full access — WARNING: shares host network namespace and abstract Unix sockets; "
        "missing DNS/SSL, connections may fail"
    )


# =============================================================================
# Desktop Integration Serializers
# =============================================================================

# Desktop/display/bus/audio env vars explicitly stripped via --unsetenv whenever
# disabled or filtered out (defends even when clear_env=False, #379).
_DESKTOP_ISOLATED_ENV_VARS: tuple[str, ...] = (
    "DISPLAY",
    "XAUTHORITY",
    "WAYLAND_DISPLAY",
    "DBUS_SESSION_BUS_ADDRESS",
    "AT_SPI_BUS_ADDRESS",
    "PIPEWIRE_REMOTE",
    "PULSE_SERVER",
)


def desktop_to_args(
    section: DesktopConfig,
    dbus_proxy_socket: str | None = None,
    dbus_sandbox_path: str | None = None,
    *,
    wayland_security_socket: str | None = None,
    wayland_sandbox_path: str | None = None,
    wayland_display_name: str | None = None,
    pipewire_security_socket: str | None = None,
    pipewire_sandbox_path: str | None = None,
    emit_mediated_sockets: bool = True,
) -> list[str]:
    """Serialize desktop integration mounts and env vars (D-Bus, Wayland/X11, GPU, audio, fonts)."""
    from bui.core.detection import (
        DisplayServerInfo,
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
    allowed_env_vars: set[str] = set()

    if section.allow_dbus:
        allowed_env_vars.add("DBUS_SESSION_BUS_ADDRESS")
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
                if emit_mediated_sockets:
                    args.extend(["--bind", dbus_proxy_socket, sandbox_bus])
                args.extend(["--setenv", "DBUS_SESSION_BUS_ADDRESS", f"unix:path={sandbox_bus}"])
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
                if emit_mediated_sockets:
                    args.extend(["--bind", "<xdg-dbus-proxy>", sandbox_bus])
                args.extend(["--setenv", "DBUS_SESSION_BUS_ADDRESS", f"unix:path={sandbox_bus}"])
                bound_paths.add(sandbox_bus)
                set_env_vars.add("DBUS_SESSION_BUS_ADDRESS")

    if section.allow_display:
        from pathlib import Path

        display_info = detect_display_server()
        if not section.allow_x11:
            if display_info.type == "both":
                display_info = filter_display_for_wayland(display_info)
            elif display_info.type == "x11":
                # Unconditionally refuse X11 paths/env vars when allow_x11=False (#358).
                display_info = DisplayServerInfo()
        elif section.prefer_wayland is not False:
            display_info = filter_display_for_wayland(display_info)
        host_wayland = os.environ.get("WAYLAND_DISPLAY")
        if wayland_security_socket and wayland_sandbox_path:
            allowed_env_vars.add("WAYLAND_DISPLAY")
            if emit_mediated_sockets:
                args.extend(["--bind", wayland_security_socket, wayland_sandbox_path])
            bound_paths.add(wayland_sandbox_path)
            if wayland_display_name:
                args.extend(["--setenv", "WAYLAND_DISPLAY", wayland_display_name])
                set_env_vars.add("WAYLAND_DISPLAY")

            # When Wayland-only, allowlist strictly the security-context socket.
            # When prefer_wayland=False ("both"), filter out the raw Wayland socket
            # (handling both relative and absolute WAYLAND_DISPLAY paths, #194).
            if display_info.type != "wayland":
                raw_wayland_paths: set[Path] = set()
                if host_wayland:
                    hw_path = Path(host_wayland)
                    if hw_path.is_absolute():
                        candidates = [hw_path, Path(f"{hw_path}.lock")]
                    else:
                        from bui.core.detection import RuntimeDirError, get_runtime_dir

                        try:
                            rt_base = get_runtime_dir()
                            candidates = [rt_base / hw_path, rt_base / f"{hw_path}.lock"]
                        except RuntimeDirError:
                            candidates = []
                    for cand in candidates:
                        raw_wayland_paths.add(cand)
                        try:
                            raw_wayland_paths.add(cand.resolve())
                        except OSError:
                            pass

                for display_path in display_info.paths:
                    dp = Path(display_path)
                    try:
                        dp_resolved = dp.resolve()
                    except OSError:
                        dp_resolved = dp
                    if dp in raw_wayland_paths or dp_resolved in raw_wayland_paths:
                        continue
                    if host_wayland and not Path(host_wayland).is_absolute() and dp.name in (
                        host_wayland,
                        f"{host_wayland}.lock",
                    ):
                        continue
                    if display_path not in bound_paths:
                        xauth_env = os.environ.get("XAUTHORITY")
                        is_ro = (
                            display_path in display_info.readonly_paths
                            or (
                                display_info.xauthority_path is not None
                                and display_path == display_info.xauthority_path
                            )
                            or (bool(xauth_env) and display_path == xauth_env)
                            or display_path.endswith((".Xauthority", ".lock"))
                        )
                        flag = "--ro-bind" if is_ro else "--bind"
                        args.extend([flag, display_path, display_path])
                        bound_paths.add(display_path)
        else:
            xauth_env = os.environ.get("XAUTHORITY")
            for display_path in display_info.paths:
                if display_path not in bound_paths:
                    is_ro = (
                        display_path in display_info.readonly_paths
                        or (
                            display_info.xauthority_path is not None
                            and display_path == display_info.xauthority_path
                        )
                        or (bool(xauth_env) and display_path == xauth_env)
                        or display_path.endswith((".Xauthority", ".lock"))
                    )
                    flag = "--ro-bind" if is_ro else "--bind"
                    args.extend([flag, display_path, display_path])
                    bound_paths.add(display_path)
        for env_var in display_info.env_vars:
            allowed_env_vars.add(env_var)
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
                if os.path.islink(sys_path):
                    try:
                        link_target = os.readlink(sys_path)
                    except OSError:
                        args.extend(["--ro-bind", sys_path, sys_path])
                    else:
                        args.extend(["--symlink", link_target, sys_path])
                else:
                    args.extend(["--ro-bind", sys_path, sys_path])
                bound_paths.add(sys_path)

    if pipewire_security_socket and pipewire_sandbox_path and not section.allow_pipewire_raw:
        from pathlib import Path

        from bui.core.desktop.pipewire_media import find_alsa_paths

        if pipewire_sandbox_path not in bound_paths:
            if emit_mediated_sockets:
                args.extend(["--bind", pipewire_security_socket, pipewire_sandbox_path])
            bound_paths.add(pipewire_sandbox_path)
        pw_dest = Path(pipewire_sandbox_path)
        if "XDG_RUNTIME_DIR" not in set_env_vars:
            args.extend(["--setenv", "XDG_RUNTIME_DIR", str(pw_dest.parent)])
            set_env_vars.add("XDG_RUNTIME_DIR")
        if "PIPEWIRE_REMOTE" not in set_env_vars:
            args.extend(["--setenv", "PIPEWIRE_REMOTE", pw_dest.name])
            set_env_vars.add("PIPEWIRE_REMOTE")
            allowed_env_vars.add("PIPEWIRE_REMOTE")
        for alsa_path in find_alsa_paths():
            if alsa_path not in bound_paths:
                args.extend(["--ro-bind", alsa_path, alsa_path])
                bound_paths.add(alsa_path)
    elif section.allow_audio and section.allow_pipewire_raw:
        allowed_env_vars.add("PIPEWIRE_REMOTE")
        audio_info = detect_audio_server(include_pipewire_raw=True)
        for audio_path in audio_info.paths:
            if audio_path not in bound_paths:
                args.extend(["--bind", audio_path, audio_path])
                bound_paths.add(audio_path)
        for env_var, env_val in audio_info.env_vars.items():
            allowed_env_vars.add(env_var)
            if env_var not in set_env_vars:
                args.extend(["--setenv", env_var, env_val])
                set_env_vars.add(env_var)

    if section.bind_fonts:
        for font_path in find_font_paths():
            if font_path not in bound_paths:
                args.extend(["--ro-bind", font_path, font_path])
                bound_paths.add(font_path)

    # Strip any disabled/filtered desktop, display, bus, or audio env vars even when clear_env=False (#379).
    allowed_env_vars.update(set_env_vars)
    for env_var in _DESKTOP_ISOLATED_ENV_VARS:
        if env_var not in allowed_env_vars:
            args.extend(["--unsetenv", env_var])

    return args


def desktop_to_summary(section: DesktopConfig) -> str | None:
    """Summarize desktop integration settings."""
    from bui.core.detection import (
        DisplayServerInfo,
        detect_audio_server,
        detect_display_server,
        filter_display_for_wayland,
    )

    lines: list[str] = []

    if section.allow_display:
        display_info = detect_display_server()
        if not section.allow_x11 and display_info.type == "x11":
            lines.append(
                "Display: X11 — BLOCKED (allow_x11=false; fails closed at launch because "
                "X11 provides no isolation)"
            )
            display_info = DisplayServerInfo()
        elif not section.allow_x11 or section.prefer_wayland is not False:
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
        lines.append(
            "GPU: Selective /dev/dri/renderD* access (per-GPU /sys paths only; "
            "no card* or full /sys/bus/pci exposure)"
        )

    if section.allow_pipewire_raw and (
        section.allow_audio or section.allow_speaker or section.allow_camera or section.allow_mic
    ):
        audio_info = detect_audio_server(include_pipewire_raw=True)
        if audio_info.type == "pipewire":
            lines.append(
                "Audio: WARNING — Raw PipeWire (pipewire-0) access "
                "(exposes full PipeWire graph/mic/camera control)"
            )
        else:
            lines.append("Audio: Raw PipeWire requested (no pipewire-0 socket detected)")
    elif section.wants_mediated_media:
        defaults = [
            f"Speaker {'ON' if section.allow_speaker else 'OFF'}",
            f"Camera {'ON' if section.allow_camera else 'OFF'}",
            f"Mic {'ON' if section.allow_mic else 'OFF'}",
        ]
        muted_note = (
            "Muted by default; "
            if not (section.allow_speaker or section.allow_camera or section.allow_mic)
            else ""
        )
        lines.append(
            f"Media (PipeWire): Mediated SecurityContext ({muted_note}{', '.join(defaults)}; "
            "requires WirePlumber policy, PulseAudio unsupported)"
        )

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
            fc_note = (
                "; FileChooser OPTED IN (returns user-selected host paths without Flatpak identity)"
                if section.allow_file_chooser
                else ""
            )
            lines.append(
                "D-Bus: Filtered via xdg-dbus-proxy "
                f"(read-only DBus.Properties Get/GetAll, notifications, tray{fc_note}){suffix}"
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
        if section.uid is not None:
            args.extend(["--uid", str(section.uid)])
        if section.gid is not None:
            args.extend(["--gid", str(section.gid)])
    return args


def user_to_summary(section: UserConfig) -> str | None:
    """Summarize user namespace identity."""
    if not section.unshare_user:
        return None
    uid_label = str(section.uid) if section.uid is not None else "default"
    gid_label = str(section.gid) if section.gid is not None else "default"
    if section.username and section.uid is not None and section.uid > 0:
        return f"Identity: {section.username} (UID {uid_label}, GID {gid_label}) with generated /etc/passwd"
    return f"Identity: Runs as UID {uid_label}, GID {gid_label} inside sandbox"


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
    elif items or section.enable_seccomp or section.seccomp_strict:
        has_seccomp = bool(section.enable_seccomp or section.seccomp_strict)
        if has_seccomp:
            lines.append(
                "Nested sandboxing: ALLOWED — required for Chromium/Electron renderer sandbox "
                "(privileged AF_NETLINK protocols including NETLINK_NETFILTER/XFRM/GENERIC blocked by seccomp; "
                "WARNING: NETLINK_ROUTE / net/sched kernel surface remains exposed inside nested user namespaces)"
            )
        else:
            lines.append(
                "Nested sandboxing: ALLOWED — required for Chromium/Electron renderer sandbox "
                "(WARNING: seccomp disabled; AF_NETLINK protocols and NETLINK_ROUTE / net/sched are NOT filtered)"
            )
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
            if var in section.custom_env_vars:
                continue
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

    if getattr(section, "secrets_delivery", "all") == "explicit":
        lines.append("Compartment secrets: Explicit only — pass --secret KEY at launch to inject")

    return "\n".join(lines) if lines else None
