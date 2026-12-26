"""Sandbox options tab composition."""

from __future__ import annotations

from typing import Callable

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Input, Label, Static

from bui.core.detection import (
    detect_audio_server,
    detect_dbus_session,
    detect_display_server,
    find_gpu_paths,
)
from bui.core.model import groups
from bui.tui.ui.widgets import DevModeCard, OptionCard


def compose_sandbox_tab(on_dev_mode_change: Callable[[str], None]) -> ComposeResult:
    """Compose the sandbox options tab content.

    Args:
        on_dev_mode_change: Callback when /dev mode is changed

    Yields:
        Textual widgets for the sandbox tab
    """
    with VerticalScroll(id="sandbox-tab-content"):
        with Horizontal(id="options-grid"):
            # Left column: User + Desktop + Virtual Filesystems
            with Vertical(classes="options-column"):
                # User card - always visible with progressive disclosure
                with Container(classes="options-section"):
                    yield Label(groups.user_group.title, classes="section-label")
                    yield OptionCard(groups.unshare_user)
                    with Container(id="uid-gid-options", classes="hidden"):
                        yield Label("UID:")
                        yield Input(value="1000", id="opt-uid")
                        yield Label("GID:")
                        yield Input(value="1000", id="opt-gid")
                    with Container(id="username-options", classes="hidden"):
                        yield Label("Username:")
                        yield Input(value="", id="opt-username", placeholder="e.g., appuser")
                    with Container(id="virtual-user-options", classes="hidden"):
                        yield OptionCard(groups.synthetic_passwd)
                        yield OptionCard(groups.overlay_home)
                with Container(classes="options-section"):
                    yield Label(groups.desktop_group.title, classes="section-label")
                    # Detect what's available
                    display_info = detect_display_server()
                    dbus_paths = detect_dbus_session()
                    from bui.core.desktop.dbus_proxy import check_dbus_proxy, get_dbus_proxy_install_instructions
                    if not dbus_paths:
                        dbus_desc = "Not detected"
                    elif check_dbus_proxy():
                        dbus_desc = groups.allow_dbus.explanation
                    else:
                        dbus_desc = f"Requires xdg-dbus-proxy ({get_dbus_proxy_install_instructions()})"
                    yield OptionCard(groups.allow_dbus, explanation=dbus_desc)
                    if display_info.type == "wayland":
                        display_desc = "Wayland display access"
                    elif display_info.type == "x11":
                        display_desc = "X11 display access"
                    elif display_info.type == "both":
                        display_desc = "X11 + Wayland display access"
                    else:
                        display_desc = "No display detected"
                    yield OptionCard(groups.allow_display, explanation=display_desc)
                    yield OptionCard(groups.prefer_wayland)
                    yield OptionCard(groups.require_wayland_security_context)
                    gpu_devs, _ = find_gpu_paths()
                    gpu_desc = groups.allow_gpu.explanation if gpu_devs else "No /dev/dri detected"
                    yield OptionCard(groups.allow_gpu, explanation=gpu_desc)
                    audio_info = detect_audio_server()
                    audio_desc = (
                        f"Detected: {audio_info.type} (pulse/native)"
                        if audio_info.type
                        else "No PulseAudio socket detected"
                    )
                    yield OptionCard(groups.allow_audio, explanation=audio_desc)
                    yield OptionCard(groups.allow_pipewire_raw)
                    yield OptionCard(groups.bind_fonts)
                with Container(classes="options-section"):
                    yield Label(groups.vfs_group.title, classes="section-label")
                    yield DevModeCard(on_dev_mode_change)
                    yield OptionCard(groups.mount_proc)
                    yield OptionCard(groups.mount_tmp)
                    yield OptionCard(groups.mount_shm)
                    yield Label("Tmpfs size:")
                    yield Input(placeholder="default (half of RAM)", id="opt-tmpfs-size")
                with Container(classes="options-section"):
                    yield Label(groups.hostname_group.title, classes="section-label")
                    yield OptionCard(groups.unshare_uts)
                    yield Input(placeholder="custom hostname", id="opt-hostname")

            # Right column: Isolation + Process
            with Vertical(classes="options-column"):
                with Container(classes="options-section"):
                    yield Label(groups.isolation_group.title, classes="section-label")
                    yield OptionCard(groups.unshare_pid)
                    yield OptionCard(groups.unshare_ipc)
                    yield OptionCard(groups.unshare_cgroup)
                    yield OptionCard(groups.disable_userns)
                    # Seccomp filtering - disabled if libseccomp not available
                    from bui.core.seccomp_filter import get_seccomp_status
                    available, hint = get_seccomp_status()
                    seccomp_desc = groups.enable_seccomp.explanation if available else f"Not available. {hint}"
                    yield OptionCard(groups.enable_seccomp, explanation=seccomp_desc, disabled=not available)
                    strict_desc = groups.seccomp_strict.explanation if available else f"Not available. {hint}"
                    yield OptionCard(groups.seccomp_strict, explanation=strict_desc, disabled=not available)
                with Container(classes="options-section"):
                    yield Label(groups.process_group.title, classes="section-label")
                    yield OptionCard(groups.die_with_parent)
                    yield OptionCard(groups.new_session)
                    yield OptionCard(groups.as_pid_1)
                    yield OptionCard(groups.bind_cwd)
                    yield OptionCard(groups.bind_host_path)
                    yield OptionCard(groups.bind_opt_apps)
                    yield OptionCard(groups.protect_git)
                    yield Label("Working dir:")
                    yield Input(value=groups.chdir.default, placeholder="sandbox directory (optional)", id="opt-chdir")
                    yield Label("Max tasks (cgroup):")
                    yield Input(value=groups.tasks_max.default, placeholder="e.g., 512 (blank = unlimited)", id="opt-tasks-max")
                    yield Label("Memory limit (cgroup):")
                    yield Input(value=groups.memory_max.default, placeholder="e.g., 8G, 4096M, 50%", id="opt-memory-max")
                    yield Label("CPU quota (cgroup):")
                    yield Input(value=groups.cpu_quota.default, placeholder="e.g., 200% (2 cores)", id="opt-cpu-quota")
