"""Self-contained Sandbox options tab widget for ProfileEditorTabs."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.widgets import Checkbox, Input, Label, Static

from bui.core.detection import (
    detect_audio_server,
    detect_dbus_session,
    detect_display_server,
    find_gpu_paths,
)
from bui.core.fileutils import sanitize_terminal_text
from bui.core.model import (
    DesktopConfig,
    HostnameConfig,
    IsolationConfig,
    ProcessConfig,
    UserConfig,
    VfsConfig,
    groups,
)
from bui.tui.ui.field_sync import sync_section_from_ui, sync_section_to_ui
from bui.tui.ui.ids import css
from bui.tui.ui.messages import ConfigChanged, HomeOverlayToggled
from bui.tui.ui.widgets import DevModeCard, OptionCard
import bui.tui.ui.ids as ids

if TYPE_CHECKING:
    from bui.core.model import SandboxConfig

log = logging.getLogger(__name__)


class SandboxTab(Vertical):
    """Self-contained tab for User, Desktop, VFS, Hostname, Isolation, and Process options."""

    def __init__(self, config: SandboxConfig, **kwargs) -> None:
        super().__init__(**kwargs)
        self._config = config
        self._saved_hostname: str = ""
        self._synced: bool = False

    def set_config(self, config: SandboxConfig) -> None:
        self._config = config

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="sandbox-tab-content"):
            with Horizontal(id="options-grid"):
                # Left column: User + Desktop + Virtual Filesystems + Hostname
                with Vertical(classes="options-column"):
                    with Container(classes="options-section"):
                        yield Label(UserConfig.section_title, classes="section-label")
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
                        yield Label(DesktopConfig.section_title, classes="section-label")
                        yield from self._compose_desktop_cards()

                    with Container(classes="options-section", id="media-options-section"):
                        yield Label("Media (PipeWire)", classes="section-label")
                        yield from self._compose_media_cards()

                    with Container(classes="options-section"):
                        yield Label(VfsConfig.section_title, classes="section-label")
                        yield DevModeCard(self._on_dev_mode_change)
                        yield OptionCard(groups.mount_proc)
                        yield OptionCard(groups.mount_tmp)
                        yield OptionCard(groups.mount_shm)
                        yield Label("Tmpfs size:")
                        yield Input(placeholder="default (half of RAM)", id="opt-tmpfs-size")

                    with Container(classes="options-section"):
                        yield Label(HostnameConfig.section_title, classes="section-label")
                        yield OptionCard(groups.unshare_uts)
                        yield Input(placeholder="custom hostname", id="opt-hostname")

                # Right column: Isolation + Process
                with Vertical(classes="options-column"):
                    with Container(classes="options-section"):
                        yield Label(IsolationConfig.section_title, classes="section-label")
                        yield OptionCard(groups.unshare_pid)
                        yield OptionCard(groups.unshare_ipc)
                        yield OptionCard(groups.unshare_cgroup)
                        yield OptionCard(groups.disable_userns)
                        from bui.core.seccomp_filter import get_seccomp_status

                        available, hint = get_seccomp_status()
                        seccomp_desc = (
                            groups.enable_seccomp.explanation
                            if available
                            else f"Not available. {hint}"
                        )
                        yield OptionCard(
                            groups.enable_seccomp, explanation=seccomp_desc, disabled=not available
                        )
                        strict_desc = (
                            groups.seccomp_strict.explanation
                            if available
                            else f"Not available. {hint}"
                        )
                        yield OptionCard(
                            groups.seccomp_strict, explanation=strict_desc, disabled=not available
                        )

                    with Container(classes="options-section"):
                        yield Label(ProcessConfig.section_title, classes="section-label")
                        yield OptionCard(groups.die_with_parent)
                        yield OptionCard(groups.new_session)
                        yield OptionCard(groups.as_pid_1)
                        yield OptionCard(groups.bind_cwd)
                        yield OptionCard(groups.bind_host_path)
                        yield OptionCard(groups.bind_opt_apps)
                        yield OptionCard(groups.protect_git)
                        yield Label("Working dir:")
                        yield Input(
                            value=groups.chdir.default,
                            placeholder="sandbox directory (optional)",
                            id="opt-chdir",
                        )
                        yield Label("Max tasks (cgroup):")
                        yield Input(
                            value=groups.tasks_max.default,
                            placeholder="e.g., 512 (blank = unlimited)",
                            id="opt-tasks-max",
                        )
                        yield Label("Memory limit (cgroup):")
                        yield Input(
                            value=groups.memory_max.default,
                            placeholder="e.g., 8G, 4096M, 50%",
                            id="opt-memory-max",
                        )
                        yield Label("CPU quota (cgroup):")
                        yield Input(
                            value=groups.cpu_quota.default,
                            placeholder="e.g., 200% (2 cores)",
                            id="opt-cpu-quota",
                        )

    def _compose_desktop_cards(self) -> ComposeResult:
        display_info = detect_display_server()
        dbus_paths = detect_dbus_session()
        from bui.core.desktop.dbus_proxy import (
            check_dbus_proxy,
            get_dbus_proxy_install_instructions,
        )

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
        yield OptionCard(groups.allow_x11)

        gpu_devs, _ = find_gpu_paths()
        gpu_desc = groups.allow_gpu.explanation if gpu_devs else "No /dev/dri detected"
        yield OptionCard(groups.allow_gpu, explanation=gpu_desc)
        yield OptionCard(groups.bind_fonts)

    def _compose_media_cards(self) -> ComposeResult:
        from bui.core.desktop.pipewire_media import check_media_policy_status

        status = check_media_policy_status()
        status_text = (
            "PipeWire + WirePlumber policy active (Speaker/Camera/Mic reset OFF on reboot)"
            if status.ready
            else f"Enforcement inactive: {status.reason}"
        )
        yield Static(
            sanitize_terminal_text(status_text),
            id="media-policy-status",
            classes="option-explanation",
            markup=False,
        )
        yield OptionCard(groups.allow_audio)
        yield OptionCard(groups.allow_speaker)
        yield OptionCard(groups.allow_camera)
        yield OptionCard(groups.allow_mic)
        yield OptionCard(groups.allow_pipewire_raw)

    def _sections(self):
        return (
            self._config.user,
            self._config.desktop,
            self._config.vfs,
            self._config.hostname,
            self._config.namespace,
            self._config.process,
        )

    def _sync_user_visibility(self) -> None:
        unshare_user = self._config.user.unshare_user
        uid = self._config.user.uid
        try:
            uid_gid = self.query_one(css(ids.UID_GID_OPTIONS))
            uid_gid.remove_class("hidden") if unshare_user else uid_gid.add_class("hidden")
        except NoMatches:
            pass
        try:
            username_opts = self.query_one(css(ids.USERNAME_OPTIONS))
            virtual_user_opts = self.query_one(css(ids.VIRTUAL_USER_OPTIONS))
            if unshare_user:
                virtual_user_opts.remove_class("hidden")
                if uid > 0:
                    username_opts.remove_class("hidden")
                else:
                    username_opts.add_class("hidden")
            else:
                username_opts.add_class("hidden")
                virtual_user_opts.add_class("hidden")
        except NoMatches:
            pass

    def update_home_overlay_label(self) -> None:
        """Update the ephemeral home overlay checkbox label from current uid/username."""
        try:
            checkbox = self.query_one(css(ids.OPT_OVERLAY_HOME), Checkbox)
            explanation = self.query_one(f"#{ids.OPT_OVERLAY_HOME}-explanation", Static)
            uid = self._config.user.uid
            username = self._config.user.username
            if uid == 0:
                checkbox.label = "Overlay /root"
                explanation.update("Ephemeral /root directory")
            elif username:
                safe_user = sanitize_terminal_text(username)
                checkbox.label = Text(f"Overlay /home/{safe_user}")
                explanation.update(Text(f"Ephemeral /home/{safe_user} directory"))
            else:
                checkbox.label = "Overlay /home/{user}"
                explanation.update("Ephemeral home directory")
        except NoMatches:
            pass

    def sync_overlay_home_checkbox(self) -> None:
        """Derive ``#opt-overlay-home`` checkbox state from ``config.overlays``."""
        uid = self._config.user.uid
        username = self._config.user.username
        home_path = "/root" if uid == 0 else (f"/home/{username}" if username else None)
        has_home_overlay = bool(
            home_path and any(ov.dest == home_path for ov in self._config.overlays)
        )
        self.set_overlay_home_checked(has_home_overlay)

    def set_overlay_home_checked(self, checked: bool) -> None:
        try:
            cb = self.query_one(css(ids.OPT_OVERLAY_HOME), Checkbox)
            with cb.prevent(Checkbox.Changed):
                cb.value = checked
        except NoMatches:
            pass

    def sync_from_config(self) -> None:
        """Sync all sandbox sections, DevModeCard, and progressive disclosure from config."""
        for section in self._sections():
            sync_section_to_ui(self, section)
        try:
            self.query_one(DevModeCard).set_mode(self._config.vfs.dev_mode)
        except NoMatches:
            pass
        self._sync_user_visibility()
        self.sync_overlay_home_checkbox()
        self.update_home_overlay_label()
        self._synced = True

    def sync_to_config(self) -> None:
        """Read all sandbox widgets into config sections."""
        for section in self._sections():
            sync_section_from_ui(self, section)

    def _on_dev_mode_change(self, mode: str) -> None:
        self._config.vfs.dev_mode = mode
        self.post_message(ConfigChanged())

    def _handle_pid_link(self, checkbox_id: str | None, value: bool) -> None:
        if checkbox_id == ids.OPT_AS_PID_1 and value:
            try:
                pid_ns = self.query_one(css(ids.OPT_UNSHARE_PID), Checkbox)
                if not pid_ns.value:
                    with pid_ns.prevent(Checkbox.Changed):
                        pid_ns.value = True
            except NoMatches:
                pass
        elif checkbox_id == ids.OPT_UNSHARE_PID and not value:
            try:
                as_pid_1 = self.query_one(css(ids.OPT_AS_PID_1), Checkbox)
                if as_pid_1.value:
                    with as_pid_1.prevent(Checkbox.Changed):
                        as_pid_1.value = False
            except NoMatches:
                pass

    def _handle_uts_toggle(self, enabled: bool) -> None:
        try:
            hostname_input = self.query_one(css(ids.OPT_HOSTNAME), Input)
            if not enabled:
                if hostname_input.value.strip():
                    self._saved_hostname = hostname_input.value
                    with hostname_input.prevent(Input.Changed):
                        hostname_input.value = ""
            elif self._saved_hostname and not hostname_input.value.strip():
                with hostname_input.prevent(Input.Changed):
                    hostname_input.value = self._saved_hostname
        except NoMatches:
            pass

    @on(Checkbox.Changed)
    def _on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        event.stop()
        if not self._synced:
            return
        cid = event.checkbox.id
        if cid in (ids.OPT_AS_PID_1, ids.OPT_UNSHARE_PID):
            self._handle_pid_link(cid, event.value)
        elif cid == ids.OPT_UNSHARE_UTS:
            self._handle_uts_toggle(event.value)
        elif cid == ids.OPT_AUDIO and not event.value:
            # Disabling master mediated PipeWire media also clears Speaker/Camera/Mic defaults (#364)
            for media_id in (ids.OPT_SPEAKER, ids.OPT_CAMERA, ids.OPT_MIC):
                try:
                    cb = self.query_one(css(media_id), Checkbox)
                    if cb.value:
                        with cb.prevent(Checkbox.Changed):
                            cb.value = False
                except NoMatches:
                    pass
        elif cid in (ids.OPT_SPEAKER, ids.OPT_CAMERA, ids.OPT_MIC) and event.value:
            # Enabling any media class default also enables the mediated PipeWire socket
            try:
                audio_cb = self.query_one(css(ids.OPT_AUDIO), Checkbox)
                if not audio_cb.value:
                    with audio_cb.prevent(Checkbox.Changed):
                        audio_cb.value = True
            except NoMatches:
                pass

        self.sync_to_config()

        if cid == ids.OPT_UNSHARE_USER:
            self._sync_user_visibility()
            self.update_home_overlay_label()
        elif cid == ids.OPT_OVERLAY_HOME:
            self.update_home_overlay_label()
            self.post_message(HomeOverlayToggled(event.value))

        self.post_message(ConfigChanged())

    @on(Input.Changed)
    def _on_input_changed(self, event: Input.Changed) -> None:
        event.stop()
        if not self._synced:
            return
        if event.input.id == ids.OPT_HOSTNAME and event.value.strip():
            try:
                uts_ns = self.query_one(css(ids.OPT_UNSHARE_UTS), Checkbox)
                if not uts_ns.value:
                    with uts_ns.prevent(Checkbox.Changed):
                        uts_ns.value = True
            except NoMatches:
                pass

        self.sync_to_config()

        if event.input.id in (ids.OPT_UID, ids.OPT_USERNAME):
            self._sync_user_visibility()
            self.update_home_overlay_label()

        self.post_message(ConfigChanged())
