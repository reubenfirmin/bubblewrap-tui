"""Textual pilot tests for CompartmentInspectorScreen (T11)."""

from __future__ import annotations

import json
import signal
from pathlib import Path
from unittest.mock import patch

import pytest
from textual.widgets import Checkbox, DataTable, Input, Select, Static, TabbedContent

from bui.core.default_profiles import ensure_profiles_initialized
from bui.core.compartments import create_compartment, load_compartment
from bui.core.desktop import list_managed_desktop_entries
from bui.core.model import SandboxConfig
from bui.core.profiles import Profile
from bui.core.runtime import RunningInstance, register_running_instance
from bui.manager.app import CompartmentManagerApp
from bui.manager.inspector import CompartmentInspectorScreen


from helpers.procfs import write_fake_proc as _write_fake_proc
from unittest.mock import MagicMock
from bui.cli import net as net_cli
import os
from textual.app import App
from textual.widgets import OptionList
from bui.core.model.bound_directory import BoundDirectory
from bui.manager.inspector_modals import AddMountModal
from bui.manager.modals import NewCompartmentModal
from bui.manager.path_suggest import collect_path_suggestions, format_path_suggestion


def _seed_running_compartment(
    tmp_path: Path,
    *,
    comp_root: Path,
    running_dir: Path,
    proc_root: Path,
    name: str = "antigravity",
    policy: str = "untrusted",
    detached: bool = False,
) -> Path:
    comp = create_compartment(name, policy=policy, color="purple", base_dir=comp_root)
    (comp.get_home_dir(comp_root) / "settings.json").write_text('{"ok": true}')

    _write_fake_proc(proc_root, pid=6001, ppid=1, name="bwrap", cmdline=["bwrap", "--", "app"])
    _write_fake_proc(proc_root, pid=6002, ppid=6001, name="app", cmdline=["/opt/app/bin"], ns_pid=1)

    cg_dir = tmp_path / f"bui-{name}-i1.scope"
    cg_dir.mkdir(exist_ok=True)
    (cg_dir / "cgroup.procs").write_text("6001\n6002\n")
    (cg_dir / "memory.current").write_text(str(32 * 1024 * 1024))
    (cg_dir / "cpu.stat").write_text("usage_usec 800000\n")
    (cg_dir / "cgroup.freeze").write_text("0\n")

    register_running_instance(
        RunningInstance(
            instance_id="i1",
            compartment=name,
            command=["/opt/app/bin"],
            root_pid=6001,
            cgroup_path=str(cg_dir),
            detached=detached,
            network_mode="filter",
        ),
        running_dir=running_dir,
    )
    return cg_dir


class TestCompartmentInspectorUI:
    """End-to-end Textual pilot tests for all 4 Inspector tabs and modals."""

    @pytest.mark.asyncio
    async def test_processes_tab_shows_tree_and_kills_selected_pid(self, tmp_path):
        comp_root = tmp_path / "compartments"
        running_dir = tmp_path / "running"
        proc_root = tmp_path / "proc"
        _seed_running_compartment(
            tmp_path, comp_root=comp_root, running_dir=running_dir, proc_root=proc_root
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=tmp_path / "profiles",
            applications_dir=tmp_path / "apps",
            bin_dir=tmp_path / "bin",
            icons_dir=tmp_path / "icons",
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 35)) as pilot:
            await pilot.pause()
            # Press 'i' to open Inspector
            await pilot.press("i")
            await pilot.pause()
            assert isinstance(app.screen, CompartmentInspectorScreen)

            proc_table = app.screen.query_one("#proc-table", DataTable)
            assert proc_table.row_count == 2
            assert [p.pid for _, p in app.screen._proc_rows] == [6001, 6002]

            with patch("bui.manager.services.kill_pid_in_instance") as mock_kill_pid:
                await pilot.click("#btn-kill-pid")
                await pilot.pause()
                await pilot.click("#confirm-ok-btn")
                await pilot.pause()
                mock_kill_pid.assert_called_once()
                assert mock_kill_pid.call_args[0][1] == 6001
                assert mock_kill_pid.call_args.kwargs["sig"] == signal.SIGTERM

            # Escape returns to dashboard
            await pilot.press("escape")
            await pilot.pause()
            assert not isinstance(app.screen, CompartmentInspectorScreen)

    @pytest.mark.asyncio
    async def test_apps_tab_sandbox_app_picker_and_remove(self, tmp_path):
        comp_root = tmp_path / "compartments"
        host_apps = tmp_path / "host_apps"
        user_apps = tmp_path / "user_apps"
        icons_dir = tmp_path / "icons"
        host_apps.mkdir()

        (host_apps / "chatgpt.desktop").write_text(
            "[Desktop Entry]\nType=Application\nName=ChatGPT Desktop\nExec=/opt/chatgpt/app %U\nComment=AI Assistant\n"
        )
        (host_apps / "firefox.desktop").write_text(
            "[Desktop Entry]\nType=Application\nName=Firefox\nExec=/usr/bin/firefox %U\nComment=Browser\n"
        )
        create_compartment("ai", policy="ai-gui-electron", base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            applications_dir=user_apps,
            bin_dir=tmp_path / "bin",
            icons_dir=icons_dir,
            host_desktop_dirs=[host_apps],
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 35)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()

            # Switch to Apps & Launchers tab
            app.screen.query_one("#inspector-tabs", TabbedContent).active = "tab-apps"
            await pilot.pause()

            # Open searchable host app picker
            await pilot.click("#btn-sandbox-app")
            await pilot.pause()
            app.screen.query_one("#app-search-input", Input).value = "chatgpt"
            await pilot.pause()
            host_table = app.screen.query_one("#host-apps-table", DataTable)
            assert host_table.row_count == 1

            await pilot.click("#app-picker-add-btn")
            await pilot.pause()

            managed = list_managed_desktop_entries(compartment="ai", applications_dir=user_apps)
            assert [m.entry_id for m in managed] == ["bui-ai-chatgpt"]
            assert app.screen.query_one("#launchers-table", DataTable).row_count == 1

            # Remove launcher
            await pilot.click("#btn-remove-launcher")
            await pilot.pause()
            assert list_managed_desktop_entries(compartment="ai", applications_dir=user_apps) == []
            assert app.screen.query_one("#launchers-table", DataTable).row_count == 0

    @pytest.mark.asyncio
    async def test_storage_policy_editor_and_restart_required_flow(self, tmp_path, monkeypatch):
        comp_root = tmp_path / "compartments"
        running_dir = tmp_path / "running"
        proc_root = tmp_path / "proc"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)

        _seed_running_compartment(
            tmp_path,
            comp_root=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            name="antigravity",
            policy="untrusted",
            detached=True,
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=profiles_dir,
            applications_dir=tmp_path / "apps",
            bin_dir=tmp_path / "bin",
            icons_dir=tmp_path / "icons",
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()

            # Restart banner starts hidden
            assert "hidden" in app.screen.query_one("#restart-banner").classes

            # Switch to Storage & Mounts tab and add a mount
            app.screen.query_one("#inspector-tabs", TabbedContent).active = "tab-storage"
            await pilot.pause()
            assert "1 file(s)" in str(app.screen.query_one("#home-usage", Static).render())

            await pilot.click("#btn-add-mount")
            await pilot.pause()
            app.screen.query_one("#mount-path-input", Input).value = str(tmp_path / "proj")
            app.screen.query_one("#mount-rw-checkbox", Checkbox).value = True
            await pilot.click("#mount-ok-btn")
            await pilot.pause()

            loaded = load_compartment("antigravity", base_dir=comp_root)
            assert len(loaded.bound_dirs) == 1
            assert loaded.bound_dirs[0].readonly is False
            # Modifying mounts on a running compartment triggers Restart Required banner!
            assert "hidden" not in app.screen.query_one("#restart-banner").classes

            # Switch to Policy tab (click the tab header like a user) and open PolicyEditorModal
            await pilot.click("#--content-tab-tab-policy")
            await pilot.pause()
            await pilot.click("#btn-edit-base-profile")
            await pilot.pause()
            # Toggle /dev/shm in the embedded bui.tui sandbox tab and save
            app.screen.query_one("#opt-shm", Checkbox).value = True
            await pilot.click("#policy-editor-save-btn")
            await pilot.pause()

            cfg, _ = Profile(profiles_dir / "untrusted.json").load(["true"])
            assert cfg.vfs.mount_shm is True

            # Click Restart Now -> opens pre-restart effective permissions confirmation modal (#324)
            with patch("bui.core.runtime.lifecycle.os.kill"), \
                 patch.object(app, "_spawn_launcher") as mock_spawn:
                await pilot.click("#btn-restart-compartment")
                await pilot.pause()
                confirm_msg = str(app.screen.query_one("#confirm-message", Static).render())
                assert "Writable host paths:" in confirm_msg
                assert "Managed secrets:" in confirm_msg
                await pilot.click("#confirm-ok-btn")
                await pilot.pause()
                mock_spawn.assert_called_once_with("antigravity", ["/opt/app/bin"], detach=True)
            assert "hidden" in app.screen.query_one("#restart-banner").classes

    @pytest.mark.asyncio
    async def test_interactive_shell_hides_restart_now_button(self, tmp_path):
        comp_root = tmp_path / "compartments"
        running_dir = tmp_path / "running"
        proc_root = tmp_path / "proc"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)

        # detached=False simulates an attached interactive `bui shell` session
        _seed_running_compartment(
            tmp_path,
            comp_root=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            name="tuneconsole",
            policy="ai-cli",
            detached=False,
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            app.push_screen(CompartmentInspectorScreen("tuneconsole"))
            await pilot.pause()

            # Add a mount to trigger RestartRequired on the attached shell
            app.screen.query_one("#inspector-tabs", TabbedContent).active = "tab-storage"
            await pilot.pause()
            await pilot.click("#btn-add-mount")
            await pilot.pause()
            app.screen.query_one("#mount-path-input", Input).value = str(tmp_path / "proj")
            await pilot.click("#mount-ok-btn")
            await pilot.pause()

            banner = app.screen.query_one("#restart-banner")
            restart_btn = app.screen.query_one("#btn-restart-compartment")
            banner_text = str(app.screen.query_one("#restart-banner-text", Static).render())

            assert "hidden" not in banner.classes
            assert "hidden" in restart_btn.classes
            assert "reopen your running shell" in banner_text

    @pytest.mark.asyncio
    async def test_async_home_usage_worker_updates_storage_tab_without_blocking(self, tmp_path):
        comp_root = tmp_path / "compartments"
        comp = create_compartment("big-ai", policy="ai-cli", base_dir=comp_root)
        (comp.get_home_dir(comp_root) / "a.txt").write_text("hello")
        (comp.get_home_dir(comp_root) / "b.txt").write_text("world")

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            refresh_interval=10.0,  # Enable async worker paths
        )
        async with app.run_test(size=(120, 35)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            usage_text = str(app.screen.query_one("#home-usage", Static).render())
            assert "2 file(s)" in usage_text

    @pytest.mark.asyncio
    async def test_policy_editor_modal_exposes_all_profile_tabs(self, tmp_path):
        """Edit Base Profile opens the full multi-tab ProfileEditorTabs (T35/T39)."""
        from bui.tui.ui import ProfileEditorTabs

        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        create_compartment("devbox", policy="untrusted", base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await pilot.click("#--content-tab-tab-policy")
            await pilot.pause()
            await pilot.click("#btn-edit-base-profile")
            await pilot.pause()

            editor = app.screen.query_one(ProfileEditorTabs)
            tabs = editor.query_one("#config-tabs", TabbedContent)
            # Opens directly on Sandbox tab, with all 6 tabs available
            assert tabs.active == "sandbox-tab"

            # Edit Sandbox tab (/dev/shm and allow_x11 checkbox visibility/sync)
            app.screen.query_one("#opt-shm", Checkbox).value = True
            allow_x11_cb = app.screen.query_one("#opt-allow-x11", Checkbox)
            assert allow_x11_cb.value is False
            allow_x11_cb.value = True
            # Switch to Network tab and enable network access
            tabs.active = "network-tab"
            await pilot.pause()
            app.screen.query_one("#opt-net", Checkbox).value = True
            await pilot.pause()

            await pilot.click("#policy-editor-save-btn")
            await pilot.pause()

            cfg, _ = Profile(profiles_dir / "untrusted.json").load(["true"])
            assert cfg.vfs.mount_shm is True
            assert cfg.desktop.allow_x11 is True
            assert cfg.network.share_net is True

    @pytest.mark.asyncio
    async def test_dashboard_and_inspector_surface_active_display_mode(self, tmp_path):
        """Regression (#194): Manager summary bar and Inspector header show active display mode."""
        import os

        from bui.core.runtime import RunningInstance, register_running_instance

        comp_root = tmp_path / "compartments"
        rdir = tmp_path / "running"
        cg_dir = tmp_path / "gui.scope"
        cg_dir.mkdir()
        (cg_dir / "cgroup.procs").write_text(f"{os.getpid()}\n")
        create_compartment("gui-app", policy="untrusted", base_dir=comp_root)
        register_running_instance(
            RunningInstance(
                instance_id="disp0001",
                compartment="gui-app",
                command=["/bin/true"],
                root_pid=os.getpid(),
                cgroup_path=str(cg_dir),
                display_mode="wayland-sec+x11",
            ),
            running_dir=rdir,
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=rdir,
            proc_root=tmp_path / "proc",
            cgroup_root=tmp_path,
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 35)) as pilot:
            await pilot.pause()
            summary_text = str(app.query_one("#summary-bar", Static).render())
            assert "Display: Wayland+X11 (UNSAFE)" in summary_text
            await pilot.press("i")
            await pilot.pause()
            header_text = str(app.screen.query_one("#inspector-header", Static).render())
            assert "Display: Wayland+X11 (UNSAFE)" in header_text

    @pytest.mark.asyncio
    async def test_dashboard_responsive_columns_narrow_vs_wide(self, tmp_path):
        """Keep the Media shortcut in both compact and wide tables."""
        comp_root = tmp_path / "compartments"
        create_compartment("alpha", policy="untrusted", base_dir=comp_root)

        app_narrow = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        async with app_narrow.run_test(size=(80, 30)) as pilot:
            await pilot.pause()
            table = app_narrow.query_one("#compartments-table", DataTable)
            assert len(table.columns) == 8
            narrow_labels = [str(c.label) for c in table.columns.values()]
            assert "Media" in narrow_labels
            assert "Disk" in narrow_labels
            assert "Net ↓/↑" in narrow_labels
            assert app_narrow.screen.has_class("narrow")

        app_wide = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        async with app_wide.run_test(size=(120, 35)) as pilot:
            await pilot.pause()
            table = app_wide.query_one("#compartments-table", DataTable)
            assert len(table.columns) == 13
            col_labels = [str(c.label) for c in table.columns.values()]
            assert "Disk" in col_labels
            assert "Media" in col_labels
            assert not app_wide.screen.has_class("narrow")

    @pytest.mark.asyncio
    async def test_inspector_policy_tab_loopback_override_and_restart_banner(self, tmp_path):
        """Policy tab checkbox reflects base profile, saves per-compartment override, and flags restart."""
        comp_root = tmp_path / "compartments"
        running_dir = tmp_path / "running"
        proc_root = tmp_path / "proc"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)

        _seed_running_compartment(
            tmp_path,
            comp_root=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            name="webtest",
            policy="untrusted",
            detached=True,
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await pilot.click("#--content-tab-tab-policy")
            await pilot.pause()

            loopback_cb = app.screen.query_one("#insp-allow-loopback", Checkbox)
            # untrusted blocks loopback by default
            assert loopback_cb.value is False
            assert "hidden" in app.screen.query_one("#restart-banner").classes

            # Toggle Allow internal loopback on -> Save Overrides persists True & triggers restart banner
            loopback_cb.value = True
            await pilot.click("#btn-save-policy")
            await pilot.pause()

            saved = load_compartment("webtest", base_dir=comp_root)
            assert saved.network.allow_loopback is True
            assert "hidden" not in app.screen.query_one("#restart-banner").classes

            # Uncheck back to match untrusted default -> clears explicit override back to None (inherit)
            await pilot.pause(0.25)
            loopback_cb.value = False
            await pilot.click("#btn-save-policy")
            await pilot.pause()

            saved2 = load_compartment("webtest", base_dir=comp_root)
            assert saved2.network.allow_loopback is None

            # Switching base policy to ai-cli while inheriting automatically reflects ai-cli's True default
            app.screen.query_one("#insp-policy-select", Select).value = "ai-cli"
            await pilot.pause()
            assert loopback_cb.value is True

    @pytest.mark.asyncio
    async def test_inspector_left_right_arrows_cycle_tabs_and_respect_inputs(self, tmp_path):
        """Left/right arrows cycle inspector tabs (even from DataTable), wrapping around, while Inputs keep cursor keys."""
        from textual.widgets import Input, TabbedContent

        comp_root = tmp_path / "compartments"
        create_compartment("arrows", policy="untrusted", description="hello", base_dir=comp_root)
        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            tc = app.screen.query_one("#inspector-tabs", TabbedContent)
            assert tc.active == "tab-processes"

            # Works even when a DataTable has focus
            app.screen.query_one("#proc-table", DataTable).focus()
            await pilot.pause()
            await pilot.press("right")
            await pilot.pause()
            assert tc.active == "tab-network"

            # Left moves back and wraps around from tab-processes -> tab-policy
            await pilot.press("left")
            await pilot.pause()
            assert tc.active == "tab-processes"
            await pilot.press("left")
            await pilot.pause()
            assert tc.active == "tab-policy"

            # Inside an Input, left/right move the cursor instead of switching tabs
            desc = app.screen.query_one("#insp-description", Input)
            desc.focus()
            await pilot.pause()
            desc.cursor_position = 5
            await pilot.press("left")
            await pilot.pause()
            assert tc.active == "tab-policy"
            assert desc.cursor_position == 4
            await pilot.press("right")
            await pilot.pause()
            assert tc.active == "tab-policy"
            assert desc.cursor_position == 5

    @pytest.mark.asyncio
    async def test_inspector_compact_header_single_line_in_narrow_mode(self, tmp_path):
        """Narrow inspector renders a single-line compact header with no wrapping."""
        comp_root = tmp_path / "compartments"
        create_compartment("my-project", policy="ai-cli", base_dir=comp_root)
        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        async with app.run_test(size=(85, 30)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            assert app.screen.has_class("narrow")
            hdr = app.screen.query_one("#inspector-header", Static)
            assert hdr.outer_size.height == 2
            assert hdr.content_size.height == 1
            rendered = hdr.render()
            assert "\n" not in str(rendered)
            assert "my-project | ai-cli |" in str(rendered)

    @pytest.mark.asyncio
    async def test_compact_mode_slims_bottom_buttons_across_inspector_and_modals(self, tmp_path):
        """All Inspector tabs, modals, and editor screens slim bottom buttons to height 1 in compact mode."""
        from textual.widgets import Button
        from bui.core.desktop.pipewire_media import MediaPolicyStatus
        from bui.manager.inspector_modals import ExposePortModal
        from bui.manager.modals import ConfirmActionModal, NewCompartmentModal
        from bui.tui.app import BubblewrapTUI
        from bui.tui.ui.modals import SaveProfileModal

        comp_root = tmp_path / "compartments"
        create_compartment("my-project", policy="ai-cli", base_dir=comp_root)
        # Deterministic media snapshot so host WirePlumber setup cannot hide #btn-media-setup (#276).
        deterministic_media = (
            MediaPolicyStatus(
                pipewire_available=True,
                pw_container_available=True,
                pw_metadata_available=True,
                wireplumber_version=(0, 5, 8),
                policy_files_installed=False,
                policy_active=False,
            ),
            None,
            None,
        )
        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        with (
            patch("bui.manager.inspector.read_media_snapshot", return_value=deterministic_media),
            patch("bui.manager.services.read_media_snapshot", return_value=deterministic_media),
        ):
            async with app.run_test(size=(85, 30)) as pilot:
                await pilot.pause()
                # Dashboard bottom buttons
                assert app.query_one("#btn-new", Button).outer_size.height == 1

                # NewCompartmentModal bottom buttons
                from textual.widgets import Checkbox, Input, Select

                app.push_screen(NewCompartmentModal(["ai-cli"]))
                await pilot.pause()
                assert app.screen.has_class("compact")
                assert app.screen.query_one("#new-comp-create-btn", Button).outer_size.height == 1
                assert app.screen.query_one("#new-comp-disposable", Checkbox).outer_size.height == 1
                assert app.screen.query_one("#new-comp-name", Input).outer_size.height == 1
                assert app.screen.query_one("#new-comp-policy", Select).outer_size.height == 1
                await pilot.press("escape")
                await pilot.pause()

                # ConfirmActionModal bottom buttons
                app.push_screen(ConfirmActionModal("Title", "Body"))
                await pilot.pause()
                assert app.screen.has_class("compact")
                assert app.screen.query_one("#confirm-ok-btn", Button).outer_size.height == 1
                await pilot.press("escape")
                await pilot.pause()

                # Inspector tabs bottom buttons
                await pilot.press("i")
                await pilot.pause()
                assert app.screen.has_class("compact")
                for tab_id, btn_id in (
                    ("tab-processes", "#btn-kill-pid"),
                    ("tab-network", "#btn-net-toggle-cut"),
                    ("tab-apps", "#btn-sandbox-app"),
                    ("tab-storage", "#btn-add-mount"),
                    ("tab-secrets", "#btn-add-secret"),
                    ("tab-policy", "#btn-save-policy"),
                    ("tab-media", "#btn-media-setup"),
                ):
                    app.screen.query_one("#inspector-tabs").active = tab_id
                    await pilot.pause()
                    assert app.screen.query_one(btn_id, Button).outer_size.height == 1, f"{tab_id} {btn_id}"
                    if tab_id == "tab-network":
                        assert app.screen.query_one("#net-persist-checkbox", Checkbox).outer_size.height == 1
                    elif tab_id == "tab-policy":
                        assert app.screen.query_one("#insp-disposable", Checkbox).outer_size.height == 1
                        assert app.screen.query_one("#insp-allow-loopback", Checkbox).outer_size.height == 1
                        assert app.screen.query_one("#insp-description", Input).outer_size.height == 1
                        assert app.screen.query_one("#insp-policy-select", Select).outer_size.height == 1

                # ExposePortModal bottom buttons
                app.push_screen(ExposePortModal(sandbox_port=8080, host_port=8080))
                await pilot.pause()
                assert app.screen.has_class("compact")
                assert app.screen.query_one("#expose-port-ok-btn", Button).outer_size.height == 1

        # Policy/sandbox editor TUI footer and modal buttons
        tui_app = BubblewrapTUI(command=["bash"])
        async with tui_app.run_test(size=(85, 30)) as pilot:
            await pilot.pause()
            assert tui_app.screen.has_class("compact")
            assert tui_app.query_one("#execute-btn", Button).outer_size.height == 1
            assert tui_app.query_one("#cancel-btn", Button).outer_size.height == 1
            tui_app.push_screen(SaveProfileModal())
            await pilot.pause()
            assert tui_app.screen.has_class("compact")
            assert tui_app.screen.query_one("#save-btn", Button).outer_size.height == 1
            assert tui_app.screen.query_one("#cancel-btn", Button).outer_size.height == 1
            assert tui_app.screen.query_one(Input).outer_size.height == 1

    @pytest.mark.asyncio
    async def test_policy_editor_buttons_and_rows_slim_in_small_terminal(self, tmp_path):
        """Policy editor (standalone BubblewrapTUI and PolicyEditorModal) slims controls at 80x24."""
        from pathlib import Path
        from textual.widgets import Button, Checkbox
        from bui.core.model import BoundDirectory, OverlayConfig, SandboxConfig
        from bui.core.profiles import Profile
        from bui.manager.inspector_modals import PolicyEditorModal
        from bui.tui.app import BubblewrapTUI
        from bui.tui.ui.widgets import BoundDirItem

        sample_dir = tmp_path / "sample-dir"
        sample_dir.mkdir()
        ov_src = tmp_path / "ov-src"
        ov_src.mkdir()
        ov_write = tmp_path / "ov-write"
        ov_write.mkdir()
        cfg = SandboxConfig(
            command=["/usr/bin/python3", "-m", "http.server", "--directory", "/home/user/very/long/path"],
            bound_dirs=[BoundDirectory(path=sample_dir, readonly=True)],
            overlays=[OverlayConfig(mode="persistent", source=str(ov_src), dest="/workspace/cache", write_dir=str(ov_write))],
        )
        tui_app = BubblewrapTUI(command=cfg.command, config=cfg)
        async with tui_app.run_test(size=(75, 24)) as pilot:
            await pilot.pause()
            assert tui_app.query_one("#header-container").outer_size.height == 1
            assert tui_app.query_one("#header-title").outer_size.height == 1
            for tab_id, btn_ids in (
                ("dirs-tab", ("#parent-dir-btn", "#add-dir-btn", "#add-path-btn")),
                ("env-tab", ("#add-env-btn", "#toggle-clear-btn")),
                ("sandbox-tab", ("#dev-mode-btn",)),
                ("overlays-tab", ("#add-overlay-btn",)),
            ):
                tui_app.query_one("#config-tabs").active = tab_id
                await pilot.pause()
                for btn_id in btn_ids:
                    assert tui_app.query_one(btn_id, Button).outer_size.height == 1, btn_id
                if tab_id == "dirs-tab":
                    assert tui_app.query_one("#path-input").outer_size.height == 1
                elif tab_id == "sandbox-tab":
                    cbs = list(tui_app.query("#sandbox-tab OptionCard Checkbox"))
                    assert cbs and cbs[0].outer_size.height == 1
                    sb_inputs = list(tui_app.query("#sandbox-tab .options-section Input"))
                    assert sb_inputs and sb_inputs[0].outer_size.height == 1
                elif tab_id == "overlays-tab":
                    mode_btn = tui_app.query_one("#overlays-tab .overlay-mode-btn", Button)
                    assert mode_btn.outer_size.height == 1
                    assert mode_btn.content_size.width >= len("persist")
                    assert "…" not in str(mode_btn.render())
                    assert "persist" in str(mode_btn.render())
            tui_app.query_one("#config-tabs").active = "dirs-tab"
            await pilot.pause()
            assert tui_app.query_one(BoundDirItem).outer_size.height == 1
            assert tui_app.query_one("#execute-btn", Button).outer_size.height == 1
            assert tui_app.query_one("#cancel-btn", Button).outer_size.height == 1

        # PolicyEditorModal inside CompartmentManagerApp at 80x24 + hidden inspector status
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        profiles_dir.mkdir(mode=0o700)
        profile_path = profiles_dir / "very-long-custom-sandbox-policy-name-for-tight-header-check.json"
        Profile(profile_path).save(cfg)
        create_compartment("my-project", policy=profile_path.stem, base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(75, 24)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            insp_status = app.screen.query_one("#inspector-status", Static)
            assert "Ready" not in str(insp_status.render())
            assert insp_status.has_class("hidden")

            app.push_screen(PolicyEditorModal(profile_path))
            await pilot.pause()
            assert app.screen.has_class("compact")
            assert app.screen.query_one(".modal-title").outer_size.height == 1
            for tab_id, btn_ids in (
                ("dirs-tab", ("#parent-dir-btn", "#add-dir-btn", "#add-path-btn")),
                ("env-tab", ("#add-env-btn", "#toggle-clear-btn")),
                ("sandbox-tab", ("#dev-mode-btn",)),
                ("overlays-tab", ("#add-overlay-btn",)),
            ):
                app.screen.query_one("#config-tabs").active = tab_id
                await pilot.pause()
                for btn_id in btn_ids:
                    assert app.screen.query_one(btn_id, Button).outer_size.height == 1, btn_id
                if tab_id == "dirs-tab":
                    assert app.screen.query_one("#path-input").outer_size.height == 1
                elif tab_id == "sandbox-tab":
                    cbs = list(app.screen.query("#sandbox-tab OptionCard Checkbox"))
                    assert cbs and cbs[0].outer_size.height == 1
                    sb_inputs = list(app.screen.query("#sandbox-tab .options-section Input"))
                    assert sb_inputs and sb_inputs[0].outer_size.height == 1
            assert app.screen.query_one("#policy-editor-cancel-btn", Button).outer_size.height == 1
            assert app.screen.query_one("#policy-editor-save-btn", Button).outer_size.height == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("width,expect_compact", [(104, True), (105, False)])
    async def test_compact_ui_width_boundary_across_inspector_editor_and_modal(
        self, tmp_path, width, expect_compact
    ):
        """Regression (#276): shared COMPACT_UI_WIDTH boundary (104 vs 105) matches across Inspector, editor, and modals."""
        from bui.manager.inspector_modals import ExposePortModal
        from bui.tui.app import BubblewrapTUI
        from bui.tui.ui.modals import SaveProfileModal
        from bui.tui.ui.responsive import COMPACT_UI_WIDTH
        from bui.tui.ui.tabs.environment import EnvironmentTab, env_column_count_for_width

        assert COMPACT_UI_WIDTH == 105
        assert env_column_count_for_width(width) == (2 if expect_compact else 3)

        comp_root = tmp_path / "compartments"
        create_compartment("my-project", policy="ai-cli", base_dir=comp_root)
        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        async with app.run_test(size=(width, 32)) as pilot:
            await pilot.pause()
            assert app.screen.has_class("compact") is expect_compact

            # Inspector inherits boundary on mount and header rendering
            await pilot.press("i")
            await pilot.pause()
            assert app.screen.has_class("compact") is expect_compact
            assert app.screen.has_class("narrow") is expect_compact
            hdr_text = str(app.screen.query_one("#inspector-header", Static).render())
            if expect_compact:
                assert "my-project | ai-cli |" in hdr_text
                assert "Policy:" not in hdr_text
            else:
                assert "Policy: ai-cli" in hdr_text

            # Pushed modal inherits the exact same boundary
            app.push_screen(ExposePortModal(sandbox_port=8080, host_port=8080))
            await pilot.pause()
            assert app.screen.has_class("compact") is expect_compact

        # Policy editor and pushed modal share the exact same boundary
        tui_app = BubblewrapTUI(command=["bash"])
        async with tui_app.run_test(size=(width, 32)) as pilot:
            await pilot.pause()
            assert tui_app.screen.has_class("compact") is expect_compact
            env_tab = tui_app.query_one(EnvironmentTab)
            assert env_tab.num_columns == (2 if expect_compact else 3)

            tui_app.push_screen(SaveProfileModal())
            await pilot.pause()
            assert tui_app.screen.has_class("compact") is expect_compact

    @pytest.mark.asyncio
    @pytest.mark.parametrize("modal_kind", ["add_mount", "new_compartment"])
    async def test_mount_modals_debounced_async_suggestions_discard_stale_scans(
        self, tmp_path, modal_kind
    ):
        """Regression (#212): both mount modals scan off the UI thread, stay responsive while slow
        scans block, and discard stale results when a newer query finishes first."""
        import asyncio
        import threading
        from textual.app import App
        from textual.widgets import OptionList
        from bui.manager import path_suggest
        from bui.manager.inspector_modals import AddMountModal
        from bui.manager.modals import NewCompartmentModal
        from bui.manager.path_suggest import PathSuggestion

        fake_home = tmp_path / "home"
        fake_home.mkdir()
        ui_thread_id = threading.get_ident()
        slow_started = threading.Event()
        release_slow = threading.Event()
        scan_threads: list[int] = []

        def _fake_collect(raw_input: str, *, home_dir=None, max_results=30):
            scan_threads.append(threading.get_ident())
            if raw_input == "~/slow":
                slow_started.set()
                release_slow.wait(timeout=5.0)
                return (
                    [PathSuggestion("~/slow_dir/", fake_home / "slow_dir", "slow_dir", True)],
                    None,
                )
            if raw_input == "~/fast":
                return (
                    [PathSuggestion("~/fast_dir/", fake_home / "fast_dir", "fast_dir", True)],
                    None,
                )
            return ([], None)

        class _Host(App):
            pass

        app = _Host()
        with patch.object(path_suggest, "collect_path_suggestions", side_effect=_fake_collect):
            async with app.run_test(size=(110, 34)) as pilot:
                if modal_kind == "add_mount":
                    modal = AddMountModal(home_dir=fake_home, debounce_seconds=0.02)
                    input_id = "#mount-path-input"
                    list_id = "#mount-path-suggestions"
                else:
                    modal = NewCompartmentModal(
                        ["untrusted"], home_dir=fake_home, debounce_seconds=0.02
                    )
                    input_id = "#new-comp-mount"
                    list_id = "#new-comp-mount-suggestions"

                app.push_screen(modal)
                await pilot.pause()

                path_input = modal.query_one(input_id, Input)
                opt_list = modal.query_one(list_id, OptionList)

                # Trigger slow first scan
                path_input.value = "~/slow"
                for _ in range(100):
                    if slow_started.is_set():
                        break
                    await asyncio.sleep(0.01)
                assert slow_started.is_set(), "Slow scan did not start in background worker"

                # Typing remains responsive while slow scan is still blocked
                path_input.value = "~/fast"
                for _ in range(100):
                    if opt_list.option_count == 1 and "fast_dir" in str(opt_list.get_option_at_index(0).prompt):
                        break
                    await asyncio.sleep(0.01)
                    await pilot.pause()
                assert opt_list.option_count == 1
                assert "fast_dir" in str(opt_list.get_option_at_index(0).prompt)

                # Release the slow scan so it finishes LAST; its stale result must be discarded
                release_slow.set()
                await app.workers.wait_for_complete()
                await pilot.pause()

                assert opt_list.option_count == 1
                rendered = str(opt_list.get_option_at_index(0).prompt)
                assert "fast_dir" in rendered
                assert "slow_dir" not in rendered
                assert scan_threads and all(tid != ui_thread_id for tid in scan_threads)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("modal_kind", ["add_mount", "new_compartment"])
    async def test_mount_modals_invalidate_stale_suggestions_for_tab_click_and_keyboard(
        self, tmp_path, modal_kind
    ):
        """Regression (#212): changing input invalidates prior suggestions immediately so Tab, click,
        and arrow/Enter selection can never apply an outdated path while the new scan is pending."""
        import asyncio
        import threading
        from textual.widgets.option_list import Option
        from bui.manager import path_suggest
        from bui.manager.path_suggest import PathSuggestion

        fake_home = tmp_path / "home"
        fake_home.mkdir()
        new_started = threading.Event()
        release_new = threading.Event()

        def _fake_collect(raw_input: str, *, home_dir=None, max_results=30):
            if raw_input == "~/old":
                return (
                    [PathSuggestion("~/old_dir/", fake_home / "old_dir", "old_dir", True)],
                    None,
                )
            if raw_input == "~/new":
                new_started.set()
                release_new.wait(timeout=5.0)
                return (
                    [PathSuggestion("~/new_dir/", fake_home / "new_dir", "new_dir", True)],
                    None,
                )
            return ([], None)

        class _Host(App):
            pass

        app = _Host()
        with patch.object(path_suggest, "collect_path_suggestions", side_effect=_fake_collect):
            async with app.run_test(size=(110, 34)) as pilot:
                if modal_kind == "add_mount":
                    modal = AddMountModal(home_dir=fake_home, debounce_seconds=0.02)
                    input_id = "#mount-path-input"
                    list_id = "#mount-path-suggestions"
                else:
                    modal = NewCompartmentModal(
                        ["untrusted"], home_dir=fake_home, debounce_seconds=0.02
                    )
                    input_id = "#new-comp-mount"
                    list_id = "#new-comp-mount-suggestions"

                app.push_screen(modal)
                await pilot.pause()

                path_input = modal.query_one(input_id, Input)
                opt_list = modal.query_one(list_id, OptionList)
                path_input.focus()

                # 1. Let lookup for ~/old finish with ~/old_dir/ highlighted
                path_input.value = "~/old"
                for _ in range(100):
                    if opt_list.option_count == 1 and "old_dir" in str(opt_list.get_option_at_index(0).prompt):
                        break
                    await asyncio.sleep(0.01)
                    await pilot.pause()
                assert opt_list.option_count == 1
                assert "old_dir" in str(opt_list.get_option_at_index(0).prompt)

                # 2. Type ~/new and hold its lookup open
                path_input.value = "~/new"
                await pilot.pause()
                for _ in range(100):
                    if new_started.is_set():
                        break
                    await asyncio.sleep(0.01)
                assert new_started.is_set()

                # Stale options were invalidated immediately on input change
                assert opt_list.option_count == 0
                assert modal._path_suggester.is_current("~/new") is False

                # 3. Tab, Down+Tab, and synthetic OptionSelected click CANNOT revert input to ~/old_dir/
                path_input.focus()
                await pilot.press("down")
                await pilot.press("tab")
                await pilot.pause()
                assert path_input.value == "~/new"

                opt_list.post_message(OptionList.OptionSelected(opt_list, Option("stale", id="0"), 0))
                await pilot.pause()
                assert path_input.value == "~/new"

                # 4. Once ~/new finishes, ~/new_dir/ appears and Tab completes it
                release_new.set()
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert opt_list.option_count == 1
                assert "new_dir" in str(opt_list.get_option_at_index(0).prompt)
                path_input.focus()
                await pilot.press("tab")
                await pilot.pause()
                assert path_input.value == "~/new_dir/"


# ---------------------------------------------------------------------------
# Inspector save isolation regressions (policy, loopback checkbox, mounts)
# ---------------------------------------------------------------------------


class TestInspectorSaveIsolationRegressions:
    """Inspector saves preserve concurrent CLI unexpose and sibling tab state."""

    @pytest.mark.asyncio
    async def test_inspector_policy_save_does_not_revert_cli_unexpose(self, tmp_path):
        """Regression (#225): unrelated Inspector description save must not restore a port removed via CLI."""
        from textual.widgets import Input
        from bui.cli.net import _unpersist_expose_port
        from bui.core.compartments import create_compartment, load_compartment
        from bui.core.compartments.model import NetworkOverrides
        from bui.manager.app import CompartmentManagerApp

        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        profiles_dir.mkdir(mode=0o700)
        create_compartment(
            "web",
            policy="untrusted",
            network=NetworkOverrides(expose_ports=[8080]),
            description="initial",
            base_dir=comp_root,
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await pilot.click("#--content-tab-tab-policy")
            await pilot.pause()

            # Remove persisted port 8080 via CLI helper while Inspector is open
            assert _unpersist_expose_port("web", 8080, base_dir=comp_root) is True
            assert load_compartment("web", base_dir=comp_root).network.expose_ports == []

            # Edit only description and click Save in Inspector
            app.screen.query_one("#insp-description", Input).value = "updated desc"
            await pilot.click("#btn-save-policy")
            await pilot.pause()

        final = load_compartment("web", base_dir=comp_root)
        assert final.description == "updated desc"
        assert final.network.expose_ports == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("initial_override", [None, True, False])
    async def test_inspector_audit_loopback_checkbox_and_description_save(
        self, tmp_path, initial_override
    ):
        """Regression (#219): Audit loopback checkbox reflects baseline and description-only save preserves explicit overrides."""
        from textual.widgets import Checkbox, Input
        from bui.core.compartments import apply_compartment_to_config, create_compartment, load_compartment
        from bui.core.compartments.model import NetworkOverrides
        from bui.core.net.iptables import is_loopback_cidr
        from bui.core.net.pasta_exec import _build_audit_baseline_filter
        from bui.core.profiles import Profile
        from bui.manager.app import CompartmentManagerApp

        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        profiles_dir.mkdir(mode=0o700)

        cfg = SandboxConfig(command=["/usr/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "audit"
        cfg.network.ip_mode = "off"
        Profile(profiles_dir / "audit-base.json").save(cfg)

        create_compartment(
            "aud",
            policy="audit-base",
            network=NetworkOverrides(allow_loopback=initial_override),
            description="before",
            base_dir=comp_root,
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        expected_checked = initial_override is True
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await pilot.click("#--content-tab-tab-policy")
            await pilot.pause()

            cb = app.screen.query_one("#insp-allow-loopback", Checkbox)
            assert cb.value is expected_checked

            app.screen.query_one("#insp-description", Input).value = "after"
            await pilot.click("#btn-save-policy")
            await pilot.pause()

        saved = load_compartment("aud", base_dir=comp_root)
        assert saved.description == "after"
        assert saved.network.allow_loopback is initial_override

        applied_cfg = SandboxConfig(command=["/usr/bin/true"])
        applied_cfg.network.share_net = True
        applied_cfg.network.network_mode = "audit"
        applied_cfg.network.ip_mode = "off"
        apply_compartment_to_config(applied_cfg, saved, base_dir=comp_root)
        baseline = _build_audit_baseline_filter(allow_loopback=applied_cfg.network.allow_loopback)
        blocks_lo = any(is_loopback_cidr(c) for c in baseline.ip_filter.cidrs)
        assert blocks_lo is (not expected_checked)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "concurrent_mode",
        ["uncheck_in_second_inspector", "explicit_false_on_disk"],
    )
    async def test_two_inspectors_description_save_does_not_reenable_audit_loopback(
        self, tmp_path, concurrent_mode
    ):
        """Regression (#219): description-only save in stale Inspector A preserves B's loopback disable."""
        from textual.widgets import Checkbox, Input
        from bui.core.compartments import (
            apply_compartment_to_config,
            create_compartment,
            load_compartment,
            update_compartment,
        )
        from bui.core.compartments.model import NetworkOverrides
        from bui.core.net.iptables import is_loopback_cidr
        from bui.core.net.pasta_exec import _build_audit_baseline_filter
        from bui.core.profiles import Profile
        from bui.manager.app import CompartmentManagerApp

        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        profiles_dir.mkdir(mode=0o700)

        cfg = SandboxConfig(command=["/usr/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "audit"
        cfg.network.ip_mode = "off"
        Profile(profiles_dir / "audit-base.json").save(cfg)

        create_compartment(
            "aud",
            policy="audit-base",
            network=NetworkOverrides(allow_loopback=True),
            description="before",
            base_dir=comp_root,
        )

        app_a = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app_a.run_test(size=(120, 38)) as pilot_a:
            await pilot_a.pause()
            await pilot_a.press("i")
            await pilot_a.pause()
            await pilot_a.click("#--content-tab-tab-policy")
            await pilot_a.pause()

            cb_a = app_a.screen.query_one("#insp-allow-loopback", Checkbox)
            assert cb_a.value is True

            if concurrent_mode == "uncheck_in_second_inspector":
                app_b = CompartmentManagerApp(
                    base_dir=comp_root,
                    running_dir=tmp_path / "running",
                    proc_root=tmp_path / "proc",
                    profiles_dir=profiles_dir,
                    refresh_interval=0,
                )
                async with app_b.run_test(size=(120, 38)) as pilot_b:
                    await pilot_b.pause()
                    await pilot_b.press("i")
                    await pilot_b.pause()
                    await pilot_b.click("#--content-tab-tab-policy")
                    await pilot_b.pause()

                    cb_b = app_b.screen.query_one("#insp-allow-loopback", Checkbox)
                    assert cb_b.value is True
                    await pilot_b.click("#insp-allow-loopback")
                    await pilot_b.pause()
                    assert cb_b.value is False
                    await pilot_b.click("#btn-save-policy")
                    await pilot_b.pause()

                expected_override = None
                assert load_compartment("aud", base_dir=comp_root).network.allow_loopback is None
            else:
                def _set_false(fresh):
                    fresh.network.allow_loopback = False

                update_compartment("aud", _set_false, base_dir=comp_root)
                expected_override = False
                assert load_compartment("aud", base_dir=comp_root).network.allow_loopback is False

            # Inspector A modifies ONLY description and saves without touching loopback
            app_a.screen.query_one("#insp-description", Input).value = "after"
            await pilot_a.click("#btn-save-policy")
            await pilot_a.pause()

            assert cb_a.value is False

        saved = load_compartment("aud", base_dir=comp_root)
        assert saved.description == "after"
        assert saved.network.allow_loopback is expected_override

        applied_cfg = SandboxConfig(command=["/usr/bin/true"])
        applied_cfg.network.share_net = True
        applied_cfg.network.network_mode = "audit"
        applied_cfg.network.ip_mode = "off"
        apply_compartment_to_config(applied_cfg, saved, base_dir=comp_root)
        baseline = _build_audit_baseline_filter(allow_loopback=applied_cfg.network.allow_loopback)
        assert any(is_loopback_cidr(c) and "." in c for c in baseline.ip_filter.cidrs)
        assert any(is_loopback_cidr(c) and ":" in c for c in baseline.ip_filter.cidrs)

    @pytest.mark.asyncio
    async def test_inspector_storage_mounts_do_not_revert_cli_unexpose_or_stale_replace(self, tmp_path):
        """Regression (#225): Add/Remove Mount preserve CLI port removals and reject stale saves after delete+recreate."""
        from textual.widgets import Input
        from bui.cli.net import _unpersist_expose_port
        from bui.core.compartments import (
            CompartmentError,
            create_compartment,
            destroy_compartment,
            load_compartment,
            save_compartment,
        )
        from bui.core.compartments.model import NetworkOverrides
        from bui.core.model.bound_directory import BoundDirectory
        from bui.manager.app import CompartmentManagerApp

        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        profiles_dir.mkdir(mode=0o700)
        mount_a = tmp_path / "mount-a"
        mount_b = tmp_path / "mount-b"
        mount_a.mkdir()
        mount_b.mkdir()

        create_compartment(
            "web",
            policy="untrusted",
            bound_dirs=[BoundDirectory(path=mount_a, readonly=True)],
            network=NetworkOverrides(expose_ports=[8080]),
            description="orig",
            base_dir=comp_root,
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await pilot.click("#--content-tab-tab-storage")
            await pilot.pause()

            # Remove persisted port 8080 via CLI while Storage tab is open
            assert _unpersist_expose_port("web", 8080, base_dir=comp_root) is True
            assert load_compartment("web", base_dir=comp_root).network.expose_ports == []

            # Add Mount must keep expose_ports == []
            await pilot.click("#btn-add-mount")
            await pilot.pause()
            app.screen.query_one("#mount-path-input", Input).value = str(mount_b)
            await pilot.click("#mount-ok-btn")
            await pilot.pause()
            after_add = load_compartment("web", base_dir=comp_root)
            assert after_add.network.expose_ports == []
            assert len(after_add.bound_dirs) == 2

            # Remove Mount must keep expose_ports == []
            await pilot.click("#btn-remove-mount")
            await pilot.pause()
            after_rm = load_compartment("web", base_dir=comp_root)
            assert after_rm.network.expose_ports == []
            assert len(after_rm.bound_dirs) == 1

            # Delete & recreate same name while Inspector still holds stale media_id
            stale_comp = load_compartment("web", base_dir=comp_root)
            destroy_compartment("web", base_dir=comp_root, bin_dir=tmp_path / "bin")
            replacement = create_compartment(
                "web",
                policy="untrusted",
                description="replacement",
                network=NetworkOverrides(expose_ports=[9090]),
                base_dir=comp_root,
            )
            assert replacement.media_id != stale_comp.media_id

            # Direct save_compartment with stale identity must fail closed
            with pytest.raises(CompartmentError, match="identity changed"):
                save_compartment(stale_comp, base_dir=comp_root)

            # Stale Inspector Remove Mount must refuse to overwrite replacement
            await pilot.click("#btn-remove-mount")
            await pilot.pause()
            # Stale Inspector Policy save must refuse to overwrite replacement
            await pilot.click("#--content-tab-tab-policy")
            await pilot.pause()
            app.screen.query_one("#insp-description", Input).value = "stale-write"
            await pilot.click("#btn-save-policy")
            await pilot.pause()

        on_disk = load_compartment("web", base_dir=comp_root)
        assert on_disk.media_id == replacement.media_id
        assert on_disk.description == "replacement"
        assert on_disk.network.expose_ports == [9090]

# ---------------------------------------------------------------------------
# Filesystem path autosuggest in AddMountModal & NewCompartmentModal (#212)
# ---------------------------------------------------------------------------


class TestPathAutosuggest:
    """#212: filesystem path autosuggest in AddMountModal and NewCompartmentModal."""

    def test_collect_path_suggestions_tilde_prefix_drill_dotfiles_and_errors(self, tmp_path):
        fake_home = tmp_path / "home"
        (fake_home / "projects" / "alpha").mkdir(parents=True)
        (fake_home / "projects" / "beta.txt").write_text("hi")
        (fake_home / "notes.md").write_text("note")
        (fake_home / ".secret_dir").mkdir()

        # Empty input lists home entries with dirs before files, hiding dotfiles
        items, hint = collect_path_suggestions("", home_dir=fake_home)
        assert hint is None
        assert [i.display_path for i in items] == ["~/projects/", "~/notes.md"]
        assert items[0].is_dir is True
        assert items[1].is_dir is False
        assert "[dir ]" in str(format_path_suggestion(items[0]))
        assert "[file]" in str(format_path_suggestion(items[1]))

        # Prefix match under ~
        items_pro, _ = collect_path_suggestions("~/pro", home_dir=fake_home)
        assert [i.display_path for i in items_pro] == ["~/projects/"]

        # Trailing slash drills into subdirectory
        items_sub, _ = collect_path_suggestions("~/projects/", home_dir=fake_home)
        assert [i.display_path for i in items_sub] == ["~/projects/alpha/", "~/projects/beta.txt"]

        # Leading dot reveals hidden entries
        items_dot, _ = collect_path_suggestions("~/.sec", home_dir=fake_home)
        assert [i.display_path for i in items_dot] == ["~/.secret_dir/"]

        # Non-existent parent fails gracefully with hint
        items_missing, hint_missing = collect_path_suggestions(
            str(tmp_path / "no-such-dir" / "x"), home_dir=fake_home
        )
        assert items_missing == []
        assert hint_missing and "does not exist" in hint_missing

        # Unreadable directory fails gracefully without raising
        locked_dir = tmp_path / "locked"
        locked_dir.mkdir()
        os.chmod(locked_dir, 0o000)
        try:
            items_locked, hint_locked = collect_path_suggestions(f"{locked_dir}/", home_dir=fake_home)
            if os.geteuid() != 0:
                assert items_locked == []
                assert hint_locked is not None
        finally:
            os.chmod(locked_dir, 0o700)

    @pytest.mark.asyncio
    async def test_add_mount_modal_keyboard_autosuggest_tab_and_enter(self, tmp_path):
        fake_home = tmp_path / "home"
        target_dir = fake_home / "projects" / "myapp"
        target_dir.mkdir(parents=True)
        (fake_home / "docs").mkdir()

        class _Host(App):
            pass

        app = _Host()
        results: list[BoundDirectory | None] = []
        async with app.run_test(size=(110, 32)) as pilot:
            modal = AddMountModal(home_dir=fake_home)
            app.push_screen(modal, results.append)
            await pilot.pause()

            # Empty Enter must show validation error instead of auto-submitting a suggestion
            await pilot.press("enter")
            await pilot.pause()
            assert results == []
            assert "Enter a host path" in str(modal.query_one("#mount-error", Static).render())

            # Type partial prefix "~/pro" -> Tab completes to "~/projects/" and drills in
            path_input = modal.query_one("#mount-path-input", Input)
            path_input.value = "~/pro"
            await pilot.pause(0.08)
            await app.workers.wait_for_complete()
            await pilot.pause()
            opt_list = modal.query_one("#mount-path-suggestions", OptionList)
            assert opt_list.option_count == 1

            await pilot.press("tab")
            await pilot.pause(0.08)
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert path_input.value == "~/projects/"
            # Drilled into ~/projects/ -> "myapp/" is now suggested
            assert opt_list.option_count == 1

            # Down selects highlighted suggestion, Enter confirms
            await pilot.press("down")
            await pilot.pause()
            modal.query_one("#mount-rw-checkbox", Checkbox).value = True
            path_input.focus()
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()

            assert len(results) == 1
            assert results[0] is not None
            assert results[0].path == target_dir.resolve()
            assert results[0].readonly is False

    @pytest.mark.asyncio
    async def test_new_compartment_modal_mount_field_autosuggests(self, tmp_path):
        fake_home = tmp_path / "home"
        (fake_home / "workspace").mkdir(parents=True)

        class _Host(App):
            pass

        app = _Host()
        async with app.run_test(size=(110, 34)) as pilot:
            modal = NewCompartmentModal(["untrusted"], home_dir=fake_home)
            app.push_screen(modal)
            await pilot.pause()

            opt_list = modal.query_one("#new-comp-mount-suggestions", OptionList)
            assert opt_list.has_class("hidden")

            mount_input = modal.query_one("#new-comp-mount", Input)
            mount_input.focus()
            mount_input.value = "~/work"
            await pilot.pause(0.08)
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert not opt_list.has_class("hidden")
            assert opt_list.option_count == 1

            await pilot.press("tab")
            await pilot.pause(0.08)
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert mount_input.value == "~/workspace/"


class TestManagerProtectedBindRefusalUX321:
    """#321: PolicyEditorModal, AddMountModal, NewCompartmentModal, and CLI clearly refuse protected binds."""

    @pytest.mark.asyncio
    async def test_policy_editor_modal_refuses_protected_bind_with_clear_ux(self, tmp_path, monkeypatch):
        from bui.core.model import SandboxConfig
        from bui.core.profiles import Profile
        from bui.manager.inspector_modals import PolicyEditorModal

        cfg_home = tmp_path / "cfg"
        bui_cfg = cfg_home / "bui"
        bui_cfg.mkdir(parents=True)
        monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg_home))

        profiles_dir = tmp_path / "policies"
        profiles_dir.mkdir(mode=0o700)
        profile_path = profiles_dir / "custom.json"
        Profile(profile_path).save(SandboxConfig(command=["/bin/bash"]))

        comp_root = tmp_path / "compartments"
        create_compartment("demo", policy="custom", base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(110, 34)) as pilot:
            await pilot.pause()
            app.push_screen(PolicyEditorModal(profile_path))
            await pilot.pause()
            modal = app.screen
            assert isinstance(modal, PolicyEditorModal)
            modal.query_one("#config-tabs").active = "dirs-tab"
            await pilot.pause()

            path_input = modal.query_one("#path-input", Input)
            dirs_err = modal.query_one("#dirs-error", Static)
            editor_status = modal.query_one("#policy-editor-status", Static)

            # Submitting /tmp displays clear inline refusal banner & error status
            path_input.value = "/tmp"
            await path_input.action_submit()
            await pilot.pause()
            assert not dirs_err.has_class("hidden")
            assert "Blocked:" in str(dirs_err.render())
            assert "/tmp/my-project" in str(dirs_err.render())
            assert editor_status.has_class("status-error")
            assert path_input.has_class("input-error")

            # Submitting bui config dir also refuses cleanly
            path_input.value = str(bui_cfg)
            await path_input.action_submit()
            await pilot.pause()
            assert not dirs_err.has_class("hidden")
            assert "config directory" in str(dirs_err.render())

            # Adding a safe directory clears the error and allows saving
            safe_dir = tmp_path / "safe-proj"
            safe_dir.mkdir()
            path_input.value = str(safe_dir)
            await path_input.action_submit()
            await pilot.pause()
            assert dirs_err.has_class("hidden")
            assert not editor_status.has_class("status-error")

    @pytest.mark.asyncio
    async def test_add_mount_and_new_compartment_modals_refuse_protected_paths_inline(
        self, tmp_path, monkeypatch
    ):
        state_home = tmp_path / "state"
        bui_state = state_home / "bui"
        bui_state.mkdir(parents=True)
        safe_dir = tmp_path / "work"
        safe_dir.mkdir()
        monkeypatch.setenv("XDG_STATE_HOME", str(state_home))

        class _Host(App):
            pass

        # 1. AddMountModal stays open with inline error on /tmp and bui state, then accepts safe dir
        app1 = _Host()
        mount_results: list[BoundDirectory | None] = []
        async with app1.run_test(size=(110, 32)) as pilot:
            modal = AddMountModal(debounce_seconds=0.02)
            app1.push_screen(modal, mount_results.append)
            await pilot.pause()

            path_input = modal.query_one("#mount-path-input", Input)
            err = modal.query_one("#mount-error", Static)

            path_input.value = "/tmp"
            await path_input.action_submit()
            await pilot.pause()
            assert mount_results == []
            assert "Blocked:" in str(err.render())
            assert "/tmp/my-project" in str(err.render())
            assert path_input.has_class("input-error")

            path_input.value = str(bui_state)
            await path_input.action_submit()
            await pilot.pause()
            assert mount_results == []
            assert "state directory" in str(err.render())

            path_input.value = str(safe_dir)
            await pilot.pause()
            assert not path_input.has_class("input-error")
            await path_input.action_submit()
            await pilot.pause()
            assert len(mount_results) == 1 and mount_results[0] is not None
            assert mount_results[0].path == safe_dir.resolve()

        # 2. NewCompartmentModal stays open with inline error when initial host mount is /tmp
        app2 = _Host()
        comp_results: list[dict | None] = []
        async with app2.run_test(size=(110, 34)) as pilot:
            modal = NewCompartmentModal(["untrusted"], debounce_seconds=0.02)
            app2.push_screen(modal, comp_results.append)
            await pilot.pause()

            modal.query_one("#new-comp-name", Input).value = "demo"
            mount_input = modal.query_one("#new-comp-mount", Input)
            mount_input.value = "/tmp"
            await pilot.click("#new-comp-create-btn")
            await pilot.pause()
            assert comp_results == []
            err = modal.query_one("#new-comp-error", Static)
            assert not err.has_class("hidden")
            assert "Blocked:" in str(err.render())
            assert mount_input.has_class("input-error")

            mount_input.value = str(safe_dir)
            await pilot.pause()
            assert not mount_input.has_class("input-error")
            await pilot.click("#new-comp-create-btn")
            await pilot.pause()
            assert len(comp_results) == 1 and comp_results[0] is not None
            assert comp_results[0]["bound_dirs"] == [(safe_dir.resolve(), True)]

    def test_cli_compartment_create_refuses_protected_bind(self, tmp_path, capsys):
        from bui.cli.compartments import handle_compartment_command

        with pytest.raises(SystemExit) as exc:
            handle_compartment_command(
                ["create", "bad-comp", "--bind", "/tmp"],
                base_dir=tmp_path / "compartments",
            )
        assert exc.value.code == 1
        err = capsys.readouterr().err
        assert "Blocked:" in err
        assert not (tmp_path / "compartments" / "bad-comp").exists()


class TestPolicyTabDbusTalkValidationAndConfirmation:
    """Verify PolicyTab validates dbus_talk entries and prompts confirmation on new --talk= grants (#385)."""

    @pytest.mark.asyncio
    async def test_policy_tab_validates_dbus_talk_and_prompts_confirmation(self, tmp_path):
        from textual.widgets import Input
        from bui.core.compartments import create_compartment, load_compartment
        from bui.core.default_profiles import ensure_profiles_initialized
        from bui.manager.app import CompartmentManagerApp
        from bui.manager.modals import ConfirmActionModal

        comp_root = tmp_path / "compartments"
        prof_root = tmp_path / "policies"
        ensure_profiles_initialized(prof_root)
        create_compartment("talkbox", policy="ai-gui-electron", base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            profiles_dir=prof_root,
            running_dir=tmp_path / "running",
        )
        async with app.run_test(size=(140, 45)) as pilot:
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            await pilot.click("#--content-tab-tab-policy")
            await pilot.pause()

            talk_inp = app.screen.query_one("#insp-dbus-talk", Input)
            talk_inp.value = "not a valid bus name!!"
            await pilot.click("#btn-save-policy")
            await pilot.pause()
            assert not isinstance(app.screen, ConfirmActionModal)
            assert load_compartment("talkbox", base_dir=comp_root).dbus_talk == []

            await pilot.pause(0.35)
            talk_inp.value = "org.example.Service"
            await pilot.click("#btn-save-policy")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmActionModal)
            assert load_compartment("talkbox", base_dir=comp_root).dbus_talk == []

            await pilot.click("#confirm-ok-btn")
            await pilot.pause()
            assert load_compartment("talkbox", base_dir=comp_root).dbus_talk == ["org.example.Service"]
