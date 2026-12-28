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
from bui.core.profiles import Profile
from bui.core.runtime import RunningInstance, register_running_instance
from bui.manager.app import CompartmentManagerApp
from bui.manager.inspector import CompartmentInspectorScreen


def _write_fake_proc(
    proc_root: Path,
    *,
    pid: int,
    ppid: int,
    name: str,
    cmdline: list[str],
    ns_pid: int | None = None,
    rss_kb: int = 2048,
) -> None:
    pdir = proc_root / str(pid)
    pdir.mkdir(parents=True, exist_ok=True)
    nspid_line = f"NSpid:\t{pid}\t{ns_pid}\n" if ns_pid is not None else f"NSpid:\t{pid}\n"
    (pdir / "status").write_text(
        f"Name:\t{name}\nState:\tS (sleeping)\nPPid:\t{ppid}\n{nspid_line}VmRSS:\t{rss_kb} kB\n"
    )
    (pdir / "cmdline").write_bytes(b"\x00".join(c.encode() for c in cmdline) + b"\x00")
    (pdir / "stat").write_text(f"{pid} ({name}) S {ppid} 1 1 0 -1 0 0 0 0 0 10 5 0 0 20 0 1 0 0 0 0\n")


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

            with patch("bui.manager.inspector.kill_pid_in_instance") as mock_kill_pid:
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

            # Click Restart Now -> kills running instance and re-launches detached
            with patch("bui.core.runtime.lifecycle.os.kill"), \
                 patch.object(app, "_spawn_launcher") as mock_spawn:
                await pilot.click("#btn-restart-compartment")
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
        from bui.manager.inspector_modals import ExposePortModal
        from bui.manager.modals import ConfirmActionModal, NewCompartmentModal
        from bui.tui.app import BubblewrapTUI
        from bui.tui.ui.modals import SaveProfileModal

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

        cfg = SandboxConfig(
            command=["/usr/bin/python3", "-m", "http.server", "--directory", "/home/user/very/long/path"],
            bound_dirs=[BoundDirectory(path=Path("/tmp"), readonly=True)],
            overlays=[OverlayConfig(mode="persistent", source="/tmp", dest="/tmp", write_dir="/tmp/w")],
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
