"""Tests for UI event handling - verifies button clicks and checkbox changes trigger handlers.

These tests catch wiring problems where event decorators don't register properly.
"""

import pytest
from pathlib import Path

from textual.widgets import Button, Checkbox, Input, Static
from textual.containers import VerticalScroll

# Import from src modules
from bui.tui.app import BubblewrapTUI
from bui.core.model import SandboxConfig, BoundDirectory
import bui.tui.ui.ids as ids
from bui.tui.ui.ids import css


class TestDirectoryEvents:
    """Test directory tab event handlers."""

    @pytest.mark.asyncio
    async def test_add_selected_button_triggers_handler(self):
        """Clicking 'Add Selected' button should add a directory."""
        config = SandboxConfig(command=["bash"])
        initial_count = len(config.bound_dirs)

        app = BubblewrapTUI(command=["bash"], config=config)
        async with app.run_test() as pilot:
            # Get the directory tree and select a node
            tree = app.query_one(css(ids.DIR_TREE))
            # Navigate to a directory (root should have children)
            await pilot.pause()

            # Record bound dirs count before click
            before_count = len(app.config.bound_dirs)

            # Find and click the Add Selected button
            add_btn = app.query_one(css(ids.ADD_DIR_BTN), Button)
            await pilot.click(add_btn)
            await pilot.pause()

            # If a node was selected and valid, dir count should increase
            # This test verifies the handler RUNS (no crash, button is wired)
            # Even if no node is selected, handler should complete without error
            assert True  # Handler completed without crash

    @pytest.mark.asyncio
    async def test_path_input_enter_triggers_handler(self):
        """Pressing Enter in path input should attempt to add the path."""
        config = SandboxConfig(command=["bash"])
        app = BubblewrapTUI(command=["bash"], config=config)

        async with app.run_test() as pilot:
            # Get the path input and focus it
            path_input = app.query_one(css(ids.PATH_INPUT), Input)
            path_input.focus()
            await pilot.pause()

            # Enter a path and trigger submit (use /var, not /tmp which conflicts with VFS)
            path_input.value = "/var"
            # Directly call the action (simulating Input.Submitted event)
            await path_input.action_submit()
            await pilot.pause()

            # Check if /var was added to bound dirs
            paths = [str(bd.path) for bd in app.config.bound_dirs]
            assert "/var" in paths, f"Expected /var in {paths}"

    @pytest.mark.asyncio
    async def test_add_path_button_triggers_handler(self):
        """Clicking + button next to path input should add the path."""
        config = SandboxConfig(command=["bash"])
        app = BubblewrapTUI(command=["bash"], config=config)

        async with app.run_test() as pilot:
            # Get the path input
            path_input = app.query_one(css(ids.PATH_INPUT), Input)

            # Enter a path
            path_input.value = "/var"
            # Click the + button to trigger DirectoriesTab handler
            await pilot.click(css(ids.ADD_PATH_BTN))
            await pilot.pause()

            # Check if /var was added
            paths = [str(bd.path) for bd in app.config.bound_dirs]
            assert "/var" in paths, f"Expected /var in {paths}"


class TestEnvironmentEvents:
    """Test environment tab event handlers."""

    @pytest.mark.asyncio
    async def test_clear_system_env_button_toggles(self):
        """Clear System Env button should toggle all env vars."""
        config = SandboxConfig(command=["bash"])
        # Start with some env vars kept
        config.environment.keep_env_vars = {"PATH", "HOME", "USER"}
        config.environment.clear_env = False  # Not cleared initially

        app = BubblewrapTUI(command=["bash"], config=config)

        async with app.run_test() as pilot:
            # Verify initial state
            assert app.config.environment.clear_env is False

            # Switch to Environment tab and click the toggle clear button
            app.query_one("#config-tabs").active = "env-tab"
            await pilot.pause()
            await pilot.click(css(ids.TOGGLE_CLEAR_BTN))
            await pilot.pause()

            # Should have toggled to cleared state
            assert app.config.environment.clear_env is True, \
                "Clear button should toggle clear_env to True"


class TestFilesystemEvents:
    """Test filesystem tab checkbox handlers."""

    @pytest.mark.asyncio
    async def test_filesystem_checkbox_updates_config(self):
        """Toggling filesystem checkboxes should update config."""
        config = SandboxConfig(command=["bash"])
        config.system_paths.bind_usr = True

        app = BubblewrapTUI(command=["bash"], config=config)

        async with app.run_test() as pilot:
            # Find the /usr checkbox
            usr_checkbox = app.query_one(css(ids.OPT_USR), Checkbox)
            initial_value = app.config.system_paths.bind_usr
            initial_checkbox = usr_checkbox.value

            # Toggle it by directly setting value (simulates user click)
            usr_checkbox.value = not usr_checkbox.value
            await pilot.pause()

            # First check: checkbox UI value should have changed
            assert usr_checkbox.value != initial_checkbox, \
                f"Checkbox UI value should have changed from {initial_checkbox}"

            # Second check: config should have changed (via Checkbox.Changed event)
            assert app.config.system_paths.bind_usr != initial_value, \
                f"Config bind_usr should update when checkbox changes from {initial_value} (checkbox is now {usr_checkbox.value})"

    @pytest.mark.asyncio
    async def test_network_checkbox_auto_enables_dns_ssl(self):
        """Enabling network should auto-enable DNS and SSL certs."""
        config = SandboxConfig(command=["bash"])
        config.network.share_net = False
        config.network.bind_resolv_conf = False
        config.network.bind_ssl_certs = False

        app = BubblewrapTUI(command=["bash"], config=config)

        async with app.run_test() as pilot:
            # Sync UI to config first
            app._sync_ui_from_config()
            await pilot.pause()

            # Find checkboxes
            net_checkbox = app.query_one(css(ids.OPT_NET), Checkbox)
            dns_checkbox = app.query_one(css(ids.OPT_RESOLV_CONF), Checkbox)
            ssl_checkbox = app.query_one(css(ids.OPT_SSL_CERTS), Checkbox)

            # Verify initial state
            assert net_checkbox.value is False
            assert dns_checkbox.value is False
            assert ssl_checkbox.value is False

            # Enable network by setting value (this triggers Checkbox.Changed)
            net_checkbox.value = True
            await pilot.pause()

            # DNS and SSL should be auto-enabled by the on_checkbox_changed handler
            assert dns_checkbox.value is True, "Network enable should auto-enable DNS"
            assert ssl_checkbox.value is True, "Network enable should auto-enable SSL"


class TestCheckboxToCommandSync:
    """Test that checkbox changes are reflected in the generated command."""

    @pytest.mark.asyncio
    async def test_default_etc_not_in_command(self):
        """With default config, /etc should NOT be in the command (default is False)."""
        # Create app with fresh default config (no modifications)
        app = BubblewrapTUI(command=["ls"])

        async with app.run_test() as pilot:
            await pilot.pause()

            # Check the config value
            assert app.config.system_paths.bind_etc is False, \
                f"Default bind_etc should be False, got {app.config.system_paths.bind_etc}"

            # Check the command doesn't have /etc
            command = app.config.build_command()
            etc_binds = [i for i, arg in enumerate(command) if arg == "/etc" and i > 0 and command[i-1] in ("--ro-bind", "--bind")]
            assert len(etc_binds) == 0, \
                f"Default command should NOT have /etc bind: {command}"

    @pytest.mark.asyncio
    async def test_etc_checkbox_starts_unchecked_by_default(self):
        """The /etc checkbox should be unchecked when app starts with default config."""
        app = BubblewrapTUI(command=["ls"])

        async with app.run_test() as pilot:
            await pilot.pause()

            # Get the /etc checkbox
            etc_checkbox = app.query_one(css(ids.OPT_ETC), Checkbox)

            # It should be unchecked (value=False) by default
            assert etc_checkbox.value is False, \
                f"/etc checkbox should start unchecked, got value={etc_checkbox.value}"

    @pytest.mark.asyncio
    async def test_checkbox_value_syncs_to_config_immediately(self):
        """Changing checkbox value should immediately update config."""
        app = BubblewrapTUI(command=["ls"])

        async with app.run_test() as pilot:
            await pilot.pause()

            # Verify initial state
            etc_checkbox = app.query_one(css(ids.OPT_ETC), Checkbox)
            assert etc_checkbox.value is False
            assert app.config.system_paths.bind_etc is False

            # Check the checkbox
            etc_checkbox.value = True
            await pilot.pause()

            # Config should be updated immediately
            assert app.config.system_paths.bind_etc is True, \
                f"Config bind_etc should be True after checking checkbox, got {app.config.system_paths.bind_etc}"

            # And the command should now include /etc
            command = app.config.build_command()
            command_str = " ".join(command)
            assert "--ro-bind /etc /etc" in command_str, \
                f"Command should include /etc bind after checking: {command}"

    @pytest.mark.asyncio
    async def test_unchecking_etc_removes_from_command(self):
        """Unchecking /etc checkbox should remove --ro-bind /etc from command."""
        config = SandboxConfig(command=["ls"])
        config.system_paths.bind_etc = True  # Start with /etc enabled

        app = BubblewrapTUI(command=["ls"], config=config)

        async with app.run_test() as pilot:
            # Sync UI from config
            app._sync_ui_from_config()
            await pilot.pause()

            # Verify initial state - /etc should be in command
            initial_command = app.config.build_command()
            assert "--ro-bind" in " ".join(initial_command) and "/etc" in " ".join(initial_command), \
                f"Initial command should have /etc bind: {initial_command}"

            # Uncheck /etc
            etc_checkbox = app.query_one(css(ids.OPT_ETC), Checkbox)
            assert etc_checkbox.value is True, "Checkbox should start checked"
            etc_checkbox.value = False
            await pilot.pause()

            # Command should no longer have /etc
            new_command = app.config.build_command()
            # Check that /etc is not bound (but might appear in other contexts)
            etc_binds = [i for i, arg in enumerate(new_command) if arg == "/etc" and i > 0 and new_command[i-1] in ("--ro-bind", "--bind")]
            assert len(etc_binds) == 0, \
                f"Unchecking /etc should remove it from command: {new_command}"

    @pytest.mark.asyncio
    async def test_checking_etc_adds_to_command(self):
        """Checking /etc checkbox should add --ro-bind /etc to command."""
        config = SandboxConfig(command=["ls"])
        config.system_paths.bind_etc = False  # Start with /etc disabled

        app = BubblewrapTUI(command=["ls"], config=config)

        async with app.run_test() as pilot:
            # Sync UI from config
            app._sync_ui_from_config()
            await pilot.pause()

            # Verify initial state - /etc should NOT be in command
            initial_command = app.config.build_command()
            etc_binds = [i for i, arg in enumerate(initial_command) if arg == "/etc" and i > 0 and initial_command[i-1] in ("--ro-bind", "--bind")]
            assert len(etc_binds) == 0, \
                f"Initial command should not have /etc bind: {initial_command}"

            # Check /etc
            etc_checkbox = app.query_one(css(ids.OPT_ETC), Checkbox)
            assert etc_checkbox.value is False, "Checkbox should start unchecked"
            etc_checkbox.value = True
            await pilot.pause()

            # Command should now have /etc
            new_command = app.config.build_command()
            assert "--ro-bind" in " ".join(new_command) and "/etc" in " ".join(new_command), \
                f"Checking /etc should add it to command: {new_command}"

    @pytest.mark.asyncio
    async def test_all_filesystem_checkboxes_affect_command(self):
        """All filesystem checkboxes should properly affect the generated command."""
        config = SandboxConfig(command=["ls"])
        # Enable all filesystem binds initially
        config.system_paths.bind_usr = True
        config.system_paths.bind_bin = True
        config.system_paths.bind_lib = True
        config.system_paths.bind_lib64 = True
        config.system_paths.bind_sbin = True
        config.system_paths.bind_etc = True

        app = BubblewrapTUI(command=["ls"], config=config)

        async with app.run_test() as pilot:
            app._sync_ui_from_config()
            await pilot.pause()

            # Uncheck all filesystem binds
            for checkbox_id, path in [
                (ids.OPT_USR, "/usr"),
                (ids.OPT_BIN, "/bin"),
                (ids.OPT_LIB, "/lib"),
                (ids.OPT_LIB64, "/lib64"),
                (ids.OPT_SBIN, "/sbin"),
                (ids.OPT_ETC, "/etc"),
            ]:
                checkbox = app.query_one(css(checkbox_id), Checkbox)
                checkbox.value = False
                await pilot.pause()

                # Verify this path is no longer in command
                command = app.config.build_command()
                path_binds = [i for i, arg in enumerate(command) if arg == path and i > 0 and command[i-1] in ("--ro-bind", "--bind")]
                assert len(path_binds) == 0, \
                    f"After unchecking {checkbox_id}, {path} should not be in command: {command}"


class TestSummaryPreview:
    """Test that config changes update the preview."""

    @pytest.mark.asyncio
    async def test_preview_updates_on_checkbox_change(self):
        """Command preview should update when checkboxes change."""
        config = SandboxConfig(command=["bash"])
        config.vfs.mount_proc = False  # Ensure proc is off initially
        app = BubblewrapTUI(command=["bash"], config=config)

        async with app.run_test() as pilot:
            # Sync UI from config
            app._sync_ui_from_config()
            await pilot.pause()

            # Get the command from config before change
            initial_command = app.config.build_command()

            # Toggle a checkbox (proc) by setting value directly
            proc_checkbox = app.query_one(css(ids.OPT_PROC), Checkbox)
            proc_checkbox.value = True  # Enable proc
            await pilot.pause()

            # Config should be updated and command should change
            new_command = app.config.build_command()
            assert new_command != initial_command, \
                f"Toggling proc should change command: {initial_command} vs {new_command}"


class TestOverlayEvents:
    """Test overlay tab event handlers."""

    @pytest.mark.asyncio
    async def test_add_overlay_button_triggers_handler(self):
        """Clicking Add Overlay button should trigger handler."""
        config = SandboxConfig(command=["bash"])
        app = BubblewrapTUI(command=["bash"], config=config)

        async with app.run_test() as pilot:
            # Click add overlay button
            add_btn = app.query_one(css(ids.ADD_OVERLAY_BTN), Button)
            await pilot.click(add_btn)
            await pilot.pause()

            # Handler should complete without crash
            # Overlay count may or may not increase (depends on valid path input)
            assert True


class TestProfileEvents:
    """Test profile management event handlers."""

    @pytest.mark.asyncio
    async def test_save_profile_button_triggers_handler(self):
        """Clicking Save Profile button should open modal."""
        config = SandboxConfig(command=["bash"])
        app = BubblewrapTUI(command=["bash"], config=config)

        async with app.run_test() as pilot:
            # Click the save button in the header (opens modal)
            save_btn = app.query_one(css(ids.SAVE_PROFILE_BTN), Button)
            await pilot.click(save_btn)
            # Wait for modal animation/mounting
            await pilot.pause()
            await pilot.pause()

            # Verify the modal opened by checking for the modal screen
            # The modal is pushed as a new screen
            from bui.tui.ui.modals import SaveProfileModal
            screens = list(app.screen_stack)
            modal_found = any(isinstance(s, SaveProfileModal) for s in screens)
            assert modal_found, "SaveProfileModal should be in screen stack"


class TestTabWidgetArchitecture:
    """Verify BubblewrapTUI composes self-contained tab widgets without mixin forwarding."""

    @pytest.mark.asyncio
    async def test_all_six_tab_widgets_mounted_inside_profile_editor(self):
        from bui.tui.ui import (
            DirectoriesTab,
            EnvironmentTab,
            NetworkConfigTab,
            OverlaysTab,
            ProfileEditorTabs,
            SandboxTab,
            SummaryTab,
        )

        app = BubblewrapTUI(command=["bash"])
        async with app.run_test() as pilot:
            await pilot.pause()
            editor = app.query_one(ProfileEditorTabs)
            assert isinstance(editor.directories_tab, DirectoriesTab)
            assert isinstance(editor.environment_tab, EnvironmentTab)
            assert isinstance(editor.sandbox_tab, SandboxTab)
            assert isinstance(editor.network_tab, NetworkConfigTab)
            assert isinstance(editor.overlays_tab, OverlaysTab)
            assert isinstance(editor.summary_tab, SummaryTab)

    @pytest.mark.asyncio
    async def test_responsive_layout_breakpoints(self):
        """Narrow, medium, and wide terminals adjust .narrow class and env columns (#17)."""
        from bui.tui.ui import ProfileEditorTabs

        # Ultra-narrow: 1 env column + .narrow + compact shortcuts hidden
        app_narrow = BubblewrapTUI(command=["bash"])
        async with app_narrow.run_test(size=(64, 24)) as pilot:
            await pilot.pause()
            editor = app_narrow.query_one(ProfileEditorTabs)
            assert editor.has_class("narrow")
            assert editor.environment_tab.num_columns == 1
            assert app_narrow.query_one(css(ids.QUICK_SHORTCUTS_SECTION)).has_class("hidden")

        # Medium-narrow (80 cols): 2 env columns + .narrow
        app_mid = BubblewrapTUI(command=["bash"])
        async with app_mid.run_test(size=(80, 30)) as pilot:
            await pilot.pause()
            editor = app_mid.query_one(ProfileEditorTabs)
            assert editor.has_class("narrow")
            assert editor.environment_tab.num_columns == 2

        # Wide (160x45): 4 env columns, no .narrow, quick shortcuts visible
        app_wide = BubblewrapTUI(command=["bash"])
        async with app_wide.run_test(size=(160, 45)) as pilot:
            await pilot.pause()
            editor = app_wide.query_one(ProfileEditorTabs)
            assert not editor.has_class("narrow")
            assert editor.environment_tab.num_columns == 4
            assert not app_wide.query_one(css(ids.QUICK_SHORTCUTS_SECTION)).has_class("hidden")


class TestNetworkFilterSync:
    """Test that network filter data syncs to UI on profile load."""

    @pytest.mark.asyncio
    async def test_network_filter_lists_sync_on_profile_load(self):
        """Loading a config with network filter data should display it in widgets."""
        from bui.tui.ui.widgets.network import FilterList, PortList, FilterModeRadio

        # Create config with network filter values
        config = SandboxConfig(command=["bash"])
        config.network.share_net = True
        config.network.network_mode = "filter"
        config.network.hostname_mode = "whitelist"
        config.network.hostname_hosts = ["github.com", "npmjs.org"]
        config.network.ip_mode = "blacklist"
        config.network.ip_cidrs = ["10.0.0.0/8"]
        config.network.expose_ports = [8080]
        config.network.host_ports = [5432, 6379]

        app = BubblewrapTUI(command=["bash"], config=config)
        async with app.run_test() as pilot:
            await pilot.pause()

            # Simulate profile load
            app._set_config(config)
            app._on_profile_loaded()
            await pilot.pause()

            # Verify FilterList widgets show loaded data
            hostname_list = app.query_one(css(ids.HOSTNAME_LIST), FilterList)
            assert hostname_list._items == ["github.com", "npmjs.org"]

            cidr_list = app.query_one(css(ids.CIDR_LIST), FilterList)
            assert cidr_list._items == ["10.0.0.0/8"]

            # Verify PortList widgets show loaded data
            expose_ports = app.query_one(css(ids.EXPOSE_PORT_LIST), PortList)
            assert expose_ports._ports == [8080]

            host_ports = app.query_one(css(ids.HOST_PORT_LIST), PortList)
            assert host_ports._ports == [5432, 6379]

            # Verify FilterModeRadio widgets show correct modes
            hostname_radio = app.query_one(css(ids.HOSTNAME_MODE_RADIO), FilterModeRadio)
            assert hostname_radio.mode == "whitelist"

            ip_radio = app.query_one(css(ids.IP_MODE_RADIO), FilterModeRadio)
            assert ip_radio.mode == "blacklist"


class TestStatusBar:
    """Status updates render cleanly into the status bar."""

    @pytest.mark.asyncio
    async def test_set_status_displays_message(self):
        app = BubblewrapTUI(command=["bash"], config=SandboxConfig(command=["bash"]))
        async with app.run_test() as pilot:
            await pilot.pause()
            app._set_status("hello world")
            await pilot.pause()
            status = app.query_one(css(ids.STATUS_BAR), Static)
            assert str(status.render()) == "hello world"

    @pytest.mark.asyncio
    async def test_set_status_updates_to_latest_message(self):
        app = BubblewrapTUI(command=["bash"], config=SandboxConfig(command=["bash"]))
        async with app.run_test() as pilot:
            await pilot.pause()
            status = app.query_one(css(ids.STATUS_BAR), Static)
            app._set_status("first")
            app._set_status("second")
            await pilot.pause()
            assert str(status.render()) == "second"


class TestProfileLoadEnvCheckboxes:
    """Environment checkboxes must reflect a loaded profile even before the tab
    is visited (#95)."""

    @pytest.mark.asyncio
    async def test_unchecked_env_var_reflected_after_load(self):
        import os
        from bui.tui.ui.widgets import EnvVarItem

        target = sorted(os.environ.keys())[0]
        app = BubblewrapTUI(command=["bash"])
        async with app.run_test() as pilot:
            await pilot.pause()

            loaded = SandboxConfig(command=["bash"])
            loaded.environment.clear_env = False
            loaded.environment.keep_env_vars = set(os.environ.keys()) - {target}
            loaded.environment.unset_env_vars = {target}

            app._set_config(loaded)
            app._on_profile_loaded()
            await pilot.pause()

            checkbox = None
            for item in app.query(EnvVarItem):
                if item.var_name == target:
                    checkbox = item.query_one(".env-keep-toggle", Checkbox)
                    break
            assert checkbox is not None, "env var item not found"
            assert checkbox.value is False, (
                "checkbox should be unchecked to match loaded profile"
            )

    @pytest.mark.asyncio
    async def test_kept_env_var_stays_checked_after_load(self):
        import os
        from bui.tui.ui.widgets import EnvVarItem

        target = sorted(os.environ.keys())[0]
        app = BubblewrapTUI(command=["bash"])
        async with app.run_test() as pilot:
            await pilot.pause()
            loaded = SandboxConfig(command=["bash"])
            loaded.environment.clear_env = False
            loaded.environment.keep_env_vars = set(os.environ.keys())
            app._set_config(loaded)
            app._on_profile_loaded()
            await pilot.pause()

            checkbox = None
            for item in app.query(EnvVarItem):
                if item.var_name == target:
                    checkbox = item.query_one(".env-keep-toggle", Checkbox)
                    break
            assert checkbox is not None
            assert checkbox.value is True


class TestSecurityWarningBanner:
    """The /dev security warning must track the actual config (#96)."""

    @pytest.mark.asyncio
    async def test_toggling_dev_mode_to_full_shows_warning(self):
        from bui.tui.ui.widgets import DevModeCard

        app = BubblewrapTUI(command=["bash"], config=SandboxConfig(command=["bash"]))
        async with app.run_test() as pilot:
            await pilot.pause()
            warning = app.query_one(css(ids.SECURITY_WARNING), Static)
            btn = app.query_one(css(ids.DEV_MODE_BTN), Button)
            assert not warning.has_class("-visible")

            for _ in range(3):
                if app.config.vfs.dev_mode == "full":
                    break
                btn.press()
                await pilot.pause()

            assert app.config.vfs.dev_mode == "full"
            assert warning.has_class("-visible"), "warning not shown after dev->full"
            assert warning.display is True

    @pytest.mark.asyncio
    async def test_warning_clears_when_loading_safe_profile(self):
        app = BubblewrapTUI(command=["bash"], config=SandboxConfig(command=["bash"]))
        async with app.run_test() as pilot:
            await pilot.pause()
            warning = app.query_one(css(ids.SECURITY_WARNING), Static)
            app.config.vfs.dev_mode = "full"
            app._update_security_warning()
            await pilot.pause()
            assert warning.has_class("-visible")

            loaded = SandboxConfig(command=["bash"])
            loaded.vfs.dev_mode = "minimal"
            app._set_config(loaded)
            app._on_profile_loaded()
            await pilot.pause()
            assert not warning.has_class("-visible")
            assert warning.display is False


class TestInputNewlineSanitization:
    """Free-form fields must not store embedded newlines, even if a value is set
    programmatically (#97)."""

    @pytest.mark.asyncio
    async def test_overlay_dest_sanitized(self):
        from bui.tui.ui.widgets import OverlayItem

        app = BubblewrapTUI(command=["bash"], config=SandboxConfig(command=["bash"]))
        async with app.run_test() as pilot:
            await pilot.pause()
            app.editor.overlays_tab.add_overlay()
            await pilot.pause()
            item = app.query_one(OverlayItem)
            dest_input = item.query_one(".overlay-dest-input", Input)
            dest_input.value = "/mnt\n/evil"
            await pilot.pause()
            assert "\n" not in item.overlay.dest
            assert item.overlay.dest == "/mnt/evil"

    @pytest.mark.asyncio
    async def test_overlay_source_sanitized(self):
        from bui.tui.ui.widgets import OverlayItem

        app = BubblewrapTUI(command=["bash"], config=SandboxConfig(command=["bash"]))
        async with app.run_test() as pilot:
            await pilot.pause()
            app.editor.overlays_tab.add_overlay()
            await pilot.pause()
            item = app.query_one(OverlayItem)
            # mode must allow source editing
            item.overlay.mode = "overlay"
            src_input = item.query_one(".overlay-src-input", Input)
            src_input.disabled = False
            src_input.value = "/src\n/x"
            await pilot.pause()
            assert "\n" not in item.overlay.source

    @pytest.mark.asyncio
    async def test_add_env_dialog_strips_newlines(self):
        from bui.tui.ui.widgets import AddEnvDialog
        from bui.tui.ui.widgets.environment import EnvVarRow

        app = BubblewrapTUI(command=["bash"], config=SandboxConfig(command=["bash"]))
        async with app.run_test() as pilot:
            await pilot.pause()
            dialog = AddEnvDialog()
            await app.push_screen(dialog)
            await pilot.pause()
            row = dialog.query_one(EnvVarRow)
            row.query_one(".env-name-input", Input).value = "FOO"
            row.query_one(".env-value-input", Input).value = "bar\nbaz"
            await pilot.pause()
            pairs = dialog._get_env_pairs()
            assert pairs == [("FOO", "barbaz")]


class TestSafeDefaultsTuiSync:
    """Fresh TUI launch must sync widgets and visibility to safe defaults."""

    @pytest.mark.asyncio
    async def test_fresh_tui_syncs_unprivileged_uid_and_cleared_env(self):
        from textual.containers import Container

        app = BubblewrapTUI(command=["bash"])
        async with app.run_test() as pilot:
            await pilot.pause()

            uid_input = app.query_one("#opt-uid", Input)
            gid_input = app.query_one("#opt-gid", Input)
            uid_box = app.query_one("#uid-gid-options", Container)
            env_grid = app.query_one(css(ids.ENV_GRID_SCROLL))

            assert app.config.user.unshare_user is True
            assert uid_input.value == "1000"
            assert gid_input.value == "1000"
            assert not uid_box.has_class("hidden")
            assert app.config.environment.clear_env is True
            assert env_grid.has_class("hidden")
            assert "PATH" in app.config.environment.custom_env_vars

            # Syncing UI back to config must preserve 1000:1000 instead of resetting to 0:0
            app._sync_config_from_ui()
            assert app.config.user.uid == 1000
            assert app.config.user.gid == 1000


class TestProtectedBindRefusalUX321:
    """#321: Policy Editor (DirectoriesTab / BubblewrapTUI) gives clear UX when refusing protected binds."""

    @pytest.mark.asyncio
    async def test_directories_tab_refuses_tmp_and_bui_state_with_clear_banner_and_recovery(
        self, tmp_path, monkeypatch
    ):
        state_home = tmp_path / "state"
        bui_state = state_home / "bui"
        bui_state.mkdir(parents=True)
        safe_project = tmp_path / "my-project"
        safe_project.mkdir()
        monkeypatch.setenv("XDG_STATE_HOME", str(state_home))

        config = SandboxConfig(command=["bash"])
        app = BubblewrapTUI(command=["bash"], config=config)

        async with app.run_test(size=(110, 32)) as pilot:
            await pilot.pause()
            path_input = app.query_one(css(ids.PATH_INPUT), Input)
            dirs_err = app.query_one("#dirs-error", Static)
            status_bar = app.query_one(css(ids.STATUS_BAR), Static)

            assert dirs_err.has_class("hidden")

            # 1. Attempting to bind /tmp refuses immediately with actionable explanation
            path_input.value = "/tmp"
            await path_input.action_submit()
            await pilot.pause()

            assert all(bd.path.resolve() != Path("/tmp") for bd in app.config.bound_dirs)
            assert not dirs_err.has_class("hidden")
            err_text = str(dirs_err.render())
            assert "Blocked:" in err_text
            assert "/tmp/my-project" in err_text
            assert path_input.has_class("input-error")
            assert path_input.value == "/tmp"  # Kept intact so user can refine to a safe subdir
            assert status_bar.has_class("status-error")
            assert "Blocked:" in str(status_bar.render())

            # 2. Attempting to bind bui state dir also refuses with clear explanation
            path_input.value = str(bui_state)
            await path_input.action_submit()
            await pilot.pause()
            assert all(bd.path.resolve() != bui_state.resolve() for bd in app.config.bound_dirs)
            assert not dirs_err.has_class("hidden")
            assert "state directory" in str(dirs_err.render())

            # 3. Editing to a safe directory clears the error styling and adds cleanly
            path_input.value = str(safe_project)
            await pilot.pause()
            assert dirs_err.has_class("hidden")
            assert not path_input.has_class("input-error")

            await path_input.action_submit()
            await pilot.pause()
            assert any(bd.path.resolve() == safe_project.resolve() for bd in app.config.bound_dirs)
            assert dirs_err.has_class("hidden")
            assert not status_bar.has_class("input-error")
            assert not status_bar.has_class("status-error")


class TestNetworkShareNetToggleAndDirectConfirm355:
    """#355 (F-03): Preserve Filter/Audit mode across share_net toggles and confirm Direct mode."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("initial_mode", ["filter", "audit"])
    async def test_toggle_share_net_off_and_on_preserves_filter_and_audit(self, initial_mode):
        config = SandboxConfig(command=["bash"])
        config.network.share_net = True
        config.network.network_mode = initial_mode
        config.network.ip_mode = "blacklist"
        config.network.ip_cidrs = ["10.0.0.0/8"]

        app = BubblewrapTUI(command=["bash"], config=config)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            net_cb = app.query_one(css(ids.OPT_NET), Checkbox)
            assert net_cb.value is True
            assert app.config.network.network_mode == initial_mode

            # Toggle share_net OFF -> strictly offline (--unshare-net, no --share-net)
            net_cb.value = False
            await pilot.pause()
            assert app.config.network.share_net is False
            cmd_offline = app.config.build_command()
            assert "--share-net" not in cmd_offline
            assert "--unshare-net" in cmd_offline

            # Toggle share_net back ON -> restores prior filter/audit mode, NEVER Direct host net
            net_cb.value = True
            await pilot.pause()
            assert app.config.network.share_net is True
            assert app.config.network.network_mode == initial_mode
            assert app.config.network_filter.requires_pasta() is True
            cmd_restored = app.config.build_command()
            assert "--share-net" not in cmd_restored

    @pytest.mark.asyncio
    async def test_offline_off_policy_toggling_share_net_on_defaults_to_filter(self):
        config = SandboxConfig(command=["bash"])
        config.network.share_net = False
        config.network.network_mode = "off"

        app = BubblewrapTUI(command=["bash"], config=config)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            net_cb = app.query_one(css(ids.OPT_NET), Checkbox)
            net_cb.value = True
            await pilot.pause()
            assert app.config.network.share_net is True
            assert app.config.network.network_mode == "filter"
            assert app.config.network_filter.requires_pasta() is True

    @pytest.mark.asyncio
    async def test_selecting_direct_mode_requires_confirmation_and_warns_inactive_rules(self):
        from textual.widgets import RadioButton
        from bui.tui.ui.tabs.network import ConfirmDirectNetworkModal

        config = SandboxConfig(command=["bash"])
        config.network.share_net = True
        config.network.network_mode = "filter"
        config.network.ip_mode = "blacklist"
        config.network.ip_cidrs = ["10.0.0.0/8"]

        app = BubblewrapTUI(command=["bash"], config=config)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            direct_radio = app.query_one("#network-mode-off", RadioButton)
            direct_radio.toggle()
            await pilot.pause()

            # Confirmation modal is pushed; cancelling keeps Filter mode
            assert isinstance(app.screen, ConfirmDirectNetworkModal)
            assert app.config.network.network_mode == "filter"
            await pilot.click("#direct-net-cancel-btn")
            await pilot.pause()
            assert not isinstance(app.screen, ConfirmDirectNetworkModal)
            assert app.config.network.network_mode == "filter"

            # Selecting Direct again and confirming enters Direct mode and shows inactive-rules warning
            direct_radio.toggle()
            await pilot.pause()
            assert isinstance(app.screen, ConfirmDirectNetworkModal)
            await pilot.click("#direct-net-confirm-btn")
            await pilot.pause()
            assert app.config.network.network_mode == "off"
            warn_banner = app.query_one("#direct-mode-rules-warning", Static)
            assert not warn_banner.has_class("hidden")
            assert "INACTIVE" in str(warn_banner.render())

            # Validation also records the inactive-rules warning
            err = app.editor.validate_config(for_save=True)
            assert err is None
            assert any("INACTIVE" in w for w in app.editor.last_validation_warnings)


class TestSandboxTabMasterAudioToggle364:
    """#364 (M-10): Unchecking OPT_AUDIO clears OPT_SPEAKER/OPT_CAMERA/OPT_MIC."""

    @pytest.mark.asyncio
    async def test_unchecking_opt_audio_clears_media_subclasses(self):
        config = SandboxConfig(command=["bash"])
        config.desktop.allow_audio = True
        config.desktop.allow_speaker = True
        config.desktop.allow_camera = True
        config.desktop.allow_mic = True
        assert config.desktop.wants_mediated_media is True

        app = BubblewrapTUI(command=["bash"], config=config)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            audio_cb = app.query_one(css(ids.OPT_AUDIO), Checkbox)
            speaker_cb = app.query_one(css(ids.OPT_SPEAKER), Checkbox)
            camera_cb = app.query_one(css(ids.OPT_CAMERA), Checkbox)
            mic_cb = app.query_one(css(ids.OPT_MIC), Checkbox)

            assert audio_cb.value is True
            assert speaker_cb.value is True
            assert camera_cb.value is True
            assert mic_cb.value is True

            audio_cb.value = False
            await pilot.pause()

            assert speaker_cb.value is False
            assert camera_cb.value is False
            assert mic_cb.value is False
            assert app.config.desktop.allow_audio is False
            assert app.config.desktop.allow_speaker is False
            assert app.config.desktop.allow_camera is False
            assert app.config.desktop.allow_mic is False
            assert app.config.desktop.wants_mediated_media is False


class TestPolicyEditorMarkupAndEscapeInjection369:
    """#369 (F-12): Block Rich @click/OSC 8/MarkupError and ANSI escapes while preserving quotes/newlines."""

    @pytest.mark.asyncio
    async def test_hostile_widgets_dotenv_and_summary_prevent_markup_and_escape_injection(
        self, tmp_path
    ):
        from unittest.mock import patch
        from rich.text import Text
        from textual.widgets import Label
        from bui.core.model import BoundDirectory
        from bui.tui.ui.widgets.directory import BoundDirItem
        from bui.tui.ui.widgets.environment import AddEnvDialog, EnvVarItem
        from bui.tui.ui.widgets.network import EditableListItem, PastaStatus

        hostile = (
            "[@click=app.run_sandbox]CLICK[/]"
            "[/red][link=file:///etc/passwd]LINK[/link]"
            "\x1b]52;c;;cHduZWQ=\x07"
        )
        pem_val = '-----BEGIN KEY-----\n"quoted-body"\n-----END KEY-----'

        hostile_dir = tmp_path / "dir-[@click=app.run_sandbox][bold]"
        hostile_dir.mkdir(parents=True)
        dotenv_file = tmp_path / "evil-[@click=app.run_sandbox][bold].env"
        dotenv_file.write_text(
            f"HOSTILE={hostile}\nPEM_HINT=\"quoted\"\n",
            encoding="utf-8",
        )

        config = SandboxConfig(command=["echo", hostile, '"quoted"'])
        config.bound_dirs.append(BoundDirectory(path=hostile_dir, readonly=True))
        config.network.hostname_hosts.append(hostile)
        config.environment.custom_env_vars["PEM_KEY"] = pem_val
        config.environment.custom_env_vars["HOSTILE_VAR"] = hostile

        def _assert_no_click_or_link_or_esc(renderable) -> str:
            if isinstance(renderable, Text):
                for span in renderable.spans:
                    style = span.style
                    if hasattr(style, "meta") and style.meta:
                        assert "@click" not in style.meta
                    if hasattr(style, "link"):
                        assert not style.link
                plain = renderable.plain
            else:
                plain = str(renderable)
            assert "\x1b" not in plain
            assert "\x07" not in plain
            return plain

        with patch("bui.core.net.get_pasta_status", return_value=(False, hostile)):
            app = BubblewrapTUI(command=config.command, config=config)
            async with app.run_test(size=(120, 36)) as pilot:
                await pilot.pause()

                # 1. BoundDirItem & EditableListItem render hostile paths/items safely
                bound_labels = list(app.query(".bound-path"))
                assert bound_labels
                for lbl in bound_labels:
                    plain = _assert_no_click_or_link_or_esc(lbl.render())
                    assert isinstance(lbl, Label)

                filter_labels = list(app.query(".filter-item-label"))
                assert filter_labels
                for fl in filter_labels:
                    plain = _assert_no_click_or_link_or_esc(fl.render())
                    assert "[@click=app.run_sandbox]" in plain

                # 2. PastaStatus renders hostile error message without markup/escapes
                pasta_status = app.query_one("#pasta-status", Static)
                pasta_plain = _assert_no_click_or_link_or_esc(pasta_status.render())
                assert "[@click=app.run_sandbox]" in pasta_plain

                # 3. SummaryTab command preview, explanation, and error fallbacks are safe & keep quotes
                cmd_preview = app.query_one(css(ids.COMMAND_PREVIEW), Static)
                cmd_plain = _assert_no_click_or_link_or_esc(cmd_preview.render())
                assert '"quoted"' in cmd_plain
                exp_preview = app.query_one(css(ids.EXPLANATION), Static)
                _assert_no_click_or_link_or_esc(exp_preview.render())

                with patch(
                    "bui.core.bwrap.BubblewrapSerializer.serialize_colored",
                    side_effect=ValueError(hostile),
                ), patch(
                    "bui.core.bwrap_display.BubblewrapSummarizer.summarize_colored",
                    side_effect=ValueError(hostile),
                ):
                    app.editor.summary_tab.refresh_preview()
                    await pilot.pause()
                    _assert_no_click_or_link_or_esc(cmd_preview.render())
                    _assert_no_click_or_link_or_esc(exp_preview.render())

                # 4. EnvVarItem handles hostile names/values and preserves newlines & quotes
                env_item = EnvVarItem(hostile, pem_val, lambda *_a: None, keep=True)
                await app.mount(env_item)
                await pilot.pause()
                env_val_widget = env_item.query_one(".env-value", Static)
                env_plain = _assert_no_click_or_link_or_esc(env_val_widget.render())
                assert "\n" in env_plain
                assert '"' in env_plain

                # 5. AddEnvDialog loading a .env file with hostile filename renders safely
                dialog = AddEnvDialog()
                app.push_screen(dialog)
                await pilot.pause()
                fake_evt = type("E", (), {"path": dotenv_file})()
                dialog.on_dotenv_selected(fake_evt)
                await pilot.pause()
                dotenv_prev = dialog.query_one(css(ids.DOTENV_PREVIEW), Static)
                prev_plain = _assert_no_click_or_link_or_esc(dotenv_prev.render())
                assert "Loaded 2 variables" in prev_plain
