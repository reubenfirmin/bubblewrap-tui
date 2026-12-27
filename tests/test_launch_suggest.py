"""Unit and Textual pilot tests for LaunchCommandModal autosuggest and .desktop discovery (T25)."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest
from textual.widgets import Checkbox, Input, OptionList

from bui.core.compartments import create_compartment
from bui.core.desktop import add_desktop_entry, add_shim
from bui.manager.app import CompartmentManagerApp
from bui.manager.launch_suggest import (
    LaunchSuggestion,
    clean_desktop_exec,
    collect_compartment_suggestions,
    collect_host_suggestions,
    filter_launch_suggestions,
)
from bui.manager.modals import LaunchCommandModal


def _write_desktop(directory: Path, stem: str, name: str, exec_line: str, *, comment: str = "", terminal: bool = False) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    p = directory / f"{stem}.desktop"
    p.write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        f"Name={name}\n"
        f"Exec={exec_line}\n"
        f"Comment={comment}\n"
        f"Terminal={'true' if terminal else 'false'}\n"
    )
    return p


def _make_exec(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n")
    os.chmod(path, 0o755)
    return path


class TestLaunchSuggestionHelpers:
    def test_clean_desktop_exec_strips_field_codes(self):
        assert clean_desktop_exec("/usr/bin/firefox %u") == "/usr/bin/firefox"
        assert clean_desktop_exec('env FOO=1 "/opt/My App/app" --new-window %U %i') == "env FOO=1 '/opt/My App/app' --new-window"

    def test_collect_and_rank_compartment_home_desktop_and_path_suggestions(self, tmp_path):
        comp_root = tmp_path / "compartments"
        apps_dir = tmp_path / "user-apps"
        bin_dir = tmp_path / "user-bin"
        icons_dir = tmp_path / "icons"
        host_apps = tmp_path / "host-apps"
        fake_path_dir = tmp_path / "path-bin"

        comp = create_compartment("work", policy="ai-cli", base_dir=comp_root)

        # Host .desktop apps
        ff = _write_desktop(host_apps, "firefox", "Firefox", "/usr/bin/firefox %u", comment="Web Browser")
        _write_desktop(host_apps, "htop", "Htop", "/usr/bin/htop", comment="Process Viewer", terminal=True)

        # Register Firefox as a managed desktop entry + a managed shim in 'work'
        add_desktop_entry(
            "work",
            str(ff),
            base_dir=comp_root,
            applications_dir=apps_dir,
            icons_dir=icons_dir,
        )
        host_tool = _make_exec(fake_path_dir / "ripgrep")
        add_shim("work", str(host_tool), shim_name="rg-work", base_dir=comp_root, bin_dir=bin_dir)

        # Executable installed inside compartment persistent $HOME
        _make_exec(comp.get_home_dir(comp_root) / ".local" / "bin" / "claude")

        # Another binary on host $PATH (plus bui which should be skipped)
        _make_exec(fake_path_dir / "python3")
        _make_exec(fake_path_dir / "bui")

        local_items = collect_compartment_suggestions(
            comp,
            base_dir=comp_root,
            applications_dir=apps_dir,
            bin_dir=bin_dir,
        )
        host_items = collect_host_suggestions(
            host_desktop_dirs=[host_apps],
            path_env=str(fake_path_dir),
        )
        all_items = [*local_items, *host_items]

        # Empty query shows compartment apps, home bins, and desktop apps (not raw $PATH)
        initial = filter_launch_suggestions(all_items, "")
        assert all(i.source != "path" for i in initial)
        assert initial[0].source == "compartment"
        assert any(i.label == "claude" and i.command == "/home/sandbox/.local/bin/claude" for i in initial)
        assert not any(i.label == "bui" for i in host_items)

        # Fuzzy / comment search finds desktop apps and strips %u
        ff_matches = filter_launch_suggestions(all_items, "ffx")
        assert ff_matches[0].label == "Firefox"
        assert ff_matches[0].command == "/usr/bin/firefox"
        assert ff_matches[0].terminal is False

        # Terminal=true desktop entry preserves terminal=True
        htop_matches = filter_launch_suggestions(all_items, "htop")
        assert htop_matches[0].command == "/usr/bin/htop"
        assert htop_matches[0].terminal is True

        # $PATH binary shows up when queried
        py_matches = filter_launch_suggestions(all_items, "pyth")
        assert py_matches[0].label == "python3"
        assert py_matches[0].source == "path"

    def test_compartment_home_suggestions_skip_escaping_symlinks_and_icon_traversal(self, tmp_path):
        """Regression (#164): symlinked .local/bin outside home is skipped; icon traversal rejected."""
        from bui.core.desktop.icons import resolve_icon_file

        comp_root = tmp_path / "compartments"
        comp = create_compartment("untrusted-box", policy="ai-cli", base_dir=comp_root)
        outside_dir = tmp_path / "host-secret-bin"
        _make_exec(outside_dir / "host-secret-tool")

        home_local = comp.get_home_dir(comp_root) / ".local"
        home_local.mkdir(parents=True)
        (home_local / "bin").symlink_to(outside_dir)

        items = collect_compartment_suggestions(comp, base_dir=comp_root)
        assert not any(i.label == "host-secret-tool" for i in items)

        # Relative icon traversal rejected
        assert resolve_icon_file("../../../../etc/passwd") is None
        assert resolve_icon_file("subdir/evil") is None


class TestLaunchCommandModalUI:
    @pytest.mark.asyncio
    async def test_desktop_app_tab_complete_and_launch_from_dashboard(self, tmp_path):
        comp_root = tmp_path / "compartments"
        host_apps = tmp_path / "host-apps"
        _write_desktop(host_apps, "firefox", "Firefox", "/usr/bin/firefox --new-instance %u", comment="Web Browser")
        _write_desktop(host_apps, "nvtop", "NVTop Monitor", "/usr/bin/nvtop", comment="GPU Monitor", terminal=True)

        create_compartment("browsing", policy="browser", base_dir=comp_root)
        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            applications_dir=tmp_path / "user-apps",
            bin_dir=tmp_path / "user-bin",
            host_desktop_dirs=[host_apps],
            refresh_interval=0,
        )

        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            with patch.object(app, "_spawn_launcher") as mock_spawn:
                await pilot.press("l")
                await pilot.pause(0.15)
                assert isinstance(app.screen, LaunchCommandModal)

                # Type app display name substring and Tab-complete into command input
                cmd_input = app.screen.query_one("#launch-cmd-input", Input)
                cmd_input.value = "Firef"
                await pilot.pause()
                assert app.screen.query_one("#launch-suggestions", OptionList).option_count >= 1

                await pilot.press("tab")
                await pilot.pause()
                assert cmd_input.value == "/usr/bin/firefox --new-instance"
                assert app.screen.query_one("#launch-detach", Checkbox).value is True

                await pilot.click("#launch-ok-btn")
                await pilot.pause()
                mock_spawn.assert_called_once_with(
                    "browsing",
                    ["/usr/bin/firefox", "--new-instance"],
                    detach=True,
                    bind_cwd=False,
                )

            # Selecting a Terminal=true .desktop app automatically unchecks Detach
            with patch.object(app, "_spawn_launcher") as mock_spawn:
                await pilot.press("l")
                await pilot.pause(0.15)
                cmd_input = app.screen.query_one("#launch-cmd-input", Input)
                cmd_input.value = "NVTop"
                await pilot.pause()
                await pilot.press("tab")
                await pilot.pause()
                assert cmd_input.value == "/usr/bin/nvtop"
                assert app.screen.query_one("#launch-detach", Checkbox).value is False

                await pilot.press("enter")
                await pilot.pause()
                mock_spawn.assert_called_once_with(
                    "browsing",
                    ["/usr/bin/nvtop"],
                    detach=False,
                    bind_cwd=False,
                )
