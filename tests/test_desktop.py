"""Tests for Freedesktop .desktop discovery, rewriting, icon badging, and CLI (T8)."""

from __future__ import annotations

import json
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from bui import cli
from bui.core.compartments import create_compartment, destroy_compartment, load_compartment
from bui.core.desktop import (
    COLOR_HEX,
    DesktopEntryError,
    add_desktop_entry,
    discover_host_desktop_entries,
    find_host_desktop_entry,
    list_managed_desktop_entries,
    parse_desktop_file,
    remove_desktop_entry,
    rewrite_desktop_exec,
)

SAMPLE_CHROME_DESKTOP = """\
[Desktop Entry]
Version=1.0
Type=Application
Name=Google Chrome
Name[fr]=Google Chrome FR
Comment=Access the Internet
TryExec=/usr/bin/google-chrome-stable
Exec=/usr/bin/google-chrome-stable --enable-features=UseOzonePlatform %U
Icon={icon}
Categories=Network;WebBrowser;
Actions=new-private-window;
DBusActivatable=true
StartupWMClass=google-chrome

[Desktop Action new-private-window]
Name=New Incognito Window
Exec=/usr/bin/google-chrome-stable --incognito %U
"""


class TestExecRewriting:
    """Verify Freedesktop Exec= parsing, quoting, and field code handling."""

    def test_rewrites_exec_preserving_file_url_codes_and_stripping_metadata_codes(self):
        rewritten = rewrite_desktop_exec(
            '"/opt/My App/bin/app" --flag %i %c %k %U',
            "work",
            extra_binds=[Path("/opt/My App")],
        )
        assert rewritten.startswith("bui-launch work --detach --bind ")
        assert '"/opt/My App"' in rewritten
        assert '"/opt/My App/bin/app"' in rewritten
        assert "--flag" in rewritten
        assert rewritten.endswith(" %U")
        for stripped in ("%i", "%c", "%k"):
            assert stripped not in rewritten

    def test_terminal_app_non_detached(self):
        rewritten = rewrite_desktop_exec("/usr/bin/htop", "ops", detach=False)
        assert rewritten == "bui-launch ops -- /usr/bin/htop"


class TestHostDiscovery:
    """Verify host .desktop discovery and filtering."""

    def test_discovers_valid_apps_and_skips_hidden_and_bui_entries(self, tmp_path):
        sys_apps = tmp_path / "sys_apps"
        sys_apps.mkdir()

        (sys_apps / "google-chrome.desktop").write_text(
            SAMPLE_CHROME_DESKTOP.format(icon="google-chrome")
        )
        (sys_apps / "hidden.desktop").write_text(
            "[Desktop Entry]\nType=Application\nName=Hidden\nExec=/bin/true\nNoDisplay=true\n"
        )
        (sys_apps / "bui-work-chrome.desktop").write_text(
            "[Desktop Entry]\nType=Application\nName=Chrome [work]\n"
            "Exec=bui-launch work --detach -- /usr/bin/chrome\nX-Bui-Compartment=work\n"
        )

        entries = discover_host_desktop_entries(search_dirs=[sys_apps])
        assert [e.desktop_id for e in entries] == ["google-chrome"]

        all_entries = discover_host_desktop_entries(search_dirs=[sys_apps], include_hidden=True)
        assert [e.desktop_id for e in all_entries] == ["google-chrome", "hidden"]

        filtered = discover_host_desktop_entries(search_dirs=[sys_apps], query="internet")
        assert [e.desktop_id for e in filtered] == ["google-chrome"]
        assert discover_host_desktop_entries(search_dirs=[sys_apps], query="nonexistent") == []

        # Lookup by ID, .desktop suffix, display name, and file path
        assert find_host_desktop_entry("google-chrome", search_dirs=[sys_apps]).name == "Google Chrome"
        assert find_host_desktop_entry("google-chrome.desktop", search_dirs=[sys_apps]).name == "Google Chrome"
        assert find_host_desktop_entry("Google Chrome", search_dirs=[sys_apps]).desktop_id == "google-chrome"
        assert find_host_desktop_entry(str(sys_apps / "google-chrome.desktop")).desktop_id == "google-chrome"


class TestDesktopGenerationValidationAndCleanup:
    """Verify generation, icon badging, desktop-file-validate, removal, and destroy cleanup."""

    def test_add_generates_valid_desktop_file_and_badged_icon(self, tmp_path):
        comp_root = tmp_path / "compartments"
        sys_apps = tmp_path / "sys_apps"
        user_apps = tmp_path / "user_apps"
        icons_dir = tmp_path / "icons"
        sys_apps.mkdir()

        # Create a real SVG icon to test Qubes-colored badging
        src_icon = tmp_path / "chrome.svg"
        src_icon.write_text('<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"></svg>')
        (sys_apps / "google-chrome.desktop").write_text(
            SAMPLE_CHROME_DESKTOP.format(icon=str(src_icon))
        )

        create_compartment("untrusted-web", policy="browser", color="red", base_dir=comp_root)

        created = add_desktop_entry(
            "untrusted-web",
            "google-chrome",
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=icons_dir,
            search_dirs=[sys_apps],
        )

        assert created.entry_id == "bui-untrusted-web-google-chrome"
        assert created.path.is_file()
        assert created.name == "Google Chrome [untrusted-web]"
        assert created.icon_path != ""
        badged_svg = Path(created.icon_path)
        assert badged_svg.is_file()
        assert COLOR_HEX["red"] in badged_svg.read_text()

        # Verify sections & fields
        sections = parse_desktop_file(created.path)
        main = dict(sections[0][1])
        assert main["Name"] == "Google Chrome [untrusted-web]"
        assert "Name[fr]" not in main
        assert main["DBusActivatable"] == "false"
        assert "TryExec" not in main
        assert main["X-Bui-Compartment"] == "untrusted-web"
        assert "untrusted-web --detach -- /usr/bin/google-chrome-stable" in main["Exec"]
        assert shlex.split(main["Exec"])[0].endswith("bui-launch")
        assert main["Exec"].endswith("%U")

        # Action section must ALSO be rewritten through bui-launch
        action_sec = next(items for name, items in sections if name == "Desktop Action new-private-window")
        action_dict = dict(action_sec)
        assert "untrusted-web --detach -- /usr/bin/google-chrome-stable --incognito" in action_dict["Exec"]
        assert shlex.split(action_dict["Exec"])[0].endswith("bui-launch")

        # Tracked on compartment metadata
        comp = load_compartment("untrusted-web", base_dir=comp_root)
        assert "bui-untrusted-web-google-chrome.desktop" in comp.launchers.desktop_entries

        # Validate with real desktop-file-validate if installed
        validator = shutil.which("desktop-file-validate")
        if validator:
            res = subprocess.run([validator, str(created.path)], capture_output=True, text=True)
            assert res.returncode == 0, f"desktop-file-validate failed:\n{res.stdout}\n{res.stderr}"

        # Listing & removal
        managed = list_managed_desktop_entries(compartment="untrusted-web", applications_dir=user_apps)
        assert [m.entry_id for m in managed] == ["bui-untrusted-web-google-chrome"]

        removed = remove_desktop_entry(
            created.entry_id,
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=icons_dir,
        )
        assert not created.path.exists()
        assert not badged_svg.exists()
        assert len(removed) == 2
        assert load_compartment("untrusted-web", base_dir=comp_root).launchers.desktop_entries == []

    def test_remove_refuses_non_bui_desktop_entry(self, tmp_path):
        user_apps = tmp_path / "user_apps"
        user_apps.mkdir()
        foreign = user_apps / "firefox.desktop"
        foreign.write_text("[Desktop Entry]\nType=Application\nName=Firefox\nExec=firefox\n")

        with pytest.raises(DesktopEntryError, match="Refusing to remove non-bui"):
            remove_desktop_entry("firefox", applications_dir=user_apps, icons_dir=tmp_path / "icons")
        assert foreign.exists()

    def test_destroy_compartment_cleans_up_desktop_entry_and_badged_icon(self, tmp_path):
        comp_root = tmp_path / "compartments"
        sys_apps = tmp_path / "sys_apps"
        user_apps = tmp_path / "user_apps"
        icons_dir = tmp_path / "icons"
        sys_apps.mkdir()

        src_icon = tmp_path / "app.svg"
        src_icon.write_text('<svg xmlns="http://www.w3.org/2000/svg"></svg>')
        (sys_apps / "antigravity.desktop").write_text(
            f"[Desktop Entry]\nType=Application\nName=Antigravity\nExec=/opt/antigravity/app %F\nIcon={src_icon}\n"
        )

        create_compartment("ai-ide", policy="ai-gui-electron", color="purple", base_dir=comp_root)
        created = add_desktop_entry(
            "ai-ide",
            "antigravity",
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=icons_dir,
            search_dirs=[sys_apps],
        )
        assert created.path.exists()
        assert Path(created.icon_path).exists()

        summary = destroy_compartment(
            "ai-ide",
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=icons_dir,
        )
        assert not created.path.exists()
        assert not Path(created.icon_path).exists()
        assert str(created.path) in summary["removed_desktop_entries"]
        assert created.icon_path in summary["removed_icons"]


class TestDesktopCLI:
    """Test `bui desktop list-host|add|list|remove` CLI subcommands."""

    def test_desktop_cli_flow(self, tmp_path, capsys):
        comp_root = tmp_path / "compartments"
        sys_apps = tmp_path / "sys_apps"
        user_apps = tmp_path / "user_apps"
        icons_dir = tmp_path / "icons"
        sys_apps.mkdir()

        (sys_apps / "chatgpt.desktop").write_text(
            "[Desktop Entry]\nType=Application\nName=ChatGPT Desktop\nExec=/opt/chatgpt/chatgpt %U\n"
        )
        create_compartment("ai", base_dir=comp_root)

        cli.handle_desktop_command(["list-host", "--json"], search_dirs=[sys_apps])
        host_list = json.loads(capsys.readouterr().out)
        assert [h["desktop_id"] for h in host_list] == ["chatgpt"]

        cli.handle_desktop_command(
            ["add", "ai", "chatgpt", "--no-badge"],
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=icons_dir,
            search_dirs=[sys_apps],
        )
        assert "Created launcher:" in capsys.readouterr().out

        cli.handle_desktop_command(["list", "ai", "--json"], applications_dir=user_apps)
        managed = json.loads(capsys.readouterr().out)
        assert len(managed) == 1
        assert managed[0]["entry_id"] == "bui-ai-chatgpt"

        cli.handle_desktop_command(
            ["remove", "bui-ai-chatgpt"],
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=icons_dir,
        )
        assert "Removed:" in capsys.readouterr().out

    def test_double_dash_preserves_desktop_as_command(self):
        with patch.object(sys, "argv", ["bui", "--", "desktop"]):
            parsed = cli.parse_args()
            assert parsed.command == ["desktop"]

    def test_rejects_newline_injection_and_caps_oversized_icon(self, tmp_path):
        comp_root = tmp_path / "compartments"
        sys_apps = tmp_path / "sys_apps"
        user_apps = tmp_path / "user_apps"
        icons_dir = tmp_path / "icons"
        sys_apps.mkdir()

        big_icon = tmp_path / "huge.png"
        big_icon.write_bytes(b"\x89PNG" + b"0" * (2 * 1024 * 1024 + 10))
        (sys_apps / "demo.desktop").write_text(
            f"[Desktop Entry]\nType=Application\nName=Demo\nExec=/usr/bin/true\nIcon={big_icon}\n"
        )
        create_compartment("work", base_dir=comp_root)

        with pytest.raises(DesktopEntryError, match="control/newline"):
            add_desktop_entry(
                "work",
                "demo",
                custom_name="Safe\nExec=/bin/evil",
                base_dir=comp_root,
                applications_dir=user_apps,
                icons_dir=icons_dir,
                search_dirs=[sys_apps],
            )

        # Oversized icon (>2 MiB) is skipped safely without crashing or embedding huge SVG
        created = add_desktop_entry(
            "work",
            "demo",
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=icons_dir,
            search_dirs=[sys_apps],
        )
        assert created.icon_path == ""
