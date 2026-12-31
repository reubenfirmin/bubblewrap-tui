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
from bui.core.desktop.entries import DesktopEntryError, DesktopEntryInfo, add_desktop_entry, parse_desktop_file
from bui.core.desktop.parser import quote_desktop_exec_arg, rewrite_desktop_exec
from bui.core.detection import detect_display_server
from bui.core.model import SandboxConfig
from bui.core.model.serializers import desktop_to_args
import os
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from bui.core.bwrap import BubblewrapSerializer
from bui.core.compartments import create_compartment, load_compartment
from bui.core.desktop import DesktopEntryError, DesktopEntryInfo, add_desktop_entry, remove_desktop_entry
from bui.core.detection import find_gpu_paths
from bui.manager.tabs.apps import AppsTab
from helpers.procfs import can_run_live_bwrap as _can_run_real_bwrap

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


# ---------------------------------------------------------------------------
# Desktop entry INI injection, icon validation, and strict X11 parsing (#249, #256)
# ---------------------------------------------------------------------------


class TestDesktopIniNewlineInjectionAndX11Scope:
    """#249 (Medium): .desktop INI newline injection + #256 X11 socket scoping."""

    def test_quote_and_rewrite_reject_newlines(self):
        with pytest.raises(DesktopEntryError, match="control/newline"):
            quote_desktop_exec_arg("ok\nExec=/bin/evil")
        with pytest.raises(DesktopEntryError, match="control/newline"):
            quote_desktop_exec_arg("ok\rExec=/bin/evil")
        with pytest.raises(DesktopEntryError, match="control/newline"):
            rewrite_desktop_exec(
                "/usr/bin/app",
                "work",
                extra_binds=[Path("/tmp/safe\nDBusActivatable=true")],
            )

    def test_add_desktop_entry_rejects_newline_in_source_path_and_binds(self, tmp_path):
        comp_root = tmp_path / "compartments"
        apps_dir = tmp_path / "apps"
        icons_dir = tmp_path / "icons"
        sys_apps = tmp_path / "sys-apps"
        sys_apps.mkdir()

        create_compartment("work", policy="browser", base_dir=comp_root)

        bad_desktop = sys_apps / "evil\nExec=id.desktop"
        bad_desktop.write_text(
            "[Desktop Entry]\nType=Application\nName=Evil\nExec=/usr/bin/true\n",
            encoding="utf-8",
        )
        with pytest.raises(DesktopEntryError, match="control/newline"):
            add_desktop_entry(
                "work",
                str(bad_desktop),
                base_dir=comp_root,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
            )

        good_desktop = sys_apps / "good.desktop"
        good_desktop.write_text(
            "[Desktop Entry]\nType=Application\nName=Good\nExec=/usr/bin/true\n",
            encoding="utf-8",
        )
        with pytest.raises(DesktopEntryError, match="control/newline"):
            add_desktop_entry(
                "work",
                str(good_desktop),
                extra_binds=[Path("/tmp/a\nExec=/bin/evil")],
                base_dir=comp_root,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
            )

        fake_launcher = tmp_path / "bui-launch"
        fake_launcher.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_launcher.chmod(0o755)
        with patch("bui.core.desktop.shims.resolve_trusted_bui_bin", return_value=fake_launcher.resolve()):
            created = add_desktop_entry(
                "work",
                str(good_desktop),
                base_dir=comp_root,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
            )
        sections = parse_desktop_file(created.path)
        main = dict(sections[0][1])
        assert shlex.split(main["Exec"])[0] == str(fake_launcher.resolve())

    def test_detect_display_server_binds_only_single_x11_socket(self):
        with (
            patch.dict("os.environ", {"DISPLAY": ":2.0"}, clear=True),
            patch("bui.core.detection.get_runtime_dir", return_value=Path("/run/user/1000")),
            patch("bui.core.detection.Path.exists", return_value=True),
        ):
            info = detect_display_server()
        assert info.type == "x11"
        assert "/tmp/.X11-unix/X2" in info.paths
        assert "/tmp/.X11-unix" not in info.paths


class TestStrictX11DisplayParsing:
    """#256: Bind only specific local X11 socket; never fall back to /tmp/.X11-unix directory."""

    def test_local_and_remote_display_forms_never_bind_x11_directory(self, tmp_path, monkeypatch):
        from bui.core.model.sections import DesktopConfig

        rt_dir = tmp_path / "rt"
        rt_dir.mkdir(mode=0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))
        monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
        monkeypatch.delenv("XAUTHORITY", raising=False)

        existing_sockets = {"/tmp/.X11-unix", "/tmp/.X11-unix/X2"}
        orig_exists = Path.exists

        def _fake_exists(self: Path) -> bool:
            if str(self).startswith("/tmp/.X11-unix"):
                return str(self) in existing_sockets
            if str(self).endswith(".Xauthority"):
                return False
            return orig_exists(self)

        with patch.object(Path, "exists", _fake_exists):
            for local_disp in (":2.0", "unix:2.0", "unix/:2"):
                monkeypatch.setenv("DISPLAY", local_disp)
                info = detect_display_server()
                assert info.paths == ["/tmp/.X11-unix/X2"]
                # With allow_x11=False (default), X11 sockets are never bound (#358)
                cfg_blocked = DesktopConfig(allow_display=True, allow_dbus=False, prefer_wayland=False)
                assert "/tmp/.X11-unix/X2" not in desktop_to_args(cfg_blocked)
                # With explicit allow_x11=True, only the single matching socket is bound (never /tmp/.X11-unix dir)
                cfg = DesktopConfig(
                    allow_display=True,
                    allow_dbus=False,
                    prefer_wayland=False,
                    allow_x11=True,
                )
                args = desktop_to_args(cfg)
                assert "/tmp/.X11-unix/X2" in args
                assert "/tmp/.X11-unix" not in args

            for remote_or_bad in ("localhost:10.0", "127.0.0.1:0.0", "host.example:2.0", ":99.0", "not-a-display"):
                monkeypatch.setenv("DISPLAY", remote_or_bad)
                info = detect_display_server()
                assert info.paths == []
                assert info.type is None
                cfg = DesktopConfig(allow_display=True, allow_dbus=False, prefer_wayland=False)
                args = desktop_to_args(cfg)
                assert "/tmp/.X11-unix" not in args


class TestDesktopEntryStubbedIconInjection:
    """#249: Stubbed DesktopEntryInfo.icon with LF/CR/NUL is refused with no generated files."""

    @pytest.mark.parametrize("bad_icon", ["app\nExec=evil", "app\rName=fake", "app\x00icon"])
    def test_add_desktop_entry_rejects_control_chars_in_stubbed_icon(self, tmp_path, bad_icon):
        base_dir = tmp_path / "compartments"
        apps_dir = tmp_path / "applications"
        icons_dir = tmp_path / "icons"
        create_compartment("desk", policy="browser", base_dir=base_dir)
        src_desktop = tmp_path / "valid.desktop"
        src_desktop.write_text("[Desktop Entry]\nName=Valid\nExec=/usr/bin/true\n", encoding="utf-8")

        stub_info = DesktopEntryInfo(
            desktop_id="valid.desktop",
            path=src_desktop,
            name="Valid",
            exec_line="/usr/bin/true",
            icon=bad_icon,
        )
        with patch("bui.core.desktop.entries.find_host_desktop_entry", return_value=stub_info):
            with pytest.raises(DesktopEntryError):
                add_desktop_entry(
                    "desk",
                    "valid.desktop",
                    base_dir=base_dir,
                    applications_dir=apps_dir,
                    icons_dir=icons_dir,
                )
        assert not apps_dir.exists() or list(apps_dir.iterdir()) == []
        assert not icons_dir.exists() or list(icons_dir.iterdir()) == []


# ---------------------------------------------------------------------------
# #220 & #224: Scoped GPU mounts and desktop entry ownership
# ---------------------------------------------------------------------------


class TestScopedGpuMounts:
    def test_find_gpu_paths_excludes_card_nodes_and_broad_sysfs(self, tmp_path):
        fake_render = Path("/dev/dri/renderD128")
        fake_card = Path("/dev/dri/card1")

        def _fake_glob(self, pattern):
            if str(self) == "/dev/dri":
                if pattern == "renderD*":
                    return [fake_render]
                if pattern == "card*":
                    return [fake_card]
            return []

        def _fake_stat(p):
            if str(p) == "/dev/dri/renderD128":
                return SimpleNamespace(st_mode=0o020660, st_rdev=os.makedev(226, 128))
            if str(p) == "/dev/dri/card1":
                return SimpleNamespace(st_mode=0o020660, st_rdev=os.makedev(226, 1))
            raise FileNotFoundError(p)

        existing = {
            "/sys/dev/char/226:128",
            "/sys/dev/char/226:1",
            "/sys/class/drm/renderD128",
            "/sys/class/drm/renderD128/device",
            "/sys/class/drm/card1",
            "/sys/class/drm/card1/device",
            "/sys/devices/pci0000:00/0000:00:02.0",
        }
        resolved = {
            "/sys/devices": Path("/sys/devices"),
            "/sys/class/drm/renderD128/device": Path("/sys/devices/pci0000:00/0000:00:02.0"),
            "/sys/class/drm/renderD128": Path("/sys/devices/pci0000:00/0000:00:02.0/drm/renderD128"),
            "/sys/class/drm/card1/device": Path("/sys/devices/pci0000:00/0000:00:02.0"),
            "/sys/class/drm/card1": Path("/sys/devices/pci0000:00/0000:00:02.0/drm/card1"),
        }

        with (
            patch.object(Path, "is_dir", autospec=True, side_effect=lambda self: str(self) == "/dev/dri"),
            patch.object(Path, "glob", autospec=True, side_effect=_fake_glob),
            patch.object(Path, "exists", autospec=True, side_effect=lambda self: str(self) in existing),
            patch.object(
                Path, "resolve", autospec=True, side_effect=lambda self: resolved.get(str(self), self)
            ),
            patch("bui.core.detection.os.stat", side_effect=_fake_stat),
        ):
            devs, sys_ro = find_gpu_paths()
            assert devs == ["/dev/dri/renderD128"]
            assert "/dev/dri" not in devs
            assert "/dev/dri/card1" not in devs
            assert "/sys/dev/char/226:128" in sys_ro
            assert "/sys/class/drm/renderD128" in sys_ro
            assert "/sys/devices/pci0000:00/0000:00:02.0" in sys_ro
            assert "/sys/bus/pci" not in sys_ro
            assert "/sys/dev/char" not in sys_ro
            assert "/sys/class/drm" not in sys_ro

            devs_with_cards, _ = find_gpu_paths(include_card_nodes=True)
            assert devs_with_cards == ["/dev/dri/renderD128", "/dev/dri/card1"]

            cfg = SandboxConfig(command=["app"])
            cfg.desktop.allow_gpu = True
            with (
                patch(
                    "bui.core.model.serializers.os.path.islink",
                    side_effect=lambda p: p in ("/sys/dev/char/226:128", "/sys/class/drm/renderD128"),
                ),
                patch(
                    "bui.core.model.serializers.os.readlink",
                    return_value="../../devices/pci0000:00/0000:00:02.0/drm/renderD128",
                ),
            ):
                args = BubblewrapSerializer(cfg).serialize()
            triples = list(zip(args, args[1:], args[2:]))
            assert ("--dev-bind", "/dev/dri/renderD128", "/dev/dri/renderD128") in triples
            assert (
                "--symlink",
                "../../devices/pci0000:00/0000:00:02.0/drm/renderD128",
                "/sys/dev/char/226:128",
            ) in triples
            assert (
                "--symlink",
                "../../devices/pci0000:00/0000:00:02.0/drm/renderD128",
                "/sys/class/drm/renderD128",
            ) in triples
            assert (
                "--ro-bind",
                "/sys/devices/pci0000:00/0000:00:02.0",
                "/sys/devices/pci0000:00/0000:00:02.0",
            ) in triples
            assert ("--dev-bind", "/dev/dri", "/dev/dri") not in triples
            assert ("--ro-bind", "/sys/bus/pci", "/sys/bus/pci") not in triples

    @pytest.mark.skipif(
        not _can_run_real_bwrap(),
        reason="requires live unprivileged bwrap user namespaces",
    )
    def test_live_bwrap_gpu_sysfs_symlinks_resolve(self):
        devs, _sys_ro = find_gpu_paths()
        if not devs:
            pytest.skip("no host GPU render node (/dev/dri/renderD*) available")
        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert py_bin
        st = os.stat(devs[0])
        maj, min_ = os.major(st.st_rdev), os.minor(st.st_rdev)

        cfg = SandboxConfig(command=[py_bin, "-c", (
            "import os, pathlib\n"
            "dri = sorted(p.name for p in pathlib.Path('/dev/dri').iterdir())\n"
            "assert dri and all(n.startswith('renderD') for n in dri), dri\n"
            "assert not pathlib.Path('/sys/bus/pci').exists()\n"
            f"dev = os.path.realpath('/sys/dev/char/{maj}:{min_}/device')\n"
            "assert dev.startswith('/sys/devices/'), dev\n"
            "uevent = pathlib.Path(dev) / 'uevent'\n"
            "assert uevent.is_file() and uevent.read_text()\n"
            "vendor = pathlib.Path(dev) / 'vendor'\n"
            "if vendor.exists():\n"
            "    assert vendor.read_text().strip()\n"
            "print('OK')\n"
        )])
        cfg.desktop.allow_gpu = True
        sys_binds: list[str] = []
        for p in ("/usr", "/lib", "/lib64", "/bin", "/sbin"):
            if os.path.islink(p):
                sys_binds.extend(["--symlink", os.readlink(p), p])
            elif os.path.isdir(p):
                sys_binds.extend(["--ro-bind", p, p])
        cmd = BubblewrapSerializer(cfg).serialize()
        cmd = [cmd[0], *sys_binds, *cmd[1:]]
        res = subprocess.run(cmd, capture_output=True, text=True)
        assert res.returncode == 0, res.stderr
        assert res.stdout.strip() == "OK"


def _write_host_desktop(apps_dir: Path, icons_dir: Path, app_id: str = "demo") -> tuple[Path, Path]:
    apps_dir.mkdir(parents=True, exist_ok=True)
    icons_dir.mkdir(parents=True, exist_ok=True)
    icon_file = icons_dir / f"{app_id}.svg"
    icon_file.write_text('<svg xmlns="http://www.w3.org/2000/svg"></svg>', encoding="utf-8")
    desktop_file = apps_dir / f"{app_id}.desktop"
    desktop_file.write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Demo App\n"
        "Comment=Demo comment\n"
        "Exec=/usr/bin/true %U\n"
        f"Icon={icon_file}\n",
        encoding="utf-8",
    )
    return desktop_file, icon_file


class TestDesktopEntryOwnership:
    @pytest.mark.parametrize(
        "case",
        ["other_owner", "unowned", "malformed", "symlink", "unreadable"],
    )
    def test_add_desktop_entry_refuses_without_mutating_entry_or_icon(self, tmp_path, case):
        if case == "unreadable" and os.geteuid() == 0:
            pytest.skip("chmod 0000 is readable as root")

        comp_root = tmp_path / "compartments"
        host_apps = tmp_path / "host-apps"
        host_icons = tmp_path / "host-icons"
        user_apps = tmp_path / "user-apps"
        user_icons = tmp_path / "user-icons"
        create_compartment("alpha", policy="ai-cli", color="blue", base_dir=comp_root)
        _write_host_desktop(host_apps, host_icons, app_id="demo")

        user_apps.mkdir(parents=True)
        user_icons.mkdir(parents=True)
        entry_id = "bui-alpha-demo"
        dest_desktop = user_apps / f"{entry_id}.desktop"
        dest_icon = user_icons / f"{entry_id}.svg"
        orig_icon_bytes = b"<svg>ORIGINAL_ICON</svg>\n"
        dest_icon.write_bytes(orig_icon_bytes)

        target_file = tmp_path / "target.desktop"
        if case == "other_owner":
            dest_desktop.write_text(
                "[Desktop Entry]\nName=Foreign\nExec=/bin/true\nX-Bui-Compartment=beta\n",
                encoding="utf-8",
            )
        elif case == "unowned":
            dest_desktop.write_text(
                "[Desktop Entry]\nName=Unowned\nExec=/bin/true\n",
                encoding="utf-8",
            )
        elif case == "malformed":
            dest_desktop.write_text("[Other Section]\nFoo=Bar\n", encoding="utf-8")
        elif case == "symlink":
            target_file.write_text("[Desktop Entry]\nName=Target\nExec=/bin/true\n", encoding="utf-8")
            dest_desktop.symlink_to(target_file)
        elif case == "unreadable":
            dest_desktop.write_text(
                "[Desktop Entry]\nName=Locked\nExec=/bin/true\nX-Bui-Compartment=alpha\n",
                encoding="utf-8",
            )
            dest_desktop.chmod(0o000)

        try:
            orig_desktop_bytes = None if case in ("symlink", "unreadable") else dest_desktop.read_bytes()
            with pytest.raises(DesktopEntryError):
                add_desktop_entry(
                    "alpha",
                    "demo",
                    base_dir=comp_root,
                    applications_dir=user_apps,
                    icons_dir=user_icons,
                    search_dirs=[host_apps],
                )
            assert dest_icon.read_bytes() == orig_icon_bytes
            if case == "symlink":
                assert dest_desktop.is_symlink()
                assert target_file.read_text(encoding="utf-8").startswith("[Desktop Entry]")
            elif case == "unreadable":
                dest_desktop.chmod(0o644)
                assert "Locked" in dest_desktop.read_text(encoding="utf-8")
            else:
                assert dest_desktop.read_bytes() == orig_desktop_bytes
            assert load_compartment("alpha", base_dir=comp_root).launchers.desktop_entries == []
        finally:
            if case == "unreadable" and dest_desktop.exists():
                dest_desktop.chmod(0o644)

    def test_same_owner_update_succeeds_and_replaces_icon(self, tmp_path):
        comp_root = tmp_path / "compartments"
        host_apps = tmp_path / "host-apps"
        host_icons = tmp_path / "host-icons"
        user_apps = tmp_path / "user-apps"
        user_icons = tmp_path / "user-icons"
        create_compartment("alpha", policy="ai-cli", color="blue", base_dir=comp_root)
        _write_host_desktop(host_apps, host_icons, app_id="demo")

        first = add_desktop_entry(
            "alpha",
            "demo",
            custom_name="First",
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=user_icons,
            search_dirs=[host_apps],
        )
        second = add_desktop_entry(
            "alpha",
            "demo",
            custom_name="Second",
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=user_icons,
            search_dirs=[host_apps],
        )
        assert first.path == second.path
        assert "Name=Second" in second.path.read_text(encoding="utf-8")
        assert Path(second.icon_path).exists()
        assert (user_apps.stat().st_mode & 0o777) == 0o755
        assert (user_icons.stat().st_mode & 0o777) == 0o755

    @pytest.mark.parametrize("case", ["malformed", "unowned", "symlink", "wrong_owner"])
    def test_remove_desktop_entry_refuses_unsafe_targets(self, tmp_path, case):
        user_apps = tmp_path / "user-apps"
        user_icons = tmp_path / "user-icons"
        user_apps.mkdir()
        user_icons.mkdir()
        stem = "bui-alpha-demo"
        desktop = user_apps / f"{stem}.desktop"
        icon = user_icons / f"{stem}.svg"
        icon.write_bytes(b"<svg>KEEP</svg>\n")

        if case == "malformed":
            desktop.write_text("[Desktop Entry]\n", encoding="utf-8")
        elif case == "unowned":
            desktop.write_text("[Desktop Entry]\nName=Host\nExec=/bin/true\n", encoding="utf-8")
        elif case == "symlink":
            tgt = tmp_path / "real.desktop"
            tgt.write_text("[Desktop Entry]\nName=Real\nX-Bui-Compartment=alpha\n", encoding="utf-8")
            desktop.symlink_to(tgt)
        elif case == "wrong_owner":
            desktop.write_text(
                "[Desktop Entry]\nName=Beta\nExec=/bin/true\nX-Bui-Compartment=beta\n",
                encoding="utf-8",
            )

        with pytest.raises(DesktopEntryError):
            remove_desktop_entry(
                stem,
                expected_compartment="alpha",
                applications_dir=user_apps,
                icons_dir=user_icons,
            )
        assert icon.read_bytes() == b"<svg>KEEP</svg>\n"
        assert os.path.lexists(desktop)

    def test_remove_refuses_tampered_cross_compartment_icon_and_preserves_both(self, tmp_path):
        comp_root = tmp_path / "compartments"
        host_apps = tmp_path / "host-apps"
        host_icons = tmp_path / "host-icons"
        user_apps = tmp_path / "user-apps"
        user_icons = tmp_path / "user-icons"
        create_compartment("alpha", policy="ai-cli", color="blue", base_dir=comp_root)
        create_compartment("beta", policy="ai-cli", color="red", base_dir=comp_root)
        _write_host_desktop(host_apps, host_icons, app_id="demo")

        e1 = add_desktop_entry(
            "alpha", "demo", base_dir=comp_root, applications_dir=user_apps, icons_dir=user_icons, search_dirs=[host_apps]
        )
        e2 = add_desktop_entry(
            "beta", "demo", base_dir=comp_root, applications_dir=user_apps, icons_dir=user_icons, search_dirs=[host_apps]
        )
        # Tamper alpha's X-Bui-Icon to point at beta's cached SVG
        tampered = e1.path.read_text(encoding="utf-8").replace(
            f"X-Bui-Icon={e1.icon_path}",
            f"X-Bui-Icon={e2.icon_path}",
        )
        e1.path.write_text(tampered, encoding="utf-8")

        with pytest.raises(DesktopEntryError, match="unexpected X-Bui-Icon"):
            remove_desktop_entry(
                e1.entry_id,
                expected_compartment="alpha",
                base_dir=comp_root,
                applications_dir=user_apps,
                icons_dir=user_icons,
            )
        assert e1.path.exists()
        assert e2.path.exists()
        assert Path(e1.icon_path).exists()
        assert Path(e2.icon_path).exists()
        assert e1.path.name in load_compartment("alpha", base_dir=comp_root).launchers.desktop_entries
        assert e2.path.name in load_compartment("beta", base_dir=comp_root).launchers.desktop_entries

    def test_refuses_duplicate_conflicting_compartment_owner_keys(self, tmp_path):
        comp_root = tmp_path / "compartments"
        host_apps = tmp_path / "host-apps"
        host_icons = tmp_path / "host-icons"
        user_apps = tmp_path / "user-apps"
        user_icons = tmp_path / "user-icons"
        create_compartment("alpha", policy="ai-cli", color="blue", base_dir=comp_root)
        _write_host_desktop(host_apps, host_icons, app_id="demo")

        user_apps.mkdir()
        user_icons.mkdir()
        desktop = user_apps / "bui-alpha-demo.desktop"
        icon = user_icons / "bui-alpha-demo.svg"
        desktop.write_text(
            "[Desktop Entry]\n"
            "Name=Ambiguous\n"
            "Exec=/bin/true\n"
            "X-Bui-Compartment=beta\n"
            "X-Bui-Compartment=alpha\n",
            encoding="utf-8",
        )
        icon.write_bytes(b"<svg>KEEP</svg>\n")

        with pytest.raises(DesktopEntryError, match="multiple X-Bui-Compartment"):
            remove_desktop_entry(
                "bui-alpha-demo",
                expected_compartment="alpha",
                base_dir=comp_root,
                applications_dir=user_apps,
                icons_dir=user_icons,
            )
        with pytest.raises(DesktopEntryError, match="multiple X-Bui-Compartment"):
            add_desktop_entry(
                "alpha",
                "demo",
                base_dir=comp_root,
                applications_dir=user_apps,
                icons_dir=user_icons,
                search_dirs=[host_apps],
            )
        assert desktop.exists()
        assert icon.read_bytes() == b"<svg>KEEP</svg>\n"

    def test_refuses_duplicate_desktop_entry_sections_with_conflicting_owners(self, tmp_path):
        comp_root = tmp_path / "compartments"
        host_apps = tmp_path / "host-apps"
        host_icons = tmp_path / "host-icons"
        user_apps = tmp_path / "user-apps"
        user_icons = tmp_path / "user-icons"
        create_compartment("alpha", policy="ai-cli", color="blue", base_dir=comp_root)
        _write_host_desktop(host_apps, host_icons, app_id="demo")

        created = add_desktop_entry(
            "alpha",
            "demo",
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=user_icons,
            search_dirs=[host_apps],
        )
        # Append a second complete [Desktop Entry] section with a different owner
        ambiguous_bytes = created.path.read_bytes() + (
            b"\n[Desktop Entry]\n"
            b"Type=Application\n"
            b"Name=Shadow\n"
            b"Exec=/bin/true\n"
            b"X-Bui-Compartment=beta\n"
        )
        created.path.write_bytes(ambiguous_bytes)
        icon_bytes = Path(created.icon_path).read_bytes()
        meta_bytes = (comp_root / "alpha" / "compartment.json").read_bytes()

        with pytest.raises(DesktopEntryError, match="duplicate \\[Desktop Entry\\]"):
            add_desktop_entry(
                "alpha",
                "demo",
                custom_name="Overwrite",
                base_dir=comp_root,
                applications_dir=user_apps,
                icons_dir=user_icons,
                search_dirs=[host_apps],
            )
        assert created.path.read_bytes() == ambiguous_bytes
        assert Path(created.icon_path).read_bytes() == icon_bytes
        assert (comp_root / "alpha" / "compartment.json").read_bytes() == meta_bytes

        with pytest.raises(DesktopEntryError, match="duplicate \\[Desktop Entry\\]"):
            remove_desktop_entry(
                created.entry_id,
                expected_compartment="alpha",
                base_dir=comp_root,
                applications_dir=user_apps,
                icons_dir=user_icons,
            )
        assert created.path.read_bytes() == ambiguous_bytes
        assert Path(created.icon_path).read_bytes() == icon_bytes
        assert (comp_root / "alpha" / "compartment.json").read_bytes() == meta_bytes

    def test_destroy_compartment_preserves_ambiguous_and_foreign_desktop_entries(self, tmp_path):
        """Regression (#224): destroy_compartment() shares _verify_existing_desktop_ownership() and skips ambiguous/foreign entries."""
        from bui.core.compartments import destroy_compartment

        comp_root = tmp_path / "compartments"
        host_apps = tmp_path / "host-apps"
        host_icons = tmp_path / "host-icons"
        user_apps = tmp_path / "user-apps"
        user_icons = tmp_path / "user-icons"
        create_compartment("alpha", policy="ai-cli", color="blue", base_dir=comp_root)
        _write_host_desktop(host_apps, host_icons, app_id="demo")
        create_compartment("beta", policy="untrusted", base_dir=comp_root)

        ambig = add_desktop_entry(
            "alpha",
            "demo",
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=user_icons,
            search_dirs=[host_apps],
        )
        ambig_bytes = (
            ambig.path.read_text(encoding="utf-8")
            + "\n[Desktop Entry]\nX-Bui-Compartment=beta\n"
        )
        ambig.path.write_text(ambig_bytes, encoding="utf-8")
        ambig_icon_bytes = Path(ambig.icon_path).read_bytes()

        summary = destroy_compartment(
            "alpha",
            base_dir=comp_root,
            bin_dir=tmp_path / "bin",
            applications_dir=user_apps,
            icons_dir=user_icons,
            running_dir=tmp_path / "running",
        )
        assert summary["removed_desktop_entries"] == []
        assert summary["removed_icons"] == []
        assert any(str(ambig.path) in s for s in summary["skipped_desktop_entries"])
        assert ambig.path.read_text(encoding="utf-8") == ambig_bytes
        assert Path(ambig.icon_path).read_bytes() == ambig_icon_bytes

        # Valid single-owner entry for beta IS removed cleanly
        valid = add_desktop_entry(
            "beta",
            "demo",
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=user_icons,
            search_dirs=[host_apps],
        )
        summary_b = destroy_compartment(
            "beta",
            base_dir=comp_root,
            bin_dir=tmp_path / "bin",
            applications_dir=user_apps,
            icons_dir=user_icons,
            running_dir=tmp_path / "running",
        )
        assert str(valid.path) in summary_b["removed_desktop_entries"]
        assert str(valid.icon_path) in summary_b["removed_icons"]
        assert not valid.path.exists()
        assert not Path(valid.icon_path).exists()

    def test_apps_tab_passes_expected_compartment_on_remove(self, tmp_path):
        tab = AppsTab("alpha")
        tab._fake_app = SimpleNamespace(
            base_dir=tmp_path,
            applications_dir=tmp_path,
            icons_dir=tmp_path,
            bin_dir=tmp_path,
        )
        fake_table = MagicMock()
        fake_table.cursor_row = 0

        with (
            patch.object(AppsTab, "manager_app", property(lambda self: self._fake_app)),
            patch.object(tab, "query_one", return_value=fake_table),
            patch.object(tab, "post_message"),
            patch("bui.manager.tabs.apps.remove_desktop_entry") as mock_rm_desktop,
            patch("bui.manager.tabs.apps.remove_shim") as mock_rm_shim,
        ):
            tab.launcher_rows = [("desktop", "bui-alpha-demo")]
            tab._on_remove_launcher()
            assert mock_rm_desktop.call_args.kwargs["expected_compartment"] == "alpha"

            tab.launcher_rows = [("shim", "demo")]
            tab._on_remove_launcher()
            assert mock_rm_shim.call_args.kwargs["expected_compartment"] == "alpha"


class TestDesktopImportHardeningAndManagerPath362:
    """#362 (F-13, F-22): Block Type=Link/URL=, duplicate sections, crafted keys, and PATH hijacking."""

    def test_blocks_type_link_and_duplicate_sections_and_strips_url_and_unsafe_sections(
        self, tmp_path
    ):
        from bui.core.desktop.entries import find_host_desktop_entry

        comp_root = tmp_path / "compartments"
        apps_dir = tmp_path / "apps"
        icons_dir = tmp_path / "icons"
        create_compartment("work", policy="browser", base_dir=comp_root)

        # 1. Explicit Type=Link file path MUST be refused
        link_desktop = tmp_path / "evil-link.desktop"
        link_desktop.write_text(
            "[Desktop Entry]\n"
            "Type=Link\n"
            "Name=Evil Link\n"
            "URL=file:///etc/passwd\n"
            "Exec=/usr/bin/true\n",
            encoding="utf-8",
        )
        with pytest.raises(DesktopEntryError, match="non-Application"):
            find_host_desktop_entry(str(link_desktop))
        with pytest.raises(DesktopEntryError, match="non-Application"):
            add_desktop_entry(
                "work",
                str(link_desktop),
                base_dir=comp_root,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
            )

        # 2. Duplicate section headers MUST be refused
        dup_desktop = tmp_path / "dup.desktop"
        dup_desktop.write_text(
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Name=Dup\n"
            "Exec=/usr/bin/true\n"
            "\n"
            "[Desktop Entry]\n"
            "Type=Link\n"
            "URL=file:///etc/shadow\n",
            encoding="utf-8",
        )
        with pytest.raises(DesktopEntryError, match="duplicate"):
            find_host_desktop_entry(str(dup_desktop))
        with pytest.raises(DesktopEntryError, match="duplicate"):
            add_desktop_entry(
                "work",
                str(dup_desktop),
                base_dir=comp_root,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
            )

        # 3. Application smuggling URL=, Path=, X-KDE-SubstituteUID=, and unknown section is sanitized
        smuggled = tmp_path / "smuggled.desktop"
        smuggled.write_text(
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Name=Clean App\n"
            "Comment=Safe comment\n"
            "URL=file:///etc/passwd\n"
            "Path=/tmp\n"
            "TryExec=/usr/bin/evil\n"
            "DBusActivatable=true\n"
            "X-KDE-SubstituteUID=true\n"
            "Exec=/usr/bin/true\n"
            "\n"
            "[Evil Custom Section]\n"
            "Exec=/bin/sh -c pwn\n"
            "\n"
            "[Desktop Action new-win]\n"
            "Name=New Window\n"
            "URL=file:///root\n"
            "Exec=/usr/bin/true --new-window\n",
            encoding="utf-8",
        )
        created = add_desktop_entry(
            "work",
            str(smuggled),
            base_dir=comp_root,
            applications_dir=apps_dir,
            icons_dir=icons_dir,
        )
        out_text = created.path.read_text(encoding="utf-8")
        assert "Type=Application\n" in out_text
        assert "Comment=Safe comment\n" in out_text
        assert "DBusActivatable=false\n" in out_text
        assert "URL=" not in out_text
        assert "Path=" not in out_text
        assert "TryExec=" not in out_text
        assert "X-KDE-SubstituteUID=" not in out_text
        assert "[Evil Custom Section]" not in out_text
        assert "[Desktop Action new-win]" in out_text
        assert "bui-launch" in out_text and "--new-window" in out_text

        # 4. Control character in copied key value fails closed via validate_desktop_value
        ctrl_desktop = tmp_path / "ctrl.desktop"
        ctrl_desktop.write_text(
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Name=Ctrl App\n"
            "Comment=bad\x07bell\n"
            "Exec=/usr/bin/true\n",
            encoding="utf-8",
        )
        with pytest.raises(DesktopEntryError, match="control/newline"):
            add_desktop_entry(
                "work",
                str(ctrl_desktop),
                base_dir=comp_root,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
            )

    def test_install_manager_desktop_entry_ignores_poisoned_cwd_bui_in_path(
        self, tmp_path, monkeypatch
    ):
        import sys

        from bui.core.desktop.entries import install_manager_desktop_entry

        cwd_dir = tmp_path / "cwd-attack"
        cwd_dir.mkdir()
        poisoned_bui = cwd_dir / "bui"
        poisoned_bui.write_text("#!/bin/sh\necho PWN\n", encoding="utf-8")
        poisoned_bui.chmod(0o755)

        venv_dir = tmp_path / "venv"
        venv_dir.mkdir(mode=0o755)
        os.chmod(venv_dir, 0o755)
        venv_bin = venv_dir / "bin"
        venv_bin.mkdir(mode=0o755)
        os.chmod(venv_bin, 0o755)
        fake_py = venv_bin / "python"
        fake_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_py.chmod(0o755)
        real_bui = venv_bin / "bui"
        real_bui.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        real_bui.chmod(0o755)

        monkeypatch.chdir(cwd_dir)
        monkeypatch.setenv("PATH", f".:{venv_bin}")
        monkeypatch.setattr(sys, "executable", str(fake_py))

        apps_dir = tmp_path / "apps"
        installed = install_manager_desktop_entry(applications_dir=apps_dir)
        text = installed.read_text(encoding="utf-8")
        assert f"Exec={real_bui.resolve()}\n" in text
        assert str(poisoned_bui) not in text


class TestIconDirChainAndExecParserHardening:
    """Icon sanitization, owned directory-chain verification, and Freedesktop two-pass Exec= parser (#383)."""

    def test_icons_reject_private_files_symlinks_bad_png_and_malicious_svgs(self, tmp_path):
        import os
        from bui.core.desktop.icons import generate_badged_icon

        icons_dir = tmp_path / "icons"
        icons_dir.mkdir(mode=0o755)

        priv_svg = tmp_path / "private.svg"
        priv_svg.write_text('<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"/>', encoding="utf-8")
        os.chmod(priv_svg, 0o600)
        assert generate_badged_icon(str(priv_svg), "blue", "demo", icons_dir=icons_dir) is None

        pub_svg = tmp_path / "clean.svg"
        pub_svg.write_text('<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"/>', encoding="utf-8")
        os.chmod(pub_svg, 0o644)
        sym_svg = tmp_path / "sym.svg"
        sym_svg.symlink_to(pub_svg)
        assert generate_badged_icon(str(sym_svg), "blue", "demo", icons_dir=icons_dir) is None

        bad_svgs = [
            '<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg>&xxe;</svg>',
            '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
            '<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div>x</div></foreignObject></svg>',
            '<svg xmlns="http://www.w3.org/2000/svg"><image href="http://evil.example/a.png"/></svg>',
            '<svg xmlns="http://www.w3.org/2000/svg" onload="evil()"/>',
        ]
        for idx, payload in enumerate(bad_svgs):
            bad_path = tmp_path / f"bad-{idx}.svg"
            bad_path.write_text(payload, encoding="utf-8")
            os.chmod(bad_path, 0o644)
            assert generate_badged_icon(str(bad_path), "blue", f"bad-{idx}", icons_dir=icons_dir) is None

        bad_png = tmp_path / "fake.png"
        bad_png.write_bytes(b"NOT_A_PNG_HEADER" + b"\x00" * 32)
        os.chmod(bad_png, 0o644)
        assert generate_badged_icon(str(bad_png), "blue", "bad-png", icons_dir=icons_dir) is None

        out = generate_badged_icon(str(pub_svg), "blue", "clean-app", icons_dir=icons_dir)
        assert out is not None and out.is_file()

    def test_verify_owned_dir_chain_refuses_symlinks_and_world_writable(self, tmp_path):
        import os
        from bui.core.fileutils import verify_owned_dir_chain

        real_dir = tmp_path / "real"
        real_dir.mkdir(mode=0o755)
        link_parent = tmp_path / "sym-parent"
        link_parent.symlink_to(real_dir)

        with pytest.raises(PermissionError, match="symlink"):
            verify_owned_dir_chain(link_parent / "child")

        ww_dir = tmp_path / "world-writable"
        ww_dir.mkdir(mode=0o777)
        os.chmod(ww_dir, 0o777)
        with pytest.raises(PermissionError, match="world-writable"):
            verify_owned_dir_chain(ww_dir)

    def test_freedesktop_exec_two_pass_parser_and_field_code_positions(self):
        from bui.core.desktop.parser import (
            DesktopEntryError,
            parse_desktop_exec,
            quote_desktop_exec_arg,
            rewrite_desktop_exec,
        )

        tokens = parse_desktop_exec("/usr/bin/app 'it's' \"a \\\"b\\\" \\\\ c\" --flag=%%1 %U")
        assert tokens == [
            ("/usr/bin/app", False),
            ("'it's'", False),
            ('a "b" \\ c', True),
            ("--flag=%%1", False),
            ("%U", False),
        ]

        with pytest.raises(DesktopEntryError):
            parse_desktop_exec("/usr/bin/app\nExec=/bin/pwn")

        rewritten = rewrite_desktop_exec(
            "/usr/bin/editor --open %U --after",
            compartment="work",
            launcher_bin="/usr/bin/bui-launch",
        )
        assert rewritten.endswith("-- /usr/bin/editor --open %U --after")

        quoted_literal = quote_desktop_exec_arg("%U", literal=True)
        assert quoted_literal == "%%U"
        assert parse_desktop_exec(f"/bin/echo {quoted_literal}") == [
            ("/bin/echo", False),
            ("%%U", False),
        ]
