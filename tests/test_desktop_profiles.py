"""Tests for granular desktop/hardware toggles and built-in AI/browser profiles (T5)."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import pytest
from textual.widgets import Checkbox

from bui.core.default_profiles import ensure_profiles_initialized
from bui.core.bwrap import BubblewrapSerializer, BubblewrapSummarizer
from bui.core.compartments import apply_compartment_to_config, create_compartment
from bui.core.detection import (
    AudioServerInfo,
    DisplayServerInfo,
    detect_audio_server,
    filter_display_for_wayland,
)
from bui.core.model import SandboxConfig
from bui.core.model.network_filter import FilterMode, NetworkMode
from bui.core.profiles import Profile, deserialize, serialize
from bui.core.runtime_bindings import RuntimeBindings
from bui.tui.app import BubblewrapTUI
from bui.tui.ui import ids
from bui.tui.ui.ids import css


class TestGranularDesktopAndHardwareToggles:
    """Verify /dev/shm, GPU, audio, fonts, and Wayland-first serialization."""

    def test_mount_shm_adds_private_tmpfs(self):
        cfg = SandboxConfig(command=["app"])
        cfg.vfs.mount_shm = True

        args = BubblewrapSerializer(cfg).serialize()
        pairs = list(zip(args, args[1:]))
        assert ("--tmpfs", "/dev/shm") in pairs
        assert ("--bind", "/dev", "/dev") not in list(zip(args, args[1:], args[2:]))

        summary = BubblewrapSummarizer(cfg).summarize()
        assert "/dev/shm" in summary

    @patch("bui.core.detection.find_gpu_paths", return_value=(["/dev/dri"], ["/sys/dev/char", "/sys/class/drm"]))
    def test_allow_gpu_binds_dri_selectively_without_full_dev(self, _mock_gpu):
        cfg = SandboxConfig(command=["electron-app"])
        cfg.vfs.dev_mode = "minimal"
        cfg.desktop.allow_gpu = True

        args = BubblewrapSerializer(cfg).serialize()
        triples = list(zip(args, args[1:], args[2:]))
        assert ("--dev-bind", "/dev/dri", "/dev/dri") in triples
        assert ("--ro-bind", "/sys/dev/char", "/sys/dev/char") in triples
        assert ("--ro-bind", "/sys/class/drm", "/sys/class/drm") in triples
        assert ("--bind", "/dev", "/dev") not in triples

        summary = BubblewrapSummarizer(cfg).summarize()
        assert "/dev/dri" in summary

    def test_detect_and_bind_audio_sockets(self, tmp_path, monkeypatch):
        """Regression (#162, #190): pulse/native is never exposed; raw pipewire-0 requires explicit opt-in."""
        runtime_dir = tmp_path / "runtime"
        runtime_dir.mkdir(mode=0o700)
        (runtime_dir / "pipewire-0").write_text("")
        (runtime_dir / "pulse").mkdir()
        (runtime_dir / "pulse" / "native").write_text("")

        monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime_dir))
        # Default: neither pulse/native nor raw pipewire-0 is exposed
        audio = detect_audio_server()
        assert audio.type is None
        assert audio.paths == []
        assert "PULSE_SERVER" not in audio.env_vars

        cfg = SandboxConfig(command=["app"])
        cfg.desktop.allow_audio = True
        args = BubblewrapSerializer(cfg).serialize()
        triples = list(zip(args, args[1:], args[2:]))
        assert ("--bind", str(runtime_dir / "pipewire-0"), str(runtime_dir / "pipewire-0")) not in triples
        assert ("--bind", str(runtime_dir / "pulse" / "native"), str(runtime_dir / "pulse" / "native")) not in triples
        assert not any(a == "--setenv" and b == "PULSE_SERVER" for a, b in zip(args, args[1:]))
        assert ("--unsetenv", "PULSE_SERVER") in list(zip(args, args[1:]))
        assert "Muted" in BubblewrapSummarizer(cfg).summarize()

        # Explicit opt-in: allow_pipewire_raw=True exposes pipewire-0 ONLY (still never pulse/native)
        audio_raw = detect_audio_server(include_pipewire_raw=True)
        assert audio_raw.type == "pipewire"
        assert str(runtime_dir / "pipewire-0") in audio_raw.paths
        assert str(runtime_dir / "pulse" / "native") not in audio_raw.paths
        assert "PULSE_SERVER" not in audio_raw.env_vars

        cfg.desktop.allow_pipewire_raw = True
        args_raw = BubblewrapSerializer(cfg).serialize()
        triples_raw = list(zip(args_raw, args_raw[1:], args_raw[2:]))
        assert ("--bind", str(runtime_dir / "pipewire-0"), str(runtime_dir / "pipewire-0")) in triples_raw
        assert ("--bind", str(runtime_dir / "pulse" / "native"), str(runtime_dir / "pulse" / "native")) not in triples_raw
        assert "WARNING" in BubblewrapSummarizer(cfg).summarize()

    def test_wayland_fallback_warns_by_default_and_fails_closed_when_required(self, capsys):
        """Regression (#162): raw Wayland fallback prints warning by default and aborts when required."""
        from bui.core.command_execution import execute_sandbox

        fake_wl = DisplayServerInfo(
            type="wayland",
            paths=["/run/user/1000/wayland-0"],
            env_vars=["WAYLAND_DISPLAY", "XDG_RUNTIME_DIR"],
        )

        # 1. Explicit opt-out (require_wayland_security_context=False): warns and proceeds
        from bui.core.command_execution import SandboxExecutionError

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.desktop.allow_display = True
        cfg.desktop.require_wayland_security_context = False
        with patch("bui.core.desktop.wayland_security.WaylandSecurityContextSession.start", return_value=None), \
             patch("bui.core.detection.detect_display_server", return_value=fake_wl), \
             patch("bui.core.command_execution._execute_direct", return_value=0):
            rc = execute_sandbox(cfg, None, lambda c, fm: ["bwrap", "--", "true"], None, [])
            assert rc == 0
        assert "falling back to raw host Wayland socket" in capsys.readouterr().err

        # 2. Opt-in fail-closed (require_wayland_security_context=True): raises typed error before launching bwrap
        cfg_strict = SandboxConfig(command=["/bin/true"])
        cfg_strict.desktop.allow_display = True
        cfg_strict.desktop.require_wayland_security_context = True
        with patch("bui.core.desktop.wayland_security.WaylandSecurityContextSession.start", return_value=None), \
             patch("bui.core.detection.detect_display_server", return_value=fake_wl), \
             patch("bui.core.command_execution._execute_direct") as mock_direct:
            with pytest.raises(SandboxExecutionError, match="Refusing to fall back"):
                execute_sandbox(cfg_strict, None, lambda c, fm: ["bwrap", "--", "true"], None, [])
            mock_direct.assert_not_called()

        # 3. X11-only session: fails closed when require_wayland_security_context=True, warns when False (#194)
        fake_x11 = DisplayServerInfo(
            type="x11",
            paths=["/tmp/.X11-unix", "/home/u/.Xauthority"],
            env_vars=["DISPLAY", "XAUTHORITY"],
        )
        with patch("bui.core.desktop.wayland_security.WaylandSecurityContextSession.start", return_value=None), \
             patch("bui.core.detection.detect_display_server", return_value=fake_x11), \
             patch("bui.core.command_execution._execute_direct") as mock_x11_strict:
            with pytest.raises(SandboxExecutionError, match="only X11 was detected"):
                execute_sandbox(cfg_strict, None, lambda c, fm: ["bwrap", "--", "true"], None, [])
            mock_x11_strict.assert_not_called()

        # With allow_x11=False (default), X11-only host fails closed unconditionally (#358)
        with patch("bui.core.desktop.wayland_security.WaylandSecurityContextSession.start", return_value=None), \
             patch("bui.core.detection.detect_display_server", return_value=fake_x11), \
             patch("bui.core.command_execution._execute_direct") as mock_x11_blocked:
            with pytest.raises(SandboxExecutionError, match="allow_x11=false"):
                execute_sandbox(cfg, None, lambda c, fm: ["bwrap", "--", "true"], None, [])
            mock_x11_blocked.assert_not_called()

        # With explicit allow_x11=True (and require_wayland_security_context=False), X11 runs and warns
        cfg.desktop.allow_x11 = True
        with patch("bui.core.desktop.wayland_security.WaylandSecurityContextSession.start", return_value=None), \
             patch("bui.core.detection.detect_display_server", return_value=fake_x11), \
             patch("bui.core.command_execution._execute_direct", return_value=0):
            rc4 = execute_sandbox(cfg, None, lambda c, fm: ["bwrap", "--", "true"], None, [])
            assert rc4 == 0
        assert "raw X11" in capsys.readouterr().err

    @patch("bui.core.detection.find_font_paths", return_value=["/usr/share/fonts", "/etc/fonts"])
    def test_bind_fonts_binds_readonly(self, _mock_fonts):
        cfg = SandboxConfig(command=["app"])
        cfg.desktop.bind_fonts = True

        args = BubblewrapSerializer(cfg).serialize()
        triples = list(zip(args, args[1:], args[2:]))
        assert ("--ro-bind", "/usr/share/fonts", "/usr/share/fonts") in triples
        assert ("--ro-bind", "/etc/fonts", "/etc/fonts") in triples

    def test_wayland_first_strips_x11_when_both_present(self, monkeypatch):
        both_info = DisplayServerInfo(
            type="both",
            paths=["/run/user/1000/wayland-0", "/tmp/.X11-unix", "/home/u/.Xauthority"],
            env_vars=["WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DISPLAY", "XAUTHORITY"],
        )
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
        monkeypatch.setenv("DISPLAY", ":0")
        monkeypatch.setenv("XAUTHORITY", "/home/u/.Xauthority")

        filtered = filter_display_for_wayland(both_info)
        assert filtered.type == "wayland"
        assert filtered.paths == ["/run/user/1000/wayland-0"]
        assert "DISPLAY" not in filtered.env_vars
        assert "XAUTHORITY" not in filtered.env_vars

        cfg = SandboxConfig(command=["app"])
        cfg.desktop.allow_display = True
        cfg.desktop.prefer_wayland = True
        with patch("bui.core.detection.detect_display_server", return_value=both_info):
            args = BubblewrapSerializer(cfg).serialize()
            summary = BubblewrapSummarizer(cfg).summarize()

        assert "/run/user/1000/wayland-0" in args
        assert ("--bind", "/run/user/1000/wayland-0", "/run/user/1000/wayland-0") in list(
            zip(args, args[1:], args[2:])
        )
        assert "/tmp/.X11-unix" not in args
        assert not any(a == "--setenv" and b == "DISPLAY" for a, b in zip(args, args[1:]))
        assert ("--unsetenv", "DISPLAY") in list(zip(args, args[1:]))
        triples = list(zip(args, args[1:], args[2:]))
        assert ("--setenv", "WAYLAND_DISPLAY", "wayland-0") in triples
        assert "Wayland" in summary
        assert "keylog" not in summary

        # Disabling prefer_wayland STILL strips X11 while allow_x11=False (#358)
        cfg.desktop.prefer_wayland = False
        cfg.desktop.allow_x11 = False
        with patch("bui.core.detection.detect_display_server", return_value=both_info):
            args_still_wl = BubblewrapSerializer(cfg).serialize()
        assert "/tmp/.X11-unix" not in args_still_wl
        assert not any(a == "--setenv" and b == "DISPLAY" for a, b in zip(args_still_wl, args_still_wl[1:]))
        assert ("--unsetenv", "DISPLAY") in list(zip(args_still_wl, args_still_wl[1:]))

        # Explicitly opting in with allow_x11=True + prefer_wayland=False exposes both and warns
        cfg.desktop.allow_x11 = True
        with patch("bui.core.detection.detect_display_server", return_value=both_info):
            args_both = BubblewrapSerializer(cfg).serialize()
            summary_both = BubblewrapSummarizer(cfg).summarize()
        assert "/tmp/.X11-unix" in args_both
        assert "WARNING" in summary_both

    def test_clearenv_precedes_desktop_env_vars_in_bwrap_args(self, monkeypatch):
        """--clearenv must appear BEFORE desktop --setenv args so GUI/D-Bus/Audio vars survive."""
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
        monkeypatch.setenv("XDG_SESSION_TYPE", "wayland")
        monkeypatch.setenv("XDG_CURRENT_DESKTOP", "sway:wlroots")

        cfg = SandboxConfig(command=["google-chrome"])
        cfg.environment.clear_env = True
        cfg.desktop.allow_dbus = True
        cfg.desktop.allow_display = True
        cfg.desktop.allow_audio = True

        with patch("bui.core.detection.detect_display_server", return_value=DisplayServerInfo(
                 type="wayland",
                 paths=["/run/user/1000/wayland-0"],
                 env_vars=["WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP"],
             )), \
             patch("bui.core.detection.detect_dbus_session", return_value=["/run/user/1000/bus"]):
            args = BubblewrapSerializer(cfg).serialize(
                runtime_bindings=RuntimeBindings(
                    pipewire_security_socket="/run/user/1000/pipewire-sec-test",
                    pipewire_sandbox_path="/run/user/1000/pipewire-0",
                )
            )

        clearenv_idx = args.index("--clearenv")
        for var in ("DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "XDG_SESSION_TYPE", "PIPEWIRE_REMOTE"):
            idxs = [i for i, a in enumerate(args) if a == "--setenv" and i + 1 < len(args) and args[i + 1] == var]
            assert idxs, f"Expected --setenv {var} in args"
            assert all(i > clearenv_idx for i in idxs), f"--setenv {var} came BEFORE --clearenv!"

    def test_profile_serialization_roundtrip_preserves_new_fields(self):
        cfg = SandboxConfig(command=["app"])
        cfg.vfs.mount_shm = True
        cfg.desktop.prefer_wayland = False
        cfg.desktop.allow_gpu = True
        cfg.desktop.allow_audio = True
        cfg.desktop.bind_fonts = True

        restored = deserialize(SandboxConfig, serialize(cfg), command=["app"])
        assert restored.vfs.mount_shm is True
        assert restored.desktop.prefer_wayland is False
        assert restored.desktop.allow_gpu is True
        assert restored.desktop.allow_audio is True
        assert restored.desktop.bind_fonts is True

    def test_require_wayland_sec_blocks_x11_on_both_session_unless_allow_x11(self, monkeypatch):
        """Regression (#194): require_wayland_security_context=True strips X11 even when prefer_wayland=False."""
        from bui.core.command_execution import _start_desktop_sessions
        from bui.core.detection import DisplayServerInfo
        from bui.core.model.serializers import desktop_to_args

        both_info = DisplayServerInfo(
            type="both",
            paths=["/run/user/1000/wayland-0", "/tmp/.X11-unix", "/home/u/.Xauthority"],
            env_vars=["WAYLAND_DISPLAY", "DISPLAY", "XAUTHORITY"],
        )
        monkeypatch.setattr("bui.core.detection.detect_display_server", lambda: both_info)
        monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        monkeypatch.setenv("DISPLAY", ":0")
        monkeypatch.setenv("XAUTHORITY", "/home/u/.Xauthority")

        cfg = SandboxConfig(command=["app"])
        cfg.desktop.allow_display = True
        cfg.desktop.prefer_wayland = False
        cfg.desktop.require_wayland_security_context = True
        cfg.desktop.allow_x11 = False

        # Without allow_x11=True, X11 socket, Xauthority, DISPLAY, and XAUTHORITY are stripped
        args = desktop_to_args(
            cfg.desktop,
            wayland_security_socket="/tmp/sec-wl",
            wayland_sandbox_path="/run/user/1000/wayland-0",
            wayland_display_name="wayland-0",
        )
        assert "/tmp/sec-wl" in args
        assert "/tmp/.X11-unix" not in args
        assert "/home/u/.Xauthority" not in args
        assert not any(a == "--setenv" and b == "DISPLAY" for a, b in zip(args, args[1:]))
        assert not any(a == "--setenv" and b == "XAUTHORITY" for a, b in zip(args, args[1:]))
        assert ("--unsetenv", "DISPLAY") in list(zip(args, args[1:]))
        assert ("--unsetenv", "XAUTHORITY") in list(zip(args, args[1:]))

        # With explicit allow_x11=True, X11 is permitted while raw Wayland socket remains excluded
        cfg.desktop.allow_x11 = True
        args_x11 = desktop_to_args(
            cfg.desktop,
            wayland_security_socket="/tmp/sec-wl",
            wayland_sandbox_path="/run/user/1000/wayland-0",
            wayland_display_name="wayland-0",
        )
        assert "/tmp/sec-wl" in args_x11
        assert "/tmp/.X11-unix" in args_x11
        assert "/run/user/1000/wayland-0" not in [
            args_x11[i + 1] for i, a in enumerate(args_x11) if a == "--bind" and i + 1 < len(args_x11)
        ]

        # Ephemeral Wayland app_id must use ephemeral:<instance_id>, never basename(cmd)
        seen_app_ids: list[str] = []

        class FakeSecSession:
            socket_path = "/tmp/sec-wl"
            sandbox_socket_path = "/run/user/1000/wayland-0"
            sandbox_display_name = "wayland-0"

            @staticmethod
            def start(*, app_id, instance_id):
                seen_app_ids.append(app_id)
                return FakeSecSession()

            def stop(self):
                pass

        monkeypatch.setattr(
            "bui.core.desktop.wayland_security.WaylandSecurityContextSession",
            FakeSecSession,
        )
        cfg.desktop.allow_x11 = False
        bindings = RuntimeBindings()
        sessions = _start_desktop_sessions(cfg, None, "abcd1234", bindings, quiet=True)
        assert seen_app_ids == ["bui.ephemeral.abcd1234"]
        assert sessions.display_mode == "wayland-sec"

        cfg.desktop.allow_x11 = True
        sessions_x11 = _start_desktop_sessions(cfg, "devbox", "efgh5678", RuntimeBindings(), quiet=True)
        assert seen_app_ids[-1] == "bui.devbox"
        assert sessions_x11.display_mode == "wayland-sec+x11"


class TestBuiltinProfiles:
    """Verify curated ai-cli, ai-gui-electron, browser, and untrusted profiles."""

    @pytest.fixture
    def installed_profiles(self, tmp_path):
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        return profiles_dir

    def test_all_builtin_profiles_created_and_load_without_warnings(self, installed_profiles):
        names = [p.name for p in Profile.list_profiles(installed_profiles)]
        assert names == ["ai-cli", "ai-gui-electron", "browser", "untrusted"]

        for name in names:
            cfg, warnings = Profile(installed_profiles / f"{name}.json").load(["true"])
            assert warnings == [], f"Unexpected warnings in {name}: {warnings}"
            assert cfg.network_filter.mode == NetworkMode.FILTER
            assert cfg.network_filter.ip_filter.mode == FilterMode.BLACKLIST
            assert cfg.vfs.dev_mode == "minimal"
            assert cfg.namespace.seccomp_strict is True

    def test_ai_cli_profile_settings(self, installed_profiles):
        cfg, _ = Profile(installed_profiles / "ai-cli.json").load(["pi"])
        assert cfg.desktop.allow_display is False
        assert cfg.desktop.allow_dbus is False
        assert cfg.desktop.allow_gpu is False
        assert cfg.desktop.allow_audio is False
        assert cfg.vfs.mount_shm is False
        assert cfg.namespace.disable_userns is True
        assert "TERM" in cfg.environment.keep_env_vars
        assert "COLORTERM" in cfg.environment.keep_env_vars

    def test_ai_gui_electron_and_browser_profiles_safe_gui_settings(
        self, installed_profiles, tmp_path, monkeypatch
    ):
        comp_root = tmp_path / "compartments"
        comp = create_compartment("antigravity", policy="ai-gui-electron", base_dir=comp_root)

        gui_cfg, _ = Profile(installed_profiles / "ai-gui-electron.json").load(["/opt/antigravity/bin/app"])
        assert gui_cfg.vfs.dev_mode == "minimal"
        assert gui_cfg.vfs.mount_shm is True
        assert gui_cfg.desktop.allow_display is True
        assert gui_cfg.desktop.prefer_wayland is True
        assert gui_cfg.desktop.require_wayland_security_context is True
        assert gui_cfg.desktop.allow_dbus is True
        assert gui_cfg.desktop.dbus_raw is False
        assert gui_cfg.desktop.allow_gpu is True
        assert gui_cfg.desktop.allow_audio is False
        assert gui_cfg.desktop.allow_speaker is False
        assert gui_cfg.desktop.allow_camera is False
        assert gui_cfg.desktop.allow_mic is False
        assert gui_cfg.desktop.allow_pipewire_raw is False
        assert gui_cfg.desktop.bind_fonts is True
        assert gui_cfg.namespace.disable_userns is False
        assert gui_cfg.environment.custom_env_vars["ELECTRON_OZONE_PLATFORM_HINT"] == "auto"

        # End-to-end compartment + GUI command smoke check (no full /dev, no raw host D-Bus)
        apply_compartment_to_config(gui_cfg, comp, base_dir=comp_root)
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
        with patch("bui.core.detection.detect_display_server", return_value=DisplayServerInfo(
                 type="both",
                 paths=["/run/user/1000/wayland-0", "/tmp/.X11-unix"],
                 env_vars=["WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DISPLAY"],
             )), \
             patch("bui.core.detection.find_gpu_paths", return_value=(["/dev/dri"], ["/sys/class/drm"])), \
             patch("bui.core.detection.detect_audio_server", return_value=AudioServerInfo(
                 type="pipewire",
                 paths=["/run/user/1000/pipewire-0"],
                 env_vars={"XDG_RUNTIME_DIR": "/run/user/1000"},
             )), \
             patch("bui.core.detection.find_font_paths", return_value=["/usr/share/fonts", "/etc/fonts"]):
            cmd = gui_cfg.build_command(
                runtime_bindings=RuntimeBindings(
                    dbus_proxy_socket="/run/user/1000/bui/dbus-test/bus",
                    dbus_sandbox_path="/run/user/1000/bus",
                )
            )

        triples = list(zip(cmd, cmd[1:], cmd[2:]))
        assert ("--bind", "/dev", "/dev") not in triples
        assert ("--bind", "/run/user/1000/bus", "/run/user/1000/bus") not in triples
        assert ("--bind", "/run/user/1000/bui/dbus-test/bus", "/run/user/1000/bus") in triples
        assert ("--dev-bind", "/dev/dri", "/dev/dri") in triples
        assert ("--tmpfs", "/dev/shm") in list(zip(cmd, cmd[1:]))
        assert "/tmp/.X11-unix" not in cmd  # Wayland-first stripped XWayland

        browser_cfg, _ = Profile(installed_profiles / "browser.json").load(["firefox"])
        assert browser_cfg.environment.custom_env_vars["MOZ_ENABLE_WAYLAND"] == "1"
        assert browser_cfg.desktop.require_wayland_security_context is True
        assert browser_cfg.desktop.dbus_raw is False
        assert browser_cfg.desktop.allow_audio is False
        assert browser_cfg.desktop.allow_speaker is False
        assert browser_cfg.desktop.allow_camera is False
        assert browser_cfg.desktop.allow_mic is False
        assert browser_cfg.desktop.allow_pipewire_raw is False
        assert browser_cfg.vfs.dev_mode == "minimal"

    def test_user_edits_to_new_builtin_profiles_preserved_on_update(self, installed_profiles):
        ai_cli_path = installed_profiles / "ai-cli.json"
        data = json.loads(ai_cli_path.read_text())
        data["_hostname_group"]["_values"]["custom_hostname"] = "my-agent"
        ai_cli_path.write_text(json.dumps(data, indent=2))
        (installed_profiles / ".defaults" / ".stamp").write_text("stale")

        ensure_profiles_initialized(installed_profiles)

        reloaded = json.loads(ai_cli_path.read_text())
        assert reloaded["_hostname_group"]["_values"]["custom_hostname"] == "my-agent"

    def test_first_run_seeds_starter_profiles_silently_and_respects_deletions(
        self, tmp_path, monkeypatch, capsys
    ):
        from bui.core import launch
        from bui.core.default_profiles import ensure_profiles_initialized

        # Fresh install: profiles directory does not exist yet
        profiles_dir = tmp_path / "fresh" / "profiles"
        monkeypatch.setattr(launch, "BUI_PROFILES_DIR", profiles_dir)
        assert not profiles_dir.exists()

        cfg = launch.load_profile("ai-cli", ["/bin/bash"])
        captured = capsys.readouterr()
        assert captured.out == ""  # Never pollutes stdout
        assert captured.err == ""
        assert cfg.desktop.allow_display is False
        assert cfg.command == ["/bin/bash"]
        assert sorted(p.name for p in Profile.list_profiles(profiles_dir)) == [
            "ai-cli",
            "ai-gui-electron",
            "browser",
            "untrusted",
        ]

        # Once initialized, user deletions are respected (no zombie resurrection)
        from bui.core.profiles import ProfileNotFoundError

        (profiles_dir / "browser.json").unlink()
        assert ensure_profiles_initialized(profiles_dir) is False
        assert not (profiles_dir / "browser.json").exists()
        with pytest.raises(ProfileNotFoundError):
            launch.load_profile("browser", ["/bin/bash"])
        assert not (profiles_dir / "browser.json").exists()

        # Unknown profile still raises typed ProfileNotFoundError
        with pytest.raises(ProfileNotFoundError):
            launch.load_profile("does-not-exist", ["/bin/bash"])


class TestTuiDesktopToggleWidgets:
    """Verify new desktop/VFS checkboxes render and sync in BubblewrapTUI."""

    @pytest.mark.asyncio
    async def test_new_checkboxes_mount_and_sync_to_config(self):
        cfg = SandboxConfig(command=["bash"])
        app = BubblewrapTUI(command=["bash"], config=cfg)

        async with app.run_test() as pilot:
            await pilot.pause()
            for widget_id in (
                ids.OPT_SHM,
                ids.OPT_GPU,
                ids.OPT_AUDIO,
                ids.OPT_FONTS,
                ids.OPT_PREFER_WAYLAND,
            ):
                cb = app.query_one(css(widget_id), Checkbox)
                assert isinstance(cb, Checkbox)

            app.query_one(css(ids.OPT_SHM), Checkbox).value = True
            app.query_one(css(ids.OPT_GPU), Checkbox).value = True
            app.query_one(css(ids.OPT_AUDIO), Checkbox).value = True
            app.query_one(css(ids.OPT_FONTS), Checkbox).value = True
            app.query_one(css(ids.OPT_PREFER_WAYLAND), Checkbox).value = False
            await pilot.pause()

            app._sync_config_from_ui()
            assert app.config.vfs.mount_shm is True
            assert app.config.desktop.allow_gpu is True
            assert app.config.desktop.allow_audio is True
            assert app.config.desktop.bind_fonts is True
            assert app.config.desktop.prefer_wayland is False


class TestXauthorityReadOnlyByPath:
    """#194: bind detected Xauthority files read-only by path, not filename suffix."""

    @pytest.mark.parametrize(
        "env_xauth,filename",
        [
            (True, ".mutter-Xwaylandauth.ABC123"),
            (True, "xauth_AbCdEf"),
            (False, ".Xauthority"),
        ],
    )
    @pytest.mark.parametrize("session_mode", ["x11", "both"])
    def test_detected_xauthority_always_ro_bound(
        self, tmp_path, monkeypatch, env_xauth, filename, session_mode
    ):
        from bui.core.detection import detect_display_server

        runtime_dir = tmp_path / "run"
        runtime_dir.mkdir(mode=0o700)
        home_dir = tmp_path / "home"
        home_dir.mkdir(mode=0o700)

        x11_dir = Path("/tmp/.X11-unix")
        orig_exists = Path.exists

        monkeypatch.setattr(Path, "home", staticmethod(lambda: home_dir))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime_dir))
        monkeypatch.setenv("DISPLAY", ":99")

        if session_mode == "both":
            wl_sock = runtime_dir / "wayland-0"
            wl_sock.touch()
            monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        else:
            monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)

        if env_xauth:
            xauth_file = runtime_dir / filename
            xauth_file.write_text("cookie", encoding="utf-8")
            monkeypatch.setenv("XAUTHORITY", str(xauth_file))
        else:
            xauth_file = home_dir / filename
            xauth_file.write_text("cookie", encoding="utf-8")
            monkeypatch.delenv("XAUTHORITY", raising=False)

        def _fake_exists(self: Path) -> bool:
            if self == x11_dir / "X99" or self == x11_dir:
                return True
            return orig_exists(self)

        monkeypatch.setattr(Path, "exists", _fake_exists)

        info = detect_display_server()
        assert info.type == session_mode
        assert info.xauthority_path == str(xauth_file)
        assert str(xauth_file) in info.readonly_paths

        cfg = SandboxConfig(command=["app"])
        cfg.desktop.allow_display = True
        cfg.desktop.allow_x11 = True
        cfg.desktop.prefer_wayland = False

        with patch("bui.core.detection.detect_display_server", return_value=info):
            args = BubblewrapSerializer(cfg).serialize()

        triples = list(zip(args, args[1:], args[2:]))
        assert ("--ro-bind", str(xauth_file), str(xauth_file)) in triples
        assert ("--bind", str(xauth_file), str(xauth_file)) not in triples


class TestDisplayIsolationAndShareNetRefusal358:
    """#358 (F-21): Unconditional allow_x11=False and Direct --share-net refusal under display isolation."""

    def test_allow_x11_false_strips_x11_regardless_of_prefer_wayland_or_sec_ctx(self, monkeypatch):
        from bui.core.command_execution import SandboxExecutionError, _start_desktop_sessions
        from bui.core.model.serializers import desktop_to_args, desktop_to_summary

        both_info = DisplayServerInfo(
            type="both",
            paths=["/run/user/1000/wayland-0", "/tmp/.X11-unix/X0", "/home/u/.Xauthority"],
            env_vars=["WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DISPLAY", "XAUTHORITY"],
        )
        x11_only = DisplayServerInfo(
            type="x11",
            paths=["/tmp/.X11-unix/X0", "/home/u/.Xauthority"],
            env_vars=["DISPLAY", "XAUTHORITY"],
        )
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
        monkeypatch.setenv("DISPLAY", ":0")
        monkeypatch.setenv("XAUTHORITY", "/home/u/.Xauthority")

        cfg = SandboxConfig(command=["app"])
        cfg.desktop.allow_display = True
        cfg.desktop.prefer_wayland = False
        cfg.desktop.require_wayland_security_context = False
        cfg.desktop.allow_x11 = False

        # On "both" session: X11 paths and env vars are completely stripped (and explicitly unsetenv'd, #379)
        with patch("bui.core.detection.detect_display_server", return_value=both_info):
            args = desktop_to_args(cfg.desktop)
        assert "/run/user/1000/wayland-0" in args
        assert "/tmp/.X11-unix/X0" not in args
        assert "/home/u/.Xauthority" not in args
        assert not any(a == "--setenv" and b == "DISPLAY" for a, b in zip(args, args[1:]))
        assert not any(a == "--setenv" and b == "XAUTHORITY" for a, b in zip(args, args[1:]))
        assert ("--unsetenv", "DISPLAY") in list(zip(args, args[1:]))
        assert ("--unsetenv", "XAUTHORITY") in list(zip(args, args[1:]))

        # On X11-only host: serializer emits zero X11 binds (only --unsetenv guards), summary notes BLOCKED, launch fails closed
        with patch("bui.core.detection.detect_display_server", return_value=x11_only):
            x11_args = desktop_to_args(cfg.desktop)
            assert "--bind" not in x11_args and "--ro-bind" not in x11_args and "--setenv" not in x11_args
            assert ("--unsetenv", "DISPLAY") in list(zip(x11_args, x11_args[1:]))
            assert "BLOCKED" in (desktop_to_summary(cfg.desktop) or "")
        with (
            patch("bui.core.detection.detect_display_server", return_value=x11_only),
            patch("bui.core.desktop.wayland_security.WaylandSecurityContextSession.start", return_value=None),
        ):
            with pytest.raises(SandboxExecutionError, match="allow_x11=false"):
                _start_desktop_sessions(cfg, None, "x11block", RuntimeBindings(), quiet=True)

    @pytest.mark.parametrize(
        "req_sec,allow_x11,should_fail",
        [
            (True, False, True),
            (True, True, True),
            (False, False, True),
            (False, True, False),
        ],
    )
    def test_direct_share_net_refused_under_display_isolation(
        self, req_sec, allow_x11, should_fail
    ):
        from bui.core.command_execution import SandboxExecutionError, _start_desktop_sessions
        from bui.core.profiles import ProfileValidationError, validate_config

        cfg = SandboxConfig(command=["app"])
        cfg.desktop.allow_display = True
        cfg.desktop.require_wayland_security_context = req_sec
        cfg.desktop.allow_x11 = allow_x11
        cfg.network.share_net = True
        cfg.network.network_mode = "off"  # Direct --share-net

        if should_fail:
            with pytest.raises(ProfileValidationError, match="Direct host networking"):
                validate_config(cfg)
            with pytest.raises(SandboxExecutionError, match="Direct host networking"):
                _start_desktop_sessions(cfg, None, "net358", RuntimeBindings(), quiet=True)
        else:
            validate_config(cfg)

        # Switching to Filter mode (pasta) or Offline mode is always allowed under display isolation
        cfg.network.network_mode = "filter"
        validate_config(cfg)
        cfg.network.network_mode = "off"
        cfg.network.share_net = False
        validate_config(cfg)


class TestDesktopUnsetenvAndImmutableWaylandAppId:
    """Verify --unsetenv for disabled display/media vars and immutable bui.<media_id> Wayland app_id (#379, #385)."""

    def test_unsetenv_emitted_for_disabled_desktop_vars_under_clear_env_false(self):
        from bui.core.bwrap import BubblewrapSerializer
        from bui.core.model import SandboxConfig

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.environment.clear_env = False
        cfg.desktop.allow_display = False
        cfg.desktop.allow_dbus = False
        cfg.desktop.allow_audio = False

        args = BubblewrapSerializer(cfg).serialize()
        pairs = list(zip(args, args[1:]))
        for var in (
            "DISPLAY",
            "XAUTHORITY",
            "WAYLAND_DISPLAY",
            "DBUS_SESSION_BUS_ADDRESS",
            "AT_SPI_BUS_ADDRESS",
            "PIPEWIRE_REMOTE",
            "PULSE_SERVER",
        ):
            assert ("--unsetenv", var) in pairs

    def test_wayland_uses_immutable_bui_media_id_app_id(self):
        from bui.core.command_execution import RuntimeBindings, _start_desktop_sessions
        from bui.core.detection import DisplayServerInfo
        from bui.core.model import SandboxConfig

        seen_app_ids: list[str] = []

        class _FakeWl:
            socket_path = "/tmp/wl-sec"
            sandbox_socket_path = "/run/user/1000/wayland-0"
            sandbox_display_name = "wayland-0"

            @staticmethod
            def start(*, app_id, instance_id):
                seen_app_ids.append(app_id)
                return _FakeWl()

            def stop(self):
                pass

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.desktop.allow_display = True
        cfg.desktop.allow_x11 = False
        cfg.network.share_net = False
        wl_info = DisplayServerInfo(
            type="wayland",
            paths=["/run/user/1000/wayland-0"],
            env_vars=["WAYLAND_DISPLAY"],
        )
        with (
            patch("bui.core.detection.detect_display_server", return_value=wl_info),
            patch("bui.core.desktop.wayland_security.WaylandSecurityContextSession", _FakeWl),
        ):
            _start_desktop_sessions(
                cfg,
                "renamed-box",
                "inst1234",
                RuntimeBindings(),
                quiet=True,
                media_app_id="deadbeef12345678",
            )
        assert seen_app_ids == ["bui.deadbeef12345678"]
