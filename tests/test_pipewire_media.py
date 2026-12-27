"""Tests for mediated PipeWire-only media controls (#209)."""

from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from textual.widgets import Button, Checkbox, Static

from bui import cli
from bui.cli.completion import complete_words
from bui.core.command_execution import _DesktopSessions, _build_detach_metadata, _start_desktop_sessions
from bui.core.compartments import create_compartment
from bui.core.desktop.pipewire_media import (
    BUI_MEDIA_POLICY_VERSION,
    BUI_MEDIA_VERSION_KEY,
    MediaPermissions,
    MediaPolicyStatus,
    MediaState,
    PipeWireMediaError,
    PipeWireMediaSession,
    check_media_policy_status,
    install_wireplumber_policy,
    parse_media_metadata_output,
    render_wireplumber_conf,
    render_wireplumber_lua_script,
    seed_compartment_media_defaults,
    set_media_permission,
)
from bui.core.model import SandboxConfig
from bui.core.process_runner import _run_detached
from bui.core.profiles import Profile
from bui.core.runtime_bindings import RuntimeBindings
from bui.manager.app import CompartmentManagerApp
from bui.manager.inspector import CompartmentInspectorScreen
from bui.manager.media_ui import format_media_button, format_media_cell
from bui.tui.app import BubblewrapTUI

REPO_ROOT = Path(__file__).resolve().parent.parent


def _ready_status() -> MediaPolicyStatus:
    return MediaPolicyStatus(
        pipewire_available=True,
        pw_container_available=True,
        pw_metadata_available=True,
        wireplumber_version=(0, 5, 19),
        policy_files_installed=True,
        policy_active=True,
        policy_version=BUI_MEDIA_POLICY_VERSION,
    )


def _needs_setup_status() -> MediaPolicyStatus:
    return MediaPolicyStatus(
        pipewire_available=True,
        pw_container_available=True,
        pw_metadata_available=True,
        wireplumber_version=(0, 5, 19),
        policy_files_installed=False,
        policy_active=False,
        policy_version=None,
    )


class TestWirePlumberPolicyAndState:
    """Verify WirePlumber 0.5 Lua enforcement policy, metadata parsing, and fail-closed status."""

    def test_rendered_wireplumber_policy_enforces_classes_blocks_monitors_and_metadata_writes(self):
        conf = render_wireplumber_conf()
        assert "client/bui-media-access.lua" in conf
        assert "script.bui.media-access = required" in conf

        lua = render_wireplumber_lua_script()
        # Strict ALLOWLIST PermissionManager (Perm.NONE default, Perm.RX core)
        assert "bui_pm:set_default_permissions (Perm.NONE)" in lua
        assert "bui_pm:set_core_permissions (Perm.RX)" in lua
        # Allowlist only client-node & adapter factories (blocks link-factory)
        assert 'Constraint { "factory.name", "c", "client-node", "adapter" }' in lua
        assert '"link-factory"' not in lua
        # Single non-overlapping metadata allowlist (default/settings only; bui-media & sm-objects stay Perm.NONE)
        assert 'Constraint { "metadata.name", "c", "default", "settings" }' in lua
        assert 'obj_prop (object, "port.monitor")' in lua
        assert 'mc == "Audio/Sink/Virtual"' in lua
        assert 'mc == "Video/Source/Virtual"' in lua
        assert 'mc == "Audio/Duplex"' in lua
        # Linking guard runs after ALL target-finder hooks including find-audio-group-target
        assert 'name = "linking/bui-media-guard"' in lua
        assert '"linking/find-audio-group-target"' in lua
        assert 'si_props["stream.capture.sink"]' in lua
        assert 'si_props["stream.monitor"]' in lua
        assert "sever_disallowed_links ()" in lua
        assert "link:request_destroy ()" in lua
        assert "link:remove ()" in lua
        assert 'source:call ("schedule-rescan", "linking")' in lua
        # Requires both Global AND Compartment ON
        assert 'policy_state["global:" .. media_class]' in lua
        assert 'policy_state["comp:" .. app_id .. ":" .. media_class]' in lua

    def test_parse_media_metadata_and_and_gate_semantics(self):
        sample = "\n".join([
            'Found "bui-media" metadata 42',
            f"update: id:0 key:'{BUI_MEDIA_VERSION_KEY}' value:'1' type:'Spa:String'",
            "update: id:0 key:'global:speaker' value:'1' type:'Spa:String'",
            "update: id:0 key:'global:mic' value:'0' type:'Spa:String'",
            "update: id:0 key:'comp:chrome:speaker' value:'1' type:'Spa:String'",
            "update: id:0 key:'comp:chrome:mic' value:'1' type:'Spa:String'",
            "update: id:0 key:'comp:chrome:camera' value:'0' type:'Spa:String'",
        ])
        state = parse_media_metadata_output(sample)
        assert state.policy_version == "1"
        assert state.global_perms == MediaPermissions(speaker=True, camera=False, mic=False)
        assert state.compartment_perms("chrome") == MediaPermissions(speaker=True, camera=False, mic=True)
        # Effective = Global AND Compartment (mic armed in chrome but global OFF => muted)
        assert state.effective("chrome") == MediaPermissions(speaker=True, camera=False, mic=False)
        assert state.effective("unseen") == MediaPermissions(speaker=False, camera=False, mic=False)

    def test_check_media_policy_status_fails_closed_on_missing_components(self, tmp_path):
        # 1. No pipewire socket => not ready
        with (
            patch("bui.core.desktop.pipewire_media.detect_pipewire_socket", return_value=None),
            patch("bui.core.desktop.pipewire_media.find_pw_container", return_value="/usr/bin/pw-container"),
            patch("bui.core.desktop.pipewire_media.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch("bui.core.desktop.pipewire_media.detect_wireplumber_version", return_value=(0, 5, 19)),
        ):
            st = check_media_policy_status(config_home=tmp_path / "cfg", data_home=tmp_path / "data")
            assert not st.ready
            assert "PipeWire socket" in st.reason

        # 2. WirePlumber < 0.5.15 (including 0.5.14) or missing select-access.lua => not ready
        with (
            patch("bui.core.desktop.pipewire_media.detect_pipewire_socket", return_value=tmp_path / "pipewire-0"),
            patch("bui.core.desktop.pipewire_media.find_pw_container", return_value="/usr/bin/pw-container"),
            patch("bui.core.desktop.pipewire_media.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch("bui.core.desktop.pipewire_media.detect_wireplumber_version", return_value=(0, 5, 14)),
            patch("bui.core.desktop.pipewire_media.check_wireplumber_access_scripts", return_value=True),
            patch("bui.core.desktop.pipewire_media.read_media_state", return_value=MediaState()),
        ):
            st = check_media_policy_status(config_home=tmp_path / "cfg", data_home=tmp_path / "data")
            assert not st.ready
            assert "WirePlumber >= 0.5.15" in st.reason

        with (
            patch("bui.core.desktop.pipewire_media.detect_pipewire_socket", return_value=tmp_path / "pipewire-0"),
            patch("bui.core.desktop.pipewire_media.find_pw_container", return_value="/usr/bin/pw-container"),
            patch("bui.core.desktop.pipewire_media.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch("bui.core.desktop.pipewire_media.detect_wireplumber_version", return_value=(0, 5, 19)),
            patch("bui.core.desktop.pipewire_media.check_wireplumber_access_scripts", return_value=False),
            patch("bui.core.desktop.pipewire_media.read_media_state", return_value=MediaState()),
        ):
            st = check_media_policy_status(config_home=tmp_path / "cfg", data_home=tmp_path / "data")
            assert not st.ready
            assert "select-access.lua" in st.reason

        # 3. Files installed, live marker verified => ready
        cfg_home = tmp_path / "cfg2"
        data_home = tmp_path / "data2"
        conf_p, lua_p, _ = install_wireplumber_policy(
            config_home=cfg_home, data_home=data_home, restart_service=False
        )
        assert conf_p.is_file() and lua_p.is_file()
        with (
            patch("bui.core.desktop.pipewire_media.detect_pipewire_socket", return_value=tmp_path / "pipewire-0"),
            patch("bui.core.desktop.pipewire_media.find_pw_container", return_value="/usr/bin/pw-container"),
            patch("bui.core.desktop.pipewire_media.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch("bui.core.desktop.pipewire_media.detect_wireplumber_version", return_value=(0, 5, 19)),
            patch("bui.core.desktop.pipewire_media.check_wireplumber_access_scripts", return_value=True),
            patch(
                "bui.core.desktop.pipewire_media.read_media_state",
                return_value=MediaState(policy_version=BUI_MEDIA_POLICY_VERSION),
            ),
        ):
            st = check_media_policy_status(config_home=cfg_home, data_home=data_home)
            assert st.ready is True
            assert st.policy_files_installed is True
            assert st.policy_active is True

    def test_install_wireplumber_policy_rolls_back_and_reloads_on_verification_failure(self, tmp_path):
        cfg_home = tmp_path / "cfg-rb"
        data_home = tmp_path / "data-rb"
        systemctl_calls: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            systemctl_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            patch("bui.core.desktop.pipewire_media.check_media_policy_status", return_value=_needs_setup_status()),
            patch("bui.core.desktop.pipewire_media.shutil.which", return_value="/usr/bin/systemctl"),
            patch("bui.core.desktop.pipewire_media.subprocess.run", side_effect=fake_run),
            pytest.raises(PipeWireMediaError, match="rolled back"),
        ):
            install_wireplumber_policy(
                config_home=cfg_home,
                data_home=data_home,
                restart_service=True,
                verify_timeout=0.5,
            )

        # Files must be removed and wireplumber restarted a second time to restore host audio
        assert not (cfg_home / "wireplumber" / "wireplumber.conf.d" / "50-bui-media.conf").exists()
        assert not (data_home / "wireplumber" / "scripts" / "client" / "bui-media-access.lua").exists()
        assert len(systemctl_calls) == 2
        assert systemctl_calls[0] == ["/usr/bin/systemctl", "--user", "restart", "wireplumber.service"]
        assert systemctl_calls[1] == ["/usr/bin/systemctl", "--user", "restart", "wireplumber.service"]

    def test_set_media_permission_rejects_inactive_policy_and_updates_when_ready(self):
        with patch("bui.core.desktop.pipewire_media.check_media_policy_status", return_value=_needs_setup_status()):
            with pytest.raises(PipeWireMediaError, match="not installed"):
                set_media_permission("global", "speaker", True)

        run_mock = MagicMock(return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""))
        with (
            patch("bui.core.desktop.pipewire_media.check_media_policy_status", return_value=_ready_status()),
            patch("bui.core.desktop.pipewire_media.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch("bui.core.desktop.pipewire_media.subprocess.run", run_mock),
            patch(
                "bui.core.desktop.pipewire_media.read_media_state",
                return_value=MediaState(global_perms=MediaPermissions(speaker=True), policy_version="1"),
            ),
        ):
            st = set_media_permission("global", "speaker", True)
            assert st.global_perms.speaker is True
            args = run_mock.call_args.args[0]
            assert args == ["/usr/bin/pw-metadata", "-n", "bui-media", "0", "global:speaker", "1", "Spa:String"]


class TestPipeWireSessionAndSandboxWiring:
    """Verify pw-container session lifecycle, detach_holder cleanup, and fail-closed bwrap args."""

    def test_pw_container_session_start_chmod_and_detach_holder_termination(self, tmp_path, monkeypatch):
        runtime_dir = tmp_path / "rt"
        runtime_dir.mkdir(mode=0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime_dir))

        fake_bin = tmp_path / "fake-pw-container"
        fake_bin.write_text(
            f"#!{sys.executable}\n"
            "import json, os, signal, socket, sys, time\n"
            "props = json.loads(sys.argv[2])\n"
            "assert props['pipewire.sec.engine'] == 'bui'\n"
            "assert props['pipewire.access'] == 'restricted'\n"
            f"sock_path = {str(runtime_dir / 'pipewire-test-ctx')!r}\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "s.bind(sock_path)\n"
            "s.listen(1)\n"
            "print(sock_path, flush=True)\n"
            "running = True\n"
            "def stop(_sig, _frm):\n"
            "    global running\n"
            "    running = False\n"
            "signal.signal(signal.SIGTERM, stop)\n"
            "while running:\n"
            "    time.sleep(0.05)\n"
            "s.close()\n"
            "if os.path.exists(sock_path):\n"
            "    os.unlink(sock_path)\n",
            encoding="utf-8",
        )
        fake_bin.chmod(0o755)

        # 1. Foreground lifecycle: start -> socket mode 0600 -> stop terminates helper
        sess = PipeWireMediaSession.start(
            app_id="chrome",
            instance_id="inst1",
            pw_container_bin=str(fake_bin),
        )
        assert sess.socket_path.exists()
        assert stat.S_ISSOCK(sess.socket_path.stat().st_mode)
        assert (sess.socket_path.stat().st_mode & 0o777) == 0o600
        assert sess.sandbox_socket_path == str(runtime_dir / "pipewire-0")
        sess.stop()
        assert sess.process.poll() is not None
        assert not sess.socket_path.exists()

        # 2. Detached lifecycle: detach_holder receives --terminate-pid and kills helper on child exit
        sess2 = PipeWireMediaSession.start(
            app_id="chrome",
            instance_id="inst2",
            pw_container_bin=str(fake_bin),
        )
        helper_pid = sess2.detach_handover()
        assert helper_pid is not None
        rc = _run_detached(
            [sys.executable, "-c", "import time; time.sleep(0.15)"],
            terminate_pids=(helper_pid,),
            cleanup_paths=(str(sess2.socket_path),),
            log_path=tmp_path / "launch.log",
            crash_check_seconds=0.05,
        )
        assert rc == 0
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if sess2.process.poll() is not None:
                break
            time.sleep(0.05)
        assert sess2.process.poll() is not None, "detach_holder did not terminate pw-container helper"

    def test_desktop_to_args_binds_security_context_and_alsa_never_pulse(self, tmp_path):
        cfg = SandboxConfig(command=["/usr/bin/chromium"])
        cfg.desktop.allow_audio = True
        cfg.desktop.allow_pipewire_raw = False

        # Without mediated RuntimeBindings => fail closed (zero audio sockets)
        cmd_closed = cfg.build_command()
        assert "pipewire-0" not in " ".join(cmd_closed)
        assert "pulse" not in " ".join(cmd_closed)

        # With verified SecurityContext RuntimeBindings => binds SecurityContext at pipewire-0 + RO ALSA
        with patch("bui.core.desktop.pipewire_media.find_alsa_paths", return_value=["/etc/alsa", "/usr/share/alsa"]):
            cmd = cfg.build_command(
                runtime_bindings=RuntimeBindings(
                    pipewire_security_socket="/run/user/1000/pipewire-sec-abc",
                    pipewire_sandbox_path="/run/user/1000/pipewire-0",
                )
            )
        triples = list(zip(cmd, cmd[1:], cmd[2:]))
        assert ("--bind", "/run/user/1000/pipewire-sec-abc", "/run/user/1000/pipewire-0") in triples
        assert ("--setenv", "PIPEWIRE_REMOTE", "pipewire-0") in triples
        assert ("--ro-bind", "/etc/alsa", "/etc/alsa") in triples
        assert ("--ro-bind", "/usr/share/alsa", "/usr/share/alsa") in triples
        assert "pulse" not in " ".join(cmd)

    def test_start_desktop_sessions_fails_closed_when_policy_inactive_and_seeds_when_ready(self, tmp_path):
        cfg = SandboxConfig(command=["/usr/bin/chromium"])
        cfg.desktop.allow_audio = True
        cfg.desktop.allow_speaker = True
        bindings = RuntimeBindings()

        # Policy inactive => fail closed (no socket, no PipeWireMediaSession)
        with patch("bui.core.desktop.pipewire_media.check_media_policy_status", return_value=_needs_setup_status()):
            sessions = _start_desktop_sessions(cfg, "chrome", "id1", bindings, quiet=True)
        assert sessions.pipewire_session is None
        assert bindings.pipewire_security_socket is None
        assert "not installed" in sessions.media_unavailable_reason

        # Policy active => starts session and seeds profile defaults
        fake_sess = MagicMock()
        fake_sess.socket_path = tmp_path / "pw-sec.sock"
        fake_sess.sandbox_socket_path = "/run/user/1000/pipewire-0"
        fake_sess.detach_handover.return_value = 99999
        bindings2 = RuntimeBindings()
        with (
            patch("bui.core.desktop.pipewire_media.check_media_policy_status", return_value=_ready_status()),
            patch("bui.core.desktop.pipewire_media.PipeWireMediaSession.start", return_value=fake_sess),
            patch("bui.core.desktop.pipewire_media.seed_compartment_media_defaults") as mock_seed,
        ):
            sessions2 = _start_desktop_sessions(cfg, "chrome", "id2", bindings2, quiet=True)
        assert sessions2.pipewire_session is fake_sess
        assert bindings2.pipewire_security_socket == str(fake_sess.socket_path)
        mock_seed.assert_called_once_with(
            "chrome",
            MediaPermissions(speaker=True, camera=False, mic=False),
        )
        meta = _build_detach_metadata(
            cfg,
            sessions2,
            None,
            instance_id="id2",
            sandbox_name="chrome",
            effective_net_mode="filter",
            scope_unit=None,
            log_path=tmp_path / "launch.log",
        )
        assert meta["terminate_pids"] == (99999,)
        assert any("media=pipewire-sec" in line for line in meta["log_details"])

        # Headless profile (allow_display=False, allow_audio=False) NEVER starts PipeWire session even when ready
        headless_cfg = SandboxConfig(command=["/bin/true"])
        headless_bindings = RuntimeBindings()
        with (
            patch("bui.core.desktop.pipewire_media.check_media_policy_status", return_value=_ready_status()),
            patch("bui.core.desktop.pipewire_media.PipeWireMediaSession.start") as mock_pw_start,
        ):
            headless_sessions = _start_desktop_sessions(headless_cfg, "work-ai", "id3", headless_bindings, quiet=True)
        assert headless_sessions.pipewire_session is None
        assert headless_bindings.pipewire_security_socket is None
        mock_pw_start.assert_not_called()

        # Ephemeral launches use 'ephemeral:<instance_id>' app-id so they can NEVER collide with named compartments
        eph_cfg = SandboxConfig(command=["/usr/bin/firefox"])
        eph_cfg.desktop.allow_audio = True
        eph_bindings = RuntimeBindings()
        with (
            patch("bui.core.desktop.pipewire_media.check_media_policy_status", return_value=_ready_status()),
            patch("bui.core.desktop.pipewire_media.PipeWireMediaSession.start", return_value=fake_sess) as mock_eph_start,
        ):
            _start_desktop_sessions(eph_cfg, None, "inst-xyz", eph_bindings, quiet=True)
        mock_eph_start.assert_called_once_with(app_id="ephemeral:inst-xyz", instance_id="inst-xyz")

    def test_run_detached_terminates_helpers_if_detach_holder_fails(self, tmp_path):
        sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            with patch("bui.core.runtime.detach_holder.spawn_detach_holder", return_value=None):
                rc = _run_detached(
                    [sys.executable, "-c", "pass"],
                    terminate_pids=(sleeper.pid,),
                    log_path=tmp_path / "launch.log",
                )
            assert rc == 0
            sleeper.wait(timeout=3.0)
            assert sleeper.poll() is not None
        finally:
            if sleeper.poll() is None:
                sleeper.kill()
                sleeper.wait()


class TestMediaCliAndProfileEditor:
    """Verify `bui media` CLI, completion, profile serialization, and Profile Editor section."""

    def test_media_cli_status_setup_set_and_completion(self, tmp_path, capsys):
        create_compartment("chrome", policy="browser", base_dir=tmp_path)

        # Completion
        assert "media" in complete_words(["bui", "me"], 1, base_dir=tmp_path)
        assert complete_words(["bui", "media", ""], 2, base_dir=tmp_path) == ["status", "setup", "set"]
        assert complete_words(["bui", "media", "set", ""], 3, base_dir=tmp_path) == ["global", "chrome"]
        assert complete_words(["bui", "media", "set", "chrome", ""], 4, base_dir=tmp_path) == [
            "speaker",
            "camera",
            "mic",
        ]
        assert complete_words(["bui", "media", "set", "chrome", "speaker", ""], 5, base_dir=tmp_path) == [
            "on",
            "off",
        ]

        # `bui media status --json`
        with (
            patch("bui.cli.media.check_media_policy_status", return_value=_ready_status()),
            patch(
                "bui.cli.media.read_media_state",
                return_value=MediaState(global_perms=MediaPermissions(speaker=True), policy_version="1"),
            ),
        ):
            cli.handle_media_command(["status", "--json"], base_dir=tmp_path)
        data = json.loads(capsys.readouterr().out)
        assert data["policy"]["ready"] is True
        assert data["state"]["global"]["speaker"] is True

        # `bui media setup --no-restart`
        cli.handle_media_command(
            ["setup", "--no-restart"],
            base_dir=tmp_path,
            config_home=tmp_path / "cfg",
            data_home=tmp_path / "data",
        )
        out = capsys.readouterr().out
        assert "50-bui-media.conf" in out and "bui-media-access.lua" in out

        # `bui media set chrome mic on`
        with patch(
            "bui.cli.media.set_media_permission",
            return_value=MediaState(
                compartments={"chrome": MediaPermissions(mic=True)},
                policy_version="1",
            ),
        ) as mock_set:
            cli.handle_media_command(["set", "chrome", "mic", "on"], base_dir=tmp_path)
        mock_set.assert_called_once_with("chrome", "mic", True)
        assert "muted while Global master is OFF" in capsys.readouterr().out

    def test_profile_roundtrip_and_profile_editor_media_section(self, tmp_path):
        cfg = SandboxConfig(command=["/usr/bin/firefox"])
        cfg.desktop.allow_audio = True
        cfg.desktop.allow_speaker = True
        cfg.desktop.allow_camera = False
        cfg.desktop.allow_mic = True
        prof_path = tmp_path / "media-prof.json"
        Profile(prof_path).save(cfg)
        loaded, _ = Profile(prof_path).load(["/usr/bin/firefox"])
        assert loaded.desktop.allow_audio is True
        assert loaded.desktop.allow_speaker is True
        assert loaded.desktop.allow_camera is False
        assert loaded.desktop.allow_mic is True

    @pytest.mark.asyncio
    async def test_profile_editor_mounts_media_pipewire_section_and_auto_enables_audio(self):
        with patch("bui.core.desktop.pipewire_media.check_media_policy_status", return_value=_ready_status()):
            app = BubblewrapTUI(["/bin/true"])
            async with app.run_test(size=(120, 42)) as pilot:
                await pilot.pause()
                assert app.query_one("#media-options-section") is not None
                status_text = str(app.query_one("#media-policy-status", Static).render())
                assert "policy active" in status_text

                speaker_cb = app.query_one("#opt-speaker", Checkbox)
                audio_cb = app.query_one("#opt-audio", Checkbox)
                assert speaker_cb.value is False
                assert audio_cb.value is False

                speaker_cb.value = True
                await pilot.pause()
                assert app.config.desktop.allow_speaker is True
                assert app.config.desktop.allow_audio is True


class TestManagerAndInspectorMixerUI:
    """Verify Global & per-compartment Speaker/Camera/Mic mixer toggles (OFF by default, fail closed)."""

    def test_fail_closed_button_and_cell_formatting(self):
        # Never show "Off" when policy is inactive
        assert format_media_button("speaker", ready=False, enabled=False) == ("🔊 Setup", "default")
        assert format_media_cell(MediaPermissions(), MediaPermissions(), ready=False).plain == "—"

        # Active policy: Off -> ON / Muted
        assert format_media_button("mic", ready=True, enabled=False) == ("🎤 Off", "default")
        assert format_media_button("mic", ready=True, enabled=True, effective=False) == ("🎤 Muted", "warning")
        assert format_media_button("mic", ready=True, enabled=True, effective=True) == ("🎤 ON", "success")

    @pytest.mark.asyncio
    async def test_dashboard_and_inspector_toggles_start_off_and_toggle_live(self, tmp_path):
        comp_root = tmp_path / "compartments"
        create_compartment("chrome", policy="browser", base_dir=comp_root)

        state = MediaState(policy_version="1")

        def fake_set(scope: str, mclass: str, enabled: bool) -> MediaState:
            if scope == "global":
                state.global_perms.set(mclass, enabled)
            else:
                state.compartments.setdefault(scope, MediaPermissions()).set(mclass, enabled)
            return state

        with (
            patch("bui.manager.app.check_media_policy_status", return_value=_ready_status()),
            patch("bui.manager.app.read_media_state", side_effect=lambda: state),
            patch("bui.manager.app.set_media_permission", side_effect=fake_set),
            patch("bui.manager.inspector.check_media_policy_status", return_value=_ready_status()),
            patch("bui.manager.inspector.read_media_state", side_effect=lambda: state),
            patch("bui.manager.inspector.set_media_permission", side_effect=fake_set),
        ):
            app = CompartmentManagerApp(
                base_dir=comp_root,
                running_dir=tmp_path / "running",
                proc_root=tmp_path / "proc",
                profiles_dir=tmp_path / "profiles",
                refresh_interval=0,
            )
            async with app.run_test(size=(130, 36)) as pilot:
                await pilot.pause()
                g_spk = app.query_one("#btn-global-speaker", Button)
                c_spk = app.query_one("#btn-comp-speaker", Button)
                assert str(g_spk.label) == "🔊 Off"
                assert str(c_spk.label) == "🔊 Off"

                # 1. Click compartment Speaker first -> armed ON, muted while global is OFF
                await pilot.click("#btn-comp-speaker")
                await pilot.pause()
                assert state.compartment_perms("chrome").speaker is True
                assert str(c_spk.label) == "🔊 Muted"

                # 2. Click Global Speaker -> both Global and chrome Speaker become effectively ON
                await pilot.click("#btn-global-speaker")
                await pilot.pause()
                assert state.global_perms.speaker is True
                assert str(g_spk.label) == "🔊 ON"
                assert str(c_spk.label) == "🔊 ON"

                # 3. Open Inspector and toggle Mic ON
                app.push_screen(CompartmentInspectorScreen("chrome"))
                await pilot.pause()
                insp_mic = app.screen.query_one("#btn-insp-mic", Button)
                assert str(insp_mic.label) == "🎤 Off"
                await pilot.click("#btn-insp-mic")
                await pilot.pause()
                assert state.compartment_perms("chrome").mic is True
                assert str(insp_mic.label) == "🎤 Muted"

    @pytest.mark.asyncio
    async def test_dashboard_click_when_policy_inactive_shows_one_time_setup_modal(self, tmp_path):
        comp_root = tmp_path / "compartments"
        create_compartment("chrome", policy="browser", base_dir=comp_root)

        active = {"ready": False}
        state = MediaState(policy_version=None)

        def fake_status() -> MediaPolicyStatus:
            return _ready_status() if active["ready"] else _needs_setup_status()

        def fake_install(*, restart_service: bool = True):
            assert restart_service is True
            active["ready"] = True
            state.policy_version = "1"
            return tmp_path / "50-bui-media.conf", tmp_path / "bui-media-access.lua", _ready_status()

        def fake_set(scope: str, mclass: str, enabled: bool) -> MediaState:
            if scope == "global":
                state.global_perms.set(mclass, enabled)
            else:
                state.compartments.setdefault(scope, MediaPermissions()).set(mclass, enabled)
            return state

        with (
            patch("bui.manager.app.check_media_policy_status", side_effect=fake_status),
            patch("bui.manager.app.read_media_state", side_effect=lambda: state),
            patch("bui.manager.app.install_wireplumber_policy", side_effect=fake_install),
            patch("bui.manager.app.set_media_permission", side_effect=fake_set),
        ):
            app = CompartmentManagerApp(
                base_dir=comp_root,
                running_dir=tmp_path / "running",
                proc_root=tmp_path / "proc",
                profiles_dir=tmp_path / "profiles",
                refresh_interval=0,
            )
            async with app.run_test(size=(130, 36)) as pilot:
                await pilot.pause()
                g_cam = app.query_one("#btn-global-camera", Button)
                assert str(g_cam.label) == "📷 Setup"

                # Click triggers one-time setup confirmation modal
                await pilot.click("#btn-global-camera")
                await pilot.pause()
                await pilot.click("#confirm-ok-btn")
                await pilot.pause()

                assert active["ready"] is True
                assert state.global_perms.camera is True
                assert str(g_cam.label) == "📷 ON"


class TestSiteAndReadmePipeWireDocs:
    """Verify site and README clearly state PipeWire-only media isolation (#209)."""

    def test_site_and_readme_document_pipewire_only_and_wireplumber(self):
        site_html = (REPO_ROOT / "site" / "public" / "index.html").read_text(encoding="utf-8")
        assert "PipeWire-only" in site_html
        assert "WirePlumber 0.5.15+" in site_html
        assert "PulseAudio is not supported" in site_html

        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        assert "PipeWire-only" in readme
        assert "0.5.15" in readme
        assert "bui media setup" in readme
        assert "PulseAudio" in readme


def _live_pipewire_tools_available() -> bool:
    import shutil

    from bui.core.desktop.pipewire_media import (
        MIN_WIREPLUMBER_VERSION,
        check_wireplumber_access_scripts,
        detect_wireplumber_version,
    )

    required = ("pipewire", "wireplumber", "pw-container", "pw-metadata", "pw-dump", "pw-cat")
    if any(shutil.which(tool) is None for tool in required):
        return False
    ver = detect_wireplumber_version()
    if ver is None:
        return False
    padded = ver + (0,) * max(0, 3 - len(ver))
    return padded[:3] >= MIN_WIREPLUMBER_VERSION and check_wireplumber_access_scripts()


@pytest.mark.skipif(
    not _live_pipewire_tools_available(),
    reason="Requires live pipewire, wireplumber >= 0.5.15, pw-container, pw-metadata, pw-dump, pw-cat",
)
class TestLivePipeWireWirePlumberEnforcement:
    """End-to-end live verification against an isolated PipeWire + WirePlumber 0.5.15+ instance."""

    def test_live_isolated_pipewire_enforces_allowlist_classes_blocks_monitors_and_severs_links(
        self, tmp_path, monkeypatch
    ):
        rt = tmp_path / "rt"
        cfg = tmp_path / "cfg"
        data = tmp_path / "data"
        state = tmp_path / "state"
        for d in (rt, cfg, data, state):
            d.mkdir(mode=0o700)

        install_wireplumber_policy(config_home=cfg, data_home=data, restart_service=False)

        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg))
        monkeypatch.setenv("XDG_DATA_HOME", str(data))
        monkeypatch.setenv("XDG_STATE_HOME", str(state))
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "")

        pw_conf_dir = cfg / "pipewire" / "pipewire.conf.d"
        pw_conf_dir.mkdir(parents=True)
        (pw_conf_dir / "99-test-nodes.conf").write_text(
            """
context.objects = [
  { factory = adapter
    args = {
      factory.name     = support.null-audio-sink
      node.name        = "test-speaker"
      media.class      = Audio/Sink
      audio.position   = [ FL FR ]
      monitor.channel-volumes = true
    }
  }
  { factory = adapter
    args = {
      factory.name     = support.null-audio-sink
      node.name        = "test-virtual-sink"
      media.class      = Audio/Sink/Virtual
      audio.position   = [ FL FR ]
    }
  }
  { factory = adapter
    args = {
      factory.name     = support.null-audio-sink
      node.name        = "test-mic"
      media.class      = Audio/Source/Virtual
      audio.position   = [ FL FR ]
    }
  }
  { factory = adapter
    args = {
      factory.name     = support.null-audio-sink
      node.name        = "test-duplex"
      media.class      = Audio/Duplex
      audio.position   = [ FL FR ]
    }
  }
  { factory = adapter
    args = {
      factory.name     = support.null-audio-sink
      node.name        = "test-camera"
      media.class      = Video/Source
    }
  }
  { factory = adapter
    args = {
      factory.name     = support.null-audio-sink
      node.name        = "test-virtual-camera"
      media.class      = Video/Source/Virtual
    }
  }
  { factory = adapter
    args = {
      factory.name     = support.null-audio-sink
      node.name        = "test-other-node"
      media.class      = Video/Sink
    }
  }
]
""",
            encoding="utf-8",
        )

        wp_conf_dir = cfg / "wireplumber" / "wireplumber.conf.d"
        (wp_conf_dir / "99-test-minimal.conf").write_text(
            """
wireplumber.profiles = {
  main = {
    support.dbus = disabled
    support.portal-permissionstore = disabled
    support.logind = disabled
    support.reserve-device = disabled
    hardware.audio = disabled
    hardware.bluetooth = disabled
    hardware.video-capture = disabled
    monitor.alsa = disabled
    monitor.bluez = disabled
    monitor.v4l2 = disabled
    monitor.libcamera = disabled
  }
}
""",
            encoding="utf-8",
        )

        def _pw_dump(remote: str | None = None) -> list[dict]:
            cmd = ["pw-dump"]
            if remote:
                cmd.extend(["-r", remote])
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=True)
            return json.loads(res.stdout)

        def _client_view(sock: Path) -> dict[str, object]:
            objs = _pw_dump(remote=str(sock))
            return {
                "nodes": sorted(
                    o.get("info", {}).get("props", {}).get("node.name", "")
                    for o in objs
                    if o.get("type") == "PipeWire:Interface:Node"
                ),
                "factories": sorted(
                    o.get("info", {}).get("props", {}).get("factory.name", "")
                    for o in objs
                    if o.get("type") == "PipeWire:Interface:Factory"
                ),
                "metas": sorted(
                    o.get("props", {}).get("metadata.name", "")
                    for o in objs
                    if o.get("type") == "PipeWire:Interface:Metadata"
                ),
                "monitor_ports": [
                    o
                    for o in objs
                    if o.get("type") == "PipeWire:Interface:Port"
                    and str(o.get("info", {}).get("props", {}).get("port.monitor", "")).lower() == "true"
                ],
                "clients": [o for o in objs if o.get("type") == "PipeWire:Interface:Client"],
                "links": [o for o in objs if o.get("type") == "PipeWire:Interface:Link"],
            }

        pw_proc = subprocess.Popen(["pipewire"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        wp_proc = None
        sess_chrome = None
        sess_eph = None
        stream_proc = None
        monitor_proc = None
        try:
            deadline = time.monotonic() + 5.0
            while not (rt / "pipewire-0").exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert (rt / "pipewire-0").exists()

            wp_proc = subprocess.Popen(["wireplumber"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            deadline = time.monotonic() + 5.0
            status = check_media_policy_status(config_home=cfg, data_home=data)
            while not status.policy_active and time.monotonic() < deadline:
                time.sleep(0.1)
                status = check_media_policy_status(config_home=cfg, data_home=data)
            assert status.ready is True, status.reason

            sess_chrome = PipeWireMediaSession.start(app_id="chrome", instance_id="live1")
            sess_eph = PipeWireMediaSession.start(app_id="ephemeral:e1", instance_id="e1")
            assert (sess_chrome.socket_path.stat().st_mode & 0o777) == 0o600

            # 1. All OFF => strict allowlist: zero nodes, only client-node/adapter factories,
            #    no link-factory, no bui-media/sm-objects metadata, zero monitor ports, only own client
            view = _client_view(sess_chrome.socket_path)
            assert view["nodes"] == []
            assert set(view["factories"]) <= {"adapter", "client-node"}
            assert "link-factory" not in view["factories"]
            assert "bui-media" not in view["metas"]
            assert "sm-objects" not in view["metas"]
            assert view["monitor_ports"] == []
            assert len(view["clients"]) == 1
            assert view["links"] == []

            # Sandboxed client cannot read or tamper with bui-media metadata
            tamper = subprocess.run(
                ["pw-metadata", "-r", str(sess_chrome.socket_path), "-n", "bui-media", "0", "global:mic", "1"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            assert 'Found "bui-media"' not in tamper.stdout
            from bui.core.desktop.pipewire_media import read_media_state

            assert read_media_state().global_perms.mic is False

            # 2. Compartment Speaker ON while Global OFF => still zero nodes
            set_media_permission("chrome", "speaker", True)
            time.sleep(0.15)
            assert _client_view(sess_chrome.socket_path)["nodes"] == []

            # 3. Global Speaker ON => chrome sees speaker sinks + duplex; ephemeral client sees nothing
            set_media_permission("global", "speaker", True)
            time.sleep(0.15)
            view_spk = _client_view(sess_chrome.socket_path)
            assert view_spk["nodes"] == ["test-duplex", "test-speaker", "test-virtual-sink"]
            assert view_spk["monitor_ports"] == []
            assert _client_view(sess_eph.socket_path)["nodes"] == []

            # 4. Sink-monitor eavesdropping attempt while Speaker ON & Mic OFF must NOT link
            mon_env = {**os.environ, "PIPEWIRE_REMOTE": str(sess_chrome.socket_path)}
            monitor_proc = subprocess.Popen(
                [
                    "pw-cat",
                    "--record",
                    "--raw",
                    "--rate=48000",
                    "--channels=2",
                    "-P",
                    '{"stream.capture.sink":true}',
                    "/dev/null",
                ],
                env=mon_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            time.sleep(0.4)
            assert [o for o in _pw_dump() if o.get("type") == "PipeWire:Interface:Link"] == []
            monitor_proc.terminate()
            monitor_proc.wait(timeout=2)
            monitor_proc = None

            # 5. Legitimate playback stream links while Speaker ON, then is severed LIVE on Speaker OFF
            stream_proc = subprocess.Popen(
                ["pw-cat", "--playback", "--raw", "--rate=48000", "--channels=2", "/dev/zero"],
                env=mon_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            linked = False
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if any(o.get("type") == "PipeWire:Interface:Link" for o in _pw_dump()):
                    linked = True
                    break
                time.sleep(0.1)
            assert linked, "Playback stream failed to link while Speaker ON"

            set_media_permission("global", "speaker", False)
            severed = False
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if not any(o.get("type") == "PipeWire:Interface:Link" for o in _pw_dump()):
                    severed = True
                    break
                time.sleep(0.1)
            assert severed, "Active playback link was NOT severed when Speaker toggled OFF"
            stream_proc.terminate()
            stream_proc.wait(timeout=2)
            stream_proc = None

            # 6. Mic ON => sees mic + duplex only; Camera ON => sees camera + virtual camera only
            set_media_permission("global", "mic", True)
            set_media_permission("chrome", "mic", True)
            time.sleep(0.15)
            assert _client_view(sess_chrome.socket_path)["nodes"] == ["test-duplex", "test-mic"]

            set_media_permission("global", "mic", False)
            set_media_permission("global", "camera", True)
            set_media_permission("chrome", "camera", True)
            time.sleep(0.15)
            assert _client_view(sess_chrome.socket_path)["nodes"] == ["test-camera", "test-virtual-camera"]
        finally:
            for proc in (monitor_proc, stream_proc, wp_proc):
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        proc.kill()
            for sess in (sess_chrome, sess_eph):
                if sess is not None:
                    sess.stop()
            if pw_proc.poll() is None:
                pw_proc.terminate()
                try:
                    pw_proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pw_proc.kill()
