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
from textual.widgets import Button, Checkbox, DataTable, Static, TabbedContent

from bui import cli
from bui.cli.completion import complete_words
from bui.core.command_execution import _DesktopSessions, _build_detach_metadata, _start_desktop_sessions
from bui.core.compartments import create_compartment
from bui.core.desktop.pipewire_media import (
    BUI_MEDIA_POLICY_VERSION,
    BUI_MEDIA_VERSION_KEY,
    MediaPermissions,
    MediaPolicyStatus,
    MediaReadError,
    MediaState,
    PipeWireMediaError,
    PipeWireMediaSession,
    check_media_policy_status,
    install_wireplumber_policy,
    parse_media_metadata_output,
    render_wireplumber_conf,
    render_wireplumber_lua_script,
    seed_compartment_media_defaults,
    set_compartment_media_permission,
    set_global_media_permission,
    set_media_permission,
)
from bui.core.model import SandboxConfig
from bui.core.process_runner import _run_detached
from bui.core.profiles import Profile
from bui.core.runtime_bindings import RuntimeBindings
from bui.manager.app import CompartmentManagerApp
from bui.manager.inspector import CompartmentInspectorScreen
from bui.manager.media_ui import MEDIA_ICONS, format_media_cell
from bui.tui.app import BubblewrapTUI
import asyncio
from types import SimpleNamespace
from bui.core.command_execution import _DesktopSessions
from bui.core.compartments import Compartment
from bui.core.runtime.detach_holder import spawn_detach_holder
from bui.core.runtime.lifecycle import kill_instance, pause_instance
from bui.core.runtime.registry import RunningInstance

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
        assert "before = [ support.standard-event-source ]" in conf
        assert "script.bui.media-access = required" in conf
        # #363: static access.rules deny-all fallback + both main & policy profiles
        assert "access.rules = [" in conf
        assert 'pipewire.sec.engine = "bui"' in conf
        assert 'default_permissions = "-"' in conf
        assert "policy = {" in conf

        lua = render_wireplumber_lua_script()
        # #361: no unsynchronized local ObjectManager instances; uses standard-event-source hooks & OMs
        assert "ObjectManager {" not in lua
        assert 'source:call ("get-object-manager"' in lua
        assert "cutils.get_object_manager" in lua
        assert 'name = "node/bui-enforce-node-class"' in lua
        assert '"node/create-item"' in lua
        assert 'name = "link/bui-enforce-link"' in lua
        assert 'Constraint { "event.type", "=", "link-added" }' in lua
        assert 'name = "client/bui-enforce-client-added"' in lua
        assert 'Constraint { "event.type", "=", "client-added" }' in lua
        assert 'clients_om:connect ("object-added"' in lua
        assert 'ports_om:connect ("object-added"' in lua
        # Strict ALLOWLIST PermissionManager (Perm.NONE default, Perm.RX core)
        assert "bui_pm:set_default_permissions (Perm.NONE)" in lua
        assert "bui_pm:set_core_permissions (Perm.RX)" in lua
        # Allowlist ONLY client-node factory dynamically (blocks adapter, link-factory, and muted clients, #209, #309)
        assert 'Constraint { "factory.name", "=", "client-node" }' in lua
        assert '"adapter"' not in lua
        assert '"link-factory"' not in lua
        # Access hook runs AFTER all built-in finders, BEFORE apply-access, clears default-permissions,
        # and retroactively attaches bui_pm to existing clients (#309)
        assert '"client/find-config-access"' in lua
        assert 'before = "client/apply-access"' in lua
        assert 'event:set_data ("default-permissions", nil)' in lua
        assert "attach_existing_bui_clients" in lua
        # Blocks WirePlumber audio-group loopback creation and stream-state poisoning (#309)
        assert 'name = "node/bui-block-audio-group-and-state"' in lua
        assert '"lib/audio-group-utils/create-audio-group-loopback"' in lua
        assert '"node/restore-stream"' in lua
        assert '"node/store-stream-props"' in lua
        assert '"node/store-stream-target-metadata-changed"' in lua
        assert 'obj_prop (node, "session.audio-group")' in lua
        # Default-node guard excludes all bui-owned nodes and destroys non-Stream nodes
        assert 'name = "default-nodes/bui-exclude-sandbox-nodes"' in lua
        assert '"default-nodes/find-selected-default-node"' in lua
        assert 'node:request_destroy ()' in lua
        assert 'node:connect ("notify::properties"' in lua
        # Bidirectional linking guard + synchronized link-added enforcement + port.monitor fail-closed check
        assert "target_is_bui" in lua
        assert '"linking/get-filter-from-target"' in lua
        assert 'find_port_by_id (lp["link.output.port"], source)' in lua
        assert "require_ports and (out_port == nil or in_port == nil)" in lua
        # Readiness VERSION_KEY coupled to BOTH bui_meta and bui_pm activation
        assert "meta_ready and pm_ready and not policy_failed" in lua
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
            f"update: id:0 key:'{BUI_MEDIA_VERSION_KEY}' value:'{BUI_MEDIA_POLICY_VERSION}' type:'Spa:String'",
            "update: id:0 key:'global:speaker' value:'1' type:'Spa:String'",
            "update: id:0 key:'global:mic' value:'0' type:'Spa:String'",
            "update: id:0 key:'comp:chrome:speaker' value:'1' type:'Spa:String'",
            "update: id:0 key:'comp:chrome:mic' value:'1' type:'Spa:String'",
            "update: id:0 key:'comp:chrome:camera' value:'0' type:'Spa:String'",
        ])
        state = parse_media_metadata_output(sample)
        assert state.policy_version == BUI_MEDIA_POLICY_VERSION
        assert state.global_perms == MediaPermissions(speaker=True, camera=False, mic=False)
        assert state.compartment_perms("chrome") == MediaPermissions(speaker=True, camera=False, mic=True)
        # Effective = Global AND Compartment (mic armed in chrome but global OFF => muted)
        assert state.effective("chrome") == MediaPermissions(speaker=True, camera=False, mic=False)
        assert state.effective("unseen") == MediaPermissions(speaker=False, camera=False, mic=False)

    def test_check_media_policy_status_fails_closed_on_missing_components(self, tmp_path):
        # 1. No pipewire socket => not ready
        with (
            patch("bui.core.desktop.media_discovery.detect_pipewire_socket", return_value=None),
            patch("bui.core.desktop.media_discovery.find_pw_container", return_value="/usr/bin/pw-container"),
            patch("bui.core.desktop.media_discovery.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch("bui.core.desktop.media_discovery.detect_wireplumber_version", return_value=(0, 5, 19)),
        ):
            st = check_media_policy_status(config_home=tmp_path / "cfg", data_home=tmp_path / "data")
            assert not st.ready
            assert "PipeWire socket" in st.reason

        # 2. WirePlumber < 0.5.15 (including 0.5.14) or missing select-access.lua => not ready
        with (
            patch("bui.core.desktop.media_discovery.detect_pipewire_socket", return_value=tmp_path / "pipewire-0"),
            patch("bui.core.desktop.media_discovery.find_pw_container", return_value="/usr/bin/pw-container"),
            patch("bui.core.desktop.media_discovery.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch("bui.core.desktop.media_discovery.detect_wireplumber_version", return_value=(0, 5, 14)),
            patch("bui.core.desktop.media_discovery.check_wireplumber_access_scripts", return_value=True),
            patch("bui.core.desktop.media_discovery.read_media_state", return_value=MediaState()),
        ):
            st = check_media_policy_status(config_home=tmp_path / "cfg", data_home=tmp_path / "data")
            assert not st.ready
            assert "WirePlumber >= 0.5.15" in st.reason

        with (
            patch("bui.core.desktop.media_discovery.detect_pipewire_socket", return_value=tmp_path / "pipewire-0"),
            patch("bui.core.desktop.media_discovery.find_pw_container", return_value="/usr/bin/pw-container"),
            patch("bui.core.desktop.media_discovery.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch("bui.core.desktop.media_discovery.detect_wireplumber_version", return_value=(0, 5, 19)),
            patch("bui.core.desktop.media_discovery.check_wireplumber_access_scripts", return_value=False),
            patch("bui.core.desktop.media_discovery.read_media_state", return_value=MediaState()),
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
            patch("bui.core.desktop.media_discovery.detect_pipewire_socket", return_value=tmp_path / "pipewire-0"),
            patch("bui.core.desktop.media_discovery.find_pw_container", return_value="/usr/bin/pw-container"),
            patch("bui.core.desktop.media_discovery.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch("bui.core.desktop.media_discovery.detect_wireplumber_version", return_value=(0, 5, 19)),
            patch("bui.core.desktop.media_discovery.check_wireplumber_access_scripts", return_value=True),
            patch(
                "bui.core.desktop.media_discovery.read_media_state",
                return_value=MediaState(policy_version=BUI_MEDIA_POLICY_VERSION),
            ),
        ):
            st = check_media_policy_status(config_home=cfg_home, data_home=data_home)
            assert st.ready is True
            assert st.policy_files_installed is True
            assert st.policy_active is True

        # 4. Outdated policy version "1" running during upgrade => NOT ready (#209)
        with (
            patch("bui.core.desktop.media_discovery.detect_pipewire_socket", return_value=tmp_path / "pipewire-0"),
            patch("bui.core.desktop.media_discovery.find_pw_container", return_value="/usr/bin/pw-container"),
            patch("bui.core.desktop.media_discovery.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch("bui.core.desktop.media_discovery.detect_wireplumber_version", return_value=(0, 5, 19)),
            patch("bui.core.desktop.media_discovery.check_wireplumber_access_scripts", return_value=True),
            patch(
                "bui.core.desktop.media_discovery.read_media_state",
                return_value=MediaState(policy_version="1"),
            ),
        ):
            st_old = check_media_policy_status(config_home=cfg_home, data_home=data_home)
            assert st_old.ready is False
            assert st_old.policy_active is False
            assert "Outdated" in st_old.reason
            assert "version 1" in st_old.reason

    def test_install_wireplumber_policy_rolls_back_and_reloads_on_verification_failure(self, tmp_path):
        cfg_home = tmp_path / "cfg-rb"
        data_home = tmp_path / "data-rb"
        systemctl_calls: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            systemctl_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            patch("bui.core.desktop.media_policy.check_media_policy_status", return_value=_needs_setup_status()),
            patch("shutil.which", return_value="/usr/bin/systemctl"),
            patch("subprocess.run", side_effect=fake_run),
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

    def test_install_wireplumber_policy_atomic_upgrade_rollback_over_existing_and_symlink_refusal_309(
        self, tmp_path
    ):
        """Regression (#309 / H-03): upgrading existing policy files succeeds atomically,
        rollback restores prior contents instead of failing with FileExistsError, and symlinks are refused."""
        cfg_home = tmp_path / "cfg-upg"
        data_home = tmp_path / "data-upg"
        conf_path = cfg_home / "wireplumber" / "wireplumber.conf.d" / "50-bui-media.conf"
        lua_path = data_home / "wireplumber" / "scripts" / "client" / "bui-media-access.lua"
        conf_path.parent.mkdir(parents=True)
        lua_path.parent.mkdir(parents=True)
        conf_path.write_text("# old-conf-v2\n", encoding="utf-8")
        lua_path.write_text("-- old-lua-v2\n", encoding="utf-8")

        # 1. In-place atomic upgrade over pre-existing files succeeds (no O_EXCL FileExistsError)
        c_out, l_out, _ = install_wireplumber_policy(
            config_home=cfg_home, data_home=data_home, restart_service=False
        )
        assert c_out == conf_path and l_out == lua_path
        assert "before = [ support.standard-event-source ]" in conf_path.read_text(encoding="utf-8")
        assert f'POLICY_VERSION = "{BUI_MEDIA_POLICY_VERSION}"' in lua_path.read_text(encoding="utf-8")

        # 2. Failed upgrade over pre-existing files rolls back cleanly to previous content
        conf_path.write_text("# previous-known-good-conf\n", encoding="utf-8")
        lua_path.write_text("-- previous-known-good-lua\n", encoding="utf-8")
        with (
            patch("bui.core.desktop.media_policy.check_media_policy_status", return_value=_needs_setup_status()),
            patch("shutil.which", return_value="/usr/bin/systemctl"),
            patch(
                "subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""),
            ),
            pytest.raises(PipeWireMediaError, match="rolled back"),
        ):
            install_wireplumber_policy(
                config_home=cfg_home, data_home=data_home, restart_service=True, verify_timeout=0.5
            )
        assert conf_path.read_text(encoding="utf-8") == "# previous-known-good-conf\n"
        assert lua_path.read_text(encoding="utf-8") == "-- previous-known-good-lua\n"

        # 3. Symlinked target path is refused without touching target
        victim = tmp_path / "victim.txt"
        victim.write_text("DO_NOT_TOUCH", encoding="utf-8")
        conf_path.unlink()
        conf_path.symlink_to(victim)
        with pytest.raises(PipeWireMediaError, match="symlink"):
            install_wireplumber_policy(
                config_home=cfg_home, data_home=data_home, restart_service=False
            )
        assert victim.read_text(encoding="utf-8") == "DO_NOT_TOUCH"

    def test_media_session_rejects_symlink_and_non_socket_without_leaking_process_309(
        self, tmp_path, monkeypatch
    ):
        """Regression (#309 / M-08): PipeWireMediaSession.start() rejects symlinks/non-sockets
        and terminates pw-container instead of leaking the helper process."""
        rt = tmp_path / "rt-sym"
        rt.mkdir(mode=0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))

        victim = tmp_path / "victim-file"
        victim.write_text("secret", encoding="utf-8")
        sym_sock = rt / "sym-pw.sock"
        sym_sock.symlink_to(victim)
        pid_file = tmp_path / "helper.pid"

        fake_bin = tmp_path / "fake-pw-sym"
        fake_bin.write_text(
            f"#!{sys.executable}\n"
            f"import os, pathlib, time\n"
            f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()))\n"
            f"print('new socket: ' + {str(sym_sock)!r}, flush=True)\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        fake_bin.chmod(0o755)

        with pytest.raises(PipeWireMediaError, match="symlink"):
            PipeWireMediaSession.start(app_id="chrome", instance_id="i1", pw_container_bin=str(fake_bin))

        helper_pid = int(pid_file.read_text(encoding="utf-8"))
        # Process must be terminated (no leaked pw-container!)
        deadline = time.monotonic() + 2.0
        exited = False
        while time.monotonic() < deadline:
            try:
                os.kill(helper_pid, 0)
            except ProcessLookupError:
                exited = True
                break
            time.sleep(0.05)
        assert exited, f"pw-container PID {helper_pid} leaked after symlink refusal"

    def test_set_media_permission_rejects_inactive_policy_and_updates_when_ready(self):
        with patch("bui.core.desktop.media_policy.check_media_policy_status", return_value=_needs_setup_status()):
            with pytest.raises(PipeWireMediaError, match="not installed"):
                set_media_permission("global", "speaker", True)

        run_mock = MagicMock(return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""))
        with (
            patch("bui.core.desktop.media_policy.check_media_policy_status", return_value=_ready_status()),
            patch("bui.core.desktop.media_discovery.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch("subprocess.run", run_mock),
            patch(
                "bui.core.desktop.media_discovery.read_media_state",
                return_value=MediaState(global_perms=MediaPermissions(speaker=True), policy_version=BUI_MEDIA_POLICY_VERSION),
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
            "print(f'new socket: {sock_path}', flush=True)\n"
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
        assert sess2.pid_starttime is not None
        from bui.core.runtime.detach_holder import format_terminate_target

        rc = _run_detached(
            [sys.executable, "-c", "import time; time.sleep(0.15)"],
            terminate_pids=(format_terminate_target(helper_pid, sess2.pid_starttime),),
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
        fake_sess.pid_starttime = 123456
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
        assert meta.terminate_pids == ("99999:123456",)
        assert any("media=pipewire-sec" in line for line in meta.log_details)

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
        from bui.core.runtime.registry import read_pid_starttime

        sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            st = read_pid_starttime(sleeper.pid)
            assert st is not None
            with patch("bui.core.runtime.detach_launcher.spawn_detach_holder", return_value=None):
                rc = _run_detached(
                    [sys.executable, "-c", "pass"],
                    terminate_pids=(f"{sleeper.pid}:{st}",),
                    log_path=tmp_path / "launch.log",
                )
            assert rc == 1
            sleeper.wait(timeout=3.0)
            assert sleeper.poll() is not None
        finally:
            if sleeper.poll() is None:
                sleeper.kill()
                sleeper.wait()


class TestMediaCliAndProfileEditor:
    """Verify `bui media` CLI, completion, profile serialization, and Profile Editor section."""

    def test_media_cli_status_setup_set_and_completion(self, tmp_path, capsys):
        chrome = create_compartment("chrome", policy="browser", base_dir=tmp_path)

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
                return_value=MediaState(global_perms=MediaPermissions(speaker=True), policy_version=BUI_MEDIA_POLICY_VERSION),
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

        # `bui media set chrome mic on` uses unique media_id
        with patch(
            "bui.cli.media.set_compartment_media_permission",
            return_value=MediaState(
                compartments={chrome.media_id: MediaPermissions(mic=True)},
                policy_version=BUI_MEDIA_POLICY_VERSION,
            ),
        ) as mock_set:
            cli.handle_media_command(["set", "chrome", "mic", "on"], base_dir=tmp_path)
        mock_set.assert_called_once_with(chrome.media_id, "mic", True)
        assert "muted while Global master is OFF" in capsys.readouterr().out

        # Compartment literally named 'global' can be targeted explicitly via --compartment
        global_comp = create_compartment("global", policy="browser", base_dir=tmp_path)
        assert global_comp.media_id != "global"
        with (
            patch(
                "bui.cli.media.set_compartment_media_permission",
                return_value=MediaState(
                    compartments={global_comp.media_id: MediaPermissions(mic=True)},
                    policy_version=BUI_MEDIA_POLICY_VERSION,
                ),
            ) as mock_comp_set,
            patch("bui.cli.media.set_global_media_permission") as mock_global_set,
        ):
            cli.handle_media_command(["set", "--compartment", "global", "mic", "on"], base_dir=tmp_path)
        mock_comp_set.assert_called_once_with(global_comp.media_id, "mic", True)
        mock_global_set.assert_not_called()
        assert "global mic: ON" in capsys.readouterr().out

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

    def test_device_icons_reflect_effective_access(self):
        empty = MediaPermissions()
        pending = MediaPermissions(speaker=True, camera=True)
        disabled = format_media_cell(pending, pending, ready=False)
        assert disabled.plain == " ".join(MEDIA_ICONS.values())
        assert [span.style for span in disabled.spans] == ["#8993A4"] * 3
        assert disabled == format_media_cell(empty, empty, ready=True)
        enabled = format_media_cell(pending, MediaPermissions(speaker=True), ready=True)
        assert enabled.plain == disabled.plain
        assert [span.style for span in enabled.spans] == ["bold #22C55E", "#F59E0B", "#8993A4"]

    @pytest.mark.asyncio
    async def test_dashboard_and_inspector_toggles_start_off_and_toggle_live(self, tmp_path):
        comp_root = tmp_path / "compartments"
        chrome = create_compartment("chrome", policy="browser", base_dir=comp_root)

        state = MediaState(policy_version=BUI_MEDIA_POLICY_VERSION)

        def fake_set_global(mclass: str, enabled: bool) -> MediaState:
            state.global_perms.set(mclass, enabled)
            return state

        def fake_set_comp(media_id: str, mclass: str, enabled: bool) -> MediaState:
            state.compartments.setdefault(media_id, MediaPermissions()).set(mclass, enabled)
            return state

        with (
            patch("bui.manager.media_ui.check_media_policy_status", return_value=_ready_status()),
            patch("bui.manager.media_ui.read_media_state", side_effect=lambda **_kw: state),
            patch("bui.manager.tabs.media.set_global_media_permission", side_effect=fake_set_global),
            patch("bui.manager.tabs.media.set_compartment_media_permission", side_effect=fake_set_comp),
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
                assert not app.query("#media-mixer-bar")
                await pilot.click("#btn-media")
                await pilot.pause()
                screen = app.screen
                assert isinstance(screen, CompartmentInspectorScreen)
                assert screen.query_one(TabbedContent).active == "tab-media"
                assert not screen.query("#inspector-media-bar")
                assert not screen.query_one("#btn-media-setup").display
                assert len(screen.query("#media-controls Button")) == 6
                for device in ("speaker", "camera", "mic"):
                    local = screen.query_one(f"#btn-insp-{device}", Button)
                    master = screen.query_one(f"#btn-global-{device}", Button)
                    access = screen.query_one(f"#access-{device}", Static)
                    assert str(local.label) == str(master.label) == "Off"
                    await pilot.click(local)
                    await pilot.pause()
                    assert state.compartment_perms(chrome.media_id).get(device)
                    assert str(local.label) == "On"
                    assert "Global off" in str(access.render())
                    await pilot.click(master)
                    await pilot.pause()
                    assert state.effective(chrome.media_id).get(device)
                    assert "Allowed" in str(access.render())
                    await pilot.click(local)
                    await pilot.pause()
                    assert not state.effective(chrome.media_id).get(device)
                    assert "Blocked" in str(access.render())
                    await pilot.click(master)
                    await pilot.pause()
                    assert not state.global_perms.get(device)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("width", [80, 130])
    async def test_single_click_media_cell_opens_clicked_compartment(self, tmp_path, width):
        root = tmp_path / "compartments"
        for name in ("alpha", "bravo"):
            create_compartment(name, base_dir=root)
        app = CompartmentManagerApp(
            base_dir=root, running_dir=tmp_path / "running", profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        with patch("bui.manager.media_ui.check_media_policy_status", return_value=_needs_setup_status()):
            async with app.run_test(size=(width, 24)) as pilot:
                await pilot.pause()
                table = app.query_one("#compartments-table", DataTable)
                assert table.cursor_row == 0
                column = table.get_column_index("media")
                x = sum(c.get_render_width(table) for c in table.ordered_columns[:column]) + 2
                await pilot.click(table, offset=(x, 3))
                await pilot.pause()
                assert app.screen.compartment_name == "bravo"
                assert app.screen.query_one(TabbedContent).active == "tab-media"
                assert app.screen.query_one("#btn-media-setup").region
                await pilot.resize_terminal(130 if width == 80 else 80, 24)
                await pilot.press("escape")
                await pilot.pause()
                assert table.cursor_row == 1
                assert app.screen.has_class("narrow") == (width == 130)
                await pilot.press("enter")
                await pilot.pause()
                assert app.screen.query_one(TabbedContent).active == "tab-processes"
                await pilot.click("#--content-tab-tab-media")
                await pilot.pause()
                assert app.screen.query_one(TabbedContent).active == "tab-media"

    @pytest.mark.asyncio
    async def test_compartment_named_global_and_read_error_and_mixed_modes(self, tmp_path):
        """#209: Compartment named 'global' never hits master; read failure shows unknown; mixed modes flagged."""
        from bui.core.runtime.registry import RunningInstance, register_running_instance
        from bui.manager.models import summarize_media_mode

        comp_root = tmp_path / "compartments"
        rdir = tmp_path / "running"
        g_comp = create_compartment("global", policy="browser", base_dir=comp_root)
        other = create_compartment("other", policy="browser", base_dir=comp_root)
        state = MediaState(
            compartments={other.media_id: MediaPermissions(mic=True)},
            policy_version=BUI_MEDIA_POLICY_VERSION,
        )

        # Register mixed raw + mediated instances on 'global'
        from bui.core.runtime.registry import read_pid_starttime

        my_st = read_pid_starttime(os.getpid())
        register_running_instance(
            RunningInstance(
                instance_id="rawinst1",
                compartment="global",
                command=["app1"],
                root_pid=os.getpid(),
                root_pid_starttime=my_st,
                media_mode="raw",
            ),
            running_dir=rdir,
        )
        register_running_instance(
            RunningInstance(
                instance_id="medinst2",
                compartment="global",
                command=["app2"],
                root_pid=os.getpid(),
                root_pid_starttime=my_st,
                media_mode="mediated",
            ),
            running_dir=rdir,
        )
        assert summarize_media_mode(["raw", "mediated"]) == "mixed"

        def fake_set_comp(media_id: str, mclass: str, enabled: bool) -> MediaState:
            state.compartments.setdefault(media_id, MediaPermissions()).set(mclass, enabled)
            return state

        with (
            patch("bui.manager.media_ui.check_media_policy_status", return_value=_ready_status()),
            patch("bui.manager.media_ui.read_media_state", side_effect=lambda **_kw: state),
            patch("bui.manager.tabs.media.set_global_media_permission") as mock_global,
            patch("bui.manager.tabs.media.set_compartment_media_permission", side_effect=fake_set_comp),
        ):
            app = CompartmentManagerApp(
                base_dir=comp_root,
                running_dir=rdir,
                proc_root=Path("/proc"),
                profiles_dir=tmp_path / "profiles",
                refresh_interval=0,
            )
            async with app.run_test(size=(130, 36)) as pilot:
                await pilot.pause()
                summary = str(app.query_one("#summary-bar", Static).render())
                assert "MIXED" in summary
                assert format_media_cell(
                    MediaPermissions(), MediaPermissions(), ready=True, media_mode="mixed"
                ).plain == "⚠ MIXED"
                assert format_media_cell(
                    MediaPermissions(), MediaPermissions(), ready=True, media_mode="raw"
                ).plain == "⚠ RAW"

                # Open Inspector on compartment literally named 'global' and toggle Mic
                app.push_screen(CompartmentInspectorScreen("global"))
                await pilot.pause()
                header = str(app.screen.query_one("#inspector-header", Static).render())
                assert "MIXED" in header
                await pilot.click("#--content-tab-tab-media")
                await pilot.pause()
                await pilot.click("#btn-insp-mic")
                await pilot.pause()
                mock_global.assert_not_called()
                assert state.global_perms.mic is False
                assert state.compartment_perms(g_comp.media_id).mic is True
                assert state.compartment_perms(other.media_id).mic is True

        # Read failure renders '?' instead of fake all-OFF
        assert format_media_cell(
            MediaPermissions(), MediaPermissions(), ready=True, unknown=True
        ).plain == "?"

        # Write readback mismatch raises PipeWireMediaError
        run_mock = MagicMock(return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""))
        with (
            patch("bui.core.desktop.media_policy.check_media_policy_status", return_value=_ready_status()),
            patch("bui.core.desktop.media_discovery.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch("subprocess.run", run_mock),
            patch(
                "bui.core.desktop.media_discovery.read_media_state",
                return_value=MediaState(global_perms=MediaPermissions(speaker=False), policy_version=BUI_MEDIA_POLICY_VERSION),
            ),
            pytest.raises(PipeWireMediaError, match="readback mismatch"),
        ):
            set_global_media_permission("speaker", True)

    @pytest.mark.asyncio
    async def test_legacy_compartment_migration_and_recreate_gets_fresh_media_id(self, tmp_path):
        """#209: Legacy metadata migrates safely; clone & delete/recreate assign fresh media_id."""
        comp_root = tmp_path / "compartments"
        legacy_dir = comp_root / "oldbox"
        legacy_dir.mkdir(parents=True)
        (legacy_dir / "compartment.json").write_text(
            json.dumps({"name": "oldbox", "policy": "browser", "created_at": "2026-01-01T00:00:00Z"})
        )
        from bui.core.compartments import clone_compartment, destroy_compartment, load_compartment

        loaded = load_compartment("oldbox", base_dir=comp_root)
        assert loaded.media_id and loaded.media_id != "oldbox"
        assert json.loads((legacy_dir / "compartment.json").read_text())["media_id"] == loaded.media_id

        # Clone gets fresh media_id
        cloned = clone_compartment("oldbox", "oldbox-copy", copy_home=False, base_dir=comp_root)
        assert cloned.media_id != loaded.media_id

        # Destroy revokes old media_id grants; recreate gets fresh media_id
        with patch("bui.core.desktop.pipewire_media.clear_compartment_media_permissions") as mock_clear:
            destroy_compartment("oldbox", base_dir=comp_root, running_dir=tmp_path / "running")
        mock_clear.assert_called_once_with(loaded.media_id)
        recreated = create_compartment("oldbox", policy="browser", base_dir=comp_root)
        assert recreated.media_id != loaded.media_id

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
            state.policy_version = BUI_MEDIA_POLICY_VERSION
            return tmp_path / "50-bui-media.conf", tmp_path / "bui-media-access.lua", _ready_status()

        with (
            patch("bui.manager.media_ui.check_media_policy_status", side_effect=fake_status),
            patch("bui.manager.media_ui.read_media_state", side_effect=lambda **_kw: state),
            patch("bui.manager.tabs.media.install_wireplumber_policy", side_effect=fake_install),
            patch("bui.manager.tabs.media.set_global_media_permission") as set_global,
            patch("bui.manager.tabs.media.set_compartment_media_permission") as set_local,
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
                await pilot.click("#btn-media")
                await pilot.pause()
                screen = app.screen
                setup = screen.query_one("#btn-media-setup", Button)
                assert str(setup.label) == "Setup"
                assert not screen.query_one("#media-controls").display
                assert not any(b.region for b in screen.query("#media-controls Button"))
                await pilot.click(setup)
                await pilot.pause()
                await pilot.click("#confirm-cancel-btn")
                await pilot.pause()
                assert not active["ready"]
                await pilot.click(setup)
                await pilot.pause()
                await pilot.click("#confirm-ok-btn")
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert active["ready"]
                set_global.assert_not_called()
                set_local.assert_not_called()
                assert not state.global_perms.any_enabled()
                assert not state.compartments
                assert not setup.display
                assert screen.query_one("#media-controls").display
                assert all(str(b.label) == "Off" for b in screen.query("#media-controls Button"))

    @pytest.mark.asyncio
    async def test_media_setup_unavailable_and_failed_install(self, tmp_path):
        root = tmp_path / "compartments"
        create_compartment("work", base_dir=root)
        app = CompartmentManagerApp(
            base_dir=root, running_dir=tmp_path / "running", profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        with (
            patch("bui.manager.media_ui.check_media_policy_status", return_value=MediaPolicyStatus()) as status,
            patch("bui.manager.tabs.media.install_wireplumber_policy", side_effect=PipeWireMediaError("offline")),
        ):
            async with app.run_test(size=(80, 24)) as pilot:
                await pilot.press("m")
                await pilot.pause()
                screen = app.screen
                setup = screen.query_one("#btn-media-setup", Button)
                assert setup.disabled
                assert "PipeWire socket" in str(screen.query_one("#media-hint", Static).render())
                status.return_value = _needs_setup_status()
                status.return_value.read_error = "No metadata before installation"
                await pilot.press("r")
                await pilot.pause()
                assert setup.display and not setup.disabled
                await pilot.click(setup)
                await pilot.pause()
                await pilot.click("#confirm-ok-btn")
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert "Setup failed" in str(screen.query_one("#inspector-status", Static).render())
                assert not screen.query_one("#media-controls").display
                assert setup.display and not setup.disabled

    @pytest.mark.asyncio
    async def test_unknown_access_disables_toggles_and_refresh_recovers(self, tmp_path):
        root = tmp_path / "compartments"
        create_compartment("work", base_dir=root)
        app = CompartmentManagerApp(
            base_dir=root, running_dir=tmp_path / "running", profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        with (
            patch("bui.manager.media_ui.check_media_policy_status", return_value=_ready_status()),
            patch("bui.manager.media_ui.read_media_state", side_effect=MediaReadError("offline")) as read,
        ):
            async with app.run_test(size=(80, 24)) as pilot:
                await pilot.press("m")
                await pilot.pause()
                screen = app.screen
                assert "unknown" in str(screen.query_one("#media-hint", Static).render())
                assert not screen.query_one("#btn-media-setup").display
                assert all(b.disabled and str(b.label) == "?" for b in screen.query("#media-controls Button"))

                # Empty metadata (missing policy_version) stays unknown and disabled (#234).
                read.side_effect = None
                read.return_value = MediaState(policy_version=None)
                await pilot.press("r")
                await pilot.pause()
                assert "unknown" in str(screen.query_one("#media-hint", Static).render())
                assert all(b.disabled and str(b.label) == "?" for b in screen.query("#media-controls Button"))

                # Changed policy_version stays unknown and disabled (#234).
                read.return_value = MediaState(policy_version="999")
                await pilot.press("r")
                await pilot.pause()
                assert "unknown" in str(screen.query_one("#media-hint", Static).render())
                assert all(b.disabled and str(b.label) == "?" for b in screen.query("#media-controls Button"))

                # Valid version with all toggles off recovers cleanly.
                read.return_value = MediaState(policy_version=BUI_MEDIA_POLICY_VERSION)
                await pilot.press("r")
                await pilot.pause()
                for b in screen.query("#media-controls Button"):
                    assert not b.disabled and str(b.label) == "Off"

                # Also verify Inspector MediaTab #access-* renders "Unknown" on unreadable /
                # empty / outdated metadata and recovers once valid version returns (#415).
                from textual.widgets import TabbedContent

                await pilot.press("escape")
                await pilot.pause()
                read.side_effect = MediaReadError("offline")
                await pilot.press("i")
                await pilot.pause()
                app.screen.query_one("#inspector-tabs", TabbedContent).active = "tab-media"
                await pilot.pause()
                for dev in ("speaker", "camera", "mic"):
                    assert "Unknown" in str(app.screen.query_one(f"#access-{dev}", Static).render())

                read.side_effect = None
                read.return_value = MediaState(policy_version="999")
                await pilot.press("r")
                await pilot.pause()
                for dev in ("speaker", "camera", "mic"):
                    assert "Unknown" in str(app.screen.query_one(f"#access-{dev}", Static).render())

                read.return_value = MediaState(policy_version=BUI_MEDIA_POLICY_VERSION)
                await pilot.press("r")
                await pilot.pause()
                for dev in ("speaker", "camera", "mic"):
                    assert "Unknown" not in str(app.screen.query_one(f"#access-{dev}", Static).render())

    def test_single_snapshot_and_cli_unknown_on_inconsistent_metadata(self, tmp_path, capsys):
        """Regression (#234): single pw-metadata read supplies status+state; inconsistent version shows UNKNOWN."""
        from bui.cli import media as media_cli
        from bui.manager.media_ui import read_media_snapshot

        cfg = tmp_path / "cfg"
        data = tmp_path / "data"
        wp_conf = cfg / "wireplumber" / "wireplumber.conf.d" / "50-bui-media.conf"
        wp_lua = data / "wireplumber" / "scripts" / "client" / "bui-media-access.lua"
        wp_conf.parent.mkdir(parents=True)
        wp_lua.parent.mkdir(parents=True)
        wp_conf.write_text("# conf", encoding="utf-8")
        wp_lua.write_text("-- lua", encoding="utf-8")

        from bui.core.desktop.pipewire_media import BUI_MEDIA_VERSION_KEY

        meta_out = (
            f"Found 'bui-media' id=1\n"
            f"update: id:0 key:'{BUI_MEDIA_VERSION_KEY}' value:'{BUI_MEDIA_POLICY_VERSION}' type:'Spa:String'\n"
        )
        with (
            patch("bui.core.desktop.media_discovery.detect_pipewire_socket", return_value=tmp_path / "pw-0"),
            patch("bui.core.desktop.media_discovery.find_pw_container", return_value="/usr/bin/pw-container"),
            patch("bui.core.desktop.media_discovery.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch("bui.core.desktop.media_discovery.detect_wireplumber_version", return_value=(0, 5, 19)),
            patch("bui.core.desktop.media_discovery.check_wireplumber_access_scripts", return_value=True),
            patch("bui.core.desktop.media_discovery.get_wireplumber_policy_paths", return_value=(wp_conf, wp_lua)),
            patch(
                "subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, stdout=meta_out, stderr=""),
            ) as mock_run,
        ):
            snap = read_media_snapshot()
        assert snap.status.ready is True
        assert snap.state is not None and snap.error is None
        assert mock_run.call_count == 1

        # CLI `bui media status` reports UNKNOWN (not fake all-OFF) on empty/changed metadata.
        for bad_state in (MediaState(policy_version=None), MediaState(policy_version="other")):
            with (
                patch("bui.cli.media.check_media_policy_status", return_value=_ready_status()),
                patch("bui.cli.media.read_media_state", return_value=bad_state),
            ):
                media_cli.handle_media_command(["status"], base_dir=tmp_path)
            out = capsys.readouterr().out
            assert "UNKNOWN" in out
            assert "Global Master:" not in out

            with (
                patch("bui.cli.media.check_media_policy_status", return_value=_ready_status()),
                patch("bui.cli.media.read_media_state", return_value=bad_state),
            ):
                media_cli.handle_media_command(["status", "--json"], base_dir=tmp_path)
            payload = json.loads(capsys.readouterr().out)
            assert payload["state"] is None
            assert payload["read_error"]


class TestSiteAndReadmePipeWireDocs:
    """Verify README clearly states PipeWire-only media isolation (#209)."""

    def test_site_and_readme_document_pipewire_only_and_wireplumber(self):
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
        # Isolate BOTH session and system D-Bus so host Avahi/RAOP/hardware discovery
        # can never inject external outputs into the synthetic test inventory (#318 / A23).
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={rt / 'no-session-bus.sock'}")
        monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", f"unix:path={rt / 'no-system-bus.sock'}")

        pw_conf_dir = cfg / "pipewire" / "pipewire.conf.d"
        pw_conf_dir.mkdir(parents=True)
        (pw_conf_dir / "99-test-nodes.conf").write_text(
            """
context.properties = {
  module.raop = false
  module.portal = false
  module.x11.bell = false
  module.jackdbus-detect = false
}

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
# Adversarial access.rules attempting to override bui_pm via default_permissions (#309 / H-02)
access.rules = [
  {
    matches = [
      { application.name = "~.*" }
    ]
    actions = {
      update-props = {
        default_permissions = "all"
      }
    }
  }
]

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

            # 1. All OFF => strict allowlist: zero nodes, ZERO factories (client-node gated on enabled media, #309),
            #    no adapter/link-factory, no bui-media/sm-objects metadata, zero monitor ports, only own client,
            #    and adversarial access.rules default_permissions="all" MUST NOT override bui_pm (#309 / H-02).
            view = _client_view(sess_chrome.socket_path)
            assert view["nodes"] == []
            assert view["factories"] == []
            assert "adapter" not in view["factories"]
            assert "link-factory" not in view["factories"]
            assert "bui-media" not in view["metas"]
            assert "sm-objects" not in view["metas"]
            assert view["monitor_ports"] == []
            assert len(view["clients"]) == 1
            assert view["links"] == []

            # 1b. WirePlumber restart while pw-container is ALREADY connected must retroactively
            #     re-attach bui_pm and keep the client locked down (#309 / H-02).
            wp_proc.terminate()
            wp_proc.wait(timeout=3)
            wp_proc = subprocess.Popen(["wireplumber"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            deadline = time.monotonic() + 5.0
            status_re = check_media_policy_status(config_home=cfg, data_home=data)
            while not status_re.policy_active and time.monotonic() < deadline:
                time.sleep(0.1)
                status_re = check_media_policy_status(config_home=cfg, data_home=data)
            assert status_re.ready is True, status_re.reason
            time.sleep(0.2)
            view_after_restart = _client_view(sess_chrome.socket_path)
            assert view_after_restart["nodes"] == []
            assert view_after_restart["factories"] == []
            assert "bui-media" not in view_after_restart["metas"]

            # Helper to read PipeWire default.audio.sink / default.audio.source from host view
            def _default_meta(key: str) -> str:
                out = subprocess.run(
                    ["pw-metadata", "-n", "default", "0", key],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                ).stdout
                return out

            orig_default_sink = _default_meta("default.audio.sink")
            orig_default_source = _default_meta("default.audio.source")

            # Fake Audio/Sink & Audio/Source advertised via client-node from a muted bui client
            # must NOT hijack default.audio.sink / default.audio.source (#209).
            fake_sink_proc = subprocess.Popen(
                [
                    "pw-cat",
                    "--playback",
                    "--raw",
                    "--rate=48000",
                    "--channels=2",
                    "-P",
                    '{"media.class":"Audio/Sink","node.name":"evil-fake-sink","priority.session":99999}',
                    "/dev/zero",
                ],
                env={**os.environ, "PIPEWIRE_REMOTE": str(sess_chrome.socket_path)},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            fake_src_proc = subprocess.Popen(
                [
                    "pw-cat",
                    "--record",
                    "--raw",
                    "--rate=48000",
                    "--channels=2",
                    "-P",
                    '{"media.class":"Audio/Source","node.name":"evil-fake-source","priority.session":99999}',
                    "/dev/null",
                ],
                env={**os.environ, "PIPEWIRE_REMOTE": str(sess_chrome.socket_path)},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                time.sleep(0.4)
                assert "evil-fake-sink" not in _default_meta("default.audio.sink")
                assert "evil-fake-source" not in _default_meta("default.audio.source")
                assert "evil-fake-sink" not in orig_default_sink
                assert "evil-fake-source" not in orig_default_source
                assert [o for o in _pw_dump() if o.get("type") == "PipeWire:Interface:Link"] == []
            finally:
                for fp in (fake_sink_proc, fake_src_proc):
                    if fp.poll() is None:
                        fp.terminate()
                        try:
                            fp.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            fp.kill()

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

            # 3. Global Speaker ON => chrome sees speaker sinks + duplex and client-node factory; ephemeral client sees nothing
            set_media_permission("global", "speaker", True)
            time.sleep(0.15)
            view_spk = _client_view(sess_chrome.socket_path)
            assert view_spk["nodes"] == ["test-duplex", "test-speaker", "test-virtual-sink"]
            assert view_spk["factories"] == ["client-node"]
            assert view_spk["monitor_ports"] == []
            assert _client_view(sess_eph.socket_path)["nodes"] == []
            assert _client_view(sess_eph.socket_path)["factories"] == []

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

            # 6. Mic ON => sees mic + duplex only, real mic capture links and severs live on Mic OFF;
            #    spoofed pw-audio-namespace --target-object <speaker_serial> MUST NOT spawn audio-group
            #    loopback or eavesdrop on test-speaker monitor ports (#309 / H-01);
            #    Camera ON => sees camera + virtual camera only
            set_media_permission("global", "mic", True)
            set_media_permission("chrome", "mic", True)
            time.sleep(0.15)
            assert _client_view(sess_chrome.socket_path)["nodes"] == ["test-duplex", "test-mic"]

            host_objs = _pw_dump()
            spk_serial = next(
                o.get("info", {}).get("props", {}).get("object.serial")
                for o in host_objs
                if o.get("type") == "PipeWire:Interface:Node"
                and o.get("info", {}).get("props", {}).get("node.name") == "test-speaker"
            )
            assert spk_serial is not None
            spoof_ns = tmp_path / "pw-audio-namespace"
            spoof_ns.write_text(
                "#!/bin/sh\n"
                'exec pw-cat --record --raw --rate=48000 --channels=2 /dev/null\n',
                encoding="utf-8",
            )
            spoof_ns.chmod(0o755)
            spoof_proc = subprocess.Popen(
                [str(spoof_ns), "--target-object", str(spk_serial)],
                env=mon_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                time.sleep(0.5)
                dump_ag = _pw_dump()
                ag_nodes = [
                    o for o in dump_ag
                    if o.get("type") == "PipeWire:Interface:Node"
                    and o.get("info", {}).get("props", {}).get("session.audio-group")
                ]
                assert ag_nodes == [], f"WirePlumber spawned audio-group loopback for bui client: {ag_nodes}"
                # Ensure no link connects test-speaker to any node
                spk_id = next(
                    o["id"] for o in dump_ag
                    if o.get("type") == "PipeWire:Interface:Node"
                    and o.get("info", {}).get("props", {}).get("node.name") == "test-speaker"
                )
                spk_links = [
                    o for o in dump_ag
                    if o.get("type") == "PipeWire:Interface:Link"
                    and o.get("info", {}).get("output-node-id") == spk_id
                ]
                assert spk_links == [], f"Audio-group spoof linked to test-speaker monitor: {spk_links}"
            finally:
                if spoof_proc.poll() is None:
                    spoof_proc.terminate()
                    try:
                        spoof_proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        spoof_proc.kill()

            mic_proc = subprocess.Popen(
                ["pw-cat", "--record", "--raw", "--rate=48000", "--channels=2", "/dev/null"],
                env=mon_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                mic_linked = False
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    if any(o.get("type") == "PipeWire:Interface:Link" for o in _pw_dump()):
                        mic_linked = True
                        break
                    time.sleep(0.1)
                assert mic_linked, "Mic capture stream failed to link while Mic ON (client-node only)"

                set_media_permission("global", "mic", False)
                mic_severed = False
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    if not any(o.get("type") == "PipeWire:Interface:Link" for o in _pw_dump()):
                        mic_severed = True
                        break
                    time.sleep(0.1)
                assert mic_severed, "Active mic link was NOT severed when Mic toggled OFF"
            finally:
                if mic_proc.poll() is None:
                    mic_proc.terminate()
                    try:
                        mic_proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        mic_proc.kill()

            set_media_permission("global", "camera", True)
            set_media_permission("chrome", "camera", True)
            time.sleep(0.15)
            assert _client_view(sess_chrome.socket_path)["nodes"] == ["test-camera", "test-virtual-camera"]

            # 7. Revoking grants via clear_compartment_media_permissions resets chrome to muted
            #    so a same-session recreate with a fresh media_id starts default-OFF.
            from bui.core.desktop.pipewire_media import clear_compartment_media_permissions

            clear_compartment_media_permissions("chrome")
            time.sleep(0.15)
            assert _client_view(sess_chrome.socket_path)["nodes"] == []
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

    def test_live_per_class_matrix_upgrade_rollback_and_dynamic_discovery(
        self, tmp_path, monkeypatch
    ):
        """Verify A07 per-class grant/revocation + running-client upgrade/rollback and A23 dynamic discovery."""
        rt = tmp_path / "rt"
        cfg = tmp_path / "cfg"
        data = tmp_path / "data"
        state = tmp_path / "state"
        for d in (rt, cfg, data, state):
            d.mkdir(mode=0o700)

        conf_path, script_path, _ = install_wireplumber_policy(
            config_home=cfg, data_home=data, restart_service=False
        )

        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg))
        monkeypatch.setenv("XDG_DATA_HOME", str(data))
        monkeypatch.setenv("XDG_STATE_HOME", str(state))
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={rt / 'no-session-bus.sock'}")
        monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", f"unix:path={rt / 'no-system-bus.sock'}")

        pw_conf_dir = cfg / "pipewire" / "pipewire.conf.d"
        pw_conf_dir.mkdir(parents=True)
        (pw_conf_dir / "99-test-nodes.conf").write_text(
            """
context.properties = {
  module.raop = false
  module.portal = false
  module.x11.bell = false
  module.jackdbus-detect = false
}

context.objects = [
  { factory = adapter
    args = {
      factory.name     = support.null-audio-sink
      node.name        = "synth-speaker"
      media.class      = Audio/Sink
      audio.position   = [ FL FR ]
    }
  }
  { factory = adapter
    args = {
      factory.name     = support.null-audio-sink
      node.name        = "synth-mic"
      media.class      = Audio/Source/Virtual
      audio.position   = [ FL FR ]
    }
  }
  { factory = adapter
    args = {
      factory.name     = support.null-audio-sink
      node.name        = "synth-camera"
      media.class      = Video/Source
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

        def _client_visible_classes(sock: Path) -> list[str]:
            res = subprocess.run(
                ["pw-dump", "-r", str(sock)],
                capture_output=True,
                text=True,
                timeout=5,
                check=True,
            )
            objs = json.loads(res.stdout)
            return sorted(
                o.get("info", {}).get("props", {}).get("media.class", "")
                for o in objs
                if o.get("type") == "PipeWire:Interface:Node"
            )

        def _wait_wp_ready() -> None:
            deadline = time.monotonic() + 5.0
            st = check_media_policy_status(config_home=cfg, data_home=data)
            while not st.policy_active and time.monotonic() < deadline:
                time.sleep(0.1)
                st = check_media_policy_status(config_home=cfg, data_home=data)
            assert st.ready is True, st.reason

        pw_proc = subprocess.Popen(["pipewire"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        wp_proc = None
        sess = None
        try:
            deadline = time.monotonic() + 5.0
            while not (rt / "pipewire-0").exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert (rt / "pipewire-0").exists()

            wp_proc = subprocess.Popen(["wireplumber"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            _wait_wp_ready()

            sess = PipeWireMediaSession.start(app_id="matrix-comp", instance_id="m1")

            # 1. Per-class A07 contract: default OFF, global-only OFF, comp-only OFF,
            #    both ON -> granted, revoke comp -> OFF, re-enable -> ON, revoke global -> OFF.
            class_matrix = (
                ("speaker", ["Audio/Sink"]),
                ("mic", ["Audio/Source/Virtual"]),
                ("camera", ["Video/Source"]),
            )
            for media_cls, expected_classes in class_matrix:
                assert _client_visible_classes(sess.socket_path) == [], f"{media_cls}: expected default denial"

                set_media_permission("global", media_cls, True)
                time.sleep(0.15)
                assert _client_visible_classes(sess.socket_path) == [], f"{media_cls}: global-only must stay denied"

                set_media_permission("global", media_cls, False)
                set_media_permission("matrix-comp", media_cls, True)
                time.sleep(0.15)
                assert _client_visible_classes(sess.socket_path) == [], f"{media_cls}: compartment-only must stay denied"

                set_media_permission("global", media_cls, True)
                time.sleep(0.15)
                assert _client_visible_classes(sess.socket_path) == expected_classes, f"{media_cls}: dual-switch grant failed"

                set_media_permission("matrix-comp", media_cls, False)
                time.sleep(0.15)
                assert _client_visible_classes(sess.socket_path) == [], f"{media_cls}: compartment revoke failed"

                set_media_permission("matrix-comp", media_cls, True)
                time.sleep(0.15)
                assert _client_visible_classes(sess.socket_path) == expected_classes, f"{media_cls}: re-grant failed"

                set_media_permission("global", media_cls, False)
                time.sleep(0.15)
                assert _client_visible_classes(sess.socket_path) == [], f"{media_cls}: global revoke failed"

                set_media_permission("matrix-comp", media_cls, False)
                time.sleep(0.1)

            # 2. Running-client enforcement through policy upgrade and rollback restart (#309 / A07)
            set_media_permission("global", "speaker", True)
            set_media_permission("matrix-comp", "speaker", True)
            time.sleep(0.15)
            assert _client_visible_classes(sess.socket_path) == ["Audio/Sink"]

            orig_conf = conf_path.read_text(encoding="utf-8")
            orig_script = script_path.read_text(encoding="utf-8")

            # Upgrade in-place + restart WirePlumber while client remains connected
            install_wireplumber_policy(config_home=cfg, data_home=data, restart_service=False)
            wp_proc.terminate()
            wp_proc.wait(timeout=3)
            wp_proc = subprocess.Popen(["wireplumber"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            _wait_wp_ready()
            time.sleep(0.2)
            assert _client_visible_classes(sess.socket_path) == [], "Upgrade restart must fail closed to default-OFF"

            set_media_permission("global", "speaker", True)
            set_media_permission("matrix-comp", "speaker", True)
            time.sleep(0.15)
            assert _client_visible_classes(sess.socket_path) == ["Audio/Sink"]

            # Rollback policy pair + restart WirePlumber while client remains connected
            conf_path.write_text(orig_conf, encoding="utf-8")
            script_path.write_text(orig_script, encoding="utf-8")
            wp_proc.terminate()
            wp_proc.wait(timeout=3)
            wp_proc = subprocess.Popen(["wireplumber"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            _wait_wp_ready()
            time.sleep(0.2)
            assert _client_visible_classes(sess.socket_path) == [], "Rollback restart must fail closed to default-OFF"

            # 3. Dynamic node discovery by media class: hidden before grant, visible after grant, hidden after revoke (#318 / A23)
            import shutil as _shutil

            pw_cli = _shutil.which("pw-cli")
            assert pw_cli is not None
            dynamic_nodes = (
                ("speaker", "dyn-speaker", "Audio/Sink", ["Audio/Sink", "Audio/Sink"]),
                ("mic", "dyn-mic", "Audio/Source/Virtual", ["Audio/Source/Virtual", "Audio/Source/Virtual"]),
                ("camera", "dyn-camera", "Video/Source", ["Video/Source", "Video/Source"]),
            )
            for media_cls, node_name, pw_class, expected_after in dynamic_nodes:
                res_cn = subprocess.run(
                    [
                        pw_cli,
                        "create-node",
                        "adapter",
                        f'{{ factory.name=support.null-audio-sink node.name="{node_name}" media.class={pw_class} object.linger=true }}',
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                assert res_cn.returncode == 0, f"pw-cli create-node failed for {media_cls}: {res_cn.stderr}"
                time.sleep(0.2)
                assert _client_visible_classes(sess.socket_path) == [], (
                    f"{media_cls}: dynamically discovered node must stay hidden before grant"
                )
                set_media_permission("global", media_cls, True)
                set_media_permission("matrix-comp", media_cls, True)
                time.sleep(0.2)
                assert _client_visible_classes(sess.socket_path) == expected_after, (
                    f"{media_cls}: dynamically discovered node must be visible after grant"
                )
                set_media_permission("global", media_cls, False)
                set_media_permission("matrix-comp", media_cls, False)
                time.sleep(0.2)
                assert _client_visible_classes(sess.socket_path) == [], (
                    f"{media_cls}: dynamically discovered node must be hidden after revoke"
                )
        finally:
            if wp_proc is not None and wp_proc.poll() is None:
                wp_proc.terminate()
                try:
                    wp_proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    wp_proc.kill()
            if sess is not None:
                sess.stop()
            if pw_proc.poll() is None:
                pw_proc.terminate()
                try:
                    pw_proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pw_proc.kill()

    def test_live_static_access_rules_fallback_denies_bui_client_when_lua_disabled_363(
        self, tmp_path, monkeypatch
    ):
        """Live (#363 / F-10): When bui-media-access.lua is disabled/unloaded, 50-bui-media.conf's
        static access.rules STILL assigns Perm.NONE ('-') to pipewire.sec.engine='bui' clients,
        and mediated access works normally when healthy (including under WirePlumber 'policy' profile)."""
        rt = tmp_path / "rt363"
        cfg = tmp_path / "cfg363"
        data = tmp_path / "data363"
        state = tmp_path / "state363"
        for d in (rt, cfg, data, state):
            d.mkdir(mode=0o700)

        install_wireplumber_policy(config_home=cfg, data_home=data, restart_service=False)

        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg))
        monkeypatch.setenv("XDG_DATA_HOME", str(data))
        monkeypatch.setenv("XDG_STATE_HOME", str(state))
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={rt / 'no-session-bus.sock'}")
        monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", f"unix:path={rt / 'no-system-bus.sock'}")

        pw_conf_dir = cfg / "pipewire" / "pipewire.conf.d"
        pw_conf_dir.mkdir(parents=True)
        (pw_conf_dir / "99-nodes.conf").write_text(
            """
context.properties = {
  module.raop = false
  module.portal = false
  module.x11.bell = false
  module.jackdbus-detect = false
}
context.objects = [
  { factory = adapter
    args = {
      factory.name = support.null-audio-sink
      node.name = "fallback-speaker"
      media.class = Audio/Sink
      audio.position = [ FL FR ]
    }
  }
]
""",
            encoding="utf-8",
        )

        wp_conf_dir = cfg / "wireplumber" / "wireplumber.conf.d"
        disable_conf = wp_conf_dir / "99-disable-bui-lua.conf"
        disable_conf.write_text(
            """
wireplumber.profiles = {
  main = {
    script.bui.media-access = disabled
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
  policy = {
    support.dbus = disabled
    support.portal-permissionstore = disabled
    support.logind = disabled
    support.reserve-device = disabled
  }
}
""",
            encoding="utf-8",
        )

        pw_proc = subprocess.Popen(["pipewire"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        wp_proc = None
        sess = None
        try:
            deadline = time.monotonic() + 5.0
            while not (rt / "pipewire-0").exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert (rt / "pipewire-0").exists()

            # 1. Start WirePlumber with bui-media-access.lua DISABLED (static access.rules only)
            wp_proc = subprocess.Popen(["wireplumber"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            time.sleep(0.6)
            assert wp_proc.poll() is None

            # Policy metadata is inactive (Lua disabled), yet bui client MUST still get Perm.NONE!
            st_disabled = check_media_policy_status(config_home=cfg, data_home=data)
            assert st_disabled.policy_active is False

            sess = PipeWireMediaSession.start(app_id="fallback-comp", instance_id="f363")

            # Verify via host pw-dump that static access.rules applied bui-restricted + Perm.NONE ("-")
            # (with default_permissions="-", even Core id=0 is denied so client pw-dump either times out
            # with zero output, errors, or enumerates zero nodes/factories/ports/metadata).
            try:
                res_dump = subprocess.run(
                    ["pw-dump", "-r", str(sess.socket_path)],
                    capture_output=True,
                    text=True,
                    timeout=1.5,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                # Timed out because Perm.NONE ("-") denies even PipeWire Core sync — verify zero leaked objects
                partial = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
                assert "fallback-speaker" not in partial
                assert "client-node" not in partial
            else:
                if res_dump.returncode == 0 and res_dump.stdout.strip():
                    objs = json.loads(res_dump.stdout)
                    assert [o for o in objs if o.get("type") == "PipeWire:Interface:Node"] == []
                    assert [o for o in objs if o.get("type") == "PipeWire:Interface:Factory"] == []
                    assert [o for o in objs if o.get("type") == "PipeWire:Interface:Port"] == []
                    assert [o for o in objs if o.get("type") == "PipeWire:Interface:Metadata"] == []

            # Also verify a live client connecting through the restricted socket receives access=bui-restricted
            # and zero permissions in host pw-dump
            probe_cli = subprocess.Popen(
                ["pw-cli", "-r", str(sess.socket_path)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                time.sleep(0.25)
                host_objs = json.loads(
                    subprocess.run(["pw-dump"], capture_output=True, text=True, timeout=5, check=True).stdout
                )
                bui_clients = [
                    o
                    for o in host_objs
                    if o.get("type") == "PipeWire:Interface:Client"
                    and o.get("info", {}).get("props", {}).get("pipewire.sec.app-id") == "fallback-comp"
                ]
                assert bui_clients, "Expected fallback-comp client in host pw-dump"
                assert all(
                    c.get("info", {}).get("props", {}).get("pipewire.access.effective") == "bui-restricted"
                    for c in bui_clients
                )
            finally:
                if probe_cli.poll() is None:
                    probe_cli.terminate()
                    try:
                        probe_cli.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        probe_cli.kill()

            # 2. Switch to healthy WirePlumber `policy` profile (script.bui.media-access = required)
            wp_proc.terminate()
            wp_proc.wait(timeout=3)
            wp_proc = subprocess.Popen(
                ["wireplumber", "-p", "policy"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            deadline = time.monotonic() + 5.0
            st_ok = check_media_policy_status(config_home=cfg, data_home=data)
            while not st_ok.policy_active and time.monotonic() < deadline:
                time.sleep(0.1)
                st_ok = check_media_policy_status(config_home=cfg, data_home=data)
            assert st_ok.ready is True, st_ok.reason

            set_media_permission("global", "speaker", True)
            set_media_permission("fallback-comp", "speaker", True)
            time.sleep(0.25)
            objs_ok = json.loads(
                subprocess.run(
                    ["pw-dump", "-r", str(sess.socket_path)],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=True,
                ).stdout
            )
            node_names = [
                o.get("info", {}).get("props", {}).get("node.name")
                for o in objs_ok
                if o.get("type") == "PipeWire:Interface:Node"
            ]
            assert "fallback-speaker" in node_names
        finally:
            if sess is not None:
                sess.stop()
            if wp_proc is not None and wp_proc.poll() is None:
                wp_proc.terminate()
                try:
                    wp_proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    wp_proc.kill()
            if pw_proc.poll() is None:
                pw_proc.terminate()
                try:
                    pw_proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pw_proc.kill()

    def test_live_synchronized_hooks_block_pipelined_disallowed_nodes_and_monitor_links_361(
        self, tmp_path, monkeypatch
    ):
        """Live (#361 / F-09): Synchronized SimpleEventHooks immediately destroy pipelined
        disallowed nodes before SessionItem creation and block monitor-capture links,
        verified with an allowed positive control, clean client diagnostics, WirePlumber
        destruction logs, and continuous pw-dump --monitor event observation."""
        import shutil as _shutil

        if _shutil.which("pw-cat") is None or _shutil.which("pw-dump") is None:
            pytest.skip("pw-cat or pw-dump unavailable")

        rt = tmp_path / "rt361"
        cfg = tmp_path / "cfg361"
        data = tmp_path / "data361"
        state = tmp_path / "state361"
        for d in (rt, cfg, data, state):
            d.mkdir(mode=0o700)

        install_wireplumber_policy(config_home=cfg, data_home=data, restart_service=False)

        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg))
        monkeypatch.setenv("XDG_DATA_HOME", str(data))
        monkeypatch.setenv("XDG_STATE_HOME", str(state))
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={rt / 'no-session-bus.sock'}")
        monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", f"unix:path={rt / 'no-system-bus.sock'}")

        pw_conf_dir = cfg / "pipewire" / "pipewire.conf.d"
        pw_conf_dir.mkdir(parents=True)
        (pw_conf_dir / "99-nodes.conf").write_text(
            """
context.properties = {
  module.raop = false
  module.portal = false
  module.x11.bell = false
  module.jackdbus-detect = false
}
context.objects = [
  { factory = adapter
    args = {
      factory.name = support.null-audio-sink
      node.name = "host-speaker-361"
      media.class = Audio/Sink
      audio.position = [ FL FR ]
      monitor.channel-volumes = true
    }
  }
  { factory = adapter
    args = {
      factory.name = support.null-audio-sink
      node.name = "host-mic-361"
      media.class = Audio/Source/Virtual
      audio.position = [ FL FR ]
    }
  }
]
""",
            encoding="utf-8",
        )
        wp_conf_dir = cfg / "wireplumber" / "wireplumber.conf.d"
        (wp_conf_dir / "99-min.conf").write_text(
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

        wp_log_path = tmp_path / "wp361.log"
        events_log_path = tmp_path / "events361.log"
        pw_proc = subprocess.Popen(["pipewire"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wp_proc = None
        wp_log_f = None
        ev_proc = None
        ev_log_f = None
        sess = None
        procs: list[subprocess.Popen] = []
        try:
            deadline = time.monotonic() + 5.0
            while not (rt / "pipewire-0").exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert (rt / "pipewire-0").exists()

            wp_log_f = wp_log_path.open("w", encoding="utf-8")
            wp_env = {**os.environ, "WIREPLUMBER_DEBUG": "W"}
            wp_proc = subprocess.Popen(["wireplumber"], env=wp_env, stdout=wp_log_f, stderr=wp_log_f)
            deadline = time.monotonic() + 5.0
            st = check_media_policy_status(config_home=cfg, data_home=data)
            while not st.policy_active and time.monotonic() < deadline:
                time.sleep(0.1)
                st = check_media_policy_status(config_home=cfg, data_home=data)
            assert st.ready is True, st.reason

            sess = PipeWireMediaSession.start(app_id="race-comp", instance_id="r361")
            set_media_permission("global", "speaker", True)
            set_media_permission("race-comp", "speaker", True)
            set_media_permission("global", "mic", True)
            set_media_permission("race-comp", "mic", True)
            time.sleep(0.2)

            # Observe live PipeWire node & link events throughout the entire sequence
            ev_log_f = events_log_path.open("w", encoding="utf-8")
            ev_proc = subprocess.Popen(["pw-dump", "--monitor"], stdout=ev_log_f, stderr=subprocess.DEVNULL)
            time.sleep(0.15)

            client_env = {**os.environ, "PIPEWIRE_REMOTE": str(sess.socket_path)}

            # 1. Allowed positive control: normal Stream/Output/Audio MUST create a node & link cleanly
            good_proc = subprocess.Popen(
                [
                    "pw-cat",
                    "--playback",
                    "--raw",
                    "--rate=48000",
                    "--channels=2",
                    "-P",
                    '{"node.name":"good-playback-361","media.class":"Stream/Output/Audio"}',
                    "/dev/zero",
                ],
                env=client_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            procs.append(good_proc)

            def _host_dump() -> list[dict]:
                return json.loads(
                    subprocess.run(["pw-dump"], capture_output=True, text=True, timeout=5, check=True).stdout
                )

            good_linked = False
            good_node_id: int | None = None
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                objs = _host_dump()
                for o in objs:
                    if (
                        o.get("type") == "PipeWire:Interface:Node"
                        and o.get("info", {}).get("props", {}).get("node.name") == "good-playback-361"
                    ):
                        good_node_id = o.get("id")
                if good_node_id is not None and any(
                    o.get("type") == "PipeWire:Interface:Link"
                    and o.get("info", {}).get("output-node-id") == good_node_id
                    for o in objs
                ):
                    good_linked = True
                    break
                time.sleep(0.1)
            assert good_linked, "Allowed positive control playback stream did not link"
            assert good_proc.poll() is None, "Positive control pw-cat exited unexpectedly"

            # 1b. Allowed capture positive control: normal mic capture links cleanly to host-mic-361
            good_cap = subprocess.Popen(
                [
                    "pw-cat",
                    "--record",
                    "--raw",
                    "--rate=48000",
                    "--channels=2",
                    "-P",
                    '{"node.name":"good-capture-361","media.class":"Stream/Input/Audio"}',
                    "/dev/null",
                ],
                env=client_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            procs.append(good_cap)

            good_cap_linked = False
            good_cap_id: int | None = None
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                objs = _host_dump()
                for o in objs:
                    if (
                        o.get("type") == "PipeWire:Interface:Node"
                        and o.get("info", {}).get("props", {}).get("node.name") == "good-capture-361"
                    ):
                        good_cap_id = o.get("id")
                if good_cap_id is not None and any(
                    o.get("type") == "PipeWire:Interface:Link"
                    and o.get("info", {}).get("input-node-id") == good_cap_id
                    for o in objs
                ):
                    good_cap_linked = True
                    break
                time.sleep(0.1)
            assert good_cap_linked, "Allowed positive control capture stream did not link to host-mic-361"
            assert good_cap.poll() is None, "Positive control capture pw-cat exited unexpectedly"

            spk_serial = next(
                (o.get("info") or {}).get("props", {}).get("object.serial")
                for o in _host_dump()
                if o.get("type") == "PipeWire:Interface:Node"
                and (o.get("info") or {}).get("props", {}).get("node.name") == "host-speaker-361"
            )
            assert spk_serial is not None

            # 2. Launch each disallowed client-node stream via valid pw-cat and confirm
            #    WirePlumber's synchronized hook destroys each one before any SessionItem/link forms.
            disallowed_specs = [
                ("evil-sink-1", {"node.name": "evil-sink-1", "media.class": "Audio/Sink"}, "class=Audio/Sink"),
                (
                    "evil-group-3",
                    {
                        "node.name": "evil-group-3",
                        "media.class": "Stream/Output/Audio",
                        "session.audio-group": "hijack",
                    },
                    "prop=session.audio-group",
                ),
                ("evil-source-4", {"node.name": "evil-source-4", "media.class": "Audio/Source"}, "class=Audio/Source"),
            ]
            for label, props, needle in disallowed_specs:
                p = subprocess.Popen(
                    [
                        "pw-cat",
                        "--playback",
                        "--raw",
                        "--rate=48000",
                        "--channels=2",
                        "-P",
                        json.dumps(props),
                        "/dev/zero",
                    ],
                    env=client_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                procs.append(p)
                deadline = time.monotonic() + 4.0
                wp_text = ""
                while time.monotonic() < deadline:
                    wp_log_f.flush()
                    wp_text = wp_log_path.read_text(encoding="utf-8", errors="replace")
                    if needle in wp_text:
                        break
                    time.sleep(0.05)
                if p.poll() is None:
                    p.terminate()
                _out, err = p.communicate(timeout=2)
                assert "wrong resource type" not in err.lower(), f"{label} stderr: {err}"
                assert "broken pipe" not in err.lower(), f"{label} stderr: {err}"
                assert "Destroying disallowed node created by bui client" in wp_text, wp_text
                assert needle in wp_text, f"{label} ({needle}) not destroyed by hook; log:\n{wp_text}"

            # 3. Attempt sink-monitor capture targeting host-speaker-361 -> explicitly denied target
            mon_proc = subprocess.Popen(
                [
                    "pw-cat",
                    "--record",
                    "--raw",
                    "--rate=48000",
                    "--channels=2",
                    "-P",
                    json.dumps(
                        {
                            "node.name": "evil-mon-361",
                            "stream.capture.sink": True,
                            "target.object": str(spk_serial),
                        }
                    ),
                    "/dev/null",
                ],
                env=client_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            procs.append(mon_proc)
            if mon_proc.poll() is None:
                try:
                    mon_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    mon_proc.terminate()
            _mout, merr = mon_proc.communicate(timeout=2)
            assert "wrong resource type" not in merr.lower(), f"monitor stderr: {merr}"
            assert "broken pipe" not in merr.lower(), f"monitor stderr: {merr}"
            assert "no target node available" in merr.lower(), (
                f"Expected WirePlumber linking hook to refuse monitor-capture target; got: {merr!r}"
            )

            # Snapshot host PipeWire state: disallowed nodes absent, both positive controls still linked,
            # and NO link was created for any disallowed or monitor node!
            host_objs = _host_dump()
            host_node_names = {
                o.get("info", {}).get("props", {}).get("node.name", "")
                for o in host_objs
                if o.get("type") == "PipeWire:Interface:Node"
            }
            assert "good-playback-361" in host_node_names
            assert "good-capture-361" in host_node_names
            for evil_name in ("evil-sink-1", "evil-group-3", "evil-source-4"):
                assert evil_name not in host_node_names, f"Disallowed node survived: {evil_name}"

            host_links = [o for o in host_objs if o.get("type") == "PipeWire:Interface:Link"]
            assert host_links and all(
                (l.get("info", {}).get("output-node-id") == good_node_id)
                or (l.get("info", {}).get("input-node-id") == good_cap_id)
                for l in host_links
            ), f"Unexpected non-control link survived: {host_links}"

            # Inspect continuous pw-dump --monitor event log: positive control link occurred,
            # and zero links ever involved any disallowed or monitor-capture node ID
            ev_proc.terminate()
            try:
                ev_proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                ev_proc.kill()
            ev_log_f.flush()
            ev_raw = events_log_path.read_text(encoding="utf-8", errors="replace")
            dec = json.JSONDecoder()
            idx = 0
            evil_node_ids: set[int] = set()
            seen_links: list[dict] = []
            while idx < len(ev_raw):
                while idx < len(ev_raw) and ev_raw[idx].isspace():
                    idx += 1
                if idx >= len(ev_raw):
                    break
                try:
                    batch, end = dec.raw_decode(ev_raw, idx)
                except json.JSONDecodeError:
                    break
                idx = end
                if not isinstance(batch, list):
                    continue
                for obj in batch:
                    if not isinstance(obj, dict):
                        continue
                    otype = obj.get("type")
                    props = (obj.get("info") or {}).get("props") or {}
                    if otype == "PipeWire:Interface:Node":
                        nname = props.get("node.name", "")
                        if nname in ("evil-sink-1", "evil-group-3", "evil-source-4", "evil-mon-361"):
                            if isinstance(obj.get("id"), int):
                                evil_node_ids.add(obj["id"])
                    elif otype == "PipeWire:Interface:Link":
                        seen_links.append(obj)

            assert evil_node_ids, "Monitor stream did not observe any disallowed/monitor node IDs"
            assert any(
                (l.get("info") or {}).get("output-node-id") == good_node_id for l in seen_links
            ), "Monitor stream did not observe positive-control playback link event"
            assert any(
                (l.get("info") or {}).get("input-node-id") == good_cap_id for l in seen_links
            ), "Monitor stream did not observe positive-control capture link event"
            for link in seen_links:
                linfo = link.get("info") or {}
                assert (
                    linfo.get("output-node-id") == good_node_id
                    or linfo.get("input-node-id") == good_cap_id
                ), f"Unexpected transient non-control link observed: {link}"
                assert linfo.get("output-node-id") not in evil_node_ids, f"Transient evil link observed: {link}"
                assert linfo.get("input-node-id") not in evil_node_ids, f"Transient evil link observed: {link}"
        finally:
            for p in procs:
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        p.kill()
            if ev_proc is not None and ev_proc.poll() is None:
                ev_proc.terminate()
                try:
                    ev_proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    ev_proc.kill()
            if ev_log_f is not None:
                ev_log_f.close()
            if sess is not None:
                sess.stop()
            if wp_proc is not None and wp_proc.poll() is None:
                wp_proc.terminate()
                try:
                    wp_proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    wp_proc.kill()
            if wp_log_f is not None:
                wp_log_f.close()
            if pw_proc.poll() is None:
                pw_proc.terminate()
                try:
                    pw_proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pw_proc.kill()

    def test_live_exclusive_node_props_denied_and_muted_metadata_hidden_379(
        self, tmp_path, monkeypatch
    ):
        """Live (#379): Verify muted clients cannot see default/settings metadata (vs granted positive
        control), and WirePlumber destroys bui nodes requesting node.exclusive or other disallowed props."""
        import shutil as _shutil

        if _shutil.which("pw-cat") is None or _shutil.which("pw-dump") is None:
            pytest.skip("pw-cat or pw-dump unavailable")

        rt = tmp_path / "rt379"
        cfg = tmp_path / "cfg379"
        data = tmp_path / "data379"
        state = tmp_path / "state379"
        for d in (rt, cfg, data, state):
            d.mkdir(mode=0o700)

        install_wireplumber_policy(config_home=cfg, data_home=data, restart_service=False)

        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg))
        monkeypatch.setenv("XDG_DATA_HOME", str(data))
        monkeypatch.setenv("XDG_STATE_HOME", str(state))
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={rt / 'no-session-bus.sock'}")
        monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", f"unix:path={rt / 'no-system-bus.sock'}")

        pw_conf_dir = cfg / "pipewire" / "pipewire.conf.d"
        pw_conf_dir.mkdir(parents=True)
        (pw_conf_dir / "99-nodes.conf").write_text(
            """
context.properties = {
  module.raop = false
  module.portal = false
  module.x11.bell = false
  module.jackdbus-detect = false
}
context.objects = [
  { factory = adapter
    args = {
      factory.name = support.null-audio-sink
      node.name = "host-speaker-379"
      media.class = Audio/Sink
      audio.position = [ FL FR ]
    }
  }
]
""",
            encoding="utf-8",
        )
        wp_conf_dir = cfg / "wireplumber" / "wireplumber.conf.d"
        (wp_conf_dir / "99-min.conf").write_text(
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

        wp_log_path = tmp_path / "wp379.log"
        pw_proc = subprocess.Popen(["pipewire"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wp_proc = None
        wp_log_f = None
        sess = None
        procs: list[subprocess.Popen] = []
        try:
            deadline = time.monotonic() + 5.0
            while not (rt / "pipewire-0").exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert (rt / "pipewire-0").exists()

            wp_log_f = wp_log_path.open("w", encoding="utf-8")
            wp_env = {**os.environ, "WIREPLUMBER_DEBUG": "W"}
            wp_proc = subprocess.Popen(["wireplumber"], env=wp_env, stdout=wp_log_f, stderr=wp_log_f)
            deadline = time.monotonic() + 5.0
            st = check_media_policy_status(config_home=cfg, data_home=data)
            while not st.policy_active and time.monotonic() < deadline:
                time.sleep(0.1)
                st = check_media_policy_status(config_home=cfg, data_home=data)
            assert st.ready is True, st.reason

            sess = PipeWireMediaSession.start(app_id="prop-comp", instance_id="p379")

            def _client_metadatas() -> set[str]:
                objs = json.loads(
                    subprocess.run(
                        ["pw-dump", "-r", str(sess.socket_path)],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=True,
                    ).stdout
                )
                return {
                    (o.get("props") or {}).get("metadata.name", "")
                    for o in objs
                    if o.get("type") == "PipeWire:Interface:Metadata"
                }

            # 1. Muted client: default & settings metadata MUST be completely hidden (Perm.NONE)
            time.sleep(0.2)
            muted_metas = _client_metadatas()
            assert "default" not in muted_metas, f"Muted client saw default metadata: {muted_metas}"
            assert "settings" not in muted_metas, f"Muted client saw settings metadata: {muted_metas}"
            assert "bui-media" not in muted_metas

            # 2. Granted positive control: enabling speaker exposes default/settings read-only (still hides bui-media)
            set_media_permission("global", "speaker", True)
            set_media_permission("prop-comp", "speaker", True)
            granted_metas: set[str] = set()
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                granted_metas = _client_metadatas()
                if "default" in granted_metas and "settings" in granted_metas:
                    break
                time.sleep(0.1)
            assert "default" in granted_metas and "settings" in granted_metas, (
                f"Granted client did not see default/settings metadata: {granted_metas}"
            )
            assert "bui-media" not in granted_metas

            # 3. Positive control playback stream succeeds & links cleanly
            client_env = {**os.environ, "PIPEWIRE_REMOTE": str(sess.socket_path)}
            good_proc = subprocess.Popen(
                [
                    "pw-cat",
                    "--playback",
                    "--raw",
                    "--rate=48000",
                    "--channels=2",
                    "-P",
                    '{"node.name":"good-stream-379","media.class":"Stream/Output/Audio"}',
                    "/dev/zero",
                ],
                env=client_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            procs.append(good_proc)

            def _host_dump() -> list[dict]:
                return json.loads(
                    subprocess.run(["pw-dump"], capture_output=True, text=True, timeout=5, check=True).stdout
                )

            good_linked = False
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                objs = _host_dump()
                good_id = next(
                    (
                        o.get("id")
                        for o in objs
                        if o.get("type") == "PipeWire:Interface:Node"
                        and (o.get("info") or {}).get("props", {}).get("node.name") == "good-stream-379"
                    ),
                    None,
                )
                if good_id is not None and any(
                    o.get("type") == "PipeWire:Interface:Link"
                    and (o.get("info") or {}).get("output-node-id") == good_id
                    for o in objs
                ):
                    good_linked = True
                    break
                time.sleep(0.1)
            assert good_linked, "Positive control stream did not link"

            # 4. Disallowed node properties (node.exclusive, encoded-only, filter.smart, link-group, role-based)
            #    MUST be destroyed live by WirePlumber while good-stream-379 stays alive!
            bad_cases = [
                ("bad-excl-379", {"node.name": "bad-excl-379", "media.class": "Stream/Output/Audio", "node.exclusive": True}, "prop=node.exclusive"),
                ("bad-enc-379", {"node.name": "bad-enc-379", "media.class": "Stream/Output/Audio", "item.node.encoded-only": True}, "prop=item.node.encoded-only"),
                ("bad-smart-379", {"node.name": "bad-smart-379", "media.class": "Stream/Output/Audio", "filter.smart": True}, "prop=filter.smart"),
                ("bad-lg-379", {"node.name": "bad-lg-379", "media.class": "Stream/Output/Audio", "node.link-group": "hijack-lg"}, "prop=node.link-group"),
                ("bad-role-379", {"node.name": "bad-role-379", "media.class": "Stream/Output/Audio", "policy.role-based.priority": "99"}, "prop=policy.role-based.priority"),
            ]
            for name, props, needle in bad_cases:
                p = subprocess.Popen(
                    [
                        "pw-cat",
                        "--playback",
                        "--raw",
                        "--rate=48000",
                        "--channels=2",
                        "-P",
                        json.dumps(props),
                        "/dev/zero",
                    ],
                    env=client_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                procs.append(p)
                deadline = time.monotonic() + 4.0
                wp_text = ""
                while time.monotonic() < deadline:
                    wp_log_f.flush()
                    wp_text = wp_log_path.read_text(encoding="utf-8", errors="replace")
                    if needle in wp_text:
                        break
                    time.sleep(0.05)
                if p.poll() is None:
                    p.terminate()
                _out, err = p.communicate(timeout=2)
                assert "wrong resource type" not in err.lower(), f"{name} stderr: {err}"
                assert "broken pipe" not in err.lower(), f"{name} stderr: {err}"
                assert needle in wp_text, f"Expected WirePlumber to destroy {name} ({needle}); log:\n{wp_text}"

            host_names = {
                (o.get("info") or {}).get("props", {}).get("node.name", "")
                for o in _host_dump()
                if o.get("type") == "PipeWire:Interface:Node"
            }
            assert "good-stream-379" in host_names
            for name, _props, _needle in bad_cases:
                assert name not in host_names, f"Disallowed property node survived: {name}"

            # 5. Revoking speaker hides default/settings metadata again
            set_media_permission("prop-comp", "speaker", False)
            deadline = time.monotonic() + 3.0
            revoked_metas: set[str] = {"default", "settings"}
            while time.monotonic() < deadline:
                revoked_metas = _client_metadatas()
                if "default" not in revoked_metas and "settings" not in revoked_metas:
                    break
                time.sleep(0.1)
            assert "default" not in revoked_metas and "settings" not in revoked_metas
        finally:
            for p in procs:
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        p.kill()
            if sess is not None:
                sess.stop()
            if wp_proc is not None and wp_proc.poll() is None:
                wp_proc.terminate()
                try:
                    wp_proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    wp_proc.kill()
            if wp_log_f is not None:
                wp_log_f.close()
            if pw_proc.poll() is None:
                pw_proc.terminate()
                try:
                    pw_proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pw_proc.kill()


# ---------------------------------------------------------------------------
# Media status consistency, PipeWire handoff verification, and dashboard state (#234, #259)
# ---------------------------------------------------------------------------


class TestMediaStatusConsistencyAndRecovery:
    """#234: No contradictory ACTIVE/ready=True on second-read validation failure; restart/recovery & Unknown UI."""

    def test_cli_status_contradiction_closed_and_restart_recovery_cycle(self, tmp_path, capsys):
        from bui.cli.media import handle_media_command
        from bui.core.desktop.pipewire_media import (
            BUI_MEDIA_POLICY_VERSION,
            MediaPermissions,
            MediaPolicyStatus,
            MediaReadError,
            MediaState,
        )

        # 1. Second-read fallback raises MediaReadError -> text & JSON both report INACTIVE / ready=False
        stale_status = MediaPolicyStatus(
            pipewire_available=True,
            pw_container_available=True,
            pw_metadata_available=True,
            wireplumber_version=(0, 5, 15),
            policy_files_installed=True,
            policy_active=True,
            policy_version=BUI_MEDIA_POLICY_VERSION,
            state=None,
        )
        with (
            patch("bui.cli.media.check_media_policy_status", return_value=stale_status),
            patch("bui.cli.media.read_media_state", side_effect=MediaReadError("policy version vanished during restart")),
        ):
            handle_media_command(["status"], base_dir=tmp_path)
        out_text = capsys.readouterr().out
        assert "INACTIVE (fail-closed)" in out_text
        assert "ACTIVE" not in out_text.replace("INACTIVE", "")
        assert "UNKNOWN" in out_text

        stale_status_json = MediaPolicyStatus(
            pipewire_available=True,
            pw_container_available=True,
            pw_metadata_available=True,
            wireplumber_version=(0, 5, 15),
            policy_files_installed=True,
            policy_active=True,
            policy_version=BUI_MEDIA_POLICY_VERSION,
            state=None,
        )
        with (
            patch("bui.cli.media.check_media_policy_status", return_value=stale_status_json),
            patch("bui.cli.media.read_media_state", side_effect=MediaReadError("version mismatch")),
        ):
            handle_media_command(["status", "--json"], base_dir=tmp_path)
        payload = json.loads(capsys.readouterr().out)
        assert payload["policy"]["ready"] is False
        assert payload["policy"]["policy_active"] is False
        assert payload["policy"]["read_error"] == "version mismatch"
        assert payload["state"] is None
        assert payload["read_error"] == "version mismatch"

        # 2. Single-snapshot recovery to valid all-off state makes zero extra read_media_state calls
        recovered_state = MediaState(
            global_perms=MediaPermissions(speaker=False, camera=False, mic=False),
            compartments={},
            policy_version=BUI_MEDIA_POLICY_VERSION,
        )
        recovered_status = MediaPolicyStatus(
            pipewire_available=True,
            pw_container_available=True,
            pw_metadata_available=True,
            wireplumber_version=(0, 5, 15),
            policy_files_installed=True,
            policy_active=True,
            policy_version=BUI_MEDIA_POLICY_VERSION,
            state=recovered_state,
        )
        with (
            patch("bui.cli.media.check_media_policy_status", return_value=recovered_status),
            patch("bui.cli.media.read_media_state") as mock_read,
        ):
            handle_media_command(["status", "--json"], base_dir=tmp_path)
        mock_read.assert_not_called()
        rec_payload = json.loads(capsys.readouterr().out)
        assert rec_payload["policy"]["ready"] is True
        assert rec_payload["state"]["global"] == {"speaker": False, "camera": False, "mic": False}

    def test_dashboard_media_cell_and_unknown_state_render_question_mark(self):
        from bui.core.desktop.pipewire_media import MediaPermissions
        from bui.manager.media_ui import format_media_cell

        cell = format_media_cell(MediaPermissions(), MediaPermissions(), ready=False, unknown=True)
        assert "?" in cell.plain


class TestPostOpenMembershipAndPipeWireHandoff:
    """#259: Recheck instance membership before signaling & refuse unverified bare helper PIDs."""

    def test_pause_and_kill_do_not_signal_when_membership_vanishes_before_signal(self, tmp_path):
        proc_root = tmp_path / "proc"
        (proc_root / "4321").mkdir(parents=True)
        (proc_root / "4321" / "status").write_text("Name:\tapp\nState:\tS\nPPid:\t1\nNSpid:\t4321\t1\n")
        (proc_root / "4321" / "cmdline").write_bytes(b"app\x00")
        stat_fields = ["S"] + ["0"] * 18 + ["5555"] + ["0"] * 5
        (proc_root / "4321" / "stat").write_text("4321 (app) " + " ".join(stat_fields) + "\n")

        inst = RunningInstance(instance_id="m259", compartment="dev", command=["app"], root_pid=4321)
        signaled: list[tuple[int, int]] = []

        # Membership returns [4321] on initial enumeration, then [] when re-checked!
        calls = {"n": 0}

        def _vanishing_members(*_args, **_kwargs):
            calls["n"] += 1
            return [4321] if calls["n"] == 1 else []

        with (
            patch("bui.core.runtime.lifecycle.get_instance_pids", side_effect=_vanishing_members),
            patch("bui.core.runtime.lifecycle.os.kill", side_effect=lambda p, s: signaled.append((p, s))),
        ):
            with pytest.raises(Exception):
                pause_instance(inst, proc_root=proc_root, cgroup_root=tmp_path / "no-cg")
        assert [sig for _, sig in signaled if sig != 0] == []

        # Same check for kill_instance
        calls["n"] = 0
        signaled.clear()
        with (
            patch("bui.core.runtime.lifecycle.get_instance_pids", side_effect=_vanishing_members),
            patch("bui.core.runtime.lifecycle.os.kill", side_effect=lambda p, s: signaled.append((p, s))),
        ):
            kill_instance(inst, running_dir=tmp_path / "r", proc_root=proc_root, cgroup_root=tmp_path / "no-cg", timeout=0.05)
        assert [sig for _, sig in signaled if sig != 0] == []

    def test_pipewire_handoff_and_detach_holder_refuse_missing_starttime(self):
        fake_pw = SimpleNamespace(detach_handover=lambda: 98765, pid_starttime=None)
        sessions = _DesktopSessions(pipewire_session=fake_pw)  # type: ignore[arg-type]
        assert sessions.handover_terminate_pids() == ()

        # spawn_detach_holder must NOT backfill starttime for a bare integer PID
        assert spawn_detach_holder(os.getpid(), terminate_pids=(os.getpid(),)) is None


class TestDashboardMediaUnknownOnInconsistentMetadata:
    """#234: Actual status calculation renders '?' on empty/mismatched metadata and recovers to all-off."""

    def test_dashboard_shows_question_mark_on_empty_and_mismatched_metadata_then_recovers(self, tmp_path):
        from bui.core.desktop.pipewire_media import (
            BUI_MEDIA_POLICY_VERSION,
            MediaPermissions,
            MediaState,
            check_media_policy_status,
        )
        from bui.manager.media_ui import format_media_cell, read_media_snapshot

        cfg_home = tmp_path / "cfg"
        data_home = tmp_path / "data"
        conf = cfg_home / "wireplumber/wireplumber.conf.d/50-bui-media.conf"
        lua = data_home / "wireplumber/scripts/client/bui-media-access.lua"
        conf.parent.mkdir(parents=True)
        lua.parent.mkdir(parents=True)
        conf.write_text("# conf", encoding="utf-8")
        lua.write_text("-- lua", encoding="utf-8")

        real_check = check_media_policy_status

        def _run_case(returned_state: MediaState):
            with (
                patch("bui.core.desktop.media_discovery.detect_pipewire_socket", return_value=tmp_path / "pipewire-0"),
                patch("bui.core.desktop.media_discovery.find_pw_container", return_value="/usr/bin/pw-container"),
                patch("bui.core.desktop.media_discovery.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
                patch("bui.core.desktop.media_discovery.detect_wireplumber_version", return_value=(0, 5, 15)),
                patch("bui.core.desktop.media_discovery.check_wireplumber_access_scripts", return_value=True),
                patch("bui.core.desktop.media_discovery.read_media_state", return_value=returned_state),
                patch("bui.manager.media_ui.check_media_policy_status", side_effect=lambda: real_check(config_home=cfg_home, data_home=data_home)),
            ):
                snap = read_media_snapshot()
            cell = format_media_cell(
                MediaPermissions(),
                MediaPermissions(),
                ready=snap.status.ready,
                unknown=snap.error is not None,
            )
            return snap, cell.plain

        # 1. Empty metadata (missing policy_version) -> unknown (?) and not ready
        snap_empty, cell_empty = _run_case(MediaState(policy_version=None))
        assert snap_empty.status.ready is False
        assert snap_empty.error is not None
        assert cell_empty == "?"

        # 2. Mismatched version -> unknown (?) and not ready
        snap_bad, cell_bad = _run_case(MediaState(policy_version="999"))
        assert snap_bad.status.ready is False
        assert snap_bad.error is not None
        assert cell_bad == "?"

        # 3. Valid all-off metadata -> ready, no error, S C M
        snap_ok, cell_ok = _run_case(MediaState(policy_version=BUI_MEDIA_POLICY_VERSION))
        assert snap_ok.status.ready is True
        assert snap_ok.error is None
        assert "S" in cell_ok and "C" in cell_ok and "M" in cell_ok and "?" not in cell_ok


class TestAcyclicMediaDiscoveryAndPolicySeparation:
    """Regressions (#304): read-only discovery is separated from policy checks/writes with zero _facade_attr."""

    def test_patching_media_discovery_controls_policy_and_writes_after_package_import(self, tmp_path):
        """After importing facade + submodules, patching call-site discovery reliably controls results."""
        import ast

        import bui.core.desktop as desktop_pkg
        from bui.core.desktop import (
            media_discovery,
            media_metadata,
            media_policy,
            media_session,
            pipewire_media,
        )

        # 1. Patching discovery directly controls check_media_policy_status without performing writes
        cfg_ro = tmp_path / "ro-cfg"
        data_ro = tmp_path / "ro-data"
        with (
            patch.object(media_discovery, "detect_pipewire_socket", return_value=None),
            patch.object(media_discovery, "find_pw_container", return_value="/usr/bin/pw-container"),
            patch.object(media_discovery, "find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch.object(media_discovery, "detect_wireplumber_version", return_value=(0, 5, 19)),
            patch.object(
                media_policy,
                "write_text_atomic_replace",
                side_effect=AssertionError("read-only check must never write files"),
            ),
        ):
            status = media_policy.check_media_policy_status(config_home=cfg_ro, data_home=data_ro)
        assert status.ready is False
        assert "PipeWire socket" in status.reason
        assert not cfg_ro.exists()
        assert not data_ro.exists()

        # 2. Write failures in media_metadata still surface as PipeWireMediaError
        with (
            patch.object(media_policy, "check_media_policy_status", return_value=_ready_status()),
            patch.object(media_discovery, "find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch(
                "subprocess.run",
                return_value=subprocess.CompletedProcess([], 1, stdout="", stderr="pw-metadata write denied"),
            ),
            pytest.raises(PipeWireMediaError, match="pw-metadata write denied"),
        ):
            media_metadata.set_global_media_permission("speaker", True)

        # 3. Verify strictly acyclic dependency graph and zero `_facade_attr` in all media modules
        media_files = {
            "media_discovery": Path(media_discovery.__file__),
            "media_policy": Path(media_policy.__file__),
            "media_metadata": Path(media_metadata.__file__),
            "media_session": Path(media_session.__file__),
            "pipewire_media": Path(pipewire_media.__file__),
        }
        imports_by_mod: dict[str, set[str]] = {}
        for mod_name, path in media_files.items():
            src = path.read_text(encoding="utf-8")
            assert "_facade_attr" not in src, f"_facade_attr remains in {mod_name}"
            tree = ast.parse(src, filename=str(path))
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    if node.module:
                        imported.add(node.module)
                    for alias in node.names:
                        if node.module:
                            imported.add(f"{node.module}.{alias.name}")
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        imported.add(alias.name)
            imports_by_mod[mod_name] = imported

        # media_discovery must not depend on media_policy, media_metadata, or media_session
        assert not any(
            m.endswith(("media_policy", "media_metadata", "media_session", "pipewire_media"))
            for m in imports_by_mod["media_discovery"]
        )
        # media_policy must NOT import media_metadata (bidirectional cycle eliminated!)
        assert not any(m.endswith("media_metadata") for m in imports_by_mod["media_policy"])
        # media_session must NOT import media_policy or media_metadata
        assert not any(
            m.endswith(("media_policy", "media_metadata")) for m in imports_by_mod["media_session"]
        )

        # 4. Public re-exports on pipewire_media and bui.core.desktop all resolve cleanly
        for sym in pipewire_media.__all__:
            assert hasattr(pipewire_media, sym), f"Missing pipewire_media export: {sym}"
        for sym in (
            "MediaPermissions",
            "MediaPolicyStatus",
            "MediaState",
            "PipeWireMediaError",
            "PipeWireMediaSession",
            "check_media_policy_status",
            "detect_pipewire_socket",
            "read_media_state",
            "set_global_media_permission",
        ):
            assert hasattr(desktop_pkg, sym), f"Missing bui.core.desktop export: {sym}"


class TestWirePlumberUpgradeRollbackAndHookOrdering:
    """Verify #309 atomic pair rollback/error reporting and #337 Lua hook ordering."""

    def test_failed_second_write_restores_previous_conf_and_reports_rollback(self, tmp_path):
        from bui.core.desktop import media_policy
        from bui.core.fileutils import write_text_atomic_replace as real_write

        cfg = tmp_path / "cfg"
        data = tmp_path / "data"
        conf_path, script_path = media_policy.media_discovery.get_wireplumber_policy_paths(
            config_home=cfg, data_home=data
        )
        conf_path.parent.mkdir(parents=True, exist_ok=True)
        script_path.parent.mkdir(parents=True, exist_ok=True)
        conf_path.write_text("# old-conf\n", encoding="utf-8")
        script_path.write_text("-- old-script\n", encoding="utf-8")

        calls = {"n": 0}

        def fail_second_write(path, content, mode, *, private_dir=True):
            calls["n"] += 1
            if calls["n"] == 2:
                raise OSError("disk full on script write")
            return real_write(path, content, mode, private_dir=private_dir)

        with (
            patch.object(media_policy, "write_text_atomic_replace", side_effect=fail_second_write),
            pytest.raises(PipeWireMediaError, match="rolled back WirePlumber policy files"),
        ):
            install_wireplumber_policy(config_home=cfg, data_home=data, restart_service=False)

        assert conf_path.read_text(encoding="utf-8") == "# old-conf\n"
        assert script_path.read_text(encoding="utf-8") == "-- old-script\n"

    def test_failed_rollback_is_reported_accurately_instead_of_claiming_success(self, tmp_path):
        from bui.core.desktop import media_policy
        from bui.core.fileutils import write_text_atomic_replace as real_write

        cfg = tmp_path / "cfg"
        data = tmp_path / "data"
        conf_path, script_path = media_policy.media_discovery.get_wireplumber_policy_paths(
            config_home=cfg, data_home=data
        )
        conf_path.parent.mkdir(parents=True, exist_ok=True)
        script_path.parent.mkdir(parents=True, exist_ok=True)
        conf_path.write_text("# old-conf\n", encoding="utf-8")
        script_path.write_text("-- old-script\n", encoding="utf-8")

        calls = {"n": 0}

        def fail_second_and_restore(path, content, mode, *, private_dir=True):
            calls["n"] += 1
            if calls["n"] == 1:
                return real_write(path, content, mode, private_dir=private_dir)
            raise OSError("read-only filesystem")

        with (
            patch.object(media_policy, "write_text_atomic_replace", side_effect=fail_second_and_restore),
            pytest.raises(PipeWireMediaError) as exc_info,
        ):
            install_wireplumber_policy(config_home=cfg, data_home=data, restart_service=False)

        msg = str(exc_info.value)
        assert "WARNING: rollback failed" in msg
        assert "rolled back WirePlumber policy files" not in msg

    def test_lua_policy_preserves_user_stream_rescan_and_severs_on_om_installed(self):
        lua = render_wireplumber_lua_script()
        idx = lua.index('name = "node/bui-block-store-stream-target"')
        hook_block = lua[idx : idx + 250]
        assert 'after = "linking/rescan-trigger-on-target-metadata-changed"' in hook_block
        assert 'before = "node/store-stream-target-metadata-changed"' in hook_block
        assert 'clients_om:connect ("installed"' in lua
        assert 'nodes_om:connect ("installed"' in lua
        assert 'links_om:connect ("installed"' in lua
        assert 'ports_om:connect ("object-added"' in lua
        assert "enforce_existing_bui_nodes" in lua


class TestPipeWireMediaSessionHardening360:
    """#360 (F-08): Strict stdout parsing, separate stderr, liveness check, and host-socket denylist."""

    def test_stderr_ending_in_host_pipewire_0_fails_closed_without_binding_or_unlinking(
        self, tmp_path, monkeypatch
    ):
        rt = tmp_path / "rt360_err"
        rt.mkdir(mode=0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))

        # Create a real pre-existing host pipewire-0 socket in runtime_dir
        host_pw = rt / "pipewire-0"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(host_pw))
        srv.listen(1)
        os.chmod(host_pw, 0o660)
        try:
            fake_bin = tmp_path / "fake-pw-stderr"
            fake_bin.write_text(
                f"#!{sys.executable}\n"
                "import sys\n"
                f"print('can\\'t connect to {host_pw}', file=sys.stderr, flush=True)\n"
                "sys.exit(1)\n",
                encoding="utf-8",
            )
            fake_bin.chmod(0o755)

            with pytest.raises(PipeWireMediaError, match="new socket"):
                PipeWireMediaSession.start(
                    app_id="chrome",
                    instance_id="i360",
                    pw_container_bin=str(fake_bin),
                    startup_timeout=1.0,
                )
            # Host pipewire-0 MUST still exist with untouched mode!
            assert host_pw.exists()
            assert (host_pw.stat().st_mode & 0o777) == 0o660
        finally:
            srv.close()

    @pytest.mark.parametrize("sock_name", ["pipewire-0", "pipewire-0-manager", "bus", "wayland-0"])
    def test_host_daemon_and_preexisting_sockets_on_stdout_rejected_without_touching(
        self, tmp_path, monkeypatch, sock_name
    ):
        import shutil as _shutil
        import tempfile as _tempfile

        # Use a short temp dir so AF_UNIX socket paths stay well under the 108-byte limit
        rt = Path(_tempfile.mkdtemp(prefix="bui360-"))
        os.chmod(rt, 0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))

        host_sock = rt / sock_name
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(host_sock))
            srv.listen(1)
            os.chmod(host_sock, 0o660)
            fake_bin = tmp_path / f"fake-pw-spoof-{sock_name}"
            fake_bin.write_text(
                f"#!{sys.executable}\n"
                "import time\n"
                f"print('new socket: ' + {str(host_sock)!r}, flush=True)\n"
                "time.sleep(10)\n",
                encoding="utf-8",
            )
            fake_bin.chmod(0o755)

            with pytest.raises(PipeWireMediaError, match="Refusing pre-existing or host daemon socket"):
                PipeWireMediaSession.start(
                    app_id="chrome",
                    instance_id="i360",
                    pw_container_bin=str(fake_bin),
                    startup_timeout=1.0,
                )
            assert host_sock.exists()
            assert (host_sock.stat().st_mode & 0o777) == 0o660
        finally:
            srv.close()
            _shutil.rmtree(rt, ignore_errors=True)

    def test_exited_pw_container_after_printing_socket_fails_closed(self, tmp_path, monkeypatch):
        import shutil as _shutil
        import tempfile as _tempfile

        rt = Path(_tempfile.mkdtemp(prefix="bui360e-"))
        os.chmod(rt, 0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))

        try:
            fresh_sock = rt / "pw-ephemeral-dead"
            fake_bin = tmp_path / "fake-pw-exit"
            fake_bin.write_text(
                f"#!{sys.executable}\n"
                "import os, socket\n"
                f"p = {str(fresh_sock)!r}\n"
                "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                "s.bind(p)\n"
                "s.listen(1)\n"
                "print(f'new socket: {p}', flush=True)\n"
                "os._exit(0)\n",
                encoding="utf-8",
            )
            fake_bin.chmod(0o755)

            with pytest.raises(PipeWireMediaError, match="exited"):
                PipeWireMediaSession.start(
                    app_id="chrome",
                    instance_id="i360",
                    pw_container_bin=str(fake_bin),
                    startup_timeout=1.0,
                )
        finally:
            _shutil.rmtree(rt, ignore_errors=True)

    def test_stdout_without_exact_new_socket_prefix_rejected(self, tmp_path, monkeypatch):
        rt = tmp_path / "rt360_noprefix"
        rt.mkdir(mode=0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))

        fresh_sock = rt / "pw-noprefix"
        fake_bin = tmp_path / "fake-pw-noprefix"
        fake_bin.write_text(
            f"#!{sys.executable}\n"
            "import socket, time\n"
            f"p = {str(fresh_sock)!r}\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "s.bind(p)\n"
            "s.listen(1)\n"
            "print(p, flush=True)\n"
            "time.sleep(0.2)\n",
            encoding="utf-8",
        )
        fake_bin.chmod(0o755)

        with pytest.raises(PipeWireMediaError, match="new socket"):
            PipeWireMediaSession.start(
                app_id="chrome",
                instance_id="i360",
                pw_container_bin=str(fake_bin),
                startup_timeout=0.5,
            )


class TestLiveMediaPreview364:
    """#364 (M-01) & #415: preview_compartment_permissions queries live PipeWire grants and fails closed."""

    def test_preview_includes_live_pipewire_grants_and_unknown_fallback(self, tmp_path):
        from bui.core.compartments import create_compartment
        from bui.core.desktop.pipewire_media import BUI_MEDIA_VERSION_KEY
        from bui.core.launch import preview_compartment_permissions

        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        comp = create_compartment("media-box", policy="browser", base_dir=comp_root)

        # 1. Active live mic grant + compartment-only camera grant (global off) via real read_media_state()
        valid_meta = (
            "Found 'bui-media' id=1\n"
            f"update: id:0 key:'{BUI_MEDIA_VERSION_KEY}' value:'{BUI_MEDIA_POLICY_VERSION}' type:'Spa:String'\n"
            "update: id:0 key:'global:mic' value:'1' type:'Spa:String'\n"
            f"update: id:0 key:'comp:{comp.media_id}:mic' value:'1' type:'Spa:String'\n"
            f"update: id:0 key:'comp:{comp.media_id}:camera' value:'1' type:'Spa:String'\n"
        )
        with (
            patch("bui.core.desktop.media_discovery.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch(
                "bui.core.desktop.media_discovery.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, stdout=valid_meta, stderr=""),
            ),
        ):
            preview = preview_compartment_permissions(
                "media-box", base_dir=comp_root, profiles_dir=profiles_dir
            )
        joined = " | ".join(preview.media_grants)
        assert "policy: muted" in joined
        assert "live active: mic" in joined
        assert "compartment granted (global off): camera" in joined

        # 2. Missing pw-metadata fails closed to 'live: unknown' (never 'live active: muted', #415)
        with patch("bui.core.desktop.media_discovery.find_pw_metadata", return_value=None):
            preview_missing = preview_compartment_permissions(
                "media-box", base_dir=comp_root, profiles_dir=profiles_dir
            )
        assert "live: unknown" in " | ".join(preview_missing.media_grants)
        assert "live active: muted" not in " | ".join(preview_missing.media_grants)

        # 3. Non-zero exit from pw-metadata fails closed to 'live: unknown'
        with (
            patch("bui.core.desktop.media_discovery.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch(
                "bui.core.desktop.media_discovery.subprocess.run",
                return_value=subprocess.CompletedProcess([], 1, stdout="", stderr="not running"),
            ),
        ):
            preview_rc = preview_compartment_permissions(
                "media-box", base_dir=comp_root, profiles_dir=profiles_dir
            )
        assert "live: unknown" in " | ".join(preview_rc.media_grants)

        # 4. Empty output (missing policy_version) fails closed to 'live: unknown'
        with (
            patch("bui.core.desktop.media_discovery.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch(
                "bui.core.desktop.media_discovery.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""),
            ),
        ):
            preview_empty = preview_compartment_permissions(
                "media-box", base_dir=comp_root, profiles_dir=profiles_dir
            )
        assert "live: unknown" in " | ".join(preview_empty.media_grants)

        # 5. Outdated/mismatched policy_version fails closed to 'live: unknown'
        stale_meta = (
            "Found 'bui-media' id=1\n"
            f"update: id:0 key:'{BUI_MEDIA_VERSION_KEY}' value:'1' type:'Spa:String'\n"
            "update: id:0 key:'global:mic' value:'0' type:'Spa:String'\n"
        )
        with (
            patch("bui.core.desktop.media_discovery.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
            patch(
                "bui.core.desktop.media_discovery.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, stdout=stale_meta, stderr=""),
            ),
        ):
            preview_stale = preview_compartment_permissions(
                "media-box", base_dir=comp_root, profiles_dir=profiles_dir
            )
        assert "live: unknown" in " | ".join(preview_stale.media_grants)
        assert "live active: muted" not in " | ".join(preview_stale.media_grants)


class TestPipeWireNodePropsAndMutedMetadataPolicy:
    """Verify PipeWire Lua policy rejects disallowed node properties and gates muted metadata (#379)."""

    def test_pipewire_lua_rejects_disallowed_props_and_gates_muted_metadata(self):
        lua_path = (
            Path(__file__).resolve().parents[1]
            / "src"
            / "bui"
            / "core"
            / "desktop"
            / "assets"
            / "bui-media-policy.lua"
        )
        lua_text = lua_path.read_text(encoding="utf-8")

        for prop in (
            "node.exclusive",
            "item.node.encoded-only",
            "node.link-group",
            "filter.smart",
            "session.audio-group",
            "^policy%.role%-based%.",
        ):
            assert prop in lua_text, f"Missing PipeWire disallowed property check for {prop}"

        assert "add_interest_match" in lua_text
        assert 'Constraint { "metadata.name", "c", "default", "settings" }' in lua_text
        assert "return Perm.NONE" in lua_text
