"""Tests for filtered xdg-dbus-proxy integration (T4)."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from bui.core.bwrap import BubblewrapSerializer, BubblewrapSummarizer
from bui.core.command_execution import execute_sandbox
from bui.core.compartments import (
    apply_compartment_to_config,
    clone_compartment,
    create_compartment,
    load_compartment,
)
from bui.core.desktop.dbus_proxy import (
    DEFAULT_DBUS_BROADCAST,
    DEFAULT_DBUS_CALL,
    DEFAULT_DBUS_TALK,
    DBusProxyError,
    DBusProxySession,
    build_dbus_proxy_args,
    get_dbus_proxy_install_instructions,
    get_effective_broadcast_rules,
    get_effective_talk_names,
    validate_dbus_broadcast_rule,
    validate_dbus_call_rule,
    validate_dbus_name,
)
from bui.core.model import SandboxConfig
from bui.core.runtime_bindings import RuntimeBindings


class TestDBusNameValidationAndArgs:
    """Test xdg-dbus-proxy name validation and CLI argument construction."""

    @pytest.mark.parametrize(
        "name",
        [
            "org.freedesktop.Notifications",
            "org.freedesktop.portal.*",
            "org.kde.StatusNotifierWatcher",
            "com.example.App_1-beta",
        ],
    )
    def test_valid_dbus_names(self, name):
        assert validate_dbus_name(name) == name

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "   ",
            "singleword",
            "--talk=org.freedesktop.systemd1",
            "org.freedesktop.systemd1;rm",
            "org.foo..bar",
            "org.foo.*\n--own=evil",
        ],
    )
    def test_invalid_dbus_names_rejected(self, bad):
        with pytest.raises(DBusProxyError):
            validate_dbus_name(bad)

    def test_default_args_filter_and_exclude_systemd1(self):
        args = build_dbus_proxy_args(
            "unix:path=/run/user/1000/bus",
            "/run/user/1000/bui/dbus-123/bus",
            talk=["org.mpris.MediaPlayer2.*"],
            own=["com.example.MyApp"],
            see=["org.freedesktop.Secrets"],
            sync_fd=7,
            proxy_bin="/usr/bin/xdg-dbus-proxy",
        )

        assert args[:4] == [
            "/usr/bin/xdg-dbus-proxy",
            "unix:path=/run/user/1000/bus",
            "/run/user/1000/bui/dbus-123/bus",
            "--filter",
        ]
        assert DEFAULT_DBUS_TALK == ()
        for default_call in DEFAULT_DBUS_CALL:
            assert f"--call={default_call}" in args
        for default_bcast in DEFAULT_DBUS_BROADCAST:
            assert f"--broadcast={default_bcast}" in args
        # Default args must NOT grant unrestricted --talk= to desktop shell owners (#305)
        default_only = build_dbus_proxy_args(
            "unix:path=/run/user/1000/bus",
            "/run/user/1000/bui/dbus-123/bus",
            proxy_bin="/usr/bin/xdg-dbus-proxy",
        )
        assert not any(a.startswith("--talk=") for a in default_only)
        assert "--talk=org.mpris.MediaPlayer2.*" in args
        assert "--own=com.example.MyApp" in args
        assert "--see=org.freedesktop.Secrets" in args
        assert "--fd=7" in args
        # Dangerous host escape & wildcard portal services must NEVER be included by default (#162)
        assert "--talk=org.freedesktop.portal.*" not in args
        assert not any("portal.Flatpak" in a for a in args)
        assert not any("portal.Documents" in a for a in args)
        assert not any("OpenURI" in a for a in args)
        assert not any("Background" in a for a in args)
        assert not any("RemoteDesktop" in a for a in args)
        assert not any("systemd1" in a for a in args)
        assert not any("Terminal" in a for a in args)

    def test_validate_dbus_call_rule(self):
        assert (
            validate_dbus_call_rule("org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.*")
            == "org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.*"
        )
        assert (
            validate_dbus_call_rule("org.freedesktop.portal.Desktop=org.freedesktop.portal.OpenURI.OpenURI@/org/freedesktop/portal/desktop")
            == "org.freedesktop.portal.Desktop=org.freedesktop.portal.OpenURI.OpenURI@/org/freedesktop/portal/desktop"
        )
        for bad in ("", "org.foo.Bar", "--talk=x", "org.foo.Bar=bad;rm", "org.foo.Bar=a.b\n--own=x"):
            with pytest.raises(DBusProxyError):
                validate_dbus_call_rule(bad)

    def test_missing_proxy_binary_raises_with_install_hint(self):
        with patch("bui.core.desktop.dbus_proxy.find_dbus_proxy", return_value=None):
            with pytest.raises(DBusProxyError) as exc:
                build_dbus_proxy_args("unix:path=/run/user/1000/bus", "/tmp/bus")
            assert "xdg-dbus-proxy" in str(exc.value)
            assert "Install" in str(exc.value) or "install" in str(exc.value)

    def test_effective_talk_names_deduplicates(self):
        names = get_effective_talk_names(["org.example.Foo", "org.example.Foo", "org.example.Bar"])
        assert names == ["org.example.Foo", "org.example.Bar"]

    def test_validate_dbus_broadcast_rule_and_effective_broadcasts(self):
        rule = "org.freedesktop.Notifications=org.freedesktop.Notifications.*@/org/freedesktop/Notifications"
        assert validate_dbus_broadcast_rule(rule) == rule
        with pytest.raises(DBusProxyError, match="broadcast rule"):
            validate_dbus_broadcast_rule("not-a-valid-rule")
        eff = get_effective_broadcast_rules([rule, "org.example.Svc=org.example.Svc.Changed@/org/example"])
        assert eff.count(rule) == 1
        assert "org.example.Svc=org.example.Svc.Changed@/org/example" in eff

    def test_install_instructions_non_empty(self):
        assert "xdg-dbus-proxy" in get_dbus_proxy_install_instructions()


class TestDBusSerializationSecurity:
    """Verify raw host D-Bus is NOT exposed by default in generated bwrap commands."""

    @patch("bui.core.detection.detect_dbus_session", return_value=["/run/user/1000/bus"])
    def test_filtered_dbus_preview_does_not_bind_raw_host_bus(self, _mock_dbus):
        config = SandboxConfig(command=["app"])
        config.desktop.allow_dbus = True

        args = BubblewrapSerializer(config).serialize()
        # Raw host socket must NOT be bound as source -> dest
        triples = list(zip(args, args[1:], args[2:]))
        assert ("--bind", "/run/user/1000/bus", "/run/user/1000/bus") not in triples
        assert ("--bind", "<xdg-dbus-proxy>", "/run/user/1000/bus") in triples
        assert ("--setenv", "DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus") in triples

        summary = BubblewrapSummarizer(config).summarize()
        assert "Filtered via xdg-dbus-proxy" in summary
        assert "WARNING" not in summary

    @patch("bui.core.detection.detect_dbus_session", return_value=["/run/user/1000/bus"])
    def test_filtered_dbus_runtime_binds_proxy_socket(self, _mock_dbus):
        config = SandboxConfig(command=["app"])
        config.desktop.allow_dbus = True

        bindings = RuntimeBindings(
            dbus_proxy_socket="/run/user/1000/bui/dbus-abc/bus",
            dbus_sandbox_path="/run/user/1000/bus",
        )
        args = BubblewrapSerializer(config).serialize(runtime_bindings=bindings)
        triples = list(zip(args, args[1:], args[2:]))
        assert ("--bind", "/run/user/1000/bui/dbus-abc/bus", "/run/user/1000/bus") in triples
        assert ("--bind", "/run/user/1000/bus", "/run/user/1000/bus") not in triples

    @patch("bui.core.detection.detect_dbus_session", return_value=["/run/user/1000/bus"])
    def test_raw_dbus_opt_in_binds_host_bus_and_warns(self, _mock_dbus):
        config = SandboxConfig(command=["app"])
        config.desktop.allow_dbus = True
        config.desktop.dbus_raw = True

        args = BubblewrapSerializer(config).serialize()
        triples = list(zip(args, args[1:], args[2:]))
        assert ("--bind", "/run/user/1000/bus", "/run/user/1000/bus") in triples

        summary = BubblewrapSummarizer(config).summarize()
        assert "WARNING" in summary
        assert "systemd1" in summary


class TestDBusProxySessionLifecycle:
    """Verify proxy startup, sync-FD lifecycle termination, and execute_sandbox integration."""

    def test_session_start_and_stop_exits_cleanly_on_fd_close(self, tmp_path):
        """Fake xdg-dbus-proxy creates socket and exits cleanly when --fd reaches EOF."""
        fake_proxy = tmp_path / "fake-xdg-dbus-proxy"
        fake_proxy.write_text(
            f"#!{sys.executable}\n"
            "import os, pathlib, sys\n"
            "sock_path = pathlib.Path(sys.argv[2])\n"
            "sock_path.write_text('socket')\n"
            "fd = None\n"
            "for arg in sys.argv[3:]:\n"
            "    if arg.startswith('--fd='):\n"
            "        fd = int(arg.split('=', 1)[1])\n"
            "if fd is not None:\n"
            "    os.write(fd, b'x')  # Signal readiness over socketpair (#379)\n"
            "    os.read(fd, 1)  # Blocks until parent closes its socketpair end\n"
        )
        fake_proxy.chmod(0o755)

        host_bus = tmp_path / "host-bus"
        host_bus.write_text("host")

        with patch("bui.core.desktop.dbus_proxy.find_dbus_proxy", return_value=str(fake_proxy)), \
             patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=[str(host_bus)]), \
             patch("bui.core.desktop.dbus_proxy._create_proxy_dir", return_value=tmp_path / "proxy-run"):
            (tmp_path / "proxy-run").mkdir()
            session = DBusProxySession.start(talk=["org.example.Test"])
            assert session.socket_path.exists()
            assert session.process.poll() is None  # Still running while hold_fd open

            session.stop()
            assert session.process.poll() == 0  # Exited cleanly on FD close
            assert not session.proxy_dir.exists()  # Temp dir cleaned up

    def test_session_early_exit_cleans_up_and_raises(self, tmp_path):
        failing_proxy = tmp_path / "fail-proxy"
        failing_proxy.write_text("#!/bin/sh\necho 'boom' >&2\nexit 1\n")
        failing_proxy.chmod(0o755)

        host_bus = tmp_path / "host-bus"
        host_bus.write_text("host")
        proxy_dir = tmp_path / "proxy-fail"
        proxy_dir.mkdir()

        with patch("bui.core.desktop.dbus_proxy.find_dbus_proxy", return_value=str(failing_proxy)), \
             patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=[str(host_bus)]), \
             patch("bui.core.desktop.dbus_proxy._create_proxy_dir", return_value=proxy_dir):
            with pytest.raises(DBusProxyError) as exc:
                DBusProxySession.start()
            assert "boom" in str(exc.value)
            assert not proxy_dir.exists()

    def test_execute_sandbox_starts_and_stops_proxy_in_foreground(self, minimal_config, tmp_path):
        minimal_config.desktop.allow_dbus = True
        mock_session = MagicMock()
        mock_session.socket_path = tmp_path / "proxy-bus"
        mock_session.sandbox_socket_path = "/run/user/1000/bus"

        captured_sockets: list[str | None] = []

        def fake_direct(cfg, fmap, build_fn, *args, **kwargs):
            captured_sockets.append(cfg.runtime_bindings.dbus_proxy_socket if cfg.runtime_bindings else None)
            return 0

        with patch("bui.core.desktop.dbus_proxy.DBusProxySession.start", return_value=mock_session) as mock_start, \
             patch("bui.core.command_execution._execute_direct", side_effect=fake_direct):
            rc = execute_sandbox(
                minimal_config,
                None,
                lambda cfg, files: cfg.build_command(files),
                None,
                [],
            )

        assert rc == 0
        mock_start.assert_called_once()
        mock_session.stop.assert_called_once()
        assert captured_sockets[0] == str(tmp_path / "proxy-bus")
        assert minimal_config.runtime_bindings is None

    def test_execute_sandbox_detached_hands_over_hold_fd(self, minimal_config, tmp_path):
        minimal_config.desktop.allow_dbus = True
        mock_session = MagicMock()
        mock_session.socket_path = tmp_path / "proxy-bus"
        mock_session.sandbox_socket_path = "/run/user/1000/bus"
        mock_session.detach_handover.return_value = 42

        captured_kwargs: list[dict] = []

        def fake_direct(cfg, fmap, build_fn, *args, **kwargs):
            captured_kwargs.append(kwargs)
            return 0

        with patch("bui.core.desktop.dbus_proxy.DBusProxySession.start", return_value=mock_session), \
             patch("bui.core.command_execution._execute_direct", side_effect=fake_direct):
            rc = execute_sandbox(
                minimal_config,
                None,
                lambda cfg, files: cfg.build_command(files),
                None,
                [],
                detach=True,
            )

        assert rc == 0
        mock_session.detach_handover.assert_called_once()
        assert captured_kwargs[0]["extra_pass_fds"] == (42,)

    def test_compartment_dbus_overrides_roundtrip_and_apply(self, tmp_path, untrusted_config):
        comp = create_compartment(
            "gui-ai",
            dbus_talk=["org.mpris.MediaPlayer2.*"],
            dbus_own=["com.example.AI"],
            dbus_see=["org.freedesktop.Secrets"],
            base_dir=tmp_path,
        )
        reloaded = load_compartment("gui-ai", base_dir=tmp_path)
        assert reloaded.dbus_talk == ["org.mpris.MediaPlayer2.*"]
        assert reloaded.dbus_own == ["com.example.AI"]
        assert reloaded.dbus_see == ["org.freedesktop.Secrets"]

        cloned = clone_compartment("gui-ai", "gui-ai-2", base_dir=tmp_path)
        assert cloned.dbus_talk == ["org.mpris.MediaPlayer2.*"]

        apply_compartment_to_config(untrusted_config, reloaded, base_dir=tmp_path)
        assert "org.mpris.MediaPlayer2.*" in untrusted_config.desktop.dbus_talk
        assert "com.example.AI" in untrusted_config.desktop.dbus_own
        assert "org.freedesktop.Secrets" in untrusted_config.desktop.dbus_see


# ---------------------------------------------------------------------------
# #226: Scoped D-Bus Properties rule
# ---------------------------------------------------------------------------


class TestDBusPropertiesScoped:
    def test_default_dbus_call_excludes_properties_set_and_wildcard_and_pins_paths(self):
        assert (
            "org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.Get@/org/freedesktop/portal/desktop"
            in DEFAULT_DBUS_CALL
        )
        assert (
            "org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.GetAll@/org/freedesktop/portal/desktop"
            in DEFAULT_DBUS_CALL
        )
        assert not any("DBus.Properties.*" in rule for rule in DEFAULT_DBUS_CALL)
        assert not any("DBus.Properties.Set" in rule for rule in DEFAULT_DBUS_CALL)
        # Every default --call= and --broadcast= rule pins an explicit @/ object path (#305)
        assert all("@/" in rule for rule in DEFAULT_DBUS_CALL)
        assert all("@/" in rule for rule in DEFAULT_DBUS_BROADCAST)

        args = build_dbus_proxy_args("unix:path=/run/user/1000/bus", "/tmp/p/bus", proxy_bin="/bin/true")
        assert (
            "--call=org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.Get@/org/freedesktop/portal/desktop"
            in args
        )
        assert (
            "--call=org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.GetAll@/org/freedesktop/portal/desktop"
            in args
        )
        # #351: Notifications allowlist only Notify, GetCapabilities, GetServerInformation (no CloseNotification, no wildcard, no broadcasts)
        assert DEFAULT_DBUS_BROADCAST == ()
        for allowed_method in ("Notify", "GetCapabilities", "GetServerInformation"):
            assert (
                f"--call=org.freedesktop.Notifications=org.freedesktop.Notifications.{allowed_method}@/org/freedesktop/Notifications"
                in args
            )
        assert not any("Notifications.*" in a for a in args)
        assert not any("CloseNotification" in a for a in args)
        assert not any(a.startswith("--broadcast=") for a in args)
        assert not any(a.startswith("--talk=") for a in args)
        assert not any("DBus.Properties.*" in a or "DBus.Properties.Set" in a for a in args)


class TestDBusProxySocketpairFileChooserAndAddressHardening:
    """D-Bus proxy FileChooser opt-in, socketpair/stderr hardening, narrowed StatusNotifierWatcher, and address parsing (#379, #385)."""

    def test_file_chooser_is_opt_in_and_status_notifier_is_narrowed(self):
        from bui.core.desktop.dbus_proxy import (
            DEFAULT_DBUS_CALL,
            FILE_CHOOSER_DBUS_CALL,
            build_dbus_proxy_args,
            get_effective_call_rules,
        )

        assert not any("FileChooser" in r or ".Request." in r for r in DEFAULT_DBUS_CALL)
        default_rules = get_effective_call_rules()
        assert not any("FileChooser" in r or ".Request." in r for r in default_rules)

        optin_rules = get_effective_call_rules(allow_file_chooser=True)
        for rule in FILE_CHOOSER_DBUS_CALL:
            assert rule in optin_rules

        args_off = build_dbus_proxy_args(
            "unix:path=/run/user/1000/bus",
            "/tmp/p/bus",
            proxy_bin="/usr/bin/xdg-dbus-proxy",
            sync_fd=9,
        )
        assert not any("FileChooser" in a for a in args_off)

        args_on = build_dbus_proxy_args(
            "unix:path=/run/user/1000/bus",
            "/tmp/p/bus",
            proxy_bin="/usr/bin/xdg-dbus-proxy",
            sync_fd=9,
            allow_file_chooser=True,
        )
        assert any("FileChooser" in a for a in args_on)

        snw_rules = [r for r in DEFAULT_DBUS_CALL if "StatusNotifierWatcher" in r]
        assert len(snw_rules) == 2
        assert all(r.endswith(".RegisterStatusNotifierItem@/StatusNotifierWatcher") for r in snw_rules)

    def test_dbus_proxy_socketpair_readiness_large_stderr_and_error_paths(self, tmp_path):
        import os
        import socket
        import subprocess
        from unittest.mock import MagicMock, patch
        from bui.core.desktop.dbus_proxy import (
            DBusProxyError,
            DBusProxySession,
            _verify_upstream_dbus_ready,
        )

        fake_proxy = tmp_path / "fake-xdg-dbus-proxy"
        fake_proxy.write_text(
            f"#!{sys.executable}\n"
            "import os, pathlib, sys\n"
            "sock_path = pathlib.Path(sys.argv[2])\n"
            "sys.stderr.write('E' * (131072 + 1024))\n"
            "sys.stderr.flush()\n"
            "sock_path.write_text('ready')\n"
            "fd = int([a.split('=', 1)[1] for a in sys.argv[3:] if a.startswith('--fd=')][0])\n"
            "os.write(fd, b'x')\n"
            "os.read(fd, 1)\n",
            encoding="utf-8",
        )
        fake_proxy.chmod(0o755)
        host_bus = tmp_path / "host-bus"
        host_bus.write_text("bus", encoding="utf-8")
        proxy_dir = tmp_path / "proxy-run"
        proxy_dir.mkdir(mode=0o700)

        with (
            patch("bui.core.desktop.dbus_proxy.find_dbus_proxy", return_value=str(fake_proxy)),
            patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=[str(host_bus)]),
            patch("bui.core.desktop.dbus_proxy._create_proxy_dir", return_value=proxy_dir),
        ):
            session = DBusProxySession.start()
            try:
                assert session.socket_path.exists()
                assert session.process.poll() is None
            finally:
                session.stop()
            assert session.process.poll() == 0

        # Startup timeout when proxy never writes readiness byte
        hang_proxy = tmp_path / "hang-proxy"
        hang_proxy.write_text(
            f"#!{sys.executable}\n"
            "import sys, time\n"
            "sys.stderr.write('still starting\\n')\n"
            "sys.stderr.flush()\n"
            "time.sleep(10)\n",
            encoding="utf-8",
        )
        hang_proxy.chmod(0o755)
        d1 = tmp_path / "run-timeout"
        d1.mkdir(mode=0o700)
        with (
            patch("bui.core.desktop.dbus_proxy.find_dbus_proxy", return_value=str(hang_proxy)),
            patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=[str(host_bus)]),
            patch("bui.core.desktop.dbus_proxy._create_proxy_dir", return_value=d1),
            pytest.raises(DBusProxyError, match="Timed out waiting"),
        ):
            DBusProxySession.start(startup_timeout=0.05)
        assert not d1.exists()

        # Readiness byte written while socket file is missing
        nosock_proxy = tmp_path / "nosock-proxy"
        nosock_proxy.write_text(
            f"#!{sys.executable}\n"
            "import os, sys, time\n"
            "fd = int([a.split('=', 1)[1] for a in sys.argv[3:] if a.startswith('--fd=')][0])\n"
            "os.write(fd, b'x')\n"
            "time.sleep(5)\n",
            encoding="utf-8",
        )
        nosock_proxy.chmod(0o755)
        d2 = tmp_path / "run-nosock"
        d2.mkdir(mode=0o700)
        with (
            patch("bui.core.desktop.dbus_proxy.find_dbus_proxy", return_value=str(nosock_proxy)),
            patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=[str(host_bus)]),
            patch("bui.core.desktop.dbus_proxy._create_proxy_dir", return_value=d2),
            pytest.raises(DBusProxyError, match="socket is missing"),
        ):
            DBusProxySession.start(startup_timeout=1.0)
        assert not d2.exists()

        # Handover + abort_detach_handover + stop() timeout escalation
        r_fd, w_fd = os.pipe()
        os.close(r_fd)
        d3 = tmp_path / "run-abort"
        d3.mkdir(mode=0o700)
        fake_proc = MagicMock()
        fake_proc.poll.return_value = None
        fake_proc.wait.side_effect = [
            subprocess.TimeoutExpired("p", 1.5),
            subprocess.TimeoutExpired("p", 1.0),
            0,
        ]
        fake_proc.stderr = MagicMock()
        sess = DBusProxySession(
            proxy_dir=d3,
            socket_path=d3 / "bus",
            sandbox_socket_path="/run/user/1000/bus",
            process=fake_proc,
            hold_fd=w_fd,
        )
        assert sess.detach_handover() == w_fd
        assert sess.detach_handover() is None
        sess.stop()
        assert d3.exists()
        sess.abort_detach_handover(fd_closed=False)
        sess.abort_detach_handover(fd_closed=False)
        assert sess.hold_fd == w_fd
        sess.stop()
        fake_proc.terminate.assert_called_once()
        fake_proc.kill.assert_called_once()
        assert not d3.exists()

        # _verify_upstream_dbus_ready covers missing, live, and dead AF_UNIX sockets
        with pytest.raises(DBusProxyError, match="not found"):
            _verify_upstream_dbus_ready(f"unix:path={tmp_path / 'nope.sock'}")

        dead_sock_path = tmp_path / "dead.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(dead_sock_path))
        srv.listen(1)
        _verify_upstream_dbus_ready(f"unix:path={dead_sock_path}")
        srv.close()
        with pytest.raises(DBusProxyError, match="not accepting connections"):
            _verify_upstream_dbus_ready(f"unix:path={dead_sock_path}")

        # Early exit with proc.wait TimeoutExpired escalates to terminate/kill
        d4 = tmp_path / "run-early-timeout"
        d4.mkdir(mode=0o700)
        slow_exit_proc = MagicMock()
        slow_exit_proc.wait.side_effect = [
            subprocess.TimeoutExpired("p", 1.0),
            subprocess.TimeoutExpired("p", 1.0),
            -9,
        ]
        with (
            patch("bui.core.desktop.dbus_proxy.find_dbus_proxy", return_value="/usr/bin/xdg-dbus-proxy"),
            patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=[str(host_bus)]),
            patch("bui.core.desktop.dbus_proxy._create_proxy_dir", return_value=d4),
            patch("bui.core.desktop.dbus_proxy.subprocess.Popen", return_value=slow_exit_proc),
            pytest.raises(DBusProxyError, match="exited early"),
        ):
            DBusProxySession.start()
        slow_exit_proc.terminate.assert_called_once()
        slow_exit_proc.kill.assert_called_once()

    def test_parses_semicolon_and_percent_encoded_dbus_addresses(self, tmp_path, monkeypatch):
        from bui.core.desktop.dbus_proxy import get_upstream_dbus_address
        from bui.core.detection import parse_dbus_unix_paths

        sock_file = tmp_path / "my bus"
        sock_file.write_text("bus", encoding="utf-8")
        encoded = str(sock_file).replace(" ", "%20")
        addr = f"unix:abstract=/tmp/nope;unix:path={encoded},guid=1234"
        assert parse_dbus_unix_paths(addr) == [(f"unix:path={encoded},guid=1234", str(sock_file))]

        no_bus_rt = tmp_path / "no-bus-rt"
        no_bus_rt.mkdir(mode=0o700)
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", addr)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(no_bus_rt))
        upstream, resolved_path = get_upstream_dbus_address()
        assert resolved_path == str(sock_file)
        assert upstream.startswith("unix:path=")
