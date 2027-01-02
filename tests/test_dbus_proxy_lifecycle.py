"""Lifecycle and branch-coverage tests for the D-Bus proxy (#229, #278)."""

from __future__ import annotations

import os
import shutil
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from bui.core.desktop import dbus_proxy
from bui.core.desktop.dbus_proxy import (
    DBusProxyError,
    DBusProxySession,
    build_dbus_proxy_args,
    check_dbus_proxy,
    get_effective_call_rules,
    get_upstream_dbus_address,
    validate_dbus_call_rule,
    validate_dbus_name,
)
from bui.core.detection import RuntimeDirError
from bui.core.runtime.detach_holder import spawn_detach_holder
from helpers.dbus_wire import DBusConnection, DBusRemoteError, LocalDBusService
from helpers.dns import fd_count as _fd_count, wait_for as _wait_for


class TestDBusProxyBranchesAndLive:
    """Unit branch coverage + real private dbus-daemon / xdg-dbus-proxy lifecycle."""

    def test_dbus_proxy_validation_and_error_branches(self, tmp_path: Path, monkeypatch) -> None:
        assert isinstance(check_dbus_proxy(), bool)
        with pytest.raises(DBusProxyError):
            validate_dbus_name(123)  # type: ignore[arg-type]
        with pytest.raises(DBusProxyError):
            validate_dbus_call_rule(123)  # type: ignore[arg-type]

        calls = get_effective_call_rules([
            "org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.*@/org/freedesktop/portal/desktop",
            "org.example.Svc=org.example.Svc.Ping",
        ])
        assert (
            calls.count(
                "org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.*@/org/freedesktop/portal/desktop"
            )
            == 1
        )
        assert "org.example.Svc=org.example.Svc.Ping" in calls

        args_nodef = build_dbus_proxy_args(
            "unix:path=/tmp/bus",
            tmp_path / "pbus",
            talk=["org.example.Talk"],
            include_defaults=False,
            proxy_bin="/usr/bin/xdg-dbus-proxy",
        )
        assert "--talk=org.freedesktop.Notifications" not in args_nodef
        assert "--talk=org.example.Talk" in args_nodef

        # get_upstream_dbus_address branches
        with patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=[]):
            with pytest.raises(DBusProxyError):
                get_upstream_dbus_address()
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/custom/bus")
        with patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=["/custom/bus"]):
            assert get_upstream_dbus_address() == ("unix:path=/custom/bus", "/custom/bus")
        monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
        with patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=["/fallback/bus"]):
            assert get_upstream_dbus_address() == ("unix:path=/fallback/bus", "/fallback/bus")

        # _create_proxy_dir normal + fallback + symlink refusal (#305)
        rt = tmp_path / "rt"
        rt.mkdir(mode=0o700)
        with patch("bui.core.desktop.dbus_proxy.get_runtime_dir", return_value=rt):
            pdir = dbus_proxy._create_proxy_dir()
            assert pdir.is_dir() and stat.S_IMODE(pdir.stat().st_mode) == 0o700
            shutil.rmtree(pdir)
        with patch("bui.core.desktop.dbus_proxy.get_runtime_dir", side_effect=RuntimeDirError("missing")):
            pdir2 = dbus_proxy._create_proxy_dir()
            assert pdir2.is_dir()
            shutil.rmtree(pdir2)

        rt_sym = tmp_path / "rt_sym"
        rt_sym.mkdir(mode=0o700)
        evil_target = tmp_path / "evil_target"
        evil_target.mkdir(mode=0o700)
        (rt_sym / "bui").symlink_to(evil_target)
        with patch("bui.core.desktop.dbus_proxy.get_runtime_dir", return_value=rt_sym):
            with pytest.raises(DBusProxyError, match="untrusted path"):
                dbus_proxy._create_proxy_dir()
        assert list(evil_target.iterdir()) == []

    def test_session_popen_failure_timeout_detach_and_force_kill(self, tmp_path: Path) -> None:
        host_bus = tmp_path / "host-bus"
        host_bus.write_text("")

        # 1. Popen OSError closes both pipe FDs and cleans proxy_dir
        pdir_err = tmp_path / "p-err"
        pdir_err.mkdir()
        fds_before = _fd_count()
        with (
            patch("bui.core.desktop.dbus_proxy.find_dbus_proxy", return_value="/bin/true"),
            patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=[str(host_bus)]),
            patch("bui.core.desktop.dbus_proxy._create_proxy_dir", return_value=pdir_err),
            patch("bui.core.desktop.dbus_proxy.subprocess.Popen", side_effect=OSError("exec failed")),
        ):
            with pytest.raises(OSError, match="exec failed"):
                DBusProxySession.start()
        assert not pdir_err.exists()
        assert _fd_count() == fds_before

        # 2. Startup timeout terminates unresponsive proxy, cleans dir, closes FDs
        hang_proxy = tmp_path / "hang-proxy"
        hang_proxy.write_text(f"#!{sys.executable}\nimport signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\ntime.sleep(10)\n")
        hang_proxy.chmod(0o755)
        pdir_to = tmp_path / "p-to"
        pdir_to.mkdir()
        fds_before_to = _fd_count()
        with (
            patch("bui.core.desktop.dbus_proxy.find_dbus_proxy", return_value=str(hang_proxy)),
            patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=[str(host_bus)]),
            patch("bui.core.desktop.dbus_proxy._create_proxy_dir", return_value=pdir_to),
        ):
            with pytest.raises(DBusProxyError, match="Timed out"):
                DBusProxySession.start(startup_timeout=0.15)
        assert not pdir_to.exists()
        assert _fd_count() <= fds_before_to + 1  # allow stderr pipe GC variance only

        # 3. detach_handover idempotent & stop() is no-op; stop() force-kills stubborn proxy
        fake_proc = MagicMock()
        fake_proc.poll.return_value = None
        fake_proc.wait.side_effect = [subprocess.TimeoutExpired(["p"], 1.5), subprocess.TimeoutExpired(["p"], 1.0), 0]
        pdir_stub = tmp_path / "p-stub"
        pdir_stub.mkdir()
        r_fd, w_fd = os.pipe()
        os.close(r_fd)
        sess = DBusProxySession(
            proxy_dir=pdir_stub,
            socket_path=pdir_stub / "bus",
            sandbox_socket_path="/run/user/1000/bus",
            process=fake_proc,
            hold_fd=w_fd,
        )
        sess.stop()
        fake_proc.terminate.assert_called_once()
        fake_proc.kill.assert_called_once()
        assert not pdir_stub.exists()

        # Handover prevents stop() from killing or removing dir
        pdir_ho = tmp_path / "p-ho"
        pdir_ho.mkdir()
        r2, w2 = os.pipe()
        os.close(r2)
        sess2 = DBusProxySession(
            proxy_dir=pdir_ho,
            socket_path=pdir_ho / "bus",
            sandbox_socket_path="/run/user/1000/bus",
            process=MagicMock(),
            hold_fd=w2,
        )
        handed = sess2.detach_handover()
        assert handed == w2
        assert os.get_inheritable(handed) is True
        assert sess2.detach_handover() is None
        sess2.stop()
        assert pdir_ho.exists()
        os.close(handed)

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1",
        reason="Set BUI_TEST_NETWORK=1 to exercise real dbus-daemon and xdg-dbus-proxy",
    )
    def test_real_dbus_daemon_and_xdg_dbus_proxy_lifecycle(self, tmp_path: Path, monkeypatch) -> None:
        dbus_daemon = shutil.which("dbus-daemon")
        xdg_proxy = shutil.which("xdg-dbus-proxy")
        assert dbus_daemon, "dbus-daemon is required when BUI_TEST_NETWORK=1"
        assert xdg_proxy, "xdg-dbus-proxy is required when BUI_TEST_NETWORK=1"

        bus_sock = tmp_path / "host.bus"
        bus_cfg = tmp_path / "session.conf"
        bus_cfg.write_text(
            "<busconfig>\n"
            "  <type>session</type>\n"
            f"  <listen>unix:path={bus_sock}</listen>\n"
            "  <auth>EXTERNAL</auth>\n"
            '  <policy context="default">\n'
            '    <allow send_destination="*" eavesdrop="true"/>\n'
            '    <allow eavesdrop="true"/>\n'
            '    <allow own="*"/>\n'
            "  </policy>\n"
            "</busconfig>\n",
            encoding="utf-8",
        )
        daemon = subprocess.Popen(
            [dbus_daemon, f"--config-file={bus_cfg}", "--nofork", "--nopidfile"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        service: LocalDBusService | None = None
        try:
            assert _wait_for(bus_sock.exists, timeout=3.0)
            service = LocalDBusService(bus_sock, bus_name="org.example.BuiTest")

            # Point dbus_proxy strictly at our private session bus
            monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={bus_sock}")
            monkeypatch.setattr("bui.core.desktop.dbus_proxy.detect_dbus_session", lambda: [str(bus_sock)])
            rt = tmp_path / "rt"
            rt.mkdir(mode=0o700)
            monkeypatch.setattr("bui.core.desktop.dbus_proxy.get_runtime_dir", lambda: rt)

            # 1. Permitted method succeeds; restricted method NEVER reaches service
            sess = DBusProxySession.start(
                call=["org.example.BuiTest=org.example.BuiTest.Allowed.Ping"],
            )
            try:
                assert sess.socket_path.exists()
                conn = DBusConnection(sess.socket_path, timeout=3.0)
                try:
                    res = conn.call_method(
                        "org.example.BuiTest",
                        "/org/example/BuiTest",
                        "org.example.BuiTest.Allowed",
                        "Ping",
                    )
                    assert res == "pong"
                    with pytest.raises(DBusRemoteError):
                        conn.call_method(
                            "org.example.BuiTest",
                            "/org/example/BuiTest",
                            "org.example.BuiTest.Restricted",
                            "Secret",
                        )
                    with pytest.raises(DBusRemoteError):
                        conn.call_method(
                            "org.freedesktop.systemd1",
                            "/org/freedesktop/systemd1",
                            "org.freedesktop.systemd1.Manager",
                            "ListUnits",
                        )
                finally:
                    conn.close()

                calls = service.received_calls
                assert ("org.example.BuiTest.Allowed", "Ping", "/org/example/BuiTest") in calls
                assert not any(iface.endswith(".Restricted") for iface, _m, _p in calls)
            finally:
                # 2. Foreground stop exits cleanly and removes socket & dir
                proxy_dir = sess.proxy_dir
                sock_path = sess.socket_path
                sess.stop()
                assert sess.process.poll() == 0
                assert not sock_path.exists()
                assert not proxy_dir.exists()

            # 3. Readiness failure (nonexistent AND dead/stale upstream sockets)
            missing_bus = tmp_path / "does-not-exist.bus"
            monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={missing_bus}")
            monkeypatch.setattr("bui.core.desktop.dbus_proxy.detect_dbus_session", lambda: [str(missing_bus)])
            fds_before = _fd_count()
            unexpected_sess = None
            try:
                with pytest.raises(DBusProxyError):
                    unexpected_sess = DBusProxySession.start(startup_timeout=1.5)
            finally:
                if unexpected_sess is not None:
                    unexpected_sess.stop()
            assert list((rt / "bui").glob("dbus-*")) == []
            assert _fd_count() == fds_before

            dead_bus = tmp_path / "dead.bus"
            dead_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            dead_srv.bind(str(dead_bus))
            dead_srv.close()
            monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={dead_bus}")
            monkeypatch.setattr("bui.core.desktop.dbus_proxy.detect_dbus_session", lambda: [str(dead_bus)])
            unexpected_sess2 = None
            try:
                with pytest.raises(DBusProxyError, match="not accepting"):
                    unexpected_sess2 = DBusProxySession.start(startup_timeout=1.5)
            finally:
                if unexpected_sess2 is not None:
                    unexpected_sess2.stop()
            assert list((rt / "bui").glob("dbus-*")) == []
            assert _fd_count() == fds_before

            # 4. Detached handover via detach_holder keeps proxy alive until sandbox exits
            monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={bus_sock}")
            monkeypatch.setattr("bui.core.desktop.dbus_proxy.detect_dbus_session", lambda: [str(bus_sock)])
            sess_det = DBusProxySession.start(
                call=["org.example.BuiTest=org.example.BuiTest.Allowed.Ping"],
            )
            child = subprocess.Popen(["/bin/sleep", "30"])
            holder = None
            try:
                hold_fd = sess_det.detach_handover()
                assert hold_fd is not None
                sess_det.stop()  # must be a no-op after handover
                assert sess_det.process.poll() is None

                holder = spawn_detach_holder(
                    child.pid,
                    hold_fds=(hold_fd,),
                    cleanup_paths=(str(sess_det.proxy_dir),),
                )
                os.close(hold_fd)
                assert holder is not None

                # Proxy stays alive and serves calls while child lives
                conn2 = DBusConnection(sess_det.socket_path, timeout=3.0)
                try:
                    assert conn2.call_method(
                        "org.example.BuiTest",
                        "/org/example/BuiTest",
                        "org.example.BuiTest.Allowed",
                        "Ping",
                    ) == "pong"
                finally:
                    conn2.close()

                # Exiting child triggers detach_holder -> closes hold FD -> proxy exits -> dir removed
                child.terminate()
                child.wait(timeout=2.0)
                assert holder.wait(timeout=3.0) == 0
                assert _wait_for(lambda: sess_det.process.poll() is not None, timeout=3.0)
                assert not sess_det.socket_path.exists()
                assert not sess_det.proxy_dir.exists()
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=2.0)
                if holder is not None and holder.poll() is None:
                    holder.kill()
                    holder.wait(timeout=2.0)
                if sess_det.process.poll() is None:
                    sess_det.process.kill()
                    sess_det.process.wait(timeout=2.0)
        finally:
            if service is not None:
                service.stop()
            if daemon.poll() is None:
                daemon.terminate()
                try:
                    daemon.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=2.0)
            if daemon.stderr:
                daemon.stderr.close()

    def test_live_default_dbus_policy_blocks_coowned_privileged_interface_and_unique_name_305(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """Live regression (#305 / C-01): a single host bus connection owning BOTH
        org.freedesktop.Notifications and org.kde.PlasmaShell cannot be invoked on
        org.kde.PlasmaShell (via well-known name OR unique :1.x ID) or wrong object path."""
        dbus_daemon = shutil.which("dbus-daemon")
        xdg_proxy = shutil.which("xdg-dbus-proxy")
        if not dbus_daemon or not xdg_proxy:
            pytest.skip("dbus-daemon or xdg-dbus-proxy unavailable")

        bus_sock = tmp_path / "c01-host.bus"
        bus_cfg = tmp_path / "c01-session.conf"
        bus_cfg.write_text(
            "<busconfig>\n"
            "  <type>session</type>\n"
            f"  <listen>unix:path={bus_sock}</listen>\n"
            "  <auth>EXTERNAL</auth>\n"
            '  <policy context="default">\n'
            '    <allow send_destination="*" eavesdrop="true"/>\n'
            '    <allow eavesdrop="true"/>\n'
            '    <allow own="*"/>\n'
            "  </policy>\n"
            "</busconfig>\n",
            encoding="utf-8",
        )
        daemon = subprocess.Popen(
            [dbus_daemon, f"--config-file={bus_cfg}", "--nofork", "--nopidfile"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        service: LocalDBusService | None = None
        sess: DBusProxySession | None = None
        try:
            assert _wait_for(bus_sock.exists, timeout=3.0)
            service = LocalDBusService(
                bus_sock,
                bus_name="org.freedesktop.Notifications",
                extra_names=("org.kde.PlasmaShell",),
            )
            owner_unique = service.unique_name
            assert owner_unique.startswith(":")

            monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={bus_sock}")
            monkeypatch.setattr("bui.core.desktop.dbus_proxy.detect_dbus_session", lambda: [str(bus_sock)])
            rt = tmp_path / "rt"
            rt.mkdir(mode=0o700)
            monkeypatch.setattr("bui.core.desktop.dbus_proxy.get_runtime_dir", lambda: rt)

            # Start with default bui filtered policy (ZERO --talk= rules!)
            sess = DBusProxySession.start()
            conn = DBusConnection(sess.socket_path, timeout=3.0)
            try:
                # 1. Scoped Notification method on exact object path succeeds
                res = conn.call_method(
                    "org.freedesktop.Notifications",
                    "/org/freedesktop/Notifications",
                    "org.freedesktop.Notifications",
                    "GetServerInformation",
                )
                assert res == "test-notifyd"

                # 2. Privileged co-owned interface rejected via well-known name
                with pytest.raises(DBusRemoteError):
                    conn.call_method(
                        "org.kde.PlasmaShell",
                        "/PlasmaShell",
                        "org.kde.PlasmaShell",
                        "evaluateScript",
                    )

                # 3. Privileged co-owned interface ALSO rejected via owner's unique :1.x ID
                with pytest.raises(DBusRemoteError):
                    conn.call_method(
                        owner_unique,
                        "/PlasmaShell",
                        "org.kde.PlasmaShell",
                        "evaluateScript",
                    )

                # 4. Notifications interface at a different object path is ALSO rejected
                with pytest.raises(DBusRemoteError):
                    conn.call_method(
                        "org.freedesktop.Notifications",
                        "/WrongPath",
                        "org.freedesktop.Notifications",
                        "GetServerInformation",
                    )
            finally:
                conn.close()

            assert ("org.freedesktop.Notifications", "GetServerInformation", "/org/freedesktop/Notifications") in service.received_calls
            assert not any(iface == "org.kde.PlasmaShell" for iface, _m, _p in service.received_calls)
            assert not any(path == "/WrongPath" for _i, _m, path in service.received_calls)
        finally:
            if sess is not None:
                sess.stop()
            if service is not None:
                service.stop()
            if daemon.poll() is None:
                daemon.terminate()
                try:
                    daemon.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=2.0)
            if daemon.stderr:
                daemon.stderr.close()

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1",
        reason="Set BUI_TEST_NETWORK=1 to exercise real dbus-daemon and xdg-dbus-proxy",
    )
    def test_live_notifications_policy_blocks_activation_token_and_close_notification_351(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """Live (#351 / F-07): Default D-Bus proxy policy denies CloseNotification and
        never delivers org.freedesktop.Notifications.ActivationToken broadcast signals."""
        from helpers.dbus_wire import FIELD_INTERFACE, FIELD_MEMBER, MSG_SIGNAL

        dbus_daemon = shutil.which("dbus-daemon")
        xdg_proxy = shutil.which("xdg-dbus-proxy")
        if not dbus_daemon or not xdg_proxy:
            pytest.skip("dbus-daemon or xdg-dbus-proxy unavailable")

        bus_sock = tmp_path / "f07-host.bus"
        bus_cfg = tmp_path / "f07-session.conf"
        bus_cfg.write_text(
            "<busconfig>\n"
            "  <type>session</type>\n"
            f"  <listen>unix:path={bus_sock}</listen>\n"
            "  <auth>EXTERNAL</auth>\n"
            '  <policy context="default">\n'
            '    <allow send_destination="*" eavesdrop="true"/>\n'
            '    <allow eavesdrop="true"/>\n'
            '    <allow own="*"/>\n'
            "  </policy>\n"
            "</busconfig>\n",
            encoding="utf-8",
        )
        daemon = subprocess.Popen(
            [dbus_daemon, f"--config-file={bus_cfg}", "--nofork", "--nopidfile"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        service: LocalDBusService | None = None
        sess: DBusProxySession | None = None
        try:
            assert _wait_for(bus_sock.exists, timeout=3.0)
            service = LocalDBusService(bus_sock, bus_name="org.freedesktop.Notifications")

            monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={bus_sock}")
            monkeypatch.setattr("bui.core.desktop.dbus_proxy.detect_dbus_session", lambda: [str(bus_sock)])
            rt = tmp_path / "rt351"
            rt.mkdir(mode=0o700)
            monkeypatch.setattr("bui.core.desktop.dbus_proxy.get_runtime_dir", lambda: rt)

            sess = DBusProxySession.start()
            proxied = DBusConnection(sess.socket_path, timeout=3.0)
            host_listener = DBusConnection(bus_sock, timeout=3.0)
            try:
                # 1. Allowed methods (GetServerInformation, GetCapabilities, Notify) succeed
                assert proxied.call_method(
                    "org.freedesktop.Notifications",
                    "/org/freedesktop/Notifications",
                    "org.freedesktop.Notifications",
                    "GetServerInformation",
                ) == "test-notifyd"
                assert proxied.call_method(
                    "org.freedesktop.Notifications",
                    "/org/freedesktop/Notifications",
                    "org.freedesktop.Notifications",
                    "GetCapabilities",
                ) == "ok:GetCapabilities"
                assert proxied.call_method(
                    "org.freedesktop.Notifications",
                    "/org/freedesktop/Notifications",
                    "org.freedesktop.Notifications",
                    "Notify",
                ) == "ok:Notify"

                # 2. CloseNotification is DENIED by xdg-dbus-proxy and never reaches the service
                with pytest.raises(DBusRemoteError):
                    proxied.call_method(
                        "org.freedesktop.Notifications",
                        "/org/freedesktop/Notifications",
                        "org.freedesktop.Notifications",
                        "CloseNotification",
                        signature="u",
                        body_args=(42,),
                    )
                assert not any(member == "CloseNotification" for _i, member, _p in service.received_calls)

                # 3. Register signal match on both host listener and proxied sandbox client
                match_rule = "type='signal',interface='org.freedesktop.Notifications',member='ActivationToken'"
                host_listener.call_method(
                    "org.freedesktop.DBus",
                    "/org/freedesktop/DBus",
                    "org.freedesktop.DBus",
                    "AddMatch",
                    signature="s",
                    body_args=(match_rule,),
                )
                proxied.call_method(
                    "org.freedesktop.DBus",
                    "/org/freedesktop/DBus",
                    "org.freedesktop.DBus",
                    "AddMatch",
                    signature="s",
                    body_args=(match_rule,),
                )

                # Host notification daemon broadcasts ActivationToken for another host app
                service.emit_signal(
                    "/org/freedesktop/Notifications",
                    "org.freedesktop.Notifications",
                    "ActivationToken",
                    signature="us",
                    body_args=(7, "secret-wayland-activation-token"),
                )

                # Host listener DOES receive the ActivationToken broadcast (proving signal was emitted)
                host_got_signal = False
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    msg = host_listener.recv_message(timeout=0.2)
                    if (
                        msg is not None
                        and msg["type"] == MSG_SIGNAL
                        and msg["headers"].get(FIELD_INTERFACE) == "org.freedesktop.Notifications"
                        and msg["headers"].get(FIELD_MEMBER) == "ActivationToken"
                    ):
                        host_got_signal = True
                        break
                assert host_got_signal, "Host listener did not receive emitted ActivationToken signal"

                # Sandboxed proxied client MUST NOT receive ActivationToken
                proxied_msg = proxied.recv_message(timeout=0.4)
                assert not (
                    proxied_msg is not None
                    and proxied_msg["type"] == MSG_SIGNAL
                    and proxied_msg["headers"].get(FIELD_MEMBER) == "ActivationToken"
                ), f"Sandboxed client harvested ActivationToken broadcast: {proxied_msg}"
            finally:
                proxied.close()
                host_listener.close()
        finally:
            if sess is not None:
                sess.stop()
            if service is not None:
                service.stop()
            if daemon.poll() is None:
                daemon.terminate()
                try:
                    daemon.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=2.0)
            if daemon.stderr:
                daemon.stderr.close()
