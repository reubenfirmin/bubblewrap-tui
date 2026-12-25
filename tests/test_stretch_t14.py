"""Tests for T14 stretch features: namespace joining, Wayland security context, and dynamic folder sharing."""

from __future__ import annotations

import array
import os
import socket
import stat
import struct
import sys
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from bui import cli
from bui.core.bwrap import BubblewrapSerializer
from bui.core.compartments import create_compartment
from bui.core.detection import DisplayServerInfo
from bui.core.model import SandboxConfig
from bui.core.model.serializers import desktop_to_args
from bui.core.runtime.join import (
    SANDBOX_JOIN_DIR,
    SANDBOX_JOIN_HELPER,
    SANDBOX_JOIN_SOCKET,
    NamespaceJoinClient,
    NamespaceJoinError,
    build_nsenter_command,
    join_running_instance,
)
from bui.core.runtime.join_helper import serve_join_socket
from bui.core.runtime.registry import RunningInstance, register_running_instance
from bui.core.desktop.shared_folders import (
    DOCUMENT_PORTAL_DBUS_TALK,
    SharedFolderBridge,
    SharedFolderError,
    detect_document_portal,
    get_document_portal_dbus_rules,
)
from bui.core.desktop.wayland_security import (
    SECURITY_CONTEXT_INTERFACE,
    WaylandSecurityContextSession,
    _wl_pack_msg,
    _wl_pack_string,
    _wl_unpack_string,
    detect_wayland_security_context,
)
from bui.core.runtime_bindings import RuntimeBindings


class TestSharedNamespaceJoining:
    """Verify Bubblejail-style join_helper.py + NamespaceJoinClient + nsenter fallback + CLI."""

    def test_join_helper_exec_passes_stdio_and_returns_exit_code(self, tmp_path):
        sock_path = tmp_path / "join.sock"

        # Run helper with a short-lived primary command we terminate via sleep
        server_thread = threading.Thread(
            target=serve_join_socket,
            args=(sock_path, [sys.executable, "-c", "import time; time.sleep(10)"]),
            daemon=True,
        )
        server_thread.start()

        deadline = time.monotonic() + 3.0
        while not sock_path.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert sock_path.exists()
        assert stat.S_IMODE(sock_path.stat().st_mode) == 0o600

        client = NamespaceJoinClient(sock_path)
        pong = client.ping()
        assert pong["ok"] is True

        # Execute a command passing real pipes via SCM_RIGHTS
        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        err_r, err_w = os.pipe()
        try:
            os.write(in_w, b"hello-from-host\n")
            os.close(in_w)
            in_w = -1

            code = client.run(
                [
                    sys.executable,
                    "-c",
                    (
                        "import os, sys; "
                        "data = sys.stdin.read().strip(); "
                        "print(f'OUT:{data}:{os.environ.get(\"BUI_JOIN_TEST\")}'); "
                        "print('ERR:ok', file=sys.stderr); "
                        "sys.exit(7)"
                    ),
                ],
                use_pty=False,
                cwd=str(tmp_path),
                env={"BUI_JOIN_TEST": "yes"},
                stdio_fds=(in_r, out_w, err_w),
            )
        finally:
            if in_w >= 0:
                os.close(in_w)
            os.close(in_r)
            os.close(out_w)
            os.close(err_w)

        stdout_data = os.read(out_r, 4096).decode()
        stderr_data = os.read(err_r, 4096).decode()
        os.close(out_r)
        os.close(err_r)

        assert code == 7
        assert "OUT:hello-from-host:yes" in stdout_data
        assert "ERR:ok" in stderr_data

    def test_bwrap_serializer_mounts_join_helper_ro_and_wraps_command(self, tmp_path):
        join_dir = tmp_path / "inst1.join.d"
        join_dir.mkdir()
        helper_src = Path(__file__).parent.parent / "src" / "bui" / "core" / "runtime" / "join_helper.py"

        cfg = SandboxConfig(command=["/bin/bash", "-i"])
        cmd = BubblewrapSerializer(cfg).serialize(
            runtime_bindings=RuntimeBindings(
                join_dir=str(join_dir),
                join_helper=str(helper_src),
            )
        )

        # Helper dir mounted RW, helper script mounted RO so sandbox cannot tamper with it
        assert ["--bind", str(join_dir), SANDBOX_JOIN_DIR] == cmd[cmd.index("--bind") : cmd.index("--bind") + 3]
        ro_idx = cmd.index(SANDBOX_JOIN_HELPER)
        assert cmd[ro_idx - 2] == "--ro-bind"
        assert cmd[ro_idx - 1] == str(helper_src)

        sep = cmd.index("--")
        wrapped = cmd[sep + 1 :]
        assert wrapped[0] in ("/usr/bin/python3", "python3")
        assert wrapped[1:6] == ["-I", SANDBOX_JOIN_HELPER, "--socket", SANDBOX_JOIN_SOCKET, "--"]
        assert wrapped[6:] == ["/bin/bash", "-i"]

    def test_join_client_caps_response_size_and_rejects_raw_tty_without_pty(self, tmp_path):
        sock_path = tmp_path / "evil.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(2)

        def _flood_server():
            conn, _ = srv.accept()
            with conn:
                conn.recvmsg(4096, socket.CMSG_SPACE(16))
                try:
                    # Stream >64 KiB without newline to simulate hostile sandbox DoS
                    conn.sendall(b"A" * 80000)
                except OSError:
                    pass

        t = threading.Thread(target=_flood_server, daemon=True)
        t.start()
        try:
            in_r, in_w = os.pipe()
            out_r, out_w = os.pipe()
            err_r, err_w = os.pipe()
            try:
                client = NamespaceJoinClient(sock_path)
                with pytest.raises(NamespaceJoinError, match="byte limit"):
                    client.run(["id"], use_pty=False, stdio_fds=(in_r, out_w, err_w))
            finally:
                for fd in (in_r, in_w, out_r, out_w, err_r, err_w):
                    os.close(fd)
        finally:
            t.join(timeout=2)
            srv.close()

        # Under --no-pty, passing a raw host TTY FD must be rejected (TIOCSTI defense)
        class _FakeStream:
            def __init__(self, fd: int) -> None:
                self._fd = fd

            def fileno(self) -> int:
                return self._fd

        with patch("bui.core.runtime.join.sys.stdin", _FakeStream(0)), \
             patch("bui.core.runtime.join.sys.stdout", _FakeStream(1)), \
             patch("bui.core.runtime.join.sys.stderr", _FakeStream(2)), \
             patch("bui.core.runtime.join.os.isatty", return_value=True):
            with pytest.raises(NamespaceJoinError, match="raw host TTY"):
                NamespaceJoinClient(sock_path).run(["id"], use_pty=False)

    def test_nsenter_fallback_and_cli_shell_join(self, tmp_path):
        rdir = tmp_path / "running"
        rdir.mkdir()
        inst = RunningInstance(
            instance_id="j1",
            compartment="agents",
            command=["pi"],
            root_pid=os.getpid(),
            child_pid=4242,
        )
        register_running_instance(inst, running_dir=rdir)

        ns_cmd = build_nsenter_command(inst, ["/bin/sh"], nsenter_bin="/usr/bin/nsenter")
        assert ns_cmd[:4] == ["/usr/bin/nsenter", "--user", "--mount", "--pid"]
        assert "--target" in ns_cmd and "4242" in ns_cmd
        assert ns_cmd[-2:] == ["--", "/bin/sh"]

        # Without nsenter binary and without join_socket -> actionable error
        with pytest.raises(NamespaceJoinError, match="--enable-join"):
            build_nsenter_command(inst, ["/bin/sh"], nsenter_bin="")

        # CLI `bui shell agents --join -- id` dispatches to join_running_instance
        with patch("bui.core.runtime.join.join_running_instance", return_value=0) as mock_join:
            with pytest.raises(SystemExit) as exc:
                cli.handle_shell_command(["agents", "--join", "--no-pty"], ["id"], running_dir=rdir)
            assert exc.value.code == 0
            mock_join.assert_called_once()
            assert mock_join.call_args[0][0].instance_id == "j1"
            assert mock_join.call_args[0][1] == ["id"]
            assert mock_join.call_args.kwargs["use_pty"] is False


class _MockWaylandCompositor:
    """Minimal Wayland wire-protocol server supporting optional wp_security_context_manager_v1."""

    def __init__(self, socket_path: Path, *, advertise_security_context: bool = True) -> None:
        self.socket_path = socket_path
        self.advertise_security_context = advertise_security_context
        self.received_fds: list[int] = []
        self.received_engine: str | None = None
        self.received_app_id: str | None = None
        self.received_instance_id: str | None = None
        self.committed: bool = False
        self._stop = False
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(str(socket_path))
        self._srv.listen(4)
        self._srv.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop = True
        self._thread.join(timeout=2)
        self._srv.close()
        for fd in self.received_fds:
            try:
                os.close(fd)
            except OSError:
                pass
        self.socket_path.unlink(missing_ok=True)

    def _serve(self) -> None:
        while not self._stop:
            try:
                conn, _ = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(1.0)
                buf = b""
                while not self._stop:
                    try:
                        fds = array.array("i")
                        data, anc, _, _ = conn.recvmsg(4096, socket.CMSG_SPACE(4 * fds.itemsize))
                        for lvl, typ, cdata in anc:
                            if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                                usable = len(cdata) - (len(cdata) % fds.itemsize)
                                fds.frombytes(cdata[:usable])
                                self.received_fds.extend(fds)
                    except (TimeoutError, OSError):
                        break
                    if not data:
                        break
                    buf += data
                    while len(buf) >= 8:
                        obj_id, size_op = struct.unpack_from("<II", buf, 0)
                        size = size_op >> 16
                        opcode = size_op & 0xFFFF
                        if len(buf) < size:
                            break
                        payload = buf[8:size]
                        buf = buf[size:]

                        # wl_display.get_registry(new_id)
                        if obj_id == 1 and opcode == 1:
                            reg_id = struct.unpack_from("<I", payload, 0)[0]
                            g1 = struct.pack("<I", 1) + _wl_pack_string("wl_compositor") + struct.pack("<I", 5)
                            conn.sendall(_wl_pack_msg(reg_id, 0, g1))
                            if self.advertise_security_context:
                                g2 = (
                                    struct.pack("<I", 7)
                                    + _wl_pack_string(SECURITY_CONTEXT_INTERFACE)
                                    + struct.pack("<I", 1)
                                )
                                conn.sendall(_wl_pack_msg(reg_id, 0, g2))
                        # wl_display.sync(callback_id)
                        elif obj_id == 1 and opcode == 0:
                            cb_id = struct.unpack_from("<I", payload, 0)[0]
                            conn.sendall(_wl_pack_msg(cb_id, 0, struct.pack("<I", 1)))
                        # wp_security_context_v1 requests (obj_id == 5)
                        elif obj_id == 5:
                            if opcode == 1:
                                self.received_engine, _ = _wl_unpack_string(payload, 0)
                            elif opcode == 2:
                                self.received_app_id, _ = _wl_unpack_string(payload, 0)
                            elif opcode == 3:
                                self.received_instance_id, _ = _wl_unpack_string(payload, 0)
                            elif opcode == 4:
                                self.committed = True


class TestWaylandSecurityContext:
    """Verify wp_security_context_v1 detection, socket creation, fallback, and bwrap wiring."""

    def test_detect_and_create_security_context_session(self, tmp_path):
        wl_sock = tmp_path / "wayland-0"
        comp = _MockWaylandCompositor(wl_sock, advertise_security_context=True)
        comp.start()
        try:
            supported, global_name = detect_wayland_security_context(wl_sock)
            assert supported is True
            assert global_name == 7

            session = WaylandSecurityContextSession.start(
                app_id="ai-gui",
                instance_id="abc123",
                wayland_socket=wl_sock,
                socket_dir=tmp_path / "sec",
            )
            assert session is not None
            assert session.socket_path.exists()
            assert stat.S_IMODE(session.socket_path.stat().st_mode) == 0o600
            assert len(comp.received_fds) == 2
            assert comp.received_engine == "bui"
            assert comp.received_app_id == "ai-gui"
            assert comp.received_instance_id == "abc123"
            assert comp.committed is True

            # Verify stop() closes close_fd (read end sees EOF) and deletes socket
            close_r_fd = comp.received_fds[1]
            session.stop()
            assert not session.socket_path.exists()
            assert os.read(close_r_fd, 16) == b""
        finally:
            comp.stop()

    def test_fallback_when_compositor_lacks_security_context(self, tmp_path):
        wl_sock = tmp_path / "wayland-0"
        comp = _MockWaylandCompositor(wl_sock, advertise_security_context=False)
        comp.start()
        try:
            supported, global_name = detect_wayland_security_context(wl_sock)
            assert supported is False
            assert global_name is None

            session = WaylandSecurityContextSession.start(
                app_id="ai-gui",
                instance_id="abc123",
                wayland_socket=wl_sock,
                socket_dir=tmp_path / "sec",
            )
            assert session is None
        finally:
            comp.stop()

    def test_desktop_to_args_replaces_raw_wayland_socket_with_security_context(self, tmp_path, monkeypatch):
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-1")
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))

        fake_display = DisplayServerInfo(
            type="wayland",
            paths=[str(tmp_path / "wayland-1"), str(tmp_path / "wayland-1.lock")],
            env_vars=["WAYLAND_DISPLAY", "XDG_RUNTIME_DIR"],
        )
        cfg = SandboxConfig(command=["app"])
        cfg.desktop.allow_display = True
        cfg.desktop.prefer_wayland = True

        with patch("bui.core.detection.detect_display_server", return_value=fake_display):
            args = desktop_to_args(
                cfg._desktop_group,
                wayland_security_socket="/run/user/1000/bui/wayland/sec.sock",
                wayland_sandbox_path=f"{tmp_path}/wayland-0",
                wayland_display_name="wayland-0",
            )

        assert "--bind" in args
        assert "/run/user/1000/bui/wayland/sec.sock" in args
        assert f"{tmp_path}/wayland-0" in args
        # Raw host wayland-1 socket MUST NOT be mounted
        assert str(tmp_path / "wayland-1") not in args
        assert str(tmp_path / "wayland-1.lock") not in args
        wl_idx = args.index("WAYLAND_DISPLAY")
        assert args[wl_idx + 1] == "wayland-0"


class TestDynamicFolderSharingPrototype:
    """Verify xdg-document-portal detection and SharedFolderBridge staging."""

    def test_detect_document_portal_and_dbus_rules(self, tmp_path):
        assert detect_document_portal(runtime_dir=tmp_path).available is False
        (tmp_path / "doc").mkdir()
        st = detect_document_portal(runtime_dir=tmp_path)
        assert st.available is True
        assert st.mount_path == tmp_path / "doc"
        assert tuple(get_document_portal_dbus_rules()) == DOCUMENT_PORTAL_DBUS_TALK

    def test_shared_folder_bridge_share_list_and_unshare(self, tmp_path):
        comp_root = tmp_path / "compartments"
        create_compartment("agents", base_dir=comp_root)
        bridge = SharedFolderBridge("agents", base_dir=comp_root)

        # Share a single file read-only
        src_file = tmp_path / "notes.txt"
        src_file.write_text("secret notes")
        staged_file = bridge.share_path(src_file, readonly=True)
        assert staged_file.read_text() == "secret notes"
        assert (staged_file.stat().st_mode & 0o222) == 0

        # Share a directory read-only
        src_dir = tmp_path / "repo"
        src_dir.mkdir()
        (src_dir / "main.py").write_text("print('hi')\n")
        staged_dir = bridge.share_path(src_dir, name="my-repo", readonly=True)
        assert (staged_dir / "main.py").read_text() == "print('hi')\n"
        assert bridge.list_shared() == ["my-repo", "notes.txt"]

        # Duplicate name and traversal names rejected
        with pytest.raises(SharedFolderError, match="already exists"):
            bridge.share_path(src_file)
        with pytest.raises(SharedFolderError, match="Invalid share entry name"):
            bridge.share_path(src_file, name="../escape")

        # Unshare both cleanly (including read-only directory)
        assert bridge.unshare_path("notes.txt") is True
        assert bridge.unshare_path("my-repo") is True
        assert bridge.unshare_path("missing") is False
        assert bridge.list_shared() == []
