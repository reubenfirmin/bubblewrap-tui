"""Tests for T14 stretch features: Wayland security context and dynamic folder sharing."""

from __future__ import annotations

import array
import os
import socket
import stat
import struct
import threading
from pathlib import Path
from unittest.mock import patch

import pytest

from bui import cli
from bui.core.compartments import create_compartment
from bui.core.detection import DisplayServerInfo
from bui.core.model import SandboxConfig
from bui.core.model.serializers import desktop_to_args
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


class TestNamespaceJoinRemoved:
    """Verify legacy --join and --enable-join flags are removed (#165)."""

    def test_join_and_enable_join_flags_rejected(self):
        from bui.core.launch import parse_launch_args

        with pytest.raises(SystemExit) as exc:
            cli.handle_shell_command(["agents", "--join"], [])
        assert exc.value.code == 2

        with pytest.raises(SystemExit) as exc2:
            parse_launch_args(["agents", "--enable-join", "--", "/bin/sh"])
        assert exc2.value.code == 2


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
