"""Wayland ``wp_security_context_v1`` detection and sandbox socket creation (T14).

Pure Python stdlib implementation of the minimal Wayland wire-protocol subset
required to:
1. Query ``wl_display.get_registry`` + ``wl_display.sync`` to detect whether
   the host compositor advertises ``wp_security_context_manager_v1``.
2. Bind ``wp_security_context_manager_v1``, call ``create_listener`` passing a
   listening Unix socket FD and lifecycle ``close_fd`` over ``SCM_RIGHTS``,
   tag the context with ``sandbox_engine="bui"``, ``app_id``, and
   ``instance_id``, and commit it.

When supported by the compositor (e.g. Sway >= 1.9, Hyprland, wlroots, KWin,
Mutter >= 46), clients connecting via the created socket are flagged as
sandboxed so the compositor blocks privileged protocols (screencopy, virtual
input, global shortcuts, etc.).
"""

from __future__ import annotations

import array
import logging
import os
import socket
import struct
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from bui.core.detection import RuntimeDirError, get_runtime_dir
from bui.core.fileutils import ensure_private_dir, get_private_runtime_fallback_dir

log = logging.getLogger(__name__)

# Wayland object IDs used during our short-lived setup connection
_WL_DISPLAY_ID = 1
_WL_REGISTRY_ID = 2
_WL_SYNC_CB_ID = 3
_SEC_CTX_MGR_ID = 4
_SEC_CTX_ID = 5
_WL_COMMIT_SYNC_CB_ID = 6

# Opcodes (requests)
_WL_DISPLAY_SYNC = 0
_WL_DISPLAY_GET_REGISTRY = 1
_WL_REGISTRY_BIND = 0
_SEC_MGR_DESTROY = 0
_SEC_MGR_CREATE_LISTENER = 1
_SEC_CTX_DESTROY = 0
_SEC_CTX_SET_SANDBOX_ENGINE = 1
_SEC_CTX_SET_APP_ID = 2
_SEC_CTX_SET_INSTANCE_ID = 3
_SEC_CTX_COMMIT = 4

# Opcodes (events)
_WL_DISPLAY_ERROR = 0
_WL_REGISTRY_GLOBAL = 0
_WL_CALLBACK_DONE = 0

SECURITY_CONTEXT_INTERFACE = "wp_security_context_manager_v1"


from bui.core.model.errors import BuiError


class WaylandSecurityContextError(BuiError):
    """Raised when communicating with Wayland wp_security_context_v1 fails."""


_MAX_WL_STRING_BYTES = 4096
# Wire header packs size in upper 16 bits (max 65535, 4-byte aligned -> 65532, #338)
_MAX_WL_MSG_BYTES = 65532
_MAX_WL_BUFFER_BYTES = 256 * 1024


def _wl_pack_string(s: str) -> bytes:
    if "\x00" in s:
        raise WaylandSecurityContextError("Wayland string metadata must not contain NUL bytes")
    raw_bytes = s.encode("utf-8")
    if len(raw_bytes) >= _MAX_WL_STRING_BYTES:
        raise WaylandSecurityContextError(
            f"Wayland string metadata exceeds {_MAX_WL_STRING_BYTES - 1} bytes"
        )
    raw = raw_bytes + b"\x00"
    padded_len = (len(raw) + 3) & ~3
    return struct.pack("<I", len(raw)) + raw + (b"\x00" * (padded_len - len(raw)))


def _wl_unpack_string(buf: bytes, offset: int) -> tuple[str, int]:
    if offset < 0 or offset + 4 > len(buf):
        raise WaylandSecurityContextError("Truncated Wayland string length header")
    (length,) = struct.unpack_from("<I", buf, offset)
    offset += 4
    if length == 0 or length > _MAX_WL_STRING_BYTES:
        raise WaylandSecurityContextError(f"Invalid Wayland string length: {length}")
    padded = (length + 3) & ~3
    if offset + padded > len(buf):
        raise WaylandSecurityContextError("Truncated Wayland string payload")
    raw = buf[offset : offset + length - 1]
    return raw.decode("utf-8", errors="replace"), offset + padded


def _wl_pack_msg(obj_id: int, opcode: int, payload: bytes = b"") -> bytes:
    size = 8 + len(payload)
    if size > _MAX_WL_MSG_BYTES:
        raise WaylandSecurityContextError(f"Wayland message exceeds {_MAX_WL_MSG_BYTES} bytes")
    header = struct.pack("<II", obj_id, (size << 16) | (opcode & 0xFFFF))
    return header + payload


def _read_until_callback_done(
    sock: socket.socket,
    callback_id: int,
) -> list[tuple[int, str, int]]:
    """Read Wayland events until ``wl_callback::done`` for ``callback_id``."""
    globals_found: list[tuple[int, str, int]] = []
    buf = b""

    while True:
        while len(buf) >= 8:
            obj_id, size_op = struct.unpack_from("<II", buf, 0)
            size = size_op >> 16
            opcode = size_op & 0xFFFF
            if size < 8 or size > _MAX_WL_MSG_BYTES:
                raise WaylandSecurityContextError(f"Malformed Wayland message size: {size}")
            if len(buf) < size:
                break
            payload = buf[8:size]
            buf = buf[size:]

            if obj_id == _WL_DISPLAY_ID and opcode == _WL_DISPLAY_ERROR:
                if len(payload) < 12:
                    raise WaylandSecurityContextError("Truncated wl_display::error event")
                err_obj, err_code = struct.unpack_from("<II", payload, 0)
                err_msg, _ = _wl_unpack_string(payload, 8)
                raise WaylandSecurityContextError(
                    f"Wayland protocol error on object {err_obj} (code {err_code}): {err_msg}"
                )
            elif obj_id == _WL_REGISTRY_ID and opcode == _WL_REGISTRY_GLOBAL:
                if len(payload) < 12:
                    raise WaylandSecurityContextError("Truncated wl_registry::global event")
                name = struct.unpack_from("<I", payload, 0)[0]
                iface, next_off = _wl_unpack_string(payload, 4)
                if next_off + 4 > len(payload):
                    raise WaylandSecurityContextError("Truncated wl_registry::global version field")
                version = struct.unpack_from("<I", payload, next_off)[0]
                globals_found.append((name, iface, version))
            elif obj_id == callback_id and opcode == _WL_CALLBACK_DONE:
                return globals_found

        chunk = sock.recv(4096)
        if not chunk:
            raise WaylandSecurityContextError("Wayland compositor closed connection unexpectedly")
        if len(buf) + len(chunk) > _MAX_WL_BUFFER_BYTES:
            raise WaylandSecurityContextError("Wayland event stream exceeded buffer limit")
        buf += chunk


def get_host_wayland_socket(wayland_socket: Path | str | None = None) -> Path | None:
    """Resolve the active host Wayland display socket path, or None if unavailable."""
    if wayland_socket is not None:
        p = Path(wayland_socket)
        return p if p.exists() else None
    wayland_display = os.environ.get("WAYLAND_DISPLAY")
    if not wayland_display:
        return None
    if os.path.isabs(wayland_display):
        p = Path(wayland_display)
        return p if p.exists() else None
    try:
        runtime_dir = get_runtime_dir()
    except RuntimeDirError:
        return None
    p = runtime_dir / wayland_display
    return p if p.exists() else None


def detect_wayland_security_context(
    wayland_socket: Path | str | None = None,
    *,
    timeout: float = 1.5,
) -> tuple[bool, int | None]:
    """Check whether the host Wayland compositor advertises ``wp_security_context_manager_v1``.

    Returns:
        ``(supported, global_name)`` tuple.
    """
    sock_path = get_host_wayland_socket(wayland_socket)
    if sock_path is None:
        return False, None

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(str(sock_path))
        req = (
            _wl_pack_msg(_WL_DISPLAY_ID, _WL_DISPLAY_GET_REGISTRY, struct.pack("<I", _WL_REGISTRY_ID))
            + _wl_pack_msg(_WL_DISPLAY_ID, _WL_DISPLAY_SYNC, struct.pack("<I", _WL_SYNC_CB_ID))
        )
        sock.sendall(req)
        globals_found = _read_until_callback_done(sock, _WL_SYNC_CB_ID)
    except (OSError, WaylandSecurityContextError, struct.error):
        return False, None
    finally:
        sock.close()

    for name, iface, _version in globals_found:
        if iface == SECURITY_CONTEXT_INTERFACE:
            return True, name
    return False, None


@dataclass
class WaylandSecurityContextSession:
    """Manages a compositor-enforced ``wp_security_context_v1`` socket for a sandbox."""

    socket_path: Path
    sandbox_socket_path: str
    sandbox_display_name: str
    close_write_fd: int | None = None
    _handed_over: bool = False
    _handed_over_fd: int | None = field(default=None, init=False, repr=False)

    @classmethod
    def start(
        cls,
        *,
        app_id: str,
        instance_id: str,
        sandbox_engine: str = "bui",
        wayland_socket: Path | str | None = None,
        socket_dir: Path | None = None,
        timeout: float = 2.0,
    ) -> WaylandSecurityContextSession | None:
        """Create a security-context-tagged Wayland socket if the compositor supports it.

        Returns ``None`` if Wayland or ``wp_security_context_manager_v1`` is unavailable.
        """
        host_sock_path = get_host_wayland_socket(wayland_socket)
        if host_sock_path is None:
            return None

        if socket_dir is None:
            try:
                bui_rt = ensure_private_dir(get_runtime_dir() / "bui")
                base_dir = ensure_private_dir(bui_rt / "wayland")
            except (RuntimeDirError, OSError, PermissionError):
                base_dir = get_private_runtime_fallback_dir("wayland")
        else:
            base_dir = ensure_private_dir(socket_dir)

        tag = f"{instance_id}-{uuid.uuid4().hex[:6]}"
        listen_path = base_dir / f"wl-sec-{tag}.sock"

        # Determine sandbox destination path
        try:
            sandbox_rt = str(get_runtime_dir())
        except RuntimeDirError:
            sandbox_rt = f"/run/user/{os.getuid()}"
        sandbox_display = "wayland-0"
        sandbox_dest = f"{sandbox_rt}/{sandbox_display}"

        wl_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        wl_sock.settimeout(timeout)
        listen_sock: socket.socket | None = None
        close_r: int | None = None
        close_w: int | None = None

        try:
            wl_sock.connect(str(host_sock_path))
            # 1. Discover globals
            wl_sock.sendall(
                _wl_pack_msg(_WL_DISPLAY_ID, _WL_DISPLAY_GET_REGISTRY, struct.pack("<I", _WL_REGISTRY_ID))
                + _wl_pack_msg(_WL_DISPLAY_ID, _WL_DISPLAY_SYNC, struct.pack("<I", _WL_SYNC_CB_ID))
            )
            globals_found = _read_until_callback_done(wl_sock, _WL_SYNC_CB_ID)
            mgr_entry = next(
                ((name, ver) for name, iface, ver in globals_found if iface == SECURITY_CONTEXT_INTERFACE),
                None,
            )
            if mgr_entry is None:
                return None

            mgr_name, mgr_ver = mgr_entry

            # 2. Bind listening Unix socket inside private 0o700 base_dir (0600) and
            # create lifecycle close_fd pipe without mutating process-global umask (#315 / L-03).
            listen_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listen_sock.bind(str(listen_path))
            os.chmod(listen_path, 0o600)
            listen_sock.listen(16)

            close_r, close_w = os.pipe()
            os.set_inheritable(close_w, False)

            # 3. wl_registry.bind(name, interface, version, new_id)
            bind_payload = (
                struct.pack("<I", mgr_name)
                + _wl_pack_string(SECURITY_CONTEXT_INTERFACE)
                + struct.pack("<II", min(mgr_ver, 1), _SEC_CTX_MGR_ID)
            )
            wl_sock.sendall(_wl_pack_msg(_WL_REGISTRY_ID, _WL_REGISTRY_BIND, bind_payload))

            # 4. wp_security_context_manager_v1.create_listener(new_id, listen_fd, close_fd)
            create_msg = _wl_pack_msg(
                _SEC_CTX_MGR_ID,
                _SEC_MGR_CREATE_LISTENER,
                struct.pack("<I", _SEC_CTX_ID),
            )
            anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [listen_sock.fileno(), close_r]))]
            wl_sock.sendmsg([create_msg], anc)

            # 5. Tag sandbox metadata + commit + sync
            setup_msgs = (
                _wl_pack_msg(_SEC_CTX_ID, _SEC_CTX_SET_SANDBOX_ENGINE, _wl_pack_string(sandbox_engine))
                + _wl_pack_msg(_SEC_CTX_ID, _SEC_CTX_SET_APP_ID, _wl_pack_string(app_id))
                + _wl_pack_msg(_SEC_CTX_ID, _SEC_CTX_SET_INSTANCE_ID, _wl_pack_string(instance_id))
                + _wl_pack_msg(_SEC_CTX_ID, _SEC_CTX_COMMIT)
                + _wl_pack_msg(_SEC_CTX_ID, _SEC_CTX_DESTROY)
                + _wl_pack_msg(_SEC_CTX_MGR_ID, _SEC_MGR_DESTROY)
                + _wl_pack_msg(_WL_DISPLAY_ID, _WL_DISPLAY_SYNC, struct.pack("<I", _WL_COMMIT_SYNC_CB_ID))
            )
            wl_sock.sendall(setup_msgs)
            _read_until_callback_done(wl_sock, _WL_COMMIT_SYNC_CB_ID)

            # Compositor now owns copies of listen_sock and close_r
            listen_sock.close()
            listen_sock = None
            os.close(close_r)
            close_r = None

            return cls(
                socket_path=listen_path,
                sandbox_socket_path=sandbox_dest,
                sandbox_display_name=sandbox_display,
                close_write_fd=close_w,
            )
        except (OSError, WaylandSecurityContextError, struct.error) as e:
            log.debug("wp_security_context_v1 setup skipped/failed: %s", e)
            if close_w is not None:
                try:
                    os.close(close_w)
                except OSError:
                    pass
            listen_path.unlink(missing_ok=True)
            return None
        finally:
            if listen_sock is not None:
                listen_sock.close()
            if close_r is not None:
                try:
                    os.close(close_r)
                except OSError:
                    pass
            wl_sock.close()

    def detach_handover(self) -> int | None:
        """Make ``close_write_fd`` inheritable so a detached sandbox keeps the context alive."""
        if self.close_write_fd is None:
            return None
        fd = self.close_write_fd
        os.set_inheritable(fd, True)
        self.close_write_fd = None
        self._handed_over_fd = fd
        self._handed_over = True
        return fd

    def abort_detach_handover(self, *, fd_closed: bool = False) -> None:
        """Reclaim ownership if detached launch failed before lifecycle handoff (#262)."""
        if not self._handed_over:
            return
        fd = self._handed_over_fd
        self._handed_over_fd = None
        self._handed_over = False
        if fd is not None and not fd_closed:
            try:
                os.set_inheritable(fd, False)
            except OSError:
                pass
            self.close_write_fd = fd

    def stop(self) -> None:
        """Close the lifecycle pipe (telling the compositor to tear down the listener)."""
        if self._handed_over:
            # Detached lifecycle holder now owns close_write_fd and socket cleanup.
            return
        if self.close_write_fd is not None:
            try:
                os.close(self.close_write_fd)
            except OSError:
                pass
            self.close_write_fd = None
        self.socket_path.unlink(missing_ok=True)
