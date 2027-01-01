#!/usr/bin/env python3
"""Detached host-side live TCP port forwarder for running pasta sandboxes (T22).

Runs in the **host** network namespace (spawned on-demand when a user exposes a
sandbox port live, and auto-terminating when all forwards are removed or the
watched sandbox PID exits). For each incoming host TCP connection, it dials the
sandbox listener via ``control_server.py``'s ``port.dial`` command over the
instance's Unix control socket, receives a connected sandbox-netns socket FD
via ``SCM_RIGHTS``, and relays traffic directly in an ``asyncio`` event loop.

Pure Python stdlib only so it can be launched directly with ``python3``.
"""

from __future__ import annotations

import argparse
import array
import asyncio
from concurrent.futures import ThreadPoolExecutor
from enum import Enum
import errno
import hashlib
import ipaddress
import json
import os
import re
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class PortForwardError(Exception):
    """Raised when managing or communicating with a live port forwarder fails."""


class PortForwardNotFoundError(PortForwardError):
    """Raised when no matching active live port forward exists on an instance (#225)."""


class AmbiguousPortSelectionError(PortForwardError):
    """Raised when a bare port number matches multiple distinct port forwards (#292)."""


def _read_pid_starttime(pid: int) -> int | None:
    """Read Linux ``/proc/<pid>/stat`` field 22 (``starttime`` in clock ticks)."""
    if pid <= 0:
        return None
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    rparen = stat_text.rfind(")")
    if rparen == -1:
        return None
    fields = stat_text[rparen + 2 :].split()
    if len(fields) > 19 and fields[19].isdigit():
        return int(fields[19])
    return None


def _read_root_mount_identity(pid: int | str) -> tuple[str, str, str, str] | None:
    """Return ``(maj:min, root, fstype, source)`` for the active ``/`` mount of ``pid``."""
    try:
        text = Path(f"/proc/{pid}/mountinfo").read_text(encoding="utf-8")
    except OSError:
        return None
    identity: tuple[str, str, str, str] | None = None
    for line in text.splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        lfields = left.split()
        rfields = right.split()
        if len(lfields) >= 5 and len(rfields) >= 2 and lfields[4] == "/":
            identity = (lfields[2], lfields[3], rfields[0], rfields[1])
    return identity


def _read_proc_comm_and_ppid(pid: int) -> tuple[str, int] | None:
    """Read ``(comm, ppid)`` from ``/proc/<pid>/stat``."""
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    lparen = text.find("(")
    rparen = text.rfind(")")
    if lparen == -1 or rparen == -1 or rparen <= lparen:
        return None
    comm = text[lparen + 1 : rparen]
    fields = text[rparen + 2 :].split()
    if len(fields) < 2:
        return None
    try:
        return comm, int(fields[1])
    except ValueError:
        return None


def _has_bwrap_ancestor(pid: int, *, max_depth: int = 64) -> bool:
    """Return True if ``pid`` or any parent process is ``bwrap``, failing closed at depth cap (#385)."""
    cur = pid
    seen: set[int] = set()
    for _ in range(max_depth):
        if cur <= 1:
            return False
        if cur in seen:
            return True
        seen.add(cur)
        info = _read_proc_comm_and_ppid(cur)
        if info is None:
            return False
        comm, ppid = info
        if comm == "bwrap":
            return True
        cur = ppid
    return True


def _read_bui_cgroup_scopes(pid: int | str) -> set[str] | None:
    """Return ``bui-*.scope`` cgroup path segments for ``pid``, or None if unreadable."""
    try:
        lines = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    scopes: set[str] = set()
    for line in lines:
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        for seg in parts[2].split("/"):
            if seg.startswith("bui-") and seg.endswith(".scope"):
                scopes.add(seg)
    return scopes


def _verify_control_peer(sock: Any) -> bool:
    """Fail-closed ``SO_PEERCRED`` + host namespace/bwrap verification (#308).

    ``port_forwarder.py`` runs in the host user, PID, and mount namespaces so
    every legitimate host client shares ``os.getuid()``, ``/proc/self/ns/user``,
    and the host root mount with ``pid > 0``, whereas every sandboxed ``bwrap``
    process runs in a child userns with a ``tmpfs /newroot`` and ``bwrap`` ancestor.
    """
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is None or sock is None:
        return False
    try:
        creds = sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
        pid, uid, _gid = struct.unpack("3i", creds)
    except OSError:
        return False
    if uid != os.getuid() or pid <= 0:
        return False

    try:
        self_userns = os.readlink("/proc/self/ns/user")
    except OSError:
        return False
    try:
        peer_userns = os.readlink(f"/proc/{pid}/ns/user")
    except OSError:
        return False
    if peer_userns != self_userns:
        return False

    self_root = _read_root_mount_identity("self")
    if self_root is None:
        return False
    peer_root = _read_root_mount_identity(pid)
    if peer_root is None or peer_root != self_root:
        return False

    if _has_bwrap_ancestor(pid):
        return False

    peer_scopes = _read_bui_cgroup_scopes(pid)
    self_scopes = _read_bui_cgroup_scopes("self") or set()
    if peer_scopes is not None and (peer_scopes - self_scopes):
        return False

    return True


def _pid_alive(pid: int, *, expected_starttime: int | None = None) -> bool:
    if pid <= 0:
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return expected_starttime is None
    if expected_starttime is not None:
        actual = _read_pid_starttime(pid)
        if actual is None or actual != expected_starttime:
            return False
    return True


_SAFE_TOKEN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def get_net_control_token_path(net_socket_path: Path) -> Path:
    """Return the host-only ``0600`` auth token path for a ``control_server`` socket (#343).

    Stored under ``$XDG_STATE_HOME/bui/runtime/tokens/`` (separate from
    ``$XDG_RUNTIME_DIR/bui/running/``) so a sibling sandbox outside ``pasta``'s
    PID namespace cannot authenticate over ``.net.sock`` even if it could reach
    the runtime socket directory.
    """
    raw_xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    state_home = Path(raw_xdg) if (raw_xdg and os.path.isabs(raw_xdg)) else (Path.home() / ".local" / "state")
    tokens_dir = state_home / "bui" / "runtime" / "tokens"
    name = net_socket_path.name
    if name.endswith(".net.sock"):
        inst_id = name[: -len(".net.sock")]
        if _SAFE_TOKEN_ID_RE.match(inst_id):
            return tokens_dir / f"{inst_id}.net.token"
    digest = hashlib.sha256(str(net_socket_path.resolve()).encode("utf-8", errors="replace")).hexdigest()[:16]
    return tokens_dir / f"sock-{digest}.net.token"


def read_net_control_token(net_socket_path: Path) -> str | None:
    """Read the owner-only ``0600`` control auth token for ``net_socket_path``, or None (#343)."""
    token_path = get_net_control_token_path(net_socket_path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(token_path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or (stat.S_IMODE(st.st_mode) & 0o077):
            return None
        raw = os.read(fd, 256)
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    token = raw.decode("utf-8", errors="ignore").strip()
    return token or None


def _query_net_cut_active(net_socket_path: Path, timeout: float = 0.3) -> bool | None:
    """Query ``control_server.py`` for cut/partial_cut state (returns None if unreachable)."""
    if not net_socket_path.exists():
        return None
    req_payload: dict[str, Any] = {"cmd": "status"}
    token = read_net_control_token(net_socket_path)
    if token is not None:
        req_payload["auth_token"] = token
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(str(net_socket_path))
        sock.sendall((json.dumps(req_payload) + "\n").encode("utf-8"))
        data = b""
        while b"\n" not in data and len(data) < 65536:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        line = data.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        if not line:
            return None
        resp = json.loads(line)
        if not isinstance(resp, dict) or not resp.get("ok"):
            return None
        return bool(resp.get("cut") or resp.get("partial_cut"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    finally:
        sock.close()


def recv_scm_rights_socket(
    net_socket_path: Path,
    payload: dict[str, Any],
    *,
    timeout: float = 3.0,
) -> socket.socket:
    """Send a JSON control command and receive exactly one non-inheritable SCM_RIGHTS socket FD.

    Pure stdlib helper shared with ``bui.core.net.control.NetControlClient``.
    Marks received descriptors non-inheritable (``MSG_CMSG_CLOEXEC`` plus
    ``os.set_inheritable(fd, False)`` fallback), rejects truncated replies or
    unexpected FD counts, and closes every received descriptor on any error path.
    """
    if not net_socket_path.exists():
        raise OSError(f"Network control socket not found: {net_socket_path}")

    send_payload = dict(payload)
    if "auth_token" not in send_payload:
        token = read_net_control_token(net_socket_path)
        if token is not None:
            send_payload["auth_token"] = token

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    fds = array.array("i")
    cmsg_flags = getattr(socket, "MSG_CMSG_CLOEXEC", 0)
    try:
        sock.connect(str(net_socket_path))
        sock.sendall((json.dumps(send_payload) + "\n").encode("utf-8"))
        msg, ancdata, recv_flags, _addr = sock.recvmsg(
            65536,
            socket.CMSG_SPACE(fds.itemsize * 8),
            cmsg_flags,
        )
        for cmsg_level, cmsg_type, cmsg_data in ancdata:
            if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                usable = len(cmsg_data) - (len(cmsg_data) % fds.itemsize)
                fds.frombytes(cmsg_data[:usable])
        for fd in fds:
            try:
                os.set_inheritable(fd, False)
            except OSError:
                pass
    except BaseException:
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    finally:
        sock.close()

    try:
        if recv_flags & getattr(socket, "MSG_CTRUNC", 0):
            raise OSError("Truncated ancillary data from network control server")
        if recv_flags & getattr(socket, "MSG_TRUNC", 0):
            raise OSError("Truncated response from network control server")
        if b"\n" not in msg:
            raise OSError("Empty or truncated response from network control server")

        line = msg.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        if not line:
            raise OSError("Empty response from network control server")

        try:
            resp = json.loads(line)
        except json.JSONDecodeError as e:
            raise OSError(f"Invalid JSON response: {e}") from e

        if not isinstance(resp, dict):
            raise OSError("Invalid JSON response: expected object")

        if not resp.get("ok"):
            raise OSError(resp.get("error") or "Sandbox port dial failed")

        if len(fds) == 0:
            raise OSError("Network control server did not return a socket FD")
        if len(fds) != 1:
            raise OSError(f"Network control server returned unexpected FD count: {len(fds)}")

        connected = socket.socket(fileno=fds[0])
        fds.pop(0)
        try:
            if connected.get_inheritable():
                connected.set_inheritable(False)
        except BaseException:
            connected.close()
            raise
        return connected
    except BaseException:
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def _dial_via_net_socket(
    net_socket_path: Path,
    sandbox_port: int,
    sandbox_addr: str = "auto",
    timeout: float = 3.0,
) -> socket.socket:
    """Ask ``control_server.py`` for a connected sandbox-netns socket FD via SCM_RIGHTS."""
    payload = {"cmd": "port.dial", "addr": sandbox_addr, "port": int(sandbox_port), "proto": "tcp"}
    return recv_scm_rights_socket(net_socket_path, payload, timeout=timeout)


def _format_host_label(host_addr: str, host_port: int) -> str:
    if ":" in host_addr:
        return f"[{host_addr}]:{host_port}"
    return f"{host_addr}:{host_port}"


def _format_bind_error(host_addr: str, host_port: int, exc: OSError) -> str:
    label = _format_host_label(host_addr, host_port)
    if exc.errno == errno.EADDRINUSE:
        return f"Host port {label} is already in use"
    return f"Cannot bind {label}: {exc}"


def _create_listener_socket(host_addr: str, host_port: int) -> tuple[socket.socket, int]:
    """Create, configure, bind, and listen on a non-blocking IPv4/IPv6 TCP socket (#271).

    Owns socket cleanup on any failure until accepted by ``asyncio.start_server``.
    """
    family = socket.AF_INET6 if ":" in host_addr else socket.AF_INET
    srv_sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
            try:
                srv_sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            except OSError:
                pass
        srv_sock.bind((host_addr, host_port))
        srv_sock.listen(64)
        srv_sock.setblocking(False)
        actual_port = int(srv_sock.getsockname()[1])
        return srv_sock, actual_port
    except BaseException:
        srv_sock.close()
        raise


class ForwardEntryState(str, Enum):
    """Explicit lifecycle state for a single live port-forward entry (#271)."""

    ACTIVE = "active"
    DRAINING = "draining"
    SUSPENDED = "suspended"
    REBIND_FAILED = "rebind_failed"
    REMOVED = "removed"


@dataclass
class _ForwardEntry:
    host_addr: str
    host_port: int
    sandbox_addr: str
    sandbox_port: int
    server: asyncio.AbstractServer | None
    created_at: float = field(default_factory=time.time)
    total_connections: int = 0
    active_tasks: set[asyncio.Task[Any]] = field(default_factory=set)
    state: ForwardEntryState = ForwardEntryState.ACTIVE
    rebind_error: str | None = None
    drain_error: str | None = None
    listener_close_error: str | None = None

    @property
    def suspended(self) -> bool:
        return self.state in (
            ForwardEntryState.SUSPENDED,
            ForwardEntryState.REBIND_FAILED,
            ForwardEntryState.DRAINING,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "proto": "tcp",
            "host_addr": self.host_addr,
            "host_port": self.host_port,
            "host_label": _format_host_label(self.host_addr, self.host_port),
            "sandbox_addr": self.sandbox_addr,
            "sandbox_port": self.sandbox_port,
            "active_connections": len(self.active_tasks),
            "total_connections": self.total_connections,
            "created_at": round(self.created_at, 3),
            "state": self.state.value,
            "suspended": self.suspended,
            **({"rebind_error": self.rebind_error} if self.rebind_error else {}),
            **({"drain_error": self.drain_error} if self.drain_error else {}),
        }


MAX_FORWARDER_CONNECTIONS = 128
DEFAULT_SHUTDOWN_TIMEOUT = 2.0
MAX_CONSECUTIVE_CUT_QUERY_FAILURES = 4


class HostPortForwarderServer:
    """Async host TCP listener manager controlled over a mode-0600 Unix socket."""

    def __init__(
        self,
        *,
        control_socket: Path,
        net_socket: Path,
        watch_pid: int = 0,
        watch_pid_starttime: int | None = None,
        exit_when_empty: bool = True,
        max_connections: int = MAX_FORWARDER_CONNECTIONS,
        shutdown_timeout: float = DEFAULT_SHUTDOWN_TIMEOUT,
        max_cut_query_failures: int = MAX_CONSECUTIVE_CUT_QUERY_FAILURES,
    ) -> None:
        self.control_socket = control_socket
        self.net_socket = net_socket
        self.watch_pid = watch_pid
        self.watch_pid_starttime = watch_pid_starttime
        self.exit_when_empty = exit_when_empty
        self.max_connections = max(1, int(max_connections))
        self.shutdown_timeout = max(0.01, float(shutdown_timeout))
        self._max_cut_query_failures = max(1, int(max_cut_query_failures))
        self._consecutive_cut_failures: int = 0
        self._forwards: dict[tuple[str, int], _ForwardEntry] = {}
        self._stop_event = asyncio.Event()
        self._state_lock = asyncio.Lock()
        # Lightweight lock protecting consistent status/list snapshots and synchronous
        # state transitions; NEVER held across relay drain awaits so status/list stay
        # responsive while still observing an atomic snapshot (#271).
        self._snapshot_lock = asyncio.Lock()
        self._active_removals: int = 0
        self._draining_tasks: set[asyncio.Task[Any]] = set()
        self._relay_executor = ThreadPoolExecutor(max_workers=16, thread_name_prefix="bui-fwd-relay")
        self._watch_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="bui-fwd-watch")
        self._net_cut: bool = False
        self._manual_paused: bool = False

    @property
    def is_suspended(self) -> bool:
        return self._net_cut or self._manual_paused

    def _has_incomplete_transitions(self) -> bool:
        want_suspended = self.is_suspended
        if self._active_removals > 0 or any(not t.done() for t in self._draining_tasks):
            return True
        for e in self._forwards.values():
            if e.state in (ForwardEntryState.DRAINING, ForwardEntryState.REBIND_FAILED):
                return True
            if e.listener_close_error:
                return True
            if not want_suspended and (e.state != ForwardEntryState.ACTIVE or e.server is None):
                return True
            if want_suspended and (
                e.state != ForwardEntryState.SUSPENDED
                or e.server is not None
                or any(not t.done() for t in e.active_tasks)
            ):
                return True
        return False

    def _build_status_response(self) -> dict[str, Any]:
        """Return an atomic status/list snapshot of the forwarder state machine (#271)."""
        return {
            "ok": True,
            "suspended": self.is_suspended,
            "net_cut": self._net_cut,
            "paused": self._manual_paused,
            "incomplete": self._has_incomplete_transitions(),
            "forwards": self.list_forwards(),
        }

    async def _bind_entry_server(self, entry: _ForwardEntry) -> bool:
        try:
            srv_sock, _actual_port = _create_listener_socket(entry.host_addr, entry.host_port)
        except OSError as e:
            async with self._snapshot_lock:
                entry.state = ForwardEntryState.REBIND_FAILED
                entry.rebind_error = _format_bind_error(entry.host_addr, entry.host_port, e)
            return False

        def _cb(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            self._on_client_connected(entry, r, w)

        try:
            server = await asyncio.start_server(_cb, sock=srv_sock)
        except BaseException:
            srv_sock.close()
            raise
        async with self._snapshot_lock:
            entry.server = server
            entry.state = ForwardEntryState.ACTIVE
            entry.rebind_error = None
            entry.drain_error = None
            entry.listener_close_error = None
        return True

    async def _close_entry_server_and_relays(
        self,
        entry: _ForwardEntry,
        *,
        srv: asyncio.AbstractServer | None = None,
        track_undone_globally: bool = False,
    ) -> bool:
        """Stop accepting, cancel & drain active relays, then wait_closed within one shared budget (#231)."""
        if srv is None and entry.server is not None:
            srv = entry.server
            entry.server = None
            srv.close()
        tasks = list(entry.active_tasks)
        for task in tasks:
            task.cancel()
        ok = True
        drain_err: str | None = None
        deadline = time.monotonic() + self.shutdown_timeout
        if tasks:
            rem = max(0.001, deadline - time.monotonic())
            _done, pending = await asyncio.wait(tasks, timeout=rem)
            if pending:
                ok = False
                drain_err = "Timed out draining active connections"
            for t in _done:
                # Consume any exception so asyncio doesn't log "Task exception was never retrieved"
                if not t.cancelled():
                    try:
                        t.exception()
                    except BaseException:
                        pass
        if track_undone_globally:
            for task in tasks:
                if not task.done():
                    self._draining_tasks.add(task)
                    task.add_done_callback(self._draining_tasks.discard)
        close_err: str | None = None
        if srv is not None:
            rem = deadline - time.monotonic()
            try:
                await asyncio.wait_for(srv.wait_closed(), timeout=max(0.005, rem))
            except asyncio.TimeoutError:
                ok = False
                drain_err = drain_err or "Timed out waiting for listener shutdown"
                if srv.is_serving():
                    close_err = "Timed out waiting for listener shutdown"
            except (OSError, asyncio.CancelledError):
                pass
        entry.drain_error = drain_err
        entry.listener_close_error = close_err
        return ok

    async def _sync_suspension(self) -> None:
        want_suspended = self.is_suspended
        entries = list(self._forwards.values())
        if want_suspended:
            # Stop accepting on ALL listeners under _snapshot_lock before awaiting any
            # relay drain so concurrent status/list reads see a consistent snapshot (#231, #271).
            stopped: list[tuple[_ForwardEntry, asyncio.AbstractServer | None]] = []
            async with self._snapshot_lock:
                for entry in entries:
                    entry.state = ForwardEntryState.DRAINING
                    entry.rebind_error = None
                    srv = entry.server
                    if srv is not None:
                        entry.server = None
                        srv.close()
                    stopped.append((entry, srv))
            if stopped:
                await asyncio.gather(
                    *(
                        self._close_entry_server_and_relays(
                            e, srv=s, track_undone_globally=True
                        )
                        for e, s in stopped
                    ),
                    return_exceptions=True,
                )
                async with self._snapshot_lock:
                    for entry, _ in stopped:
                        entry.state = ForwardEntryState.SUSPENDED
        else:
            for entry in entries:
                if entry.server is None:
                    await self._bind_entry_server(entry)

    def list_forwards(self) -> list[dict[str, Any]]:
        entries = sorted(
            self._forwards.values(),
            key=lambda e: (e.sandbox_port, e.host_port, e.host_addr),
        )
        return [e.to_dict() for e in entries]

    async def _pipe_half(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
            if writer.can_write_eof():
                try:
                    writer.write_eof()
                except OSError:
                    pass
        except (OSError, asyncio.CancelledError):
            pass

    async def _relay_connection(
        self,
        entry: _ForwardEntry,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        backend_writer: asyncio.StreamWriter | None = None
        backend_sock: socket.socket | None = None
        t1: asyncio.Task[Any] | None = None
        t2: asyncio.Task[Any] | None = None
        loop = asyncio.get_running_loop()

        def _close_late_dial(fut: asyncio.Future[socket.socket]) -> None:
            if fut.cancelled():
                return
            try:
                late_sock = fut.result()
            except BaseException:
                return
            if late_sock is not None:
                try:
                    late_sock.close()
                except OSError:
                    pass

        try:
            dial_fut = loop.run_in_executor(
                self._relay_executor,
                _dial_via_net_socket,
                self.net_socket,
                entry.sandbox_port,
                entry.sandbox_addr,
            )
            try:
                backend_sock = await asyncio.shield(dial_fut)
            except asyncio.CancelledError:
                dial_fut.add_done_callback(_close_late_dial)
                raise
            backend_sock.setblocking(False)
            backend_reader, backend_writer = await asyncio.open_connection(sock=backend_sock)
            backend_sock = None  # Ownership transferred to asyncio transport
            t1 = asyncio.create_task(self._pipe_half(client_reader, backend_writer))
            t2 = asyncio.create_task(self._pipe_half(backend_reader, client_writer))
            await asyncio.gather(t1, t2, return_exceptions=True)
        except (OSError, asyncio.CancelledError):
            pass
        finally:
            pending_halves = []
            for half in (t1, t2):
                if half is not None:
                    if not half.done():
                        half.cancel()
                    pending_halves.append(half)
            if backend_sock is not None:
                try:
                    backend_sock.close()
                except OSError:
                    pass
            for w in (backend_writer, client_writer):
                if w is not None:
                    try:
                        w.close()
                    except OSError:
                        pass
            if pending_halves:
                try:
                    await asyncio.gather(*pending_halves, return_exceptions=True)
                except asyncio.CancelledError:
                    pass

    def _total_active_connections(self) -> int:
        return sum(len(e.active_tasks) for e in self._forwards.values())

    def _on_client_connected(
        self,
        entry: _ForwardEntry,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        if self.is_suspended or self._total_active_connections() >= self.max_connections:
            try:
                client_writer.close()
            except OSError:
                pass
            return
        entry.total_connections += 1
        task = asyncio.create_task(self._relay_connection(entry, client_reader, client_writer))
        entry.active_tasks.add(task)
        task.add_done_callback(entry.active_tasks.discard)

    async def _add_forward(self, req: dict[str, Any]) -> dict[str, Any]:
        if self.is_suspended:
            return {
                "ok": False,
                "error": "Port forwarding is suspended while network is cut or instance is paused",
            }
        raw_sport = req.get("sandbox_port")
        raw_hport = req.get("host_port", raw_sport)
        if isinstance(raw_sport, bool) or isinstance(raw_hport, bool):
            return {"ok": False, "error": "Invalid port value"}
        try:
            sandbox_port = int(raw_sport)
            host_port = int(raw_hport)
        except (TypeError, ValueError):
            return {"ok": False, "error": "Ports must be integers"}
        if not (1 <= sandbox_port <= 65535) or not (1 <= host_port <= 65535):
            return {"ok": False, "error": "Port must be between 1 and 65535"}

        raw_haddr = str(req.get("host_addr", "127.0.0.1")).strip() or "127.0.0.1"
        try:
            host_addr = str(ipaddress.ip_address(raw_haddr))
        except ValueError:
            return {"ok": False, "error": f"Invalid host bind address: {raw_haddr!r}"}

        sandbox_addr = str(req.get("sandbox_addr", "auto")).strip() or "auto"
        if sandbox_addr != "auto":
            try:
                sandbox_addr = str(ipaddress.ip_address(sandbox_addr))
            except ValueError:
                return {"ok": False, "error": f"Invalid sandbox address: {sandbox_addr!r}"}

        key = (host_addr, host_port)
        existing = self._forwards.get(key)
        if existing is not None:
            if existing.sandbox_port == sandbox_port and existing.sandbox_addr == sandbox_addr:
                return {"ok": True, "forward": existing.to_dict(), "forwards": self.list_forwards()}
            return {
                "ok": False,
                "error": (
                    f"Host {_format_host_label(host_addr, host_port)} is already forwarding "
                    f"to sandbox port {existing.sandbox_port}"
                ),
            }

        try:
            srv_sock, actual_port = _create_listener_socket(host_addr, host_port)
        except OSError as e:
            return {"ok": False, "error": _format_bind_error(host_addr, host_port, e)}

        entry: _ForwardEntry | None = None

        def _cb(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            assert entry is not None
            self._on_client_connected(entry, r, w)

        try:
            server = await asyncio.start_server(_cb, sock=srv_sock)
        except BaseException:
            srv_sock.close()
            raise
        entry = _ForwardEntry(
            host_addr=host_addr,
            host_port=actual_port,
            sandbox_addr=sandbox_addr,
            sandbox_port=sandbox_port,
            server=server,
            state=ForwardEntryState.ACTIVE,
        )
        async with self._snapshot_lock:
            self._forwards[(host_addr, actual_port)] = entry
            return {"ok": True, "forward": entry.to_dict(), "forwards": self.list_forwards()}

    async def _remove_forward(self, req: dict[str, Any]) -> dict[str, Any]:
        host_port = req.get("host_port")
        host_addr = req.get("host_addr")
        sandbox_port = req.get("sandbox_port")
        allow_multiple = bool(req.get("allow_multiple", False))

        norm_host_addr: str | None = None
        if host_addr is not None:
            try:
                norm_host_addr = str(ipaddress.ip_address(str(host_addr)))
            except ValueError:
                return {"ok": False, "error": f"Invalid bind address: {host_addr!r}"}

        host_port_int: int | None = None
        if host_port is not None:
            if isinstance(host_port, bool):
                return {"ok": False, "error": f"Invalid host_port: {host_port!r}"}
            try:
                host_port_int = int(host_port)
            except (TypeError, ValueError):
                return {"ok": False, "error": f"Invalid host_port: {host_port!r}"}

        sandbox_port_int: int | None = None
        if sandbox_port is not None:
            if isinstance(sandbox_port, bool):
                return {"ok": False, "error": f"Invalid sandbox_port: {sandbox_port!r}"}
            try:
                sandbox_port_int = int(sandbox_port)
            except (TypeError, ValueError):
                return {"ok": False, "error": f"Invalid sandbox_port: {sandbox_port!r}"}

        to_remove: list[tuple[str, int]] = []
        for key, entry in self._forwards.items():
            if host_port_int is None and sandbox_port_int is None:
                continue
            if host_port_int is not None and entry.host_port != host_port_int:
                continue
            if sandbox_port_int is not None and entry.sandbox_port != sandbox_port_int:
                continue
            if norm_host_addr is not None and entry.host_addr != norm_host_addr:
                continue
            to_remove.append(key)

        if not to_remove:
            return {"ok": False, "error": "No matching active port forward found"}

        if len(to_remove) > 1 and not allow_multiple:
            matches = [self._forwards[k].to_dict() for k in sorted(to_remove)]
            labels = ", ".join(
                f"{m['host_label']} -> sandbox:{m['sandbox_port']}" for m in matches
            )
            return {
                "ok": False,
                "ambiguous": True,
                "matches": matches,
                "error": (
                    f"Multiple active port forwards match ({labels}); specify --bind <addr> "
                    "or remove individually in the Inspector."
                ),
            }

        # Track removal and pop entries atomically under _snapshot_lock BEFORE awaiting
        # relay drains so concurrent status/list queries stay responsive and always see
        # incomplete=True during the drain window (#231, #271).
        stopped: list[tuple[_ForwardEntry, asyncio.AbstractServer | None]] = []
        async with self._snapshot_lock:
            self._active_removals += 1
            for key in to_remove:
                entry = self._forwards.pop(key)
                entry.state = ForwardEntryState.DRAINING
                for task in list(entry.active_tasks):
                    if not task.done():
                        self._draining_tasks.add(task)
                        task.add_done_callback(self._draining_tasks.discard)
                srv = entry.server
                if srv is not None:
                    entry.server = None
                    srv.close()
                stopped.append((entry, srv))

        try:
            drain_results = await asyncio.gather(
                *(
                    self._close_entry_server_and_relays(e, srv=s, track_undone_globally=True)
                    for e, s in stopped
                ),
                return_exceptions=True,
            )
            async with self._snapshot_lock:
                for entry, _ in stopped:
                    entry.state = ForwardEntryState.REMOVED
                removed = [entry.to_dict() for entry, _ in stopped]
                self._active_removals -= 1
                incomplete = any(r is not True for r in drain_results) or self._has_incomplete_transitions()
                if incomplete:
                    for item in removed:
                        item["incomplete"] = True
                forwards_snapshot = self.list_forwards()
                should_exit = self.exit_when_empty and not self._forwards
        except BaseException:
            async with self._snapshot_lock:
                self._active_removals -= 1
            raise

        resp = {
            "ok": True,
            "removed": removed,
            "incomplete": incomplete,
            "forwards": forwards_snapshot,
        }
        if should_exit:
            self._stop_event.set()
        return resp

    async def _handle_control_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            if not _verify_control_peer(writer.get_extra_info("socket")):
                return
            raw = await asyncio.wait_for(reader.readline(), timeout=2.0)
            line = raw.decode("utf-8", errors="replace").strip()
            if not line:
                return
            try:
                req = json.loads(line)
            except json.JSONDecodeError as e:
                resp: dict[str, Any] = {"ok": False, "error": f"Invalid JSON: {e}"}
            else:
                cmd = req.get("cmd") if isinstance(req, dict) else None
                if cmd in ("status", "list"):
                    async with self._snapshot_lock:
                        resp = self._build_status_response()
                elif cmd == "expose":
                    async with self._state_lock:
                        resp = await self._add_forward(req)
                elif cmd == "unexpose":
                    async with self._state_lock:
                        resp = await self._remove_forward(req)
                elif cmd == "pause":
                    async with self._state_lock:
                        async with self._snapshot_lock:
                            self._manual_paused = True
                        await self._sync_suspension()
                        async with self._snapshot_lock:
                            resp = self._build_status_response()
                elif cmd == "resume":
                    async with self._state_lock:
                        async with self._snapshot_lock:
                            self._manual_paused = False
                        await self._sync_suspension()
                        async with self._snapshot_lock:
                            resp = self._build_status_response()
                elif cmd == "shutdown":
                    async with self._state_lock:
                        async with self._snapshot_lock:
                            for entry in self._forwards.values():
                                if entry.server is not None:
                                    entry.server.close()
                    resp = {"ok": True, "forwards": []}
                    self._stop_event.set()
                else:
                    resp = {"ok": False, "error": f"Unknown command: {cmd!r}"}

            writer.write((json.dumps(resp) + "\n").encode("utf-8"))
            await writer.drain()
        except (OSError, asyncio.TimeoutError, asyncio.LimitOverrunError, ValueError):
            pass
        finally:
            try:
                writer.close()
            except OSError:
                pass

    async def _watch_loop(self) -> None:
        loop = asyncio.get_running_loop()
        while not self._stop_event.is_set():
            if self.watch_pid > 0 and not _pid_alive(
                self.watch_pid,
                expected_starttime=self.watch_pid_starttime,
            ):
                self._stop_event.set()
                break
            if not self.net_socket.exists():
                self._stop_event.set()
                break
            cut_state = await loop.run_in_executor(
                self._watch_executor, _query_net_cut_active, self.net_socket
            )
            if cut_state is None:
                self._consecutive_cut_failures += 1
                if (
                    self._consecutive_cut_failures >= self._max_cut_query_failures
                    and not self._net_cut
                ):
                    async with self._state_lock:
                        if not self._net_cut:
                            async with self._snapshot_lock:
                                self._net_cut = True
                            await self._sync_suspension()
            else:
                self._consecutive_cut_failures = 0
                if cut_state != self._net_cut:
                    async with self._state_lock:
                        if cut_state != self._net_cut:
                            async with self._snapshot_lock:
                                self._net_cut = cut_state
                            await self._sync_suspension()
            await asyncio.sleep(0.25)

    async def serve(self) -> None:
        self.control_socket.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.control_socket.unlink(missing_ok=True)

        loop = asyncio.get_running_loop()
        # Synchronize initial network-cut state BEFORE opening the control socket so
        # an early 'expose' request cannot briefly serve while the network is cut.
        # Fail closed when the first status check is unavailable (None): remain
        # suspended until a subsequent status check confirms cut=False (#316).
        initial_cut = await loop.run_in_executor(
            self._watch_executor, _query_net_cut_active, self.net_socket
        )
        if initial_cut is None:
            self._net_cut = True
            self._consecutive_cut_failures = self._max_cut_query_failures
        else:
            self._net_cut = initial_cut
            self._consecutive_cut_failures = 0

        old_umask = os.umask(0o177)
        try:
            ctl_server = await asyncio.start_unix_server(
                self._handle_control_client,
                path=str(self.control_socket),
            )
            os.chmod(self.control_socket, 0o600)
        finally:
            os.umask(old_umask)

        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, self._stop_event.set)
            except (NotImplementedError, RuntimeError):
                pass

        watcher = asyncio.create_task(self._watch_loop())
        try:
            await self._stop_event.wait()
        finally:
            watcher.cancel()
            ctl_server.close()
            try:
                await ctl_server.wait_closed()
            except (OSError, asyncio.CancelledError):
                pass
            async with self._state_lock:
                entries = list(self._forwards.values())
                stopped: list[tuple[_ForwardEntry, asyncio.AbstractServer | None]] = []
                for entry in entries:
                    srv = entry.server
                    if srv is not None:
                        entry.server = None
                        srv.close()
                    stopped.append((entry, srv))
                if stopped:
                    await asyncio.gather(
                        *(self._close_entry_server_and_relays(e, srv=s) for e, s in stopped),
                        return_exceptions=True,
                    )
                self._forwards.clear()
            self._relay_executor.shutdown(wait=False, cancel_futures=True)
            self._watch_executor.shutdown(wait=False, cancel_futures=True)
            self.control_socket.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Backwards-compatible lazy re-exports for host-side client/spawner (#271)
# Kept lazy via PEP 562 so ``python3 -I port_forwarder.py`` imports zero bui.*
# ---------------------------------------------------------------------------

_HOST_CLIENT_EXPORTS = frozenset({
    "PortForwardClient",
    "PortForwardResult",
    "ensure_port_forwarder",
    "expose_instance_port",
    "expose_instance_port_result",
    "extract_incomplete_drain_details",
    "get_port_forward_socket_path",
    "list_instance_forwards",
    "stop_instance_forwarder",
    "suspend_instance_forwarder",
    "suspend_instance_forwarder_result",
    "unexpose_instance_port",
    "unexpose_instance_port_result",
})


def __getattr__(name: str) -> Any:
    if name in _HOST_CLIENT_EXPORTS:
        from bui.core.net import port_forward_client

        return getattr(port_forward_client, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="bui live host TCP port forwarder daemon")
    parser.add_argument("--socket", required=True, help="Host forwarder control socket path")
    parser.add_argument("--net-socket", required=True, help="Sandbox net control socket path")
    parser.add_argument("--watch-pid", type=int, default=0, help="Exit when this PID terminates")
    parser.add_argument("--watch-pid-starttime", type=int, default=None, help="Expected /proc/<pid>/stat starttime")
    parser.add_argument("--keep-alive", action="store_true", help="Do not exit when last forward is removed")
    args = parser.parse_args(argv)

    server = HostPortForwarderServer(
        control_socket=Path(args.socket),
        net_socket=Path(args.net_socket),
        watch_pid=args.watch_pid,
        watch_pid_starttime=args.watch_pid_starttime,
        exit_when_empty=not args.keep_alive,
    )
    asyncio.run(server.serve())


if __name__ == "__main__":
    main()
