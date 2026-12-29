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
import errno
import ipaddress
import json
import os
import signal
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from bui.core.runtime.registry import RunningInstance


class PortForwardError(Exception):
    """Raised when managing or communicating with a live port forwarder fails."""


class PortForwardNotFoundError(PortForwardError):
    """Raised when no matching active live port forward exists on an instance (#225)."""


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


def _query_net_cut_active(net_socket_path: Path, timeout: float = 0.3) -> bool | None:
    """Query ``control_server.py`` for cut/partial_cut state (returns None if unreachable)."""
    if not net_socket_path.exists():
        return None
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(str(net_socket_path))
        sock.sendall(b'{"cmd": "status"}\n')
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

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    fds = array.array("i")
    cmsg_flags = getattr(socket, "MSG_CMSG_CLOEXEC", 0)
    try:
        sock.connect(str(net_socket_path))
        sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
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
    suspended: bool = False
    rebind_error: str | None = None
    drain_error: str | None = None
    listener_close_error: str | None = None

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
            "suspended": self.suspended,
            **({"rebind_error": self.rebind_error} if self.rebind_error else {}),
            **({"drain_error": self.drain_error} if self.drain_error else {}),
        }


MAX_FORWARDER_CONNECTIONS = 128
DEFAULT_SHUTDOWN_TIMEOUT = 2.0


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
    ) -> None:
        self.control_socket = control_socket
        self.net_socket = net_socket
        self.watch_pid = watch_pid
        self.watch_pid_starttime = watch_pid_starttime
        self.exit_when_empty = exit_when_empty
        self.max_connections = max(1, int(max_connections))
        self.shutdown_timeout = max(0.01, float(shutdown_timeout))
        self._forwards: dict[tuple[str, int], _ForwardEntry] = {}
        self._stop_event = asyncio.Event()
        self._state_lock = asyncio.Lock()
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
        return any(
            e.rebind_error
            or e.listener_close_error
            or (not want_suspended and e.server is None)
            or (want_suspended and (e.server is not None or any(not t.done() for t in e.active_tasks)))
            for e in self._forwards.values()
        )

    async def _bind_entry_server(self, entry: _ForwardEntry) -> bool:
        family = socket.AF_INET6 if ":" in entry.host_addr else socket.AF_INET
        srv_sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
                try:
                    srv_sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                except OSError:
                    pass
            srv_sock.bind((entry.host_addr, entry.host_port))
            srv_sock.listen(64)
            srv_sock.setblocking(False)
        except OSError as e:
            srv_sock.close()
            entry.rebind_error = str(e)
            return False

        def _cb(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            self._on_client_connected(entry, r, w)

        entry.server = await asyncio.start_server(_cb, sock=srv_sock)
        entry.suspended = False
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
            # Stop accepting on ALL listeners first before awaiting any relay drain (#231).
            # Clear stale rebind_error since suspended entries no longer need a bound listener.
            stopped: list[tuple[_ForwardEntry, asyncio.AbstractServer | None]] = []
            for entry in entries:
                entry.suspended = True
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
        except OSError as e:
            srv_sock.close()
            if e.errno == errno.EADDRINUSE:
                return {
                    "ok": False,
                    "error": f"Host port {_format_host_label(host_addr, host_port)} is already in use",
                }
            return {
                "ok": False,
                "error": f"Cannot bind {_format_host_label(host_addr, host_port)}: {e}",
            }

        # Use actual bound port (supports host_port=0 in tests if ever needed)
        actual_port = srv_sock.getsockname()[1]
        entry: _ForwardEntry | None = None

        def _cb(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            assert entry is not None
            self._on_client_connected(entry, r, w)

        server = await asyncio.start_server(_cb, sock=srv_sock)
        entry = _ForwardEntry(
            host_addr=host_addr,
            host_port=actual_port,
            sandbox_addr=sandbox_addr,
            sandbox_port=sandbox_port,
            server=server,
        )
        self._forwards[(host_addr, actual_port)] = entry
        return {"ok": True, "forward": entry.to_dict(), "forwards": self.list_forwards()}

    async def _remove_forward(self, req: dict[str, Any]) -> dict[str, Any]:
        host_port = req.get("host_port")
        host_addr = req.get("host_addr")
        sandbox_port = req.get("sandbox_port")

        to_remove: list[tuple[str, int]] = []
        for key, entry in self._forwards.items():
            if host_port is not None:
                if entry.host_port != int(host_port):
                    continue
                if host_addr is not None and entry.host_addr != str(ipaddress.ip_address(str(host_addr))):
                    continue
                to_remove.append(key)
            elif sandbox_port is not None:
                if entry.sandbox_port == int(sandbox_port):
                    to_remove.append(key)

        if not to_remove:
            return {"ok": False, "error": "No matching active port forward found"}

        # Track removal BEFORE popping entries so concurrent status queries never see
        # incomplete=False while removed relays are still draining (#231).
        self._active_removals += 1
        try:
            stopped: list[tuple[_ForwardEntry, asyncio.AbstractServer | None]] = []
            for key in to_remove:
                entry = self._forwards.pop(key)
                for task in list(entry.active_tasks):
                    if not task.done():
                        self._draining_tasks.add(task)
                        task.add_done_callback(self._draining_tasks.discard)
                srv = entry.server
                if srv is not None:
                    entry.server = None
                    srv.close()
                stopped.append((entry, srv))

            drain_results = await asyncio.gather(
                *(
                    self._close_entry_server_and_relays(e, srv=s, track_undone_globally=True)
                    for e, s in stopped
                ),
                return_exceptions=True,
            )
            removed = [entry.to_dict() for entry, _ in stopped]
        finally:
            self._active_removals -= 1

        incomplete = any(r is not True for r in drain_results) or self._has_incomplete_transitions()
        if incomplete:
            for item in removed:
                item["incomplete"] = True

        should_exit = self.exit_when_empty and not self._forwards
        resp = {
            "ok": True,
            "removed": removed,
            "incomplete": incomplete,
            "forwards": self.list_forwards(),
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
                    resp = {
                        "ok": True,
                        "suspended": self.is_suspended,
                        "net_cut": self._net_cut,
                        "paused": self._manual_paused,
                        "incomplete": self._has_incomplete_transitions(),
                        "forwards": self.list_forwards(),
                    }
                elif cmd == "expose":
                    async with self._state_lock:
                        resp = await self._add_forward(req)
                elif cmd == "unexpose":
                    async with self._state_lock:
                        resp = await self._remove_forward(req)
                elif cmd == "pause":
                    async with self._state_lock:
                        self._manual_paused = True
                        await self._sync_suspension()
                        resp = {
                            "ok": True,
                            "suspended": self.is_suspended,
                            "incomplete": self._has_incomplete_transitions(),
                            "forwards": self.list_forwards(),
                        }
                elif cmd == "resume":
                    async with self._state_lock:
                        self._manual_paused = False
                        await self._sync_suspension()
                        resp = {
                            "ok": True,
                            "suspended": self.is_suspended,
                            "incomplete": self._has_incomplete_transitions(),
                            "forwards": self.list_forwards(),
                        }
                elif cmd == "shutdown":
                    resp = {"ok": True, "forwards": []}
                    self._stop_event.set()
                else:
                    resp = {"ok": False, "error": f"Unknown command: {cmd!r}"}

            writer.write((json.dumps(resp) + "\n").encode("utf-8"))
            await writer.drain()
        except (OSError, asyncio.TimeoutError):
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
            if cut_state is not None and cut_state != self._net_cut:
                async with self._state_lock:
                    if cut_state != self._net_cut:
                        self._net_cut = cut_state
                        await self._sync_suspension()
            await asyncio.sleep(0.25)

    async def serve(self) -> None:
        self.control_socket.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.control_socket.unlink(missing_ok=True)

        old_umask = os.umask(0o177)
        try:
            ctl_server = await asyncio.start_unix_server(
                self._handle_control_client,
                path=str(self.control_socket),
            )
            os.chmod(self.control_socket, 0o600)
        finally:
            os.umask(old_umask)

        loop = asyncio.get_running_loop()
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
# Host-side client and lifecycle helpers
# ---------------------------------------------------------------------------

def get_port_forward_socket_path(
    instance_id: str,
    *,
    running_dir: Path | None = None,
) -> Path:
    """Return the host Unix socket path for an instance's live port forwarder."""
    from bui.core.runtime.registry import get_running_dir

    return get_running_dir(running_dir) / f"{instance_id}.fwd.sock"


class PortForwardClient:
    """JSON-line Unix socket client for an instance's live host port forwarder."""

    def __init__(self, socket_path: Path | str, *, timeout: float = 3.0) -> None:
        self.socket_path = Path(socket_path)
        self.timeout = timeout
        self.last_response: dict[str, Any] | None = None
        self.last_incomplete: bool = False

    def request(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.socket_path.exists():
            raise PortForwardError(f"Port forwarder socket not found: {self.socket_path}")

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(str(self.socket_path))
            sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            data = b""
            while b"\n" not in data and len(data) < 262144:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        except OSError as e:
            raise PortForwardError(f"Failed to communicate with {self.socket_path}: {e}") from e
        finally:
            sock.close()

        line = data.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        if not line:
            raise PortForwardError("Empty response from port forwarder")
        try:
            resp = json.loads(line)
        except json.JSONDecodeError as e:
            raise PortForwardError(f"Invalid JSON response: {e}") from e

        if not resp.get("ok"):
            raise PortForwardError(resp.get("error") or "Port forward command failed")
        self.last_response = resp
        self.last_incomplete = bool(resp.get("incomplete", False))
        return resp

    def list_forwards(self) -> list[dict[str, Any]]:
        resp = self.request({"cmd": "list"})
        return list(resp.get("forwards", []))

    def expose(
        self,
        sandbox_port: int,
        *,
        host_port: int | None = None,
        host_addr: str = "127.0.0.1",
        sandbox_addr: str = "auto",
    ) -> dict[str, Any]:
        resp = self.request({
            "cmd": "expose",
            "sandbox_port": int(sandbox_port),
            "host_port": int(host_port if host_port is not None else sandbox_port),
            "host_addr": host_addr,
            "sandbox_addr": sandbox_addr,
        })
        return dict(resp["forward"])

    def unexpose(
        self,
        *,
        sandbox_port: int | None = None,
        host_port: int | None = None,
        host_addr: str | None = None,
    ) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {"cmd": "unexpose"}
        if sandbox_port is not None:
            payload["sandbox_port"] = int(sandbox_port)
        if host_port is not None:
            payload["host_port"] = int(host_port)
        if host_addr is not None:
            payload["host_addr"] = host_addr
        try:
            resp = self.request(payload)
        except PortForwardError as exc:
            if "No matching active port forward found" in str(exc):
                raise PortForwardNotFoundError(str(exc)) from exc
            raise
        return list(resp.get("removed", []))

    def pause_forwards(self) -> dict[str, Any]:
        return self.request({"cmd": "pause"})

    def resume_forwards(self) -> dict[str, Any]:
        return self.request({"cmd": "resume"})

    def shutdown(self) -> None:
        self.request({"cmd": "shutdown"})


def ensure_port_forwarder(
    instance: "RunningInstance",
    *,
    running_dir: Path | None = None,
    startup_timeout: float = 3.0,
) -> PortForwardClient:
    """Connect to an instance's host port forwarder, spawning it detached on demand."""
    if not instance.net_control_socket:
        raise PortForwardError(
            f"Instance '{instance.instance_id}' does not have a live network control socket "
            "(live port forwarding requires pasta filter mode)."
        )
    net_sock = Path(instance.net_control_socket)
    if not net_sock.exists():
        raise PortForwardError(f"Network control socket not found: {net_sock}")

    fwd_sock = get_port_forward_socket_path(instance.instance_id, running_dir=running_dir)
    if fwd_sock.exists():
        client = PortForwardClient(fwd_sock, timeout=1.0)
        try:
            client.list_forwards()
            client.timeout = 3.0
            return client
        except PortForwardError:
            fwd_sock.unlink(missing_ok=True)

    watch_start = instance.root_pid_starttime
    if watch_start is None:
        watch_start = _read_pid_starttime(instance.root_pid)
    cmd = [
        sys.executable,
        "-I",
        str(Path(__file__).resolve()),
        "--socket",
        str(fwd_sock),
        "--net-socket",
        str(net_sock),
        "--watch-pid",
        str(instance.root_pid),
    ]
    if watch_start is not None:
        cmd.extend(["--watch-pid-starttime", str(watch_start)])
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )

    deadline = time.monotonic() + startup_timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise PortForwardError(f"Port forwarder daemon exited prematurely (code {proc.returncode})")
        if fwd_sock.exists():
            client = PortForwardClient(fwd_sock, timeout=1.0)
            try:
                client.list_forwards()
                client.timeout = 3.0
                return client
            except PortForwardError:
                pass
        time.sleep(0.03)

    raise PortForwardError("Timed out waiting for host port forwarder daemon to start")


def list_instance_forwards(
    instance: "RunningInstance",
    *,
    running_dir: Path | None = None,
    timeout: float = 0.75,
) -> list[dict[str, Any]]:
    """Return active live host forwards for ``instance`` (fast no-op when inactive)."""
    fwd_sock = get_port_forward_socket_path(instance.instance_id, running_dir=running_dir)
    if not fwd_sock.exists():
        return []
    try:
        return PortForwardClient(fwd_sock, timeout=timeout).list_forwards()
    except PortForwardError:
        return []


def expose_instance_port(
    instance: "RunningInstance",
    sandbox_port: int,
    *,
    host_port: int | None = None,
    host_addr: str = "127.0.0.1",
    sandbox_addr: str = "auto",
    running_dir: Path | None = None,
) -> dict[str, Any]:
    """Expose ``sandbox_port`` on the host live (spawning the forwarder on demand)."""
    client = ensure_port_forwarder(instance, running_dir=running_dir)
    return client.expose(
        sandbox_port,
        host_port=host_port,
        host_addr=host_addr,
        sandbox_addr=sandbox_addr,
    )


def unexpose_instance_port(
    instance: "RunningInstance",
    *,
    sandbox_port: int | None = None,
    host_port: int | None = None,
    host_addr: str | None = None,
    running_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Remove an active live host forward for ``instance``."""
    fwd_sock = get_port_forward_socket_path(instance.instance_id, running_dir=running_dir)
    if not fwd_sock.exists():
        raise PortForwardNotFoundError("No active live port forwards for this instance")
    client = PortForwardClient(fwd_sock)
    return client.unexpose(
        sandbox_port=sandbox_port,
        host_port=host_port,
        host_addr=host_addr,
    )


def suspend_instance_forwarder(
    instance_id: str,
    *,
    paused: bool,
    running_dir: Path | None = None,
) -> dict[str, Any] | None:
    """Pause or resume an instance's live port forwarder daemon (#192, #231).

    Returns ``None`` only when no forwarder control socket exists for the
    instance. Raises ``PortForwardError`` when a socket exists but cannot be
    reached or rejects the request so callers can distinguish a failed request
    from an absent forwarder.
    """
    fwd_sock = get_port_forward_socket_path(instance_id, running_dir=running_dir)
    if not fwd_sock.exists():
        return None
    client = PortForwardClient(fwd_sock, timeout=3.0)
    if paused:
        return client.pause_forwards()
    return client.resume_forwards()


def stop_instance_forwarder(
    instance_id: str,
    *,
    running_dir: Path | None = None,
) -> None:
    """Best-effort shutdown of an instance's live port forwarder daemon."""
    fwd_sock = get_port_forward_socket_path(instance_id, running_dir=running_dir)
    if not fwd_sock.exists():
        return
    try:
        PortForwardClient(fwd_sock, timeout=0.5).shutdown()
    except PortForwardError:
        pass
    fwd_sock.unlink(missing_ok=True)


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
