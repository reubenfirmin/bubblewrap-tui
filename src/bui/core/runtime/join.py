"""Host-side shared namespace joining client and nsenter fallback (T14)."""

from __future__ import annotations

import array
import io
import json
import os
import pty
import select
import shutil
import signal
import socket
import subprocess
import sys
import termios
import tty
from pathlib import Path
from typing import Any

from bui.core.runtime.inspector import inspect_instance
from bui.core.runtime.registry import RunningInstance, get_running_dir
from bui.core.tty import controlling_tty_fd as _controlling_tty_fd
from bui.core.tty import copy_winsize as _copy_winsize

SANDBOX_JOIN_DIR = "/run/bui-join"
SANDBOX_JOIN_SOCKET = f"{SANDBOX_JOIN_DIR}/join.sock"
SANDBOX_JOIN_HELPER = f"{SANDBOX_JOIN_DIR}/join_helper.py"
MAX_JOIN_RESPONSE_BYTES = 65536


class NamespaceJoinError(Exception):
    """Raised when joining a running compartment's namespaces fails."""


def get_join_dir_path(instance_id: str, *, running_dir: Path | None = None) -> Path:
    """Return the host directory mounted into ``/run/bui-join`` for ``instance_id``."""
    return get_running_dir(running_dir) / f"{instance_id}.join.d"


def get_join_socket_path(instance_id: str, *, running_dir: Path | None = None) -> Path:
    """Return the host Unix socket path for an instance's join helper."""
    return get_join_dir_path(instance_id, running_dir=running_dir) / "join.sock"


class NamespaceJoinClient:
    """Host client for an in-sandbox ``join_helper.py`` Unix socket."""

    def __init__(self, socket_path: Path | str, *, timeout: float = 5.0) -> None:
        self.socket_path = Path(socket_path)
        self.timeout = timeout

    def ping(self) -> dict[str, Any]:
        """Verify the in-sandbox helper is alive and responding."""
        if not self.socket_path.exists():
            raise NamespaceJoinError(f"Join socket not found: {self.socket_path}")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(str(self.socket_path))
            sock.sendall((json.dumps({"cmd": "ping"}) + "\n").encode("utf-8"))
            data = sock.recv(4096)
        except OSError as e:
            raise NamespaceJoinError(f"Failed to ping join socket {self.socket_path}: {e}") from e
        finally:
            sock.close()

        line = data.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        if not line:
            raise NamespaceJoinError("Empty response from join helper")
        resp = json.loads(line)
        if not resp.get("ok"):
            raise NamespaceJoinError(resp.get("error") or "Join helper ping failed")
        return resp

    def run(
        self,
        argv: list[str],
        *,
        use_pty: bool = True,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        stdio_fds: tuple[int, int, int] | None = None,
    ) -> int:
        """Execute ``argv`` inside the running sandbox via SCM_RIGHTS FD passing.

        Returns the joined process's exit code.
        """
        if not argv:
            raise NamespaceJoinError("Command cannot be empty")
        if not self.socket_path.exists():
            raise NamespaceJoinError(f"Join socket not found: {self.socket_path}")

        tty_fd = _controlling_tty_fd() if (use_pty and stdio_fds is None) else None
        master_fd: int | None = None
        slave_fd: int | None = None

        if stdio_fds is not None:
            send_fds = stdio_fds
            relay_pty = False
        elif tty_fd is not None:
            master_fd, slave_fd = pty.openpty()
            _copy_winsize(tty_fd, master_fd)
            send_fds = (slave_fd, slave_fd, slave_fd)
            relay_pty = True
        else:
            raw_fds = (sys.stdin.fileno(), sys.stdout.fileno(), sys.stderr.fileno())
            # Refuse passing a raw host controlling TTY FD under --no-pty (prevents
            # TIOCSTI terminal injection on kernels where legacy TIOCSTI is enabled).
            if any(os.isatty(fd) for fd in raw_fds):
                raise NamespaceJoinError(
                    "Refusing to pass a raw host TTY under --no-pty (use default PTY mode "
                    "or redirect stdio to pipes/files)."
                )
            send_fds = raw_fds
            relay_pty = False

        payload: dict[str, Any] = {"cmd": "exec", "argv": list(argv)}
        if cwd:
            payload["cwd"] = cwd
        if env:
            payload["env"] = dict(env)

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(str(self.socket_path))
            msg = (json.dumps(payload) + "\n").encode("utf-8")
            anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", send_fds))]
            sock.sendmsg([msg], anc)
        except OSError as e:
            sock.close()
            if slave_fd is not None:
                os.close(slave_fd)
            if master_fd is not None:
                os.close(master_fd)
            raise NamespaceJoinError(f"Failed to send join request: {e}") from e

        # Close slave in host now that helper received its copy
        if slave_fd is not None:
            os.close(slave_fd)

        sock.settimeout(None)
        if not relay_pty:
            try:
                resp_buf = b""
                while b"\n" not in resp_buf:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    resp_buf += chunk
                    if len(resp_buf) > MAX_JOIN_RESPONSE_BYTES:
                        raise NamespaceJoinError(
                            f"Join helper response exceeded {MAX_JOIN_RESPONSE_BYTES} byte limit"
                        )
            finally:
                sock.close()
            return self._parse_exit_response(resp_buf)

        assert master_fd is not None and tty_fd is not None
        old_winch = None
        try:
            old_winch = signal.signal(
                signal.SIGWINCH, lambda *_: _copy_winsize(tty_fd, master_fd)
            )
        except (ValueError, OSError):
            old_winch = None

        stdin_fd: int | None = None
        old_settings = None
        try:
            stdin_fd = sys.stdin.fileno()
            if os.isatty(stdin_fd):
                old_settings = termios.tcgetattr(stdin_fd)
                tty.setraw(stdin_fd)
        except (io.UnsupportedOperation, OSError):
            stdin_fd = None

        resp_buf = b""
        try:
            while True:
                watch = [sock, master_fd]
                if stdin_fd is not None:
                    watch.append(stdin_fd)
                try:
                    readable, _, _ = select.select(watch, [], [], 0.1)
                except (InterruptedError, OSError):
                    continue

                if stdin_fd is not None and stdin_fd in readable:
                    try:
                        data = os.read(stdin_fd, 4096)
                        if data:
                            os.write(master_fd, data)
                    except OSError:
                        pass

                if master_fd in readable:
                    try:
                        data = os.read(master_fd, 4096)
                        if data:
                            os.write(sys.stdout.fileno(), data)
                    except OSError:
                        pass

                if sock in readable:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    resp_buf += chunk
                    if len(resp_buf) > MAX_JOIN_RESPONSE_BYTES:
                        raise NamespaceJoinError(
                            f"Join helper response exceeded {MAX_JOIN_RESPONSE_BYTES} byte limit"
                        )
                    if b"\n" in resp_buf:
                        break
        finally:
            if old_winch is not None:
                try:
                    signal.signal(signal.SIGWINCH, old_winch)
                except (ValueError, OSError):
                    pass
            if old_settings is not None and stdin_fd is not None:
                termios.tcsetattr(stdin_fd, termios.TCSADRAIN, old_settings)
            try:
                os.close(master_fd)
            except OSError:
                pass
            sock.close()

        return self._parse_exit_response(resp_buf)

    @staticmethod
    def _parse_exit_response(resp_buf: bytes) -> int:
        line = resp_buf.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        if not line:
            raise NamespaceJoinError("Join helper closed connection without exit status")
        resp = json.loads(line)
        if not resp.get("ok"):
            raise NamespaceJoinError(resp.get("error") or "Joined command failed")
        return int(resp.get("exit_code", 0))


def _resolve_target_pid_for_nsenter(
    instance: RunningInstance,
    *,
    proc_root: Path = Path("/proc"),
) -> int:
    """Choose the best inner sandbox PID for host-side ``nsenter``."""
    if instance.child_pid:
        return instance.child_pid
    snap = inspect_instance(instance, proc_root=proc_root)
    for proc in snap.processes:
        if proc.ns_pid == 1:
            return proc.pid
    if snap.processes:
        return snap.processes[-1].pid
    return instance.root_pid


def build_nsenter_command(
    instance: RunningInstance,
    argv: list[str],
    *,
    proc_root: Path = Path("/proc"),
    nsenter_bin: str | None = None,
) -> list[str]:
    """Build a host-side ``nsenter`` command to enter a running sandbox's namespaces."""
    exe = nsenter_bin if nsenter_bin is not None else shutil.which("nsenter")
    if not exe:
        raise NamespaceJoinError(
            "nsenter not found and this compartment was not started with --enable-join."
        )
    target_pid = _resolve_target_pid_for_nsenter(instance, proc_root=proc_root)
    return [
        exe,
        "--user",
        "--mount",
        "--pid",
        "--ipc",
        "--net",
        "--uts",
        "--preserve-credentials",
        "--target",
        str(target_pid),
        "--",
        *argv,
    ]


def join_running_instance(
    instance: RunningInstance,
    argv: list[str],
    *,
    use_pty: bool = True,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    proc_root: Path = Path("/proc"),
) -> int:
    """Join ``instance`` and run ``argv`` inside its live namespaces.

    Prefers the in-sandbox Bubblejail-style join helper socket when available;
    falls back to host-side ``nsenter`` otherwise.
    """
    if instance.join_socket and Path(instance.join_socket).exists():
        client = NamespaceJoinClient(instance.join_socket)
        return client.run(argv, use_pty=use_pty, cwd=cwd, env=env)

    cmd = build_nsenter_command(instance, argv, proc_root=proc_root)
    proc = subprocess.run(cmd)
    if proc.returncode != 0:
        # Return exit code as-is (callers may handle non-zero exit)
        return proc.returncode
    return 0
