#!/usr/bin/env python3
"""One-shot anonymous descriptor (memfd) handoff across ``pasta`` via SCM_RIGHTS (#236).

Why this exists:
    ``pasta`` closes all inherited FDs > 2 via ``close_range()`` before running
    its wrapper script. To keep decrypted compartment secrets off persistent
    disk while still passing them into ``bwrap --perms 0600 --file FD
    /run/bui-secrets.env`` inside ``pasta``'s namespace, ``bui`` starts this
    stdlib-only helper (under ``python3 -I``) holding the sealed anonymous
    ``memfd``, waits on a readiness pipe until the ``0600`` Unix socket is
    listening, verifies peer UID via ``SO_PEERCRED``, transfers the FD once,
    and unlinks the socket immediately.

    The wrapper script execs this same module in ``--recv-exec`` mode (also
    under ``python3 -I``) to receive the FD (with bounded retry), ``dup2`` it
    onto single-digit FD ``9`` (POSIX ``dash`` safe), and ``execvp`` ``bwrap``.
"""

from __future__ import annotations

import array
import os
import select
import socket
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path

SECRETS_HANDOFF_SCRIPT = Path(__file__).resolve()


def _ensure_private_socket_dir(directory: Path) -> None:
    """Create or verify a user-owned, non-symlink ``0700`` socket directory (stdlib-only)."""
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = os.lstat(directory)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"Refusing non-directory/symlink handoff dir: {directory}")
    if st.st_uid != os.getuid():
        raise PermissionError(f"Refusing handoff dir owned by another UID: {directory}")
    if stat.S_IMODE(st.st_mode) & 0o077:
        fd = os.open(str(directory), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchmod(fd, 0o700)
        finally:
            os.close(fd)


def _verify_peer_uid(conn: socket.socket) -> bool:
    """Verify connecting peer UID matches current host UID via ``SO_PEERCRED`` when supported."""
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is None:
        return True
    try:
        creds = conn.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", creds)
    except OSError:
        return False
    return uid == os.getuid()


def serve_secrets_memfd_once(
    socket_path: Path,
    memfd: int,
    *,
    timeout: float = 15.0,
    ready_fd: int | None = None,
) -> int:
    """Bind ``socket_path`` (0600), signal readiness, send ``memfd`` once via SCM_RIGHTS, unlink, exit."""
    _ensure_private_socket_dir(socket_path.parent)
    try:
        st = os.lstat(socket_path)
        if stat.S_ISSOCK(st.st_mode) or stat.S_ISLNK(st.st_mode):
            socket_path.unlink(missing_ok=True)
    except FileNotFoundError:
        pass
    except OSError:
        pass

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.settimeout(timeout)
    old_umask = os.umask(0o177)
    try:
        srv.bind(str(socket_path))
        try:
            os.chmod(socket_path, 0o600)
        except OSError:
            pass
        srv.listen(1)
    finally:
        os.umask(old_umask)

    if ready_fd is not None:
        try:
            os.write(ready_fd, b"ready\n")
        except OSError:
            pass
        finally:
            try:
                os.close(ready_fd)
            except OSError:
                pass

    deadline = time.monotonic() + timeout
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return 1
            srv.settimeout(remaining)
            conn, _ = srv.accept()
            with conn:
                if not _verify_peer_uid(conn):
                    continue
                conn.settimeout(max(1.0, remaining))
                os.lseek(memfd, 0, os.SEEK_SET)
                fds = array.array("i", [memfd])
                conn.sendmsg([b"S"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, fds.tobytes())])
            return 0
    except OSError:
        return 1
    finally:
        try:
            srv.close()
        except OSError:
            pass
        try:
            os.close(memfd)
        except OSError:
            pass
        try:
            socket_path.unlink(missing_ok=True)
        except OSError:
            pass


def spawn_secrets_handoff_server(
    socket_path: Path,
    memfd: int,
    *,
    timeout: float = 15.0,
    ready_timeout: float = 5.0,
) -> subprocess.Popen[bytes]:
    """Spawn an isolated ``python3 -I`` server and wait until ``socket_path`` is listening (#232)."""
    os.set_inheritable(memfd, True)
    ready_r: int | None = None
    ready_w: int | None = None
    proc: subprocess.Popen[bytes] | None = None
    try:
        ready_r, ready_w = os.pipe()
        os.set_inheritable(ready_w, True)
        cmd = [
            sys.executable,
            "-I",
            str(SECRETS_HANDOFF_SCRIPT),
            "--serve",
            str(socket_path),
            str(memfd),
            str(timeout),
            "--ready-fd",
            str(ready_w),
        ]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
            pass_fds=(memfd, ready_w),
        )
        os.close(ready_w)
        ready_w = None

        deadline = time.monotonic() + max(0.5, ready_timeout)
        buf = b""
        while b"\n" not in buf:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            rlist, _, _ = select.select([ready_r], [], [], remaining)
            if not rlist:
                break
            chunk = os.read(ready_r, 64)
            if not chunk:
                break
            buf += chunk
        if b"ready" not in buf:
            raise RuntimeError(f"Secrets handoff server failed to bind {socket_path} in time")
        return proc
    except BaseException:
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=1.0)
            except (OSError, subprocess.SubprocessError):
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except (OSError, subprocess.SubprocessError):
                    pass
        try:
            socket_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    finally:
        for fd in (ready_w, ready_r):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


class SecretsHandoffContext:
    """Parent-side lifecycle manager for one-shot pasta/audit secrets memfd handoff (#273).

    Centralizes memfd creation, isolated ``python3 -I`` server startup,
    detached ``<pid>:<starttime>`` termination token formatting, and teardown
    so ``execute_with_pasta`` and ``execute_with_audit`` share one path.
    """

    def __init__(self, tmp_dir: Path, secrets_payload: str | None) -> None:
        self._tmp_dir = tmp_dir
        self._secrets_payload = secrets_payload
        self.socket_path: Path | None = None
        self.process: subprocess.Popen[bytes] | None = None

    def start(self) -> SecretsHandoffContext:
        if self._secrets_payload is None:
            return self
        from bui.core.compartments.secrets import create_secrets_memfd

        sock_path = self._tmp_dir / "secrets.sock"
        memfd = create_secrets_memfd(self._secrets_payload)
        try:
            self.process = spawn_secrets_handoff_server(sock_path, memfd)
            self.socket_path = sock_path
        finally:
            try:
                os.close(memfd)
            except OSError:
                pass
        return self

    def terminate_targets(self) -> tuple[str, ...]:
        """Return verified ``<pid>:<starttime>`` target(s) for detached holder cleanup."""
        if self.process is None:
            return ()
        from bui.core.runtime.detach_launcher import format_terminate_target
        from bui.core.primitives.proc import read_pid_starttime

        st = read_pid_starttime(self.process.pid)
        if st is None:
            return ()
        return (format_terminate_target(self.process.pid, st),)

    def stop(self) -> None:
        """Terminate the handoff helper (if still running) and remove its socket."""
        proc = self.process
        self.process = None
        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=1.0)
                except (OSError, subprocess.SubprocessError):
                    try:
                        proc.kill()
                        proc.wait(timeout=1.0)
                    except (OSError, subprocess.SubprocessError):
                        pass
            else:
                try:
                    proc.wait(timeout=0.1)
                except (OSError, subprocess.SubprocessError):
                    pass
        sock = self.socket_path
        self.socket_path = None
        if sock is not None:
            try:
                sock.unlink(missing_ok=True)
            except OSError:
                pass

    def __enter__(self) -> SecretsHandoffContext:
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def _recv_secrets_fd(socket_path: str, *, timeout: float = 10.0, connect_retries: float = 2.0) -> int:
    deadline = time.monotonic() + connect_retries
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    fds = array.array("i")
    cmsg_flags = getattr(socket, "MSG_CMSG_CLOEXEC", 0)
    try:
        while True:
            try:
                sock.connect(socket_path)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.025)
        _msg, ancdata, _flags, _addr = sock.recvmsg(
            64,
            socket.CMSG_SPACE(fds.itemsize * 4),
            cmsg_flags,
        )
        for level, ctype, data in ancdata:
            if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
                usable = len(data) - (len(data) % fds.itemsize)
                fds.frombytes(data[:usable])
    except BaseException:
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    finally:
        sock.close()

    if len(fds) != 1:
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass
        raise OSError(f"Expected 1 secrets FD via SCM_RIGHTS, got {len(fds)}")
    return fds[0]


def _main(argv: list[str]) -> int:
    if len(argv) >= 4 and argv[0] == "--serve":
        sock_path = Path(argv[1])
        memfd = int(argv[2])
        timeout = float(argv[3])
        ready_fd: int | None = None
        if len(argv) >= 6 and argv[4] == "--ready-fd":
            ready_fd = int(argv[5])
        return serve_secrets_memfd_once(sock_path, memfd, timeout=timeout, ready_fd=ready_fd)

    if len(argv) >= 5 and argv[0] == "--recv-exec" and argv[3] == "--":
        sock_path = argv[1]
        target_fd = int(argv[2])
        bwrap_cmd = argv[4:]
        if not bwrap_cmd:
            return 2
        fd = _recv_secrets_fd(sock_path)
        try:
            os.lseek(fd, 0, os.SEEK_SET)
        except OSError:
            pass
        if fd != target_fd:
            os.dup2(fd, target_fd)
            os.close(fd)
        os.set_inheritable(target_fd, True)
        os.execvp(bwrap_cmd[0], bwrap_cmd)
    return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
