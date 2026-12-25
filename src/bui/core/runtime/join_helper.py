#!/usr/bin/env python3
"""In-sandbox namespace join helper (Bubblejail pattern, T14).

Runs as the lightweight supervisor inside a Bubblewrap compartment when
``--enable-join`` is enabled. It spawns the primary compartment command and
listens on a host-controlled Unix domain socket so subsequent ``bui shell --join``
invocations execute inside the exact same PID, mount, IPC, UTS, user, and
network namespaces (inheriting the sandbox's seccomp filter and capability drops).

Host clients send a JSON request line accompanied by 3 file descriptors
``(stdin, stdout, stderr)`` over ``SCM_RIGHTS`` and receive the joined process's
exit code as a JSON line.

Pure Python stdlib only.
"""

from __future__ import annotations

import argparse
import array
import fcntl
import json
import os
import select
import signal
import socket
import subprocess
import sys
import termios
from pathlib import Path
from typing import Any


def _recv_request_and_fds(conn: socket.socket) -> tuple[dict[str, Any], list[int]]:
    """Receive one JSON command message plus up to 3 SCM_RIGHTS file descriptors."""
    fds = array.array("i")
    msg, ancdata, _flags, _addr = conn.recvmsg(
        65536,
        socket.CMSG_SPACE(3 * fds.itemsize),
    )
    for cmsg_level, cmsg_type, cmsg_data in ancdata:
        if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
            # Truncate to exact multiple of sizeof(int)
            usable = len(cmsg_data) - (len(cmsg_data) % fds.itemsize)
            fds.frombytes(cmsg_data[:usable])

    line = msg.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
    if not line:
        return {}, list(fds)
    return json.loads(line), list(fds)


def _spawn_joined_process(
    argv: list[str],
    fds: list[int],
    *,
    cwd: str | None = None,
    extra_env: dict[str, str] | None = None,
) -> int:
    """Fork and exec ``argv`` attached to the received stdin/stdout/stderr FDs."""
    if len(fds) != 3:
        raise ValueError(f"Expected 3 stdio file descriptors, received {len(fds)}")
    stdin_fd, stdout_fd, stderr_fd = fds

    env = os.environ.copy()
    if extra_env:
        for k, v in extra_env.items():
            env[str(k)] = str(v)

    pid = os.fork()
    if pid == 0:
        try:
            # Make PTY controlling terminal if stdin is a TTY so Ctrl+C & job control work
            if os.isatty(stdin_fd):
                try:
                    os.setsid()
                    fcntl.ioctl(stdin_fd, termios.TIOCSCTTY, 0)
                except OSError:
                    pass

            os.dup2(stdin_fd, 0)
            os.dup2(stdout_fd, 1)
            os.dup2(stderr_fd, 2)

            # Close original received FDs if > 2
            for fd in set(fds):
                if fd > 2:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

            if cwd:
                try:
                    os.chdir(cwd)
                except OSError:
                    pass

            os.execvpe(argv[0], argv, env)
        except OSError as e:
            try:
                os.write(2, f"bui-join: failed to exec {argv[0]}: {e}\n".encode())
            except OSError:
                pass
            os._exit(127 if isinstance(e, FileNotFoundError) else 1)

    # Parent: close received FDs immediately so EOF propagates properly
    for fd in set(fds):
        try:
            os.close(fd)
        except OSError:
            pass

    return pid


def serve_join_socket(
    socket_path: Path,
    primary_cmd: list[str] | None = None,
) -> int:
    """Serve join requests while ``primary_cmd`` runs (or until SIGTERM if None)."""
    socket_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    socket_path.unlink(missing_ok=True)

    old_umask = os.umask(0o177)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        srv.bind(str(socket_path))
        os.chmod(socket_path, 0o600)
        srv.listen(16)
    finally:
        os.umask(old_umask)

    primary_proc: subprocess.Popen | None = None
    if primary_cmd:
        primary_proc = subprocess.Popen(primary_cmd)

    running = True

    def _stop(*_args: Any) -> None:
        nonlocal running
        running = False

    import threading

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)

    # Track active joined children: child_pid -> client_conn
    active_joined: dict[int, socket.socket] = {}
    primary_exit_code = 0

    try:
        while running:
            # Reap finished joined children and notify their waiting clients
            for jpid in list(active_joined):
                try:
                    wpid, status = os.waitpid(jpid, os.WNOHANG)
                except ChildProcessError:
                    wpid, status = jpid, 0
                if wpid != 0:
                    code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else (128 + os.WTERMSIG(status) if os.WIFSIGNALED(status) else 1)
                    conn = active_joined.pop(jpid)
                    try:
                        conn.sendall((json.dumps({"ok": True, "exit_code": code}) + "\n").encode())
                    except OSError:
                        pass
                    finally:
                        conn.close()

            # Check if primary command has finished
            if primary_proc is not None:
                ret = primary_proc.poll()
                if ret is not None:
                    primary_exit_code = ret
                    break

            try:
                readable, _, _ = select.select([srv], [], [], 0.1)
            except (InterruptedError, OSError):
                continue

            if not readable:
                continue

            try:
                conn, _ = srv.accept()
            except OSError:
                continue

            fds: list[int] = []
            try:
                conn.settimeout(5.0)
                req, fds = _recv_request_and_fds(conn)
                cmd = req.get("cmd")
                if cmd == "ping":
                    for fd in set(fds):
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                    conn.sendall((json.dumps({"ok": True, "pid": os.getpid()}) + "\n").encode())
                    conn.close()
                elif cmd == "exec":
                    argv = req.get("argv")
                    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) for x in argv):
                        raise ValueError("argv must be a non-empty list of strings")
                    cwd = req.get("cwd")
                    extra_env = req.get("env") if isinstance(req.get("env"), dict) else None
                    child_pid = _spawn_joined_process(argv, fds, cwd=cwd, extra_env=extra_env)
                    fds = []  # Ownership transferred/closed
                    active_joined[child_pid] = conn
                else:
                    raise ValueError(f"Unknown join command: {cmd!r}")
            except Exception as e:
                for fd in set(fds):
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                try:
                    conn.sendall((json.dumps({"ok": False, "error": str(e)}) + "\n").encode())
                except OSError:
                    pass
                conn.close()
    finally:
        # Clean up any still-attached client sockets
        for jpid, conn in list(active_joined.items()):
            try:
                os.kill(jpid, signal.SIGTERM)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
        if primary_proc is not None and primary_proc.poll() is None:
            try:
                primary_proc.terminate()
                primary_proc.wait(timeout=2.0)
            except Exception:
                try:
                    primary_proc.kill()
                except OSError:
                    pass
        srv.close()
        socket_path.unlink(missing_ok=True)

    return primary_exit_code


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="bui in-sandbox namespace join helper")
    parser.add_argument("--socket", required=True, help="Unix socket path inside sandbox")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Primary command after --")
    args = parser.parse_args(argv)

    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]

    code = serve_join_socket(Path(args.socket), cmd if cmd else None)
    sys.exit(code)


if __name__ == "__main__":
    main()
