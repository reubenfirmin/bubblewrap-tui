"""Per-sandbox PipeWire ``SecurityContext`` session managed via ``pw-container`` (#209, #268)."""

from __future__ import annotations

import json
import os
import pty
import re
import select
import stat
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from bui.core.desktop import media_discovery
from bui.core.desktop.media_discovery import PipeWireMediaError
from bui.core.detection import (
    RuntimeDirError,
    detect_dbus_session,
    format_package_install_hint,
    get_runtime_dir,
)

# Exact stdout announcement line emitted by pw-container (#360).
_PW_CONTAINER_SOCKET_RE = re.compile(r"^new socket:\s+(\S+)$")

# Host daemon socket basenames that must NEVER be accepted as a pw-container
# SecurityContext socket or unlinked on cleanup (#360).
_FORBIDDEN_HOST_SOCKET_NAMES: frozenset[str] = frozenset(
    {
        "pipewire-0",
        "pipewire-0-manager",
        "bus",
    }
)


def _read_pw_container_socket_path(fd: int, proc: subprocess.Popen[bytes], timeout: float) -> str | None:
    """Read stdout from ``pw-container`` until an exact ``new socket: <path>`` line appears (#360)."""
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        remaining = max(0.01, deadline - time.monotonic())
        ready, _, _ = select.select([fd], [], [], min(0.1, remaining))
        if ready:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in buf:
                for raw_line in buf.decode("utf-8", errors="replace").splitlines():
                    m = _PW_CONTAINER_SOCKET_RE.match(raw_line.strip())
                    if m:
                        return m.group(1)
        elif proc.poll() is not None:
            break
    if not buf:
        return None
    for raw_line in buf.decode("utf-8", errors="replace").splitlines():
        m = _PW_CONTAINER_SOCKET_RE.match(raw_line.strip())
        if m:
            return m.group(1)
    return None


def _read_stderr_snippet(proc: subprocess.Popen[bytes], max_bytes: int = 1024) -> str:
    """Best-effort non-blocking/post-exit read of stderr diagnostics from ``pw-container``."""
    err_pipe = proc.stderr
    if err_pipe is None:
        return ""
    try:
        fd = err_pipe.fileno()
        if proc.poll() is not None:
            data = err_pipe.read(max_bytes)
            return data.decode("utf-8", errors="replace").strip()
        ready, _, _ = select.select([fd], [], [], 0.05)
        if not ready:
            return ""
        return os.read(fd, max_bytes).decode("utf-8", errors="replace").strip()
    except (OSError, ValueError):
        return ""


def _collect_forbidden_host_sockets(
    runtime_dir: Path,
) -> tuple[set[Path], set[tuple[int, int]]]:
    """Snapshot host daemon socket paths and pre-existing runtime-dir socket inodes (#360)."""
    forbidden_paths: set[Path] = set()
    preexisting_inodes: set[tuple[int, int]] = set()

    uid_rt = Path(f"/run/user/{os.getuid()}")
    candidates: list[Path] = [
        runtime_dir / "pulse" / "native",
        uid_rt / "pulse" / "native",
    ]
    for base in (runtime_dir, uid_rt):
        for name in _FORBIDDEN_HOST_SOCKET_NAMES:
            candidates.append(base / name)

    detected_pw = media_discovery.detect_pipewire_socket()
    if detected_pw is not None:
        candidates.append(detected_pw)
    try:
        for dbus_sock in detect_dbus_session():
            candidates.append(Path(dbus_sock))
    except RuntimeDirError:
        pass

    for cand in candidates:
        forbidden_paths.add(cand)
        try:
            forbidden_paths.add(cand.resolve())
        except OSError:
            pass
        try:
            st = os.lstat(cand)
            if stat.S_ISSOCK(st.st_mode):
                preexisting_inodes.add((st.st_dev, st.st_ino))
        except OSError:
            pass

    # Also snapshot every pre-existing Unix socket currently in runtime_dir so
    # pw-container can never point bui at an existing host daemon socket.
    try:
        with os.scandir(runtime_dir) as it:
            for entry in it:
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISSOCK(st.st_mode):
                    p = Path(entry.path)
                    forbidden_paths.add(p)
                    try:
                        forbidden_paths.add(p.resolve())
                    except OSError:
                        pass
                    preexisting_inodes.add((st.st_dev, st.st_ino))
    except OSError:
        pass

    return forbidden_paths, preexisting_inodes


@dataclass
class PipeWireMediaSession:
    """Per-sandbox PipeWire ``SecurityContext`` socket managed via ``pw-container``."""

    socket_path: Path
    sandbox_socket_path: str
    process: subprocess.Popen[bytes]
    app_id: str
    instance_id: str
    pid_starttime: int | None = None
    _handed_over: bool = False

    @classmethod
    def start(
        cls,
        *,
        app_id: str,
        instance_id: str,
        sandbox_engine: str = "bui",
        pw_container_bin: str | None = None,
        startup_timeout: float = 3.0,
    ) -> PipeWireMediaSession:
        """Spawn ``pw-container`` to create an isolated PipeWire SecurityContext socket."""
        binary = pw_container_bin or media_discovery.find_pw_container()
        if not binary:
            hint = format_package_install_hint("pipewire-utils")
            raise PipeWireMediaError(f"pw-container not found ({hint})")

        try:
            runtime_dir = get_runtime_dir()
        except RuntimeDirError as e:
            raise PipeWireMediaError(str(e)) from e

        forbidden_paths, preexisting_inodes = _collect_forbidden_host_sockets(runtime_dir)

        props = {
            "pipewire.sec.engine": sandbox_engine,
            "pipewire.sec.app-id": app_id,
            "pipewire.sec.instance-id": instance_id,
            "pipewire.access": "restricted",
        }
        cmd = [binary, "-P", json.dumps(props, separators=(",", ":"))]
        master_fd: int | None = None
        slave_fd: int | None = None
        try:
            try:
                master_fd, slave_fd = pty.openpty()
            except OSError:
                master_fd, slave_fd = None, None

            # Keep stderr on a SEPARATE pipe (never merged into stdout PTY, #360) so
            # stderr diagnostics ending in a host socket path cannot spoof stdout.
            # Set umask 0077 so pw-container creates its socket 0600/0700 atomically.
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=slave_fd if slave_fd is not None else subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                close_fds=True,
                umask=0o077,
            )
        except OSError as e:
            for fd in (master_fd, slave_fd):
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            raise PipeWireMediaError(f"Failed to start pw-container: {e}") from e
        finally:
            if slave_fd is not None:
                try:
                    os.close(slave_fd)
                except OSError:
                    pass

        def _terminate_proc() -> None:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass

        try:
            read_fd = master_fd if master_fd is not None else (
                proc.stdout.fileno() if proc.stdout is not None else -1
            )
            addr_token = (
                _read_pw_container_socket_path(read_fd, proc, startup_timeout)
                if read_fd >= 0
                else None
            )
        finally:
            if master_fd is not None:
                try:
                    os.close(master_fd)
                except OSError:
                    pass

        if not addr_token:
            err = _read_stderr_snippet(proc)
            _terminate_proc()
            raise PipeWireMediaError(
                "pw-container did not output a valid 'new socket: <path>' line on stdout"
                + (f": {err}" if err else "")
            )

        sock_path = Path(addr_token)
        if not sock_path.is_absolute():
            sock_path = runtime_dir / sock_path

        try:
            deadline = time.monotonic() + 1.0
            while not os.path.lexists(sock_path) and time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                time.sleep(0.02)

            # Fail closed if pw-container exited before or after printing a path (#360).
            if proc.poll() is not None:
                err = _read_stderr_snippet(proc)
                raise PipeWireMediaError(
                    f"pw-container exited unexpectedly (code {proc.returncode})"
                    + (f": {err}" if err else "")
                )

            st = os.lstat(sock_path)
            if stat.S_ISLNK(st.st_mode):
                raise PipeWireMediaError(f"Refusing symlinked pw-container socket path: {sock_path}")
            if not stat.S_ISSOCK(st.st_mode):
                raise PipeWireMediaError(f"pw-container path is not a Unix socket: {sock_path}")
            if st.st_uid != os.getuid():
                raise PipeWireMediaError(
                    f"Refusing pw-container socket owned by another UID ({st.st_uid}): {sock_path}"
                )

            # Unconditionally reject host daemon sockets and pre-existing runtime sockets (#360).
            try:
                resolved_sock = sock_path.resolve()
            except OSError:
                resolved_sock = sock_path
            if (
                sock_path in forbidden_paths
                or resolved_sock in forbidden_paths
                or sock_path.name in _FORBIDDEN_HOST_SOCKET_NAMES
                or resolved_sock.name in _FORBIDDEN_HOST_SOCKET_NAMES
                or (st.st_dev, st.st_ino) in preexisting_inodes
            ):
                raise PipeWireMediaError(
                    f"Refusing pre-existing or host daemon socket path from pw-container: {sock_path}"
                )

            if stat.S_IMODE(st.st_mode) != 0o600:
                # Re-verify non-symlink immediately before tightening mode
                st2 = os.lstat(sock_path)
                if (
                    stat.S_ISLNK(st2.st_mode)
                    or not stat.S_ISSOCK(st2.st_mode)
                    or st2.st_uid != os.getuid()
                    or (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino)
                ):
                    raise PipeWireMediaError(f"Unsafe pw-container socket state: {sock_path}")
                os.chmod(sock_path, 0o600)

            # Final liveness check right before returning session (catches immediate crash/exit, #360).
            try:
                proc.wait(timeout=0.05)
            except subprocess.TimeoutExpired:
                pass
            if proc.poll() is not None:
                err = _read_stderr_snippet(proc)
                raise PipeWireMediaError(
                    f"pw-container exited during socket validation (code {proc.returncode})"
                    + (f": {err}" if err else "")
                )
        except PipeWireMediaError:
            _terminate_proc()
            raise
        except OSError as e:
            _terminate_proc()
            raise PipeWireMediaError(f"PipeWire SecurityContext socket unavailable: {e}") from e
        except BaseException:
            _terminate_proc()
            raise

        from bui.core.runtime.registry import read_pid_starttime

        sandbox_dest = str(runtime_dir / "pipewire-0")
        return cls(
            socket_path=sock_path,
            sandbox_socket_path=sandbox_dest,
            process=proc,
            app_id=app_id,
            instance_id=instance_id,
            pid_starttime=read_pid_starttime(proc.pid),
        )

    def detach_handover(self) -> int | None:
        """Hand ownership of the ``pw-container`` helper PID to ``detach_holder``."""
        if self._handed_over:
            return None
        self._handed_over = True
        for pipe in (self.process.stdout, self.process.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        return self.process.pid

    def abort_detach_handover(self) -> None:
        """Reclaim ownership if detached launch failed before lifecycle handoff (#262)."""
        if not self._handed_over:
            return
        self._handed_over = False

    def stop(self) -> None:
        """Terminate ``pw-container`` (foreground exit) so PipeWire destroys the context."""
        if self._handed_over:
            return
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        for pipe in (self.process.stdout, self.process.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        # Defense-in-depth: never unlink host daemon socket names (#360).
        if self.socket_path.name not in _FORBIDDEN_HOST_SOCKET_NAMES:
            try:
                self.socket_path.unlink(missing_ok=True)
            except OSError:
                pass
