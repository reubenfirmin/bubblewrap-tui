"""Per-sandbox PipeWire ``SecurityContext`` session managed via ``pw-container`` (#209, #268)."""

from __future__ import annotations

import json
import os
import pty
import select
import stat
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from bui.core.desktop import media_discovery
from bui.core.desktop.media_discovery import PipeWireMediaError
from bui.core.detection import RuntimeDirError, format_package_install_hint, get_runtime_dir


def _read_fd_line_with_timeout(fd: int, proc: subprocess.Popen[bytes], timeout: float) -> str:
    """Read the first line printed by ``pw-container`` on ``fd`` within ``timeout`` seconds."""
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
                break
        elif proc.poll() is not None:
            break
    if not buf:
        return ""
    for line in buf.decode("utf-8", errors="replace").splitlines():
        cleaned = line.strip()
        if cleaned:
            return cleaned
    return ""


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

            # Set umask 0077 so pw-container creates its socket 0600/0700 atomically (no race in /tmp)
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=slave_fd if slave_fd is not None else subprocess.PIPE,
                stderr=slave_fd if slave_fd is not None else subprocess.PIPE,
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

        try:
            read_fd = master_fd if master_fd is not None else (
                proc.stdout.fileno() if proc.stdout is not None else -1
            )
            raw_addr = _read_fd_line_with_timeout(read_fd, proc, startup_timeout) if read_fd >= 0 else ""
        finally:
            if master_fd is not None:
                try:
                    os.close(master_fd)
                except OSError:
                    pass

        if not raw_addr:
            err = ""
            if proc.poll() is not None and proc.stderr is not None:
                err = proc.stderr.read().decode("utf-8", errors="replace").strip()
            proc.terminate()
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            raise PipeWireMediaError(
                "pw-container did not output a SecurityContext socket path"
                + (f": {err}" if err else "")
            )

        addr_token = raw_addr.split()[-1].strip()
        sock_path = Path(addr_token)
        if not sock_path.is_absolute():
            sock_path = runtime_dir / sock_path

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
            deadline = time.monotonic() + 1.0
            while not os.path.lexists(sock_path) and time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                time.sleep(0.02)

            st = os.lstat(sock_path)
            if stat.S_ISLNK(st.st_mode):
                raise PipeWireMediaError(f"Refusing symlinked pw-container socket path: {sock_path}")
            if not stat.S_ISSOCK(st.st_mode):
                raise PipeWireMediaError(f"pw-container path is not a Unix socket: {sock_path}")
            if st.st_uid != os.getuid():
                raise PipeWireMediaError(
                    f"Refusing pw-container socket owned by another UID ({st.st_uid}): {sock_path}"
                )
            if stat.S_IMODE(st.st_mode) != 0o600:
                # Re-verify non-symlink immediately before tightening mode
                st2 = os.lstat(sock_path)
                if stat.S_ISLNK(st2.st_mode) or not stat.S_ISSOCK(st2.st_mode) or st2.st_uid != os.getuid():
                    raise PipeWireMediaError(f"Unsafe pw-container socket state: {sock_path}")
                os.chmod(sock_path, 0o600)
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
        try:
            self.socket_path.unlink(missing_ok=True)
        except OSError:
            pass
