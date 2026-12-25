"""Low-level process execution runners (PTY, non-PTY, detached) and seccomp FD setup."""

from __future__ import annotations

import io
import os
import pty
import select
import signal
import subprocess
import sys
import termios
import time
import tty
from pathlib import Path
from typing import Callable

from bui.core.tty import controlling_tty_fd as _controlling_tty_fd
from bui.core.tty import copy_winsize as _copy_winsize


def prepare_seccomp_fd(cmd: list[str], file_map: dict[str, str] | None) -> tuple[list[str], int | None]:
    """Open seccomp file and add ``--seccomp FD`` to a bwrap command.

    Args:
        cmd: The bwrap command list
        file_map: Mapping of dest_path -> source_path for virtual files

    Returns:
        Tuple of ``(modified_command, fd_to_close_after_exec)``.
        The fd should be closed after fork in the parent, but inherited by child.
    """
    if not file_map or "/seccomp.bpf" not in file_map:
        return cmd, None

    fd = os.open(file_map["/seccomp.bpf"], os.O_RDONLY)
    os.set_inheritable(fd, True)
    new_cmd = [cmd[0], "--seccomp", str(fd)] + cmd[1:]
    return new_cmd, fd


def _get_descendants(pid: int) -> list[int]:
    """Get all descendant PIDs of ``pid`` in deepest-first order."""
    from bui.core.runtime.inspector import _collect_descendant_pids

    all_pids = _collect_descendant_pids([pid])
    descendants = [p for p in all_pids if p != pid]
    descendants.reverse()
    return descendants


def _run_with_pty(
    cmd: list[str],
    seccomp_fd: int | None = None,
    *,
    extra_pass_fds: tuple[int, ...] = (),
    on_spawn: Callable[[int], None] | None = None,
) -> int:
    """Run command in a PTY with descendant cleanup and SIGWINCH forwarding."""
    pid, fd = pty.fork()

    if pid == 0:
        try:
            os.execvp(cmd[0], cmd)
        except OSError as e:
            os.write(2, f"Error: Failed to execute {cmd[0]}: {e}\n".encode())
            os._exit(127 if isinstance(e, FileNotFoundError) else 1)

    def cleanup_child() -> int:
        try:
            result = os.waitpid(pid, os.WNOHANG)
            if result[0] != 0:
                status = result[1]
                return os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1
        except ChildProcessError:
            return 0

        descendants = _get_descendants(pid)
        for desc_pid in descendants:
            try:
                os.kill(desc_pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
        try:
            os.killpg(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass

        for _ in range(20):
            time.sleep(0.1)
            try:
                result = os.waitpid(pid, os.WNOHANG)
                if result[0] != 0:
                    status = result[1]
                    return os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1
            except ChildProcessError:
                return 0

        for desc_pid in descendants:
            try:
                os.kill(desc_pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

        try:
            _, status = os.waitpid(pid, 0)
            return os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1
        except ChildProcessError:
            return 0

    for inherited_fd in ((seccomp_fd,) if seccomp_fd is not None else ()) + extra_pass_fds:
        if inherited_fd is not None:
            try:
                os.close(inherited_fd)
            except OSError:
                pass

    if on_spawn is not None:
        on_spawn(pid)

    tty_fd = _controlling_tty_fd()
    old_winch = None
    if tty_fd is not None:
        _copy_winsize(tty_fd, fd)
        try:
            old_winch = signal.signal(
                signal.SIGWINCH, lambda *_: _copy_winsize(tty_fd, fd)
            )
        except (ValueError, OSError):
            old_winch = None

    old_settings = None
    try:
        stdin_fd = sys.stdin.fileno()
        if os.isatty(stdin_fd):
            old_settings = termios.tcgetattr(stdin_fd)
            tty.setraw(stdin_fd)
    except (io.UnsupportedOperation, OSError):
        stdin_fd = None

    try:
        while True:
            result = os.waitpid(pid, os.WNOHANG)
            if result[0] != 0:
                status = result[1]
                return os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1

            try:
                read_fds = [fd] if stdin_fd is None else [stdin_fd, fd]
                r, _, _ = select.select(read_fds, [], [], 0.1)
            except (select.error, ValueError):
                break

            if stdin_fd is not None and stdin_fd in r:
                try:
                    data = os.read(stdin_fd, 1024)
                    if data:
                        if b"\x03" in data:
                            return cleanup_child()
                        os.write(fd, data)
                except OSError:
                    break

            if fd in r:
                try:
                    data = os.read(fd, 1024)
                    if data:
                        try:
                            os.write(sys.stdout.fileno(), data)
                        except (io.UnsupportedOperation, OSError):
                            sys.stdout.buffer.write(data)
                            sys.stdout.buffer.flush()
                    else:
                        break
                except OSError:
                    break
    except KeyboardInterrupt:
        return cleanup_child()
    finally:
        if old_winch is not None:
            try:
                signal.signal(signal.SIGWINCH, old_winch)
            except (ValueError, OSError):
                pass
        if old_settings is not None and stdin_fd is not None:
            termios.tcsetattr(stdin_fd, termios.TCSADRAIN, old_settings)
        try:
            os.close(fd)
        except OSError:
            pass

    return cleanup_child()


def _run_without_pty(
    cmd: list[str],
    seccomp_fd: int | None = None,
    extra_pass_fds: tuple[int, ...] = (),
    on_spawn: Callable[[int], None] | None = None,
) -> int:
    """Run command directly without allocating a PTY."""
    pass_fds = tuple(
        fd for fd in ((seccomp_fd,) if seccomp_fd is not None else ()) + extra_pass_fds if fd is not None
    )
    try:
        proc = subprocess.Popen(cmd, pass_fds=pass_fds)
    except FileNotFoundError as e:
        print(f"Error: Command not found: {e}", file=sys.stderr)
        return 127
    except OSError as e:
        print(f"Error: Failed to execute {cmd[0]}: {e}", file=sys.stderr)
        return 1
    finally:
        for fd in pass_fds:
            try:
                os.close(fd)
            except OSError:
                pass

    if on_spawn is not None:
        on_spawn(proc.pid)

    try:
        return proc.wait()
    except KeyboardInterrupt:
        descendants = _get_descendants(proc.pid)
        for desc_pid in descendants:
            try:
                os.kill(desc_pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
        try:
            proc.terminate()
        except OSError:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            for desc_pid in descendants:
                try:
                    os.kill(desc_pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            try:
                proc.kill()
            except OSError:
                pass
            proc.wait()
        return 130


def _run_detached(
    cmd: list[str],
    seccomp_fd: int | None = None,
    extra_pass_fds: tuple[int, ...] = (),
    on_spawn: Callable[[int], None] | None = None,
) -> int:
    """Spawn command detached in a new session with stdio redirected to ``/dev/null``."""
    pass_fds = tuple(
        fd for fd in ((seccomp_fd,) if seccomp_fd is not None else ()) + extra_pass_fds if fd is not None
    )
    proc = None
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
            pass_fds=pass_fds,
        )
    except FileNotFoundError as e:
        print(f"Error: Command not found: {e}", file=sys.stderr)
        return 127
    except OSError as e:
        print(f"Error: Failed to execute {cmd[0]}: {e}", file=sys.stderr)
        return 1
    finally:
        for fd in pass_fds:
            try:
                os.close(fd)
            except OSError:
                pass

    if on_spawn is not None and proc is not None:
        on_spawn(proc.pid)
    return 0
