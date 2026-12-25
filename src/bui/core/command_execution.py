"""Command execution and cleanup for sandboxed processes."""

from __future__ import annotations

import fcntl
import io
import os
import pty
import select
import shutil
import signal
import subprocess
import sys
import termios
import time
import tty
from pathlib import Path
from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:
    from bui.core.model.sandbox_config import SandboxConfig


def prepare_seccomp_fd(cmd: list[str], file_map: dict[str, str] | None) -> tuple[list[str], int | None]:
    """Open seccomp file and add --seccomp FD to bwrap command.

    Args:
        cmd: The bwrap command list
        file_map: Mapping of dest_path -> source_path for virtual files

    Returns:
        Tuple of (modified_command, fd_to_close_after_exec)
        The fd should be closed after fork in the parent, but inherited by child.
    """
    if not file_map or "/seccomp.bpf" not in file_map:
        return cmd, None

    # Open the seccomp BPF file - this FD will be inherited by the child
    fd = os.open(file_map["/seccomp.bpf"], os.O_RDONLY)

    # Python 3 defaults to O_CLOEXEC, but we need the FD to survive exec
    os.set_inheritable(fd, True)

    # Insert --seccomp FD right after 'bwrap'
    # bwrap expects: bwrap --seccomp FD [other args] -- command
    new_cmd = [cmd[0], "--seccomp", str(fd)] + cmd[1:]

    return new_cmd, fd


def _copy_winsize(src_fd: int, dst_fd: int) -> None:
    """Copy terminal window size (rows/cols/pixels) from src_fd to dst_fd.

    src_fd should be a controlling-terminal fd; dst_fd a PTY master. A freshly
    forked PTY slave defaults to 0x0, which makes size-sensitive TUIs (e.g.
    bubbletea apps like opencode) collapse their layout. Setting TIOCSWINSZ on
    the master also delivers SIGWINCH to the child, so the sandboxed program
    learns its real size. No-op if either fd isn't a terminal.
    """
    try:
        winsize = fcntl.ioctl(src_fd, termios.TIOCGWINSZ, b"\x00" * 8)
        fcntl.ioctl(dst_fd, termios.TIOCSWINSZ, winsize)
    except OSError:
        pass


def _controlling_tty_fd() -> int | None:
    """Return a usable terminal fd among stdin/stdout/stderr, or None."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        try:
            fd = stream.fileno()
        except (io.UnsupportedOperation, OSError, ValueError):
            continue
        if os.isatty(fd):
            return fd
    return None


def _get_descendants(pid: int) -> list[int]:
    """Get all descendant PIDs by traversing /proc.

    Works across session boundaries (unlike process groups).
    Returns children-first order for safe termination.
    """
    descendants = []
    to_visit = [pid]

    while to_visit:
        current = to_visit.pop(0)
        try:
            children_path = Path(f"/proc/{current}/task/{current}/children")
            if children_path.exists():
                children_text = children_path.read_text().strip()
                if children_text:
                    for child_str in children_text.split():
                        try:
                            child_pid = int(child_str)
                            if child_pid not in descendants:
                                descendants.append(child_pid)
                                to_visit.append(child_pid)
                        except ValueError:
                            continue
        except (OSError, PermissionError):
            continue

    descendants.reverse()  # Kill deepest first
    return descendants


def _run_with_pty(cmd: list[str], seccomp_fd: int | None = None) -> int:
    """Run command in a pty with proper cleanup of orphaned processes.

    This handles the case where pasta exits but bwrap gets orphaned to init,
    which would otherwise leave pty.spawn() hanging. Also handles --new-session
    terminal issues (bwrap issue #369).

    Args:
        cmd: Command to execute
        seccomp_fd: Optional FD for seccomp filter (closed in parent after fork)
    """
    pid, fd = pty.fork()

    if pid == 0:
        # Child - exec the command
        try:
            os.execvp(cmd[0], cmd)
        except OSError as e:
            # Write to stderr (fd 2) directly since we're in raw mode
            os.write(2, f"Error: Failed to execute {cmd[0]}: {e}\n".encode())
            os._exit(127 if isinstance(e, FileNotFoundError) else 1)

    def cleanup_child() -> int:
        """Terminate and reap the child process and all descendants."""
        # Check if child already exited
        try:
            result = os.waitpid(pid, os.WNOHANG)
            if result[0] != 0:
                status = result[1]
                if os.WIFEXITED(status):
                    return os.WEXITSTATUS(status)
                return 1
        except ChildProcessError:
            return 0

        # Find all descendants before signaling (works across session boundaries)
        descendants = _get_descendants(pid)

        # Send SIGTERM to descendants first (children before parents)
        for desc_pid in descendants:
            try:
                os.kill(desc_pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass

        # Send SIGTERM to the process group
        try:
            os.killpg(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            # Process already gone or we can't signal it
            pass

        # Wait up to 2 seconds for termination
        for _ in range(20):
            time.sleep(0.1)
            try:
                result = os.waitpid(pid, os.WNOHANG)
                if result[0] != 0:
                    status = result[1]
                    if os.WIFEXITED(status):
                        return os.WEXITSTATUS(status)
                    return 1
            except ChildProcessError:
                return 0

        # Still running - SIGKILL descendants first
        for desc_pid in descendants:
            try:
                os.kill(desc_pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass

        # SIGKILL the process group
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

        # Reap with blocking wait
        try:
            _, status = os.waitpid(pid, 0)
            if os.WIFEXITED(status):
                return os.WEXITSTATUS(status)
            return 1
        except ChildProcessError:
            return 0

    # Parent - close seccomp FD (child inherited it)
    if seccomp_fd is not None:
        try:
            os.close(seccomp_fd)
        except OSError:
            pass

    # Parent - propagate the terminal window size to the PTY. A fresh PTY slave
    # defaults to 0x0, which collapses size-sensitive TUIs (bubbletea, etc.).
    # Set the initial size and forward later resizes via SIGWINCH.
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

    # Parent - copy data between pty and stdin/stdout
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
            # Check if child is still alive
            result = os.waitpid(pid, os.WNOHANG)
            if result[0] != 0:
                # Child exited
                status = result[1]
                if os.WIFEXITED(status):
                    return os.WEXITSTATUS(status)
                return 1

            # Wait for data on stdin or pty
            try:
                read_fds = [fd] if stdin_fd is None else [stdin_fd, fd]
                r, _, _ = select.select(read_fds, [], [], 0.1)
            except (select.error, ValueError):
                break

            if stdin_fd is not None and stdin_fd in r:
                try:
                    data = os.read(stdin_fd, 1024)
                    if data:
                        # Intercept Ctrl+C (0x03) to handle cleanup ourselves
                        # This prevents pasta from dying before we can find descendants
                        if b'\x03' in data:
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
                        # EOF on pty - child closed it
                        break
                except OSError:
                    break
    except KeyboardInterrupt:
        return cleanup_child()
    finally:
        # Restore SIGWINCH handler
        if old_winch is not None:
            try:
                signal.signal(signal.SIGWINCH, old_winch)
            except (ValueError, OSError):
                pass
        # Restore terminal settings
        if old_settings is not None and stdin_fd is not None:
            termios.tcsetattr(stdin_fd, termios.TCSADRAIN, old_settings)
        # Close pty fd
        try:
            os.close(fd)
        except OSError:
            pass

    # Reap child and get exit status
    return cleanup_child()


def _run_without_pty(
    cmd: list[str],
    seccomp_fd: int | None = None,
    extra_pass_fds: tuple[int, ...] = (),
) -> int:
    """Run command directly without allocating a PTY.

    Suitable for non-interactive commands, pipelines, or environments without
    a controlling terminal. Cleans up descendant processes on KeyboardInterrupt.
    """
    pass_fds = tuple(fd for fd in ((seccomp_fd,) if seccomp_fd is not None else ()) + extra_pass_fds if fd is not None)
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
) -> int:
    """Spawn command detached in a new session with stdio redirected to /dev/null.

    Suitable for GUI desktop applications and `.desktop` launchers so the
    launcher process exits immediately without hanging or requiring a TTY.
    """
    pass_fds = tuple(fd for fd in ((seccomp_fd,) if seccomp_fd is not None else ()) + extra_pass_fds if fd is not None)
    try:
        subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
            pass_fds=pass_fds,
        )
        return 0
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


def _fix_overlay_workdir_permissions(path: Path) -> None:
    """Fix permissions on overlayfs workdir before deletion.

    Overlayfs sets workdir permissions to 000 to prevent direct access.
    Since the user owns the directory, we can chmod it to allow deletion.

    Runs during cleanup (inside a `finally`), so it must never raise: os.walk
    itself can fail on symlink loops, mid-traversal deletions, or filesystem
    errors. We swallow those so the surrounding rmtree still runs.
    """
    try:
        for root, dirs, files in os.walk(path, topdown=True, onerror=lambda e: None):
            for d in dirs:
                dir_path = Path(root) / d
                try:
                    current_mode = dir_path.stat().st_mode
                    if current_mode & 0o700 != 0o700:
                        os.chmod(dir_path, current_mode | 0o700)
                except OSError:
                    pass
    except OSError:
        # If walk itself fails, cleanup may be incomplete but don't crash.
        pass


def execute_sandbox(
    config: "SandboxConfig",
    file_map: dict[str, str] | None,
    build_command_fn: Callable[["SandboxConfig", dict[str, str] | None], list[str]],
    sandbox_name: str | None,
    overlay_dirs: list[Path],
    ephemeral_sandbox_dir: Path | None,
    *,
    detach: bool = False,
    use_pty: bool = True,
    quiet: bool = False,
) -> None:
    """Execute a sandboxed command and handle cleanup.

    Dispatches to the appropriate execution path based on network mode.
    Cleans up ephemeral sandbox directories after execution (skipped in
    detached mode since the sandbox continues running after this process exits).

    Args:
        config: SandboxConfig with all sandbox settings
        file_map: Optional file mapping for virtual user files
        build_command_fn: Function to build bwrap command from config
        sandbox_name: Sandbox name for overlay info display
        overlay_dirs: List of overlay directories being used
        ephemeral_sandbox_dir: Directory to clean up after execution (for auto-generated sandboxes)
        detach: If True, launch detached in a new session without PTY and exit immediately
        use_pty: If False (and not detach), run foreground without allocating a PTY
        quiet: If True, suppress execution header output
    """
    from bui.core.net import execute_with_audit, execute_with_network_filter

    # Detached processes must survive after this launcher exits; PR_SET_PDEATHSIG
    # from --die-with-parent would otherwise kill bwrap immediately on launcher exit.
    if detach:
        config.process.die_with_parent = False

    # Start filtered xdg-dbus-proxy if D-Bus is enabled (unless raw host D-Bus was explicitly requested)
    dbus_session = None
    runtime_file_map = dict(file_map) if file_map else None
    extra_pass_fds: tuple[int, ...] = ()
    if config.desktop.allow_dbus and not config.desktop.dbus_raw:
        from bui.core.dbus_proxy import DBusProxyError, DBusProxySession

        try:
            dbus_session = DBusProxySession.start(
                talk=config._desktop_group.get("dbus_talk") or [],
                own=config._desktop_group.get("dbus_own") or [],
                see=config._desktop_group.get("dbus_see") or [],
            )
        except DBusProxyError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)

        runtime_file_map = dict(file_map) if file_map else {}
        runtime_file_map["/dbus.sock"] = str(dbus_session.socket_path)
        runtime_file_map["/dbus.sandbox_path"] = dbus_session.sandbox_socket_path
        if detach:
            hold_fd = dbus_session.detach_handover()
            if hold_fd is not None:
                extra_pass_fds = (hold_fd,)

    network_filter = config.network_filter
    exit_code = 0
    extra_kwargs: dict[str, object] = {}
    if detach:
        extra_kwargs["detach"] = True
    if not use_pty:
        extra_kwargs["use_pty"] = False
    if quiet:
        extra_kwargs["quiet"] = True
    if extra_pass_fds:
        extra_kwargs["extra_pass_fds"] = extra_pass_fds

    try:
        if network_filter.is_audit_mode():
            audit_kwargs = {
                k: v for k, v in extra_kwargs.items() if k in ("detach", "quiet", "extra_pass_fds")
            }
            exit_code = execute_with_audit(
                config,
                runtime_file_map,
                build_command_fn,
                sandbox_name if overlay_dirs else None,
                overlay_dirs,
                **audit_kwargs,
            )
        elif network_filter.is_filter_mode() and network_filter.requires_pasta():
            exit_code = execute_with_network_filter(
                config,
                runtime_file_map,
                build_command_fn,
                sandbox_name if overlay_dirs else None,
                overlay_dirs,
                **extra_kwargs,
            )
        else:
            exit_code = _execute_direct(
                config,
                runtime_file_map,
                build_command_fn,
                sandbox_name,
                overlay_dirs,
                ephemeral_sandbox_dir,
                **extra_kwargs,
            )
    finally:
        if dbus_session is not None:
            dbus_session.stop()
        if not detach and ephemeral_sandbox_dir and ephemeral_sandbox_dir.exists():
            _fix_overlay_workdir_permissions(ephemeral_sandbox_dir)
            shutil.rmtree(ephemeral_sandbox_dir, ignore_errors=True)

    sys.exit(exit_code)


def _execute_direct(
    config: "SandboxConfig",
    file_map: dict[str, str] | None,
    build_command_fn: Callable[["SandboxConfig", dict[str, str] | None], list[str]],
    sandbox_name: str | None,
    overlay_dirs: list[Path],
    ephemeral_sandbox_dir: Path | None,
    *,
    detach: bool = False,
    use_pty: bool = True,
    quiet: bool = False,
    extra_pass_fds: tuple[int, ...] = (),
) -> int:
    """Execute directly without pasta.

    Uses PTY by default to handle --new-session terminal issues (bwrap issue #369).
    Supports non-PTY foreground execution and detached background execution for GUI apps.
    """
    from bui.core.commandoutput import print_execution_header

    cmd = build_command_fn(config, file_map)

    # Prepare seccomp FD if seccomp filter is present
    cmd, seccomp_fd = prepare_seccomp_fd(cmd, file_map)

    if not quiet and not detach:
        print_execution_header(
            cmd,
            sandbox_name=sandbox_name if overlay_dirs else None,
            overlay_dirs=overlay_dirs,
        )

    sys.stdout.flush()
    sys.stderr.flush()

    if detach:
        return _run_detached(cmd, seccomp_fd, extra_pass_fds=extra_pass_fds)
    if not use_pty:
        return _run_without_pty(cmd, seccomp_fd, extra_pass_fds=extra_pass_fds)
    return _run_with_pty(cmd, seccomp_fd)
