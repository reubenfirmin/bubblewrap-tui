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
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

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


def _run_with_pty(
    cmd: list[str],
    seccomp_fd: int | None = None,
    *,
    extra_pass_fds: tuple[int, ...] = (),
    on_spawn: Callable[[int], None] | None = None,
) -> int:
    """Run command in a pty with proper cleanup of orphaned processes.

    This handles the case where pasta exits but bwrap gets orphaned to init,
    which would otherwise leave pty.spawn() hanging. Also handles --new-session
    terminal issues (bwrap issue #369).

    Args:
        cmd: Command to execute
        seccomp_fd: Optional FD for seccomp filter (closed in parent after fork)
        extra_pass_fds: Optional additional inherited FDs to close in parent after fork
        on_spawn: Optional callback invoked in parent with the spawned child PID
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

    # Parent - close inherited FDs (child inherited them)
    for inherited_fd in ((seccomp_fd,) if seccomp_fd is not None else ()) + extra_pass_fds:
        if inherited_fd is not None:
            try:
                os.close(inherited_fd)
            except OSError:
                pass

    if on_spawn is not None:
        on_spawn(pid)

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
    on_spawn: Callable[[int], None] | None = None,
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
    """Spawn command detached in a new session with stdio redirected to /dev/null.

    Suitable for GUI desktop applications and `.desktop` launchers so the
    launcher process exits immediately without hanging or requiring a TTY.
    """
    pass_fds = tuple(fd for fd in ((seccomp_fd,) if seccomp_fd is not None else ()) + extra_pass_fds if fd is not None)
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
    enable_join: bool = False,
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
    from bui.core.runtime import (
        RunningInstance,
        find_scope_cgroup_path,
        has_systemd_user_session,
        make_scope_unit_name,
        register_running_instance,
        unregister_running_instance,
        update_running_instance,
    )

    # Detached processes must survive after this launcher exits; PR_SET_PDEATHSIG
    # from --die-with-parent would otherwise kill bwrap immediately on launcher exit.
    if detach:
        config.process.die_with_parent = False

    # Start filtered xdg-dbus-proxy if D-Bus is enabled (unless raw host D-Bus was explicitly requested)
    dbus_session = None
    wayland_sec_session = None
    runtime_file_map = dict(file_map) if file_map else None
    extra_pass_fds: tuple[int, ...] = ()
    instance_id = uuid.uuid4().hex[:8]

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

        runtime_file_map = dict(runtime_file_map) if runtime_file_map else {}
        runtime_file_map["/dbus.sock"] = str(dbus_session.socket_path)
        runtime_file_map["/dbus.sandbox_path"] = dbus_session.sandbox_socket_path
        if detach:
            hold_fd = dbus_session.detach_handover()
            if hold_fd is not None:
                extra_pass_fds = (*extra_pass_fds, hold_fd)

    # Opportunistically upgrade Wayland display access to compositor-enforced wp_security_context_v1
    if config.desktop.allow_display:
        from bui.core.wayland_security import WaylandSecurityContextSession

        wayland_sec_session = WaylandSecurityContextSession.start(
            app_id=sandbox_name or (Path(config.command[0]).name if config.command else "bui"),
            instance_id=instance_id,
        )
        if wayland_sec_session is not None:
            runtime_file_map = dict(runtime_file_map) if runtime_file_map else {}
            runtime_file_map["/wayland.sock"] = str(wayland_sec_session.socket_path)
            runtime_file_map["/wayland.sandbox_path"] = wayland_sec_session.sandbox_socket_path
            runtime_file_map["/wayland.display_name"] = wayland_sec_session.sandbox_display_name
            if detach:
                wl_hold_fd = wayland_sec_session.detach_handover()
                if wl_hold_fd is not None:
                    extra_pass_fds = (*extra_pass_fds, wl_hold_fd)

    join_socket_path: Path | None = None
    if enable_join:
        from bui.core.runtime.join import get_join_dir_path, get_join_socket_path

        join_dir = get_join_dir_path(instance_id)
        join_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        join_socket_path = get_join_socket_path(instance_id)
        join_helper_script = Path(__file__).parent / "runtime" / "join_helper.py"
        runtime_file_map = dict(runtime_file_map) if runtime_file_map else {}
        runtime_file_map["/join.dir"] = str(join_dir)
        runtime_file_map["/join.helper"] = str(join_helper_script)

    network_filter = config.network_filter
    if network_filter.is_audit_mode():
        effective_net_mode = "audit"
    elif network_filter.is_filter_mode() and network_filter.requires_pasta():
        effective_net_mode = "filter"
    elif config.network.share_net:
        effective_net_mode = "full"
    else:
        effective_net_mode = "offline"

    use_scope = has_systemd_user_session()
    scope_unit = make_scope_unit_name(sandbox_name, instance_id) if use_scope else None
    registered_instance: RunningInstance | None = None

    net_control_socket_path: Path | None = None
    if network_filter.is_filter_mode() and network_filter.requires_pasta():
        from bui.core.net.control import get_net_control_socket_path
        net_control_socket_path = get_net_control_socket_path(instance_id)

    def _on_spawn(pid: int) -> None:
        nonlocal registered_instance
        cgroup_path = find_scope_cgroup_path(scope_unit, pid=pid) if scope_unit else None
        inst = RunningInstance(
            instance_id=instance_id,
            compartment=sandbox_name,
            command=list(config.command),
            root_pid=pid,
            systemd_unit=scope_unit,
            cgroup_path=str(cgroup_path) if cgroup_path else None,
            detached=detach,
            bound_dirs=[
                {"path": str(bd.path), "readonly": bd.readonly}
                for bd in config.bound_dirs
            ],
            network_mode=effective_net_mode,
            dbus_proxy_socket=str(dbus_session.socket_path) if dbus_session else None,
            net_control_socket=str(net_control_socket_path) if net_control_socket_path else None,
            join_socket=str(join_socket_path) if join_socket_path else None,
        )
        registered_instance = inst
        try:
            register_running_instance(inst)
        except OSError:
            pass

    def _on_bwrap_info(info: dict[str, Any]) -> None:
        if registered_instance is None or not info:
            return
        child_pid = info.get("child-pid")
        if isinstance(child_pid, int):
            registered_instance.child_pid = child_pid
        ns: dict[str, int] = {}
        for key, short in (
            ("mnt-namespace", "mnt"),
            ("pid-namespace", "pid"),
            ("net-namespace", "net"),
            ("user-namespace", "user"),
        ):
            val = info.get(key)
            if isinstance(val, int):
                ns[short] = val
        if ns:
            registered_instance.namespaces = ns
        try:
            update_running_instance(registered_instance)
        except OSError:
            pass

    exit_code = 0
    extra_kwargs: dict[str, Any] = {
        "on_spawn": _on_spawn,
    }
    if scope_unit:
        extra_kwargs["scope_unit"] = scope_unit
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
                k: v
                for k, v in extra_kwargs.items()
                if k in ("detach", "quiet", "extra_pass_fds", "scope_unit", "on_spawn")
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
            pasta_kwargs = dict(extra_kwargs)
            if net_control_socket_path is not None:
                pasta_kwargs["net_control_socket"] = net_control_socket_path
            exit_code = execute_with_network_filter(
                config,
                runtime_file_map,
                build_command_fn,
                sandbox_name if overlay_dirs else None,
                overlay_dirs,
                **pasta_kwargs,
            )
        else:
            direct_kwargs = dict(extra_kwargs)
            if not scope_unit:
                direct_kwargs["use_info_fd"] = True
                direct_kwargs["on_info"] = _on_bwrap_info
            exit_code = _execute_direct(
                config,
                runtime_file_map,
                build_command_fn,
                sandbox_name,
                overlay_dirs,
                ephemeral_sandbox_dir,
                **direct_kwargs,
            )
    finally:
        if not detach and registered_instance is not None:
            try:
                unregister_running_instance(instance_id)
            except OSError:
                pass
        if dbus_session is not None:
            dbus_session.stop()
        if wayland_sec_session is not None:
            wayland_sec_session.stop()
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
    scope_unit: str | None = None,
    on_spawn: Callable[[int], None] | None = None,
    use_info_fd: bool = False,
    on_info: Callable[[dict[str, Any]], None] | None = None,
) -> int:
    """Execute directly without pasta.

    Uses PTY by default to handle --new-session terminal issues (bwrap issue #369).
    Supports non-PTY foreground execution, detached background execution for GUI apps,
    transient systemd user scope wrapping, and ``bwrap --info-fd`` fallback tracking.
    """
    from bui.core.commandoutput import print_execution_header
    from bui.core.runtime.scope import prepare_info_fd, read_info_fd, wrap_with_systemd_scope

    cmd = build_command_fn(config, file_map)

    # Prepare seccomp FD if seccomp filter is present
    cmd, seccomp_fd = prepare_seccomp_fd(cmd, file_map)

    # Fallback tracking via bwrap --info-fd when systemd scope is not used
    info_r_fd: int | None = None
    info_w_fd: int | None = None
    if use_info_fd and not scope_unit:
        cmd, info_r_fd, info_w_fd = prepare_info_fd(cmd)
        if info_w_fd is not None:
            extra_pass_fds = (*extra_pass_fds, info_w_fd)

    if scope_unit:
        cmd = wrap_with_systemd_scope(cmd, scope_unit)

    if not quiet and not detach:
        print_execution_header(
            cmd,
            sandbox_name=sandbox_name if overlay_dirs else None,
            overlay_dirs=overlay_dirs,
        )

    def _combined_on_spawn(pid: int) -> None:
        if on_spawn is not None:
            on_spawn(pid)
        if info_r_fd is not None:
            info = read_info_fd(info_r_fd)
            if on_info is not None and info:
                on_info(info)

    effective_on_spawn = _combined_on_spawn if (on_spawn is not None or info_r_fd is not None) else None

    sys.stdout.flush()
    sys.stderr.flush()

    run_kwargs: dict[str, Any] = {}
    if extra_pass_fds:
        run_kwargs["extra_pass_fds"] = extra_pass_fds
    if effective_on_spawn is not None:
        run_kwargs["on_spawn"] = effective_on_spawn

    try:
        if detach:
            return _run_detached(cmd, seccomp_fd, **run_kwargs)
        if not use_pty:
            return _run_without_pty(cmd, seccomp_fd, **run_kwargs)
        return _run_with_pty(cmd, seccomp_fd, **run_kwargs)
    except Exception:
        if info_r_fd is not None:
            try:
                os.close(info_r_fd)
            except OSError:
                pass
        raise
