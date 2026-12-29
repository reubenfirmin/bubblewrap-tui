"""Low-level process execution runners (PTY, non-PTY, detached) and seccomp FD setup."""

from __future__ import annotations

import fcntl
import io
import os
import pty
import select
import shlex
import signal
import stat
import subprocess
import sys
import termios
import time
import tty
from pathlib import Path
from typing import Callable, Sequence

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


def prepare_secrets_fd(
    cmd: list[str],
    *,
    secrets_payload: str | None = None,
) -> tuple[list[str], int | None]:
    """Upgrade ``--ro-bind <host|sentinel> /run/bui-secrets.env`` to ``--perms 0600 --file FD``.

    When ``secrets_payload`` is provided (or the memfd sentinel is used), writes
    into an anonymous in-memory descriptor (``memfd``) so decrypted secrets never
    touch persistent disk (#236).
    """
    from bui.core.compartments.secrets import (
        SANDBOX_SECRETS_MEMFD_SENTINEL,
        SANDBOX_SECRETS_PATH,
        create_secrets_memfd,
    )

    sep = cmd.index("--") if "--" in cmd else len(cmd)
    for i in range(sep - 2):
        if cmd[i] == "--ro-bind" and cmd[i + 2] == SANDBOX_SECRETS_PATH:
            host_path = cmd[i + 1]
            if host_path == SANDBOX_SECRETS_MEMFD_SENTINEL or secrets_payload is not None:
                if secrets_payload is None:
                    raise ValueError("Missing in-memory secrets payload for memfd sentinel")
                fd = create_secrets_memfd(secrets_payload)
            else:
                fd = os.open(host_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                os.set_inheritable(fd, True)
            new_cmd = [
                *cmd[:i],
                "--perms",
                "0600",
                "--file",
                str(fd),
                SANDBOX_SECRETS_PATH,
                *cmd[i + 3 :],
            ]
            return new_cmd, fd
    return cmd, None


_WRAPPER_BINARIES = frozenset({"systemd-run", "pasta", "bwrap", "bui-launch", "bui"})


def redact_command_for_log(cmd: Sequence[str]) -> list[str]:
    """Return a copy of ``cmd`` with ``--setenv`` / ``--bind-env`` values redacted.

    Continues scanning across wrapper boundaries (e.g. ``systemd-run ... -- bwrap ...``
    and ``pasta ... -- bwrap ...``) so scoped/filtered commands never leak env values (#197).
    """
    tokens = list(cmd)
    out: list[str] = []
    in_wrappers = True
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if in_wrappers:
            if tok == "--":
                out.append(tok)
                i += 1
                if i < n and Path(tokens[i]).name in _WRAPPER_BINARIES:
                    continue
                in_wrappers = False
                continue
            if tok == "--setenv" and i + 2 < n:
                out.extend(["--setenv", tokens[i + 1], "<redacted>"])
                i += 3
                continue
            if tok == "--bind-env" and i + 1 < n:
                spec = tokens[i + 1]
                key = spec.split("=", 1)[0] if "=" in spec else spec
                out.extend(["--bind-env", f"{key}=<redacted>"])
                i += 2
                continue
            if tok.startswith("--bind-env="):
                spec = tok[len("--bind-env=") :]
                key = spec.split("=", 1)[0] if "=" in spec else spec
                out.append(f"--bind-env={key}=<redacted>")
                i += 1
                continue
        out.append(tok)
        i += 1
    return out


def _get_descendants(pid: int) -> list[int]:
    """Get all descendant PIDs of ``pid`` in deepest-first order."""
    from bui.core.runtime.inspector import _collect_descendant_pids

    all_pids = _collect_descendant_pids([pid])
    descendants = [p for p in all_pids if p != pid]
    descendants.reverse()
    return descendants


def _snapshot_descendants(pid: int) -> list[tuple[int, int]]:
    """Capture ``(desc_pid, starttime)`` pairs in deepest-first order, verifying membership + identity together (#259).

    Re-checks descendant tree membership and starttime stability AFTER sampling
    each PID's starttime so a PID that exits and is recycled by an unrelated host
    process between initial enumeration and starttime read is never admitted.
    """
    from bui.core.runtime.registry import read_pid_starttime

    initial = _get_descendants(pid)
    if not initial:
        return []
    candidates: list[tuple[int, int]] = []
    for desc_pid in initial:
        st = read_pid_starttime(desc_pid)
        if st is not None:
            candidates.append((desc_pid, st))
    if not candidates:
        return []
    confirmed_members = set(_get_descendants(pid))
    out: list[tuple[int, int]] = []
    for desc_pid, st in candidates:
        if desc_pid not in confirmed_members:
            continue
        if read_pid_starttime(desc_pid) == st:
            out.append((desc_pid, st))
    return out


def _signal_tracked_descendants(tracked: list[tuple[int, int]], sig: int) -> None:
    """Signal tracked ``(pid, starttime)`` descendants safely via ``signal_verified_pid`` (#259)."""
    from bui.core.runtime.lifecycle import signal_verified_pid

    for desc_pid, expected_start in tracked:
        try:
            signal_verified_pid(desc_pid, expected_start, sig)
        except (ProcessLookupError, PermissionError, OSError):
            pass


def _write_stdout_bytes(data: bytes) -> None:
    """Write raw PTY output bytes to stdout."""
    try:
        os.write(sys.stdout.fileno(), data)
    except (io.UnsupportedOperation, OSError):
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()


def _drain_pty(master_fd: int) -> None:
    """Flush any remaining buffered child output from a PTY master FD after child exit."""
    while True:
        try:
            r, _, _ = select.select([master_fd], [], [], 0.05)
        except (select.error, ValueError, OSError):
            break
        if not r:
            break
        try:
            data = os.read(master_fd, 4096)
        except OSError:
            # EIO is expected on Linux PTY master once the slave side closes and drains
            break
        if not data:
            break
        _write_stdout_bytes(data)


def _close_stray_child_fds(keep_fds: set[int]) -> None:
    """Close all open file descriptors >= 3 not in ``keep_fds`` inside a forked child (#206)."""
    try:
        open_fds = [int(name) for name in os.listdir("/proc/self/fd") if name.isdigit()]
    except OSError:
        open_fds = None

    if open_fds is not None:
        for fd_num in open_fds:
            if fd_num >= 3 and fd_num not in keep_fds:
                try:
                    os.close(fd_num)
                except OSError:
                    pass
        return

    keep = sorted(fd_num for fd_num in keep_fds if fd_num >= 3)
    low = 3
    for kfd in keep:
        if low < kfd:
            os.closerange(low, kfd)
        low = kfd + 1
    try:
        max_fd = min(int(os.sysconf("SC_OPEN_MAX")), 65536)
    except (ValueError, OSError, AttributeError):
        max_fd = 4096
    if low < max_fd:
        os.closerange(low, max_fd)


def _run_with_pty(
    cmd: list[str],
    seccomp_fd: int | None = None,
    *,
    extra_pass_fds: tuple[int, ...] = (),
    on_spawn: Callable[[int], None] | None = None,
) -> int:
    """Run command in a PTY with descendant cleanup and SIGWINCH forwarding."""
    keep_fds: set[int] = {0, 1, 2}
    if seccomp_fd is not None:
        keep_fds.add(seccomp_fd)
    for extra_fd in extra_pass_fds:
        if extra_fd is not None:
            keep_fds.add(extra_fd)

    pid, fd = pty.fork()

    if pid == 0:
        _close_stray_child_fds(keep_fds)
        try:
            os.execvp(cmd[0], cmd)
        except OSError as e:
            os.write(2, f"Error: Failed to execute {cmd[0]}: {e}\n".encode())
            os._exit(127 if isinstance(e, FileNotFoundError) else 1)

    def cleanup_child() -> int:
        try:
            result = os.waitpid(pid, os.WNOHANG)
            if result[0] != 0:
                _drain_pty(fd)
                status = result[1]
                return os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1
        except ChildProcessError:
            _drain_pty(fd)
            return 0

        tracked = _snapshot_descendants(pid)
        _signal_tracked_descendants(tracked, signal.SIGTERM)
        try:
            os.killpg(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass

        for _ in range(20):
            time.sleep(0.1)
            try:
                result = os.waitpid(pid, os.WNOHANG)
                if result[0] != 0:
                    _drain_pty(fd)
                    status = result[1]
                    return os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1
            except ChildProcessError:
                _drain_pty(fd)
                return 0

        # Refresh to catch children forked during the grace period while preserving original starttimes (#259)
        seen_tracked = {p for p, _ in tracked}
        for new_p, new_st in _snapshot_descendants(pid):
            if new_p not in seen_tracked:
                tracked.insert(0, (new_p, new_st))
                seen_tracked.add(new_p)
        _signal_tracked_descendants(tracked, signal.SIGKILL)
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

        try:
            _, status = os.waitpid(pid, 0)
            _drain_pty(fd)
            return os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1
        except ChildProcessError:
            _drain_pty(fd)
            return 0

    for inherited_fd in ((seccomp_fd,) if seccomp_fd is not None else ()) + extra_pass_fds:
        if inherited_fd is not None:
            try:
                os.close(inherited_fd)
            except OSError:
                pass

    if on_spawn is not None:
        try:
            on_spawn(pid)
        except BaseException:
            cleanup_child()
            try:
                os.close(fd)
            except OSError:
                pass
            raise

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
                _drain_pty(fd)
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
                        os.write(fd, data)
                    else:
                        stdin_fd = None
                except OSError:
                    break

            if fd in r:
                try:
                    data = os.read(fd, 1024)
                    if data:
                        _write_stdout_bytes(data)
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

    def _reap_proc() -> None:
        tracked = _snapshot_descendants(proc.pid)
        _signal_tracked_descendants(tracked, signal.SIGTERM)
        try:
            proc.terminate()
        except OSError:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            seen_tracked = {p for p, _ in tracked}
            for new_p, new_st in _snapshot_descendants(proc.pid):
                if new_p not in seen_tracked:
                    tracked.insert(0, (new_p, new_st))
                    seen_tracked.add(new_p)
            _signal_tracked_descendants(tracked, signal.SIGKILL)
            try:
                proc.kill()
            except OSError:
                pass
            proc.wait()

    if on_spawn is not None:
        try:
            on_spawn(proc.pid)
        except BaseException:
            _reap_proc()
            raise

    try:
        return proc.wait()
    except KeyboardInterrupt:
        _reap_proc()
        return 130


MAX_LAUNCH_LOG_BYTES = 1024 * 1024  # 1 MiB cap per compartment launch.log


def _read_bounded_tail_bytes(path: Path, max_bytes: int) -> bytes:
    """Read at most the trailing ``max_bytes`` bytes from ``path`` via seek (dir_fd-anchored, #233)."""
    from bui.core.runtime.detach_holder import open_safe_log_fd

    rfd = open_safe_log_fd(path, os.O_RDONLY, create_dir=False)
    try:
        size = os.fstat(rfd).st_size
        start = max(0, size - max_bytes)
        if start > 0:
            os.lseek(rfd, start, os.SEEK_SET)
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(rfd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(rfd)


def _open_log_lock(log_path: Path) -> int | None:
    """Open and exclusively lock the companion ``.<log>.lock`` file safely via ``dir_fd`` (#233)."""
    from bui.core.runtime.detach_holder import open_safe_log_fd

    lock_path = log_path.parent / f".{log_path.name}.lock"
    try:
        fd = open_safe_log_fd(lock_path, os.O_CREAT | os.O_RDWR, create_dir=True, mode=0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError:
            os.close(fd)
            return None
        return fd
    except OSError:
        return None


def _close_log_lock(lock_fd: int | None) -> None:
    if lock_fd is not None:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(lock_fd)
        except OSError:
            pass


def _open_bounded_log(
    log_path: Path,
    header: str | None = None,
    details: Sequence[str] | None = None,
    *,
    max_log_bytes: int | None = None,
) -> tuple[int, int] | None:
    """Open ``log_path`` (mode 0600) for appending, enforcing ``MAX_LAUNCH_LOG_BYTES`` after write.

    Delegates locking, symlink rejection, bounded tail rotation, and size enforcement
    to ``detach_holder.append_bounded_log()`` (#204).
    Returns ``(fd, offset_after_header)`` or ``None`` if the file cannot be opened.
    """
    from bui.core.runtime.detach_holder import append_bounded_log

    limit = MAX_LAUNCH_LOG_BYTES if max_log_bytes is None else max(64, int(max_log_bytes))
    parts: list[bytes] = []
    if header:
        parts.append(f"\n=== {header} ===\n".encode("utf-8", errors="replace"))
    for line in details or ():
        if line:
            parts.append(f"{line}\n".encode("utf-8", errors="replace"))
    payload = b"".join(parts)

    offset = append_bounded_log(log_path, payload, max_bytes=limit)
    if offset is None:
        return None

    from bui.core.runtime.detach_holder import open_safe_log_fd

    try:
        fd = open_safe_log_fd(log_path, os.O_WRONLY | os.O_APPEND, create_dir=False, mode=0o600)
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        return fd, offset
    except OSError:
        return None


def _append_log_line(
    log_path: Path | None,
    line: str,
    *,
    max_log_bytes: int | None = None,
) -> None:
    """Best-effort append of a diagnostic line to ``log_path`` (locked and size-bounded)."""
    if log_path is None:
        return
    from bui.core.runtime.detach_holder import append_bounded_log

    limit = MAX_LAUNCH_LOG_BYTES if max_log_bytes is None else max(64, int(max_log_bytes))
    append_bounded_log(log_path, f"{line}\n", max_bytes=limit)


def _format_exit_status(rc: int) -> str:
    """Format a subprocess returncode with human-readable signal info when applicable."""
    if rc < 0:
        sig_num = -rc
        try:
            sig_name = signal.Signals(sig_num).name
            return f"killed by signal {sig_num} ({sig_name})"
        except ValueError:
            return f"killed by signal {sig_num}"
    if 128 < rc < 192:
        sig_num = rc - 128
        try:
            sig_name = signal.Signals(sig_num).name
            return f"exited with code {rc} (signal {sig_num} / {sig_name})"
        except ValueError:
            return f"exited with code {rc}"
    return f"exited with code {rc}"


def _read_log_snippet(log_path: Path, offset: int, *, max_lines: int = 8) -> str:
    """Read lines written to ``log_path`` since ``offset``, safely via ``dir_fd`` (#233)."""
    from bui.core.fileutils import sanitize_terminal_text
    from bui.core.runtime.detach_holder import open_safe_log_fd

    try:
        rfd = open_safe_log_fd(log_path, os.O_RDONLY, create_dir=False)
        with os.fdopen(rfd, "rb") as f:
            f.seek(max(0, offset))
            chunk = f.read(16384)
    except OSError:
        return ""
    text = sanitize_terminal_text(chunk.decode("utf-8", errors="replace"), preserve_newlines=True).strip()
    if not text:
        return ""
    lines = [line for line in text.splitlines() if line.strip()]
    return "\n".join(lines[-max_lines:])


def format_file_link(path: Path, *, osc8: bool = False) -> str:
    """Format a filesystem path as a clickable ``file://`` URI (optionally OSC 8 wrapped)."""
    uri = path.resolve().as_uri()
    if osc8:
        return f"\x1b]8;;{uri}\x1b\\{uri}\x1b]8;;\x1b\\"
    return uri


_TRANSIENT_HELPER_FILENAMES = frozenset({
    "audit-wrapper.sh",
    "wrapper.sh",
    "resolv.conf",
    "dns_config.json",
    "dns_config.json.ready",
    "dns_rules.json",
    "dns_proxy.pid",
    "dns_log.jsonl",
    "net_state.json",
    "secrets.sock",
})


def _cleanup_transient_launch_path(raw_path: str | Path) -> None:
    """Safely remove a transient bui launch helper/dir while never touching PCAPs or unrelated files (#232)."""
    from bui.core.compartments.secrets import cleanup_scoped_secrets_file, is_scoped_secrets_path
    from bui.core.fileutils import safe_rmtree

    p = Path(raw_path)
    if is_scoped_secrets_path(p):
        cleanup_scoped_secrets_file(p)
        return
    name = p.name
    if name.endswith(".pcap"):
        return
    try:
        st = os.lstat(p)
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode):
        return
    if stat.S_ISDIR(st.st_mode):
        if name.startswith("bui-net-"):
            try:
                safe_rmtree(p)
            except OSError:
                pass
        elif name.startswith("bui-audit-"):
            # Unlink known transient helpers inside bui-audit-*, then rmdir only if empty
            # so retained audit.pcap and unrelated files are never removed (#232).
            for hname in _TRANSIENT_HELPER_FILENAMES:
                try:
                    (p / hname).unlink(missing_ok=True)
                except OSError:
                    pass
            try:
                p.rmdir()
            except OSError:
                pass
        return
    if name in _TRANSIENT_HELPER_FILENAMES or name.startswith("bui-seccomp-"):
        try:
            p.unlink(missing_ok=True)
        except OSError:
            pass
        # If this helper lived in a bui-audit-* temp dir that is now empty (e.g. spawn
        # failed before audit.pcap was created), remove the empty directory too (#232).
        if p.parent.name.startswith("bui-audit-"):
            try:
                p.parent.rmdir()
            except OSError:
                pass


def _run_detached(
    cmd: list[str],
    seccomp_fd: int | None = None,
    extra_pass_fds: tuple[int, ...] = (),
    on_spawn: Callable[[int], None] | None = None,
    *,
    child_pass_fds: tuple[int, ...] = (),
    log_path: Path | None = None,
    log_header: str | None = None,
    log_details: Sequence[str] | None = None,
    crash_check_seconds: float = 0.0,
    cleanup_paths: tuple[str, ...] = (),
    terminate_pids: tuple[int | str, ...] = (),
    git_snapshot_path: str | None = None,
    on_cleanup_handoff: Callable[[], None] | None = None,
    preexec_fn: Callable[[], None] | None = None,
) -> int:
    """Spawn command detached in a new session, logging output and holding lifecycle FDs."""
    from bui.core.compartments.secrets import cleanup_scoped_secrets_file
    from bui.core.runtime.detach_holder import (
        parse_terminate_target,
        spawn_detach_holder,
        terminate_verified_pid,
    )

    def _cleanup_failed_handoff() -> None:
        for p in cleanup_paths:
            _cleanup_transient_launch_path(p)

    def _terminate_helpers() -> None:
        for raw_target in terminate_pids:
            try:
                term_pid, expected_start = parse_terminate_target(raw_target)
            except ValueError:
                continue
            if expected_start is not None:
                terminate_verified_pid(term_pid, expected_start)

    def _reap_detached_proc(target_proc: subprocess.Popen[bytes]) -> None:
        tracked = _snapshot_descendants(target_proc.pid)
        _signal_tracked_descendants(tracked, signal.SIGTERM)
        try:
            target_proc.terminate()
        except OSError:
            pass
        try:
            target_proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            seen_tracked = {p for p, _ in tracked}
            for new_p, new_st in _snapshot_descendants(target_proc.pid):
                if new_p not in seen_tracked:
                    tracked.insert(0, (new_p, new_st))
                    seen_tracked.add(new_p)
            _signal_tracked_descendants(tracked, signal.SIGKILL)
            try:
                target_proc.kill()
            except OSError:
                pass
            try:
                target_proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                pass

    proc_pass_fds = tuple(
        fd for fd in ((seccomp_fd,) if seccomp_fd is not None else ()) + child_pass_fds if fd is not None
    )
    hold_fds = tuple(fd for fd in extra_pass_fds if fd is not None)

    details_lines = list(log_details or ())
    if log_path is not None and not any(
        line.startswith(("[bui] exec:", "[bui] pasta:")) for line in details_lines
    ):
        details_lines.append(f"[bui] exec: {shlex.join(redact_command_for_log(cmd))}")

    log_offset = 0
    log_pipe_r: int | None = None
    log_pipe_w: int | None = None
    proc = None
    on_spawn_error: BaseException | None = None
    try:
        if log_path is not None:
            opened = _open_bounded_log(log_path, header=log_header, details=details_lines)
            if opened is not None:
                header_fd, log_offset = opened
                try:
                    os.close(header_fd)
                except OSError:
                    pass
                try:
                    log_pipe_r, log_pipe_w = os.pipe()
                    os.set_inheritable(log_pipe_r, True)
                except OSError:
                    log_pipe_r = None
                    log_pipe_w = None

        out_target = log_pipe_w if log_pipe_w is not None else subprocess.DEVNULL
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": out_target,
            "stderr": out_target,
            "start_new_session": True,
            "close_fds": True,
            "pass_fds": proc_pass_fds,
        }
        if preexec_fn is not None:
            popen_kwargs["preexec_fn"] = preexec_fn
        proc = subprocess.Popen(cmd, **popen_kwargs)
        # Close parent's write end immediately so detach_holder sees EOF as soon as child exits
        if log_pipe_w is not None:
            try:
                os.close(log_pipe_w)
            except OSError:
                pass
            log_pipe_w = None

        # Register instance BEFORE spawning detach_holder or handing off cleanup
        # ownership so a registration failure aborts and reaps the child cleanly (#191).
        if on_spawn is not None:
            try:
                on_spawn(proc.pid)
            except BaseException as reg_exc:
                on_spawn_error = reg_exc
                _reap_detached_proc(proc)
                _cleanup_failed_handoff()
                _terminate_helpers()
                if git_snapshot_path:
                    try:
                        Path(git_snapshot_path).unlink(missing_ok=True)
                    except OSError:
                        pass
                raise

        # Hand lifecycle hold FDs (D-Bus proxy, Wayland security context),
        # bounded log relay pipe, temp cleanup paths, and post-exit .git
        # quarantine snapshot to a dedicated zero-CPU pidfd holder process.
        if hold_fds or cleanup_paths or terminate_pids or git_snapshot_path or log_pipe_r is not None:
            holder = spawn_detach_holder(
                proc.pid,
                hold_fds=hold_fds,
                cleanup_paths=cleanup_paths,
                terminate_pids=terminate_pids,
                log_path=log_path,
                min_exit_log_seconds=crash_check_seconds + 0.1,
                git_snapshot_path=git_snapshot_path,
                log_pipe_fd=log_pipe_r,
                max_log_bytes=MAX_LAUNCH_LOG_BYTES,
            )
            if holder is not None:
                if on_cleanup_handoff is not None:
                    on_cleanup_handoff()
            else:
                _cleanup_failed_handoff()
                _terminate_helpers()
            if holder is None and git_snapshot_path:
                try:
                    Path(git_snapshot_path).unlink(missing_ok=True)
                except OSError:
                    pass
                warn = (
                    "Warning: could not start the detached lifecycle holder; newly created "
                    ".git entries will NOT be quarantined when this sandbox exits (#188). "
                    "Inspect writable mounts for unexpected .git directories before running git there."
                )
                _append_log_line(log_path, f"[bui] {warn}")
                print(warn, file=sys.stderr)
    except FileNotFoundError as e:
        if on_spawn_error is not None:
            raise
        _cleanup_failed_handoff()
        _terminate_helpers()
        if git_snapshot_path:
            try:
                Path(git_snapshot_path).unlink(missing_ok=True)
            except OSError:
                pass
        msg = f"Error: Command not found: {e}"
        _append_log_line(log_path, f"[bui] {msg}")
        print(msg, file=sys.stderr)
        return 127
    except OSError as e:
        if on_spawn_error is not None:
            raise
        _cleanup_failed_handoff()
        _terminate_helpers()
        if git_snapshot_path:
            try:
                Path(git_snapshot_path).unlink(missing_ok=True)
            except OSError:
                pass
        msg = f"Error: Failed to execute {cmd[0]}: {e}"
        _append_log_line(log_path, f"[bui] {msg}")
        print(msg, file=sys.stderr)
        return 1
    except BaseException:
        if on_spawn_error is None:
            _cleanup_failed_handoff()
            _terminate_helpers()
            if git_snapshot_path:
                try:
                    Path(git_snapshot_path).unlink(missing_ok=True)
                except OSError:
                    pass
        raise
    finally:
        for fd in (log_pipe_r, log_pipe_w):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        for fd in proc_pass_fds + hold_fds:
            try:
                os.close(fd)
            except OSError:
                pass

    if crash_check_seconds > 0 and proc is not None:
        deadline = time.monotonic() + crash_check_seconds
        while time.monotonic() < deadline:
            rc = proc.poll()
            if rc is not None:
                if log_path is not None:
                    # Wait briefly for detach_holder to flush the pipe to launch.log on fast crash
                    flush_deadline = time.monotonic() + 0.35
                    while time.monotonic() < flush_deadline:
                        try:
                            if log_path.stat().st_size > log_offset:
                                time.sleep(0.03)
                                break
                        except OSError:
                            break
                        time.sleep(0.015)
                status_str = _format_exit_status(rc)
                snippet = _read_log_snippet(log_path, log_offset) if log_path is not None else ""
                _append_log_line(log_path, f"[bui] Process {status_str}")
                if rc != 0:
                    if snippet:
                        print(snippet, file=sys.stderr)
                    else:
                        _append_log_line(log_path, "[bui] (process produced no stdout/stderr output)")
                        print(f"Process {status_str} (no output)", file=sys.stderr)
                    if log_path is not None:
                        is_tty = bool(getattr(sys.stderr, "isatty", lambda: False)())
                        link = format_file_link(log_path, osc8=is_tty)
                        print(f"(See log: {link})", file=sys.stderr)
                return rc
            time.sleep(0.025)

    return 0
