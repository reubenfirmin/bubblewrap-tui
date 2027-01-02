"""Low-level process execution runners (PTY, non-PTY, detached) and seccomp FD setup."""

from __future__ import annotations

import codecs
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

    seccomp_path = file_map["/seccomp.bpf"]
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(seccomp_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular seccomp BPF file: {seccomp_path}")
        if st.st_uid != os.getuid():
            raise PermissionError(f"Refusing seccomp BPF file owned by another user: {seccomp_path}")
        os.set_inheritable(fd, True)
    except BaseException:
        os.close(fd)
        raise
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
    from bui.core.primitives.bwrap_argv import BwrapOption, ParsedBwrapArgv, parse_bwrap_argv

    if not cmd or (not cmd[0].startswith("-") and "bwrap" not in Path(cmd[0]).name):
        return cmd, None

    parsed = parse_bwrap_argv(cmd)
    # Match only the trailing internal secrets --ro-bind so an earlier bind can never hijack FD rewrite (#343).
    secrets_opt_idx: int | None = None
    for idx in range(len(parsed.options) - 1, -1, -1):
        opt = parsed.options[idx]
        if opt.flag == "--ro-bind" and len(opt.args) == 2 and opt.args[1] == SANDBOX_SECRETS_PATH:
            secrets_opt_idx = idx
            break
    if secrets_opt_idx is None:
        return cmd, None

    rewritten_opts: list[BwrapOption] = []
    fd: int | None = None
    for idx, opt in enumerate(parsed.options):
        if idx == secrets_opt_idx:
            host_path = opt.args[0]
            if host_path == SANDBOX_SECRETS_MEMFD_SENTINEL or secrets_payload is not None:
                if secrets_payload is None:
                    raise ValueError("Missing in-memory secrets payload for memfd sentinel")
                fd = create_secrets_memfd(secrets_payload)
            else:
                fd = os.open(
                    host_path,
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                    | getattr(os, "O_CLOEXEC", 0),
                )
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise ValueError(f"Refusing non-regular secrets file: {host_path}")
                    if st.st_uid != os.getuid():
                        raise PermissionError(
                            f"Refusing secrets file owned by another user: {host_path}"
                        )
                    if (st.st_mode & 0o077) != 0:
                        raise PermissionError(
                            f"Refusing secrets file with insecure permissions "
                            f"{oct(stat.S_IMODE(st.st_mode))}: {host_path}"
                        )
                    os.set_inheritable(fd, True)
                except BaseException:
                    os.close(fd)
                    raise
            rewritten_opts.append(BwrapOption("--perms", ("0600",)))
            rewritten_opts.append(BwrapOption("--file", (str(fd), SANDBOX_SECRETS_PATH)))
        else:
            rewritten_opts.append(opt)

    if fd is None:
        return cmd, None

    new_cmd = ParsedBwrapArgv(
        binary=parsed.binary,
        options=tuple(rewritten_opts),
        tail=parsed.tail,
    ).to_argv()
    return new_cmd, fd


_WRAPPER_BINARIES = frozenset({"systemd-run", "pasta", "bwrap", "bui-launch", "bui"})


def redact_command_for_log(cmd: Sequence[str]) -> list[str]:
    """Return a copy of ``cmd`` with ``--setenv`` / ``--bind-env`` values redacted (#197, #385).

    Uses arity-aware :func:`parse_bwrap_argv` on ``bwrap`` segments so option
    values that happen to look like ``--setenv`` never desynchronize scanning
    or leak following secrets, while continuing across wrapper boundaries
    (``systemd-run``, ``pasta``, ``bui-launch``, ``bui``).
    """
    from bui.core.primitives.bwrap_argv import BwrapOption, ParsedBwrapArgv, parse_bwrap_argv

    tokens = list(cmd)
    out: list[str] = []
    in_wrappers = True
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if in_wrappers:
            if Path(tok).name == "bwrap":
                try:
                    parsed = parse_bwrap_argv(tokens[i:])
                except ValueError:
                    pass
                else:
                    redacted_opts: list[BwrapOption] = []
                    for opt in parsed.options:
                        if opt.flag == "--setenv" and len(opt.args) == 2:
                            redacted_opts.append(
                                BwrapOption("--setenv", (opt.args[0], "<redacted>"))
                            )
                        else:
                            redacted_opts.append(opt)
                    out.extend(
                        ParsedBwrapArgv(
                            binary=parsed.binary,
                            options=tuple(redacted_opts),
                            tail=parsed.tail,
                        ).to_argv()
                    )
                    return out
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
            if tok.startswith("--setenv="):
                spec = tok[len("--setenv=") :]
                key = spec.split("=", 1)[0] if "=" in spec else spec
                out.append(f"--setenv={key}=<redacted>")
                i += 1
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


class TerminalStreamSanitizer:
    """Chunk-safe O(1)-memory streaming filter stripping ANSI/OSC/CSI/C0/C1 escapes (#381).

    Safely handles escape sequences split across arbitrary read boundaries
    without unbounded buffering or regex backtracking, preserving printable
    UTF-8 text, newlines, and tabs while stripping bare CR overwrites and
    terminal control sequences (including OSC 52 clipboard writes).
    """

    _NORMAL = 0
    _ESC = 1
    _CSI = 2
    _OSC = 3
    _OSC_ESC = 4
    _ST_SEQ = 5
    _ST_SEQ_ESC = 6

    def __init__(self) -> None:
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._state = self._NORMAL
        self._pending_cr = False

    def feed(self, data: bytes, *, final: bool = False) -> bytes:
        text = self._decoder.decode(data, final=final)
        if not text and not (final and self._pending_cr):
            return b""
        out: list[str] = []
        state = self._state
        pending_cr = self._pending_cr

        for ch in text:
            code = ord(ch)
            if state == self._NORMAL:
                if pending_cr:
                    pending_cr = False
                    if ch == "\n":
                        out.append("\n")
                        continue
                if ch == "\x1b":
                    state = self._ESC
                elif ch == "\x9b":
                    state = self._CSI
                elif ch == "\x9d":
                    state = self._OSC
                elif ch in ("\x90", "\x98", "\x9e", "\x9f"):
                    state = self._ST_SEQ
                elif ch == "\r":
                    pending_cr = True
                elif ch in ("\n", "\t"):
                    out.append(ch)
                elif code < 0x20 or 0x7F <= code <= 0x9F:
                    continue
                else:
                    out.append(ch)
            elif state == self._ESC:
                if ch == "[":
                    state = self._CSI
                elif ch == "]":
                    state = self._OSC
                elif ch in ("P", "X", "^", "_"):
                    state = self._ST_SEQ
                elif 0x20 <= code <= 0x2F:
                    continue
                else:
                    state = self._NORMAL
            elif state == self._CSI:
                if 0x20 <= code <= 0x3F:
                    continue
                state = self._NORMAL
            elif state == self._OSC:
                if ch in ("\x07", "\x9c"):
                    state = self._NORMAL
                elif ch == "\x1b":
                    state = self._OSC_ESC
            elif state == self._OSC_ESC:
                if ch in ("\\", "\x07"):
                    state = self._NORMAL
                elif ch != "\x1b":
                    state = self._OSC
            elif state == self._ST_SEQ:
                if ch == "\x9c":
                    state = self._NORMAL
                elif ch == "\x1b":
                    state = self._ST_SEQ_ESC
            elif state == self._ST_SEQ_ESC:
                if ch == "\\":
                    state = self._NORMAL
                elif ch != "\x1b":
                    state = self._ST_SEQ

        self._state = state
        self._pending_cr = False if final else pending_cr
        return "".join(out).encode("utf-8") if out else b""


def _write_stream_bytes(stream: io.TextIOBase | Any, data: bytes) -> None:
    """Write raw bytes to a host output stream (stdout or stderr)."""
    if not data:
        return
    try:
        os.write(stream.fileno(), data)
    except (io.UnsupportedOperation, AttributeError, OSError):
        buf = getattr(stream, "buffer", None)
        if buf is not None:
            buf.write(data)
            buf.flush()
        else:
            stream.write(data.decode("utf-8", errors="replace"))
            stream.flush()


def _write_stdout_bytes(data: bytes) -> None:
    """Write raw PTY output bytes to stdout."""
    _write_stream_bytes(sys.stdout, data)


def _drain_pty(master_fd: int, *, sanitizer: TerminalStreamSanitizer | None = None) -> None:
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
        if sanitizer is not None:
            data = sanitizer.feed(data)
        _write_stdout_bytes(data)
    if sanitizer is not None:
        tail = sanitizer.feed(b"", final=True)
        if tail:
            _write_stdout_bytes(tail)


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
    ignore_sigint: bool = False,
    preexec_fn: Callable[[], None] | None = None,
    sanitize_output: bool = False,
) -> int:
    """Run command in a PTY with descendant cleanup and SIGWINCH forwarding."""
    sanitizer = TerminalStreamSanitizer() if sanitize_output else None
    keep_fds: set[int] = {0, 1, 2}
    if seccomp_fd is not None:
        keep_fds.add(seccomp_fd)
    for extra_fd in extra_pass_fds:
        if extra_fd is not None:
            keep_fds.add(extra_fd)

    try:
        pid, fd = pty.fork()
    except BaseException:
        for inherited_fd in ((seccomp_fd,) if seccomp_fd is not None else ()) + extra_pass_fds:
            if inherited_fd is not None:
                try:
                    os.close(inherited_fd)
                except OSError:
                    pass
        raise

    if pid == 0:
        _close_stray_child_fds(keep_fds)
        if ignore_sigint:
            # Keep pasta itself alive on foreground PTY Ctrl-C while pasta_bootstrap.py
            # restores SIG_DFL immediately before exec'ing bwrap (#307, #344).
            try:
                signal.signal(signal.SIGINT, signal.SIG_IGN)
            except (OSError, ValueError):
                pass
        if preexec_fn is not None:
            try:
                preexec_fn()
            except Exception as e:
                os.write(2, f"Error: preexec_fn failed before executing {cmd[0]}: {e}\n".encode())
                os._exit(126)
        try:
            os.execvp(cmd[0], cmd)
        except OSError as e:
            os.write(2, f"Error: Failed to execute {cmd[0]}: {e}\n".encode())
            os._exit(127 if isinstance(e, FileNotFoundError) else 1)

    def cleanup_child() -> int:
        try:
            result = os.waitpid(pid, os.WNOHANG)
            if result[0] != 0:
                _drain_pty(fd, sanitizer=sanitizer)
                status = result[1]
                return os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1
        except ChildProcessError:
            _drain_pty(fd, sanitizer=sanitizer)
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
                    _drain_pty(fd, sanitizer=sanitizer)
                    status = result[1]
                    return os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1
            except ChildProcessError:
                _drain_pty(fd, sanitizer=sanitizer)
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
            _drain_pty(fd, sanitizer=sanitizer)
            return os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1
        except ChildProcessError:
            _drain_pty(fd, sanitizer=sanitizer)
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
                _drain_pty(fd, sanitizer=sanitizer)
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
                        if sanitizer is not None:
                            data = sanitizer.feed(data)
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


def _stream_sanitized_pipes(proc: subprocess.Popen[bytes]) -> None:
    """Relay ``proc.stdout`` and ``proc.stderr`` through :class:`TerminalStreamSanitizer` (#381)."""
    streams: dict[int, tuple[Any, Any, TerminalStreamSanitizer]] = {}
    if proc.stdout is not None:
        streams[proc.stdout.fileno()] = (proc.stdout, sys.stdout, TerminalStreamSanitizer())
    if proc.stderr is not None:
        streams[proc.stderr.fileno()] = (proc.stderr, sys.stderr, TerminalStreamSanitizer())
    try:
        while streams:
            try:
                ready, _, _ = select.select(list(streams.keys()), [], [], 0.2)
            except InterruptedError:
                continue
            except (select.error, ValueError, OSError):
                break
            for fd in ready:
                pipe_obj, dest_stream, san = streams[fd]
                try:
                    chunk = os.read(fd, 4096)
                except InterruptedError:
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    tail = san.feed(b"", final=True)
                    if tail:
                        _write_stream_bytes(dest_stream, tail)
                    del streams[fd]
                    try:
                        pipe_obj.close()
                    except OSError:
                        pass
                    continue
                cleaned = san.feed(chunk)
                if cleaned:
                    _write_stream_bytes(dest_stream, cleaned)
    finally:
        for pipe_obj, dest_stream, san in list(streams.values()):
            tail = san.feed(b"", final=True)
            if tail:
                _write_stream_bytes(dest_stream, tail)
            try:
                pipe_obj.close()
            except OSError:
                pass


def _run_without_pty(
    cmd: list[str],
    seccomp_fd: int | None = None,
    extra_pass_fds: tuple[int, ...] = (),
    on_spawn: Callable[[int], None] | None = None,
    *,
    preexec_fn: Callable[[], None] | None = None,
    sanitize_output: bool = False,
) -> int:
    """Run command directly without allocating a PTY (with optional sanitized-output relay, #381)."""
    pass_fds = tuple(
        fd for fd in ((seccomp_fd,) if seccomp_fd is not None else ()) + extra_pass_fds if fd is not None
    )
    popen_kw: dict[str, object] = {"pass_fds": pass_fds}
    if preexec_fn is not None:
        popen_kw["preexec_fn"] = preexec_fn
    if sanitize_output:
        popen_kw["stdout"] = subprocess.PIPE
        popen_kw["stderr"] = subprocess.PIPE
    try:
        proc = subprocess.Popen(cmd, **popen_kw)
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
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            if proc.stderr is not None:
                try:
                    proc.stderr.close()
                except OSError:
                    pass
            raise

    try:
        if sanitize_output:
            _stream_sanitized_pipes(proc)
        return proc.wait()
    except KeyboardInterrupt:
        _reap_proc()
        return 130


MAX_LAUNCH_LOG_BYTES = 1024 * 1024  # 1 MiB cap per compartment launch.log


def _open_bounded_log(
    log_path: Path,
    header: str | None = None,
    details: Sequence[str] | None = None,
    *,
    max_log_bytes: int | None = None,
) -> tuple[int, int] | None:
    """Open ``log_path`` (mode 0600) for appending, enforcing ``MAX_LAUNCH_LOG_BYTES`` after write (#204, #274)."""
    from bui.core.runtime.launch_log import open_bounded_log

    limit = MAX_LAUNCH_LOG_BYTES if max_log_bytes is None else max(64, int(max_log_bytes))
    return open_bounded_log(log_path, header=header, details=details, max_log_bytes=limit)


def _append_log_line(
    log_path: Path | None,
    line: str,
    *,
    max_log_bytes: int | None = None,
) -> None:
    """Best-effort append of a diagnostic line to ``log_path`` (locked and size-bounded)."""
    from bui.core.runtime.launch_log import append_log_line

    limit = MAX_LAUNCH_LOG_BYTES if max_log_bytes is None else max(64, int(max_log_bytes))
    append_log_line(log_path, line, max_log_bytes=limit)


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
    """Read lines written to ``log_path`` since ``offset``, safely via ``dir_fd`` (#233, #274)."""
    from bui.core.runtime.launch_log import read_log_snippet

    return read_log_snippet(log_path, offset, max_lines=max_lines)


def format_file_link(path: Path, *, osc8: bool = False) -> str:
    """Format a filesystem path as a clickable ``file://`` URI (optionally OSC 8 wrapped)."""
    uri = path.resolve().as_uri()
    if osc8:
        return f"\x1b]8;;{uri}\x1b\\{uri}\x1b]8;;\x1b\\"
    return uri


from bui.core.runtime.launch_log import TRANSIENT_HELPER_FILENAMES as _TRANSIENT_HELPER_FILENAMES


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
    is_secrets_handoff = (
        name.startswith("s-")
        and (name.endswith(".sock") or name.endswith(".tok"))
        and len(name) <= 32
    )
    if name in _TRANSIENT_HELPER_FILENAMES or name.startswith("bui-seccomp-") or is_secrets_handoff:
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
    on_hold_fds_closed: Callable[[], None] | None = None,
    require_detach_holder: bool = False,
    preexec_fn: Callable[[], None] | None = None,
) -> int:
    """Spawn command detached in a new session, logging output and holding lifecycle FDs."""
    from bui.core.compartments.secrets import cleanup_scoped_secrets_file
    from bui.core.runtime.detach_launcher import (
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
    holder_confirmed = False
    needs_holder = bool(
        hold_fds or cleanup_paths or terminate_pids or git_snapshot_path or log_path is not None
    )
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
        from bui.core.primitives.proc import read_pid_starttime as _read_pid_st

        child_starttime = _read_pid_st(proc.pid)
        # Close parent's write end immediately so detach_holder sees EOF as soon as child exits
        if log_pipe_w is not None:
            try:
                os.close(log_pipe_w)
            except OSError:
                pass
            log_pipe_w = None
        # Close child pass-through FDs (seccomp, secrets, --info-fd write end) immediately
        # after Popen so on_spawn()/read_info_fd() does not block waiting for parent EOF (#314 / M-19).
        for fd in proc_pass_fds:
            try:
                os.close(fd)
            except OSError:
                pass
        proc_pass_fds = ()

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
            holder_kwargs: dict[str, Any] = {
                "hold_fds": hold_fds,
                "cleanup_paths": cleanup_paths,
                "terminate_pids": terminate_pids,
                "log_path": log_path,
                "min_exit_log_seconds": crash_check_seconds + 0.1,
                "git_snapshot_path": git_snapshot_path,
                "log_pipe_fd": log_pipe_r,
                "max_log_bytes": MAX_LAUNCH_LOG_BYTES,
            }
            if child_starttime is not None:
                holder_kwargs["pid_starttime"] = child_starttime
            holder = spawn_detach_holder(proc.pid, **holder_kwargs)
            if holder is not None:
                holder_confirmed = True
                if on_cleanup_handoff is not None:
                    on_cleanup_handoff()
            else:
                # Required desktop/media/cleanup/quarantine/log-pipe resources cannot stay alive
                # or be safely torn down while the child is still running without a detach holder;
                # closing log_pipe_r in finally would also trigger SIGPIPE on the running child (#262, #314, #338).
                _reap_detached_proc(proc)
                _cleanup_failed_handoff()
                _terminate_helpers()
                if git_snapshot_path:
                    try:
                        Path(git_snapshot_path).unlink(missing_ok=True)
                    except OSError:
                        pass
                err = (
                    "Error: could not start the detached lifecycle holder for required "
                    "sandbox cleanup/session/logging resources; terminated detached sandbox child."
                )
                _append_log_line(log_path, f"[bui] {err}")
                print(err, file=sys.stderr)
                return 1
        else:
            holder_confirmed = True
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
            if proc is not None and not holder_confirmed:
                _reap_detached_proc(proc)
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
        for fd in proc_pass_fds:
            try:
                os.close(fd)
            except OSError:
                pass
        for fd in hold_fds:
            try:
                os.close(fd)
            except OSError:
                pass
        if hold_fds and on_hold_fds_closed is not None:
            on_hold_fds_closed()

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
