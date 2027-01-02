#!/usr/bin/env python3
"""One-shot anonymous descriptor (memfd) handoff across ``pasta`` via SCM_RIGHTS (#236, #320).

Why this exists:
    ``pasta`` closes all inherited FDs > 2 via ``close_range()`` before running
    its wrapper script. To keep decrypted compartment secrets off persistent
    disk while still passing them into ``bwrap --perms 0600 --file FD
    /run/bui-secrets.env`` inside ``pasta``'s namespace, ``bui`` starts this
    stdlib-only helper (under ``python3 -I``) holding the sealed anonymous
    ``memfd``, waits on a readiness pipe until the ``0600`` Unix socket is
    listening in ``$XDG_RUNTIME_DIR/bui/`` (never ``/tmp``), verifies peer UID
    and host mount namespace via ``SO_PEERCRED`` + ``/proc/<pid>/ns/mnt``
    (failing closed), requires a one-time per-launch 256-bit authentication
    token, transfers the FD once, and unlinks the socket immediately.

    The wrapper script execs this same module in ``--recv-exec`` mode (also
    under ``python3 -I``) to read and unlink the one-time token file, receive
    the FD (with bounded retry), ``dup2`` it onto single-digit FD ``9`` (POSIX
    ``dash`` safe), and ``execvp`` ``bwrap``.
"""

from __future__ import annotations

import array
import errno
import hmac
import os
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SECRETS_HANDOFF_SCRIPT = Path(__file__).resolve()
_AF_UNIX_SAFE_MAX_BYTES = 104
_MAX_TOKEN_BYTES = 4096
_PEER_AUTH_TIMEOUT_SECONDS = 2.0


def _ensure_private_socket_dir(directory: Path) -> Path:
    """Create or verify a user-owned, non-symlink ``0700`` socket directory (stdlib-only, #372)."""
    my_uid = os.getuid()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = os.lstat(directory)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"Refusing non-directory/symlink handoff dir: {directory}")
    if st.st_uid != my_uid:
        raise PermissionError(f"Refusing handoff dir owned by another UID: {directory}")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(str(directory), flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISDIR(fst.st_mode) or fst.st_uid != my_uid:
            raise PermissionError(f"Refusing handoff dir with unexpected type/UID: {directory}")
        if stat.S_IMODE(fst.st_mode) & 0o077:
            os.fchmod(fd, 0o700)
    finally:
        os.close(fd)
    return directory


def get_secrets_handoff_dir(override_dir: Path | None = None) -> Path:
    """Return a private ``0700`` directory outside ``/tmp`` for secrets handoff sockets (#320).

    Uses ``$XDG_RUNTIME_DIR/bui`` when available and verified private/user-owned,
    falling back to ``$XDG_STATE_HOME/bui/runtime`` (matching ``get_running_dir()``).
    Never falls back to shared ``/tmp``.
    """
    if override_dir is not None:
        return _ensure_private_socket_dir(override_dir)

    try:
        from bui.core.detection import RuntimeDirError, get_runtime_dir

        rt_dir = get_runtime_dir()
        st = os.lstat(rt_dir)
        if (
            not stat.S_ISLNK(st.st_mode)
            and stat.S_ISDIR(st.st_mode)
            and st.st_uid == os.getuid()
            and (stat.S_IMODE(st.st_mode) & 0o077) == 0
        ):
            return _ensure_private_socket_dir(rt_dir / "bui")
    except (RuntimeDirError, OSError, PermissionError):
        pass

    from bui.core.fileutils import ensure_private_dir
    from bui.core.paths import get_state_dir

    bui_state = ensure_private_dir(get_state_dir())
    return ensure_private_dir(bui_state / "runtime")


def get_private_helpers_dir(override_dir: Path | None = None) -> Path:
    """Return a private ``0700`` directory outside ``/tmp`` for pasta Filter/Audit helpers (#308, #344).

    Lives at ``$XDG_RUNTIME_DIR/bui/helpers`` (falling back to
    ``$XDG_STATE_HOME/bui/runtime/helpers``), keeping private per-launch data
    (``launch.json``, DNS/control state, and default Audit captures) out of world-shared ``/tmp``.
    """
    base = get_secrets_handoff_dir(override_dir)
    return _ensure_private_socket_dir(base / "helpers")


def create_private_helper_dir(
    prefix: str,
    *,
    base_dir: Path | None = None,
) -> Path:
    """Create a fresh ``0700`` helper directory under the private runtime helpers root (#308)."""
    helpers_root = get_private_helpers_dir(base_dir)
    path = Path(tempfile.mkdtemp(prefix=prefix, dir=str(helpers_root)))
    os.chmod(path, 0o700)
    return path


def _read_root_mount_identity(pid: int | str) -> tuple[str, str, str, str] | None:
    """Return ``(maj:min, root, fstype, source)`` for the active ``/`` mount of ``pid``, or None (#320).

    Modern ``pasta`` unshares ``CLONE_NEWNS`` to mount a fresh ``/proc`` for its
    PID namespace, but keeps the host root filesystem (no ``pivot_root``). Every
    ``bwrap`` sandbox pivots onto an anonymous ``tmpfs`` ``/newroot``, giving a
    distinct root superblock that fails this equality check.
    """
    try:
        text = Path(f"/proc/{pid}/mountinfo").read_text(encoding="utf-8")
    except OSError:
        return None
    identity: tuple[str, str, str, str] | None = None
    for line in text.splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        lfields = left.split()
        rfields = right.split()
        if len(lfields) >= 5 and len(rfields) >= 2 and lfields[4] == "/":
            identity = (lfields[2], lfields[3], rfields[0], rfields[1])
    return identity


def _read_proc_comm_and_ppid(pid: int) -> tuple[str, int] | None:
    """Read ``(comm, ppid)`` from ``/proc/<pid>/stat`` (pure stdlib)."""
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    lparen = text.find("(")
    rparen = text.rfind(")")
    if lparen == -1 or rparen == -1 or rparen <= lparen:
        return None
    comm = text[lparen + 1 : rparen]
    fields = text[rparen + 2 :].split()
    if len(fields) < 2:
        return None
    try:
        return comm, int(fields[1])
    except ValueError:
        return None


def _has_bwrap_ancestor(pid: int, *, max_depth: int = 64) -> bool:
    """Return True if ``pid`` or any ancestor is ``bwrap``, failing closed at depth cap (#320, #385)."""
    cur = pid
    seen: set[int] = set()
    for _ in range(max_depth):
        if cur <= 1:
            return False
        if cur in seen:
            return True
        seen.add(cur)
        info = _read_proc_comm_and_ppid(cur)
        if info is None:
            return False
        comm, ppid = info
        if comm == "bwrap":
            return True
        cur = ppid
    return True


def _read_peer_cgroup_segments(pid: int) -> list[str] | None:
    """Return path segments from ``/proc/<pid>/cgroup`` (preferring cgroup v2), or None."""
    try:
        lines = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    fallback: list[str] | None = None
    for line in lines:
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        segs = [s for s in parts[2].split("/") if s]
        if parts[0] == "0" and parts[1] == "":
            return segs
        if fallback is None:
            fallback = segs
    return fallback


def _verify_peer(
    conn: socket.socket,
    *,
    expected_cgroup_unit: str | None = None,
) -> bool:
    """Verify peer UID, host root mount identity, ancestry, and cgroup scope (fail-closed, #320).

    Modern ``pasta`` unshares user, PID, network, and mount namespaces (to
    remount ``/proc``) while keeping the host root filesystem intact, whereas
    every ``bwrap`` sandbox pivots onto a private ``tmpfs`` ``/newroot`` and
    has ``bwrap`` in its parent chain. Combining root-mount equality,
    ``bwrap``-ancestor rejection, and transient systemd scope matching allows
    legitimate ``pasta`` wrappers (with or without systemd) while rejecting
    every sandboxed process.
    """
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is None:
        return False
    try:
        creds = conn.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
        pid, uid, _gid = struct.unpack("3i", creds)
    except OSError:
        return False
    if uid != os.getuid() or pid <= 0:
        return False

    self_root = _read_root_mount_identity("self")
    if self_root is None:
        return False
    peer_root = _read_root_mount_identity(pid)
    if peer_root is None or peer_root != self_root:
        return False

    if _has_bwrap_ancestor(pid):
        return False

    cg_segs = _read_peer_cgroup_segments(pid)
    if expected_cgroup_unit:
        if cg_segs is None or expected_cgroup_unit not in cg_segs:
            return False
    elif cg_segs is not None:
        if any(seg.startswith("bui-") and seg.endswith(".scope") for seg in cg_segs):
            return False

    return True


def _verify_peer_uid(conn: socket.socket) -> bool:
    """Backwards-compatible alias for :func:`_verify_peer`."""
    return _verify_peer(conn)


def _recv_exact(conn: socket.socket, nbytes: int, deadline: float) -> bytes | None:
    """Read exactly ``nbytes`` bytes from ``conn`` before ``deadline``, or return None."""
    chunks: list[bytes] = []
    received = 0
    while received < nbytes:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        conn.settimeout(remaining)
        try:
            chunk = conn.recv(nbytes - received)
        except OSError:
            return None
        if not chunk:
            return None
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks)


def _read_all_fd(fd: int, *, max_bytes: int = _MAX_TOKEN_BYTES) -> bytes:
    """Read all bytes from ``fd`` up to ``max_bytes`` and close ``fd``."""
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = os.read(fd, 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("Secrets handoff token exceeds maximum size")
            chunks.append(chunk)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return b"".join(chunks)


def _write_private_token_file(token_path: Path, token: bytes) -> None:
    """Atomically create a ``0600`` non-symlink token file containing ``token``."""
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(str(token_path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(token)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Short write creating secrets handoff token file")
            written += n
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            token_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.close(fd)


def _read_and_unlink_token_file(token_file: str) -> bytes:
    """Verify, read, and immediately unlink a ``0600`` regular handoff token file."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(token_file, flags)
    unlinked = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"Refusing non-regular handoff token file: {token_file}")
        if st.st_uid != os.getuid():
            raise PermissionError(f"Refusing handoff token file owned by another UID: {token_file}")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise PermissionError(f"Refusing overly permissive handoff token file: {token_file}")
        if st.st_size <= 0 or st.st_size > _MAX_TOKEN_BYTES:
            raise ValueError(f"Invalid handoff token file size: {st.st_size}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_TOKEN_BYTES:
                raise ValueError("Handoff token exceeds maximum allowed size")
            chunks.append(chunk)
        token = b"".join(chunks)
        if not token:
            raise ValueError("Empty handoff token file")
        try:
            os.unlink(token_file)
            unlinked = True
        except OSError:
            pass
        return token
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        if not unlinked:
            # Do not unlink an unverified/foreign path on validation failure.
            pass


def serve_secrets_memfd_once(
    socket_path: Path,
    memfd: int,
    *,
    timeout: float = 15.0,
    ready_fd: int | None = None,
    expected_token: bytes | None = None,
    expected_cgroup_unit: str | None = None,
) -> int:
    """Bind ``socket_path`` (0600), verify peer & token, send ``memfd`` once via SCM_RIGHTS, unlink, exit."""
    if expected_token is not None and len(expected_token) == 0:
        try:
            os.close(memfd)
        except OSError:
            pass
        if ready_fd is not None:
            try:
                os.close(ready_fd)
            except OSError:
                pass
        return 1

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
        srv.listen(4)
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
                try:
                    if not _verify_peer(conn, expected_cgroup_unit=expected_cgroup_unit):
                        continue
                    if expected_token is not None:
                        auth_deadline = min(deadline, time.monotonic() + _PEER_AUTH_TIMEOUT_SECONDS)
                        received = _recv_exact(conn, len(expected_token), auth_deadline)
                        if received is None or not hmac.compare_digest(received, expected_token):
                            continue
                except OSError:
                    continue
                conn.settimeout(max(1.0, deadline - time.monotonic()))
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
    token: bytes | None = None,
    expected_cgroup_unit: str | None = None,
) -> subprocess.Popen[bytes]:
    """Spawn an isolated ``python3 -I`` server and wait until ``socket_path`` is listening (#232, #320)."""
    os.set_inheritable(memfd, True)
    ready_r: int | None = None
    ready_w: int | None = None
    token_r: int | None = None
    token_w: int | None = None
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
        pass_fds_list = [memfd, ready_w]
        if token is not None:
            if not token or len(token) > _MAX_TOKEN_BYTES:
                raise ValueError("Invalid secrets handoff token length")
            token_r, token_w = os.pipe()
            os.set_inheritable(token_r, True)
            view = memoryview(token)
            written = 0
            while written < len(view):
                n = os.write(token_w, view[written:])
                if n <= 0:
                    raise OSError("Short write passing secrets handoff token")
                written += n
            os.close(token_w)
            token_w = None
            cmd.extend(["--token-fd", str(token_r)])
            pass_fds_list.append(token_r)
        if expected_cgroup_unit:
            cmd.extend(["--expected-cgroup-unit", expected_cgroup_unit])

        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
            pass_fds=tuple(pass_fds_list),
        )
        os.close(ready_w)
        ready_w = None
        if token_r is not None:
            os.close(token_r)
            token_r = None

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
        for fd in (ready_w, ready_r, token_w, token_r):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


class SecretsHandoffContext:
    """Parent-side lifecycle manager for one-shot pasta/audit secrets memfd handoff (#273, #320).

    Centralizes memfd creation, private runtime-dir socket + one-time token file
    allocation (outside ``/tmp``), isolated ``python3 -I`` server startup,
    detached ``<pid>:<starttime>`` termination token formatting, and teardown
    so ``execute_with_pasta`` and ``execute_with_audit`` share one path.
    """

    def __init__(
        self,
        tmp_dir: Path | None = None,
        secrets_payload: str | None = None,
        *,
        handoff_dir: Path | None = None,
        expected_cgroup_unit: str | None = None,
    ) -> None:
        self._tmp_dir = tmp_dir
        self._secrets_payload = secrets_payload
        self._handoff_dir = handoff_dir
        self._expected_cgroup_unit = expected_cgroup_unit
        self.socket_path: Path | None = None
        self.token_path: Path | None = None
        self.process: subprocess.Popen[bytes] | None = None

    def start(self) -> SecretsHandoffContext:
        if self._secrets_payload is None:
            return self
        from bui.core.compartments.secrets import create_secrets_memfd

        base_dir = get_secrets_handoff_dir(self._handoff_dir)
        nonce = secrets.token_hex(8)
        sock_path = base_dir / f"s-{nonce}.sock"
        tok_path = base_dir / f"s-{nonce}.tok"
        if len(os.fsencode(str(sock_path))) > _AF_UNIX_SAFE_MAX_BYTES:
            nonce = secrets.token_hex(4)
            sock_path = base_dir / f"s-{nonce}.sock"
            tok_path = base_dir / f"s-{nonce}.tok"
        if len(os.fsencode(str(sock_path))) > _AF_UNIX_SAFE_MAX_BYTES:
            raise OSError(
                f"Secrets handoff socket path exceeds AF_UNIX limit ({_AF_UNIX_SAFE_MAX_BYTES} bytes): {sock_path}"
            )

        token = secrets.token_bytes(32)
        _write_private_token_file(tok_path, token)
        memfd = create_secrets_memfd(self._secrets_payload)
        try:
            self.process = spawn_secrets_handoff_server(
                sock_path,
                memfd,
                token=token,
                expected_cgroup_unit=self._expected_cgroup_unit,
            )
            self.socket_path = sock_path
            self.token_path = tok_path
        except BaseException:
            try:
                tok_path.unlink(missing_ok=True)
            except OSError:
                pass
            try:
                sock_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        finally:
            try:
                os.close(memfd)
            except OSError:
                pass
        return self

    def cleanup_paths(self) -> tuple[str, ...]:
        """Return socket & token file paths for detached holder cleanup on sandbox exit."""
        paths: list[str] = []
        if self.socket_path is not None:
            paths.append(str(self.socket_path))
        if self.token_path is not None:
            paths.append(str(self.token_path))
        return tuple(paths)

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
        """Terminate the handoff helper (if still running) and remove its socket & token file."""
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
        tok = self.token_path
        self.token_path = None
        if tok is not None:
            try:
                tok.unlink(missing_ok=True)
            except OSError:
                pass

    def __enter__(self) -> SecretsHandoffContext:
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def _recv_secrets_fd(
    socket_path: str,
    *,
    timeout: float = 10.0,
    connect_retries: float = 2.0,
    token: bytes | None = None,
) -> int:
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
        if token is not None:
            try:
                sock.sendall(token)
            except (ConnectionResetError, BrokenPipeError) as e:
                raise OSError(
                    "Secrets handoff server rejected peer authentication or closed connection"
                ) from e
        try:
            _msg, ancdata, _flags, _addr = sock.recvmsg(
                64,
                socket.CMSG_SPACE(fds.itemsize * 4),
                cmsg_flags,
            )
        except (ConnectionResetError, BrokenPipeError) as e:
            raise OSError(
                "Secrets handoff server rejected peer authentication or closed connection"
            ) from e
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
        raise OSError(
            f"Secrets handoff server did not transfer a secrets FD (received {len(fds)}; peer check or token failed)"
        )
    return fds[0]


def _main(argv: list[str]) -> int:
    if len(argv) >= 4 and argv[0] == "--serve":
        def _handle_sigterm(_signum: int, _frame: object) -> None:
            raise SystemExit(0)

        signal.signal(signal.SIGTERM, _handle_sigterm)
        sock_path = Path(argv[1])
        memfd = int(argv[2])
        timeout = float(argv[3])
        ready_fd: int | None = None
        token_fd: int | None = None
        expected_cgroup_unit: str | None = None
        idx = 4
        while idx < len(argv):
            opt = argv[idx]
            if opt == "--ready-fd" and idx + 1 < len(argv):
                ready_fd = int(argv[idx + 1])
                idx += 2
            elif opt == "--token-fd" and idx + 1 < len(argv):
                token_fd = int(argv[idx + 1])
                idx += 2
            elif opt == "--expected-cgroup-unit" and idx + 1 < len(argv):
                expected_cgroup_unit = argv[idx + 1]
                idx += 2
            else:
                return 2
        expected_token: bytes | None = None
        if token_fd is not None:
            expected_token = _read_all_fd(token_fd)
        return serve_secrets_memfd_once(
            sock_path,
            memfd,
            timeout=timeout,
            ready_fd=ready_fd,
            expected_token=expected_token,
            expected_cgroup_unit=expected_cgroup_unit,
        )

    if len(argv) >= 5 and argv[0] == "--recv-exec":
        sock_path = argv[1]
        target_fd = int(argv[2])
        token_file: str | None = None
        idx = 3
        while idx < len(argv) and argv[idx] != "--":
            if argv[idx] == "--token-file" and idx + 1 < len(argv):
                token_file = argv[idx + 1]
                idx += 2
            else:
                return 2
        if idx >= len(argv) or argv[idx] != "--":
            return 2
        bwrap_cmd = argv[idx + 1 :]
        if not bwrap_cmd:
            return 2
        try:
            token = _read_and_unlink_token_file(token_file) if token_file is not None else None
            fd = _recv_secrets_fd(sock_path, token=token)
            try:
                os.lseek(fd, 0, os.SEEK_SET)
            except OSError:
                pass
            if fd != target_fd:
                os.dup2(fd, target_fd)
                os.close(fd)
            os.set_inheritable(target_fd, True)
            # Restore SIGINT to default for the sandboxed command if pasta ignored it (#307)
            try:
                signal.signal(signal.SIGINT, signal.SIG_DFL)
            except (OSError, ValueError):
                pass
            os.execvp(bwrap_cmd[0], bwrap_cmd)
        except (OSError, PermissionError, ValueError) as exc:
            print(f"[bui-secrets] Error: {exc}", file=sys.stderr)
            return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
