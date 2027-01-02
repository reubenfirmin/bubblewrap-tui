"""Filtered D-Bus proxy management via ``xdg-dbus-proxy``.

Binding the raw host session bus (``/run/user/$UID/bus``) into a sandbox lets
sandboxed code call ``org.freedesktop.systemd1`` (``StartTransientUnit``) or
desktop services to execute arbitrary unsandboxed commands on the host.

This module spawns a per-sandbox ``xdg-dbus-proxy --filter`` instance that
exposes only narrow, explicitly allowed D-Bus interfaces (scoped portal
``--call=`` rules for Settings/FileChooser/Request/Properties, plus
notifications and status-notifier tray icons by default) on a private socket
and ties the proxy's lifetime to the sandbox via ``--fd=FD``.

Security note on ``xdg-desktop-portal``: because ``bui`` sandboxes do not
present a Flatpak ``/.flatpak-info`` identity, ``xdg-desktop-portal`` treats
``xdg-dbus-proxy`` as an unsandboxed host client (``app_id=""``). Therefore
wildcard ``--talk=org.freedesktop.portal.*`` is NEVER granted by default, and
privileged portal interfaces (``Flatpak``, ``Documents``, ``Background``,
``DynamicLauncher``, ``OpenURI``, ``RemoteDesktop``, ``InputCapture``,
``Screenshot``, ``ScreenCast``, ``Secret``, ``Trash``) are excluded.

Note on ``org.freedesktop.Notifications`` (#351):
- Only ``Notify``, ``GetCapabilities``, and ``GetServerInformation`` are allowed
  by default (``CloseNotification`` is excluded).
- All ``org.freedesktop.Notifications.*`` broadcasts (including Wayland
  ``ActivationToken``, ``ActionInvoked``, and ``NotificationClosed``) are
  excluded from ``DEFAULT_DBUS_BROADCAST`` so sandboxed apps cannot harvest
  host activation tokens or observe other applications' notifications.
- Because ``xdg-dbus-proxy`` filters at the bus/interface/method level rather
  than rewriting ``Notify`` ``a{sv}`` hint payloads, hint keys such as
  ``sound-file`` / ``sound-name`` are interpreted by the host notification
  daemon independently of PipeWire sandbox muting.

Note on ``org.freedesktop.portal.FileChooser`` and ``DBus.Properties``:
- ``DBus.Properties`` is restricted to read-only ``Get`` and ``GetAll``
  (``Set`` is excluded).
- Without Flatpak ``/.flatpak-info``, ``FileChooser`` returns real host file
  paths rather than Document Portal paths when the user interactively picks a
  file; bubblewrap's mount namespace still restricts which paths the sandboxed
  process can actually open.
"""

from __future__ import annotations

import errno
import logging
import os
import re
import select
import shutil
import socket
import stat
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from bui.core.detection import (
    RuntimeDirError,
    detect_dbus_session,
    format_package_install_hint,
    get_runtime_dir,
    parse_dbus_unix_paths,
)
from bui.core.fileutils import ensure_private_dir

log = logging.getLogger(__name__)

# Unrestricted --talk= names allowed by default. Intentionally EMPTY (#305):
# xdg-dbus-proxy applies --talk= to the owning unique bus ID (:1.x), which on
# KDE Plasma, Cinnamon, and GNOME is shared by privileged host desktop shells
# (plasmashell, kded6, cinnamon, gnome-shell). Notifications and tray watchers
# are instead granted via interface- and object-path-scoped --call=/--broadcast=.
DEFAULT_DBUS_TALK: tuple[str, ...] = ()

# Narrow, interface- and object-path-scoped --call= rules allowed by default (#305, #351, #379).
# Excludes Background, DynamicLauncher, OpenURI, RemoteDesktop, InputCapture,
# Screenshot, ScreenCast, Secret, Trash, org.freedesktop.portal.Flatpak/Documents,
# org.freedesktop.Notifications.CloseNotification, and (unless explicitly opted in)
# org.freedesktop.portal.FileChooser / Request.* until Document Portal integration exists.
DEFAULT_DBUS_CALL: tuple[str, ...] = (
    "org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.*@/org/freedesktop/portal/desktop",
    "org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.Get@/org/freedesktop/portal/desktop",
    "org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.GetAll@/org/freedesktop/portal/desktop",
    "org.freedesktop.Notifications=org.freedesktop.Notifications.Notify@/org/freedesktop/Notifications",
    "org.freedesktop.Notifications=org.freedesktop.Notifications.GetCapabilities@/org/freedesktop/Notifications",
    "org.freedesktop.Notifications=org.freedesktop.Notifications.GetServerInformation@/org/freedesktop/Notifications",
    "org.kde.StatusNotifierWatcher=org.kde.StatusNotifierWatcher.RegisterStatusNotifierItem@/StatusNotifierWatcher",
    "org.freedesktop.StatusNotifierWatcher=org.freedesktop.StatusNotifierWatcher.RegisterStatusNotifierItem@/StatusNotifierWatcher",
)

# Opt-in portal FileChooser rules (#379): excluded by default until Document Portal
# mediation exists (without Flatpak /.flatpak-info, FileChooser returns raw host paths).
FILE_CHOOSER_DBUS_CALL: tuple[str, ...] = (
    "org.freedesktop.portal.Desktop=org.freedesktop.portal.FileChooser.*@/org/freedesktop/portal/desktop",
    "org.freedesktop.portal.Desktop=org.freedesktop.portal.Request.*@/org/freedesktop/portal/desktop/request/*",
)

# Narrow, interface- and object-path-scoped --broadcast= signal rules allowed by default (#305, #351).
# Intentionally EMPTY: excludes org.freedesktop.Notifications.* broadcasts so sandboxed
# apps cannot harvest host Wayland ActivationToken signals.
DEFAULT_DBUS_BROADCAST: tuple[str, ...] = ()

# Valid D-Bus well-known name or prefix wildcard (e.g., org.freedesktop.Notifications)
_DBUS_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_-]*(\.[a-zA-Z_][a-zA-Z0-9_-]*)+(\.\*)?$")
# Valid xdg-dbus-proxy --call=RULE: <bus_name>=<iface_or_method>[/<object_path>] or <iface>@<path>
_DBUS_CALL_RULE_RE = re.compile(
    r"^[a-zA-Z_][a-zA-Z0-9_-]*(\.[a-zA-Z_][a-zA-Z0-9_-]*)+(\.\*)?"
    r"=("
    r"\*|"
    r"[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)+(\.[a-zA-Z0-9_*]+)?"
    r")"
    r"(@/[a-zA-Z0-9_/*-]*)?$"
)


from bui.core.model.errors import BuiError


class DBusProxyError(BuiError):
    """Raised when xdg-dbus-proxy cannot be configured or started."""


def find_dbus_proxy() -> str | None:
    """Return path to ``xdg-dbus-proxy`` binary, or None if not installed."""
    return shutil.which("xdg-dbus-proxy")


def check_dbus_proxy() -> bool:
    """Return True if ``xdg-dbus-proxy`` is available."""
    return find_dbus_proxy() is not None


def get_dbus_proxy_install_instructions() -> str:
    """Return distro-appropriate install instructions for ``xdg-dbus-proxy``."""
    return format_package_install_hint("xdg-dbus-proxy")


def validate_dbus_name(name: str) -> str:
    """Validate a D-Bus well-known name or wildcard prefix."""
    if not isinstance(name, str):
        raise DBusProxyError(f"Invalid D-Bus bus name: {name!r}")
    stripped = name.strip()
    if not stripped or not _DBUS_NAME_RE.match(stripped):
        raise DBusProxyError(
            f"Invalid D-Bus bus name {name!r}: expected dotted name like "
            "'org.freedesktop.Notifications' or 'org.freedesktop.portal.*'."
        )
    return stripped


def get_upstream_dbus_address() -> tuple[str, str]:
    """Return ``(upstream_address, sandbox_socket_path)`` for the host session bus (#385).

    Supports ``;``-separated ``DBUS_SESSION_BUS_ADDRESS`` lists and percent-encoded
    ``path=`` parameters.

    Raises:
        DBusProxyError: If no usable host session D-Bus socket is found.
    """
    dbus_paths = detect_dbus_session()
    if not dbus_paths:
        raise DBusProxyError(
            "D-Bus access enabled but no host D-Bus session socket found. "
            "Check that $XDG_RUNTIME_DIR/bus exists or $DBUS_SESSION_BUS_ADDRESS is valid."
        )

    env_addr = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    for entry, decoded_path in parse_dbus_unix_paths(env_addr):
        if Path(decoded_path).exists():
            return entry, decoded_path

    socket_path = dbus_paths[0]
    return f"unix:path={socket_path}", socket_path


def _verify_upstream_dbus_ready(upstream_address: str) -> None:
    """Verify the upstream D-Bus Unix socket exists and accepts connections before spawning proxy (#385)."""
    parsed = parse_dbus_unix_paths(upstream_address)
    if not parsed:
        return
    raw_path = parsed[0][1]
    p = Path(raw_path)
    if not p.exists():
        raise DBusProxyError(f"Upstream D-Bus socket not found: {raw_path}")
    try:
        st = p.stat()
    except OSError as e:
        raise DBusProxyError(f"Cannot inspect upstream D-Bus socket ({raw_path}): {e}") from e
    if stat.S_ISSOCK(st.st_mode):
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.5)
        try:
            probe.connect(raw_path)
        except OSError as e:
            raise DBusProxyError(
                f"Upstream D-Bus socket is not accepting connections ({raw_path}): {e}"
            ) from e
        finally:
            probe.close()


def validate_dbus_call_rule(rule: str) -> str:
    """Validate an ``xdg-dbus-proxy --call=RULE`` or ``--broadcast=RULE`` specification."""
    if not isinstance(rule, str):
        raise DBusProxyError(f"Invalid D-Bus call rule: {rule!r}")
    stripped = rule.strip()
    if not stripped or "\n" in stripped or "\r" in stripped or not _DBUS_CALL_RULE_RE.match(stripped):
        raise DBusProxyError(
            f"Invalid D-Bus call rule {rule!r}: expected 'bus.Name=iface.Name.*' "
            "or 'bus.Name=iface.Method@/object/path'."
        )
    return stripped


def validate_dbus_broadcast_rule(rule: str) -> str:
    """Validate an ``xdg-dbus-proxy --broadcast=RULE`` specification (#305)."""
    try:
        return validate_dbus_call_rule(rule)
    except DBusProxyError as e:
        raise DBusProxyError(str(e).replace("D-Bus call rule", "D-Bus broadcast rule")) from e


def get_effective_call_rules(
    extra_call: list[str] | None = None,
    *,
    allow_file_chooser: bool = False,
) -> list[str]:
    """Combine safe default --call= rules with any opt-in/user additions (#379)."""
    result: list[str] = list(DEFAULT_DBUS_CALL)
    if allow_file_chooser:
        for rule in FILE_CHOOSER_DBUS_CALL:
            if rule not in result:
                result.append(rule)
    for rule in extra_call or []:
        validated = validate_dbus_call_rule(rule)
        if validated not in result:
            result.append(validated)
    return result


def get_effective_broadcast_rules(extra_broadcast: list[str] | None = None) -> list[str]:
    """Combine safe default --broadcast= rules with any user/compartment additions (#305)."""
    result: list[str] = list(DEFAULT_DBUS_BROADCAST)
    for rule in extra_broadcast or []:
        validated = validate_dbus_broadcast_rule(rule)
        if validated not in result:
            result.append(validated)
    return result


def get_effective_talk_names(extra_talk: list[str] | None = None) -> list[str]:
    """Combine safe default talk rules with any user/compartment additions."""
    result: list[str] = list(DEFAULT_DBUS_TALK)
    for name in extra_talk or []:
        validated = validate_dbus_name(name)
        if validated not in result:
            result.append(validated)
    return result


def build_dbus_proxy_args(
    upstream_address: str,
    proxy_socket_path: Path | str,
    *,
    talk: list[str] | None = None,
    call: list[str] | None = None,
    broadcast: list[str] | None = None,
    own: list[str] | None = None,
    see: list[str] | None = None,
    sync_fd: int | None = None,
    proxy_bin: str | None = None,
    include_defaults: bool = True,
    allow_file_chooser: bool = False,
) -> list[str]:
    """Build the command-line arguments for ``xdg-dbus-proxy``.

    Args:
        upstream_address: Host session D-Bus address (e.g. ``unix:path=/run/user/1000/bus``)
        proxy_socket_path: Path where the filtered proxy socket will be created
        talk: Additional D-Bus names allowed with ``--talk=``
        call: Additional scoped interface call rules allowed with ``--call=``
        broadcast: Additional scoped signal broadcast rules allowed with ``--broadcast=``
        own: D-Bus names allowed with ``--own=``
        see: D-Bus names allowed with ``--see=``
        sync_fd: Optional socketpair FD passed via ``--fd=FD`` so the proxy signals
            readiness by writing a byte and exits automatically when the parent's end closes
        proxy_bin: Optional explicit path to ``xdg-dbus-proxy``
        include_defaults: Whether to include default ``--talk=`` / ``--call=`` / ``--broadcast=`` rules
        allow_file_chooser: Explicitly include portal FileChooser & Request rules (#379)

    Returns:
        Argument list suitable for ``subprocess.Popen``.
    """
    binary = proxy_bin or find_dbus_proxy()
    if not binary:
        raise DBusProxyError(
            "xdg-dbus-proxy is required for filtered D-Bus access. "
            f"Install with: {get_dbus_proxy_install_instructions()}"
        )

    if include_defaults:
        talk_names = get_effective_talk_names(talk)
        call_rules = get_effective_call_rules(call, allow_file_chooser=allow_file_chooser)
        broadcast_rules = get_effective_broadcast_rules(broadcast)
    else:
        talk_names = [validate_dbus_name(n) for n in (talk or [])]
        call_rules = [validate_dbus_call_rule(r) for r in (call or [])]
        broadcast_rules = [validate_dbus_broadcast_rule(r) for r in (broadcast or [])]
    own_names = [validate_dbus_name(n) for n in (own or [])]
    see_names = [validate_dbus_name(n) for n in (see or [])]

    args = [
        binary,
        upstream_address,
        str(proxy_socket_path),
        "--filter",
    ]
    for name in talk_names:
        args.append(f"--talk={name}")
    for rule in call_rules:
        args.append(f"--call={rule}")
    for rule in broadcast_rules:
        args.append(f"--broadcast={rule}")
    for name in own_names:
        args.append(f"--own={name}")
    for name in see_names:
        args.append(f"--see={name}")
    if sync_fd is not None:
        args.append(f"--fd={sync_fd}")

    return args


def _create_proxy_dir() -> Path:
    """Create a verified private 0o700 directory for the per-sandbox proxy socket (#305)."""
    suffix = uuid.uuid4().hex[:10]
    try:
        runtime_dir = get_runtime_dir()
    except RuntimeDirError:
        return ensure_private_dir(Path(tempfile.mkdtemp(prefix="bui-dbus-")))

    base_path = runtime_dir / "bui"
    if os.path.lexists(base_path):
        st = os.lstat(base_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            raise DBusProxyError(
                f"Refusing to create D-Bus proxy directory under untrusted path: {base_path}"
            )
    try:
        base = ensure_private_dir(base_path)
        proxy_dir = base / f"dbus-{suffix}"
        proxy_dir.mkdir(mode=0o700)
        return ensure_private_dir(proxy_dir)
    except OSError:
        # Fallback to private /tmp dir if XDG_RUNTIME_DIR isn't writable
        return ensure_private_dir(Path(tempfile.mkdtemp(prefix="bui-dbus-")))


@dataclass
class DBusProxySession:
    """Running ``xdg-dbus-proxy`` instance tied to a sandbox's lifetime."""

    proxy_dir: Path
    socket_path: Path
    sandbox_socket_path: str
    process: subprocess.Popen[bytes]
    hold_fd: int | None = None
    talk: list[str] = field(default_factory=list)
    call: list[str] = field(default_factory=list)
    broadcast: list[str] = field(default_factory=list)
    own: list[str] = field(default_factory=list)
    see: list[str] = field(default_factory=list)
    _handed_over: bool = False
    _handed_over_fd: int | None = field(default=None, init=False, repr=False)

    @classmethod
    def start(
        cls,
        *,
        talk: list[str] | None = None,
        call: list[str] | None = None,
        broadcast: list[str] | None = None,
        own: list[str] | None = None,
        see: list[str] | None = None,
        allow_file_chooser: bool = False,
        startup_timeout: float = 3.0,
    ) -> DBusProxySession:
        """Spawn a filtered ``xdg-dbus-proxy`` and wait for its ``--fd`` readiness byte (#379)."""
        upstream_address, sandbox_socket_path = get_upstream_dbus_address()
        _verify_upstream_dbus_ready(upstream_address)
        proxy_dir = _create_proxy_dir()
        socket_path = proxy_dir / "bus"

        # Bidirectional socketpair lets xdg-dbus-proxy write its readiness byte on --fd
        # AND exit cleanly when the parent (or detach_holder) closes parent_fd (#379).
        parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        child_fd = child_sock.fileno()
        os.set_inheritable(child_fd, True)
        parent_fd = parent_sock.detach()
        os.set_inheritable(parent_fd, False)

        # Use an unlinked temporary file instead of stderr=PIPE so unread stderr never
        # fills the pipe buffer and deadlocks long-running proxy sessions (#379).
        err_file = tempfile.TemporaryFile(prefix="bui-dbus-stderr-")

        def _read_bounded_stderr() -> str:
            try:
                err_file.flush()
                err_file.seek(0)
                return err_file.read(4096).decode(errors="replace").strip()
            except OSError:
                return ""

        try:
            cmd = build_dbus_proxy_args(
                upstream_address,
                socket_path,
                talk=talk,
                call=call,
                broadcast=broadcast,
                own=own,
                see=see,
                sync_fd=child_fd,
                allow_file_chooser=allow_file_chooser,
            )
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=err_file,
                start_new_session=True,
                pass_fds=(child_fd,),
            )
        except Exception:
            try:
                err_file.close()
            except OSError:
                pass
            try:
                os.close(parent_fd)
            except OSError:
                pass
            shutil.rmtree(proxy_dir, ignore_errors=True)
            raise
        finally:
            # Parent closes child's socketpair end once (both success and exception paths, #338)
            try:
                child_sock.close()
            except OSError:
                pass

        # Wait on the socketpair for xdg-dbus-proxy's single readiness byte (no exists() polling, #379).
        deadline = time.monotonic() + startup_timeout
        ready_byte = b""
        timed_out = False
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            try:
                rlist, _, _ = select.select([parent_fd], [], [], remaining)
            except InterruptedError:
                continue
            except OSError as e:
                if e.errno == errno.EINTR:
                    continue
                break
            if not rlist:
                timed_out = True
                break
            try:
                ready_byte = os.read(parent_fd, 1)
            except InterruptedError:
                continue
            except OSError:
                ready_byte = b""
            break

        if timed_out:
            stderr_text = _read_bounded_stderr()
            try:
                err_file.close()
            except OSError:
                pass
            try:
                os.close(parent_fd)
            except OSError:
                pass
            proc.terminate()
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            shutil.rmtree(proxy_dir, ignore_errors=True)
            raise DBusProxyError(
                f"Timed out waiting for xdg-dbus-proxy readiness at {socket_path}"
                + (f": {stderr_text}" if stderr_text else "")
            )

        if not ready_byte:
            try:
                rc = proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    rc = proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    rc = proc.wait()
            stderr_text = _read_bounded_stderr()
            try:
                err_file.close()
            except OSError:
                pass
            try:
                os.close(parent_fd)
            except OSError:
                pass
            shutil.rmtree(proxy_dir, ignore_errors=True)
            raise DBusProxyError(
                f"xdg-dbus-proxy exited early (code {rc})"
                + (f": {stderr_text}" if stderr_text else "")
            )

        try:
            err_file.close()
        except OSError:
            pass

        if not socket_path.exists():
            try:
                os.close(parent_fd)
            except OSError:
                pass
            proc.terminate()
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            shutil.rmtree(proxy_dir, ignore_errors=True)
            raise DBusProxyError(
                f"xdg-dbus-proxy signaled readiness but socket is missing: {socket_path}"
            )

        return cls(
            proxy_dir=proxy_dir,
            socket_path=socket_path,
            sandbox_socket_path=sandbox_socket_path,
            process=proc,
            hold_fd=parent_fd,
            talk=get_effective_talk_names(talk),
            call=get_effective_call_rules(call, allow_file_chooser=allow_file_chooser),
            broadcast=get_effective_broadcast_rules(broadcast),
            own=list(own or []),
            see=list(see or []),
        )

    def detach_handover(self) -> int | None:
        """Prepare ``hold_fd`` for inheritance by a detached sandbox child.

        Marks ``hold_fd`` inheritable so the detached process keeps the pipe
        open until it exits, at which point ``xdg-dbus-proxy`` exits on its own.
        The caller must close the returned FD in the parent after ``Popen``.
        """
        if self.hold_fd is None:
            return None
        fd = self.hold_fd
        os.set_inheritable(fd, True)
        self.hold_fd = None
        self._handed_over_fd = fd
        self._handed_over = True
        return fd

    def abort_detach_handover(self, *, fd_closed: bool = False) -> None:
        """Reclaim ownership if detached launch failed before lifecycle handoff (#262)."""
        if not self._handed_over:
            return
        fd = self._handed_over_fd
        self._handed_over_fd = None
        self._handed_over = False
        if fd is not None and not fd_closed:
            try:
                os.set_inheritable(fd, False)
            except OSError:
                pass
            self.hold_fd = fd

    def stop(self) -> None:
        """Close the sync pipe so ``xdg-dbus-proxy`` exits cleanly, and remove temp dir."""
        if self._handed_over:
            # Detached sandbox now owns the lifecycle FD; do not kill the proxy or delete its socket.
            return

        if self.hold_fd is not None:
            try:
                os.close(self.hold_fd)
            except OSError:
                pass
            self.hold_fd = None

        if self.process.poll() is None:
            try:
                self.process.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                self.process.terminate()
                try:
                    self.process.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()

        if self.process.stderr:
            try:
                self.process.stderr.close()
            except OSError:
                pass

        shutil.rmtree(self.proxy_dir, ignore_errors=True)
