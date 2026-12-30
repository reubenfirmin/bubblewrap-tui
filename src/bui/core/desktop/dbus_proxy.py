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

Note on ``org.freedesktop.portal.FileChooser`` and ``DBus.Properties``:
- ``DBus.Properties`` is restricted to read-only ``Get`` and ``GetAll``
  (``Set`` is excluded).
- Without Flatpak ``/.flatpak-info``, ``FileChooser`` returns real host file
  paths rather than Document Portal paths when the user interactively picks a
  file; bubblewrap's mount namespace still restricts which paths the sandboxed
  process can actually open.
"""

from __future__ import annotations

import logging
import os
import re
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
)

log = logging.getLogger(__name__)

# Safe default D-Bus bus names allowed to talk to when filtered D-Bus is enabled.
# Explicitly excludes org.freedesktop.systemd1, org.freedesktop.portal.* wildcard,
# org.freedesktop.portal.Flatpak, org.freedesktop.portal.Documents, org.gnome.Terminal, dconf, etc.
DEFAULT_DBUS_TALK: tuple[str, ...] = (
    "org.freedesktop.Notifications",
    "org.kde.StatusNotifierWatcher",
    "org.freedesktop.StatusNotifierWatcher",
)

# Narrow, interface-scoped portal --call= rules allowed by default.
# Excludes Background, DynamicLauncher, OpenURI, RemoteDesktop, InputCapture,
# Screenshot, ScreenCast, Secret, Trash, and org.freedesktop.portal.Flatpak/Documents.
DEFAULT_DBUS_CALL: tuple[str, ...] = (
    "org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.*",
    "org.freedesktop.portal.Desktop=org.freedesktop.portal.FileChooser.*",
    "org.freedesktop.portal.Desktop=org.freedesktop.portal.Request.*",
    "org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.Get",
    "org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.GetAll",
)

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
    """Return ``(upstream_address, sandbox_socket_path)`` for the host session bus.

    Raises:
        DBusProxyError: If no usable host session D-Bus socket is found.
    """
    dbus_paths = detect_dbus_session()
    if not dbus_paths:
        raise DBusProxyError(
            "D-Bus access enabled but no host D-Bus session socket found. "
            "Check that $XDG_RUNTIME_DIR/bus exists or $DBUS_SESSION_BUS_ADDRESS is valid."
        )

    socket_path = dbus_paths[0]
    env_addr = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    if env_addr.startswith("unix:path="):
        upstream_addr = env_addr
    else:
        upstream_addr = f"unix:path={socket_path}"

    return upstream_addr, socket_path


def _verify_upstream_dbus_ready(upstream_address: str) -> None:
    """Verify the upstream D-Bus Unix socket exists and accepts connections before spawning proxy."""
    if not upstream_address.startswith("unix:path="):
        return
    raw_path = upstream_address[len("unix:path=") :].split(",", 1)[0]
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
    """Validate an ``xdg-dbus-proxy --call=RULE`` specification."""
    if not isinstance(rule, str):
        raise DBusProxyError(f"Invalid D-Bus call rule: {rule!r}")
    stripped = rule.strip()
    if not stripped or "\n" in stripped or "\r" in stripped or not _DBUS_CALL_RULE_RE.match(stripped):
        raise DBusProxyError(
            f"Invalid D-Bus call rule {rule!r}: expected 'bus.Name=iface.Name.*' "
            "or 'bus.Name=iface.Method@/object/path'."
        )
    return stripped


def get_effective_call_rules(extra_call: list[str] | None = None) -> list[str]:
    """Combine safe default --call= rules with any user/compartment additions."""
    result: list[str] = list(DEFAULT_DBUS_CALL)
    for rule in extra_call or []:
        validated = validate_dbus_call_rule(rule)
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
    own: list[str] | None = None,
    see: list[str] | None = None,
    sync_fd: int | None = None,
    proxy_bin: str | None = None,
    include_defaults: bool = True,
) -> list[str]:
    """Build the command-line arguments for ``xdg-dbus-proxy``.

    Args:
        upstream_address: Host session D-Bus address (e.g. ``unix:path=/run/user/1000/bus``)
        proxy_socket_path: Path where the filtered proxy socket will be created
        talk: Additional D-Bus names allowed with ``--talk=``
        call: Additional scoped interface call rules allowed with ``--call=``
        own: D-Bus names allowed with ``--own=``
        see: D-Bus names allowed with ``--see=``
        sync_fd: Optional read-end FD passed via ``--fd=FD`` so the proxy exits
            automatically when the write end is closed
        proxy_bin: Optional explicit path to ``xdg-dbus-proxy``
        include_defaults: Whether to include ``DEFAULT_DBUS_TALK`` & ``DEFAULT_DBUS_CALL``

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
        call_rules = get_effective_call_rules(call)
    else:
        talk_names = [validate_dbus_name(n) for n in (talk or [])]
        call_rules = [validate_dbus_call_rule(r) for r in (call or [])]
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
    for name in own_names:
        args.append(f"--own={name}")
    for name in see_names:
        args.append(f"--see={name}")
    if sync_fd is not None:
        args.append(f"--fd={sync_fd}")

    return args


def _create_proxy_dir() -> Path:
    """Create a private 0o700 directory for the per-sandbox proxy socket."""
    suffix = uuid.uuid4().hex[:10]
    try:
        runtime_dir = get_runtime_dir()
        base = runtime_dir / "bui"
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
        proxy_dir = base / f"dbus-{suffix}"
        proxy_dir.mkdir(mode=0o700)
        return proxy_dir
    except (RuntimeDirError, OSError):
        # Fallback to private /tmp dir if XDG_RUNTIME_DIR isn't available/writable
        return Path(tempfile.mkdtemp(prefix="bui-dbus-"))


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
        own: list[str] | None = None,
        see: list[str] | None = None,
        startup_timeout: float = 3.0,
    ) -> DBusProxySession:
        """Spawn a filtered ``xdg-dbus-proxy`` and wait until its socket is ready."""
        upstream_address, sandbox_socket_path = get_upstream_dbus_address()
        _verify_upstream_dbus_ready(upstream_address)
        proxy_dir = _create_proxy_dir()
        socket_path = proxy_dir / "bus"

        r_fd, w_fd = os.pipe()
        os.set_inheritable(r_fd, True)
        os.set_inheritable(w_fd, False)

        try:
            cmd = build_dbus_proxy_args(
                upstream_address,
                socket_path,
                talk=talk,
                call=call,
                own=own,
                see=see,
                sync_fd=r_fd,
            )
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                start_new_session=True,
                pass_fds=(r_fd,),
            )
        except Exception:
            os.close(r_fd)
            os.close(w_fd)
            shutil.rmtree(proxy_dir, ignore_errors=True)
            raise
        finally:
            # Parent no longer needs the read end once spawned
            try:
                os.close(r_fd)
            except OSError:
                pass

        # Wait for xdg-dbus-proxy to create the listening socket
        deadline = time.monotonic() + startup_timeout
        while not socket_path.exists():
            rc = proc.poll()
            if rc is not None:
                stderr_text = ""
                if proc.stderr:
                    stderr_text = proc.stderr.read().decode(errors="replace").strip()
                try:
                    os.close(w_fd)
                except OSError:
                    pass
                shutil.rmtree(proxy_dir, ignore_errors=True)
                raise DBusProxyError(
                    f"xdg-dbus-proxy exited early (code {rc})"
                    + (f": {stderr_text}" if stderr_text else "")
                )
            if time.monotonic() >= deadline:
                try:
                    os.close(w_fd)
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
                    f"Timed out waiting for xdg-dbus-proxy socket at {socket_path}"
                )
            time.sleep(0.02)

        return cls(
            proxy_dir=proxy_dir,
            socket_path=socket_path,
            sandbox_socket_path=sandbox_socket_path,
            process=proc,
            hold_fd=w_fd,
            talk=get_effective_talk_names(talk),
            call=get_effective_call_rules(call),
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
