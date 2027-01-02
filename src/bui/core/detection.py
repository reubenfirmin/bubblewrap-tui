"""System detection utilities for bui."""

from __future__ import annotations

import logging
import os
import re
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path

from bui.core.executable_bind import (  # noqa: F401 — backwards-compatible re-exports
    bind_command_executable,
    is_path_covered,
    resolve_command_executable,
    resolve_opt_app_bundle,
)
from bui.core.model.errors import BuiError
from bui.core.ssl_certs import (  # noqa: F401 — backwards-compatible re-exports
    find_ssl_cert_paths,
    inspect_ssl_cert_paths,
)

log = logging.getLogger(__name__)


class RuntimeDirError(BuiError):
    """Raised when XDG_RUNTIME_DIR is set but invalid."""


def get_runtime_dir() -> Path:
    """Get the validated XDG_RUNTIME_DIR or default.

    Returns:
        Path to runtime directory

    Raises:
        RuntimeDirError: If XDG_RUNTIME_DIR is set but doesn't exist,
            isn't owned by current user, or has wrong permissions.
    """
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
    uid = os.getuid()

    if runtime_dir:
        path = Path(runtime_dir)
        try:
            stat_info = os.lstat(path)
        except FileNotFoundError:
            raise RuntimeDirError(
                f"XDG_RUNTIME_DIR '{runtime_dir}' does not exist"
            )
        except OSError as e:
            raise RuntimeDirError(
                f"Cannot stat XDG_RUNTIME_DIR '{runtime_dir}': {e}"
            )

        if stat.S_ISLNK(stat_info.st_mode) or not stat.S_ISDIR(stat_info.st_mode):
            raise RuntimeDirError(
                f"XDG_RUNTIME_DIR '{runtime_dir}' must be a real directory (not a symlink)"
            )

        if stat_info.st_uid != uid:
            raise RuntimeDirError(
                f"XDG_RUNTIME_DIR '{runtime_dir}' not owned by current user "
                f"(owned by uid {stat_info.st_uid}, expected {uid})"
            )

        # Check mode is 0700 (user only, no group/other permissions)
        mode = stat_info.st_mode & 0o777
        if mode != 0o700:
            raise RuntimeDirError(
                f"XDG_RUNTIME_DIR '{runtime_dir}' has insecure permissions "
                f"{oct(mode)} (expected 0o700)"
            )

        return path

    # No XDG_RUNTIME_DIR set, use default
    return Path(f"/run/user/{uid}")


@dataclass
class DisplayServerInfo:
    """Information about the detected display server.

    Attributes:
        type: Display server type ("wayland", "x11", "both", or None)
        paths: Filesystem paths to bind for display access
        env_vars: Environment variables to preserve for display access
    """

    type: str | None = None
    paths: list[str] = field(default_factory=list)
    env_vars: list[str] = field(default_factory=list)
    xauthority_path: str | None = None
    readonly_paths: set[str] = field(default_factory=set)


@dataclass
class AudioServerInfo:
    """Information about detected PipeWire / PulseAudio sockets."""

    type: str | None = None  # "pipewire", "pulse", "both", or None
    paths: list[str] = field(default_factory=list)
    env_vars: dict[str, str] = field(default_factory=dict)


def detect_display_server() -> DisplayServerInfo:
    """Detect what display server is running and return paths to bind.

    Returns DisplayServerInfo with:
        - type: "wayland", "x11", "both", or None
        - paths: list of filesystem paths to bind
        - env_vars: list of environment variable names to preserve

    Detection is based on both environment variables AND socket existence,
    avoiding false positives when env vars are set but display server isn't running.
    """
    result = DisplayServerInfo()
    runtime_dir = get_runtime_dir()

    wayland_detected = False
    x11_detected = False

    # Check Wayland (preferred on modern systems)
    wayland_display = os.environ.get("WAYLAND_DISPLAY")
    if wayland_display:
        # Verify socket actually exists before declaring Wayland active
        socket_path = Path(runtime_dir) / wayland_display
        if socket_path.exists():
            wayland_detected = True
            result.paths.append(str(socket_path))
            result.env_vars.append("WAYLAND_DISPLAY")

            # Some compositors create additional sockets (e.g., wayland-1.lock)
            lock_path = Path(runtime_dir) / f"{wayland_display}.lock"
            if lock_path.exists():
                result.paths.append(str(lock_path))
                result.readonly_paths.add(str(lock_path))

            # Wayland apps need XDG_RUNTIME_DIR for the socket
            if "XDG_RUNTIME_DIR" not in result.env_vars:
                result.env_vars.append("XDG_RUNTIME_DIR")

            # Session type helps apps choose correct backend
            if "XDG_SESSION_TYPE" in os.environ:
                result.env_vars.append("XDG_SESSION_TYPE")

            # Some Wayland apps check XDG_CURRENT_DESKTOP for theming/integration
            if "XDG_CURRENT_DESKTOP" in os.environ:
                result.env_vars.append("XDG_CURRENT_DESKTOP")

    # Check X11
    display = os.environ.get("DISPLAY")
    if display:
        x11_dir = Path("/tmp/.X11-unix")
        # Strictly parse local Unix-socket DISPLAY forms (e.g. ":0", ":2.0", "unix:2.0", "unix/:0").
        # Never fall back to binding the entire /tmp/.X11-unix directory for remote/unrecognized
        # DISPLAY values such as "localhost:10.0" (#256).
        m_disp = re.match(r"^(?:unix/?)?:(\d+)(?:\.\d+)?$", display.strip())
        x11_socket = (x11_dir / f"X{m_disp.group(1)}") if m_disp else None

        if x11_socket is not None and x11_socket.exists():
            x11_detected = True
            result.env_vars.append("DISPLAY")
            result.paths.append(str(x11_socket))

            # Xauthority for authentication (required for most X11 connections)
            xauth = os.environ.get("XAUTHORITY")
            if xauth and Path(xauth).exists():
                result.paths.append(xauth)
                result.xauthority_path = xauth
                result.readonly_paths.add(xauth)
                result.env_vars.append("XAUTHORITY")
            else:
                # Check default location
                default_xauth = Path.home() / ".Xauthority"
                if default_xauth.exists():
                    default_xauth_str = str(default_xauth)
                    result.paths.append(default_xauth_str)
                    result.xauthority_path = default_xauth_str
                    result.readonly_paths.add(default_xauth_str)

    # Determine display type
    if wayland_detected and x11_detected:
        result.type = "both"  # XWayland or mixed environment
    elif wayland_detected:
        result.type = "wayland"
    elif x11_detected:
        result.type = "x11"

    return result


def parse_dbus_unix_paths(address: str) -> list[tuple[str, str]]:
    """Parse ``;``-separated D-Bus address entries and return ``(raw_entry, decoded_path)`` (#385).

    Supports percent-encoded ``path=`` parameters per the D-Bus specification
    (e.g. ``unix:abstract=/tmp/a;unix:path=/run/user/1000/my%20bus,guid=1``)
    while ignoring non-``unix:`` transports, ``abstract=``/``tmpdir=`` entries,
    and decoded paths containing NUL bytes.
    """
    from urllib.parse import unquote

    entries: list[tuple[str, str]] = []
    if not address:
        return entries
    for raw_entry in address.split(";"):
        entry = raw_entry.strip()
        if not entry.startswith("unix:"):
            continue
        params = entry[len("unix:") :]
        for pair in params.split(","):
            if "=" not in pair:
                continue
            key, val = pair.split("=", 1)
            if key == "path" and val:
                decoded = unquote(val)
                if decoded and "\x00" not in decoded:
                    entries.append((entry, decoded))
                break
    return entries


def detect_dbus_session() -> list[str]:
    """Detect D-Bus session bus paths."""
    paths: list[str] = []

    # Standard session bus socket location
    runtime_dir = get_runtime_dir()
    bus_path = Path(runtime_dir) / "bus"
    if bus_path.exists():
        paths.append(str(bus_path))

    # Also check DBUS_SESSION_BUS_ADDRESS (supports ';' multi-entries and '%XX' escaping, #385)
    dbus_addr = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    for _entry, socket_path in parse_dbus_unix_paths(dbus_addr):
        if Path(socket_path).exists() and socket_path not in paths:
            paths.append(socket_path)

    return paths


def filter_display_for_wayland(display_info: DisplayServerInfo) -> DisplayServerInfo:
    """Strip X11/XWayland paths and env vars when Wayland is already available."""
    if display_info.type != "both":
        return display_info
    x11_env = {"DISPLAY", "XAUTHORITY"}
    xauth_env = os.environ.get("XAUTHORITY")
    wayland_paths = [
        p for p in display_info.paths
        if not p.startswith("/tmp/.X11-unix")
        and not p.endswith(".Xauthority")
        and p != display_info.xauthority_path
        and (not xauth_env or p != xauth_env)
    ]
    wayland_env = [v for v in display_info.env_vars if v not in x11_env]
    wayland_ro = {
        p for p in display_info.readonly_paths
        if p in wayland_paths
    }
    return DisplayServerInfo(
        type="wayland",
        paths=wayland_paths,
        env_vars=wayland_env,
        readonly_paths=wayland_ro,
    )


def find_gpu_paths(*, include_card_nodes: bool = False) -> tuple[list[str], list[str]]:
    """Find selective GPU render-node devices and scoped per-GPU read-only /sys paths.

    By default only ``/dev/dri/renderD*`` nodes are mounted (never the full
    ``/dev/dri`` directory or ``/dev/dri/card*`` KMS/modeset nodes). Only each
    matched device's ``/sys/dev/char/<maj>:<min>``, ``/sys/class/drm/<name>``,
    and resolved ``/sys/devices/...`` directory are mounted read-only (never
    all of ``/sys/bus/pci``, ``/sys/dev/char``, or ``/sys/class/drm``).

    Returns:
        Tuple of ``(dev_paths, sys_ro_paths)``. Never exposes full ``/dev``.
    """
    import stat

    dri_dir = Path("/dev/dri")
    if not dri_dir.is_dir():
        return [], []

    nodes: list[Path] = sorted(dri_dir.glob("renderD*"))
    if include_card_nodes:
        nodes.extend(sorted(dri_dir.glob("card*")))
    if not nodes:
        return [], []

    dev_paths: list[str] = []
    sys_ro_paths: list[str] = []
    seen_sys: set[str] = set()
    sys_devices_root = Path("/sys/devices").resolve()

    def _add_sys(p: Path) -> None:
        s = str(p)
        if s not in seen_sys and p.exists():
            seen_sys.add(s)
            sys_ro_paths.append(s)

    for node in nodes:
        try:
            st = os.stat(node)
        except OSError:
            continue
        if not stat.S_ISCHR(st.st_mode):
            continue
        dev_paths.append(str(node))

        major = os.major(st.st_rdev)
        minor = os.minor(st.st_rdev)
        _add_sys(Path(f"/sys/dev/char/{major}:{minor}"))

        drm_class_entry = Path(f"/sys/class/drm/{node.name}")
        _add_sys(drm_class_entry)

        resolved_device: Path | None = None
        dev_link = drm_class_entry / "device"
        if dev_link.exists():
            try:
                candidate = dev_link.resolve()
                if candidate != sys_devices_root and candidate.is_relative_to(sys_devices_root):
                    resolved_device = candidate
                    _add_sys(candidate)
            except OSError:
                pass

        if drm_class_entry.exists():
            try:
                resolved_drm = drm_class_entry.resolve()
                if (
                    resolved_drm != sys_devices_root
                    and resolved_drm.is_relative_to(sys_devices_root)
                    and (resolved_device is None or not resolved_drm.is_relative_to(resolved_device))
                ):
                    _add_sys(resolved_drm)
            except OSError:
                pass

    return dev_paths, sys_ro_paths


def detect_audio_server(*, include_pipewire_raw: bool = False) -> AudioServerInfo:
    """Detect PipeWire audio socket in XDG_RUNTIME_DIR (PipeWire-only; PulseAudio removed).

    Raw PulseAudio (``pulse/native``) is intentionally never exposed because
    same-UID ``SO_PEERCRED`` authentication allows module loading inside the
    host audio daemon and cross-compartment monitor/microphone capture (#190).

    Raw ``pipewire-0`` grants unrestricted PipeWire manager/graph/camera/mic
    control and is only returned when explicitly requested via
    ``include_pipewire_raw=True``. Mediated PipeWire ``SecurityContext`` audio
    is tracked separately (#209).
    """
    info = AudioServerInfo()
    if not include_pipewire_raw:
        return info

    try:
        runtime_dir = get_runtime_dir()
    except RuntimeDirError:
        return info

    pw_sock = runtime_dir / "pipewire-0"
    if pw_sock.exists():
        info.type = "pipewire"
        info.paths.append(str(pw_sock))
        info.env_vars["XDG_RUNTIME_DIR"] = str(runtime_dir)

    return info


def find_font_paths() -> list[str]:
    """Find read-only system font and fontconfig paths."""
    candidates = [
        "/usr/share/fonts",
        "/usr/local/share/fonts",
        "/etc/fonts",
        "/var/cache/fontconfig",
    ]
    return [c for c in candidates if Path(c).exists()]


def _is_regular_dns_file(path: Path) -> bool:
    """Return True if ``path`` resolves to a regular file (never a directory or socket, #313)."""
    import stat

    try:
        st = path.stat()
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def find_dns_paths() -> list[str]:
    """Dynamically find regular DNS configuration files on this system (#313).

    Never binds directories such as ``/run/systemd/resolve`` (which on modern
    systemd hosts contain the world-connectable ``0666`` ``io.systemd.Resolve``
    Varlink socket) or non-regular files.
    """
    paths: list[str] = []
    resolv = Path("/etc/resolv.conf")
    if resolv.exists():
        try:
            resolved = resolv.resolve()
            if _is_regular_dns_file(resolved):
                paths.append(str(resolved))
                if resolv.is_symlink() and str(resolv) not in paths:
                    paths.append("/etc/resolv.conf")
        except OSError as e:
            log.debug(f"Failed to resolve {resolv}: {e}")
    nsswitch = Path("/etc/nsswitch.conf")
    if nsswitch.exists() and _is_regular_dns_file(nsswitch):
        paths.append(str(nsswitch))
    return paths


def format_package_install_hint(package: str, *, distro: str | None = None) -> str:
    """Return a distro-appropriate package-manager install command for ``package``."""
    from bui.core.primitives.distro import detect_distro

    distro_id = (distro or "").strip().lower() or (detect_distro() or "")

    templates = {
        "fedora": f"sudo dnf install {package}",
        "rhel": f"sudo dnf install {package}",
        "centos": f"sudo dnf install {package}",
        "rocky": f"sudo dnf install {package}",
        "alma": f"sudo dnf install {package}",
        "debian": f"sudo apt install {package}",
        "ubuntu": f"sudo apt install {package}",
        "pop": f"sudo apt install {package}",
        "linuxmint": f"sudo apt install {package}",
        "arch": f"sudo pacman -S {package}",
        "manjaro": f"sudo pacman -S {package}",
        "endeavouros": f"sudo pacman -S {package}",
        "cachyos": f"sudo pacman -S {package}",
        "opensuse": f"sudo zypper install {package}",
        "opensuse-leap": f"sudo zypper install {package}",
        "opensuse-tumbleweed": f"sudo zypper install {package}",
        "gentoo": f"sudo emerge {package}",
        "alpine": f"sudo apk add {package}",
        "void": f"sudo xbps-install {package}",
        "nixos": f"nix-env -iA nixpkgs.{package}",
    }
    if distro_id in templates:
        return templates[distro_id]

    for binary, cmd in (
        ("apt", f"sudo apt install {package}"),
        ("dnf", f"sudo dnf install {package}"),
        ("pacman", f"sudo pacman -S {package}"),
        ("zypper", f"sudo zypper install {package}"),
    ):
        if shutil.which(binary):
            return cmd

    return f"Install {package} using your package manager"
