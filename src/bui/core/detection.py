"""System detection utilities for bui."""

from __future__ import annotations

import logging
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from bui.core.model import BoundDirectory, SandboxConfig

log = logging.getLogger(__name__)


class RuntimeDirError(Exception):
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
        if not path.exists():
            raise RuntimeDirError(
                f"XDG_RUNTIME_DIR '{runtime_dir}' does not exist"
            )
        try:
            stat_info = path.stat()
        except OSError as e:
            raise RuntimeDirError(
                f"Cannot stat XDG_RUNTIME_DIR '{runtime_dir}': {e}"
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


def find_ssl_cert_paths() -> list[str]:
    """Dynamically find SSL certificate paths on this system."""
    candidates = [
        "/etc/ssl/certs",
        "/etc/ssl/cert.pem",
        "/etc/pki/tls/certs",
        "/etc/pki/ca-trust/extracted",
        "/etc/ca-certificates",
        "/usr/share/ca-certificates",
        "/usr/local/share/ca-certificates",
    ]
    paths = []
    for candidate in candidates:
        p = Path(candidate)
        if p.exists():
            # Resolve symlinks to get the real path
            resolved = p.resolve()
            if str(resolved) not in paths:
                paths.append(str(resolved))
            # Also include the original if it's a symlink (for apps that expect it)
            if p.is_symlink() and str(p) not in paths:
                paths.append(str(p))
    return paths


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
        # Extract display number (e.g., ":0" -> "X0", ":1.0" -> "X1")
        display_num = display.lstrip(":").split(".")[0]
        x11_socket = x11_dir / f"X{display_num}" if display_num.isdigit() else None

        # Verify X11 socket exists
        socket_exists = x11_socket and x11_socket.exists() if x11_socket else x11_dir.exists()
        if socket_exists:
            x11_detected = True
            result.env_vars.append("DISPLAY")

            # Bind the X11 socket directory
            if x11_dir.exists():
                result.paths.append(str(x11_dir))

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


def detect_dbus_session() -> list[str]:
    """Detect D-Bus session bus paths."""
    paths = []

    # Standard session bus socket location
    runtime_dir = get_runtime_dir()
    bus_path = Path(runtime_dir) / "bus"
    if bus_path.exists():
        paths.append(str(bus_path))

    # Also check DBUS_SESSION_BUS_ADDRESS for non-standard setups
    dbus_addr = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    if dbus_addr.startswith("unix:path=") and "=" in dbus_addr:
        socket_path = dbus_addr.split("=", 1)[1].split(",")[0]
        if socket_path and Path(socket_path).exists() and socket_path not in paths:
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


def find_dns_paths() -> list[str]:
    """Dynamically find DNS configuration paths on this system."""
    paths = []
    resolv = Path("/etc/resolv.conf")
    if resolv.exists():
        try:
            # Get the real path (might be symlink to /run/systemd/resolve/stub-resolv.conf etc)
            resolved = resolv.resolve()
            paths.append(str(resolved))
            # Also bind the symlink itself if different
            if resolv.is_symlink():
                paths.append("/etc/resolv.conf")
            # On systemd, we might also need the parent dir for related files
            if "systemd" in str(resolved):
                parent = resolved.parent
                if parent.exists() and str(parent) not in paths:
                    paths.append(str(parent))
        except OSError as e:
            log.debug(f"Failed to resolve {resolv}: {e}")
    # Also check nsswitch.conf for name resolution config
    nsswitch = Path("/etc/nsswitch.conf")
    if nsswitch.exists():
        paths.append(str(nsswitch))
    return paths


def resolve_command_executable(command: list[str]) -> Path | None:
    """Resolve a command to its absolute executable path.

    Args:
        command: Command list where command[0] is the executable

    Returns:
        Resolved Path to executable, or None if not found
    """
    if not command:
        return None

    cmd = command[0]

    if os.path.isabs(cmd):
        if os.path.isfile(cmd) and os.access(cmd, os.X_OK):
            return Path(cmd).resolve()
        return None

    # Search PATH
    resolved = shutil.which(cmd)
    return Path(resolved).resolve() if resolved else None


def is_path_covered(path: Path, bound_dirs: list[BoundDirectory]) -> bool:
    """Check if a path is already covered by existing binds.

    Args:
        path: Path to check
        bound_dirs: Bound files and directories (including system path shortcuts)

    Returns:
        True if path is covered by an existing bind
    """
    for bd in bound_dirs:
        try:
            path.relative_to(bd.path)
            return True
        except ValueError:
            pass
    return False


def resolve_opt_app_bundle(
    resolved_path: Path,
    *,
    opt_root: Path = Path("/opt"),
    require_root_owned: bool = True,
) -> Path | None:
    """Return the read-only app bundle directory for an executable under ``/opt/``.

    Maps system-packaged ``/opt`` layouts to their narrowest app bundle directory:
    - ``/opt/google/chrome/google-chrome`` -> ``/opt/google/chrome``
    - ``/opt/discord/Discord`` -> ``/opt/discord``
    - ``/opt/antigravity/bin/antigravity`` -> ``/opt/antigravity``

    Safety invariants:
    - Never returns ``/opt`` itself (executables directly in ``/opt/<bin>`` return None).
    - Never touches paths outside ``opt_root`` (preserving ``#119`` for ``$HOME``/``/tmp``).
    - Requires every directory component from ``opt_root`` through the bundle dir to be
      root-owned (when ``require_root_owned=True``) and not world-writable.
    """
    try:
        opt_resolved = opt_root.resolve()
        rel = resolved_path.relative_to(opt_resolved)
    except (ValueError, OSError):
        return None

    # Need at least /opt/<app>/<executable>
    if len(rel.parts) < 2:
        return None

    bundle_dir = resolved_path.parent
    if bundle_dir.name == "bin" and bundle_dir.parent != opt_resolved:
        bundle_dir = bundle_dir.parent

    if bundle_dir == opt_resolved:
        return None

    # Verify every directory from opt_resolved down to bundle_dir is safe & root-owned
    try:
        rel_bundle = bundle_dir.relative_to(opt_resolved)
    except ValueError:
        return None

    cur = opt_resolved
    for part in ("", *rel_bundle.parts):
        if part:
            cur = cur / part
        try:
            st = cur.stat()
        except OSError:
            return None
        if not cur.is_dir():
            return None
        if require_root_owned and st.st_uid != 0:
            return None
        if st.st_mode & 0o002:  # Refuse world-writable directories
            return None

    return bundle_dir


def bind_command_executable(
    config: SandboxConfig,
    *,
    allow_opt_bundle: bool = False,
) -> None:
    """Make the executable available read-only inside the sandbox.

    By default binds only the resolved executable file (never granting its parent
    directory). When ``allow_opt_bundle=True`` (profile ``bind_opt_apps``),
    root-owned system app bundles under ``/opt/`` (e.g. ``/opt/google/chrome``)
    are bound read-only so multi-file desktop apps can load their libraries and
    resources. Commands installed only inside a sandbox cannot be resolved on
    the host and are left unchanged.
    """
    from bui.core.model import BoundDirectory

    resolved_path = resolve_command_executable(config.command)
    if resolved_path is None:
        return

    bind_target = resolved_path
    if allow_opt_bundle:
        bundle_dir = resolve_opt_app_bundle(resolved_path)
        if bundle_dir is not None:
            bind_target = bundle_dir

    if not is_path_covered(bind_target, config.bound_dirs):
        config.bound_dirs.append(
            BoundDirectory(path=bind_target, readonly=True, layer_after_overlays=True)
        )
    config.command[0] = str(resolved_path)


def format_package_install_hint(package: str, *, distro: str | None = None) -> str:
    """Return a distro-appropriate package-manager install command for ``package``."""
    distro_id = (distro or "").strip().lower()
    if not distro_id:
        os_release = Path("/etc/os-release")
        if os_release.exists():
            try:
                for line in os_release.read_text().splitlines():
                    if line.startswith("ID="):
                        distro_id = line.split("=", 1)[1].strip().strip('"').lower()
                        break
            except OSError:
                pass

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
