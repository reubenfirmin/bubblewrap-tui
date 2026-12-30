"""WirePlumber 0.5 policy detection, rendering, and installation for mediated PipeWire media (#209, #268)."""

from __future__ import annotations

import importlib.resources
import logging
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

from bui.core.detection import RuntimeDirError, format_package_install_hint, get_runtime_dir
from bui.core.fileutils import write_file_atomic
from bui.core.paths import get_xdg_config_home, get_xdg_data_home

log = logging.getLogger(__name__)

_T = TypeVar("_T")

MEDIA_CLASSES: tuple[str, ...] = ("speaker", "camera", "mic")
BUI_MEDIA_METADATA_NAME = "bui-media"
BUI_MEDIA_POLICY_VERSION = "2"
BUI_MEDIA_VERSION_KEY = "bui.media.policy.version"
WIREPLUMBER_CONF_NAME = "50-bui-media.conf"
WIREPLUMBER_SCRIPT_REL = Path("client") / "bui-media-access.lua"
MIN_WIREPLUMBER_VERSION: tuple[int, int, int] = (0, 5, 15)
_REQUIRED_WP_SCRIPTS: tuple[str, ...] = (
    "client/select-access.lua",
    "client/apply-access.lua",
)

_WP_VERSION_RE = re.compile(r"libwireplumber\s+(\d+)\.(\d+)(?:\.(\d+))?")


def _facade_attr(name: str, default: _T) -> _T:
    """Resolve optional monkeypatch overrides on the ``pipewire_media`` facade module."""
    facade = sys.modules.get("bui.core.desktop.pipewire_media")
    if facade is not None:
        return getattr(facade, name, default)
    return default


from bui.core.model.errors import BuiError


class PipeWireMediaError(BuiError):
    """Raised when mediated PipeWire media setup or control fails."""


class MediaReadError(PipeWireMediaError):
    """Raised when live ``bui-media`` PipeWire metadata cannot be read (#209)."""


def _validate_media_class(media_class: str) -> str:
    if media_class not in MEDIA_CLASSES:
        raise PipeWireMediaError(
            f"Invalid media class {media_class!r}: expected one of {', '.join(MEDIA_CLASSES)}"
        )
    return media_class


@dataclass
class MediaPermissions:
    """Boolean toggle state for Speaker, Camera, and Microphone."""

    speaker: bool = False
    camera: bool = False
    mic: bool = False

    def get(self, media_class: str) -> bool:
        _validate_media_class(media_class)
        return bool(getattr(self, media_class))

    def set(self, media_class: str, enabled: bool) -> None:
        _validate_media_class(media_class)
        setattr(self, media_class, bool(enabled))

    def any_enabled(self) -> bool:
        return self.speaker or self.camera or self.mic

    def to_dict(self) -> dict[str, bool]:
        return {
            "speaker": self.speaker,
            "camera": self.camera,
            "mic": self.mic,
        }


@dataclass
class MediaState:
    """Live session-wide PipeWire media toggle state (resets to OFF on reboot)."""

    global_perms: MediaPermissions = field(default_factory=MediaPermissions)
    compartments: dict[str, MediaPermissions] = field(default_factory=dict)
    policy_version: str | None = None

    def compartment_perms(self, compartment: str) -> MediaPermissions:
        return self.compartments.get(compartment, MediaPermissions())

    def effective(self, compartment: str) -> MediaPermissions:
        """Effective access requires Global Master ON and Compartment ON."""
        comp = self.compartment_perms(compartment)
        return MediaPermissions(
            speaker=self.global_perms.speaker and comp.speaker,
            camera=self.global_perms.camera and comp.camera,
            mic=self.global_perms.mic and comp.mic,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_version": self.policy_version,
            "global": self.global_perms.to_dict(),
            "compartments": {
                name: perms.to_dict() for name, perms in sorted(self.compartments.items())
            },
        }


@dataclass
class MediaPolicyStatus:
    """Empirical readiness check for mediated PipeWire + WirePlumber enforcement."""

    pipewire_available: bool = False
    pw_container_available: bool = False
    pw_metadata_available: bool = False
    wireplumber_version: tuple[int, ...] | None = None
    wireplumber_hooks_available: bool = True
    policy_files_installed: bool = False
    policy_active: bool = False
    policy_version: str | None = None
    read_error: str | None = None
    state: MediaState | None = field(default=None, repr=False, compare=False)

    @property
    def wireplumber_supported(self) -> bool:
        if self.wireplumber_version is None or not self.wireplumber_hooks_available:
            return False
        padded = self.wireplumber_version + (0,) * max(0, 3 - len(self.wireplumber_version))
        return padded[:3] >= MIN_WIREPLUMBER_VERSION

    @property
    def ready(self) -> bool:
        return (
            self.pipewire_available
            and self.pw_container_available
            and self.pw_metadata_available
            and self.wireplumber_supported
            and self.policy_active
        )

    @property
    def reason(self) -> str:
        if not self.pipewire_available:
            return "PipeWire socket ($XDG_RUNTIME_DIR/pipewire-0) not found (PulseAudio is unsupported)"
        if not self.pw_container_available or not self.pw_metadata_available:
            missing = []
            if not self.pw_container_available:
                missing.append("pw-container")
            if not self.pw_metadata_available:
                missing.append("pw-metadata")
            hint = format_package_install_hint("pipewire-utils")
            return f"Missing PipeWire tool(s): {', '.join(missing)} ({hint})"
        if not self.wireplumber_supported:
            ver_str = (
                ".".join(str(x) for x in self.wireplumber_version)
                if self.wireplumber_version
                else "not found"
            )
            min_str = ".".join(str(x) for x in MIN_WIREPLUMBER_VERSION)
            if self.wireplumber_version is not None and not self.wireplumber_hooks_available:
                return (
                    f"WirePlumber >= {min_str} with client/select-access.lua required "
                    f"(detected {ver_str}, missing client access scripts)"
                )
            return f"WirePlumber >= {min_str} required for mediated media controls (detected: {ver_str})"
        if not self.policy_files_installed:
            return "WirePlumber bui media policy not installed (run `bui media setup`)"
        if self.read_error:
            return f"Failed to read WirePlumber bui-media state: {self.read_error}"
        if not self.policy_active:
            if self.policy_version is not None and self.policy_version != BUI_MEDIA_POLICY_VERSION:
                return (
                    f"Outdated WirePlumber bui media policy active (version {self.policy_version}, "
                    f"requires {BUI_MEDIA_POLICY_VERSION}; run `bui media setup` to upgrade and reload wireplumber)"
                )
            return "WirePlumber bui media policy installed but not loaded (run `bui media setup` to reload wireplumber)"
        return "Active"

    def to_dict(self) -> dict[str, Any]:
        return {
            "ready": self.ready,
            "reason": self.reason,
            "pipewire_available": self.pipewire_available,
            "pw_container_available": self.pw_container_available,
            "pw_metadata_available": self.pw_metadata_available,
            "wireplumber_version": (
                ".".join(str(x) for x in self.wireplumber_version)
                if self.wireplumber_version
                else None
            ),
            "wireplumber_hooks_available": self.wireplumber_hooks_available,
            "policy_files_installed": self.policy_files_installed,
            "policy_active": self.policy_active,
            "policy_version": self.policy_version,
            "read_error": self.read_error,
        }


def find_pw_container() -> str | None:
    """Return path to ``pw-container`` binary, or None if unavailable."""
    return shutil.which("pw-container")


def find_pw_metadata() -> str | None:
    """Return path to ``pw-metadata`` binary, or None if unavailable."""
    return shutil.which("pw-metadata")


def detect_pipewire_socket() -> Path | None:
    """Return host ``$XDG_RUNTIME_DIR/pipewire-0`` if present, else None."""
    try:
        runtime_dir = get_runtime_dir()
    except RuntimeDirError:
        return None
    sock = runtime_dir / "pipewire-0"
    return sock if sock.exists() else None


def find_alsa_paths() -> list[str]:
    """Return existing read-only ALSA configuration directories for pipewire-alsa."""
    return [p for p in ("/etc/alsa", "/usr/share/alsa") if Path(p).exists()]


def detect_wireplumber_version() -> tuple[int, ...] | None:
    """Return parsed WirePlumber version tuple (e.g. ``(0, 5, 19)``), or None."""
    wp_bin = shutil.which("wireplumber")
    if not wp_bin:
        return None
    try:
        res = subprocess.run(
            [wp_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    combined = f"{res.stdout}\n{res.stderr}"
    match = _WP_VERSION_RE.search(combined)
    if not match:
        return None
    parts = [int(match.group(1)), int(match.group(2))]
    if match.group(3) is not None:
        parts.append(int(match.group(3)))
    return tuple(parts)


def check_wireplumber_access_scripts(
    *,
    system_data_dirs: list[Path] | tuple[Path, ...] | None = None,
) -> bool:
    """Verify WirePlumber's built-in ``client/select-access.lua`` and ``apply-access.lua`` exist."""
    if system_data_dirs is not None:
        roots = list(system_data_dirs)
    else:
        raw = os.environ.get("XDG_DATA_DIRS", "/usr/local/share:/usr/share")
        roots = [Path(p) for p in raw.split(os.pathsep) if p.strip()]
        for fallback in (Path("/usr/share"), Path("/usr/local/share")):
            if fallback not in roots:
                roots.append(fallback)

    for rel in _REQUIRED_WP_SCRIPTS:
        if not any((root / "wireplumber" / "scripts" / rel).is_file() for root in roots):
            return False
    return True


def get_wireplumber_policy_paths(
    *,
    config_home: Path | None = None,
    data_home: Path | None = None,
) -> tuple[Path, Path]:
    """Return ``(conf_path, lua_script_path)`` for the user WirePlumber drop-in."""
    cfg_root = config_home if config_home is not None else get_xdg_config_home()
    dat_root = data_home if data_home is not None else get_xdg_data_home()
    conf_path = cfg_root / "wireplumber" / "wireplumber.conf.d" / WIREPLUMBER_CONF_NAME
    script_path = dat_root / "wireplumber" / "scripts" / WIREPLUMBER_SCRIPT_REL
    return conf_path, script_path


def render_wireplumber_conf() -> str:
    """Render ``50-bui-media.conf`` registering ``bui-media-access.lua`` in WirePlumber 0.5."""
    return """# Managed by bui (PipeWire-only mediated media controls, #209)
wireplumber.components = [
  {
    name = client/bui-media-access.lua, type = script/lua
    provides = script.bui.media-access
    requires = [
      script.client.select-access,
      script.client.access-config,
      script.client.access-default,
      script.client.apply-access
    ]
  }
]

wireplumber.profiles = {
  main = {
    script.bui.media-access = required
  }
}
"""


def _load_wireplumber_lua_body() -> str:
    """Load the packaged WirePlumber Lua policy body via ``importlib.resources`` (#268)."""
    return (
        importlib.resources.files("bui.core.desktop.assets")
        .joinpath("bui-media-policy.lua")
        .read_text(encoding="utf-8")
    )


def render_wireplumber_lua_script() -> str:
    """Render WirePlumber 0.5.15+ Lua enforcement script (strict allowlist + linking guard)."""
    preamble = (
        "-- Managed by bui (PipeWire-only mediated media controls, #209)\n"
        "-- Enforces independent Speaker / Camera / Microphone permissions per compartment\n"
        "-- with Global Master kill switches using a strict ALLOWLIST PermissionManager,\n"
        "-- blocks link-factory / .monitor eavesdropping / metadata tampering, and\n"
        "-- immediately severs active links when toggled OFF.\n"
        "\n"
        'cutils = require ("common-utils")\n'
        'lutils = require ("linking-utils")\n'
        'log = Log.open_topic ("s-bui-media")\n'
        "\n"
        f'local POLICY_VERSION = "{BUI_MEDIA_POLICY_VERSION}"\n'
        f'local METADATA_NAME = "{BUI_MEDIA_METADATA_NAME}"\n'
        f'local VERSION_KEY = "{BUI_MEDIA_VERSION_KEY}"\n'
    )
    return preamble + _load_wireplumber_lua_body()


def check_media_policy_status(
    *,
    config_home: Path | None = None,
    data_home: Path | None = None,
) -> MediaPolicyStatus:
    """Empirically verify PipeWire, ``pw-container``, WirePlumber >= 0.5.15, and active policy."""
    from bui.core.desktop.media_metadata import read_media_state

    pw_sock = _facade_attr("detect_pipewire_socket", detect_pipewire_socket)()
    pw_container = _facade_attr("find_pw_container", find_pw_container)()
    pw_meta = _facade_attr("find_pw_metadata", find_pw_metadata)()
    wp_ver = _facade_attr("detect_wireplumber_version", detect_wireplumber_version)()
    wp_hooks = (
        _facade_attr("check_wireplumber_access_scripts", check_wireplumber_access_scripts)()
        if wp_ver is not None
        else False
    )
    conf_path, script_path = _facade_attr(
        "get_wireplumber_policy_paths", get_wireplumber_policy_paths
    )(
        config_home=config_home,
        data_home=data_home,
    )
    files_installed = conf_path.is_file() and script_path.is_file()

    policy_version: str | None = None
    policy_active = False
    read_error: str | None = None
    validated_state: MediaState | None = None
    if pw_sock is not None and pw_meta is not None:
        try:
            state = _facade_attr("read_media_state", read_media_state)(raise_on_error=True)
            policy_version = state.policy_version
            policy_active = policy_version == BUI_MEDIA_POLICY_VERSION
            if policy_active:
                validated_state = state
        except MediaReadError as e:
            read_error = str(e)
            policy_active = False

    return MediaPolicyStatus(
        pipewire_available=pw_sock is not None,
        pw_container_available=pw_container is not None,
        pw_metadata_available=pw_meta is not None,
        wireplumber_version=wp_ver,
        wireplumber_hooks_available=wp_hooks,
        policy_files_installed=files_installed,
        policy_active=policy_active,
        policy_version=policy_version,
        read_error=read_error,
        state=validated_state,
    )


def _restore_or_unlink(path: Path, previous_content: str | None) -> None:
    try:
        if previous_content is None:
            path.unlink(missing_ok=True)
        else:
            write_file_atomic(path, previous_content, 0o644)
    except OSError:
        pass


def install_wireplumber_policy(
    *,
    config_home: Path | None = None,
    data_home: Path | None = None,
    restart_service: bool = True,
    verify_timeout: float = 5.0,
) -> tuple[Path, Path, MediaPolicyStatus]:
    """Install ``50-bui-media.conf`` + ``bui-media-access.lua`` and reload WirePlumber with rollback."""
    check_status = _facade_attr("check_media_policy_status", check_media_policy_status)
    pre_status = check_status(config_home=config_home, data_home=data_home)
    if restart_service and not pre_status.wireplumber_supported:
        raise PipeWireMediaError(pre_status.reason)

    conf_path, script_path = _facade_attr(
        "get_wireplumber_policy_paths", get_wireplumber_policy_paths
    )(
        config_home=config_home,
        data_home=data_home,
    )
    prev_conf = conf_path.read_text(encoding="utf-8") if conf_path.is_file() else None
    prev_script = script_path.read_text(encoding="utf-8") if script_path.is_file() else None

    conf_path.parent.mkdir(parents=True, exist_ok=True)
    script_path.parent.mkdir(parents=True, exist_ok=True)
    write_file_atomic(conf_path, render_wireplumber_conf(), 0o644)
    write_file_atomic(script_path, render_wireplumber_lua_script(), 0o644)

    if restart_service:
        systemctl = shutil.which("systemctl")
        if not systemctl:
            _restore_or_unlink(conf_path, prev_conf)
            _restore_or_unlink(script_path, prev_script)
            raise PipeWireMediaError(
                "systemctl not found; restart WirePlumber manually to activate the bui media policy."
            )

        def _rollback_and_raise(message: str) -> None:
            _restore_or_unlink(conf_path, prev_conf)
            _restore_or_unlink(script_path, prev_script)
            try:
                subprocess.run(
                    [systemctl, "--user", "restart", "wireplumber.service"],
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                pass
            raise PipeWireMediaError(f"{message} (rolled back WirePlumber policy files)")

        try:
            res = subprocess.run(
                [systemctl, "--user", "restart", "wireplumber.service"],
                capture_output=True,
                text=True,
                timeout=10.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as e:
            _rollback_and_raise(f"Failed to restart wireplumber.service: {e}")
        if res.returncode != 0:
            detail = (res.stderr or res.stdout).strip()
            _rollback_and_raise(
                f"Failed to restart wireplumber.service (exit {res.returncode})"
                + (f": {detail}" if detail else "")
            )

        deadline = time.monotonic() + max(0.5, verify_timeout)
        status = check_status(config_home=config_home, data_home=data_home)
        while not status.policy_active and time.monotonic() < deadline:
            time.sleep(0.15)
            status = check_status(config_home=config_home, data_home=data_home)
        if not status.policy_active:
            _rollback_and_raise(
                f"WirePlumber restarted but bui media policy did not activate: {status.reason}"
            )
        return conf_path, script_path, status

    status = check_status(config_home=config_home, data_home=data_home)
    return conf_path, script_path, status
