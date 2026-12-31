"""Read-only PipeWire / WirePlumber host discovery, models, and live metadata reader (#209, #268, #304).

Strictly read-only: performs host socket/binary/version probes and parses
``pw-metadata -n bui-media 0`` output without ever writing policy files or
mutating PipeWire metadata.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bui.core.detection import RuntimeDirError, format_package_install_hint, get_runtime_dir
from bui.core.model.errors import BuiError
from bui.core.paths import get_xdg_config_home, get_xdg_data_home

MEDIA_CLASSES: tuple[str, ...] = ("speaker", "camera", "mic")
BUI_MEDIA_METADATA_NAME = "bui-media"
BUI_MEDIA_POLICY_VERSION = "3"
BUI_MEDIA_VERSION_KEY = "bui.media.policy.version"
WIREPLUMBER_CONF_NAME = "50-bui-media.conf"
WIREPLUMBER_SCRIPT_REL = Path("client") / "bui-media-access.lua"
MIN_WIREPLUMBER_VERSION: tuple[int, int, int] = (0, 5, 15)
_REQUIRED_WP_SCRIPTS: tuple[str, ...] = (
    "client/select-access.lua",
    "client/apply-access.lua",
)

_WP_VERSION_RE = re.compile(r"libwireplumber\s+(\d+)\.(\d+)(?:\.(\d+))?")
_META_LINE_RE = re.compile(r"key:'([^']+)'\s+value:'([^']*)'")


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


def parse_media_metadata_output(output: str) -> MediaState:
    """Parse ``pw-metadata -n bui-media 0`` output into a ``MediaState``."""
    state = MediaState()
    for match in _META_LINE_RE.finditer(output):
        key, value = match.group(1), match.group(2)
        if key == BUI_MEDIA_VERSION_KEY:
            state.policy_version = value
            continue
        enabled = value in ("1", "true")
        if key.startswith("global:"):
            mclass = key[len("global:") :]
            if mclass in MEDIA_CLASSES:
                state.global_perms.set(mclass, enabled)
        elif key.startswith("comp:"):
            rest = key[len("comp:") :]
            if ":" in rest:
                comp_name, mclass = rest.rsplit(":", 1)
                if mclass in MEDIA_CLASSES and comp_name:
                    perms = state.compartments.setdefault(comp_name, MediaPermissions())
                    perms.set(mclass, enabled)
    return state


def read_media_state(*, timeout: float = 2.0, raise_on_error: bool = False) -> MediaState:
    """Query live ``bui-media`` PipeWire metadata (strictly read-only).

    When ``raise_on_error=True``, raises :class:`MediaReadError` instead of
    returning a fake empty all-OFF ``MediaState`` (#209).
    """
    pw_meta = find_pw_metadata()
    if not pw_meta:
        if raise_on_error:
            raise MediaReadError("pw-metadata not found")
        return MediaState()
    try:
        res = subprocess.run(
            [pw_meta, "-n", BUI_MEDIA_METADATA_NAME, "0"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        if raise_on_error:
            raise MediaReadError(f"Failed to query pw-metadata: {e}") from e
        return MediaState()
    if res.returncode != 0:
        if raise_on_error:
            detail = (res.stderr or res.stdout).strip()
            raise MediaReadError(
                f"pw-metadata exited {res.returncode}" + (f": {detail}" if detail else "")
            )
        return MediaState()
    return parse_media_metadata_output(res.stdout)


def validate_media_state_for_status(status: MediaPolicyStatus, state: MediaState) -> MediaState:
    """Reject empty or version-mismatched metadata snapshots instead of showing fake Off (#234)."""
    if state.policy_version is None:
        raise MediaReadError("bui-media metadata missing policy version")
    if state.policy_version != BUI_MEDIA_POLICY_VERSION:
        raise MediaReadError(
            f"bui-media policy version mismatch (got {state.policy_version!r}, expected {BUI_MEDIA_POLICY_VERSION!r})"
        )
    if status.policy_version is not None and state.policy_version != status.policy_version:
        raise MediaReadError(
            f"bui-media policy version changed during read ({status.policy_version!r} -> {state.policy_version!r})"
        )
    return state
