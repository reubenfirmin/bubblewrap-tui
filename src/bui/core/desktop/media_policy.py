"""WirePlumber 0.5 policy evaluation, rendering, and installation for mediated PipeWire media (#209, #268, #304).

Depends strictly one-way on ``bui.core.desktop.media_discovery`` (never imports
``media_metadata``) and contains zero reverse facade lookups.
"""

from __future__ import annotations

import importlib.resources
import logging
import os
import shutil
import stat
import subprocess
import time
from pathlib import Path

from bui.core.desktop import media_discovery
from bui.core.desktop.media_discovery import (  # noqa: F401 — re-exported for callers
    BUI_MEDIA_METADATA_NAME,
    BUI_MEDIA_POLICY_VERSION,
    BUI_MEDIA_VERSION_KEY,
    MEDIA_CLASSES,
    MIN_WIREPLUMBER_VERSION,
    WIREPLUMBER_CONF_NAME,
    WIREPLUMBER_SCRIPT_REL,
    MediaPermissions,
    MediaPolicyStatus,
    MediaReadError,
    MediaState,
    PipeWireMediaError,
    _validate_media_class,
    check_wireplumber_access_scripts,
    detect_pipewire_socket,
    detect_wireplumber_version,
    find_alsa_paths,
    find_pw_container,
    find_pw_metadata,
    get_wireplumber_policy_paths,
)
from bui.core.fileutils import verify_owned_dir_chain, write_text_atomic_replace

log = logging.getLogger(__name__)


def render_wireplumber_conf() -> str:
    """Render ``50-bui-media.conf`` registering ``bui-media-access.lua`` and static fail-closed fallback (#363)."""
    return """# Managed by bui (PipeWire-only mediated media controls, #209, #309, #363)
# Static fail-closed fallback: if bui-media-access.lua is unloaded or fails to
# activate, bui SecurityContext clients receive Perm.NONE ("-") instead of
# WirePlumber's permissive default_restricted_pm.
access.rules = [
  {
    matches = [
      {
        pipewire.sec.engine = "bui"
      }
    ]
    actions = {
      update-props = {
        access = "bui-restricted"
        default_permissions = "-"
      }
    }
  }
]

wireplumber.components = [
  {
    name = client/bui-media-access.lua, type = script/lua
    provides = script.bui.media-access
    before = [ support.standard-event-source ]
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
  policy = {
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
    """Empirically verify PipeWire, ``pw-container``, WirePlumber >= 0.5.15, and active policy (read-only)."""
    pw_sock = media_discovery.detect_pipewire_socket()
    pw_container = media_discovery.find_pw_container()
    pw_meta = media_discovery.find_pw_metadata()
    wp_ver = media_discovery.detect_wireplumber_version()
    wp_hooks = (
        media_discovery.check_wireplumber_access_scripts()
        if wp_ver is not None
        else False
    )
    conf_path, script_path = media_discovery.get_wireplumber_policy_paths(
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
            state = media_discovery.read_media_state(raise_on_error=True)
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


def _refuse_symlink_target(path: Path) -> None:
    """Refuse symlinked WirePlumber policy files or untrusted/symlinked parent chains (#309, #383)."""
    try:
        verify_owned_dir_chain(path.parent, allow_missing_leaf=True)
    except (PermissionError, OSError) as exc:
        raise PipeWireMediaError(
            f"Refusing to use symlink/untrusted WirePlumber policy parent chain for {path.parent}: {exc}"
        ) from exc
    if os.path.lexists(path):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise PipeWireMediaError(
                f"Refusing to read or overwrite symlink/non-regular WirePlumber policy path: {path}"
            )


def _restore_or_unlink(path: Path, previous_content: str | None) -> str | None:
    """Restore ``path`` to ``previous_content`` (or unlink if newly created).

    Returns ``None`` on success, or an error string describing why rollback failed (#309).
    """
    try:
        if os.path.lexists(path) and stat.S_ISLNK(os.lstat(path).st_mode):
            return f"refused to touch symlink at {path}"
        if previous_content is None:
            path.unlink(missing_ok=True)
        else:
            write_text_atomic_replace(path, previous_content, 0o644, private_dir=False)
        return None
    except OSError as exc:
        return f"{path}: {exc}"


def install_wireplumber_policy(
    *,
    config_home: Path | None = None,
    data_home: Path | None = None,
    restart_service: bool = True,
    verify_timeout: float = 5.0,
) -> tuple[Path, Path, MediaPolicyStatus]:
    """Install or atomically upgrade ``50-bui-media.conf`` + ``bui-media-access.lua`` with rollback (#309)."""
    pre_status = check_media_policy_status(config_home=config_home, data_home=data_home)
    if restart_service and not pre_status.wireplumber_supported:
        raise PipeWireMediaError(pre_status.reason)

    conf_path, script_path = media_discovery.get_wireplumber_policy_paths(
        config_home=config_home,
        data_home=data_home,
    )
    _refuse_symlink_target(conf_path)
    _refuse_symlink_target(script_path)

    prev_conf = conf_path.read_text(encoding="utf-8") if os.path.lexists(conf_path) else None
    prev_script = script_path.read_text(encoding="utf-8") if os.path.lexists(script_path) else None

    def _restore_pair(*, restore_conf: bool = True, restore_script: bool = True) -> list[str]:
        errors: list[str] = []
        if restore_conf:
            err = _restore_or_unlink(conf_path, prev_conf)
            if err is not None:
                errors.append(err)
        if restore_script:
            err = _restore_or_unlink(script_path, prev_script)
            if err is not None:
                errors.append(err)
        return errors

    def _format_rollback_note(rollback_errors: list[str]) -> str:
        if rollback_errors:
            return f"WARNING: rollback failed ({'; '.join(rollback_errors)})"
        return "rolled back WirePlumber policy files"

    wrote_conf = False
    wrote_script = False
    try:
        verify_owned_dir_chain(conf_path.parent, create_mode=0o755)
        write_text_atomic_replace(conf_path, render_wireplumber_conf(), 0o644, private_dir=False)
        wrote_conf = True
        verify_owned_dir_chain(script_path.parent, create_mode=0o755)
        write_text_atomic_replace(script_path, render_wireplumber_lua_script(), 0o644, private_dir=False)
        wrote_script = True
    except BaseException as exc:
        rollback_errors = _restore_pair(restore_conf=wrote_conf, restore_script=wrote_script)
        if isinstance(exc, (OSError, PipeWireMediaError)):
            note = _format_rollback_note(rollback_errors)
            raise PipeWireMediaError(
                f"Failed to write WirePlumber policy files: {exc} ({note})"
            ) from exc
        raise

    if restart_service:
        systemctl = shutil.which("systemctl")
        if not systemctl:
            rollback_errors = _restore_pair()
            note = _format_rollback_note(rollback_errors)
            raise PipeWireMediaError(
                f"systemctl not found; restart WirePlumber manually to activate the bui media policy ({note})."
            )

        def _rollback_and_raise(message: str) -> None:
            rollback_errors = _restore_pair()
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
            note = _format_rollback_note(rollback_errors)
            raise PipeWireMediaError(f"{message} ({note})")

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
        status = check_media_policy_status(config_home=config_home, data_home=data_home)
        while not status.policy_active and time.monotonic() < deadline:
            time.sleep(0.15)
            status = check_media_policy_status(config_home=config_home, data_home=data_home)
        if not status.policy_active:
            _rollback_and_raise(
                f"WirePlumber restarted but bui media policy did not activate: {status.reason}"
            )
        return conf_path, script_path, status

    status = check_media_policy_status(config_home=config_home, data_home=data_home)
    return conf_path, script_path, status
