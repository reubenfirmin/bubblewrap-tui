"""Headless sandbox launcher entrypoint (`bui-launch`).

This module imports ONLY from ``bui.core`` (never ``textual``, ``bui.tui``,
or ``bui.manager``) so that ``.desktop`` entries and CLI shims start quickly
with zero TUI dependency overhead.
"""

from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass
import hashlib
import os
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Sequence

from bui.core.command_execution import execute_sandbox
from bui.core.commandoutput import print_error_box, print_notice_box
from bui.core.compartments import (
    CompartmentError,
    apply_compartment_to_config,
    list_compartment_secret_keys,
    load_compartment,
    prepare_launch_secrets_payload,
)
from bui.core.default_profiles import ensure_profiles_initialized
from bui.core.executable_bind import bind_command_executable
from bui.core.fileutils import sanitize_terminal_text
from bui.core.git_protect import GitProtectionError, apply_git_protection
from bui.core.host_path import apply_host_path_binds
from bui.core.model import BoundDirectory, BuiError
from bui.core.net import check_pasta, get_install_instructions
from bui.core.net.filtering import FilteringRequirementError
from bui.core.primitives.path_policy import (
    AUTO_CWD_BLOCKED_EXACT_SYSTEM_DIRS as _UNSAFE_EXACT_SYSTEM_DIRS,
    AUTO_CWD_BLOCKED_HOME_EXACT as _UNSAFE_HOME_EXACT_PATHS,
    SENSITIVE_HOME_SUBDIRS as _SENSITIVE_HOME_SUBDIRS,
    SENSITIVE_SYSTEM_SUBTREES as _UNSAFE_SYSTEM_SUBTREES,
    canonical_posix_path,
    is_within_path as _is_same_or_descendant,
)
from bui.core.profiles import (
    BUI_PROFILES_DIR,
    LegacyPolicyMigrationError,
    Profile,
    ProfileError,
    ProfileNotFoundError,
    ProfileValidationError,
    resolve_policy,
    validate_config,
)

if TYPE_CHECKING:
    from bui.core.model import SandboxConfig
    from bui.core.virtual_files import VirtualFileManager


class LaunchError(BuiError):
    """Raised when sandbox launch configuration or setup fails (#273)."""


@dataclass(frozen=True)
class EffectivePermissionsPreview:
    """Resolved pre-launch / pre-restart effective permissions summary (#324).

    Never contains secret values—only managed key names and resolved sandbox access.
    """

    compartment: str | None
    policy: str
    home_mode: str
    writable_paths: tuple[str, ...]
    network_mode: str
    desktop_grants: tuple[str, ...]
    media_grants: tuple[str, ...]
    selected_secret_keys: tuple[str, ...]
    secret_selection_note: str
    unavailable_restart_settings: tuple[str, ...] = ()
    readonly_paths: tuple[str, ...] = ()
    device_paths: tuple[str, ...] = ()
    overlay_sources: tuple[str, ...] = ()

    def format_lines(self, *, compact: bool = False) -> list[str]:
        """Render terminal-sanitized human-readable lines for UI modals or CLI headers."""
        writable_str = (
            ", ".join(sanitize_terminal_text(p) for p in self.writable_paths)
            if self.writable_paths
            else "none"
        )
        desktop_str = ", ".join(self.desktop_grants) if self.desktop_grants else "none"
        media_str = ", ".join(self.media_grants) if self.media_grants else "none"
        if self.selected_secret_keys:
            keys_part = ", ".join(sanitize_terminal_text(k) for k in self.selected_secret_keys)
            secrets_str = f"{keys_part} ({sanitize_terminal_text(self.secret_selection_note)})"
        else:
            secrets_str = sanitize_terminal_text(self.secret_selection_note or "none")

        if compact:
            lines = [
                f"Access: {sanitize_terminal_text(self.home_mode)} · Net: {sanitize_terminal_text(self.network_mode)} · Desktop: {desktop_str} · Media: {media_str}",
                f"Writable host paths: {writable_str}",
                f"Managed secrets: {secrets_str}",
            ]
        else:
            lines = [
                f"Home:                {sanitize_terminal_text(self.home_mode)}",
                f"Writable host paths: {writable_str}",
                f"Network:             {sanitize_terminal_text(self.network_mode)}",
                f"Desktop grants:      {desktop_str}",
                f"Media grants:        {media_str}",
                f"Managed secrets:     {secrets_str}",
            ]
        if self.readonly_paths:
            ro_str = ", ".join(sanitize_terminal_text(p) for p in self.readonly_paths)
            lines.append(
                f"Read-only host paths: {ro_str}"
                if compact
                else f"Read-only paths:     {ro_str}"
            )
        if self.device_paths:
            dev_str = ", ".join(sanitize_terminal_text(p) for p in self.device_paths)
            lines.append(
                f"Device binds (--dev-bind): {dev_str}"
                if compact
                else f"Device binds:        {dev_str}"
            )
        if self.overlay_sources:
            ov_str = ", ".join(sanitize_terminal_text(p) for p in self.overlay_sources)
            lines.append(
                f"Overlay sources (CoW): {ov_str}"
                if compact
                else f"Overlay sources:     {ov_str}"
            )
        if self.unavailable_restart_settings:
            unavail = ", ".join(
                sanitize_terminal_text(s) for s in self.unavailable_restart_settings
            )
            lines.append(f"Unavailable on restart: {unavail}")
        return lines

    def format_text(self, *, compact: bool = False) -> str:
        return "\n".join(self.format_lines(compact=compact))


def summarize_effective_permissions(
    config: "SandboxConfig",
    *,
    compartment: str | None = None,
    policy_name: str = "",
    selected_secret_keys: Sequence[str] = (),
    secret_selection_note: str = "",
    unavailable_restart_settings: Sequence[str] = (),
    live_media_grants: Sequence[str] | None = None,
) -> EffectivePermissionsPreview:
    """Summarize the effective sandbox permissions from a resolved :class:`SandboxConfig` (#324)."""
    # 1. Home storage mode
    home_dest = config.environment.custom_env_vars.get("HOME", "/home/sandbox")
    home_mode = "ephemeral (tmpfs)"
    for ov in config.overlays:
        if ov.dest in (home_dest, "/home/sandbox"):
            if ov.mode == "tmpfs":
                home_mode = "disposable (tmpfs)"
            elif ov.mode == "persistent":
                home_mode = f"persistent ({ov.write_dir})" if ov.write_dir else "persistent"
            else:
                home_mode = ov.mode
            break

    # 2. Writable host paths, non-system RO binds, --dev-bind device nodes, and CoW overlay sources (#324, #346)
    from bui.core.primitives.path_policy import STANDARD_SYSTEM_ROOTS

    writable: list[str] = []
    seen_writable: set[str] = set()
    readonly_paths: list[str] = []
    seen_readonly: set[str] = set()
    device_paths: list[str] = []
    seen_device: set[str] = set()
    overlay_sources: list[str] = []
    seen_overlay_sources: set[str] = set()

    def _fmt_bind(bd: BoundDirectory) -> str:
        if bd.dest is not None and bd.dest != bd.path:
            return f"{bd.path} -> {bd.dest}"
        return str(bd.path)

    for bd in config.bound_dirs:
        if bd.empty_tmpfs or getattr(bd, "internal_system", False):
            continue
        if bd.device:
            d_str = _fmt_bind(bd)
            if d_str not in seen_device:
                seen_device.add(d_str)
                device_paths.append(d_str)
            continue
        if bd.readonly:
            canon_src = canonical_posix_path(bd.path, abspath=True)
            if any(_is_same_or_descendant(canon_src, root) for root in STANDARD_SYSTEM_ROOTS):
                continue
            r_str = _fmt_bind(bd)
            if r_str not in seen_readonly:
                seen_readonly.add(r_str)
                readonly_paths.append(r_str)
            continue
        p_str = _fmt_bind(bd)
        if p_str not in seen_writable:
            seen_writable.add(p_str)
            writable.append(p_str)
    for ov in config.overlays:
        if (
            ov.mode == "persistent"
            and ov.write_dir
            and not getattr(ov, "internal_compartment_storage", False)
        ):
            w_str = str(ov.write_dir)
            if w_str not in seen_writable:
                seen_writable.add(w_str)
                writable.append(w_str)
        if ov.mode in ("overlay", "persistent") and ov.source:
            s_str = f"{ov.source} -> {ov.dest}" if ov.dest and ov.dest != ov.source else str(ov.source)
            if s_str not in seen_overlay_sources:
                seen_overlay_sources.add(s_str)
                overlay_sources.append(s_str)

    # 3. Network mode
    if not config.network.share_net:
        net_mode = "offline"
    else:
        nf = config.network_filter
        if nf.is_audit_mode():
            net_mode = "audit"
        elif nf.is_filter_mode() and nf.requires_pasta():
            hm = config.network.hostname_mode or "off"
            im = config.network.ip_mode or "off"
            net_mode = f"filter (DNS={hm}, IP={im})"
        else:
            net_mode = "full"

    # 4. Desktop grants
    desktop: list[str] = []
    if config.desktop.allow_display:
        if config.desktop.prefer_wayland and config.desktop.require_wayland_security_context:
            desktop.append("wayland-sec")
        elif config.desktop.prefer_wayland:
            desktop.append("wayland")
        else:
            desktop.append("display")
        if config.desktop.allow_x11:
            desktop.append("x11")
    if config.desktop.allow_dbus:
        desktop.append("dbus-raw" if config.desktop.dbus_raw else "dbus-proxy")
    if config.desktop.allow_gpu:
        desktop.append("gpu")
    if config.desktop.bind_fonts:
        desktop.append("fonts")

    # 5. Media grants (policy intent + optional live PipeWire state, #364)
    media: list[str] = []
    if config.desktop.allow_pipewire_raw:
        media.append("pipewire-raw")
    else:
        policy_media: list[str] = []
        if config.desktop.allow_speaker:
            policy_media.append("speaker")
        if config.desktop.allow_camera:
            policy_media.append("camera")
        if config.desktop.allow_mic:
            policy_media.append("mic")
        if live_media_grants is not None:
            policy_desc = ", ".join(policy_media) if policy_media else "muted"
            media.append(f"policy: {policy_desc}")
            media.extend(live_media_grants)
        else:
            media.extend(policy_media)
            if not media and (config.desktop.allow_audio or config.desktop.allow_display):
                media.append("pipewire-sec (muted)")

    keys_tuple = tuple(str(k) for k in selected_secret_keys if str(k))
    note = secret_selection_note
    if not note:
        note = f"{len(keys_tuple)} key(s)" if keys_tuple else "none"

    return EffectivePermissionsPreview(
        compartment=compartment,
        policy=policy_name,
        home_mode=home_mode,
        writable_paths=tuple(writable),
        network_mode=net_mode,
        desktop_grants=tuple(desktop) if desktop else ("none",),
        media_grants=tuple(media) if media else ("none",),
        selected_secret_keys=keys_tuple,
        secret_selection_note=note,
        unavailable_restart_settings=tuple(unavailable_restart_settings),
        readonly_paths=tuple(readonly_paths),
        device_paths=tuple(device_paths),
        overlay_sources=tuple(overlay_sources),
    )


def _apply_launch_overrides(
    config: "SandboxConfig",
    *,
    bind_paths: list[Path] | None = None,
    bind_rw_paths: list[Path] | None = None,
    bind_cwd: bool | None = None,
    bind_env: list[str] | None = None,
    quiet: bool = False,
    detach: bool = False,
    cwd: Path | None = None,
) -> bool:
    """Apply per-launch CLI/modal mount, CWD, and env overrides onto ``config``.

    Shared by both ``run_compartment_command()`` and ``preview_compartment_permissions()``
    so the pre-launch preview matches the exact mounts reaching execution (#324).
    Returns ``should_bind_cwd``.
    """
    for path in bind_paths or []:
        config.bound_dirs.append(BoundDirectory(path=path, readonly=True))

    for path in bind_rw_paths or []:
        config.bound_dirs.append(BoundDirectory(path=path, readonly=False))

    should_bind_cwd = False
    eff_cwd = cwd if cwd is not None else Path(os.getcwd())
    if bind_cwd is True:
        should_bind_cwd = True
    elif bind_cwd is None:
        if config.process.bind_cwd is not False:
            if _is_unsafe_auto_cwd(eff_cwd):
                if not quiet and not detach:
                    _print_skipped_cwd_banner(eff_cwd)
            else:
                should_bind_cwd = True

    if should_bind_cwd:
        cwd_lex = _normalize_lexical(eff_cwd)
        cwd_res = _resolve_best_effort(eff_cwd)

        def _matches_cwd_rw(bd: BoundDirectory) -> bool:
            if bd.readonly or bd.empty_tmpfs or bd.device:
                return False
            dst_lex = _normalize_lexical(bd.dest if bd.dest is not None else bd.path)
            dst_variants = _path_variants(bd.path, resolve=True) if bd.dest is None else {dst_lex}
            return cwd_lex in dst_variants or cwd_res in dst_variants

        if bind_cwd is None:
            # Auto-CWD must never defeat an explicit RO (or overlapping) bind (#186).
            already_bound = _auto_cwd_suppressed_by_existing(eff_cwd, config.bound_dirs)
        else:
            already_bound = any(_matches_cwd_rw(bd) for bd in config.bound_dirs)
        if not already_bound:
            config.bound_dirs.append(BoundDirectory(path=eff_cwd, readonly=False))
        if not config.process.chdir and _cwd_dest_covered(eff_cwd, config.bound_dirs):
            config.process.chdir = str(eff_cwd)

    for env_spec in bind_env or []:
        if "=" in env_spec:
            var, value = env_spec.split("=", 1)
            config.environment.custom_env_vars[var] = value

    return should_bind_cwd


def _resolve_base_policy_secret_delivery(
    policy_name: str,
    *,
    profiles_dir: Path | None = None,
    initialize: bool = False,
) -> str:
    """Resolve a compartment's saved base policy ``secrets_delivery`` mode (fail-closed to ``"explicit"``, #325)."""
    target_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR
    try:
        resolved = resolve_policy(
            policy_name,
            command=["/bin/true"],
            profiles_dir=target_dir,
            initialize=initialize,
            validate=False,
        )
        mode = getattr(resolved.config.environment, "secrets_delivery", "all")
        return "explicit" if mode == "explicit" else "all"
    except Exception:
        # Fail closed when the saved base policy cannot be resolved so a one-time
        # override never silently widens an unreadable or removed explicit policy.
        return "explicit"


def _resolve_effective_secret_delivery(
    compartment: Any,
    config: "SandboxConfig",
    *,
    profile_override: str | None = None,
    profiles_dir: Path | None = None,
    initialize_base: bool = False,
) -> tuple[str, str | None]:
    """Return ``(effective_delivery_mode, override_clamp_reason)`` for a compartment launch (#325).

    Enforces the credential-expansion check across per-launch ``--policy`` overrides
    (interactive and non-interactive): a one-time override never silently widens an
    explicit-secret compartment (disposable, ``untrusted``, or user-customized/upgraded
    explicit base policy) to automatic ``"all"`` secret delivery without ``--secret KEY``.
    """
    override_mode = getattr(config.environment, "secrets_delivery", "all")
    if override_mode == "explicit":
        return "explicit", None
    if not profile_override:
        return override_mode, None
    if compartment.disposable:
        return "explicit", None

    base_mode = _resolve_base_policy_secret_delivery(
        compartment.policy,
        profiles_dir=profiles_dir,
        initialize=initialize_base,
    )
    if base_mode == "explicit":
        reason = (
            f"per-launch --policy '{profile_override}' does not widen explicit "
            f"secret delivery from base policy '{compartment.policy}'"
        )
        return "explicit", reason
    return override_mode, None


def _resolve_secret_selection_for_preview(
    compartment_name: str,
    *,
    delivery_mode: str,
    disposable: bool,
    no_secrets: bool,
    secret_names: Sequence[str] | None,
    base_dir: Path | None = None,
    override_clamp_reason: str | None = None,
) -> tuple[tuple[str, ...], str]:
    """Compute effective managed secret key names (NEVER values, locks, or keyring unlock, #324, #341)."""
    stored_keys = list_compartment_secret_keys(
        compartment_name,
        base_dir=base_dir,
        read_only=True,
    )
    stored_set = set(stored_keys)

    if no_secrets:
        return (), "none (--no-secrets)"
    if secret_names:
        requested = list(dict.fromkeys(k.strip() for k in secret_names if k and k.strip()))
        missing = [k for k in requested if k not in stored_set]
        if missing:
            return (
                tuple(k for k in requested if k in stored_set),
                f"explicit (--secret; missing: {', '.join(missing)})",
            )
        return tuple(requested), "explicit (--secret)"
    if delivery_mode == "explicit":
        if stored_keys:
            if override_clamp_reason:
                why = override_clamp_reason
            else:
                why = "disposable explicit default" if disposable else "explicit policy"
            return (), f"none ({why}; {len(stored_keys)} stored withheld)"
        if override_clamp_reason:
            return (), f"none ({override_clamp_reason})"
        return (), "none (explicit delivery)"
    if stored_keys:
        return tuple(stored_keys), "all stored keys"
    return (), "none (no stored secrets)"


def _resolve_live_media_preview(
    config: "SandboxConfig",
    media_id: str,
) -> list[str] | None:
    """Query live global + compartment PipeWire grants for pre-launch preview (#364)."""
    if config.desktop.allow_pipewire_raw:
        return None
    if not (config.desktop.wants_mediated_media or config.desktop.allow_display):
        return None

    from bui.core.desktop.media_discovery import (
        BUI_MEDIA_POLICY_VERSION,
        MediaReadError,
        PipeWireMediaError,
        read_media_state,
    )

    try:
        state = read_media_state(raise_on_error=True)
    except (MediaReadError, PipeWireMediaError, OSError):
        return ["live: unknown"]

    if state.policy_version != BUI_MEDIA_POLICY_VERSION:
        return ["live: unknown"]

    comp_live = state.compartment_perms(media_id)
    global_live = state.global_perms
    effective_live = state.effective(media_id)

    active: list[str] = []
    gated: list[str] = []
    for cls in ("speaker", "camera", "mic"):
        if effective_live.get(cls):
            active.append(cls)
        elif comp_live.get(cls) and not global_live.get(cls):
            gated.append(cls)

    notes: list[str] = []
    if active:
        notes.append(f"live active: {', '.join(active)}")
    else:
        notes.append("live active: muted")
    if gated:
        notes.append(f"compartment granted (global off): {', '.join(gated)}")
    return notes


def preview_compartment_permissions(
    compartment_name: str,
    command: list[str] | None = None,
    *,
    base_dir: Path | None = None,
    profiles_dir: Path | None = None,
    profile_override: str | None = None,
    bind_paths: list[Path] | None = None,
    bind_rw_paths: list[Path] | None = None,
    bind_cwd: bool | None = None,
    bind_env: list[str] | None = None,
    no_secrets: bool = False,
    secret_names: Sequence[str] | None = None,
    cwd: Path | None = None,
    unavailable_restart_settings: Sequence[str] = (),
) -> EffectivePermissionsPreview:
    """Resolve and preview effective permissions for a compartment launch or restart (#324, #341).

    Pure read-only, lock-free inspection: never acquires ``flock``, creates host
    directories, mutates state, unlocks the keyring, or reads secret values.
    """
    from bui.core.compartments.storage import _load_compartment_unlocked

    compartment, _ = _load_compartment_unlocked(
        compartment_name,
        base_dir=base_dir,
        migrate_media_id=False,
    )
    policy = profile_override or compartment.policy
    resolved = resolve_policy(
        policy,
        command=list(command) if command else ["/bin/true"],
        profiles_dir=profiles_dir,
        initialize=False,
        validate=False,
    )
    config = resolved.config
    apply_compartment_to_config(config, compartment, base_dir=base_dir, create_dirs=False)
    _apply_launch_overrides(
        config,
        bind_paths=bind_paths,
        bind_rw_paths=bind_rw_paths,
        bind_cwd=bind_cwd,
        bind_env=bind_env,
        quiet=True,
        detach=True,
        cwd=cwd,
    )
    delivery_mode, override_clamp_reason = _resolve_effective_secret_delivery(
        compartment,
        config,
        profile_override=profile_override,
        profiles_dir=profiles_dir,
        initialize_base=False,
    )
    config.environment.secrets_delivery = delivery_mode
    selected_keys, note = _resolve_secret_selection_for_preview(
        compartment.name,
        delivery_mode=delivery_mode,
        disposable=compartment.disposable,
        no_secrets=no_secrets,
        secret_names=secret_names,
        base_dir=base_dir,
        override_clamp_reason=override_clamp_reason,
    )
    live_media_grants = _resolve_live_media_preview(config, compartment.media_id)
    return summarize_effective_permissions(
        config,
        compartment=compartment.name,
        policy_name=policy,
        selected_secret_keys=selected_keys,
        secret_selection_note=note,
        unavailable_restart_settings=unavailable_restart_settings,
        live_media_grants=live_media_grants,
    )


class PastaRequirementError(FilteringRequirementError):
    """Raised when a policy requires pasta networking but pasta is unavailable (#273)."""


@dataclass(frozen=True)
class LaunchOverrides:
    """Shared CLI launch overrides and process options for ephemeral & editor launches (#293)."""

    bind_cwd: bool | None = None
    bind_paths: tuple[Path, ...] = ()
    bind_rw_paths: tuple[Path, ...] = ()
    bind_env: tuple[str, ...] = ()
    detach: bool = False
    use_pty: bool = True
    sanitize_output: bool = False
    quiet: bool = False
    compact_header: bool | None = None


def apply_ephemeral_launch_overrides(
    config: SandboxConfig,
    overrides: LaunchOverrides,
    *,
    cwd: Path | None = None,
) -> None:
    """Apply accepted CLI bind/env/CWD overrides to an ephemeral ``SandboxConfig`` (#293)."""

    def _has_exact_bind(path: Path, *, readonly: bool) -> bool:
        target = _resolve_best_effort(path)
        return any(
            bd.dest is None
            and not bd.empty_tmpfs
            and bd.readonly == readonly
            and _resolve_best_effort(bd.path) == target
            for bd in config.bound_dirs
        )

    for path in overrides.bind_paths:
        if not _has_exact_bind(path, readonly=True):
            config.bound_dirs.append(BoundDirectory(path=path, readonly=True))

    for path in overrides.bind_rw_paths:
        if not _has_exact_bind(path, readonly=False):
            config.bound_dirs.append(BoundDirectory(path=path, readonly=False))

    if overrides.bind_cwd is True:
        eff_cwd = cwd if cwd is not None else Path(os.getcwd())
        if not _has_exact_bind(eff_cwd, readonly=False):
            config.bound_dirs.append(BoundDirectory(path=eff_cwd, readonly=False))
        config.process.bind_cwd = True
    elif overrides.bind_cwd is False:
        config.process.bind_cwd = False

    for env_spec in overrides.bind_env:
        if "=" in env_spec:
            var, value = env_spec.split("=", 1)
            config.environment.custom_env_vars[var] = value
            config.environment.unset_env_vars.discard(var)


def load_profile(profile_name: str, command: list[str]) -> SandboxConfig:
    """Load a profile from the profiles directory or explicit path.

    On a fresh install (when ``BUI_PROFILES_DIR`` does not exist yet), starter
    profiles are seeded once before resolving bare profile names.

    Raises typed :class:`ProfileError` subclasses (or :class:`ProfileError`
    wrapping unexpected ``OSError``) instead of calling ``sys.exit()`` (#273).
    """
    try:
        resolved = resolve_policy(
            profile_name,
            command=command,
            profiles_dir=BUI_PROFILES_DIR,
            initialize=True,
            repair_permissions=True,
            validate=True,
        )
    except OSError as e:
        raise ProfileError(f"Error loading policy: {e}") from e

    if resolved.repaired_notices:
        print_notice_box("Policy permissions repaired", *resolved.repaired_notices)
    if resolved.repair_errors:
        print_notice_box("Policy permission repair failed", *resolved.repair_errors)
    if resolved.warnings:
        print_notice_box("Policy warning", *resolved.warnings)
    return resolved.config


def setup_virtual_files(config: SandboxConfig) -> VirtualFileManager:
    """Set up virtual files for the sandbox (failing closed via ``SeccompError``)."""
    from bui.core.virtual_files import create_virtual_files

    return create_virtual_files(config)


def _convert_unbacked_overlays_ephemeral(config: SandboxConfig) -> None:
    """Convert unbacked persistent overlays to in-memory mounts for ad-hoc profile runs.

    Starter profiles mark ``/home/sandbox`` as ``persistent`` with an empty
    ``write_dir`` so compartments can bind ``<compartment>/home`` there. For
    ephemeral ``bui --profile <name> -- <cmd>`` launches (without a compartment),
    converting unbacked entries to ``tmpfs`` (empty source) or ``overlay``
    (in-memory upper layer) avoids creating disk state or orphaned directories.
    """
    for overlay in config.overlays:
        if overlay.mode == "persistent" and not overlay.write_dir:
            overlay.mode = "tmpfs" if not overlay.source else "overlay"
            overlay.work_dir = ""


def validate_network_filter(config: SandboxConfig) -> bool:
    """Validate network filtering requirements without printing or exiting (#273)."""
    if not config.network.share_net:
        return True
    nf = config.network_filter
    if not nf.requires_pasta():
        return True

    return bool(check_pasta())


def _require_network_filter(config: SandboxConfig) -> None:
    """Raise :class:`PastaRequirementError` if ``config`` requires missing ``pasta``."""
    if not validate_network_filter(config):
        raise PastaRequirementError(
            f"Network filtering requires pasta. Install with: {get_install_instructions()}"
        )


def _build_bwrap_command(config: SandboxConfig, file_map: dict[str, str] | None) -> list[str]:
    """Build bwrap command from config."""
    return config.build_command(file_map)


def _bind_command_if_host_binary(config: SandboxConfig) -> None:
    """Bind host-installed executables read-only while leaving sandbox-local ones intact.

    Commands explicitly targeting the sandbox's own home directory (e.g.,
    ``/home/sandbox/.local/bin/claude``) are never resolved against the host.
    """
    if not config.command:
        return
    sandbox_home = config.environment.custom_env_vars.get("HOME", "/home/sandbox").rstrip("/")
    cmd0 = config.command[0]
    if sandbox_home and (cmd0 == sandbox_home or cmd0.startswith(f"{sandbox_home}/")):
        return
    allow_opt_bundle = bool(config.process.bind_opt_apps)
    bind_command_executable(config, allow_opt_bundle=allow_opt_bundle)


def _apply_git_protection(config: SandboxConfig) -> None:
    """Apply ``.git`` read-only protection, propagating ``GitProtectionError`` (#273)."""
    if not config.process.protect_git:
        return
    apply_git_protection(config)


def prepare_ephemeral_config(
    config: SandboxConfig,
    *,
    bind_host_command: bool = True,
) -> list[Path]:
    """Run shared security & runtime preparation for ephemeral/interactive launches.

    Applies ``validate_config()``, ``.git`` read-only protection, host ``$PATH``
    binds, host command binary binding (when ``bind_host_command=True``), and
    unbacked-overlay conversion so interactive and ephemeral launches enforce
    consistent invariants (#315 / L-05).
    """
    warnings = validate_config(config)
    for warning in warnings:
        print(f"Warning: {warning}", file=sys.stderr)

    _apply_git_protection(config)

    if config.process.bind_host_path:
        apply_host_path_binds(config)

    if bind_host_command:
        _bind_command_if_host_binary(config)

    _convert_unbacked_overlays_ephemeral(config)
    return [
        Path(ov.write_dir) for ov in config.overlays if ov.mode == "persistent" and ov.write_dir
    ]


def execute_ephemeral_config(
    config: SandboxConfig,
    *,
    detach: bool = False,
    use_pty: bool = True,
    quiet: bool = False,
    compact_header: bool | None = None,
    sanitize_output: bool = False,
    bind_host_command: bool = False,
    execute_fn: Callable | None = None,
    validate_net_fn: Callable[[SandboxConfig], bool] | None = None,
    setup_vfiles_fn: Callable[[SandboxConfig], VirtualFileManager] | None = None,
    build_cmd_fn: Callable | None = None,
    pass_positional_args: bool = False,
) -> int:
    """Prepare and execute an ephemeral ``SandboxConfig``, returning its exit code (#273, #293).

    Shared by both ``run_profile_command()`` and the interactive ``BubblewrapTUI``
    launch path so process options (``detach``, ``use_pty``, ``quiet``,
    ``compact_header``) and virtual-file cleanup behave identically.
    """
    overlay_dirs = prepare_ephemeral_config(config, bind_host_command=bind_host_command)

    net_validator = validate_net_fn if validate_net_fn is not None else validate_network_filter
    if not net_validator(config):
        raise PastaRequirementError(
            f"Network filtering requires pasta. Install with: {get_install_instructions()}"
        )

    from bui.core.compartments.storage import compartments_inventory_lock

    vfiles_setup = setup_vfiles_fn if setup_vfiles_fn is not None else setup_virtual_files
    inv_lock_stack: contextlib.ExitStack | None = contextlib.ExitStack()
    inv_lock_stack.enter_context(compartments_inventory_lock(shared=True))

    def _release_inv_lock() -> None:
        nonlocal inv_lock_stack
        if inv_lock_stack is not None:
            st = inv_lock_stack
            inv_lock_stack = None
            st.close()

    vfiles: VirtualFileManager | None = None
    cleaned = False
    try:
        # Hold the shared inventory lock across virtual-file creation through launch
        # registration so concurrent uninstalls cannot delete fresh bui-vfiles-* dirs (#314).
        vfiles = vfiles_setup(config)
        file_map = vfiles.get_file_map()

        exec_kwargs: dict[str, Any] = {}
        if detach:
            exec_kwargs["detach"] = True
        if not use_pty:
            exec_kwargs["use_pty"] = False
        if quiet:
            exec_kwargs["quiet"] = True
        if compact_header is not None:
            exec_kwargs["compact_header"] = bool(compact_header)
        if sanitize_output:
            exec_kwargs["sanitize_output"] = True
            exec_kwargs["use_pty"] = False
        if execute_fn is None:
            exec_kwargs["acquire_registration_lock"] = False
            exec_kwargs["on_registered"] = _release_inv_lock

        runner = execute_fn if execute_fn is not None else execute_sandbox
        cmd_builder = build_cmd_fn if build_cmd_fn is not None else _build_bwrap_command
        if pass_positional_args:
            rc = runner(
                config,
                file_map if file_map else None,
                cmd_builder,
                None,
                overlay_dirs,
                **exec_kwargs,
            )
        else:
            rc = runner(
                config,
                file_map if file_map else None,
                cmd_builder,
                sandbox_name=None,
                overlay_dirs=overlay_dirs,
                **exec_kwargs,
            )
        is_int_rc = isinstance(rc, int) and not isinstance(rc, bool)
        exit_code = rc if is_int_rc else 0
        if not (detach and exit_code == 0):
            vfiles.cleanup()
            cleaned = True
        return rc if is_int_rc else None
    except SystemExit as e:
        if vfiles is not None and not cleaned and not (detach and e.code in (None, 0)):
            vfiles.cleanup()
            cleaned = True
        raise
    except BaseException:
        if vfiles is not None and not cleaned:
            vfiles.cleanup()
            cleaned = True
        raise
    finally:
        _release_inv_lock()


def run_profile_command(
    profile_path: str,
    command: list[str],
    bind_cwd: bool | None = False,
    bind_paths: list[Path] | None = None,
    bind_rw_paths: list[Path] | None = None,
    bind_env: list[str] | None = None,
    *,
    detach: bool = False,
    use_pty: bool = True,
    quiet: bool = False,
    compact_header: bool | None = None,
    sanitize_output: bool = False,
    execute_fn: Callable | None = None,
) -> int:
    """Load a profile, apply CLI overrides, execute an ephemeral command, and return its exit code.

    Propagates typed :class:`BuiError` subclasses on setup/execution failures
    instead of printing or calling ``sys.exit()`` (#273).
    """
    config = load_profile(profile_path, command)
    overrides = LaunchOverrides(
        bind_cwd=bind_cwd,
        bind_paths=tuple(bind_paths or ()),
        bind_rw_paths=tuple(bind_rw_paths or ()),
        bind_env=tuple(bind_env or ()),
        detach=detach,
        use_pty=use_pty and not sanitize_output,
        quiet=quiet,
        compact_header=compact_header,
    )
    apply_ephemeral_launch_overrides(config, overrides)
    rc = execute_ephemeral_config(
        config,
        detach=detach,
        use_pty=use_pty and not sanitize_output,
        quiet=quiet,
        compact_header=compact_header,
        sanitize_output=sanitize_output,
        bind_host_command=True,
        execute_fn=execute_fn,
        pass_positional_args=True,
    )
    return rc if isinstance(rc, int) and not isinstance(rc, bool) else 0


def _dynamic_unsafe_xdg_roots() -> list[Path]:
    """Return resolved host XDG/bui config, data, state, cache, and runtime roots."""
    from bui.core.paths import (
        get_cache_dir,
        get_config_dir,
        get_state_dir,
        get_xdg_cache_home,
        get_xdg_config_home,
        get_xdg_data_home,
        get_xdg_state_home,
    )

    roots: list[Path] = []
    candidates: list[Path] = [
        get_xdg_config_home(),
        get_xdg_data_home(),
        get_xdg_state_home(),
        get_xdg_cache_home(),
        get_config_dir(),
        get_state_dir(),
        get_cache_dir(),
    ]
    raw_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if raw_runtime:
        rt_path = Path(raw_runtime)
        if rt_path.is_absolute():
            candidates.append(rt_path)

    for cand in candidates:
        try:
            roots.append(cand.resolve())
        except OSError:
            continue
    return roots


def _is_unsafe_auto_cwd(cwd: Path) -> bool:
    """Return True if ``cwd`` is a sensitive host directory that must not be auto-bound."""
    resolved = cwd.resolve()

    if any(resolved == d for d in _UNSAFE_EXACT_SYSTEM_DIRS):
        return True
    if any(_is_same_or_descendant(resolved, d) for d in _UNSAFE_SYSTEM_SUBTREES):
        return True
    if any(_is_same_or_descendant(resolved, d) for d in _dynamic_unsafe_xdg_roots()):
        return True

    try:
        home_resolved = Path.home().resolve()
    except RuntimeError:
        home_resolved = None

    if home_resolved is not None:
        if resolved == home_resolved:
            return True
        for sub in _UNSAFE_HOME_EXACT_PATHS:
            target = home_resolved if sub == Path(".") else (home_resolved / sub)
            if resolved == target:
                return True
        for sub in _SENSITIVE_HOME_SUBDIRS:
            if _is_same_or_descendant(resolved, home_resolved / sub):
                return True
        # Block ~/bin, entire ~/.local subtree, and any top-level hidden dotdir ($HOME/.*)
        if _is_same_or_descendant(resolved, home_resolved / "bin"):
            return True
        if _is_same_or_descendant(resolved, home_resolved / ".local"):
            return True
        try:
            rel = resolved.relative_to(home_resolved)
            if rel.parts and rel.parts[0].startswith("."):
                return True
        except ValueError:
            pass

    return False


def _normalize_lexical(path: Path) -> Path:
    """Normalize a path lexically without resolving symlinks."""
    return canonical_posix_path(path, abspath=True)


def _resolve_best_effort(path: Path) -> Path:
    """Resolve symlinks when possible, falling back to lexical normalization."""
    try:
        return path.resolve()
    except OSError:
        return _normalize_lexical(path)


def _path_variants(path: Path, *, resolve: bool = True) -> set[Path]:
    """Return normalized lexical (and optionally symlink-resolved) forms of ``path``."""
    variants = {_normalize_lexical(path)}
    if resolve:
        variants.add(_resolve_best_effort(path))
    return variants


def _auto_cwd_suppressed_by_existing(cwd: Path, bound_dirs: list[BoundDirectory]) -> bool:
    """Return True if auto-mounting ``cwd`` RW would conflict with an existing bind (#186).

    Suppresses the implicit RW bind when:
    - an existing bind matches or is an ancestor of ``cwd`` (by normalized or
      symlink-resolved source or destination path), OR
    - an explicit read-only / empty-tmpfs bind protects a descendant of ``cwd``
      via a symlink alias or remapped destination so mounting ``cwd`` RW would
      expose that subtree writable at its un-remapped path.

    When a read-only bind protects a descendant of ``cwd`` at its matching
    in-place destination (e.g. ``cwd=/proj`` and RO ``/proj/sub -> /proj/sub``),
    auto-CWD is allowed because ``bwrap.py`` emits regular binds in ascending
    destination depth order (parent RW before child RO).
    """
    cwd_lex = _normalize_lexical(cwd)
    cwd_res = _resolve_best_effort(cwd)
    cwd_variants = {cwd_lex, cwd_res}

    for bd in bound_dirs:
        src_variants = _path_variants(bd.path, resolve=True)
        dst_lex = _normalize_lexical(bd.dest if bd.dest is not None else bd.path)
        dst_variants = _path_variants(bd.path, resolve=True) if bd.dest is None else {dst_lex}

        # Case A: exact match or ancestor covers CWD (source or destination, lexical or resolved)
        if any(
            _is_same_or_descendant(cv, sv)
            for cv in cwd_variants
            for sv in src_variants
        ) or any(
            _is_same_or_descendant(cv, dv)
            for cv in cwd_variants
            for dv in dst_variants
        ):
            return True

        # Case B: RO/empty_tmpfs descendant via alias or remapped destination
        if bd.readonly or bd.empty_tmpfs:
            bd_src_res = _resolve_best_effort(bd.path)
            if bd_src_res != cwd_res and _is_same_or_descendant(bd_src_res, cwd_res):
                rel = bd_src_res.relative_to(cwd_res)
                expected_dst = _normalize_lexical(cwd_lex / rel)
                if dst_lex != expected_dst:
                    return True

    return False


def _cwd_dest_covered(cwd: Path, bound_dirs: list[BoundDirectory]) -> bool:
    """Return True if ``cwd`` (normalized lexically) lies within some bind destination."""
    cwd_lex = _normalize_lexical(cwd)
    return any(
        _is_same_or_descendant(cwd_lex, _normalize_lexical(bd.dest if bd.dest is not None else bd.path))
        for bd in bound_dirs
    )


def _print_skipped_cwd_banner(cwd: Path) -> None:
    """Print a colored rounded banner explaining why CWD was not auto-mounted."""
    print_notice_box(
        f"CWD not auto-mounted ({cwd})",
        "Auto-mounting your host home, root, or a sensitive system/config",
        "directory read-write would expose sensitive host files inside the sandbox.",
        "",
        "  • cd into a project directory and re-run to auto-mount it",
        f"  • or pass --bind-cwd explicitly to mount {cwd} anyway",
    )


def run_compartment_command(
    compartment_name: str,
    command: list[str],
    *,
    profile_override: str | None = None,
    bind_cwd: bool | None = None,
    bind_paths: list[Path] | None = None,
    bind_rw_paths: list[Path] | None = None,
    bind_env: list[str] | None = None,
    base_dir: Path | None = None,
    detach: bool = False,
    use_pty: bool = True,
    quiet: bool = False,
    no_secrets: bool = False,
    secret_names: list[str] | None = None,
    compact_header: bool | None = None,
    sanitize_output: bool = False,
) -> int:
    """Load a compartment and its base policy, apply overrides, execute, and return its exit code.

    ``bind_cwd`` semantics for compartments:
    - ``True`` (explicit ``--bind-cwd``): always bind CWD read-write.
    - ``False`` (explicit ``--no-bind-cwd``): never bind CWD.
    - ``None`` (default): bind CWD read-write unless the profile disables
      ``process.bind_cwd`` or CWD is ``$HOME`` or ``/`` (safety guard).

    Propagates typed :class:`BuiError` subclasses on setup/execution failures
    instead of printing or calling ``sys.exit()`` (#273).
    """
    from bui.core.compartments.storage import load_and_lock_compartment_for_launch

    release_lock_fn: Callable[[], None] | None = None

    def _release_lock() -> None:
        nonlocal release_lock_fn
        if release_lock_fn is not None:
            fn = release_lock_fn
            release_lock_fn = None
            fn()

    try:
        compartment, release_lock_fn = load_and_lock_compartment_for_launch(
            compartment_name,
            base_dir=base_dir,
        )

        policy = profile_override or compartment.policy
        config = load_profile(policy, command)

        host_home_dir = apply_compartment_to_config(config, compartment, base_dir=base_dir)

        should_bind_cwd = _apply_launch_overrides(
            config,
            bind_paths=bind_paths,
            bind_rw_paths=bind_rw_paths,
            bind_cwd=bind_cwd,
            bind_env=bind_env,
            quiet=quiet,
            detach=detach,
        )

        # Configure any remaining non-home persistent overlays under the compartment dir (#202).
        # Disposable compartments stay strictly ephemeral and never create overlays/ on disk (#374).
        overlay_dirs: list[Path] = [host_home_dir] if host_home_dir is not None else []
        overlays_base = compartment.get_dir(base_dir) / "overlays"
        work_base = compartment.get_dir(base_dir) / ".overlay-work"
        claimed_write_dirs: set[Path] = set()
        for idx, overlay in enumerate(config.overlays):
            if compartment.disposable and overlay.mode == "persistent":
                overlay.mode = "overlay" if overlay.source else "tmpfs"
                overlay.write_dir = ""
                overlay.work_dir = ""
                overlay.internal_compartment_storage = False
                continue
            if overlay.mode == "persistent" and not overlay.write_dir:
                norm_dest = os.path.normpath(overlay.dest)
                if norm_dest.startswith("//"):
                    norm_dest = "/" + norm_dest.lstrip("/")
                overlay.dest = norm_dest
                digest = hashlib.sha256(norm_dest.encode("utf-8")).hexdigest()[:12]
                safe_prefix = re.sub(r"[^a-zA-Z0-9._-]+", "-", norm_dest.strip("/")) or "root"
                unique_slug = f"{safe_prefix[:40]}-{digest}"

                legacy_slug = norm_dest.strip("/").replace("/", "-") or "root"
                overlays_base_resolved = overlays_base.resolve(strict=False)
                legacy_dir = overlays_base / legacy_slug
                legacy_safe = (
                    legacy_slug not in (".", "..")
                    and "/" not in legacy_slug
                    and legacy_dir.resolve(strict=False).parent == overlays_base_resolved
                )
                if legacy_safe and legacy_dir.exists() and legacy_dir not in claimed_write_dirs:
                    write_dir = legacy_dir
                else:
                    write_dir = overlays_base / unique_slug
                claimed_write_dirs.add(write_dir)
                write_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

                overlay_work_dir = work_base / f"{unique_slug}-{idx}"
                overlay_work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                overlay.write_dir = str(write_dir)
                overlay.work_dir = str(overlay_work_dir)
                overlay.internal_compartment_storage = True
                overlay_dirs.append(write_dir)

        # Re-validate the final merged config after compartment and CLI overrides
        # BEFORE touching host paths for .git protection or $PATH binds (#203, #308, #321).
        validation_warnings = validate_config(config, profile_name=compartment.name)
        if validation_warnings and not quiet:
            for warning in validation_warnings:
                print(f"Warning: {warning}", file=sys.stderr)

        # Apply read-only protections AFTER RW mounts so they layer strictly RO.
        _apply_git_protection(config)

        if config.process.bind_host_path:
            apply_host_path_binds(config)

        _bind_command_if_host_binary(config)

        _require_network_filter(config)

        if no_secrets and secret_names:
            raise LaunchError("--no-secrets and --secret cannot be combined.")

        secrets_payload: str | None = None
        secret_keys: list[str] | None = None
        delivery_mode, override_clamp_reason = _resolve_effective_secret_delivery(
            compartment,
            config,
            profile_override=profile_override,
            profiles_dir=BUI_PROFILES_DIR,
            initialize_base=True,
        )
        config.environment.secrets_delivery = delivery_mode
        effective_policy_name = policy
        if no_secrets:
            # Never touch or unlock the keyring when --no-secrets is requested (#236).
            secrets_payload = None
            secret_keys = None
        elif secret_names:
            secrets_payload, secret_keys = prepare_launch_secrets_payload(
                compartment.name,
                keys=secret_names,
                base_dir=base_dir,
            )
        elif delivery_mode == "explicit":
            # Policy, disposable default, or non-widening --policy override (#325)
            # requires explicit --secret KEY selection; do not unlock keyring.
            stored_keys = list_compartment_secret_keys(compartment.name, base_dir=base_dir)
            if stored_keys and not quiet:
                if override_clamp_reason:
                    print(
                        f"Note: {override_clamp_reason}; "
                        f"{len(stored_keys)} stored secret(s) withheld "
                        "(pass --secret KEY to inject, or update the compartment's base policy permanently).",
                        file=sys.stderr,
                    )
                else:
                    reason = (
                        "disposable compartment"
                        if compartment.disposable
                        else f"policy '{effective_policy_name}'"
                    )
                    print(
                        f"Note: {reason} uses explicit secret delivery; "
                        f"{len(stored_keys)} stored secret(s) withheld (pass --secret KEY to inject).",
                        file=sys.stderr,
                    )
            secrets_payload = None
            secret_keys = None
        else:
            secrets_payload, loaded_keys = prepare_launch_secrets_payload(
                compartment.name,
                keys=None,
                base_dir=base_dir,
            )
            secret_keys = loaded_keys or None

        vfiles = setup_virtual_files(config)
        cleaned = False
        try:
            file_map = vfiles.get_file_map()

            effective_compact_header = (
                compartment.compact_header if compact_header is None else bool(compact_header)
            )
            custom_override_reasons: list[str] = []
            if profile_override:
                custom_override_reasons.append("--policy")
            if bind_paths:
                custom_override_reasons.append("--bind")
            if bind_rw_paths:
                custom_override_reasons.append("--bind-rw")
            if bind_env:
                custom_override_reasons.append("--bind-env")
            if bind_cwd is True or (detach and should_bind_cwd):
                custom_override_reasons.append("--bind-cwd")

            exec_extra: dict[str, Any] = {}
            if effective_compact_header:
                exec_extra["compact_header"] = True
            if no_secrets:
                exec_extra["no_secrets"] = True
            if secret_names:
                exec_extra["requested_secret_names"] = list(secret_names)
            if profile_override:
                exec_extra["policy_name"] = profile_override
            if custom_override_reasons:
                exec_extra["has_custom_overrides"] = True
                exec_extra["custom_override_reasons"] = custom_override_reasons
            if sanitize_output:
                exec_extra["sanitize_output"] = True
            rc = execute_sandbox(
                config,
                file_map if file_map else None,
                _build_bwrap_command,
                compartment.name,
                overlay_dirs,
                detach=detach,
                use_pty=use_pty and not sanitize_output,
                quiet=quiet,
                secrets_payload=secrets_payload,
                secret_keys=secret_keys,
                log_path=compartment.get_log_path(base_dir) if detach else None,
                compartment_base_dir=base_dir,
                media_app_id=compartment.media_id,
                on_registered=_release_lock,
                acquire_registration_lock=False,
                **exec_extra,
            )
            exit_code = rc if isinstance(rc, int) and not isinstance(rc, bool) else 0
            if not (detach and exit_code == 0):
                vfiles.cleanup()
                cleaned = True
            return exit_code
        except SystemExit as e:
            if not cleaned and not (detach and e.code in (None, 0)):
                vfiles.cleanup()
                cleaned = True
            raise
        except BaseException:
            if not cleaned:
                vfiles.cleanup()
                cleaned = True
            raise
    finally:
        _release_lock()


def add_common_launch_args(
    parser: argparse.ArgumentParser,
    *,
    suppress_help: bool = False,
) -> None:
    """Register the shared sandbox launch flags on ``bui`` and ``bui-launch`` parsers."""
    from bui.cli.registry import add_common_launch_args as _add_common_launch_args

    _add_common_launch_args(parser, suppress_help=suppress_help)


def create_parser() -> argparse.ArgumentParser:
    """Create argument parser for ``bui-launch`` (delegated to ``bui.cli.launch_cli``)."""
    from bui.cli.launch_cli import create_parser as _create_parser

    return _create_parser()


def parse_launch_args(raw_argv: list[str]) -> tuple[argparse.Namespace, list[str], str | None]:
    """Parse ``bui-launch`` arguments (delegated to ``bui.cli.launch_cli``)."""
    from bui.cli.launch_cli import parse_launch_args as _parse_launch_args

    return _parse_launch_args(raw_argv)


def main(argv: list[str] | None = None) -> None:
    """Main entry point for ``bui-launch`` (delegated to ``bui.cli.launch_cli``)."""
    from bui.cli.launch_cli import main as _main

    _main(argv)


if __name__ == "__main__":
    main()
