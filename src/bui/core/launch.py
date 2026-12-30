"""Headless sandbox launcher entrypoint (`bui-launch`).

This module imports ONLY from ``bui.core`` (never ``textual``, ``bui.tui``,
or ``bui.manager``) so that ``.desktop`` entries and CLI shims start quickly
with zero TUI dependency overhead.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import os
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Callable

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
            config.environment.keep_env_vars.add(var)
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


def prepare_ephemeral_config(config: SandboxConfig) -> list[Path]:
    """Run shared security & runtime preparation for ephemeral/interactive launches.

    Applies ``validate_config()``, ``.git`` read-only protection, host ``$PATH``
    binds, and unbacked-overlay conversion so interactive TUI launches enforce
    the exact same invariants as ``run_profile_command()``.
    """
    warnings = validate_config(config)
    for warning in warnings:
        print(f"Warning: {warning}", file=sys.stderr)

    _apply_git_protection(config)

    if config.process.bind_host_path:
        apply_host_path_binds(config)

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
    overlay_dirs = prepare_ephemeral_config(config)
    if bind_host_command:
        _bind_command_if_host_binary(config)

    net_validator = validate_net_fn if validate_net_fn is not None else validate_network_filter
    if not net_validator(config):
        raise PastaRequirementError(
            f"Network filtering requires pasta. Install with: {get_install_instructions()}"
        )

    vfiles_setup = setup_vfiles_fn if setup_vfiles_fn is not None else setup_virtual_files
    vfiles = vfiles_setup(config)
    cleaned = False
    try:
        file_map = vfiles.get_file_map()

        exec_kwargs: dict[str, bool] = {}
        if detach:
            exec_kwargs["detach"] = True
        if not use_pty:
            exec_kwargs["use_pty"] = False
        if quiet:
            exec_kwargs["quiet"] = True
        if compact_header is not None:
            exec_kwargs["compact_header"] = bool(compact_header)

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
        if not cleaned and not (detach and e.code in (None, 0)):
            vfiles.cleanup()
            cleaned = True
        raise
    except BaseException:
        if not cleaned:
            vfiles.cleanup()
            cleaned = True
        raise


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
        use_pty=use_pty,
        quiet=quiet,
        compact_header=compact_header,
    )
    apply_ephemeral_launch_overrides(config, overrides)
    rc = execute_ephemeral_config(
        config,
        detach=detach,
        use_pty=use_pty,
        quiet=quiet,
        compact_header=compact_header,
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

        for path in bind_paths or []:
            config.bound_dirs.append(BoundDirectory(path=path, readonly=True))

        for path in bind_rw_paths or []:
            config.bound_dirs.append(BoundDirectory(path=path, readonly=False))

        should_bind_cwd = False
        cwd = Path(os.getcwd())
        if bind_cwd is True:
            should_bind_cwd = True
        elif bind_cwd is None:
            if config.process.bind_cwd is not False:
                if _is_unsafe_auto_cwd(cwd):
                    if not quiet and not detach:
                        _print_skipped_cwd_banner(cwd)
                else:
                    should_bind_cwd = True

        if should_bind_cwd:
            cwd_lex = _normalize_lexical(cwd)
            cwd_res = _resolve_best_effort(cwd)

            def _matches_cwd_rw(bd: BoundDirectory) -> bool:
                if bd.readonly:
                    return False
                dst_lex = _normalize_lexical(bd.dest if bd.dest is not None else bd.path)
                dst_variants = _path_variants(bd.path, resolve=True) if bd.dest is None else {dst_lex}
                return cwd_lex in dst_variants or cwd_res in dst_variants

            if bind_cwd is None:
                # Auto-CWD must never defeat an explicit RO (or overlapping) bind (#186).
                already_bound = _auto_cwd_suppressed_by_existing(cwd, config.bound_dirs)
            else:
                already_bound = any(_matches_cwd_rw(bd) for bd in config.bound_dirs)
            if not already_bound:
                config.bound_dirs.append(BoundDirectory(path=cwd, readonly=False))
            if not config.process.chdir and _cwd_dest_covered(cwd, config.bound_dirs):
                config.process.chdir = str(cwd)

        # Apply read-only protections AFTER RW mounts so they layer strictly RO.
        _apply_git_protection(config)

        if config.process.bind_host_path:
            apply_host_path_binds(config)

        _bind_command_if_host_binary(config)

        for env_spec in bind_env or []:
            if "=" in env_spec:
                var, value = env_spec.split("=", 1)
                config.environment.custom_env_vars[var] = value

        # Configure any remaining non-home persistent overlays under the compartment dir (#202)
        # Use collision-free destination slugs and a dedicated workdir per overlay mount
        # while reusing any existing legacy directory on disk.
        overlay_dirs: list[Path] = [host_home_dir] if host_home_dir is not None else []
        overlays_base = compartment.get_dir(base_dir) / "overlays"
        work_base = compartment.get_dir(base_dir) / ".overlay-work"
        claimed_write_dirs: set[Path] = set()
        for idx, overlay in enumerate(config.overlays):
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
                overlay_dirs.append(write_dir)

        # Re-validate the final merged config after compartment and CLI overrides (#203, #321)
        validation_warnings = validate_config(config, profile_name=compartment.name)
        if validation_warnings and not quiet:
            for warning in validation_warnings:
                print(f"Warning: {warning}", file=sys.stderr)

        _require_network_filter(config)

        if no_secrets and secret_names:
            raise LaunchError("--no-secrets and --secret cannot be combined.")

        secrets_payload: str | None = None
        secret_keys: list[str] | None = None
        delivery_mode = getattr(config.environment, "secrets_delivery", "all")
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
            # Policy requires explicit --secret KEY selection; do not unlock keyring.
            stored_keys = list_compartment_secret_keys(compartment.name, base_dir=base_dir)
            if stored_keys and not quiet:
                print(
                    f"Note: policy '{effective_policy_name}' uses explicit secret delivery; "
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
            exec_extra: dict[str, Any] = {}
            if effective_compact_header:
                exec_extra["compact_header"] = True
            rc = execute_sandbox(
                config,
                file_map if file_map else None,
                _build_bwrap_command,
                compartment.name,
                overlay_dirs,
                detach=detach,
                use_pty=use_pty,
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
