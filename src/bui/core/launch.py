"""Headless sandbox launcher entrypoint (`bui-launch`).

This module imports ONLY from ``bui.core`` (never ``textual``, ``bui.tui``,
or ``bui.manager``) so that ``.desktop`` entries and CLI shims start quickly
with zero TUI dependency overhead.
"""

from __future__ import annotations

import argparse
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
from bui.core.default_profiles import (
    ensure_profiles_initialized,
    get_builtin_profile_data,
)
from bui.core.detection import bind_command_executable
from bui.core.git_protect import GitProtectionError, apply_git_protection
from bui.core.host_path import apply_host_path_binds
from bui.core.model import BoundDirectory
from bui.core.net import check_pasta, get_install_instructions
from bui.core.profiles import (
    BUI_PROFILES_DIR,
    LegacyPolicyMigrationError,
    Profile,
    ProfileError,
    ProfileValidationError,
    deserialize,
    repair_managed_profile_permissions,
    resolve_legacy_policy_path,
    validate_config,
)

if TYPE_CHECKING:
    from bui.core.model import SandboxConfig
    from bui.core.virtual_files import VirtualFileManager


def load_profile(profile_name: str, command: list[str]) -> SandboxConfig:
    """Load a profile from the profiles directory or explicit path.

    On a fresh install (when ``BUI_PROFILES_DIR`` does not exist yet), starter
    profiles are seeded once before resolving bare profile names.
    """
    is_bare_name = "/" not in profile_name and "\\" not in profile_name
    managed_dir_for_repair = BUI_PROFILES_DIR
    if is_bare_name:
        try:
            ensure_profiles_initialized(BUI_PROFILES_DIR)
        except LegacyPolicyMigrationError as e:
            print_error_box("Policy directory migration failed", str(e))
            sys.exit(1)
        bare_stem = profile_name[:-5] if profile_name.endswith(".json") else profile_name
        path = BUI_PROFILES_DIR / f"{bare_stem}.json"
    else:
        bare_stem = ""
        path = Path(profile_name).expanduser().resolve()

    if not path.exists() and is_bare_name:
        legacy_path = resolve_legacy_policy_path(BUI_PROFILES_DIR, bare_stem)
        if legacy_path is not None:
            path = legacy_path
            managed_dir_for_repair = legacy_path.parent

    if not path.exists():
        if is_bare_name and not (BUI_PROFILES_DIR / ".defaults" / f"{bare_stem}.json").exists():
            builtin_data = get_builtin_profile_data(bare_stem)
            if builtin_data is not None:
                from bui.core.model import SandboxConfig

                try:
                    config = deserialize(SandboxConfig, builtin_data, command=command)
                    warnings = validate_config(config, profile_name=bare_stem)
                    if warnings:
                        print_notice_box("Policy warning", *warnings)
                    return config
                except ProfileValidationError as e:
                    print(f"Policy validation error: {e}", file=sys.stderr)
                    sys.exit(1)
        print(f"Error: Policy not found: {path}", file=sys.stderr)
        sys.exit(1)

    repair_errors: list[str] = []
    if is_bare_name and path.parent == managed_dir_for_repair and os.path.lexists(path):
        repaired, repair_errors = repair_managed_profile_permissions(
            path,
            managed_profiles_dir=managed_dir_for_repair,
        )
        if repaired:
            print_notice_box("Policy permissions repaired", *repaired)
        if repair_errors:
            print_notice_box("Policy permission repair failed", *repair_errors)

    try:
        profile = Profile(path)
        config, warnings = profile.load(command)
        if repair_errors:
            warnings = [w for w in warnings if "overly permissive mode" not in w]
        if warnings:
            print_notice_box("Policy warning", *warnings)
        return config
    except ProfileValidationError as e:
        print(f"Policy validation error: {e}", file=sys.stderr)
        sys.exit(1)
    except ProfileError as e:
        print(f"Policy error: {e}", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        print(f"Error loading policy: {e}", file=sys.stderr)
        sys.exit(1)


def setup_virtual_files(config: SandboxConfig) -> VirtualFileManager:
    """Set up virtual files for the sandbox (failing closed on seccomp error)."""
    from bui.core.seccomp_filter import SeccompError
    from bui.core.virtual_files import create_virtual_files

    try:
        return create_virtual_files(config)
    except SeccompError as e:
        print_error_box(
            "Seccomp syscall filtering unavailable",
            str(e),
        )
        sys.exit(1)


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
    """Validate network filtering requirements."""
    if not config.network.share_net:
        return True
    nf = config.network_filter
    if not nf.requires_pasta():
        return True

    if not check_pasta():
        print_error_box(
            "Network filtering requires pasta",
            f"Install with: {get_install_instructions()}",
            "",
            "Or disable network filtering in the policy.",
        )
        return False

    return True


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


def _apply_git_protection_or_exit(config: SandboxConfig) -> None:
    """Apply ``.git`` read-only protection, exiting cleanly on fail-closed errors."""
    if not config.process.protect_git:
        return
    try:
        apply_git_protection(config)
    except GitProtectionError as e:
        print_error_box(
            "Git protection failed (fail-closed)",
            str(e),
            "",
            "Fix the repository layout or disable protect_git in the policy if trusted.",
        )
        sys.exit(1)


def prepare_ephemeral_config(config: SandboxConfig) -> list[Path]:
    """Run shared security & runtime preparation for ephemeral/interactive launches.

    Applies ``validate_config()``, ``.git`` read-only protection, host ``$PATH``
    binds, and unbacked-overlay conversion so interactive TUI launches enforce
    the exact same invariants as ``run_profile_command()``.
    """
    try:
        warnings = validate_config(config)
    except ProfileValidationError as e:
        print(f"Policy validation error: {e}", file=sys.stderr)
        sys.exit(1)
    for warning in warnings:
        print(f"Warning: {warning}", file=sys.stderr)

    _apply_git_protection_or_exit(config)

    if config.process.bind_host_path:
        apply_host_path_binds(config)

    _convert_unbacked_overlays_ephemeral(config)
    return [
        Path(ov.write_dir) for ov in config.overlays if ov.mode == "persistent" and ov.write_dir
    ]


def run_profile_command(
    profile_path: str,
    command: list[str],
    bind_cwd: bool = False,
    bind_paths: list[Path] | None = None,
    bind_rw_paths: list[Path] | None = None,
    bind_env: list[str] | None = None,
    *,
    detach: bool = False,
    use_pty: bool = True,
    quiet: bool = False,
    execute_fn: Callable | None = None,
) -> None:
    """Load a profile, apply CLI overrides, and execute an ephemeral sandboxed command."""
    config = load_profile(profile_path, command)

    for path in bind_paths or []:
        config.bound_dirs.append(BoundDirectory(path=path, readonly=True))

    for path in bind_rw_paths or []:
        config.bound_dirs.append(BoundDirectory(path=path, readonly=False))

    if bind_cwd:
        cwd = Path(os.getcwd())
        config.bound_dirs.append(BoundDirectory(path=cwd, readonly=False))

    _apply_git_protection_or_exit(config)

    if config.process.bind_host_path:
        apply_host_path_binds(config)

    _bind_command_if_host_binary(config)

    for env_spec in bind_env or []:
        if "=" in env_spec:
            var, value = env_spec.split("=", 1)
            config.environment.custom_env_vars[var] = value

    _convert_unbacked_overlays_ephemeral(config)
    overlay_dirs: list[Path] = [
        Path(ov.write_dir) for ov in config.overlays if ov.mode == "persistent" and ov.write_dir
    ]

    if not validate_network_filter(config):
        sys.exit(1)

    vfiles = setup_virtual_files(config)
    file_map = vfiles.get_file_map()

    exec_kwargs: dict[str, bool] = {}
    if detach:
        exec_kwargs["detach"] = True
    if not use_pty:
        exec_kwargs["use_pty"] = False
    if quiet:
        exec_kwargs["quiet"] = True
    runner = execute_fn if execute_fn is not None else execute_sandbox
    runner(
        config,
        file_map if file_map else None,
        _build_bwrap_command,
        None,
        overlay_dirs,
        **exec_kwargs,
    )


_UNSAFE_EXACT_SYSTEM_DIRS: tuple[Path, ...] = (
    Path("/"),
    Path("/tmp"),
    Path("/var"),
    Path("/var/tmp"),
    Path("/usr"),
    Path("/opt"),
    Path("/home"),
    Path("/mnt"),
    Path("/media"),
    Path("/srv"),
)

_UNSAFE_SYSTEM_SUBTREES: tuple[Path, ...] = (
    Path("/etc"),
    Path("/proc"),
    Path("/dev"),
    Path("/sys"),
    Path("/root"),
    Path("/boot"),
    Path("/run"),
)

_UNSAFE_HOME_EXACT_SUBDIRS: tuple[tuple[str, ...], ...] = (
    (),
    (".local",),
    (".local", "share"),
    (".local", "state"),
    (".cache",),
)

_UNSAFE_HOME_SUBTREES: tuple[tuple[str, ...], ...] = (
    (".ssh",),
    (".gnupg",),
    (".aws",),
    (".kube",),
    (".docker",),
    (".config",),
    (".password-store",),
    (".pki",),
    (".local", "state", "bui"),
    (".local", "share", "keyrings"),
)


def _is_same_or_descendant(path: Path, ancestor: Path) -> bool:
    """Return True if ``path`` equals ``ancestor`` or is nested under it."""
    return path == ancestor or ancestor in path.parents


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
        for parts in _UNSAFE_HOME_EXACT_SUBDIRS:
            target = home_resolved.joinpath(*parts) if parts else home_resolved
            if resolved == target:
                return True
        for parts in _UNSAFE_HOME_SUBTREES:
            target = home_resolved.joinpath(*parts)
            if _is_same_or_descendant(resolved, target):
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
    return Path(os.path.normpath(os.path.abspath(str(path))))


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
) -> None:
    """Load a compartment and its base policy, apply overrides, and execute.

    ``bind_cwd`` semantics for compartments:
    - ``True`` (explicit ``--bind-cwd``): always bind CWD read-write.
    - ``False`` (explicit ``--no-bind-cwd``): never bind CWD.
    - ``None`` (default): bind CWD read-write unless the profile disables
      ``process.bind_cwd`` or CWD is ``$HOME`` or ``/`` (safety guard).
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
        try:
            compartment, release_lock_fn = load_and_lock_compartment_for_launch(
                compartment_name,
                base_dir=base_dir,
            )
        except CompartmentError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)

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
        _apply_git_protection_or_exit(config)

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

        # Re-validate the final merged config after compartment and CLI overrides (#203)
        try:
            validate_config(config, profile_name=compartment.name)
        except ProfileValidationError as e:
            print(f"Policy validation error: {e}", file=sys.stderr)
            sys.exit(1)

        if not validate_network_filter(config):
            sys.exit(1)

        if no_secrets and secret_names:
            print("Error: --no-secrets and --secret cannot be combined.", file=sys.stderr)
            sys.exit(1)

        secrets_payload: str | None = None
        secret_keys: list[str] | None = None
        delivery_mode = getattr(config.environment, "secrets_delivery", "all")
        effective_policy_name = policy
        if no_secrets:
            # Never touch or unlock the keyring when --no-secrets is requested (#236).
            secrets_payload = None
            secret_keys = None
        elif secret_names:
            try:
                secrets_payload, secret_keys = prepare_launch_secrets_payload(
                    compartment.name,
                    keys=secret_names,
                    base_dir=base_dir,
                )
            except CompartmentError as e:
                print(f"Error: {e}", file=sys.stderr)
                sys.exit(1)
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
            try:
                secrets_payload, loaded_keys = prepare_launch_secrets_payload(
                    compartment.name,
                    keys=None,
                    base_dir=base_dir,
                )
            except CompartmentError as e:
                print(f"Error: {e}", file=sys.stderr)
                sys.exit(1)
            secret_keys = loaded_keys or None

        vfiles = setup_virtual_files(config)
        file_map = vfiles.get_file_map()

        effective_compact_header = (
            compartment.compact_header if compact_header is None else bool(compact_header)
        )
        exec_extra: dict[str, Any] = {}
        if effective_compact_header:
            exec_extra["compact_header"] = True
        execute_sandbox(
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
            **exec_extra,
        )
    finally:
        _release_lock()


def add_common_launch_args(
    parser: argparse.ArgumentParser,
    *,
    suppress_help: bool = False,
) -> None:
    """Register the shared sandbox launch flags on ``bui`` and ``bui-launch`` parsers."""
    def _h(text: str) -> str:
        return argparse.SUPPRESS if suppress_help else text

    parser.add_argument(
        "--compartment",
        "-c",
        metavar="NAME",
        help=_h("Named compartment to run inside (uses its policy, home, and overrides)"),
    )
    parser.add_argument(
        "--policy",
        "--profile",
        dest="profile",
        metavar="NAME",
        default=None,
        help=_h("Policy name or path (default: compartment's policy, or 'untrusted' for ephemeral runs)"),
    )
    parser.add_argument(
        "--bind",
        "--bind-dir",
        metavar="PATH",
        action="append",
        default=[],
        help=_h("Bind host path read-only (repeatable)"),
    )
    parser.add_argument(
        "--bind-rw",
        metavar="PATH",
        action="append",
        default=[],
        help=_h("Bind host path read-write (repeatable)"),
    )
    parser.add_argument(
        "--bind-cwd",
        action="store_true",
        default=None,
        help=_h("Bind current working directory read-write (default for compartments unless disabled by policy)"),
    )
    parser.add_argument(
        "--no-bind-cwd",
        dest="bind_cwd",
        action="store_false",
        help=_h("Do not automatically bind current working directory in a compartment"),
    )
    parser.add_argument(
        "--bind-env",
        metavar="VAR=VALUE",
        action="append",
        default=[],
        help=_h("Set environment variable inside compartment (repeatable)"),
    )
    parser.add_argument(
        "--no-secrets",
        action="store_true",
        help=_h("Do not inject stored compartment secrets into this launch"),
    )
    parser.add_argument(
        "--secret",
        metavar="KEY",
        action="append",
        default=[],
        help=_h("Inject only the named compartment secret key (repeatable)"),
    )
    parser.add_argument(
        "--compact-header",
        dest="compact_header",
        action="store_true",
        default=None,
        help=_h("Print a concise compartment reminder instead of full bwrap/pasta commands"),
    )
    parser.add_argument(
        "--verbose-header",
        dest="compact_header",
        action="store_false",
        help=_h("Print the full bwrap/pasta command header (overrides compartment compact_header)"),
    )
    parser.add_argument(
        "--detach",
        "-d",
        action="store_true",
        help=_h("Launch detached in a new session without PTY (for GUI apps and .desktop entries)"),
    )
    parser.add_argument(
        "--no-pty",
        action="store_true",
        help=_h("Run in foreground without allocating a PTY"),
    )
    parser.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        help=_h("Suppress execution summary header"),
    )


def create_parser() -> argparse.ArgumentParser:
    """Create argument parser for bui-launch."""
    parser = argparse.ArgumentParser(
        prog="bui-launch",
        usage="bui-launch [compartment] [options] -- <command> [args...]",
        description="Fast headless launcher for bui compartments and policies.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "target",
        nargs="?",
        metavar="COMPARTMENT",
        help="Compartment name (positional shorthand for --compartment)",
    )
    add_common_launch_args(parser)
    return parser


def parse_launch_args(raw_argv: list[str]) -> tuple[argparse.Namespace, list[str], str | None]:
    """Parse ``bui-launch`` arguments, supporting ``bui-launch <compartment> ... -- <cmd>``."""
    has_sep = "--" in raw_argv
    if has_sep:
        sep_idx = raw_argv.index("--")
        launch_args = raw_argv[:sep_idx]
        command_args = raw_argv[sep_idx + 1 :]
    else:
        launch_args = raw_argv
        command_args = []

    parser = create_parser()
    if has_sep:
        args = parser.parse_args(launch_args)
        compartment = args.compartment or args.target
        command = command_args
    else:
        # Without `--`: parse known flags; any remaining positionals form the command
        args, extra = parser.parse_known_args(launch_args)
        compartment = args.compartment
        if args.target is not None:
            command = [args.target, *extra]
        else:
            command = extra

    return args, command, compartment


def main(argv: list[str] | None = None) -> None:
    """Main entry point for ``bui-launch``."""
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    args, command, compartment = parse_launch_args(raw_argv)

    if not command:
        create_parser().print_help()
        sys.exit(0)

    bind_paths = [Path(p).expanduser().resolve() for p in args.bind]
    bind_rw_paths = [Path(p).expanduser().resolve() for p in args.bind_rw]
    use_pty = not args.no_pty

    if compartment:
        run_compartment_command(
            compartment_name=compartment,
            command=command,
            profile_override=args.profile,
            bind_cwd=args.bind_cwd,
            bind_paths=bind_paths,
            bind_rw_paths=bind_rw_paths,
            bind_env=args.bind_env,
            detach=args.detach,
            use_pty=use_pty,
            quiet=args.quiet,
            no_secrets=args.no_secrets,
            secret_names=args.secret,
        )
    else:
        if args.secret:
            print("Error: --secret requires a compartment.", file=sys.stderr)
            sys.exit(1)
        run_profile_command(
            profile_path=args.profile or "untrusted",
            command=command,
            bind_cwd=bool(args.bind_cwd),
            bind_paths=bind_paths,
            bind_rw_paths=bind_rw_paths,
            bind_env=args.bind_env,
            detach=args.detach,
            use_pty=use_pty,
            quiet=args.quiet,
        )


if __name__ == "__main__":
    main()
