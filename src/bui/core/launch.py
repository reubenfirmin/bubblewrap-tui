"""Headless sandbox launcher entrypoint (`bui-launch`).

This module imports ONLY from ``bui.core`` (never ``textual``, ``bui.tui``,
or ``bui.manager``) so that ``.desktop`` entries and CLI shims start quickly
with zero TUI dependency overhead.
"""

from __future__ import annotations

import argparse
import os
import shlex
import sys
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Callable

from bui.core.command_execution import execute_sandbox
from bui.core.commandoutput import print_error_box, print_notice_box
from bui.core.compartments import (
    CompartmentError,
    apply_compartment_to_config,
    get_secrets_path,
    list_compartment_secret_keys,
    load_compartment,
)
from bui.core.default_profiles import ensure_profiles_initialized
from bui.core.detection import bind_command_executable
from bui.core.git_protect import apply_git_protection
from bui.core.host_path import apply_host_path_binds
from bui.core.model import BoundDirectory
from bui.core.net import check_pasta, get_install_instructions
from bui.core.profiles import BUI_PROFILES_DIR, Profile, ProfileError, ProfileValidationError
from bui.core.sandbox import (
    cleanup_orphaned_sandboxes,
    get_overlay_write_dir,
    get_sandbox_dir,
    get_sandbox_work_dir,
    register_sandbox,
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
    if is_bare_name:
        ensure_profiles_initialized(BUI_PROFILES_DIR)
        if not profile_name.endswith(".json"):
            profile_name = f"{profile_name}.json"
        path = BUI_PROFILES_DIR / profile_name
    else:
        path = Path(profile_name).expanduser().resolve()

    if not path.exists():
        print(f"Error: Profile not found: {path}", file=sys.stderr)
        sys.exit(1)

    try:
        profile = Profile(path)
        config, warnings = profile.load(command)
        for warning in warnings:
            print(f"Warning: {warning}", file=sys.stderr)
        return config
    except ProfileValidationError as e:
        print(f"Profile validation error: {e}", file=sys.stderr)
        sys.exit(1)
    except ProfileError as e:
        print(f"Profile error: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error loading profile: {e}", file=sys.stderr)
        sys.exit(1)


def needs_shell_wrap(command: list[str]) -> bool:
    """Check if command needs to be wrapped in a shell."""
    shell_chars = ["|", "&&", "||", ";", ">", "<", "$(", "`"]
    for arg in command:
        if any(c in arg for c in shell_chars):
            return True
    return False


def setup_virtual_files(config: SandboxConfig) -> VirtualFileManager:
    """Set up virtual files for the sandbox."""
    from bui.core.virtual_files import create_virtual_files

    return create_virtual_files(config)


def apply_sandbox_to_overlays(config: SandboxConfig, sandbox_name: str) -> list[Path]:
    """Apply sandbox name to persistent overlay write directories."""
    overlay_dirs: list[Path] = []
    shared_work_dir = get_sandbox_work_dir(sandbox_name)

    for overlay in config.overlays:
        if overlay.mode == "persistent":
            write_dir = get_overlay_write_dir(sandbox_name, overlay.dest)
            try:
                write_dir.mkdir(parents=True, exist_ok=True)
            except PermissionError:
                print(f"Error: Cannot create overlay directory: {write_dir}", file=sys.stderr)
                print("Check permissions on ~/.local/state/bui/", file=sys.stderr)
                sys.exit(1)
            except OSError as e:
                print(f"Error: Failed to create overlay directory: {e}", file=sys.stderr)
                sys.exit(1)
            overlay.write_dir = str(write_dir)
            overlay.work_dir = str(shared_work_dir)
            overlay_dirs.append(write_dir)

    if overlay_dirs:
        try:
            shared_work_dir.mkdir(parents=True, exist_ok=True)
        except PermissionError:
            print(f"Error: Cannot create work directory: {shared_work_dir}", file=sys.stderr)
            print("Check permissions on ~/.local/state/bui/", file=sys.stderr)
            sys.exit(1)
        except OSError as e:
            print(f"Error: Failed to create work directory: {e}", file=sys.stderr)
            sys.exit(1)

    return overlay_dirs


def validate_network_filter(config: SandboxConfig) -> bool:
    """Validate network filtering requirements."""
    nf = config.network_filter
    if not nf.requires_pasta():
        return True

    if not check_pasta():
        print_error_box(
            "Network filtering requires pasta",
            f"Install with: {get_install_instructions()}",
            "",
            "Or disable network filtering in the profile.",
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
    bind_command_executable(config)


def run_profile_command(
    profile_path: str,
    command: list[str],
    sandbox_name: str | None = None,
    bind_cwd: bool = False,
    bind_paths: list[Path] | None = None,
    bind_rw_paths: list[Path] | None = None,
    bind_env: list[str] | None = None,
    *,
    detach: bool = False,
    use_pty: bool = True,
    quiet: bool = False,
    enable_join: bool = False,
    execute_fn: Callable | None = None,
) -> None:
    """Load a profile, apply CLI overrides, and execute the sandboxed command."""
    config = load_profile(profile_path, command)

    for path in bind_paths or []:
        config.bound_dirs.append(BoundDirectory(path=path, readonly=True))

    for path in bind_rw_paths or []:
        config.bound_dirs.append(BoundDirectory(path=path, readonly=False))

    if bind_cwd:
        cwd = Path(os.getcwd())
        config.bound_dirs.append(BoundDirectory(path=cwd, readonly=False))

    if config._process_group.get("protect_git"):
        apply_git_protection(config)

    if config._process_group.get("bind_host_path"):
        apply_host_path_binds(config)

    _bind_command_if_host_binary(config)

    for env_spec in bind_env or []:
        if "=" in env_spec:
            var, value = env_spec.split("=", 1)
            config.environment.custom_env_vars[var] = value

    overlay_dirs: list[Path] = []
    user_provided_sandbox = sandbox_name is not None
    ephemeral_sandbox_dir = None
    if config.overlays:
        if sandbox_name is None:
            sandbox_name = str(uuid.uuid4())[:8]
            ephemeral_sandbox_dir = get_sandbox_dir(sandbox_name)
        overlay_dirs = apply_sandbox_to_overlays(config, sandbox_name)

    if user_provided_sandbox:
        bind_paths_str = [str(p) for p in bind_paths] if bind_paths else None
        register_sandbox(sandbox_name, profile_path, bind_paths_str, bind_env)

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
    if enable_join:
        exec_kwargs["enable_join"] = True
    runner = execute_fn if execute_fn is not None else execute_sandbox
    runner(
        config,
        file_map if file_map else None,
        _build_bwrap_command,
        sandbox_name,
        overlay_dirs,
        ephemeral_sandbox_dir,
        **exec_kwargs,
    )


def _is_unsafe_auto_cwd(cwd: Path) -> bool:
    """Return True if ``cwd`` is ``/`` or ``$HOME`` and must not be auto-bound."""
    resolved = cwd.resolve()
    try:
        home_resolved = Path.home().resolve()
    except RuntimeError:
        home_resolved = None
    return resolved == Path("/") or (home_resolved is not None and resolved == home_resolved)


def _print_skipped_cwd_banner(cwd: Path) -> None:
    """Print a colored rounded banner explaining why CWD was not auto-mounted."""
    print_notice_box(
        f"CWD not auto-mounted ({cwd})",
        "Auto-mounting your host home or root directory read-write would",
        "expose host files (~/.ssh, ~/.config, etc.) inside the sandbox.",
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
    enable_join: bool = False,
) -> None:
    """Load a compartment and its base policy, apply overrides, and execute.

    ``bind_cwd`` semantics for compartments:
    - ``True`` (explicit ``--bind-cwd``): always bind CWD read-write.
    - ``False`` (explicit ``--no-bind-cwd``): never bind CWD.
    - ``None`` (default): bind CWD read-write unless the profile disables
      ``process.bind_cwd`` or CWD is ``$HOME`` or ``/`` (safety guard).
    """
    try:
        compartment = load_compartment(compartment_name, base_dir=base_dir)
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
        if config._process_group.get("bind_cwd") is not False:
            if _is_unsafe_auto_cwd(cwd):
                if not quiet and not detach:
                    _print_skipped_cwd_banner(cwd)
            else:
                should_bind_cwd = True

    if should_bind_cwd:
        if not any(bd.path == cwd and not bd.readonly for bd in config.bound_dirs):
            config.bound_dirs.append(BoundDirectory(path=cwd, readonly=False))
        if not config.process.chdir:
            config.process.chdir = str(cwd)

    # Apply read-only protections AFTER RW mounts so they layer strictly RO.
    if config._process_group.get("protect_git"):
        apply_git_protection(config)

    if config._process_group.get("bind_host_path"):
        apply_host_path_binds(config)

    _bind_command_if_host_binary(config)

    for env_spec in bind_env or []:
        if "=" in env_spec:
            var, value = env_spec.split("=", 1)
            config.environment.custom_env_vars[var] = value

    # Configure any remaining non-home persistent overlays under the compartment dir
    overlay_dirs: list[Path] = [host_home_dir] if host_home_dir is not None else []
    non_home_work_dir = compartment.get_dir(base_dir) / ".overlay-work"
    has_non_home_overlay = False
    for overlay in config.overlays:
        if overlay.mode == "persistent" and not overlay.write_dir:
            dest_slug = overlay.dest.strip("/").replace("/", "-") or "root"
            write_dir = compartment.get_dir(base_dir) / "overlays" / dest_slug
            write_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            overlay.write_dir = str(write_dir)
            overlay.work_dir = str(non_home_work_dir)
            overlay_dirs.append(write_dir)
            has_non_home_overlay = True
    if has_non_home_overlay:
        non_home_work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    if not validate_network_filter(config):
        sys.exit(1)

    vfiles = setup_virtual_files(config)
    file_map = vfiles.get_file_map()

    exec_kwargs: dict[str, object] = {
        "detach": detach,
        "use_pty": use_pty,
        "quiet": quiet,
    }
    if enable_join:
        exec_kwargs["enable_join"] = True
    secret_keys = list_compartment_secret_keys(compartment.name, base_dir=base_dir)
    if secret_keys:
        exec_kwargs["secrets_file"] = str(get_secrets_path(compartment.name, base_dir=base_dir))
        exec_kwargs["secret_keys"] = secret_keys
    execute_sandbox(
        config,
        file_map if file_map else None,
        _build_bwrap_command,
        compartment.name,
        overlay_dirs,
        None,
        **exec_kwargs,  # type: ignore[arg-type]
    )


def create_parser() -> argparse.ArgumentParser:
    """Create argument parser for bui-launch."""
    parser = argparse.ArgumentParser(
        prog="bui-launch",
        usage="bui-launch [compartment] [options] -- <command> [args...]",
        description="Fast headless sandbox launcher for bui compartments and profiles.",
    )
    parser.add_argument(
        "target",
        nargs="?",
        metavar="COMPARTMENT",
        help="Compartment name (positional shorthand for --compartment)",
    )
    parser.add_argument(
        "--compartment",
        "-c",
        metavar="NAME",
        help="Named compartment to run inside (uses its policy, home, and overrides)",
    )
    parser.add_argument(
        "--profile",
        metavar="NAME",
        default=None,
        help="Profile name or path (default: compartment's policy, or 'untrusted')",
    )
    parser.add_argument(
        "--sandbox",
        metavar="NAME",
        help="Named persistent sandbox for overlay storage (legacy; prefer compartment)",
    )
    parser.add_argument(
        "--bind",
        "--bind-dir",
        metavar="PATH",
        action="append",
        default=[],
        help="Bind host path read-only (repeatable)",
    )
    parser.add_argument(
        "--bind-rw",
        metavar="PATH",
        action="append",
        default=[],
        help="Bind host path read-write (repeatable)",
    )
    parser.add_argument(
        "--bind-cwd",
        action="store_true",
        default=None,
        help="Bind current working directory read-write (default for compartments unless disabled by profile)",
    )
    parser.add_argument(
        "--no-bind-cwd",
        dest="bind_cwd",
        action="store_false",
        help="Do not automatically bind current working directory in a compartment",
    )
    parser.add_argument(
        "--bind-env",
        metavar="VAR=VALUE",
        action="append",
        default=[],
        help="Set environment variable in sandbox (repeatable)",
    )
    parser.add_argument(
        "--detach",
        "-d",
        action="store_true",
        help="Launch detached in a new session without PTY (for GUI apps and .desktop entries)",
    )
    parser.add_argument(
        "--no-pty",
        action="store_true",
        help="Run in foreground without allocating a PTY",
    )
    parser.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        help="Suppress execution summary header",
    )
    parser.add_argument(
        "--enable-join",
        action="store_true",
        help="Start in-sandbox namespace join helper so `bui shell --join` can enter live namespaces",
    )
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

    if needs_shell_wrap(command):
        if len(command) == 1:
            command = ["/bin/bash", "-c", command[0]]
        else:
            command = ["/bin/bash", "-c", shlex.join(command)]

    cleanup_orphaned_sandboxes()

    bind_paths = [Path(p).expanduser().resolve() for p in args.bind]
    bind_rw_paths = [Path(p).expanduser().resolve() for p in args.bind_rw]
    use_pty = not args.no_pty

    if compartment:
        comp_kwargs: dict[str, object] = {
            "compartment_name": compartment,
            "command": command,
            "profile_override": args.profile,
            "bind_cwd": args.bind_cwd,
            "bind_paths": bind_paths,
            "bind_rw_paths": bind_rw_paths,
            "bind_env": args.bind_env,
            "detach": args.detach,
            "use_pty": use_pty,
            "quiet": args.quiet,
        }
        if args.enable_join:
            comp_kwargs["enable_join"] = True
        run_compartment_command(**comp_kwargs)  # type: ignore[arg-type]
    else:
        prof_kwargs: dict[str, object] = {
            "profile_path": args.profile or "untrusted",
            "command": command,
            "sandbox_name": args.sandbox,
            "bind_cwd": bool(args.bind_cwd),
            "bind_paths": bind_paths,
            "bind_rw_paths": bind_rw_paths,
            "bind_env": args.bind_env,
            "detach": args.detach,
            "use_pty": use_pty,
            "quiet": args.quiet,
        }
        if args.enable_join:
            prof_kwargs["enable_join"] = True
        run_profile_command(**prof_kwargs)  # type: ignore[arg-type]


if __name__ == "__main__":
    main()
