"""CLI handler for ``bui profile [name|edit|list|show|delete]``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from bui import BUI_VERSION
from bui.core.default_profiles import (
    ensure_profiles_initialized,
    get_builtin_profile_data,
    list_profiles,
)
from bui.core.profiles import (
    BUI_PROFILES_DIR,
    Profile,
    ProfileError,
    ProfileValidationError,
    deserialize,
    resolve_legacy_policy_path,
    validate_config,
    validate_profile_name,
)


def _resolve_profile_data_and_config(
    name: str,
    *,
    profiles_dir: Path,
) -> tuple[str, dict, object]:
    """Load profile raw JSON dict and ``SandboxConfig`` for ``name``.

    Supports bare profile names (saved on disk or non-deleted built-in starters)
    as well as explicit filesystem paths.
    """
    from bui.core.model import SandboxConfig

    is_bare = "/" not in name and "\\" not in name
    if is_bare:
        stem = validate_profile_name(name)
        ensure_profiles_initialized(profiles_dir)
        path = profiles_dir / f"{stem}.json"
    else:
        path = Path(name).expanduser().resolve()
        stem = path.stem

    if not path.exists() and is_bare:
        legacy_path = resolve_legacy_policy_path(profiles_dir, stem)
        if legacy_path is not None:
            path = legacy_path

    if path.exists():
        raw_text = path.read_text(encoding="utf-8")
        raw_data = json.loads(raw_text)
        profile = Profile(path)
        config, warnings = profile.load(["/bin/bash"])
        for warning in warnings:
            print(f"Warning: {warning}", file=sys.stderr)
        return stem, raw_data, config

    if is_bare and not (profiles_dir / ".defaults" / f"{stem}.json").exists():
        builtin = get_builtin_profile_data(stem)
        if builtin is not None:
            config = deserialize(SandboxConfig, builtin, command=["/bin/bash"])
            warnings = validate_config(config, profile_name=stem)
            for warning in warnings:
                print(f"Warning: {warning}", file=sys.stderr)
            return stem, builtin, config

    raise ProfileError(f"Policy not found: {name}")


def _launch_profile_editor(
    profile_name: str | None = None,
    *,
    profiles_dir: Path,
) -> None:
    """Open ``BubblewrapTUI`` in standalone edit-only profile mode."""
    loaded_name: str | None = None
    loaded_config = None

    if profile_name:
        try:
            loaded_name, _raw, loaded_config = _resolve_profile_data_and_config(
                profile_name,
                profiles_dir=profiles_dir,
            )
        except (ProfileError, ProfileValidationError, ValueError, OSError) as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)

    from bui.tui.app import BubblewrapTUI

    app = BubblewrapTUI(
        ["/bin/bash"],
        version=BUI_VERSION,
        config=loaded_config,
        edit_only=True,
        profile_name=loaded_name,
        profiles_dir=profiles_dir,
    )
    app.run()


def _create_profile_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bui policy",
        description="Open the Policy Editor TUI or list, inspect, and delete policies.",
        epilog=(
            "Examples:\n"
            "  bui policy                   Open the visual Policy Editor TUI\n"
            "  bui policy browser           Edit the 'browser' policy in the TUI\n"
            "  bui policy list              List all available policies\n"
            "  bui policy show ai-cli       Print the JSON definition of 'ai-cli'\n"
            "  bui policy delete my-pol     Delete ~/.config/bui/policies/my-pol.json\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "action_or_name",
        nargs="?",
        metavar="ACTION|NAME",
        help="Subcommand (edit, list, show, delete) or a policy name to edit directly",
    )
    parser.add_argument(
        "name",
        nargs="?",
        metavar="NAME",
        help="Policy name (for edit, show, or delete)",
    )
    return parser


def handle_profile_command(
    argv: list[str],
    *,
    profiles_dir: Path | None = None,
) -> None:
    """Handle ``bui profile [name|edit|list|show|delete]``."""
    target_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR
    parser = _create_profile_parser()
    args = parser.parse_args(argv)

    first = args.action_or_name
    second = args.name

    if first is None:
        _launch_profile_editor(None, profiles_dir=target_dir)
        return

    if first in ("list", "ls"):
        if second is not None:
            parser.error("list does not take a policy name")
        try:
            list_profiles(target_dir)
        except ProfileError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
        return

    if first == "edit":
        _launch_profile_editor(second, profiles_dir=target_dir)
        return

    if first == "show":
        if not second:
            parser.error("show requires a policy name")
        try:
            _stem, raw_data, _cfg = _resolve_profile_data_and_config(
                second,
                profiles_dir=target_dir,
            )
        except (ProfileError, ProfileValidationError, ValueError, OSError) as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
        print(json.dumps(raw_data, indent=2))
        return

    if first in ("delete", "rm"):
        if not second:
            parser.error(f"{first} requires a policy name")
        try:
            stem = validate_profile_name(second)
            ensure_profiles_initialized(target_dir)
        except (ProfileValidationError, ProfileError) as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
        path = target_dir / f"{stem}.json"
        if not path.exists():
            print(f"Error: Saved policy not found: {path}", file=sys.stderr)
            sys.exit(1)
        try:
            Profile(path).delete()
        except ProfileError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
        print(f"Deleted policy: {stem}")
        return

    # Shorthand: `bui profile <name>` opens the editor pre-loaded with <name>
    if second is not None:
        parser.error(f"Unexpected argument: {second}")
    _launch_profile_editor(first, profiles_dir=target_dir)
