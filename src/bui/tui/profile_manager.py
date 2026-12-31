"""Profile UI management for the Textual TUI."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING, Callable

from bui.core.profiles import (
    BUI_PROFILES_DIR,
    Profile,
    ProfileError,
    ProfileValidationError,
    resolve_policy,
    validate_config,
    validate_profile_name,
)

if TYPE_CHECKING:
    from textual.app import App

    from bui.core.model import SandboxConfig

log = logging.getLogger(__name__)


class ProfileManager:
    """Manages profile UI operations for the app."""

    def __init__(
        self,
        app: App,
        get_config: Callable[[], SandboxConfig],
        set_config: Callable[[SandboxConfig], None],
        on_status: Callable[[str], None],
        on_config_loaded: Callable[[], None],
        profiles_dir: Path = BUI_PROFILES_DIR,
    ):
        """Initialize the profile manager.

        Args:
            app: The Textual app instance
            get_config: Callback to get the current config
            set_config: Callback to set a new config
            on_status: Callback to display status messages
            on_config_loaded: Callback when a profile is loaded (to sync UI)
            profiles_dir: Directory for profile storage
        """
        self.app = app
        self._get_config = get_config
        self._set_config = set_config
        self._on_status = on_status
        self._on_config_loaded = on_config_loaded
        self.profiles_dir = profiles_dir

    def load_profile(self, profile_path: Path | str) -> None:
        """Load a policy by path or bare name via canonical single-read ``resolve_policy()`` (#275)."""
        try:
            config = self._get_config()
            resolved = resolve_policy(
                str(profile_path),
                command=config.command,
                profiles_dir=self.profiles_dir,
                initialize=False,
                repair_permissions=False,
                materialize_builtin=False,
                validate=True,
            )
            self._set_config(resolved.config)
            self._on_config_loaded()
            if resolved.warnings:
                self._on_status(f"Loaded {resolved.stem} ({len(resolved.warnings)} warning(s))")
            else:
                self._on_status(f"Loaded policy: {resolved.stem}")
        except ProfileValidationError as e:
            self._on_status(f"Policy invalid: {e}")
        except (ProfileError, OSError) as e:
            self._on_status(f"Error loading policy: {e}")

    def save_profile(self, name: str, sync_config: Callable[[], None]) -> bool:
        """Save current config as a policy after validating it.

        Args:
            name: Policy name
            sync_config: Callback to sync config from UI before saving

        Returns:
            True if saved successfully, False if validation or persistence failed.
        """
        if not name:
            self._on_status("Enter a policy name")
            return False
        try:
            safe_name = validate_profile_name(name)
        except ProfileValidationError as e:
            self._on_status(f"Invalid policy name: {e}")
            return False
        # Sync config from UI first
        sync_config()
        config = self._get_config()
        try:
            warnings = validate_config(config, profile_name=safe_name)
        except ProfileValidationError as e:
            self._on_status(f"Cannot save invalid policy: {e}")
            return False
        # Save to file
        try:
            profile = Profile(self.profiles_dir / f"{safe_name}.json")
            profile.save(config)
            if warnings:
                self._on_status(
                    f"Saved policy: {safe_name} ({len(warnings)} warning(s): {'; '.join(warnings)})"
                )
            else:
                self._on_status(f"Saved policy: {safe_name}")
            return True
        except ProfileError as e:
            self._on_status(f"Error saving policy: {e}")
            return False
