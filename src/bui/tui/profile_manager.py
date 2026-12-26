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

    def load_profile(self, profile_path: Path) -> None:
        """Load a profile from file."""
        try:
            config = self._get_config()
            profile = Profile(profile_path)
            new_config, warnings = profile.load(config.command)
            self._set_config(new_config)
            self._on_config_loaded()
            # Show warnings if any, otherwise success message
            if warnings:
                self._on_status(f"Loaded {profile.name} ({len(warnings)} warning(s))")
            else:
                self._on_status(f"Loaded profile: {profile.name}")
        except ProfileValidationError as e:
            self._on_status(f"Profile invalid: {e}")
        except (ProfileError, OSError) as e:
            self._on_status(f"Error loading profile: {e}")

    def save_profile(self, name: str, sync_config: Callable[[], None]) -> None:
        """Save current config as a profile.

        Args:
            name: Profile name
            sync_config: Callback to sync config from UI before saving
        """
        if not name:
            self._on_status("Enter a profile name")
            return
        try:
            safe_name = validate_profile_name(name)
        except ProfileValidationError as e:
            self._on_status(f"Invalid profile name: {e}")
            return
        # Sync config from UI first
        sync_config()
        # Save to file
        try:
            profile = Profile(self.profiles_dir / f"{safe_name}.json")
            profile.save(self._get_config())
            self._on_status(f"Saved profile: {safe_name}")
        except ProfileError as e:
            self._on_status(f"Error saving profile: {e}")
