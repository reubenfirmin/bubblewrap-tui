"""Unit tests for bui.tui.profile_manager.ProfileManager (T38)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from bui.core.model import SandboxConfig
from bui.core.profiles import Profile, ProfileError
from bui.tui.profile_manager import ProfileManager


def _make_manager(
    tmp_path: Path,
    *,
    initial_config: SandboxConfig | None = None,
) -> tuple[ProfileManager, dict[str, object]]:
    """Build a ProfileManager wired to lightweight in-memory state recorders."""
    state: dict[str, object] = {
        "config": initial_config or SandboxConfig(command=["/bin/bash", "-i"]),
        "statuses": [],
        "loaded_count": 0,
    }

    def get_config() -> SandboxConfig:
        return state["config"]  # type: ignore[return-value]

    def set_config(cfg: SandboxConfig) -> None:
        state["config"] = cfg

    def on_status(msg: str) -> None:
        state["statuses"].append(msg)  # type: ignore[union-attr]

    def on_loaded() -> None:
        state["loaded_count"] = int(state["loaded_count"]) + 1  # type: ignore[arg-type]

    pm = ProfileManager(
        app=None,  # type: ignore[arg-type]
        get_config=get_config,
        set_config=set_config,
        on_status=on_status,
        on_config_loaded=on_loaded,
        profiles_dir=tmp_path / "profiles",
    )
    return pm, state


class TestProfileManagerLoad:
    """Verify ProfileManager.load_profile across valid, warning, and error paths."""

    def test_load_valid_profile_updates_config_and_triggers_callback(self, tmp_path):
        pm, state = _make_manager(tmp_path)
        pm.profiles_dir.mkdir(parents=True)

        saved = SandboxConfig(command=["ignored"])
        saved.hostname.custom_hostname = "loaded-host"
        saved.network.share_net = True
        profile_path = pm.profiles_dir / "dev.json"
        Profile(profile_path).save(saved)

        pm.load_profile(profile_path)

        cfg = state["config"]
        assert isinstance(cfg, SandboxConfig)
        assert cfg.command == ["/bin/bash", "-i"]  # preserves active command
        assert cfg.hostname.custom_hostname == "loaded-host"
        assert cfg.network.share_net is True
        assert state["loaded_count"] == 1
        assert state["statuses"] == ["Loaded profile: dev"]

    def test_load_profile_with_warnings_reports_warning_count(self, tmp_path):
        pm, state = _make_manager(tmp_path)
        pm.profiles_dir.mkdir(parents=True)

        profile_path = pm.profiles_dir / "warn.json"
        profile_path.write_text(json.dumps({
            "_vfs_group": {"_values": {"dev_mode": "bogus-mode"}},
        }))

        pm.load_profile(profile_path)

        cfg = state["config"]
        assert isinstance(cfg, SandboxConfig)
        assert cfg.vfs.dev_mode == "minimal"  # normalized by validate_config
        assert state["loaded_count"] == 1
        assert len(state["statuses"]) == 1  # type: ignore[arg-type]
        assert "warning(s)" in state["statuses"][0]  # type: ignore[index]

    def test_load_invalid_profile_reports_validation_error_without_replacing_config(self, tmp_path):
        initial = SandboxConfig(command=["/bin/sh"])
        pm, state = _make_manager(tmp_path, initial_config=initial)
        pm.profiles_dir.mkdir(parents=True)

        bad_path = pm.profiles_dir / "bad.json"
        bad_path.write_text(json.dumps({
            "_user_group": {"_values": {"uid": 999999}},
        }))

        pm.load_profile(bad_path)

        assert state["config"] is initial
        assert state["loaded_count"] == 0
        assert any("Profile invalid:" in s for s in state["statuses"])  # type: ignore[attr-defined]

    def test_load_corrupt_or_missing_profile_reports_load_error(self, tmp_path):
        initial = SandboxConfig(command=["/bin/sh"])
        pm, state = _make_manager(tmp_path, initial_config=initial)

        pm.load_profile(tmp_path / "does-not-exist.json")
        assert state["config"] is initial
        assert state["loaded_count"] == 0
        assert any("Error loading profile:" in s for s in state["statuses"])  # type: ignore[attr-defined]

        pm.profiles_dir.mkdir(parents=True)
        corrupt = pm.profiles_dir / "corrupt.json"
        corrupt.write_text("{not valid json")
        pm.load_profile(corrupt)
        assert state["loaded_count"] == 0
        assert len(state["statuses"]) == 2  # type: ignore[arg-type]
        assert "Error loading profile:" in state["statuses"][1]  # type: ignore[index]


class TestProfileManagerSave:
    """Verify ProfileManager.save_profile validation, syncing, persistence, and error handling."""

    def test_save_profile_syncs_and_writes_json(self, tmp_path):
        cfg = SandboxConfig(command=["/bin/bash"])
        cfg.hostname.custom_hostname = "saved-box"
        pm, state = _make_manager(tmp_path, initial_config=cfg)

        synced = {"called": False}

        def sync() -> None:
            synced["called"] = True
            cfg.network.share_net = True

        pm.save_profile("work-profile.json", sync)

        assert synced["called"] is True
        out_path = pm.profiles_dir / "work-profile.json"
        assert out_path.is_file()
        loaded, warnings = Profile(out_path).load(["/bin/bash"])
        assert warnings == []
        assert loaded.hostname.custom_hostname == "saved-box"
        assert loaded.network.share_net is True
        assert state["statuses"] == ["Saved profile: work-profile"]

    def test_save_profile_rejects_empty_name(self, tmp_path):
        pm, state = _make_manager(tmp_path)
        synced = {"called": False}

        pm.save_profile("", lambda: synced.__setitem__("called", True))

        assert synced["called"] is False
        assert state["statuses"] == ["Enter a profile name"]
        assert not pm.profiles_dir.exists()

    @pytest.mark.parametrize("bad_name", ["../escape", "sub/dir", ".hidden", "-dash", "a..b"])
    def test_save_profile_rejects_invalid_names(self, tmp_path, bad_name):
        pm, state = _make_manager(tmp_path)
        synced = {"called": False}

        pm.save_profile(bad_name, lambda: synced.__setitem__("called", True))

        assert synced["called"] is False
        assert any("Invalid profile name:" in s for s in state["statuses"])  # type: ignore[attr-defined]

    def test_save_profile_surfaces_profile_error(self, tmp_path):
        pm, state = _make_manager(tmp_path)

        with patch.object(Profile, "save", side_effect=ProfileError("disk full")):
            pm.save_profile("my-prof", lambda: None)

        assert state["statuses"] == ["Error saving profile: disk full"]
