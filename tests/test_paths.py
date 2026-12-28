"""Tests for centralized XDG Base Directory path resolution (T33)."""

from __future__ import annotations

from pathlib import Path

from bui.core import paths


def test_xdg_env_vars_override_defaults(tmp_path, monkeypatch):
    cfg = tmp_path / "cfg"
    state = tmp_path / "state"
    data = tmp_path / "data"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg))
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setenv("XDG_DATA_HOME", str(data))

    assert paths.get_xdg_config_home() == cfg
    assert paths.get_config_dir() == cfg / "bui"
    assert paths.get_policies_dir() == cfg / "bui" / "policies"
    assert paths.get_profiles_dir() == cfg / "bui" / "policies"
    assert paths.get_legacy_profiles_dir() == cfg / "bui" / "profiles"

    assert paths.get_xdg_state_home() == state
    assert paths.get_state_dir() == state / "bui"
    assert paths.get_compartments_dir() == state / "bui" / "compartments"
    assert paths.get_log_file_path() == state / "bui" / "bui.log"

    assert paths.get_xdg_data_home() == data
    assert paths.get_applications_dir() == data / "applications"
    assert paths.get_icons_dir() == data / "icons" / "bui"


def test_relative_or_empty_xdg_vars_fall_back_to_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative/path")
    monkeypatch.setenv("XDG_STATE_HOME", "")
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)

    assert paths.get_xdg_config_home() == tmp_path / ".config"
    assert paths.get_xdg_state_home() == tmp_path / ".local" / "state"
    assert paths.get_xdg_data_home() == tmp_path / ".local" / "share"
    assert paths.get_bin_dir() == tmp_path / ".local" / "bin"
