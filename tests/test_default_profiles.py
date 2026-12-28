"""Tests for out-of-the-box starter profiles and silent 3-way default sync."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import pytest

from bui.core.default_profiles import (
    _sync_single_profile,
    build_starter_profiles,
    ensure_profiles_initialized,
)
from bui.core.model import SandboxConfig
from bui.core.model.network_filter import FilterMode, NetworkMode
from bui.core.model.serializers import network_to_args
from bui.core.net.iptables import generate_iptables_rules
from bui.core.profiles import Profile, deserialize, serialize


@pytest.fixture
def seeded_profiles(tmp_path):
    profiles_dir = tmp_path / "profiles"
    assert ensure_profiles_initialized(profiles_dir) is True
    return profiles_dir


@pytest.fixture
def default_profile(seeded_profiles):
    return seeded_profiles / "untrusted.json"


def test_first_run_seeds_starter_profiles_silently(tmp_path, capsys):
    profiles_dir = tmp_path / "fresh" / "profiles"
    assert ensure_profiles_initialized(profiles_dir) is True

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    assert [p.name for p in Profile.list_profiles(profiles_dir)] == [
        "ai-cli",
        "ai-gui-electron",
        "browser",
        "untrusted",
    ]
    assert (profiles_dir / ".defaults" / ".stamp").exists()


def test_upgrade_silently_merges_untouched_fields_and_preserves_user_edits(default_profile, capsys):
    defaults = json.loads(default_profile.read_text())
    previous = deepcopy(defaults)
    previous["_network_group"]["_values"]["network_mode"] = "off"
    previous["_hostname_group"]["_values"]["custom_hostname"] = "old-default"
    del previous["_isolation_group"]["_values"]["seccomp_strict"]
    previous["obsolete_default"] = True

    baseline = default_profile.parent / ".defaults" / "untrusted.json"
    baseline.write_text(json.dumps(previous))
    (default_profile.parent / ".defaults" / ".stamp").write_text("stale-digest")

    current = deepcopy(previous)
    current["_hostname_group"]["_values"]["custom_hostname"] = "my-hostname"
    current["_environment_group"]["_values"]["custom_env_vars"]["MY_VAR"] = "my-value"
    current["bound_dirs"].append({"path": "/my/data", "readonly": False})
    del current["_process_group"]["_values"]["chdir"]
    current["my_setting"] = None
    default_profile.write_text(json.dumps(current))

    ensure_profiles_initialized(default_profile.parent)
    assert capsys.readouterr().out == ""

    updated = json.loads(default_profile.read_text())
    assert updated["_network_group"]["_values"]["network_mode"] == "filter"
    assert updated["_isolation_group"]["_values"]["seccomp_strict"] is True
    assert updated["_hostname_group"]["_values"]["custom_hostname"] == "my-hostname"
    assert updated["_environment_group"] == current["_environment_group"]
    assert updated["bound_dirs"] == current["bound_dirs"]
    assert "chdir" not in updated["_process_group"]["_values"]
    assert "obsolete_default" not in updated
    assert "my_setting" in updated and updated["my_setting"] is None
    assert json.loads(baseline.read_text()) == defaults


def test_upgrade_never_resurrects_deleted_starter_profiles(seeded_profiles):
    browser_path = seeded_profiles / "browser.json"
    browser_path.unlink()
    (seeded_profiles / ".defaults" / ".stamp").write_text("stale-digest")

    ensure_profiles_initialized(seeded_profiles)

    assert not browser_path.exists()
    assert [p.name for p in Profile.list_profiles(seeded_profiles)] == [
        "ai-cli",
        "ai-gui-electron",
        "untrusted",
    ]


def test_upgrade_preserves_edited_rule_lists(default_profile):
    defaults = json.loads(default_profile.read_text())
    previous = deepcopy(defaults)
    previous["_network_group"]["_values"]["ip_cidrs"].remove("fc00::/7")
    baseline = default_profile.parent / ".defaults" / "untrusted.json"
    baseline.write_text(json.dumps(previous))
    (default_profile.parent / ".defaults" / ".stamp").write_text("stale-digest")

    current = deepcopy(previous)
    current["_network_group"]["_values"]["ip_cidrs"].append("203.0.113.0/24")
    default_profile.write_text(json.dumps(current))

    ensure_profiles_initialized(default_profile.parent)
    assert json.loads(default_profile.read_text()) == current


def test_profile_edits_survive_successive_updates(default_profile):
    defaults = json.loads(default_profile.read_text())
    baseline = default_profile.parent / ".defaults" / "untrusted.json"
    current = deepcopy(defaults)
    current["_hostname_group"]["_values"]["custom_hostname"] = "my-hostname"
    default_profile.write_text(json.dumps(current))

    for hostname in ("new-default", "newer-default"):
        updated_defaults = deepcopy(defaults)
        updated_defaults["_hostname_group"]["_values"]["custom_hostname"] = hostname
        _sync_single_profile(default_profile, baseline, updated_defaults)
        assert json.loads(default_profile.read_text()) == current
        assert json.loads(baseline.read_text()) == updated_defaults


@pytest.mark.parametrize("profile_text", ['{ "custom": true }\n', "{}\n", "not-json\n", "[]", "null"])
def test_existing_profile_without_history_is_preserved(tmp_path, profile_text):
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    profile_path = profiles_dir / "untrusted.json"
    profile_path.write_text(profile_text)

    ensure_profiles_initialized(profiles_dir)

    assert profile_path.read_text() == profile_text
    assert not (profiles_dir / ".defaults").exists()


@pytest.mark.parametrize("baseline_text", ["broken-json", "[]", "null"])
def test_invalid_history_preserves_profile(default_profile, baseline_text):
    baseline = default_profile.parent / ".defaults" / "untrusted.json"
    baseline.write_text(baseline_text)
    (default_profile.parent / ".defaults" / ".stamp").write_text("stale-digest")
    profile_text = '{ "custom": true }\n'
    default_profile.write_text(profile_text)

    ensure_profiles_initialized(default_profile.parent)

    assert default_profile.read_text() == profile_text
    assert baseline.read_text() == baseline_text


def test_unchanged_sync_preserves_profile_formatting(default_profile):
    data = json.loads(default_profile.read_text())
    data["_hostname_group"]["_values"]["custom_hostname"] = "my-hostname"
    profile_text = json.dumps(data, indent=4, sort_keys=True) + "\n"
    default_profile.write_text(profile_text)
    (default_profile.parent / ".defaults" / ".stamp").write_text("stale-digest")

    ensure_profiles_initialized(default_profile.parent)
    assert default_profile.read_text() == profile_text


def test_seeded_untrusted_activates_network_filtering(untrusted_config):
    nf = untrusted_config.network_filter
    assert nf.mode == NetworkMode.FILTER
    assert nf.ip_filter.mode == FilterMode.BLACKLIST
    assert nf.requires_pasta()
    assert set(nf.ip_filter.cidrs) == {
        "127.0.0.0/8", "::1/128",
        "0.0.0.0/8", "::/128",
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16", "fe80::/10",
        "fc00::/7",
        "224.0.0.0/4", "255.255.255.255/32", "ff00::/8",
        "64:ff9b::/96", "64:ff9b:1::/48", "::ffff:0.0.0.0/96",
        "fec0::/10", "2002::/16", "2001::/32",
        "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4",
    }
    args = network_to_args(untrusted_config.network, nf)
    assert "--unshare-net" in args
    assert "--share-net" not in args

    v4, v6 = generate_iptables_rules(nf)
    for cidr in nf.ip_filter.cidrs:
        rules, tool = (v6, "ip6tables") if ":" in cidr else (v4, "iptables")
        assert f"{tool} -A OUTPUT -d {cidr} -j DROP" in rules
    assert not any(rule.endswith("-A OUTPUT -j DROP") for rule in v4 + v6)


def test_starter_profiles_differentiate_intra_compartment_loopback():
    """ai-cli and ai-gui-electron allow compartment-internal lo; untrusted and browser block it."""
    starters = build_starter_profiles()

    for name in ("untrusted", "browser"):
        cidrs = starters[name]["_network_group"]["_values"]["ip_cidrs"]
        assert "127.0.0.0/8" in cidrs
        assert "::1/128" in cidrs

    for name in ("ai-cli", "ai-gui-electron"):
        cfg = deserialize(SandboxConfig, starters[name], command=["/bin/true"])
        nf = cfg.network_filter
        assert "127.0.0.0/8" not in nf.ip_filter.cidrs
        assert "::1/128" not in nf.ip_filter.cidrs
        # RFC1918 / link-local / CGNAT / metadata remain blocked
        assert "10.0.0.0/8" in nf.ip_filter.cidrs
        assert "192.168.0.0/16" in nf.ip_filter.cidrs
        assert "169.254.0.0/16" in nf.ip_filter.cidrs

        v4, v6 = generate_iptables_rules(nf)
        assert "iptables -A OUTPUT -o lo -j ACCEPT" in v4
        assert "ip6tables -A OUTPUT -o lo -j ACCEPT" in v6
        assert "iptables -A OUTPUT -d 127.0.0.0/8 -j DROP" not in v4
        assert "ip6tables -A OUTPUT -d ::1/128 -j DROP" not in v6


def test_untrusted_filter_survives_profile_save_and_reload(untrusted_config):
    restored = deserialize(SandboxConfig, serialize(untrusted_config))
    assert restored.network_filter == untrusted_config.network_filter
    assert restored.network_filter.requires_pasta()


def test_list_available_profile_names_includes_builtins_when_dir_preexisted(tmp_path):
    from bui.core.default_profiles import (
        list_available_profile_names,
        materialize_builtin_profile,
    )
    from bui.core.launch import load_profile
    from unittest.mock import patch

    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    # Pre-existing profiles dir without .defaults/, containing only ai-cli + one custom profile
    (profiles_dir / "ai-cli.json").write_text('{"custom_marker": true}')
    (profiles_dir / "my-dev.json").write_text("{}")

    names = list_available_profile_names(profiles_dir)
    assert names == ["ai-cli", "ai-gui-electron", "browser", "my-dev", "untrusted"]
    # Existing user file untouched
    assert json.loads((profiles_dir / "ai-cli.json").read_text()) == {"custom_marker": True}

    # Loading a built-in profile not yet on disk works via built-in fallback
    with patch("bui.core.launch.BUI_PROFILES_DIR", profiles_dir):
        cfg = load_profile("browser", ["firefox"])
        assert cfg.desktop.allow_display is True
        assert cfg.desktop.allow_dbus is True

    # Materializing creates missing built-in without clobbering existing ones
    browser_path = materialize_builtin_profile("browser", profiles_dir)
    assert browser_path == profiles_dir / "browser.json"
    assert browser_path.exists()
    materialize_builtin_profile("ai-cli", profiles_dir)
    assert json.loads((profiles_dir / "ai-cli.json").read_text()) == {"custom_marker": True}


def test_legacy_profiles_dir_migrates_once_and_refuses_symlink(tmp_path):
    """#213: Atomically migrate user-owned legacy profiles/ to policies/, preserving customizations and deleted starters."""
    cfg_root = tmp_path / "bui"
    legacy_dir = cfg_root / "profiles"
    policies_dir = cfg_root / "policies"

    # Seed legacy dir with a custom policy and delete one starter (browser)
    ensure_profiles_initialized(legacy_dir)
    (legacy_dir / "custom.json").write_text(json.dumps({"_user_group": {"_values": {"uid": 1234}}}))
    (legacy_dir / "browser.json").unlink()

    ensure_profiles_initialized(policies_dir)
    assert policies_dir.is_dir()
    assert not legacy_dir.exists()
    assert (policies_dir / "custom.json").is_file()
    assert json.loads((policies_dir / "custom.json").read_text())["_user_group"]["_values"]["uid"] == 1234
    assert not (policies_dir / "browser.json").exists()
    assert (policies_dir / ".defaults" / "browser.json").exists()

    # Symlinked legacy profiles/ dir must NOT be migrated and must fail closed without seeding policies/
    from bui.core.profiles import LegacyPolicyMigrationError

    cfg2 = tmp_path / "bui2"
    cfg2.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "custom.json").write_text("{}")
    (cfg2 / "profiles").symlink_to(outside)
    with pytest.raises(LegacyPolicyMigrationError, match="untrusted legacy profiles directory"):
        ensure_profiles_initialized(cfg2 / "policies")
    assert (cfg2 / "profiles").is_symlink()
    assert (outside / "custom.json").exists()
    assert not (cfg2 / "policies").exists()


def test_resolve_legacy_policy_path_fallback_and_symlink_rejection(tmp_path):
    """#213: Read-only fallback finds regular legacy files in sibling profiles/ when policies/ exists."""
    from bui.cli.profiles import _resolve_profile_data_and_config
    from bui.core.profiles import resolve_legacy_policy_path

    cfg_root = tmp_path / "bui"
    policies_dir = cfg_root / "policies"
    legacy_dir = cfg_root / "profiles"
    policies_dir.mkdir(parents=True, mode=0o700)
    legacy_dir.mkdir(parents=True, mode=0o700)
    custom = legacy_dir / "legacy-only.json"
    custom.write_text(json.dumps({"_hostname_group": {"_values": {"custom_hostname": "old-host"}}}))

    assert resolve_legacy_policy_path(policies_dir, "legacy-only") == custom
    stem, _raw, cfg = _resolve_profile_data_and_config("legacy-only", profiles_dir=policies_dir)
    assert stem == "legacy-only"
    assert cfg.hostname.custom_hostname == "old-host"

    # Symlinked file inside legacy dir is rejected
    secret = tmp_path / "secret.json"
    secret.write_text("{}")
    (legacy_dir / "link-pol.json").symlink_to(secret)
    assert resolve_legacy_policy_path(policies_dir, "link-pol") is None
