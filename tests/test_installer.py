"""Regression coverage for installation, updates, and the untrusted profile."""

import json
import os
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

from bui.core import installer
from bui.core.model import SandboxConfig
from bui.core.model.network_filter import FilterMode, NetworkMode
from bui.core.model.serializers import network_to_args
from bui.core.net.iptables import generate_iptables_rules
from bui.core.profiles import Profile, deserialize, serialize


@pytest.fixture
def install_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    local_bin = home / ".local" / "bin"
    local_bin.mkdir(parents=True)
    (home / ".config" / "bui" / "profiles").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", f"{local_bin}{os.pathsep}{os.environ.get('PATH', '')}")
    return home


@pytest.fixture
def default_profile(install_home):
    installer.create_default_profiles()
    return install_home / ".config" / "bui" / "profiles" / "untrusted.json"


def test_install_refreshes_profile_without_overwriting_managed_binary(
    install_home, default_profile, capfd
):
    install_path = install_home / ".local" / "bin" / "bui"
    install_path.write_text("#!/bin/sh\n# managed by uv tool\n")
    install_path.chmod(0o755)
    profiles_dir = install_home / ".config" / "bui" / "profiles"
    profile_data = json.loads(default_profile.read_text())
    profile_data["_hostname_group"]["_values"]["custom_hostname"] = "my-sandbox"
    default_profile.write_text(json.dumps(profile_data))
    custom_profile = profiles_dir / "custom.json"
    custom_profile.write_text('{"custom": true}')

    installer.do_install("9.9.9")

    assert install_path.read_text() == "#!/bin/sh\n# managed by uv tool\n"
    profile = deserialize(SandboxConfig, json.loads((profiles_dir / "untrusted.json").read_text()))
    assert profile.network_filter.requires_pasta()
    assert profile.network_filter.ip_filter.mode == FilterMode.BLACKLIST
    assert json.loads(default_profile.read_text()) == profile_data
    assert custom_profile.read_text() == '{"custom": true}'
    assert "Configured bui v9.9.9" in capfd.readouterr().out


@pytest.mark.parametrize("source_kind", ["symlink", "hardlink", "download"])
def test_install_with_explicit_source_path(
    install_home, default_profile, tmp_path, source_kind
):
    install_path = install_home / ".local" / "bin" / "bui"
    install_path.write_text("existing executable\n")

    source_path = tmp_path / "source.py"
    if source_kind == "symlink":
        source_path.symlink_to(install_path)
    elif source_kind == "hardlink":
        source_path.hardlink_to(install_path)
    else:
        source_path.write_text("downloaded executable\n")

    installer.do_install("9.9.9", source_path)

    expected = "downloaded executable\n" if source_kind == "download" else "existing executable\n"
    assert install_path.read_text() == expected
    assert install_path.stat().st_mode & 0o777 == 0o755


def test_update_upgrades_via_uv_and_refreshes_profiles(install_home, monkeypatch):
    calls: list[list[str]] = []

    def fake_which(name: str) -> str | None:
        if name == "uv":
            return "/usr/bin/uv"
        if name == "bui":
            return str(install_home / ".local" / "bin" / "bui")
        return None

    def fake_run(cmd: list[str], check: bool = False):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(installer.shutil, "which", fake_which)
    monkeypatch.setattr(installer, "get_latest_version", lambda: "9.9.9")
    monkeypatch.setattr(installer.subprocess, "run", fake_run)

    installer.do_update("0.6.7")

    assert calls == [
        ["uv", "tool", "upgrade", installer.BUI_PACKAGE_NAME],
        [str(install_home / ".local" / "bin" / "bui"), "--install"],
    ]


@pytest.mark.parametrize("failure", ["missing_uv", "upgrade", "refresh"])
def test_failed_update_exits_cleanly(install_home, monkeypatch, capfd, failure):
    def fake_which(name: str) -> str | None:
        if name == "uv":
            return None if failure == "missing_uv" else "/usr/bin/uv"
        if name == "bui":
            return str(install_home / ".local" / "bin" / "bui")
        return None

    def fake_run(cmd: list[str], check: bool = False):
        if failure == "upgrade" and cmd[:3] == ["uv", "tool", "upgrade"]:
            raise subprocess.CalledProcessError(1, cmd)
        if failure == "refresh" and cmd[-1] == "--install":
            raise subprocess.CalledProcessError(1, cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(installer.shutil, "which", fake_which)
    monkeypatch.setattr(installer, "get_latest_version", lambda: "9.9.9")
    monkeypatch.setattr(installer.subprocess, "run", fake_run)

    with pytest.raises(SystemExit) as exc:
        installer.do_update("0.6.7")

    assert exc.value.code == 1
    stderr = capfd.readouterr().err
    if failure == "missing_uv":
        assert "'uv' is required" in stderr
    elif failure == "upgrade":
        assert "Error upgrading via uv" in stderr
    else:
        assert "Error refreshing default profiles" in stderr


def test_profile_update_applies_fixes_and_preserves_edits(default_profile):
    defaults = json.loads(default_profile.read_text())
    previous = deepcopy(defaults)
    previous["_network_group"]["_values"]["network_mode"] = "off"
    previous["_hostname_group"]["_values"]["custom_hostname"] = "old-default"
    del previous["_isolation_group"]["_values"]["seccomp_strict"]
    previous["obsolete_default"] = True
    baseline = default_profile.parent / ".defaults" / "untrusted.json"
    baseline.write_text(json.dumps(previous))

    current = deepcopy(previous)
    current["_hostname_group"]["_values"]["custom_hostname"] = "my-hostname"
    current["_environment_group"]["_values"]["custom_env_vars"]["MY_VAR"] = "my-value"
    current["bound_dirs"].append({"path": "/my/data", "readonly": False})
    del current["_process_group"]["_values"]["chdir"]
    current["my_setting"] = None
    default_profile.write_text(json.dumps(current))

    installer.create_default_profiles()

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
    assert json.loads(default_profile.with_suffix(".json.new").read_text()) == defaults
    assert [profile.name for profile in Profile.list_profiles(default_profile.parent)] == [
        "ai-cli",
        "ai-gui-electron",
        "browser",
        "untrusted",
    ]


def test_profile_update_preserves_edited_rule_lists(default_profile):
    defaults = json.loads(default_profile.read_text())
    previous = deepcopy(defaults)
    previous["_network_group"]["_values"]["ip_cidrs"].remove("fc00::/7")
    baseline = default_profile.parent / ".defaults" / "untrusted.json"
    baseline.write_text(json.dumps(previous))
    current = deepcopy(previous)
    current["_network_group"]["_values"]["ip_cidrs"].append("203.0.113.0/24")
    default_profile.write_text(json.dumps(current))

    installer.create_default_profiles()

    assert json.loads(default_profile.read_text()) == current
    assert "fc00::/7" in json.loads(default_profile.with_suffix(".json.new").read_text())[
        "_network_group"
    ]["_values"]["ip_cidrs"]


def test_profile_edits_survive_successive_updates(default_profile):
    defaults = json.loads(default_profile.read_text())
    current = deepcopy(defaults)
    current["_hostname_group"]["_values"]["custom_hostname"] = "my-hostname"
    default_profile.write_text(json.dumps(current))

    for hostname in ("new-default", "newer-default"):
        updated_defaults = deepcopy(defaults)
        updated_defaults["_hostname_group"]["_values"]["custom_hostname"] = hostname
        installer._update_default_profile(default_profile, updated_defaults)
        assert json.loads(default_profile.read_text()) == current
        baseline = default_profile.parent / ".defaults" / "untrusted.json"
        assert json.loads(baseline.read_text()) == updated_defaults


@pytest.mark.parametrize("profile_text", ['{ "custom": true }\n', "{}\n", "not-json\n", "[]", "null"])
def test_existing_profile_without_history_is_preserved(install_home, capsys, profile_text):
    profile_path = install_home / ".config" / "bui" / "profiles" / "untrusted.json"
    profile_path.write_text(profile_text)

    installer.create_default_profiles()

    assert profile_path.read_text() == profile_text
    assert not (profile_path.parent / ".defaults" / "untrusted.json").exists()
    proposal = json.loads(profile_path.with_suffix(".json.new").read_text())
    assert deserialize(SandboxConfig, proposal).network_filter.requires_pasta()
    assert "Review updated defaults" in capsys.readouterr().out

    # Adopting the suggested defaults establishes history for future updates.
    profile_path.with_suffix(".json.new").replace(profile_path)
    installer.create_default_profiles()
    baseline = profile_path.parent / ".defaults" / "untrusted.json"
    assert json.loads(baseline.read_text()) == proposal


@pytest.mark.parametrize("baseline_text", ["broken-json", "[]", "null"])
def test_invalid_history_preserves_profile(default_profile, baseline_text):
    baseline = default_profile.parent / ".defaults" / "untrusted.json"
    baseline.write_text(baseline_text)
    profile_text = '{ "custom": true }\n'
    default_profile.write_text(profile_text)

    installer.create_default_profiles()

    assert default_profile.read_text() == profile_text
    assert baseline.read_text() == baseline_text
    assert default_profile.with_suffix(".json.new").exists()


def test_reinstall_preserves_profile_formatting(default_profile):
    data = json.loads(default_profile.read_text())
    data["_hostname_group"]["_values"]["custom_hostname"] = "my-hostname"
    profile_text = json.dumps(data, indent=4, sort_keys=True) + "\n"
    default_profile.write_text(profile_text)

    installer.create_default_profiles()

    assert default_profile.read_text() == profile_text


def test_installed_untrusted_activates_network_filtering(untrusted_config):
    # Loading the installer JSON used to silently discard its network_filter
    # object and default to unrestricted --share-net networking.
    nf = untrusted_config.network_filter
    assert nf.mode == NetworkMode.FILTER
    assert nf.ip_filter.mode == FilterMode.BLACKLIST
    assert nf.requires_pasta()
    assert set(nf.ip_filter.cidrs) == {
        "127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12",
        "192.168.0.0/16", "169.254.0.0/16", "fe80::/10", "fc00::/7",
    }
    args = network_to_args(untrusted_config._network_group, nf)
    assert "--unshare-net" in args
    assert "--share-net" not in args

    v4, v6 = generate_iptables_rules(nf)
    for cidr in nf.ip_filter.cidrs:
        rules, tool = (v6, "ip6tables") if ":" in cidr else (v4, "iptables")
        assert f"{tool} -A OUTPUT -d {cidr} -j DROP" in rules
    assert not any(rule.endswith("-A OUTPUT -j DROP") for rule in v4 + v6)


def test_untrusted_filter_survives_profile_save_and_reload(untrusted_config):
    restored = deserialize(SandboxConfig, serialize(untrusted_config))
    assert restored.network_filter == untrusted_config.network_filter
    assert restored.network_filter.requires_pasta()
