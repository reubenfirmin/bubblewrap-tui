"""Tests for profile serialization and validation."""

import json
from pathlib import Path

import pytest

from bui.core.model import (
    BoundDirectory,
    OverlayConfig,
    SandboxConfig,
)
from bui.core.profiles import (
    Profile,
    ProfileError,
    ProfileValidationError,
    deserialize,
    serialize,
    validate_config,
)


from helpers.config import make_config
import os
import stat
from unittest.mock import patch
from bui.core.compartments.lifecycle import destroy_compartment
from bui.core.compartments.secrets import get_secrets_path, set_compartment_secret, write_scoped_secrets_file
from bui.core.compartments.storage import clone_compartment, create_compartment, reset_compartment
from bui.core.default_profiles import ensure_profiles_initialized
from bui.core.model import SandboxConfig
from bui.core.profiles import Profile


class TestSerialize:
    """Test serialize() function."""

    def test_serialize_minimal_config(self, minimal_config):
        """Minimal config serializes to dict."""
        data = serialize(minimal_config)
        assert isinstance(data, dict)
        # Command is excluded from serialization
        assert "command" not in data

    def test_serialize_preserves_basic_types(self):
        """Basic types are preserved."""
        config = make_config(
            environment={"clear_env": True},
        )
        config.hostname.custom_hostname = "test-host"
        data = serialize(config)
        assert "_environment_group" in data
        assert data["_environment_group"]["_values"]["clear_env"] is True
        assert data["_hostname_group"]["_values"]["custom_hostname"] == "test-host"

    def test_serialize_sets_to_lists(self):
        """Sets are serialized as lists."""
        config = make_config(
            environment={"keep_env_vars": {"PATH", "HOME"}},
        )
        data = serialize(config)
        # Sets become lists
        env_data = data["_environment_group"]["_values"]
        assert isinstance(env_data["keep_env_vars"], list)
        assert set(env_data["keep_env_vars"]) == {"PATH", "HOME"}

    def test_serialize_paths_to_strings(self):
        """Paths are serialized as strings."""
        config = make_config(
            bound_dirs=[BoundDirectory(path=Path("/home/user"), readonly=True)],
        )
        data = serialize(config)
        assert isinstance(data["bound_dirs"][0]["path"], str)
        assert data["bound_dirs"][0]["path"] == "/home/user"

    def test_serialize_dicts(self):
        """Dicts are preserved."""
        config = make_config(
            environment={"custom_env_vars": {"FOO": "bar", "BAZ": "qux"}},
        )
        data = serialize(config)
        env_data = data["_environment_group"]["_values"]
        assert env_data["custom_env_vars"] == {"FOO": "bar", "BAZ": "qux"}

    def test_serialize_nested_configs(self, full_config):
        """Nested configs are serialized recursively."""
        data = serialize(full_config)
        # Check nested structures (group-based)
        assert "_vfs_group" in data
        assert "_isolation_group" in data
        assert "_process_group" in data
        assert "_environment_group" in data
        assert "_network_group" in data
        assert "_desktop_group" in data

    def test_serialize_overlays(self):
        """Overlays are serialized correctly."""
        config = make_config(
            overlays=[
                OverlayConfig(source="/src", dest="/dest", mode="tmpfs"),
                OverlayConfig(
                    source="/src2",
                    dest="/dest2",
                    mode="persistent",
                    write_dir="/writes",
                ),
            ],
        )
        data = serialize(config)
        assert len(data["overlays"]) == 2
        assert data["overlays"][0]["mode"] == "tmpfs"
        assert data["overlays"][1]["mode"] == "persistent"
        assert data["overlays"][1]["write_dir"] == "/writes"


class TestDeserialize:
    """Test deserialize() function."""

    def test_deserialize_minimal(self):
        """Deserialize minimal data."""
        data = {
            "_vfs_group": {"_values": {"dev_mode": "minimal"}},
        }
        config = deserialize(SandboxConfig, data, command=["bash"])
        assert config.command == ["bash"]
        assert config.vfs.dev_mode == "minimal"

    def test_deserialize_sets(self):
        """Lists deserialize to sets where expected."""
        data = {
            "_environment_group": {
                "_values": {"keep_env_vars": ["PATH", "HOME"]},
            },
        }
        config = deserialize(SandboxConfig, data, command=["bash"])
        assert isinstance(config.environment.keep_env_vars, set)
        assert config.environment.keep_env_vars == {"PATH", "HOME"}

    def test_deserialize_paths(self):
        """Strings deserialize to Paths where expected."""
        data = {
            "bound_dirs": [
                {"path": "/home/user/docs", "readonly": True},
            ],
        }
        config = deserialize(SandboxConfig, data, command=["bash"])
        assert len(config.bound_dirs) == 1
        assert isinstance(config.bound_dirs[0].path, Path)
        assert config.bound_dirs[0].path == Path("/home/user/docs")

    def test_deserialize_nested_configs(self):
        """Nested configs are deserialized."""
        data = {
            "_user_group": {
                "_values": {
                    "unshare_user": True,
                    "uid": 1000,
                    "gid": 1000,
                },
            },
            "_isolation_group": {
                "_values": {
                    "unshare_ipc": True,
                },
            },
        }
        config = deserialize(SandboxConfig, data, command=["bash"])
        assert config.user.unshare_user is True
        assert config.namespace.unshare_ipc is True
        assert config.user.uid == 1000
        assert config.user.gid == 1000


class TestRoundTrip:
    """Test serialize -> deserialize round-trip."""

    def test_roundtrip_minimal(self, minimal_config):
        """Minimal config survives round-trip."""
        data = serialize(minimal_config)
        restored = deserialize(SandboxConfig, data, command=minimal_config.command)
        # Compare key fields
        assert restored.command == minimal_config.command

    def test_roundtrip_full(self, full_config):
        """Full config survives round-trip."""
        data = serialize(full_config)
        restored = deserialize(SandboxConfig, data, command=full_config.command)

        # Compare command
        assert restored.command == full_config.command

        # Compare VFS
        assert restored.vfs.dev_mode == full_config.vfs.dev_mode
        assert restored.vfs.mount_proc == full_config.vfs.mount_proc
        assert restored.vfs.mount_tmp == full_config.vfs.mount_tmp
        assert restored.vfs.tmpfs_size == full_config.vfs.tmpfs_size

        # Compare user
        assert restored.user.unshare_user == full_config.user.unshare_user
        assert restored.user.uid == full_config.user.uid
        assert restored.user.gid == full_config.user.gid

        # Compare namespace
        assert restored.namespace.unshare_pid == full_config.namespace.unshare_pid
        assert restored.namespace.unshare_ipc == full_config.namespace.unshare_ipc

        # Compare process
        assert restored.process.chdir == full_config.process.chdir

        # Compare environment
        assert restored.environment.clear_env == full_config.environment.clear_env
        assert (
            restored.environment.keep_env_vars == full_config.environment.keep_env_vars
        )

        # Compare hostname
        assert (
            restored.hostname.custom_hostname
            == full_config.hostname.custom_hostname
        )
        assert (
            restored.environment.custom_env_vars
            == full_config.environment.custom_env_vars
        )

        # Compare bound_dirs
        assert len(restored.bound_dirs) == len(full_config.bound_dirs)
        for r, o in zip(restored.bound_dirs, full_config.bound_dirs):
            assert r.path == o.path
            assert r.readonly == o.readonly

        # Compare overlays
        assert len(restored.overlays) == len(full_config.overlays)
        for r, o in zip(restored.overlays, full_config.overlays):
            assert r.source == o.source
            assert r.dest == o.dest
            assert r.mode == o.mode
            assert r.write_dir == o.write_dir

        # Compare drop_caps
        assert restored.drop_caps == full_config.drop_caps

        # Compare network filter
        assert restored.network.hostname_mode == "whitelist"
        assert restored.network.hostname_hosts == ["github.com", "registry.npmjs.org"]
        assert restored.network.expose_ports == [8080]
        assert restored.network.host_ports == [5432, 6379]

        # Verify computed network_filter property works
        nf = restored.network_filter
        assert nf.hostname_filter.hosts == ["github.com", "registry.npmjs.org"]
        assert nf.port_forwarding.expose_ports == [8080]
        assert nf.port_forwarding.host_ports == [5432, 6379]


class TestValidateConfig:
    """Test validate_config() function."""

    def test_valid_config_no_warnings(self, minimal_config):
        """Valid minimal config produces no warnings."""
        warnings = validate_config(minimal_config)
        assert warnings == []

    def test_invalid_uid_raises(self):
        """UID outside 0-65535 raises ProfileValidationError."""
        config = make_config(user={"uid": 70000})
        with pytest.raises(ProfileValidationError) as exc_info:
            validate_config(config)
        assert "Invalid UID" in str(exc_info.value)
        assert "70000" in str(exc_info.value)

    def test_invalid_gid_raises(self):
        """GID outside 0-65535 raises ProfileValidationError."""
        config = make_config(user={"gid": -1})
        with pytest.raises(ProfileValidationError) as exc_info:
            validate_config(config)
        assert "Invalid GID" in str(exc_info.value)

    def test_valid_uid_gid_edge_cases(self):
        """Valid edge case UIDs/GIDs don't raise."""
        # UID 0 (root)
        config = make_config(user={"uid": 0, "gid": 0})
        warnings = validate_config(config)
        assert warnings == []

        # UID 65535 (max)
        config = make_config(user={"uid": 65535, "gid": 65535})
        warnings = validate_config(config)
        assert warnings == []

    def test_unknown_dev_mode_warns_and_fixes(self):
        """Unknown dev_mode produces warning and is fixed."""
        config = make_config(filesystem={"dev_mode": "invalid"})
        warnings = validate_config(config)
        assert any("dev_mode" in w for w in warnings)
        # Should be fixed to minimal
        assert config.vfs.dev_mode == "minimal"

    def test_valid_dev_modes(self):
        """Valid dev_modes produce no warnings."""
        for mode in ["none", "minimal", "full"]:
            config = make_config(filesystem={"dev_mode": mode})
            warnings = validate_config(config)
            assert not any("dev_mode" in w for w in warnings)

    def test_unknown_overlay_mode_warns_and_fixes(self):
        """Unknown overlay mode produces warning and is fixed."""
        config = make_config(
            overlays=[OverlayConfig(source="/src", dest="/dest", mode="invalid")],
        )
        warnings = validate_config(config)
        assert any("unknown mode" in w for w in warnings)
        assert config.overlays[0].mode == "tmpfs"

    def test_persistent_overlay_without_write_dir_is_valid(self):
        """Persistent overlay without write_dir is valid (resolved by compartments or ephemeral profile runs)."""
        config = make_config(
            overlays=[
                OverlayConfig(source="/src", dest="/dest", mode="persistent", write_dir="")
            ],
        )
        warnings = validate_config(config)
        assert not any("write_dir" in w for w in warnings)

    def test_nonexistent_bound_dir_warns(self, tmp_path):
        """Non-existent bound directory produces warning."""
        nonexistent = tmp_path / "does_not_exist"
        config = make_config(
            bound_dirs=[BoundDirectory(path=nonexistent, readonly=True)],
        )
        warnings = validate_config(config)
        assert any("does not exist" in w for w in warnings)

    def test_existing_bound_dir_no_warning(self, tmp_path):
        """Existing bound directory produces no warning."""
        existing = tmp_path / "exists"
        existing.mkdir()
        config = make_config(
            bound_dirs=[BoundDirectory(path=existing, readonly=True)],
        )
        warnings = validate_config(config)
        # Should have no warnings about the existing directory
        assert not any("does not exist" in w for w in warnings)


class TestProfile:
    """Test Profile class."""

    def test_profile_name(self, tmp_profile):
        """Profile name is the filename stem."""
        profile_path = tmp_profile / "my-profile.json"
        profile = Profile(profile_path)
        assert profile.name == "my-profile"

    def test_save_and_load(self, tmp_profile, minimal_config):
        """Profile can be saved and loaded."""
        profile_path = tmp_profile / "test.json"
        profile = Profile(profile_path)

        # Save
        profile.save(minimal_config)
        assert profile_path.exists()

        # Load
        loaded, warnings = profile.load(["bash"])
        assert loaded.command == ["bash"]
        assert warnings == []

    def test_save_creates_parent_dirs(self, tmp_path):
        """Save creates parent directories if needed."""
        deep_path = tmp_path / "a" / "b" / "c" / "profile.json"
        profile = Profile(deep_path)
        config = SandboxConfig(command=["bash"])
        profile.save(config)
        assert deep_path.exists()

    def test_load_with_different_command(self, tmp_profile, full_config):
        """Load uses provided command, not saved one."""
        profile_path = tmp_profile / "test.json"
        profile = Profile(profile_path)
        profile.save(full_config)

        # Load with different command
        loaded, _ = profile.load(["different", "command"])
        assert loaded.command == ["different", "command"]

    def test_load_validates(self, tmp_profile):
        """Load validates the config."""
        profile_path = tmp_profile / "invalid.json"
        # Write invalid JSON directly
        data = {
            "_user_group": {"_values": {"uid": 999999}},  # Invalid UID
        }
        profile_path.write_text(json.dumps(data))

        profile = Profile(profile_path)
        with pytest.raises(ProfileValidationError):
            profile.load(["bash"])

    def test_delete(self, tmp_profile, minimal_config):
        """Profile can be deleted."""
        profile_path = tmp_profile / "to-delete.json"
        profile = Profile(profile_path)
        profile.save(minimal_config)
        assert profile_path.exists()

        profile.delete()
        assert not profile_path.exists()

    def test_list_profiles(self, tmp_profile, minimal_config):
        """List profiles in directory."""
        # Create some profiles
        for name in ["profile-a", "profile-b", "profile-c"]:
            Profile(tmp_profile / f"{name}.json").save(minimal_config)

        profiles = Profile.list_profiles(tmp_profile)
        names = [p.name for p in profiles]
        assert "profile-a" in names
        assert "profile-b" in names
        assert "profile-c" in names

    def test_list_profiles_empty_dir(self, tmp_path):
        """List profiles returns empty for empty dir."""
        empty_dir = tmp_path / "empty"
        empty_dir.mkdir()
        profiles = Profile.list_profiles(empty_dir)
        assert profiles == []

    def test_list_profiles_nonexistent_dir(self, tmp_path):
        """List profiles returns empty for nonexistent dir."""
        nonexistent = tmp_path / "does_not_exist"
        profiles = Profile.list_profiles(nonexistent)
        assert profiles == []

    def test_list_profiles_sorted(self, tmp_profile, minimal_config):
        """List profiles returns sorted by name."""
        for name in ["zebra", "alpha", "middle"]:
            Profile(tmp_profile / f"{name}.json").save(minimal_config)

        profiles = Profile.list_profiles(tmp_profile)
        names = [p.name for p in profiles]
        assert names == sorted(names)

    def test_load_corrupted_json_raises_profile_error(self, tmp_profile):
        """Load raises ProfileError for corrupted JSON."""
        profile_path = tmp_profile / "corrupted.json"
        profile_path.write_text("invalid json{")

        profile = Profile(profile_path)
        with pytest.raises(ProfileError) as exc_info:
            profile.load(["bash"])
        assert "Corrupted policy" in str(exc_info.value)

    def test_load_unreadable_file_raises_profile_error(self, tmp_profile):
        """Load raises ProfileError for unreadable file."""
        profile_path = tmp_profile / "unreadable.json"
        profile_path.write_text("{}")
        profile_path.chmod(0o000)

        try:
            profile = Profile(profile_path)
            with pytest.raises(ProfileError) as exc_info:
                profile.load(["bash"])
            assert "Failed to read policy" in str(exc_info.value)
        finally:
            # Restore permissions for cleanup
            profile_path.chmod(0o644)

    def test_save_to_readonly_dir_raises_profile_error(self, tmp_path):
        """Save raises ProfileError when directory is read-only."""
        readonly_dir = tmp_path / "readonly"
        readonly_dir.mkdir(mode=0o500)

        try:
            profile = Profile(readonly_dir / "profile.json")
            config = SandboxConfig(command=["bash"])
            with pytest.raises(ProfileError) as exc_info:
                profile.save(config)
            assert "Failed to save policy" in str(exc_info.value)
        finally:
            # Restore permissions for cleanup
            readonly_dir.chmod(0o755)


class TestProfileSecurityValidation:
    """Regression tests for #169: JSON profile field validation and profile-name path traversal."""

    @pytest.mark.parametrize("bad_name", ["", "../escape", "a/b", ".hidden", "foo..bar", "-bad"])
    def test_validate_profile_name_rejects_traversal(self, bad_name):
        from bui.core.profiles import validate_profile_name

        with pytest.raises(ProfileValidationError):
            validate_profile_name(bad_name)

    def test_profile_delete_cli_and_manager_save_block_traversal(self, tmp_path):
        from bui.cli.profiles import handle_profile_command
        from bui.tui.profile_manager import ProfileManager

        victim = tmp_path / "victim.json"
        victim.write_text('{"keep": true}')
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir()

        with pytest.raises(SystemExit) as exc:
            handle_profile_command(["delete", "../victim"], profiles_dir=profiles_dir)
        assert exc.value.code == 1
        assert victim.exists()

        statuses: list[str] = []
        pm = ProfileManager(
            app=None,  # type: ignore[arg-type]
            get_config=lambda: SandboxConfig(command=["bash"]),
            set_config=lambda _c: None,
            on_status=statuses.append,
            on_config_loaded=lambda: None,
            profiles_dir=profiles_dir,
        )
        pm.save_profile("../pwn", lambda: None)
        assert not (tmp_path / "pwn.json").exists()
        assert any("Invalid policy name" in s for s in statuses)

    def test_validate_config_rejects_crafted_profile_fields(self):
        from bui.core.profiles import validate_config

        # /etc/passwd newline injection / traversal in username
        cfg_user = SandboxConfig(command=["bash"])
        cfg_user.user.username = "bob:x:0:0::/root:/bin/sh\nevil"
        with pytest.raises(ProfileValidationError, match="Invalid username"):
            validate_config(cfg_user)

        cfg_user2 = SandboxConfig(command=["bash"])
        cfg_user2.user.username = "../etc"
        with pytest.raises(ProfileValidationError, match="Invalid username"):
            validate_config(cfg_user2)

        # Invalid hostname
        cfg_host = SandboxConfig(command=["bash"])
        cfg_host.hostname.custom_hostname = "bad host;id"
        with pytest.raises(ProfileValidationError, match="Invalid hostname"):
            validate_config(cfg_host)

        # Invalid tmpfs_size
        cfg_tmp = SandboxConfig(command=["bash"])
        cfg_tmp.vfs.tmpfs_size = "100M;rm -rf /"
        with pytest.raises(ProfileValidationError, match="Invalid tmpfs_size"):
            validate_config(cfg_tmp)

        # Invalid tasks_max
        cfg_tasks = SandboxConfig(command=["bash"])
        cfg_tasks.process.tasks_max = "512\nExecStart=/bin/sh"
        with pytest.raises(ProfileValidationError, match="Invalid tasks_max"):
            validate_config(cfg_tasks)

        # Invalid D-Bus talk / call rules
        cfg_dbus = SandboxConfig(command=["bash"])
        cfg_dbus.desktop.dbus_talk = ["--talk=org.freedesktop.systemd1"]
        with pytest.raises(ProfileValidationError, match="Invalid D-Bus"):
            validate_config(cfg_dbus)

        cfg_call = SandboxConfig(command=["bash"])
        cfg_call.desktop.dbus_call = ["not-a-valid-call"]
        with pytest.raises(ProfileValidationError, match="Invalid D-Bus call"):
            validate_config(cfg_call)

        # Loopback / unspecified / multicast network.dns_server rejected (#201)
        for bad_dns in ("127.0.0.1", "::1", "0.0.0.0", "::", "224.0.0.1"):
            cfg_dns = SandboxConfig(command=["bash"])
            cfg_dns.network.dns_server = bad_dns
            with pytest.raises(ProfileValidationError, match="not allowed"):
                validate_config(cfg_dns)


class TestSingleReadPolicyResolution:
    """Regression tests for single-read resolve_policy and ProfileManager reuse (#275)."""

    def test_resolve_policy_reads_file_once_under_concurrent_save(self, tmp_path, monkeypatch):
        """resolve_policy reads a policy JSON file once so concurrent saves cannot split raw/config views."""
        from bui.core.profiles import Profile, resolve_policy

        policy_dir = tmp_path / "policies"
        policy_dir.mkdir(mode=0o700)

        cfg_v1 = SandboxConfig(command=["bash"])
        cfg_v1.hostname.custom_hostname = "v1-host"
        profile_path = policy_dir / "race.json"
        Profile(profile_path).save(cfg_v1)

        cfg_v2 = SandboxConfig(command=["bash"])
        cfg_v2.hostname.custom_hostname = "v2-host"

        real_read_text = Path.read_text
        read_count = 0

        def _counting_read_text(self, *args, **kwargs):
            nonlocal read_count
            if self.resolve() == profile_path.resolve():
                read_count += 1
                data = real_read_text(self, *args, **kwargs)
                # Mutate file on disk immediately after the first read; a second read would see v2-host.
                Profile(profile_path).save(cfg_v2)
                return data
            return real_read_text(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _counting_read_text)

        resolved = resolve_policy("race", command=["bash"], profiles_dir=policy_dir, initialize=False)
        assert read_count == 1
        assert resolved.config.hostname.custom_hostname == "v1-host"
        assert resolved.raw_data["_hostname_group"]["_values"]["custom_hostname"] == "v1-host"

    def test_profile_manager_load_profile_uses_canonical_resolver(self, tmp_path):
        """ProfileManager.load_profile delegates bare-name and path lookup to resolve_policy."""
        from bui.core.profiles import Profile
        from bui.tui.profile_manager import ProfileManager

        policy_dir = tmp_path / "policies"
        policy_dir.mkdir(mode=0o700)

        cfg = SandboxConfig(command=["bash"])
        cfg.hostname.custom_hostname = "picker-host"
        Profile(policy_dir / "picker.json").save(cfg)

        state = {"config": SandboxConfig(command=["bash"]), "loaded": 0, "statuses": []}
        pm = ProfileManager(
            app=None,  # type: ignore[arg-type]
            get_config=lambda: state["config"],
            set_config=lambda c: state.__setitem__("config", c),
            on_status=lambda msg: state["statuses"].append(msg),
            on_config_loaded=lambda: state.__setitem__("loaded", state["loaded"] + 1),
            profiles_dir=policy_dir,
        )
        pm.load_profile("picker")
        assert state["loaded"] == 1
        assert state["config"].hostname.custom_hostname == "picker-host"
        assert any("Loaded policy: picker" in s for s in state["statuses"])

        pm.load_profile("does-not-exist")
        assert state["loaded"] == 1
        assert any("Error loading policy:" in s for s in state["statuses"])


# ---------------------------------------------------------------------------
# #222: Private profile saves, retention, and legacy migration regressions
# ---------------------------------------------------------------------------


class TestPrivateProfileSavesAndRetention:
    """#222: Profile writes are atomic 0600 in 0700 dirs; retention boundaries hold."""

    @pytest.mark.parametrize("umask_val", [0o022, 0o077])
    def test_profile_save_modes_and_interrupted_write_preservation(self, tmp_path, umask_val):
        pdir = tmp_path / f"profiles-{oct(umask_val)}"
        profile_path = pdir / "work.json"
        cfg = SandboxConfig(command=["bash"])
        cfg.environment.custom_env_vars["MY_CUSTOM_ENV"] = "env-val-123"

        old_umask = os.umask(umask_val)
        try:
            Profile(profile_path).save(cfg)
            assert stat.S_IMODE(pdir.stat().st_mode) == 0o700
            assert stat.S_IMODE(profile_path.stat().st_mode) == 0o600
            before = profile_path.read_text(encoding="utf-8")

            # Interrupted write leaves prior profile intact
            cfg2 = SandboxConfig(command=["bash"])
            cfg2.environment.custom_env_vars["MY_CUSTOM_ENV"] = "new-val"
            with (
                patch("bui.core.fileutils.os.replace", side_effect=OSError("interrupted")),
                pytest.raises(Exception),
            ):
                Profile(profile_path).save(cfg2)
            assert profile_path.read_text(encoding="utf-8") == before
            assert stat.S_IMODE(profile_path.stat().st_mode) == 0o600
        finally:
            os.umask(old_umask)

    def test_profile_load_warns_on_permissive_file(self, tmp_path):
        profile_path = tmp_path / "custom.json"
        Profile(profile_path).save(SandboxConfig(command=["bash"]))
        _, ok_warnings = Profile(profile_path).load(["bash"])
        assert not any("permissive mode" in w for w in ok_warnings)

        os.chmod(profile_path, 0o644)
        _, perm_warnings = Profile(profile_path).load(["bash"])
        assert any("permissive mode" in w and "0o644" in w for w in perm_warnings)

    def test_shell_launch_repairs_managed_profile_permissions_with_notice_box(self, tmp_path, monkeypatch, capsys):
        """Regression (#222): shell launch repairs 0755/0644 -> 0700/0600, emits banner, second run quiet, failed repair actionable."""
        from bui.core import launch

        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        ai_cli_path = profiles_dir / "ai-cli.json"
        data = json.loads(ai_cli_path.read_text(encoding="utf-8"))
        secret_env_val = "ULTRA_SECRET_ENV_VALUE_999"
        data.setdefault("_environment_group", {}).setdefault("_values", {})["custom_env_vars"] = {
            "MY_ENV": secret_env_val
        }
        ai_cli_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.chmod(profiles_dir, 0o755)
        os.chmod(ai_cli_path, 0o644)
        before_bytes = ai_cli_path.read_bytes()

        monkeypatch.setattr(launch, "BUI_PROFILES_DIR", profiles_dir)

        # First launch auto-repairs dir -> 0700 and file -> 0600 with titled notice box
        launch.load_profile("ai-cli", ["/bin/true"])
        err1 = capsys.readouterr().err
        assert stat.S_IMODE(profiles_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(ai_cli_path.stat().st_mode) == 0o600
        assert ai_cli_path.read_bytes() == before_bytes
        assert "Policy permissions repaired" in err1
        assert "╭─" in err1
        assert secret_env_val not in err1

        # Second launch is completely quiet
        launch.load_profile("ai-cli", ["/bin/true"])
        assert capsys.readouterr().err == ""

        # Failed repair (fchmod denied) emits actionable titled banner
        os.chmod(ai_cli_path, 0o644)
        with patch("bui.core.profiles.os.fchmod", side_effect=PermissionError("operation not permitted")):
            launch.load_profile("ai-cli", ["/bin/true"])
        err3 = capsys.readouterr().err
        assert "Policy permission repair failed" in err3
        assert "chmod 600" in err3
        assert secret_env_val not in err3
        assert stat.S_IMODE(ai_cli_path.stat().st_mode) == 0o644

        # Symlinked profile refused without touching target
        target = tmp_path / "external.json"
        target.write_bytes(before_bytes)
        os.chmod(target, 0o644)
        ai_cli_path.unlink()
        ai_cli_path.symlink_to(target)
        launch.load_profile("ai-cli", ["/bin/true"])
        err4 = capsys.readouterr().err
        assert "symlink" in err4.lower()
        assert "Policy permission repair failed" in err4
        assert stat.S_IMODE(target.stat().st_mode) == 0o644

    def test_linked_profiles_dir_never_chmods_target_file_or_prints_success(self, tmp_path, monkeypatch, capsys):
        """Regression (#222): symlinked profiles dir stops before file repair and never chmods outside it."""
        from bui.core import launch
        from bui.core.profiles import repair_managed_profile_permissions

        real_dir = tmp_path / "external-profiles"
        real_dir.mkdir(mode=0o755)
        real_profile = real_dir / "ai-cli.json"
        real_profile.write_text(json.dumps({
            "_environment_group": {"_values": {"custom_env_vars": {"K": "SENSITIVE_VAL_XYZ"}}},
        }), encoding="utf-8")
        os.chmod(real_dir, 0o755)
        os.chmod(real_profile, 0o644)

        linked_dir = tmp_path / "profiles"
        linked_dir.symlink_to(real_dir)
        linked_profile = linked_dir / "ai-cli.json"

        repaired, errors = repair_managed_profile_permissions(
            linked_profile,
            managed_profiles_dir=linked_dir,
        )
        assert repaired == []
        assert any("symlink" in e.lower() for e in errors)
        assert stat.S_IMODE(real_dir.stat().st_mode) == 0o755
        assert stat.S_IMODE(real_profile.stat().st_mode) == 0o644

        monkeypatch.setattr(launch, "BUI_PROFILES_DIR", linked_dir)
        launch.load_profile("ai-cli", ["/bin/true"])
        err = capsys.readouterr().err
        assert "Policy permission repair failed" in err
        assert "Policy permissions repaired" not in err
        assert "SENSITIVE_VAL_XYZ" not in err
        assert stat.S_IMODE(real_dir.stat().st_mode) == 0o755
        assert stat.S_IMODE(real_profile.stat().st_mode) == 0o644

    def test_resource_limit_warning_without_systemd_uses_notice_box(self, monkeypatch, capsys):
        """Regression (#222): systemd-unavailable resource limit warning uses titled notice box."""
        from bui.core import command_execution

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.process.memory_max = "256M"
        cfg.namespace.enable_seccomp = False
        cfg.namespace.seccomp_strict = False
        cfg.network.share_net = False

        monkeypatch.setattr("bui.core.runtime.has_systemd_user_session", lambda: False)
        monkeypatch.setattr(command_execution, "_execute_direct", lambda *a, **k: 0)
        rc = command_execution.execute_sandbox(
            cfg,
            None,
            lambda c, _f: ["bwrap", "--", "/bin/true"],
            None,
            [],
            use_pty=False,
            quiet=False,
        )
        assert rc == 0
        err = capsys.readouterr().err
        assert "Resource limits not enforced" in err
        assert "╭─" in err
        assert "MemoryMax=256M" in err

    def test_short_write_loops_and_preserves_prior_profile_on_partial_failure(self, tmp_path):
        from bui.core.fileutils import write_file_atomic

        profile_path = tmp_path / "work.json"
        cfg = SandboxConfig(command=["bash"])
        cfg.environment.custom_env_vars["BIG"] = "x" * 2048
        Profile(profile_path).save(cfg)
        orig_bytes = profile_path.read_bytes()
        assert len(orig_bytes) > 2000

        real_write = os.write
        calls = 0

        def _partial_then_fail(fd, buf):
            nonlocal calls
            calls += 1
            if calls == 1:
                return real_write(fd, bytes(buf[:8]))
            raise OSError("simulated disk full after short write")

        cfg2 = SandboxConfig(command=["bash"])
        cfg2.environment.custom_env_vars["BIG"] = "y" * 2048
        with (
            patch("bui.core.fileutils.os.write", side_effect=_partial_then_fail),
            pytest.raises(Exception),
        ):
            Profile(profile_path).save(cfg2)
        assert profile_path.read_bytes() == orig_bytes

        # Multi-chunk short write completes cleanly without truncation
        chunked_path = tmp_path / "chunked.txt"
        payload = "hello world " * 20

        def _chunk_write(fd, buf):
            return real_write(fd, bytes(buf[:7]))

        with patch("bui.core.fileutils.os.write", side_effect=_chunk_write):
            write_file_atomic(chunked_path, payload, 0o600)
        assert chunked_path.read_text(encoding="utf-8") == payload

    def test_retention_boundaries_across_clone_reset_and_destroy(self, tmp_path):
        from bui.core.compartments.model import get_compartment_log_path
        from bui.core.process_runner import _open_bounded_log
        from bui.core.runtime.detach_holder import append_bounded_log
        from bui.core.runtime.registry import RunningInstance, register_running_instance

        comp_root = tmp_path / "compartments"
        run_dir = tmp_path / "run"
        profile_path = tmp_path / "profiles" / "shared-pol.json"
        profile_env_marker = "PROFILE_ENV_MARKER_111"
        secret_marker = "SECRET_MARKER_9a8b7c"
        env_marker = "ENV_MARKER_1d2e3f"
        arg_marker = "ARG_MARKER_4g5h6i"
        out_marker = "OUT_MARKER_7j8k9l"

        pcfg = SandboxConfig(command=["true"])
        pcfg.environment.custom_env_vars["SHARED_PROF_ENV"] = profile_env_marker
        Profile(profile_path).save(pcfg)

        comp = create_compartment("ret-src", policy="shared-pol", base_dir=comp_root)
        comp.env_vars["APP_ENV"] = env_marker
        from bui.core.compartments.storage import save_compartment

        save_compartment(comp, base_dir=comp_root)
        set_compartment_secret("ret-src", "API_TOKEN", secret_marker, base_dir=comp_root)
        home_file = comp.get_home_dir(comp_root) / "note.txt"
        home_file.write_text("home-data", encoding="utf-8")

        # Exercise real launch header, registry entry, and launch.log output destinations
        log_path = get_compartment_log_path("ret-src", base_dir=comp_root)
        opened = _open_bounded_log(
            log_path,
            header="launch ret-src",
            details=[f"[bui] exec: echo {arg_marker}"],
        )
        assert opened is not None
        os.close(opened[0])
        append_bounded_log(log_path, f"{out_marker}\n")

        reg_dir = tmp_path / "reg"
        inst = RunningInstance(
            instance_id="ret-inst-1",
            compartment="ret-src",
            command=["echo", arg_marker],
            root_pid=os.getpid(),
        )
        reg_path = register_running_instance(inst, running_dir=reg_dir)
        assert arg_marker in log_path.read_text(encoding="utf-8")
        assert out_marker in log_path.read_text(encoding="utf-8")
        assert arg_marker in reg_path.read_text(encoding="utf-8")

        # Secret file is private 0600 and scoped copy lives under private dir
        sec_path = get_secrets_path("ret-src", base_dir=comp_root)
        assert stat.S_IMODE(sec_path.stat().st_mode) == 0o600
        scoped, _ = write_scoped_secrets_file("ret-src", ["API_TOKEN"], base_dir=comp_root)
        assert stat.S_IMODE(scoped.stat().st_mode) == 0o600
        scoped.unlink()

        # Clone copies compartment env_vars, references same profile, excludes secrets
        clone_compartment("ret-src", "ret-dst", base_dir=comp_root)
        dst_meta = json.loads((comp_root / "ret-dst" / "compartment.json").read_text(encoding="utf-8"))
        assert dst_meta["policy"] == "shared-pol"
        assert dst_meta["env_vars"]["APP_ENV"] == env_marker
        assert not get_secrets_path("ret-dst", base_dir=comp_root).exists()

        # Reset wipes home dir while retaining secrets and launch.log
        reset_compartment("ret-src", base_dir=comp_root, running_dir=run_dir)
        assert not home_file.exists()
        assert secret_marker in sec_path.read_text(encoding="utf-8")
        assert out_marker in log_path.read_text(encoding="utf-8")

        # Destroy removes compartment dir (secrets, env_vars, logs) while retaining shared profile JSON
        destroy_compartment("ret-src", base_dir=comp_root, running_dir=run_dir)
        assert not (comp_root / "ret-src").exists()
        assert profile_path.exists()
        assert profile_env_marker in profile_path.read_text(encoding="utf-8")


class TestLegacyProfileMigrationRegressions:
    """Fail-closed legacy profile migration and permission repair regressions."""

    def test_failed_migration_fails_closed_without_seeding_and_recovers_on_retry(
        self, tmp_path, monkeypatch, capsys
    ):
        """Regression (#218): blocked/failed legacy profiles/ -> policies/ migration must never silently seed defaults."""
        from bui.core import launch

        cfg_root = tmp_path / "bui"
        legacy_dir = cfg_root / "profiles"
        policies_dir = cfg_root / "policies"
        ensure_profiles_initialized(legacy_dir)
        ai_cli_path = legacy_dir / "ai-cli.json"
        data = json.loads(ai_cli_path.read_text(encoding="utf-8"))
        data["_network_group"]["_values"]["share_net"] = False
        data["_process_group"]["_values"]["bind_cwd"] = False
        ai_cli_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        monkeypatch.setattr(launch, "BUI_PROFILES_DIR", policies_dir)
        monkeypatch.setattr("bui.core.profiles.BUI_PROFILES_DIR", policies_dir)

        # Simulated rename failure on first and second launch -> raises LegacyPolicyMigrationError, NEVER seeds policies/
        from bui.core.profiles import LegacyPolicyMigrationError

        with patch("bui.core.default_profiles.os.rename", side_effect=PermissionError("denied")):
            for _ in range(2):
                with pytest.raises(LegacyPolicyMigrationError):
                    launch.load_profile("ai-cli", ["/bin/true"])
                assert not policies_dir.exists()

        # Retry succeeds -> migrates atomically and preserves share_net=False & bind_cwd=False
        loaded_cfg = launch.load_profile("ai-cli", ["/bin/true"])
        assert policies_dir.is_dir()
        assert not legacy_dir.exists()
        assert loaded_cfg.network.share_net is False
        assert loaded_cfg.process.bind_cwd is False

        # Subsequent launch also preserves user restrictions
        loaded_cfg2 = launch.load_profile("ai-cli", ["/bin/true"])
        assert loaded_cfg2.network.share_net is False
        assert loaded_cfg2.process.bind_cwd is False

        # Symlinked legacy profiles/ dir refuses launch without seeding
        cfg2 = tmp_path / "bui2"
        cfg2.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        (cfg2 / "profiles").symlink_to(outside)
        monkeypatch.setattr(launch, "BUI_PROFILES_DIR", cfg2 / "policies")
        with pytest.raises(LegacyPolicyMigrationError):
            launch.load_profile("ai-cli", ["/bin/true"])
        assert not (cfg2 / "policies").exists()

    def test_legacy_fallback_repairs_permissions_once_and_refuses_symlinks(
        self, tmp_path, monkeypatch, capsys
    ):
        """Regression (#222): empty policies/ + permissive legacy profiles/ai-cli.json repairs once and stays quiet."""
        from bui.core import launch

        cfg_root = tmp_path / "bui"
        policies_dir = cfg_root / "policies"
        legacy_dir = cfg_root / "profiles"
        policies_dir.mkdir(parents=True, mode=0o700)
        ensure_profiles_initialized(legacy_dir)
        ai_cli_path = legacy_dir / "ai-cli.json"
        before_bytes = ai_cli_path.read_bytes()
        os.chmod(legacy_dir, 0o755)
        os.chmod(ai_cli_path, 0o644)

        monkeypatch.setattr(launch, "BUI_PROFILES_DIR", policies_dir)
        monkeypatch.setattr("bui.core.profiles.BUI_PROFILES_DIR", policies_dir)

        # First launch repairs 0755/0644 -> 0700/0600 and emits banner
        launch.load_profile("ai-cli", ["/bin/true"])
        err1 = capsys.readouterr().err
        assert stat.S_IMODE(legacy_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(ai_cli_path.stat().st_mode) == 0o600
        assert ai_cli_path.read_bytes() == before_bytes
        assert "Policy permissions repaired" in err1

        # Second launch is completely quiet
        launch.load_profile("ai-cli", ["/bin/true"])
        assert capsys.readouterr().err == ""

        # Symlinked legacy ai-cli.json is ignored by fallback and target mode stays 0644
        target = tmp_path / "ext.json"
        target.write_bytes(before_bytes)
        os.chmod(target, 0o644)
        ai_cli_path.unlink()
        ai_cli_path.symlink_to(target)
        cfg_builtin = launch.load_profile("ai-cli", ["/bin/true"])
        assert cfg_builtin is not None
        assert stat.S_IMODE(target.stat().st_mode) == 0o644


class TestProtectedBindPaths321:
    """#321: Unconditionally refuse host /tmp, /tmp/bui-*, /run, $XDG_RUNTIME_DIR, and bui state/config binds."""

    @pytest.mark.parametrize("desktop_enabled", [False, True])
    def test_refuses_all_protected_host_paths_for_cli_and_gui_configs(
        self, tmp_path, monkeypatch, desktop_enabled
    ):
        from bui.core.profiles import check_protected_bind_path

        fake_home = tmp_path / "home"
        fake_home.mkdir()
        rt_dir = tmp_path / "rt"
        rt_dir.mkdir(mode=0o700)
        state_home = fake_home / ".local" / "state"
        cfg_home = fake_home / ".config"
        custom_tmp = tmp_path / "custom-tmp"
        custom_tmp.mkdir()

        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))
        monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg_home))
        monkeypatch.setenv("TMPDIR", str(custom_tmp))
        monkeypatch.setattr("tempfile.tempdir", None)

        symlink_to_tmp = tmp_path / "link-to-tmp"
        symlink_to_tmp.symlink_to("/tmp")
        symlink_to_state = tmp_path / "link-to-bui-state"
        symlink_to_state.symlink_to(state_home / "bui")

        forbidden_paths = [
            Path("/"),
            Path("/tmp"),
            custom_tmp,
            Path("/tmp/bui-net-abc123"),
            Path("/tmp/bui-audit-xyz/wrapper.sh"),
            custom_tmp / "bui-net-test",
            Path("/run"),
            Path("/var/run"),
            Path("/run/user"),
            Path(f"/run/user/{os.getuid()}"),
            rt_dir,
            rt_dir / "bui",
            rt_dir / "bui" / "s-deadbeef.sock",
            rt_dir / "bui" / "demo.net.sock",
            state_home,
            state_home / "bui",
            state_home / "bui" / "compartments" / "other" / "secrets.env",
            state_home / "bui" / "runtime",
            state_home / "bui" / "runtime" / "s-1234.sock",
            cfg_home / "bui",
            cfg_home / "bui" / "policies",
            symlink_to_tmp,
            symlink_to_state,
        ]

        for bad in forbidden_paths:
            reason = check_protected_bind_path(bad)
            assert reason is not None and reason.startswith("Blocked:"), f"Expected block for {bad}"
            cfg = SandboxConfig(
                command=["/bin/true"],
                bound_dirs=[BoundDirectory(path=bad, readonly=True)],
            )
            cfg.desktop.allow_dbus = desktop_enabled
            cfg.desktop.allow_display = desktop_enabled
            with pytest.raises(ProfileValidationError, match="Blocked:"):
                validate_config(cfg)

        # Remapped destination targeting /run or $XDG_RUNTIME_DIR/bui is also refused
        safe_dir = tmp_path / "project"
        safe_dir.mkdir()
        for bad_dest in (Path("/"), Path("/run"), rt_dir, rt_dir / "bui"):
            cfg_dest = SandboxConfig(
                command=["/bin/true"],
                bound_dirs=[BoundDirectory(path=safe_dir, dest=bad_dest, readonly=True)],
            )
            cfg_dest.desktop.allow_dbus = desktop_enabled
            with pytest.raises(ProfileValidationError, match="Blocked:"):
                validate_config(cfg_dest)

    def test_allows_narrow_tmp_subdir_internal_binds_and_warns_on_home_and_xdg_config(
        self, tmp_path, monkeypatch
    ):
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        cfg_home = fake_home / ".config"
        cfg_home.mkdir()
        state_home = fake_home / ".local" / "state"
        state_home.mkdir(parents=True)
        rt_dir = tmp_path / "rt"
        rt_dir.mkdir(mode=0o700)

        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg_home))
        monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))

        # Narrow non-bui subdirectory under /tmp is allowed
        narrow_tmp = Path("/tmp/my-project")
        cfg_ok = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[
                BoundDirectory(path=narrow_tmp, readonly=True),
                BoundDirectory(path=Path("/run"), readonly=True, internal_system=True),
                BoundDirectory(path=Path("/tmp"), empty_tmpfs=True),
            ],
        )
        validate_config(cfg_ok)

        # Explicit $HOME bind is allowed with a clear warning (not refused)
        cfg_home_bind = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[BoundDirectory(path=fake_home, readonly=True)],
        )
        home_warnings = validate_config(cfg_home_bind)
        assert any("entire host home directory" in w for w in home_warnings)

        # Explicit ~/.config bind is allowed with a clear warning (Quick Shortcut compatibility)
        cfg_xdg_bind = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[BoundDirectory(path=cfg_home, readonly=True)],
        )
        xdg_warnings = validate_config(cfg_xdg_bind)
        assert any("host config directory" in w for w in xdg_warnings)

    @pytest.mark.parametrize("readonly", [True, False])
    def test_refuses_enclosing_ancestors_for_default_and_custom_xdg_roots_in_saved_policies_and_cli(
        self, tmp_path, monkeypatch, capsys, readonly
    ):
        """Regression (#321): enclosing ancestors such as ~/.local and custom XDG parent dirs are refused
        across saved Profile.save()/load() and CLI compartment create, while narrow sibling projects remain allowed."""
        from bui.cli.compartments import handle_compartment_command
        from bui.core.default_profiles import ensure_profiles_initialized

        # 1. Default XDG layout under temporary HOME: ~/.local encloses ~/.local/state/bui
        fake_home = tmp_path / "default-home"
        local_dir = fake_home / ".local"
        local_dir.mkdir(parents=True)
        sibling_proj = fake_home / "projects" / "app"
        sibling_proj.mkdir(parents=True)
        rt_dir = tmp_path / "rt-default"
        rt_dir.mkdir(mode=0o700)
        seeded_dir = tmp_path / "seeded-starters"
        ensure_profiles_initialized(seeded_dir)

        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.delenv("XDG_STATE_HOME", raising=False)
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))

        for starter_name in ("untrusted", "browser"):
            starter, _ = Profile(seeded_dir / f"{starter_name}.json").load(["/bin/true"])
            starter.bound_dirs.append(BoundDirectory(path=local_dir, readonly=readonly))
            pol_path = tmp_path / f"{starter_name}-{readonly}.json"
            Profile(pol_path).save(starter)
            with pytest.raises(ProfileValidationError, match="Blocked:"):
                Profile(pol_path).load(["/bin/true"])

        # CLI compartment create also refuses ~/.local
        flag = "--bind" if readonly else "--bind-rw"
        with pytest.raises(SystemExit) as exc:
            handle_compartment_command(
                ["create", f"bad-local-{readonly}", flag, str(local_dir)],
                base_dir=tmp_path / "comps-default",
            )
        assert exc.value.code == 1
        assert "Blocked:" in capsys.readouterr().err

        # Narrow sibling project under the same home remains allowed
        ok_cfg = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[BoundDirectory(path=sibling_proj, readonly=readonly)],
        )
        ok_pol = tmp_path / f"ok-default-{readonly}.json"
        Profile(ok_pol).save(ok_cfg)
        Profile(ok_pol).load(["/bin/true"])

        # 2. Custom multi-level XDG_STATE_HOME and XDG_CONFIG_HOME: every enclosing ancestor is refused
        custom_root = tmp_path / "custom-env"
        custom_state_parent = custom_root / "nested-state"
        custom_cfg_parent = custom_root / "nested-cfg"
        custom_state_home = custom_state_parent / "state"
        custom_cfg_home = custom_cfg_parent / "config"
        custom_sibling = custom_root / "safe-sibling-project"
        for d in (custom_state_home, custom_cfg_home, custom_sibling):
            d.mkdir(parents=True)

        monkeypatch.setenv("XDG_STATE_HOME", str(custom_state_home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(custom_cfg_home))

        for bad_ancestor in (
            custom_root,
            custom_state_parent,
            custom_state_home,
            custom_cfg_parent,
        ):
            cfg_bad = SandboxConfig(
                command=["/bin/true"],
                bound_dirs=[BoundDirectory(path=bad_ancestor, readonly=readonly)],
            )
            pol_bad = tmp_path / f"custom-bad-{bad_ancestor.name}-{readonly}.json"
            Profile(pol_bad).save(cfg_bad)
            with pytest.raises(ProfileValidationError, match="Blocked:"):
                Profile(pol_bad).load(["/bin/true"])

        # CLI refuses custom enclosing ancestor too
        with pytest.raises(SystemExit) as exc2:
            handle_compartment_command(
                ["create", f"bad-custom-{readonly}", flag, str(custom_cfg_parent)],
                base_dir=tmp_path / "comps-custom",
            )
        assert exc2.value.code == 1
        assert "Blocked:" in capsys.readouterr().err

        # Narrow sibling project next to custom XDG roots remains usable
        cfg_sib = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[BoundDirectory(path=custom_sibling, readonly=readonly)],
        )
        pol_sib = tmp_path / f"custom-ok-sibling-{readonly}.json"
        Profile(pol_sib).save(cfg_sib)
        Profile(pol_sib).load(["/bin/true"])

        # Explicit custom XDG_CONFIG_HOME remains warning-only when it does not enclose state/runtime
        cfg_xdg_custom = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[BoundDirectory(path=custom_cfg_home, readonly=readonly)],
        )
        assert any("host config directory" in w for w in validate_config(cfg_xdg_custom))

        # If XDG_STATE_HOME overlaps XDG_CONFIG_HOME, it MUST fail closed (state overrides config exception)
        monkeypatch.setenv("XDG_STATE_HOME", str(custom_cfg_home))
        with pytest.raises(ProfileValidationError, match="Blocked:"):
            validate_config(cfg_xdg_custom)

    def test_deserialize_strips_internal_flags_and_validates_overlays_308(
        self, tmp_path, monkeypatch
    ):
        """Regression (#308 / H-04): policy JSON cannot spoof internal_system or
        internal_compartment_storage, serialize() excludes both, and overlays are checked."""
        fake_home = tmp_path / "home308"
        state_home = fake_home / ".local" / "state"
        cfg_home = fake_home / ".config"
        rt_dir = tmp_path / "rt308"
        for d in (state_home, cfg_home, rt_dir):
            d.mkdir(parents=True, mode=0o700)
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg_home))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))

        # 1. serialize() must never persist internal_system or internal_compartment_storage
        internal_cfg = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[BoundDirectory(path=Path("/run"), readonly=True, internal_system=True)],
            overlays=[
                OverlayConfig(
                    source="",
                    dest="/home/sandbox",
                    mode="persistent",
                    write_dir=str(state_home / "bui" / "compartments" / "c1" / "home"),
                    internal_compartment_storage=True,
                )
            ],
        )
        validate_config(internal_cfg)
        raw = serialize(internal_cfg)
        assert "internal_system" not in raw["bound_dirs"][0]
        assert "internal_compartment_storage" not in raw["overlays"][0]

        # 2. Saved JSON smuggling internal_system=True on /run/user/<uid> is stripped and refused
        spoof_bd_path = tmp_path / "spoof-bd.json"
        spoof_bd_path.write_text(
            json.dumps({
                "bound_dirs": [
                    {
                        "path": str(rt_dir),
                        "readonly": True,
                        "internal_system": True,
                    }
                ]
            }),
            encoding="utf-8",
        )
        with pytest.raises(ProfileValidationError, match="Blocked:"):
            Profile(spoof_bd_path).load(["/bin/true"])

        # 3. Saved JSON smuggling internal_compartment_storage=True on state_dir / rt_dir is stripped and refused
        for bad_write in (str(rt_dir), "/tmp", str(state_home / "bui")):
            spoof_ov_path = tmp_path / f"spoof-ov-{abs(hash(bad_write))}.json"
            spoof_ov_path.write_text(
                json.dumps({
                    "overlays": [
                        {
                            "source": "",
                            "dest": "/mnt/stolen",
                            "mode": "persistent",
                            "write_dir": bad_write,
                            "internal_compartment_storage": True,
                        }
                    ]
                }),
                encoding="utf-8",
            )
            with pytest.raises(ProfileValidationError, match="Blocked:"):
                Profile(spoof_ov_path).load(["/bin/true"])

        # 4. Dangerous overlay source, work_dir, and runtime dest are refused
        bad_overlays = [
            OverlayConfig(source=str(rt_dir), dest="/mnt/rt", mode="overlay"),
            OverlayConfig(source="/tmp", dest="/mnt/t", mode="overlay"),
            OverlayConfig(source=str(state_home / "bui"), dest="/mnt/st", mode="overlay"),
            OverlayConfig(source="/opt/src", dest="/mnt/w", mode="persistent", write_dir=str(tmp_path / "okw"), work_dir=str(rt_dir)),
            OverlayConfig(source="", dest=str(rt_dir), mode="tmpfs"),
            OverlayConfig(source="", dest=str(rt_dir / "bui"), mode="tmpfs"),
            OverlayConfig(source="", dest="/", mode="tmpfs"),
        ]
        for ov in bad_overlays:
            with pytest.raises(ProfileValidationError, match="Blocked:"):
                validate_config(SandboxConfig(command=["/bin/true"], overlays=[ov]))

        # 5. Legitimate empty tmpfs at /tmp and /home/sandbox remain allowed
        validate_config(
            SandboxConfig(
                command=["/bin/true"],
                overlays=[
                    OverlayConfig(source="", dest="/tmp", mode="tmpfs"),
                    OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs"),
                ],
            )
        )


class TestHostSocketSubtreeBlocksAndUiWarnings346:
    """#346 (F-04, L-08): Block /run, /var/run, $XDG_RUNTIME_DIR, /tmp/.X11-unix subtrees & UI warnings."""

    @pytest.mark.parametrize("readonly", [True, False])
    def test_host_socket_subtrees_blocked_even_when_readonly(self, tmp_path, monkeypatch, readonly):
        from bui.core.profiles import check_protected_bind_path

        rt_dir = tmp_path / "rt346"
        rt_dir.mkdir(mode=0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))
        uid = os.getuid()

        blocked_paths = [
            f"/run/user/{uid}/systemd/private",
            f"/run/user/{uid}/bus",
            f"/run/user/{uid}/wayland-0",
            f"/run/user/{uid}/pipewire-0",
            "/run/docker.sock",
            "/var/run/docker.sock",
            "/tmp/.X11-unix",
            "/tmp/.X11-unix/X0",
            str(rt_dir / "bus"),
            str(rt_dir / "wayland-0"),
            str(rt_dir / "pipewire-0"),
            str(rt_dir / "systemd" / "private"),
        ]
        for raw_p in blocked_paths:
            reason = check_protected_bind_path(Path(raw_p))
            assert reason is not None and reason.startswith("Blocked:"), f"Expected block for {raw_p}"

            cfg = SandboxConfig(
                command=["/bin/true"],
                bound_dirs=[BoundDirectory(path=Path(raw_p), readonly=readonly)],
            )
            with pytest.raises(ProfileValidationError, match="Blocked:"):
                validate_config(cfg)

            # Also refused as overlay source
            ov_cfg = SandboxConfig(
                command=["/bin/true"],
                overlays=[OverlayConfig(source=raw_p, dest="/mnt/x", mode="overlay")],
            )
            with pytest.raises(ProfileValidationError, match="Blocked:"):
                validate_config(ov_cfg)

    def test_editor_and_profile_manager_surface_warnings_on_save(self, tmp_path, monkeypatch):
        from unittest.mock import MagicMock

        from bui.tui.profile_manager import ProfileManager
        from bui.tui.ui.editor import ProfileEditorTabs

        fake_home = tmp_path / "home_warn"
        fake_home.mkdir()
        monkeypatch.setenv("HOME", str(fake_home))

        cfg = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[BoundDirectory(path=fake_home, readonly=True)],
        )
        editor = ProfileEditorTabs(cfg)
        notified: list[tuple[str, str]] = []
        monkeypatch.setattr(
            editor,
            "notify",
            lambda msg, *, severity="information", **_kw: notified.append((severity, msg)),
        )
        err = editor.validate_config(for_save=True)
        assert err is None
        assert editor.last_validation_warnings
        assert any("entire host home directory" in w for w in editor.last_validation_warnings)
        assert any(sev == "warning" and "entire host home directory" in msg for sev, msg in notified)

        statuses: list[str] = []
        pm = ProfileManager(
            app=MagicMock(),
            get_config=lambda: cfg,
            set_config=lambda _c: None,
            on_status=statuses.append,
            on_config_loaded=lambda: None,
            profiles_dir=tmp_path / "policies",
        )
        assert pm.save_profile("warn-test", lambda: None) is True
        assert statuses and "warning" in statuses[-1].lower()
        assert "entire host home directory" in statuses[-1]

    def test_effective_permissions_preview_and_summary_security_warnings(self, tmp_path):
        from bui.core.launch import summarize_effective_permissions
        from bui.tui.ui.tabs.summary import SummaryTab

        proj = tmp_path / "proj"
        ro_data = tmp_path / "ro-data"
        cow_src = tmp_path / "cow-src"
        for d in (proj, ro_data, cow_src):
            d.mkdir()

        cfg = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[
                BoundDirectory(path=Path("/usr"), readonly=True),
                BoundDirectory(path=proj, readonly=False),
                BoundDirectory(path=ro_data, readonly=True),
                BoundDirectory(path=Path("/dev/video0"), readonly=False, device=True),
            ],
            overlays=[
                OverlayConfig(source=str(cow_src), dest="/mnt/cow", mode="overlay"),
            ],
        )
        preview = summarize_effective_permissions(cfg, policy_name="custom")
        assert str(proj) in preview.writable_paths
        assert str(ro_data) in preview.readonly_paths
        assert "/usr" not in preview.readonly_paths
        assert "/dev/video0" in preview.device_paths
        assert f"{cow_src} -> /mnt/cow" in preview.overlay_sources

        rendered = preview.format_text()
        assert str(ro_data) in rendered
        assert "/dev/video0" in rendered
        assert str(cow_src) in rendered

        # SummaryTab._get_security_warnings flags all 6 risky toggles
        risky = SandboxConfig(command=["/bin/true"])
        risky.vfs.dev_mode = "full"
        risky.desktop.allow_display = True
        risky.desktop.allow_x11 = True
        risky.desktop.allow_dbus = True
        risky.desktop.dbus_raw = True
        risky.desktop.allow_pipewire_raw = True
        risky.network.share_net = True
        risky.network.network_mode = "off"
        risky.namespace.enable_seccomp = False
        risky.namespace.seccomp_strict = False

        warnings = SummaryTab(risky)._get_security_warnings()
        joined = "\n".join(warnings)
        assert "Full /dev" in joined
        assert "allow_x11" in joined
        assert "dbus_raw" in joined
        assert "allow_pipewire_raw" in joined
        assert "--share-net" in joined
        assert "Seccomp syscall filtering is disabled" in joined
