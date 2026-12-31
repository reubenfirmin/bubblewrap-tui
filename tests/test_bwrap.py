"""Tests for bwrap command serialization.

This is the most critical test module - it ensures BubblewrapSerializer
correctly translates SandboxConfig into bwrap command-line arguments.
"""

from pathlib import Path
from unittest.mock import patch

import pytest

from bui.core.bwrap import BubblewrapSerializer
from bui.core.model import (
    BoundDirectory,
    OverlayConfig,
    SandboxConfig,
)


from helpers.config import make_config
from rich.markup import render as render_markup
from bui.core.bwrap import BubblewrapSerializer, BubblewrapSummarizer
from bui.core.model import BoundDirectory, OverlayConfig, SandboxConfig


class TestBasicSandbox:
    """Test basic sandbox configurations."""

    def test_minimal_config_has_bwrap_and_command(self, minimal_config):
        """Minimal config produces 'bwrap -- <command>'."""
        args = BubblewrapSerializer(minimal_config).serialize()
        assert args[0] == "bwrap"
        assert "--" in args
        sep_idx = args.index("--")
        assert args[sep_idx + 1 :] == ["bash"]

    def test_command_with_arguments(self):
        """Command arguments are preserved."""
        config = SandboxConfig(command=["python", "script.py", "--verbose", "-n", "5"])
        args = BubblewrapSerializer(config).serialize()
        sep_idx = args.index("--")
        assert args[sep_idx + 1 :] == ["python", "script.py", "--verbose", "-n", "5"]


class TestFilesystemBinds:
    """Test filesystem bind arguments."""

    def test_dev_mode_minimal(self):
        """dev_mode='minimal' produces --dev /dev."""
        config = make_config(filesystem={"dev_mode": "minimal"})
        args = BubblewrapSerializer(config).serialize()
        assert "--dev" in args
        dev_idx = args.index("--dev")
        assert args[dev_idx + 1] == "/dev"

    def test_dev_mode_full(self):
        """dev_mode='full' produces --bind /dev /dev."""
        config = make_config(filesystem={"dev_mode": "full"})
        args = BubblewrapSerializer(config).serialize()
        assert "--bind" in args
        bind_indices = [i for i, x in enumerate(args) if x == "--bind"]
        found_dev_bind = False
        for idx in bind_indices:
            if args[idx + 1] == "/dev" and args[idx + 2] == "/dev":
                found_dev_bind = True
                break
        assert found_dev_bind, "Expected --bind /dev /dev for full dev mode"

    def test_dev_mode_none(self):
        """dev_mode='none' produces no /dev args."""
        config = make_config(filesystem={"dev_mode": "none"})
        args = BubblewrapSerializer(config).serialize()
        # Should not have --dev /dev or --bind /dev /dev
        for i, arg in enumerate(args):
            if arg in ("--dev", "--bind") and i + 1 < len(args):
                assert args[i + 1] != "/dev", f"Unexpected /dev bind with {arg}"

    def test_mount_proc(self):
        """mount_proc=True produces --proc /proc."""
        config = make_config(filesystem={"mount_proc": True})
        args = BubblewrapSerializer(config).serialize()
        assert "--proc" in args
        proc_idx = args.index("--proc")
        assert args[proc_idx + 1] == "/proc"

    def test_mount_tmp_without_size(self):
        """mount_tmp=True without size produces --tmpfs /tmp."""
        config = make_config(filesystem={"mount_tmp": True, "tmpfs_size": ""})
        args = BubblewrapSerializer(config).serialize()
        assert "--tmpfs" in args
        tmpfs_idx = args.index("--tmpfs")
        assert args[tmpfs_idx + 1] == "/tmp"

    def test_mount_tmp_with_size(self):
        """mount_tmp=True with size converts suffix to integer bytes for bwrap --size (#202)."""
        config = make_config(filesystem={"mount_tmp": True, "tmpfs_size": "100M"})
        args = BubblewrapSerializer(config).serialize()
        assert "--size" in args
        size_idx = args.index("--size")
        assert args[size_idx + 1] == str(100 * 1024 * 1024)
        assert args[size_idx + 2] == "--tmpfs"
        assert args[size_idx + 3] == "/tmp"

    @patch("pathlib.Path.exists", return_value=True)
    def test_system_binds_when_paths_exist(self, mock_exists):
        """System binds are added via bound_dirs (Quick Shortcuts flow)."""
        from bui.core.model import BoundDirectory
        # Quick shortcuts now work through bound_dirs, not config.filesystem values
        config = make_config()
        config.bound_dirs.append(BoundDirectory(path=Path("/usr"), readonly=True))
        config.bound_dirs.append(BoundDirectory(path=Path("/bin"), readonly=True))
        args = BubblewrapSerializer(config).serialize()
        # Should have --ro-bind /usr /usr and --ro-bind /bin /bin
        ro_bind_indices = [i for i, x in enumerate(args) if x == "--ro-bind"]
        bound_paths = [args[i + 1] for i in ro_bind_indices]
        assert "/usr" in bound_paths
        assert "/bin" in bound_paths


class TestNetworkIsolation:
    """Test network-related arguments."""

    def test_network_isolated_by_default(self, minimal_config):
        """Offline requires explicit isolation; omitting --share-net is insufficient."""
        args = BubblewrapSerializer(minimal_config).serialize()
        assert "--unshare-net" in args
        assert "--share-net" not in args

    def test_share_net_enabled(self):
        """share_net=True produces --share-net."""
        config = make_config(network={"share_net": True})
        args = BubblewrapSerializer(config).serialize()
        assert "--share-net" in args
        assert "--unshare-net" not in args

    @patch("bui.core.detection.find_dns_paths")
    def test_bind_resolv_conf(self, mock_dns):
        """bind_resolv_conf binds DNS paths ONLY when share_net=True (never when offline, #313)."""
        mock_dns.return_value = ["/etc/resolv.conf", "/etc/nsswitch.conf"]
        config_online = make_config(network={"share_net": True, "bind_resolv_conf": True})
        args_online = BubblewrapSerializer(config_online).serialize()
        assert "/etc/resolv.conf" in args_online
        assert "/etc/nsswitch.conf" in args_online

        config_offline = make_config(network={"share_net": False, "bind_resolv_conf": True})
        args_offline = BubblewrapSerializer(config_offline).serialize()
        assert "--unshare-net" in args_offline
        assert "/etc/resolv.conf" not in args_offline
        assert "/etc/nsswitch.conf" not in args_offline

    @patch("bui.core.ssl_certs.find_ssl_cert_paths")
    def test_bind_ssl_certs(self, mock_certs):
        """bind_ssl_certs binds SSL cert paths."""
        mock_certs.return_value = ["/etc/ssl/certs"]
        config = make_config(network={"bind_ssl_certs": True})
        args = BubblewrapSerializer(config).serialize()
        assert "/etc/ssl/certs" in args


class TestNamespaceOptions:
    """Test namespace isolation arguments."""

    def test_unshare_user(self):
        """unshare_user produces --unshare-user."""
        config = make_config(user={"unshare_user": True})
        args = BubblewrapSerializer(config).serialize()
        assert "--unshare-user" in args

    def test_unshare_pid(self):
        """unshare_pid produces --unshare-pid."""
        config = make_config(namespace={"unshare_pid": True})
        args = BubblewrapSerializer(config).serialize()
        assert "--unshare-pid" in args

    def test_unshare_ipc(self):
        """unshare_ipc produces --unshare-ipc."""
        config = make_config(namespace={"unshare_ipc": True})
        args = BubblewrapSerializer(config).serialize()
        assert "--unshare-ipc" in args

    def test_unshare_uts(self):
        """unshare_uts produces --unshare-uts."""
        config = make_config(namespace={"unshare_uts": True})
        args = BubblewrapSerializer(config).serialize()
        assert "--unshare-uts" in args

    def test_unshare_cgroup(self):
        """unshare_cgroup produces --unshare-cgroup."""
        config = make_config(namespace={"unshare_cgroup": True})
        args = BubblewrapSerializer(config).serialize()
        assert "--unshare-cgroup" in args

    def test_disable_userns(self):
        """disable_userns produces --disable-userns."""
        config = make_config(namespace={"disable_userns": True})
        args = BubblewrapSerializer(config).serialize()
        assert "--disable-userns" in args


class TestProcessOptions:
    """Test process control arguments."""

    def test_die_with_parent(self):
        """die_with_parent produces --die-with-parent."""
        config = make_config(process={"die_with_parent": True})
        args = BubblewrapSerializer(config).serialize()
        assert "--die-with-parent" in args

    def test_new_session(self):
        """new_session produces --new-session."""
        config = make_config(process={"new_session": True})
        args = BubblewrapSerializer(config).serialize()
        assert "--new-session" in args

    def test_as_pid_1_adds_unshare_pid(self):
        """as_pid_1 implies --unshare-pid if not already set."""
        config = make_config(
            namespace={"unshare_pid": False},
            process={"as_pid_1": True},
        )
        args = BubblewrapSerializer(config).serialize()
        assert "--as-pid-1" in args
        assert "--unshare-pid" in args

    def test_as_pid_1_with_existing_unshare_pid(self):
        """as_pid_1 doesn't duplicate --unshare-pid."""
        config = make_config(
            namespace={"unshare_pid": True},
            process={"as_pid_1": True},
        )
        args = BubblewrapSerializer(config).serialize()
        assert "--as-pid-1" in args
        # Should have exactly one --unshare-pid
        assert args.count("--unshare-pid") == 1

    def test_chdir(self):
        """chdir produces --chdir <path>."""
        config = make_config(process={"chdir": "/home/user"})
        args = BubblewrapSerializer(config).serialize()
        assert "--chdir" in args
        chdir_idx = args.index("--chdir")
        assert args[chdir_idx + 1] == "/home/user"

    def test_uid_gid_with_user_namespace(self):
        """UID/GID mapping when user namespace is enabled."""
        config = make_config(
            user={"unshare_user": True, "uid": 1000, "gid": 1000},
        )
        args = BubblewrapSerializer(config).serialize()
        assert "--uid" in args
        assert "--gid" in args
        uid_idx = args.index("--uid")
        gid_idx = args.index("--gid")
        assert args[uid_idx + 1] == "1000"
        assert args[gid_idx + 1] == "1000"

    def test_no_uid_gid_without_user_namespace(self):
        """UID/GID not added without user namespace."""
        config = make_config(
            user={"unshare_user": False, "uid": 1000, "gid": 1000},
        )
        args = BubblewrapSerializer(config).serialize()
        assert "--uid" not in args
        assert "--gid" not in args


class TestBoundDirectories:
    """Test user-specified bound directories."""

    def test_readonly_bound_dir(self):
        """Readonly bound dir produces --ro-bind."""
        config = make_config(
            bound_dirs=[BoundDirectory(path=Path("/home/user/docs"), readonly=True)],
        )
        args = BubblewrapSerializer(config).serialize()
        assert "--ro-bind" in args
        ro_idx = [i for i, x in enumerate(args) if x == "--ro-bind"]
        found = False
        for idx in ro_idx:
            if args[idx + 1] == "/home/user/docs":
                found = True
                assert args[idx + 2] == "/home/user/docs"
        assert found

    def test_readwrite_bound_dir(self):
        """Read-write bound dir produces --bind."""
        config = make_config(
            bound_dirs=[BoundDirectory(path=Path("/home/user/work"), readonly=False)],
        )
        args = BubblewrapSerializer(config).serialize()
        bind_indices = [i for i, x in enumerate(args) if x == "--bind"]
        found = False
        for idx in bind_indices:
            if args[idx + 1] == "/home/user/work":
                found = True
                assert args[idx + 2] == "/home/user/work"
        assert found


class TestOverlays:
    """Test overlay filesystem arguments."""

    def test_tmpfs_empty(self):
        """Tmpfs mode produces simple --tmpfs (empty writable dir)."""
        config = make_config(
            overlays=[OverlayConfig(source="", dest="/data", mode="tmpfs")],
        )
        args = BubblewrapSerializer(config).serialize()
        # Find --tmpfs /data (not the default /tmp)
        found = False
        for i, arg in enumerate(args):
            if arg == "--tmpfs" and i + 1 < len(args) and args[i + 1] == "/data":
                found = True
                break
        assert found, f"Expected --tmpfs /data in args: {args}"
        # Should not have overlay-src
        assert "--overlay-src" not in args

    def test_overlay_mode(self):
        """Overlay mode produces --overlay-src and --tmp-overlay."""
        config = make_config(
            overlays=[OverlayConfig(source="/src", dest="/dest", mode="overlay")],
        )
        args = BubblewrapSerializer(config).serialize()
        assert "--overlay-src" in args
        src_idx = args.index("--overlay-src")
        assert args[src_idx + 1] == "/src"
        assert "--tmp-overlay" in args
        tmp_idx = args.index("--tmp-overlay")
        assert args[tmp_idx + 1] == "/dest"

    def test_persistent_overlay(self):
        """Persistent overlay produces --overlay-src and --overlay."""
        config = make_config(
            overlays=[
                OverlayConfig(
                    source="/src",
                    dest="/dest",
                    mode="persistent",
                    write_dir="/writes",
                )
            ],
        )
        args = BubblewrapSerializer(config).serialize()
        assert "--overlay-src" in args
        assert "--overlay" in args
        overlay_idx = args.index("--overlay")
        assert args[overlay_idx + 1] == "/writes"


class TestCapabilities:
    """Test capability drop arguments."""

    def test_always_drops_all_capabilities_by_default(self, minimal_config):
        """Regression (#163): --cap-drop ALL is always emitted."""
        args = BubblewrapSerializer(minimal_config).serialize()
        cap_drop_indices = [i for i, x in enumerate(args) if x == "--cap-drop"]
        dropped_caps = {args[i + 1] for i in cap_drop_indices}
        assert "ALL" in dropped_caps

    def test_sandbox_config_and_tui_safe_defaults(self, monkeypatch):
        """Regression (#163): SandboxConfig and BubblewrapTUI start with safe isolation defaults."""
        from bui.tui.app import BubblewrapTUI

        monkeypatch.setenv("BUI_TEST_SECRET_TOKEN", "super-secret")
        monkeypatch.setenv("TERM", "xterm-256color")

        cfg = SandboxConfig(command=["bash"])
        assert cfg.user.unshare_user is True
        assert cfg.user.uid == 1000
        assert cfg.user.gid == 1000
        assert cfg.namespace.disable_userns is True
        assert cfg.namespace.seccomp_strict is True
        assert cfg.environment.clear_env is True
        assert cfg.process.protect_git is True

        app = BubblewrapTUI(command=["bash"])
        assert "BUI_TEST_SECRET_TOKEN" not in app.config.environment.keep_env_vars
        assert "TERM" in app.config.environment.keep_env_vars

    def test_drop_caps(self):
        """Dropping capabilities produces --cap-drop."""
        config = make_config(drop_caps={"CAP_NET_RAW", "CAP_SYS_ADMIN"})
        args = BubblewrapSerializer(config).serialize()
        cap_drop_indices = [i for i, x in enumerate(args) if x == "--cap-drop"]
        dropped_caps = {args[i + 1] for i in cap_drop_indices}
        assert "ALL" in dropped_caps
        assert "CAP_NET_RAW" in dropped_caps
        assert "CAP_SYS_ADMIN" in dropped_caps


class TestEnvironment:
    """Test environment variable arguments."""

    def test_clear_env(self):
        """clear_env produces --clearenv."""
        config = make_config(environment={"clear_env": True})
        args = BubblewrapSerializer(config).serialize()
        assert "--clearenv" in args

    @patch.dict("os.environ", {"PATH": "/usr/bin", "HOME": "/home/user"}, clear=True)
    def test_keep_env_vars_with_clearenv(self):
        """Kept env vars are re-set after --clearenv."""
        config = make_config(
            environment={
                "clear_env": True,
                "keep_env_vars": {"PATH"},
            },
        )
        args = BubblewrapSerializer(config).serialize()
        assert "--clearenv" in args
        assert "--setenv" in args
        setenv_idx = args.index("--setenv")
        assert args[setenv_idx + 1] == "PATH"
        assert args[setenv_idx + 2] == "/usr/bin"

    def test_unset_env_vars(self):
        """Unset env vars produce --unsetenv."""
        config = make_config(
            environment={
                "clear_env": False,
                "unset_env_vars": {"SECRET_VAR"},
            },
        )
        args = BubblewrapSerializer(config).serialize()
        assert "--unsetenv" in args
        unset_idx = args.index("--unsetenv")
        assert args[unset_idx + 1] == "SECRET_VAR"

    def test_custom_env_vars(self):
        """Custom env vars produce --setenv."""
        config = make_config(
            environment={"custom_env_vars": {"MY_VAR": "my_value"}},
        )
        args = BubblewrapSerializer(config).serialize()
        assert "--setenv" in args
        # Find the custom var setenv
        for i, arg in enumerate(args):
            if arg == "--setenv" and i + 1 < len(args) and args[i + 1] == "MY_VAR":
                assert args[i + 2] == "my_value"
                break
        else:
            pytest.fail("Custom env var not found")

    def test_custom_hostname(self):
        """Custom hostname produces --hostname."""
        config = make_config(hostname={"custom_hostname": "sandbox"})
        args = BubblewrapSerializer(config).serialize()
        assert "--hostname" in args
        hostname_idx = args.index("--hostname")
        assert args[hostname_idx + 1] == "sandbox"


class TestDesktopIntegration:
    """Test desktop integration arguments."""

    @patch("bui.core.detection.detect_dbus_session")
    def test_allow_dbus(self, mock_dbus):
        """allow_dbus binds D-Bus paths."""
        mock_dbus.return_value = ["/run/user/1000/bus"]
        config = make_config(desktop={"allow_dbus": True})
        args = BubblewrapSerializer(config).serialize()
        assert "/run/user/1000/bus" in args

    @patch("bui.core.detection.detect_dbus_session")
    def test_allow_dbus_raises_when_no_socket_found(self, mock_dbus):
        """allow_dbus raises error when no D-Bus socket found."""
        mock_dbus.return_value = []  # No D-Bus paths found
        config = make_config(desktop={"allow_dbus": True})
        with pytest.raises(ValueError) as exc_info:
            BubblewrapSerializer(config).serialize()
        assert "D-Bus" in str(exc_info.value)
        assert "no D-Bus session socket found" in str(exc_info.value)

    @patch("bui.core.detection.detect_display_server")
    def test_allow_display(self, mock_display):
        """allow_display requires explicit allow_x11=True on X11-only hosts (#358)."""
        from bui.core.detection import DisplayServerInfo
        mock_display.return_value = DisplayServerInfo(
            type="x11",
            paths=["/tmp/.X11-unix"],
            env_vars=["DISPLAY"],
        )
        # Fail closed when allow_x11=False (default) even on X11-only hosts
        config_blocked = make_config(desktop={"allow_display": True, "allow_x11": False})
        args_blocked = BubblewrapSerializer(config_blocked).serialize()
        assert "/tmp/.X11-unix" not in args_blocked

        # Explicit opt-in allow_x11=True binds X11 socket
        config = make_config(desktop={"allow_display": True, "allow_x11": True})
        args = BubblewrapSerializer(config).serialize()
        assert "/tmp/.X11-unix" in args

    @patch("pathlib.Path.exists", return_value=True)
    @patch("pathlib.Path.home")
    def test_bind_user_config(self, mock_home, mock_exists):
        """bind_user_config binds ~/.config via bound_dirs (Quick Shortcuts flow)."""
        from bui.core.model import BoundDirectory
        mock_home.return_value = Path("/home/testuser")
        # Quick shortcuts now work through bound_dirs, not config.desktop values
        config = make_config()
        config.bound_dirs.append(BoundDirectory(path=Path("/home/testuser/.config"), readonly=True))
        args = BubblewrapSerializer(config).serialize()
        assert "/home/testuser/.config" in args


class TestFullConfig:
    """Test with full_config fixture for integration."""

    def test_full_config_serializes(self, full_config):
        """Full config produces valid bwrap args."""
        args = BubblewrapSerializer(full_config).serialize()
        assert args[0] == "bwrap"
        assert "--" in args
        # Command is at the end
        sep_idx = args.index("--")
        assert args[sep_idx + 1 :] == ["python", "script.py", "--arg"]

    def test_full_config_has_expected_flags(self, full_config):
        """Full config includes expected flags."""
        args = BubblewrapSerializer(full_config).serialize()
        # From namespace config
        assert "--unshare-user" in args
        assert "--unshare-pid" in args
        assert "--unshare-ipc" in args
        # From process config
        assert "--die-with-parent" in args
        assert "--new-session" in args
        assert "--chdir" in args
        # From environment
        assert "--clearenv" in args
        assert "--hostname" in args
        # From network
        assert "--share-net" in args


class TestVirtualUser:
    """Test virtual user (synthetic passwd/group) features."""

    def test_get_virtual_user_data_with_username(self):
        """Virtual user data is generated when username and uid > 0."""
        config = make_config(
            user={"unshare_user": True, "uid": 1000, "gid": 1000, "username": "testuser"}
        )
        serializer = BubblewrapSerializer(config)
        data = serializer.get_virtual_user_data()
        assert len(data) == 2
        # Check passwd content
        passwd_content, passwd_path = data[0]
        assert passwd_path == "/etc/passwd"
        assert "testuser:x:1000:1000" in passwd_content
        assert "/home/testuser" in passwd_content
        # Check group content
        group_content, group_path = data[1]
        assert group_path == "/etc/group"
        assert "testuser:x:1000" in group_content

    def test_get_virtual_user_data_uid_zero_with_username(self):
        """Virtual user data is generated for uid 0 when username is set."""
        config = make_config(
            user={"unshare_user": True, "uid": 0, "gid": 0, "username": "root",
                  "synthetic_passwd": True}
        )
        serializer = BubblewrapSerializer(config)
        data = serializer.get_virtual_user_data()
        assert len(data) == 2
        # Check passwd content uses /root as home
        passwd_content, passwd_path = data[0]
        assert passwd_path == "/etc/passwd"
        assert "root:x:0:0" in passwd_content
        assert "/root" in passwd_content
        # Check group content
        group_content, group_path = data[1]
        assert group_path == "/etc/group"
        assert "root:x:0" in group_content

    def test_get_virtual_user_data_uid_zero_no_username(self):
        """No virtual user data for uid 0 without username."""
        config = make_config(
            user={"unshare_user": True, "uid": 0, "gid": 0, "username": ""}
        )
        serializer = BubblewrapSerializer(config)
        data = serializer.get_virtual_user_data()
        assert data == []

    def test_get_virtual_user_data_no_username(self):
        """No virtual user data when username is empty."""
        config = make_config(
            user={"unshare_user": True, "uid": 1000, "gid": 1000, "username": ""}
        )
        serializer = BubblewrapSerializer(config)
        data = serializer.get_virtual_user_data()
        assert data == []

    def test_serialize_virtual_user_args_with_file_map(self):
        """Virtual user args include file bindings when file_map provided."""
        config = make_config(
            user={"unshare_user": True, "uid": 1000, "gid": 1000, "username": "testuser",
                  "synthetic_passwd": True}
        )
        serializer = BubblewrapSerializer(config)
        file_map = {"/etc/passwd": "/tmp/passwd", "/etc/group": "/tmp/group"}
        args = serializer.serialize(file_map=file_map)
        # Should have ro-bind for the files
        assert "--ro-bind" in args
        assert "/tmp/passwd" in args
        assert "/tmp/group" in args
        assert "/etc/passwd" in args
        assert "/etc/group" in args

    def test_serialize_virtual_user_creates_home_dir(self):
        """Virtual user args create home directory when no home overlay exists."""
        config = make_config(
            user={
                "unshare_user": True,
                "uid": 1000,
                "gid": 1000,
                "username": "testuser",
                "synthetic_passwd": True,
            }
        )
        serializer = BubblewrapSerializer(config)
        file_map = {"/etc/passwd": "/tmp/passwd", "/etc/group": "/tmp/group"}
        args = serializer.serialize(file_map=file_map)
        # Should create /home and /home/testuser directories
        home_dir_indices = [i for i, x in enumerate(args) if x == "--dir"]
        home_dirs = [args[i + 1] for i in home_dir_indices if i + 1 < len(args)]
        assert "/home" in home_dirs
        assert "/home/testuser" in home_dirs
        # Should set HOME env var
        assert "--setenv" in args
        for i, arg in enumerate(args):
            if arg == "--setenv" and i + 1 < len(args) and args[i + 1] == "HOME":
                assert args[i + 2] == "/home/testuser"
                break
        else:
            pytest.fail("HOME env var not set")

    def test_serialize_virtual_user_creates_etc(self):
        """When synthetic_passwd enabled and username set with uid > 0, --dir /etc is created."""
        config = make_config(
            user={
                "unshare_user": True,
                "uid": 1000,
                "gid": 1000,
                "username": "testuser",
                "synthetic_passwd": True,
            }
        )
        serializer = BubblewrapSerializer(config)
        file_map = {"/etc/passwd": "/tmp/passwd", "/etc/group": "/tmp/group"}
        args = serializer.serialize(file_map=file_map)
        # Should have --dir /etc for synthetic passwd/group
        dir_indices = [i for i, x in enumerate(args) if x == "--dir"]
        dirs_created = [args[i + 1] for i in dir_indices if i + 1 < len(args)]
        assert "/etc" in dirs_created

    def test_serialize_virtual_user_with_home_overlay(self):
        """When home overlay exists, home dirs are not created (overlay handles it)."""
        config = make_config(
            user={
                "unshare_user": True,
                "uid": 1000,
                "gid": 1000,
                "username": "testuser",
                "synthetic_passwd": True,
            },
            overlays=[OverlayConfig(source="", dest="/home/testuser", mode="tmpfs")],
        )
        serializer = BubblewrapSerializer(config)
        file_map = {"/etc/passwd": "/tmp/passwd", "/etc/group": "/tmp/group"}
        args = serializer.serialize(file_map=file_map)
        # Should NOT have --dir /home or --dir /home/testuser (overlay handles it)
        dir_indices = [i for i, x in enumerate(args) if x == "--dir"]
        dirs_created = [args[i + 1] for i in dir_indices if i + 1 < len(args)]
        assert "/home" not in dirs_created
        assert "/home/testuser" not in dirs_created
        # Should NOT set HOME (overlay handler does this)
        home_set = False
        for i, arg in enumerate(args):
            if arg == "--setenv" and i + 1 < len(args) and args[i + 1] == "HOME":
                home_set = True
                break
        assert not home_set


class TestOverlayModes:
    """Test the three overlay modes in detail."""

    def test_tmpfs_mode_no_source(self):
        """Tmpfs mode creates simple --tmpfs without source."""
        config = make_config(
            overlays=[OverlayConfig(source="", dest="/data", mode="tmpfs")]
        )
        args = BubblewrapSerializer(config).serialize()
        # Find the tmpfs for /data
        found = False
        for i, arg in enumerate(args):
            if arg == "--tmpfs" and i + 1 < len(args) and args[i + 1] == "/data":
                found = True
                break
        assert found

    def test_overlay_mode_requires_source(self):
        """Overlay mode requires source to produce args."""
        config = make_config(
            overlays=[OverlayConfig(source="", dest="/data", mode="overlay")]
        )
        args = BubblewrapSerializer(config).serialize()
        # Should not have any overlay args for /data
        assert "--tmp-overlay" not in args or "/data" not in args

    def test_persistent_mode_empty_source(self):
        """Persistent mode with empty source binds write_dir directly."""
        config = make_config(
            overlays=[OverlayConfig(source="", dest="/data", mode="persistent", write_dir="/writes")]
        )
        args = BubblewrapSerializer(config).serialize()
        # Without source, should use --bind instead of --overlay
        assert "--bind" in args
        bind_idx = args.index("--bind")
        assert args[bind_idx + 1] == "/writes"
        assert args[bind_idx + 2] == "/data"
        # Should NOT have --overlay-src
        assert "--overlay-src" not in args

    def test_persistent_mode_with_source(self):
        """Persistent mode with source creates full overlay."""
        config = make_config(
            overlays=[OverlayConfig(source="/src", dest="/data", mode="persistent", write_dir="/writes")]
        )
        args = BubblewrapSerializer(config).serialize()
        assert "--overlay-src" in args
        src_idx = args.index("--overlay-src")
        assert args[src_idx + 1] == "/src"
        assert "--overlay" in args


class TestArgumentOrdering:
    """Test that bwrap arguments are ordered correctly."""

    def test_overlays_come_after_bound_dirs(self):
        """Overlays must come after bound_dirs so they can override subdirectories.

        This is critical for package manager overlays: if /usr is bound read-only,
        an overlay on /usr/lib/sysimage/rpm must come AFTER to override it.
        """
        config = make_config(
            bound_dirs=[BoundDirectory(path=Path("/usr"), readonly=True)],
            overlays=[
                OverlayConfig(
                    source="/usr/lib/sysimage/rpm",
                    dest="/usr/lib/sysimage/rpm",
                    mode="persistent",
                    write_dir="/tmp/overlay-writes",
                )
            ],
        )
        args = BubblewrapSerializer(config).serialize()

        # Find positions of the ro-bind for /usr and overlay-src for the rpm dir
        ro_bind_usr_idx = None
        overlay_src_idx = None

        for i, arg in enumerate(args):
            if arg == "--ro-bind" and i + 1 < len(args) and args[i + 1] == "/usr":
                ro_bind_usr_idx = i
            if arg == "--overlay-src" and i + 1 < len(args) and args[i + 1] == "/usr/lib/sysimage/rpm":
                overlay_src_idx = i

        assert ro_bind_usr_idx is not None, "Expected --ro-bind /usr in args"
        assert overlay_src_idx is not None, "Expected --overlay-src /usr/lib/sysimage/rpm in args"
        assert overlay_src_idx > ro_bind_usr_idx, (
            f"Overlay ({overlay_src_idx}) must come after bound dir ({ro_bind_usr_idx}) "
            "so it can override the read-only bind"
        )

    def test_serialize_colored_matches_serialize_across_overlays_and_mediated_sockets(self):
        """Regression (#265): serialize() and serialize_colored() share one canonical plan."""
        import shlex
        from rich.text import Text
        from bui.core.runtime_bindings import RuntimeBindings

        cfg = make_config(
            command=["/usr/bin/app", "--flag", "a b"],
            desktop={"allow_display": True, "allow_dbus": True, "dbus_raw": False},
            bound_dirs=[
                BoundDirectory(path=Path("/home/user/repo"), readonly=False),
                BoundDirectory(path=Path("/home/user/repo/.env"), readonly=True),
                BoundDirectory(path=Path("/home/user/repo/secret"), empty_tmpfs=True),
            ],
            overlays=[
                OverlayConfig(
                    source="/home/user/repo",
                    dest="/home/user/repo",
                    mode="overlay",
                )
            ],
        )
        cfg.runtime_bindings = RuntimeBindings(
            dbus_proxy_socket="/run/user/1000/bui/dbus-abc/bus",
            dbus_sandbox_path="/run/user/1000/bus",
            wayland_security_socket="/run/user/1000/bui/wayland/wl-sec.sock",
            wayland_sandbox_path="/run/user/1000/wayland-0",
            wayland_display_name="wayland-0",
        )

        serializer = BubblewrapSerializer(cfg)
        plain = serializer.serialize()
        colored = serializer.serialize_colored()
        rendered_tokens = shlex.split(Text.from_markup(colored).plain)
        assert rendered_tokens == plain

        # Both RO .env and empty_tmpfs secret must be promoted after the overlay,
        # and mediated desktop sockets must also layer after the overlay.
        ov_idx = plain.index("--tmp-overlay")
        env_idx = plain.index("/home/user/repo/.env")
        sec_idx = plain.index("/home/user/repo/secret")
        wl_idx = plain.index("/run/user/1000/bui/wayland/wl-sec.sock")
        dbus_idx = plain.index("/run/user/1000/bui/dbus-abc/bus")
        assert ov_idx < env_idx
        assert ov_idx < sec_idx
        assert ov_idx < wl_idx
        assert ov_idx < dbus_idx

    def test_bwrap_module_does_not_import_rich(self):
        """Regression (#265): importing bui.core.bwrap must not pull in rich."""
        import subprocess
        import sys

        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys, bui.core.bwrap; assert 'rich' not in sys.modules",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr


# ---------------------------------------------------------------------------
# Rich markup escaping in BubblewrapSerializer/Summarizer
# ---------------------------------------------------------------------------


class TestBwrapMarkupEscaping:
    """Colored bwrap output escapes untrusted Rich markup."""

    def test_bwrap_colored_output_escapes_rich_markup(self):
        evil = "/tmp/[red]evil[/red][/bold]"
        cfg = SandboxConfig(command=["echo", "[bold]hi[/bold]"])
        cfg.bound_dirs.append(BoundDirectory(path=Path(evil), readonly=True))
        cfg.overlays.append(OverlayConfig(source=evil, dest=evil, mode="persistent", write_dir=evil))

        colored = BubblewrapSerializer(cfg).serialize_colored()
        rendered_cmd = render_markup(colored)
        assert "[red]evil[/red]" in rendered_cmd.plain
        assert "[bold]hi[/bold]" in rendered_cmd.plain

        summary_colored = BubblewrapSummarizer(cfg).summarize_colored()
        rendered_sum = render_markup(summary_colored)
        assert "[red]evil[/red]" in rendered_sum.plain
        assert "[bold]hi[/bold]" in rendered_sum.plain

    def test_bwrap_colored_output_strips_ansi_and_osc_escapes_preserving_quotes_369(self):
        """#369 (F-12): sanitize_terminal_text runs before escape_markup across bwrap_display.py."""
        osc52 = "\x1b]52;c;;cHduZWQ=\x07"
        hostile = f"[@click=app.run_sandbox][/red][link=file:///etc/passwd]x[/link]{osc52}"
        cfg = SandboxConfig(command=["echo", hostile, '"quoted"'])
        cfg.bound_dirs.append(BoundDirectory(path=Path(f"/tmp/safe-{hostile}"), readonly=True))
        cfg.overlays.append(
            OverlayConfig(
                source=f"/tmp/src-{hostile}",
                dest=f"/tmp/dst-{hostile}",
                mode="persistent",
                write_dir=f"/tmp/wr-{hostile}",
            )
        )

        colored = BubblewrapSerializer(cfg).serialize_colored()
        assert "\x1b" not in colored
        assert "\x07" not in colored
        rendered_cmd = render_markup(colored)
        assert "\x1b" not in rendered_cmd.plain
        assert '"quoted"' in rendered_cmd.plain
        for span in rendered_cmd.spans:
            assert not getattr(span.style, "link", None)
            meta = getattr(span.style, "meta", None) or {}
            assert "@click" not in meta

        summary_colored = BubblewrapSummarizer(cfg).summarize_colored()
        assert "\x1b" not in summary_colored
        assert "\x07" not in summary_colored
        rendered_sum = render_markup(summary_colored)
        assert "\x1b" not in rendered_sum.plain
        assert '"quoted"' in rendered_sum.plain
        for span in rendered_sum.spans:
            assert not getattr(span.style, "link", None)
            meta = getattr(span.style, "meta", None) or {}
            assert "@click" not in meta


class TestTmpfsSizeDevSummaryAndHomeOverlayHardening:
    """Verify tmpfs_size on /dev/shm and tmpfs overlays, dev_mode=full summary, and _has_home_overlay (#385)."""

    def test_tmpfs_size_shm_overlays_dev_summary_and_non_root_home_overlay(self):
        from bui.core.model.serializers import vfs_to_summary

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.vfs.mount_tmp = True
        cfg.vfs.mount_shm = True
        cfg.vfs.tmpfs_size = "64M"
        cfg.overlays = [OverlayConfig(source="", dest="/work", mode="tmpfs")]
        args = BubblewrapSerializer(cfg).serialize()

        size_str = str(64 * 1024 * 1024)
        quads = list(zip(args, args[1:], args[2:], args[3:]))
        assert ("--size", size_str, "--tmpfs", "/tmp") in quads
        assert ("--size", size_str, "--tmpfs", "/dev/shm") in quads
        assert ("--size", size_str, "--tmpfs", "/work") in quads

        cfg.vfs.dev_mode = "full"
        summary = vfs_to_summary(cfg.vfs) or ""
        assert "MS_NODEV" in summary
        assert "Full host device access" not in summary

        cfg_uid = SandboxConfig(command=["/bin/true"])
        cfg_uid.overlays = [OverlayConfig(source="", dest="/root", mode="tmpfs")]
        ser = BubblewrapSerializer(cfg_uid)
        assert ser._has_home_overlay("/home/alice") is False
        assert ser._has_home_overlay("/root") is True
