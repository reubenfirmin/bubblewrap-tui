"""Tests for virtual_files module."""

import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from bui.core.model import SandboxConfig
from bui.core.virtual_files import VirtualFile, VirtualFileManager, create_virtual_files


class TestVirtualFile:
    """Tests for VirtualFile dataclass."""

    def test_creation(self):
        """VirtualFile can be created with all fields."""
        vf = VirtualFile(
            source_path="/tmp/passwd",
            dest_path="/etc/passwd",
            description="Synthetic user identity",
        )
        assert vf.source_path == "/tmp/passwd"
        assert vf.dest_path == "/etc/passwd"
        assert vf.description == "Synthetic user identity"


class TestVirtualFileManager:
    """Tests for VirtualFileManager class."""

    def test_creates_temp_directory(self):
        """Manager allocates its temp directory lazily on first write (#267)."""
        manager = VirtualFileManager()
        assert manager.tmp_dir is None
        path = manager.add_file("data", "/etc/passwd", "Passwd")
        try:
            assert manager.tmp_dir is not None
            assert os.path.isdir(manager.tmp_dir)
            assert "bui-vfiles-" in manager.tmp_dir
            assert Path(path).parent == Path(manager.tmp_dir)
        finally:
            manager.cleanup()

    def test_add_file_creates_file(self):
        """add_file creates a temp file with correct content."""
        manager = VirtualFileManager()
        content = "root:x:0:0:root:/root:/bin/bash"

        path = manager.add_file(content, "/etc/passwd", "Test passwd")

        assert os.path.exists(path)
        assert Path(path).read_text() == content
        # File should be read-only
        assert (os.stat(path).st_mode & 0o777) == 0o444

    def test_add_file_tracks_in_files_list(self):
        """add_file adds VirtualFile to the files list."""
        manager = VirtualFileManager()

        manager.add_file("content", "/etc/passwd", "Passwd file")

        assert len(manager.files) == 1
        assert manager.files[0].dest_path == "/etc/passwd"
        assert manager.files[0].description == "Passwd file"

    def test_add_multiple_files(self):
        """Can add multiple virtual files."""
        manager = VirtualFileManager()

        manager.add_file("passwd content", "/etc/passwd", "Passwd")
        manager.add_file("group content", "/etc/group", "Group")

        assert len(manager.files) == 2

    def test_get_file_map(self):
        """get_file_map returns dest_path -> source_path mapping."""
        manager = VirtualFileManager()

        passwd_path = manager.add_file("passwd", "/etc/passwd", "Passwd")
        group_path = manager.add_file("group", "/etc/group", "Group")

        file_map = manager.get_file_map()

        assert file_map["/etc/passwd"] == passwd_path
        assert file_map["/etc/group"] == group_path

    def test_get_file_map_empty(self):
        """get_file_map returns empty dict when no files added."""
        manager = VirtualFileManager()
        assert manager.get_file_map() == {}

    def test_get_summary(self):
        """get_summary returns human-readable list."""
        manager = VirtualFileManager()

        manager.add_file("passwd", "/etc/passwd", "Synthetic user identity")
        manager.add_file("group", "/etc/group", "Synthetic group")

        summary = manager.get_summary()

        assert len(summary) == 2
        assert "/etc/passwd: Synthetic user identity" in summary
        assert "/etc/group: Synthetic group" in summary

    def test_get_bwrap_args(self):
        """get_bwrap_args returns correct --ro-bind arguments."""
        manager = VirtualFileManager()

        passwd_path = manager.add_file("passwd", "/etc/passwd", "Passwd")
        group_path = manager.add_file("group", "/etc/group", "Group")

        args = manager.get_bwrap_args()

        assert "--ro-bind" in args
        assert passwd_path in args
        assert "/etc/passwd" in args
        assert group_path in args
        assert "/etc/group" in args

    def test_get_bwrap_args_empty(self):
        """get_bwrap_args returns empty list when no files added."""
        manager = VirtualFileManager()
        assert manager.get_bwrap_args() == []

    def test_filename_derived_from_dest_path(self):
        """Temp filename is derived from dest_path."""
        manager = VirtualFileManager()

        path = manager.add_file("content", "/etc/passwd", "Desc")

        assert Path(path).name == "passwd"


class TestCreateVirtualFiles:
    """Tests for create_virtual_files function."""

    def test_creates_manager(self):
        """create_virtual_files returns a VirtualFileManager."""
        config = SandboxConfig(command=["bash"])
        manager = create_virtual_files(config)
        assert isinstance(manager, VirtualFileManager)

    def test_no_files_without_synthetic_passwd(self):
        """No virtual files created when synthetic_passwd is disabled."""
        config = SandboxConfig(command=["bash"])
        config.user.synthetic_passwd = False
        # This test isolates user files from the independent seccomp output.
        config.namespace.enable_seccomp = False
        config.namespace.seccomp_strict = False

        manager = create_virtual_files(config)

        assert len(manager.files) == 0

    def test_creates_passwd_group_with_synthetic_user(self):
        """Creates passwd and group files when synthetic_passwd is enabled."""
        config = SandboxConfig(command=["bash"])
        config.user.unshare_user = True
        config.user.synthetic_passwd = True
        config.user.username = "testuser"
        config.user.uid = 1000
        config.user.gid = 1000

        manager = create_virtual_files(config)

        file_map = manager.get_file_map()
        assert "/etc/passwd" in file_map
        assert "/etc/group" in file_map

        # Check passwd content
        passwd_content = Path(file_map["/etc/passwd"]).read_text()
        assert "testuser" in passwd_content
        assert "1000" in passwd_content

    def test_passwd_description(self):
        """Virtual files have appropriate descriptions."""
        config = SandboxConfig(command=["bash"])
        config.user.unshare_user = True
        config.user.synthetic_passwd = True
        config.user.username = "testuser"
        config.user.uid = 1000
        config.user.gid = 1000

        manager = create_virtual_files(config)

        summary = manager.get_summary()
        assert any("Synthetic user identity" in s for s in summary)
        assert any("Synthetic group" in s for s in summary)

    def test_raises_error_when_uid_is_none(self):
        """Raises error when synthetic_passwd enabled but uid is None."""
        config = SandboxConfig(command=["bash"])
        config.user.unshare_user = True
        config.user.synthetic_passwd = True
        config.user.username = "testuser"
        config.user.uid = None  # Missing uid
        config.user.gid = 1000

        with pytest.raises(ValueError) as exc_info:
            create_virtual_files(config)
        assert "uid" in str(exc_info.value)
        assert "testuser" in str(exc_info.value)

    def test_raises_error_when_gid_is_none(self):
        """Raises error when synthetic_passwd enabled but gid is None."""
        config = SandboxConfig(command=["bash"])
        config.user.unshare_user = True
        config.user.synthetic_passwd = True
        config.user.username = "testuser"
        config.user.uid = 1000
        config.user.gid = None  # Missing gid

        with pytest.raises(ValueError) as exc_info:
            create_virtual_files(config)
        assert "gid" in str(exc_info.value)
        assert "testuser" in str(exc_info.value)

    def test_seccomp_fails_closed_when_unavailable_and_cleans_up(self):
        """Regression (#168): enabled seccomp raises SeccompError when libseccomp is unavailable."""
        from bui.core.seccomp_filter import SeccompError

        config = SandboxConfig(command=["bash"])
        config.namespace.enable_seccomp = True
        config.namespace.seccomp_strict = True

        with patch("bui.core.seccomp_filter.check_seccomp", return_value=False):
            with pytest.raises(SeccompError, match="libseccomp"):
                create_virtual_files(config)

    def test_seccomp_exempts_chroot_only_when_disable_userns_false(self):
        """Regression (#168): chroot is blocked when disable_userns=True, exempted when False (Chromium sandbox)."""
        captured: list[list[str]] = []

        def fake_gen(blocked=None, *, block_userns=False):
            captured.append((list(blocked or []), block_userns))
            return b"BPF"

        with patch("bui.core.seccomp_filter.check_seccomp", return_value=True), \
             patch("bui.core.seccomp_filter.generate_seccomp_filter", side_effect=fake_gen):
            cfg_strict = SandboxConfig(command=["bash"])
            cfg_strict.namespace.disable_userns = True
            m1 = create_virtual_files(cfg_strict)
            m1.cleanup()

            cfg_browser = SandboxConfig(command=["chrome"])
            cfg_browser.namespace.disable_userns = False
            m2 = create_virtual_files(cfg_browser)
            m2.cleanup()

        assert "chroot" in captured[0][0]
        assert captured[0][1] is True
        assert "chroot" not in captured[1][0]
        assert captured[1][1] is False


class TestVirtualFileManagerCleanup:
    """Tests for temp directory cleanup on failure."""

    def test_add_file_cleans_up_on_write_failure(self):
        """Temp directory is cleaned up if file write fails."""
        manager = VirtualFileManager()
        created_dirs: list[str] = []
        orig_ensure = manager._ensure_tmp_dir

        def _track_ensure() -> str:
            d = orig_ensure()
            created_dirs.append(d)
            return d

        manager._ensure_tmp_dir = _track_ensure  # type: ignore[method-assign]

        # Mock write_file_atomic to raise OSError
        with patch("bui.core.virtual_files.write_file_atomic", side_effect=OSError("Disk full")):
            with pytest.raises(OSError):
                manager.add_file("content", "/etc/passwd", "Test")

        # Temp directory was created on write attempt and cleaned up on failure
        assert len(created_dirs) == 1
        assert not os.path.exists(created_dirs[0])
        assert manager.tmp_dir is None

    def test_add_file_reraises_exception(self):
        """OSError is re-raised after cleanup."""
        manager = VirtualFileManager()

        with patch("bui.core.virtual_files.write_file_atomic", side_effect=OSError("Permission denied")):
            with pytest.raises(OSError, match="Permission denied"):
                manager.add_file("content", "/etc/passwd", "Test")

    def test_add_binary_file_is_atomic_readonly_and_exclusive(self):
        """add_binary_file uses O_CREAT|O_EXCL mode 0o444 and cleans up on collision."""
        manager = VirtualFileManager()
        try:
            path = Path(manager.add_binary_file(b"\x01\x02\x03", "/seccomp.bpf", "BPF"))
            created_dir = manager.tmp_dir
            assert created_dir is not None
            assert path.read_bytes() == b"\x01\x02\x03"
            assert (path.stat().st_mode & 0o777) == 0o444

            with pytest.raises(FileExistsError):
                manager.add_binary_file(b"\x04", "/seccomp.bpf", "Duplicate")
            assert not os.path.exists(created_dir)
            assert manager.tmp_dir is None
        finally:
            manager.cleanup()

    def test_create_virtual_files_cleans_up_tmpdir_on_seccomp_error(self, tmp_path, monkeypatch):
        """Regression (#267): create_virtual_files cleans up bui-vfiles-* when filter generation fails."""
        from bui.core.seccomp_filter import SeccompError

        monkeypatch.setenv("TMPDIR", str(tmp_path))
        cfg = SandboxConfig(command=["/bin/true"])
        cfg.namespace.enable_seccomp = True

        with (
            patch("bui.core.seccomp_filter.check_seccomp", return_value=True),
            patch("bui.core.seccomp_filter.generate_seccomp_filter", side_effect=SeccompError("boom")),
        ):
            with pytest.raises(SeccompError, match="boom"):
                create_virtual_files(cfg)

        assert list(tmp_path.glob("bui-vfiles-*")) == []

    def test_summarize_describes_virtual_files_without_creating_tmpdirs(self, tmp_path, monkeypatch):
        """Regression (#267): BubblewrapSummarizer.summarize() never touches the filesystem or tempfiles."""
        import tempfile

        from bui.core.bwrap_display import BubblewrapSummarizer
        from bui.core.seccomp_filter import SeccompError

        monkeypatch.setenv("TMPDIR", str(tmp_path))
        cfg = SandboxConfig(command=["/bin/true"])
        cfg.namespace.enable_seccomp = True
        cfg.user.unshare_user = True
        cfg.user.synthetic_passwd = True
        cfg.user.username = "sandbox"
        cfg.user.uid = 1000
        cfg.user.gid = 1000

        def _forbid_fs(*_args, **_kwargs):
            raise AssertionError("summarize/describe_virtual_files must never create temp files or dirs")

        # Seccomp build failure reports UNAVAILABLE and creates zero temp files/dirs
        with (
            patch.object(tempfile, "mkdtemp", side_effect=_forbid_fs),
            patch.object(tempfile, "NamedTemporaryFile", side_effect=_forbid_fs),
            patch("bui.core.seccomp_filter.check_seccomp", return_value=True),
            patch("bui.core.seccomp_filter.build_seccomp_filter", side_effect=SeccompError("boom")),
        ):
            summary_err = BubblewrapSummarizer(cfg).summarize()
        assert "/seccomp.bpf: UNAVAILABLE — boom" in summary_err
        assert "/etc/passwd: Synthetic user identity" in summary_err
        assert list(tmp_path.iterdir()) == []

        # Real in-memory seccomp build success (no NamedTemporaryFile, no mkdtemp)
        with (
            patch.object(tempfile, "mkdtemp", side_effect=_forbid_fs),
            patch.object(tempfile, "NamedTemporaryFile", side_effect=_forbid_fs),
            patch("bui.core.seccomp_filter.check_seccomp", return_value=True),
            patch("bui.core.seccomp_filter.build_seccomp_filter", return_value=object()),
        ):
            summary_ok = BubblewrapSummarizer(cfg).summarize()
        assert "/seccomp.bpf: Seccomp syscall filter" in summary_ok
        assert list(tmp_path.iterdir()) == []

    def test_launch_with_no_virtual_files_leaves_zero_tmpdirs(self, tmp_path, monkeypatch):
        """Regression (#267): launch with synthetic identity and seccomp disabled creates zero bui-vfiles-* dirs."""
        from bui.core.launch import run_profile_command
        from bui.core.profiles import Profile

        monkeypatch.setenv("TMPDIR", str(tmp_path))
        cfg = SandboxConfig(command=["/bin/true"])
        cfg.namespace.enable_seccomp = False
        cfg.namespace.seccomp_strict = False
        cfg.user.synthetic_passwd = False
        cfg.user.unshare_user = False

        prof_path = tmp_path / "minimal.json"
        Profile(prof_path).save(cfg)

        captured_maps: list[object] = []

        def _fake_exec(_c, file_map, _build_fn, _name, _ov, **_kw):
            captured_maps.append(file_map)

        run_profile_command(
            profile_path=str(prof_path),
            command=["/bin/true"],
            execute_fn=_fake_exec,
        )
        assert captured_maps == [None]
        assert list(tmp_path.glob("bui-vfiles-*")) == []


class TestBatch6PrivateStagingAndFdChecks372:
    """#372: Stage vfiles, seccomp temp files, and git snapshots outside /tmp with strict FD checks."""

    def test_vfiles_seccomp_and_git_snapshot_stage_in_private_helpers_dir_not_tmp(self, tmp_path, monkeypatch):
        from bui.core.git_protect.quarantine import (
            GitProtectionSnapshot,
            load_git_snapshot_file,
            write_git_snapshot_file,
        )
        from bui.core.net.secrets_handoff import get_private_helpers_dir
        from bui.core.seccomp_filter import check_seccomp, generate_seccomp_filter

        rt_dir = tmp_path / "rt"
        rt_dir.mkdir(mode=0o700)
        fake_tmp = tmp_path / "shared-tmp"
        fake_tmp.mkdir()
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))
        monkeypatch.setenv("TMPDIR", str(fake_tmp))
        helpers_root = get_private_helpers_dir()
        assert helpers_root == rt_dir / "bui" / "helpers"

        # 1. VirtualFileManager stages under helpers_root, zero files in fake_tmp
        mgr = VirtualFileManager()
        try:
            p = Path(mgr.add_file("x", "/etc/passwd", "p"))
            assert p.parent.parent == helpers_root
            assert list(fake_tmp.iterdir()) == []
        finally:
            mgr.cleanup()

        # 2. GitProtectionSnapshot stages under helpers_root and rejects symlink/FIFO on load
        snap = GitProtectionSnapshot(rw_roots=(tmp_path,), known_git_entries=frozenset())
        snap_path = write_git_snapshot_file(snap)
        try:
            assert snap_path.parent == helpers_root
            assert list(fake_tmp.iterdir()) == []
            loaded = load_git_snapshot_file(snap_path)
            assert loaded.rw_roots == (tmp_path,)

            sym_snap = tmp_path / "sym-snap.json"
            sym_snap.symlink_to(snap_path)
            with pytest.raises(OSError):
                load_git_snapshot_file(sym_snap)
        finally:
            snap_path.unlink(missing_ok=True)

        # 3. generate_seccomp_filter stages under helpers_root (never fake_tmp)
        if check_seccomp():
            bpf = generate_seccomp_filter(["kexec_load"])
            assert bpf is not None and len(bpf) > 0
            assert list(fake_tmp.iterdir()) == []

    def test_add_binary_file_handles_short_writes_and_prepare_seccomp_fd_rejects_symlink(self, tmp_path):
        from bui.core.process_runner import prepare_seccomp_fd

        # 1. Short os.write loop writes all bytes intact
        mgr = VirtualFileManager()
        real_write = os.write
        payload = b"ABCDEFGHIJ"
        write_calls = 0

        def _chunked_write(fd: int, data) -> int:
            nonlocal write_calls
            write_calls += 1
            return real_write(fd, bytes(data)[:3])

        try:
            with patch("bui.core.virtual_files.os.write", side_effect=_chunked_write):
                p = Path(mgr.add_binary_file(payload, "/seccomp.bpf", "BPF"))
            assert p.read_bytes() == payload
            assert write_calls >= 4
        finally:
            mgr.cleanup()

        # 2. prepare_seccomp_fd rejects symlink and directory
        real_bpf = tmp_path / "real.bpf"
        real_bpf.write_bytes(b"BPF")
        sym_bpf = tmp_path / "sym.bpf"
        sym_bpf.symlink_to(real_bpf)
        with pytest.raises(OSError):
            prepare_seccomp_fd(["bwrap", "--", "/bin/true"], {"/seccomp.bpf": str(sym_bpf)})

        dir_bpf = tmp_path / "dir.bpf"
        dir_bpf.mkdir()
        with pytest.raises(ValueError, match="non-regular"):
            prepare_seccomp_fd(["bwrap", "--", "/bin/true"], {"/seccomp.bpf": str(dir_bpf)})

    def test_ensure_private_dir_verifies_fstat_uid(self, tmp_path):
        from bui.core.fileutils import ensure_private_dir

        d = tmp_path / "priv"
        d.mkdir(mode=0o755)
        fake_st = os.stat_result((0o40700, 1, 1, 2, os.getuid() + 1, os.getgid(), 0, 0, 0, 0))
        with patch("bui.core.fileutils.os.fstat", return_value=fake_st):
            with pytest.raises(PermissionError, match="another user"):
                ensure_private_dir(d)
