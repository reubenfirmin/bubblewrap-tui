"""Tests for file utilities."""

import os
import stat
from pathlib import Path

import pytest

from bui.core.fileutils import write_file_atomic


class TestWriteFileAtomic:
    """Test write_file_atomic function."""

    def test_creates_file_with_content(self, tmp_path):
        """File is created with correct content."""
        path = tmp_path / "test.txt"
        write_file_atomic(path, "hello world", 0o644)
        assert path.read_text() == "hello world"

    def test_creates_file_with_executable_permissions(self, tmp_path):
        """File is created with executable permissions."""
        path = tmp_path / "script.sh"
        write_file_atomic(path, "#!/bin/sh\necho hello", 0o755)
        mode = path.stat().st_mode
        assert mode & stat.S_IXUSR  # Owner execute
        assert mode & stat.S_IRUSR  # Owner read
        assert mode & stat.S_IWUSR  # Owner write

    def test_creates_file_with_readonly_permissions(self, tmp_path):
        """File is created with read-only permissions."""
        path = tmp_path / "readonly.txt"
        write_file_atomic(path, "read only content", 0o444)
        mode = path.stat().st_mode
        assert mode & stat.S_IRUSR  # Owner read
        assert not (mode & stat.S_IWUSR)  # No owner write

    def test_raises_if_file_exists(self, tmp_path):
        """Raises FileExistsError if file already exists."""
        path = tmp_path / "existing.txt"
        path.write_text("existing")
        with pytest.raises(FileExistsError):
            write_file_atomic(path, "new content", 0o644)

    def test_permissions_set_atomically(self, tmp_path):
        """Permissions are set at creation time, not after."""
        path = tmp_path / "atomic.txt"
        write_file_atomic(path, "content", 0o400)
        # If permissions were set atomically, the file should have been
        # created with 0o400 from the start, not 0o644 then chmod'd
        mode = path.stat().st_mode & 0o777
        assert mode == 0o400

    def test_handles_unicode_content(self, tmp_path):
        """Handles unicode content correctly."""
        path = tmp_path / "unicode.txt"
        content = "Hello 世界 🌍"
        write_file_atomic(path, content, 0o644)
        assert path.read_text() == content


class TestRuntimeDirAndSafeCleanup:
    """Regression tests for #164 (private runtime dirs, TOCTOU-free safe_rmtree, safe --clean)."""

    def test_ensure_private_dir_rejects_symlink_and_tightens_mode(self, tmp_path):
        from bui.core.fileutils import ensure_private_dir

        real = tmp_path / "real"
        real.mkdir(mode=0o755)
        ensure_private_dir(real)
        assert stat.S_IMODE(real.stat().st_mode) == 0o700

        link = tmp_path / "link"
        link.symlink_to(real)
        with pytest.raises(PermissionError, match="symlink"):
            ensure_private_dir(link)

    def test_safe_rmtree_removes_mode_000_dir_and_never_touches_symlink_targets(self, tmp_path):
        from bui.core.fileutils import safe_rmtree

        victim = tmp_path / "victim.txt"
        victim.write_text("protected")
        os.chmod(victim, 0o400)

        target = tmp_path / "compartment"
        locked = target / "locked"
        locked.mkdir(parents=True)
        (locked / "inner.txt").write_text("data")
        os.chmod(locked / "inner.txt", 0o000)
        os.chmod(locked, 0o000)
        (target / "escape-link").symlink_to(victim)

        safe_rmtree(target)
        assert not target.exists()
        assert victim.exists()
        assert stat.S_IMODE(victim.stat().st_mode) == 0o400

    def test_clean_temp_files_skips_symlinks_and_active_sandbox_dirs(self, tmp_path, capsys):
        from bui.core.fileutils import clean_temp_files
        from bui.core.runtime import RunningInstance, register_running_instance

        fake_tmp = tmp_path / "tmp"
        fake_tmp.mkdir()
        rdir = tmp_path / "running"
        rdir.mkdir(mode=0o700)

        stale_dir = fake_tmp / "bui-net-stale123"
        stale_dir.mkdir()
        (stale_dir / "wrapper.sh").write_text("#!/bin/sh\n")

        active_dir = fake_tmp / "bui-dbus-active456"
        active_dir.mkdir()
        (active_dir / "bus").write_text("")

        victim_dir = tmp_path / "victim-dir"
        victim_dir.mkdir()
        (victim_dir / "keep.txt").write_text("keep")
        sym_dir = fake_tmp / "bui-vfiles-symlink789"
        sym_dir.symlink_to(victim_dir)

        register_running_instance(
            RunningInstance(
                instance_id="live1",
                compartment="work",
                command=["bash"],
                root_pid=os.getpid(),
                dbus_proxy_socket=str(active_dir / "bus"),
            ),
            running_dir=rdir,
        )

        clean_temp_files(tmp_dir=fake_tmp, running_dir=rdir)
        out = capsys.readouterr().out
        assert not stale_dir.exists()
        assert active_dir.exists()
        assert "Skipped (in use)" in out
        assert victim_dir.exists() and (victim_dir / "keep.txt").exists()
