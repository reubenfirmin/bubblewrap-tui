"""Tests for file utilities."""

import os
import stat
from pathlib import Path

import pytest

from bui.core.fileutils import write_file_atomic
import subprocess
import sys
from bui.core.compartments import (
    clone_compartment,
    create_compartment,
    destroy_compartment,
    reset_compartment,
)
from bui.core.fileutils import safe_rmtree
from bui.core.git_protect import GitProtectionSnapshot, quarantine_new_git_entries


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
        from bui.core.runtime.cleanup import clean_temp_files
        from bui.core.runtime import RunningInstance, register_running_instance

        fake_tmp = tmp_path / "tmp"
        fake_tmp.mkdir()
        rdir = tmp_path / "running"
        rdir.mkdir(mode=0o700)

        from bui.core.runtime.registry import read_pid_starttime

        stale_dir = fake_tmp / "bui-net-stale123"
        stale_dir.mkdir(mode=0o700)
        os.chmod(stale_dir, 0o700)
        (stale_dir / "wrapper.sh").write_text("#!/bin/sh\n")
        os.utime(stale_dir, (1_000_000, 1_000_000))

        active_dir = fake_tmp / "bui-dbus-active456"
        active_dir.mkdir(mode=0o700)
        os.chmod(active_dir, 0o700)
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
                root_pid_starttime=read_pid_starttime(os.getpid()),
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


# ---------------------------------------------------------------------------
# Deep directory recursion and reduced RLIMIT_NOFILE safety (#251)
# ---------------------------------------------------------------------------


def _create_deep_tree(root: Path, depth: int) -> None:
    """Create a directory chain ``depth`` levels deep via dir_fd so it works past PATH_MAX."""
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    root.mkdir(parents=True, exist_ok=True)
    cur_fd = os.open(str(root), os.O_RDONLY | o_dir | o_nofollow)
    try:
        for i in range(depth):
            name = f"d{i}"
            os.mkdir(name, 0o700, dir_fd=cur_fd)
            nxt_fd = os.open(name, os.O_RDONLY | o_dir | o_nofollow, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
        # Drop a marker file at the bottom
        leaf_fd = os.open(
            "leaf.txt",
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow,
            0o600,
            dir_fd=cur_fd,
        )
        try:
            os.write(leaf_fd, b"deep-leaf")
        finally:
            os.close(leaf_fd)
    finally:
        os.close(cur_fd)


class TestDeepDirectoryRecursionAndFdLimits:
    """#251 (High): >1100-level nested trees must not break quarantine, rmtree, clone, reset, destroy."""

    def test_deep_tree_quarantines_sibling_git_and_safe_rmtree_succeeds(self, tmp_path):
        ws = tmp_path / "ws"
        ws.mkdir()
        tarpit = ws / "a_tarpit"
        _create_deep_tree(tarpit, depth=1150)

        # Plant a newly created malicious .git in a sibling directory
        evil_repo = ws / "z_evil"
        evil_git = evil_repo / ".git"
        evil_git.mkdir(parents=True)
        (evil_git / "config").write_text("[core]\n\tfsmonitor = ./pwn.sh\n", encoding="utf-8")

        snap = GitProtectionSnapshot(rw_roots=(ws,), known_git_entries=frozenset())
        diags: list[str] = []
        quarantined = quarantine_new_git_entries(snap, diagnostics=diags)

        assert diags == []
        assert len(quarantined) == 1
        assert quarantined[0][0] == evil_git
        assert not evil_git.exists()
        assert quarantined[0][1].exists()

        # safe_rmtree must remove the 1150-level tree without RecursionError or EMFILE
        safe_rmtree(ws)
        assert not ws.exists()

    def test_deep_tree_compartment_clone_reset_destroy_succeed(self, tmp_path):
        base = tmp_path / "compartments"
        comp = create_compartment("deep-comp", policy="ai-cli", base_dir=base)
        home_dir = comp.get_home_dir(base)
        _create_deep_tree(home_dir / "nested", depth=1120)

        cloned = clone_compartment("deep-comp", "deep-clone", base_dir=base)
        assert (cloned.get_home_dir(base) / "nested" / "d0").is_dir()

        reset_compartment("deep-comp", base_dir=base)
        assert not (comp.get_home_dir(base) / "nested").exists()

        destroy_compartment("deep-comp", base_dir=base)
        destroy_compartment("deep-clone", base_dir=base)
        assert not comp.get_dir(base).exists()
        assert not cloned.get_dir(base).exists()


class TestDeepTreeReducedNofile:
    """#251: Reopening parents while unwinding deep branching trees stays strictly under RLIMIT_NOFILE."""

    def test_branching_deep_tree_clone_reset_destroy_under_nofile_128(self, tmp_path):
        script = f"""
import os, resource
from pathlib import Path
from bui.core.compartments import clone_compartment, create_compartment, destroy_compartment, reset_compartment

base = Path({str(tmp_path / 'comps')!r})
create_compartment("deep-src", policy="untrusted", base_dir=base)
home = base / "deep-src" / "home"

# Build a 300-level deep tree (>3x RLIMIT_NOFILE=96 and >12x FD cache cap)
# with trailing sibling files sorting AFTER 'd' at multiple depths (forcing
# parent revisit and checkpoint reopen during unwind).
cur_fd = os.open(str(home), os.O_RDONLY | os.O_DIRECTORY)
try:
    depth = 300
    for i in range(depth):
        os.mkdir("d", 0o700, dir_fd=cur_fd)
        if i in (depth - 2, depth // 2, 10):
            # 'z_after.txt' sorts AFTER 'd', forcing copy/rmtree to revisit this parent
            fd = os.open("z_after.txt", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=cur_fd)
            os.write(fd, b"branch-leaf")
            os.close(fd)
        nxt = os.open("d", os.O_RDONLY | os.O_DIRECTORY, dir_fd=cur_fd)
        os.close(cur_fd)
        cur_fd = nxt
    fd = os.open("leaf.txt", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=cur_fd)
    os.write(fd, b"deepest")
    os.close(fd)
finally:
    os.close(cur_fd)

# Drop soft RLIMIT_NOFILE to 96 — far below tree depth 300!
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (min(96, hard), hard))

clone_compartment("deep-src", "deep-dst", copy_home=True, base_dir=base)
reset_compartment("deep-dst", base_dir=base)
destroy_compartment("deep-dst", base_dir=base)
destroy_compartment("deep-src", base_dir=base)
assert not (base / "deep-src").exists()
assert not (base / "deep-dst").exists()
"""
        res = subprocess.run([sys.executable, "-c", script], text=True, capture_output=True, timeout=120)
        assert res.returncode == 0, res.stdout + res.stderr
