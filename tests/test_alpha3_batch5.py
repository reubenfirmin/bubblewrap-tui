"""Regression and live tests for alpha3 Batch 2 (#251 deep-tree DoS & #247 git protection bypasses)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from bui.core.bwrap import BubblewrapSerializer
from bui.core.compartments import (
    clone_compartment,
    create_compartment,
    destroy_compartment,
    reset_compartment,
)
from bui.core.fileutils import safe_rmtree
from bui.core.git_protect import (
    GitProtectionError,
    GitProtectionSnapshot,
    apply_git_protection,
    quarantine_new_git_entries,
)
from bui.core.model import BoundDirectory, SandboxConfig


def _can_run_live_bwrap() -> bool:
    if os.environ.get("BUI_TEST_NETWORK") != "1":
        return False
    if not shutil.which("bwrap"):
        return False
    try:
        res = subprocess.run(
            ["bwrap", "--ro-bind", "/", "/", "--unshare-user", "--", "/bin/true"],
            capture_output=True,
            timeout=5,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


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


class TestGitProtectionBypassesClosed:
    """#247 (High): linked worktrees, submodules, hook symlinks, parent repos, external includes."""

    def test_linked_worktree_external_gitdir_and_commondir_protect_in_worktree_hooks(
        self, tmp_path
    ):
        # Main repo OUTSIDE RW mount
        main_repo = tmp_path / "main-repo"
        main_git = main_repo / ".git"
        wt_git = main_git / "worktrees" / "wt1"
        wt_git.mkdir(parents=True)
        (main_git / "config").write_text(
            "[core]\n\thooksPath = .githooks\n",
            encoding="utf-8",
        )
        (wt_git / "commondir").write_text("../..\n", encoding="utf-8")
        (wt_git / "config.worktree").write_text(
            '[core]\n\tfsmonitor = sh -c "./scripts/fsmon.sh arg"\n',
            encoding="utf-8",
        )

        # Linked worktree IS the RW mount
        wt_dir = tmp_path / "wt1"
        wt_hooks = wt_dir / ".githooks"
        wt_scripts = wt_dir / "scripts"
        wt_hooks.mkdir(parents=True)
        wt_scripts.mkdir(parents=True)
        fsmon = wt_scripts / "fsmon.sh"
        fsmon.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        (wt_dir / ".git").write_text(f"gitdir: {wt_git}\n", encoding="utf-8")

        cfg = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=wt_dir, readonly=False)],
        )
        protected = apply_git_protection(cfg)
        protected_set = {p.resolve() for p in protected}
        assert (wt_dir / ".git").resolve() in protected_set
        assert wt_hooks.resolve() in protected_set
        assert fsmon.resolve() in protected_set

    def test_in_workspace_worktree_and_submodule_resolved_per_own_root(self, tmp_path):
        proj = tmp_path / "proj"
        main_git = proj / ".git"
        wt_git = main_git / "worktrees" / "sub-wt"
        mod_git = main_git / "modules" / "submod"
        wt_git.mkdir(parents=True)
        mod_git.mkdir(parents=True)

        wt_dir = proj / "wt-dir"
        wt_hooks = wt_dir / ".wt-hooks"
        wt_hooks.mkdir(parents=True)
        (wt_dir / ".git").write_text(f"gitdir: {wt_git}\n", encoding="utf-8")
        (wt_git / "gitdir").write_text(f"{wt_dir / '.git'}\n", encoding="utf-8")
        (wt_git / "commondir").write_text("../..\n", encoding="utf-8")
        (wt_git / "config.worktree").write_text(
            "[core]\n\thooksPath = .wt-hooks\n",
            encoding="utf-8",
        )

        submod = proj / "submod"
        submod_hooks = submod / ".sub-hooks"
        submod_hooks.mkdir(parents=True)
        (submod / ".git").write_text(f"gitdir: {mod_git}\n", encoding="utf-8")
        (mod_git / "config").write_text(
            "[core]\n\thooksPath = .sub-hooks\n",
            encoding="utf-8",
        )

        # Shared hooksPath in main repo config must protect BOTH proj and wt_dir
        (proj / ".shared-hooks").mkdir()
        (wt_dir / ".shared-hooks").mkdir()
        (main_git / "config").write_text(
            "[core]\n\thooksPath = .shared-hooks\n",
            encoding="utf-8",
        )

        cfg = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=proj, readonly=False)],
        )
        protected = {p.resolve() for p in apply_git_protection(cfg)}
        assert wt_hooks.resolve() in protected
        assert submod_hooks.resolve() in protected
        assert (proj / ".shared-hooks").resolve() in protected
        assert (wt_dir / ".shared-hooks").resolve() in protected

    def test_symlinked_hook_scripts_inside_hooks_dir_are_protected_ro(self, tmp_path):
        repo = tmp_path / "repo"
        hooks = repo / ".git" / "hooks"
        scripts = repo / "scripts"
        hooks.mkdir(parents=True)
        scripts.mkdir(parents=True)

        hook_target = scripts / "pre-commit.sh"
        hook_target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (hooks / "pre-commit").symlink_to("../../scripts/pre-commit.sh")

        cfg = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=repo, readonly=False)],
        )
        protected = {p.resolve() for p in apply_git_protection(cfg)}
        assert hook_target.resolve() in protected

        # Dangling hook symlink pointing into RW workspace must fail closed
        (hooks / "post-checkout").symlink_to("../../scripts/missing-hook.sh")
        cfg2 = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=repo, readonly=False)],
        )
        with pytest.raises(GitProtectionError, match="non-existent in-workspace"):
            apply_git_protection(cfg2)

    def test_external_include_and_mounted_subdirectory_protect_in_workspace_targets(
        self, tmp_path
    ):
        ext_cfg = tmp_path / "external.gitconfig"
        repo = tmp_path / "repo"
        frontend = repo / "frontend"
        frontend_hooks = frontend / ".husky"
        frontend_hooks.mkdir(parents=True)

        ext_cfg.write_text(
            "[core]\n\thooksPath = frontend/.husky\n",
            encoding="utf-8",
        )
        (repo / ".git").mkdir()
        (repo / ".git" / "config").write_text(
            f"[include]\n\tpath = {ext_cfg}\n",
            encoding="utf-8",
        )

        # Mount ONLY the subdirectory repo/frontend RW
        cfg = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=frontend, readonly=False)],
        )
        protected = {p.resolve() for p in apply_git_protection(cfg)}
        assert frontend_hooks.resolve() in protected

    def test_external_symlink_target_resolving_into_rw_mount_is_protected(self, tmp_path):
        repo = tmp_path / "repo"
        in_ws_hooks = repo / "ws-hooks"
        in_ws_hooks.mkdir(parents=True)
        ext_link = tmp_path / "ext-hooks-link"
        ext_link.symlink_to(in_ws_hooks)

        (repo / ".git").mkdir()
        (repo / ".git" / "config").write_text(
            f"[core]\n\thooksPath = {ext_link}\n",
            encoding="utf-8",
        )
        cfg = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=repo, readonly=False)],
        )
        protected = {p.resolve() for p in apply_git_protection(cfg)}
        assert in_ws_hooks.resolve() in protected


class TestLiveGitProtectionBypasses:
    @pytest.mark.skipif(not _can_run_live_bwrap(), reason="requires BUI_TEST_NETWORK=1 and bwrap")
    def test_live_bwrap_blocks_tampering_in_worktree_hook_symlink_and_subdir(self, tmp_path):
        # Main repo outside RW mount with external include + symlinked hook + worktree
        ext_cfg = tmp_path / "ext.gitconfig"
        main_repo = tmp_path / "main"
        main_git = main_repo / ".git"
        wt_git = main_git / "worktrees" / "wt"
        (main_git / "hooks").mkdir(parents=True)
        wt_git.mkdir(parents=True)

        wt_dir = tmp_path / "wt"
        (wt_dir / ".githooks").mkdir(parents=True)
        (wt_dir / ".githooks" / "pre-commit").write_text("#!/bin/sh\necho safe\n", encoding="utf-8")
        (wt_dir / "scripts").mkdir()
        hook_script = wt_dir / "scripts" / "hook.sh"
        hook_script.write_text("#!/bin/sh\necho safe\n", encoding="utf-8")
        (wt_dir / "src").mkdir()
        (wt_dir / "src" / "app.py").write_text("print('hi')\n", encoding="utf-8")

        (main_git / "hooks" / "pre-push").symlink_to(hook_script)
        ext_cfg.write_text("[core]\n\thooksPath = .githooks\n", encoding="utf-8")
        (main_git / "config").write_text(f"[include]\n\tpath = {ext_cfg}\n", encoding="utf-8")
        (wt_git / "commondir").write_text("../..\n", encoding="utf-8")
        (wt_dir / ".git").write_text(f"gitdir: {wt_git}\n", encoding="utf-8")

        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert py_bin

        probe = (
            "from pathlib import Path\n"
            f"for p in ('{wt_dir}/.git', '{wt_dir}/.githooks/pre-commit', '{hook_script}'):\n"
            "    try:\n"
            "        Path(p).write_text('PWNED')\n"
            "        raise SystemExit(f'writable protected target: {p}')\n"
            "    except OSError:\n"
            "        pass\n"
            # Normal code editing still works
            f"Path('{wt_dir}/src/app.py').write_text('print(42)\\n')\n"
        )
        sys_binds = [
            BoundDirectory(path=Path(p), readonly=True)
            for p in ("/usr", "/bin", "/lib", "/lib64")
            if Path(p).exists()
        ]
        cfg = SandboxConfig(
            command=[py_bin, "-c", probe],
            bound_dirs=[*sys_binds, BoundDirectory(path=wt_dir, readonly=False)],
        )
        cfg.network.share_net = False
        apply_git_protection(cfg)

        cmd = BubblewrapSerializer(cfg).serialize()
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        assert res.returncode == 0, f"stdout={res.stdout}\nstderr={res.stderr}"
        assert (wt_dir / "src" / "app.py").read_text(encoding="utf-8") == "print(42)\n"
        assert hook_script.read_text(encoding="utf-8") == "#!/bin/sh\necho safe\n"
