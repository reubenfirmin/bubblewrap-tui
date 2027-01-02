"""Tests for .git/config & hooks RO protection and systemd cgroup v2 resource limits."""

from __future__ import annotations

import errno
import os
import shutil
import stat
import subprocess
import textwrap
from pathlib import Path
from unittest.mock import patch

import pytest
from textual.widgets import Checkbox, Input

from bui.core import launch
from bui.core.command_execution import _extract_resource_limits, execute_sandbox
from bui.core.compartments import create_compartment
from bui.core.default_profiles import build_starter_profiles
from bui.core.git_protect import (
    GitProtectionError,
    GitProtectionSnapshot,
    apply_git_protection,
    quarantine_new_git_entries,
)
from bui.core.model import BoundDirectory, SandboxConfig
from bui.core.runtime.scope import wrap_with_systemd_scope
from bui.core.validators import (
    validate_cpu_quota,
    validate_memory_max,
    validate_tasks_max,
)
from bui.tui.app import BubblewrapTUI
from bui.tui.ui import ids
from bui.tui.ui.ids import css
from bui.core.bwrap import BubblewrapSerializer
from helpers.procfs import can_run_live_bwrap as _can_run_live_bwrap


class TestGitProtection:
    """Verify .git read-only protection, ancestor anchoring, includes, and fail-closed symlinks."""

    def test_protects_git_dir_readonly_on_rw_mount(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / ".git" / "hooks").mkdir(parents=True)
        (repo / ".git" / "config").write_text("[core]\n")
        sub_hooks = repo / ".git" / "modules" / "sub" / "hooks"
        sub_hooks.mkdir(parents=True)
        (repo / ".git" / "modules" / "sub" / "config").write_text("[core]\n")

        cfg = SandboxConfig(command=["bash"])
        cfg.bound_dirs.append(BoundDirectory(path=repo, readonly=False))

        added = apply_git_protection(cfg)
        assert added == [repo / ".git"]

        # .git itself must be strictly read-only after the RW mount (closing commondir/config/hooks/modules)
        rw_idx = next(i for i, bd in enumerate(cfg.bound_dirs) if bd.path == repo and not bd.readonly)
        ro_idx = next(
            i for i, bd in enumerate(cfg.bound_dirs)
            if bd.path == repo / ".git" and bd.readonly and bd.layer_after_overlays
        )
        assert ro_idx > rw_idx

    def test_protects_git_worktree_pointer_file_and_in_workspace_target(self, tmp_path):
        ws = tmp_path / "ws"
        wt = ws / "worktree"
        wt.mkdir(parents=True)
        (wt / ".git").write_text("gitdir: /outside/main/.git/worktrees/wt\n")

        cfg = SandboxConfig(command=["bash"])
        cfg.bound_dirs.append(BoundDirectory(path=wt, readonly=False))

        added = apply_git_protection(cfg)
        assert added == [wt / ".git"]
        assert cfg.bound_dirs[-1].readonly is True

        # When both main repo and linked worktree live inside the same RW mount,
        # the pointer file, its ancestors, and the target gitdir + commondir are all protected RO.
        ws2 = tmp_path / "ws2"
        main_git = ws2 / "main" / ".git"
        wt_gitdir = main_git / "worktrees" / "feat"
        wt_gitdir.mkdir(parents=True)
        (main_git / "config").write_text("[core]\n")
        (wt_gitdir / "commondir").write_text("../..\n")
        linked = ws2 / "linked" / "feat"
        linked.mkdir(parents=True)
        (linked / ".git").write_text(f"gitdir: {wt_gitdir}\n")

        cfg2 = SandboxConfig(command=["bash"])
        cfg2.bound_dirs.append(BoundDirectory(path=ws2, readonly=False))
        added2 = apply_git_protection(cfg2)
        assert main_git in added2
        assert linked / ".git" in added2
        # Ancestor dirs for linked worktree must be emitted BEFORE linked/.git RO bind in final command
        cmd2 = cfg2.build_command()
        triples2 = list(zip(cmd2, cmd2[1:], cmd2[2:]))
        assert triples2.index(("--bind", str(ws2 / "linked"), str(ws2 / "linked"))) < triples2.index(
            ("--bind", str(ws2 / "linked" / "feat"), str(ws2 / "linked" / "feat"))
        )
        assert triples2.index(("--bind", str(ws2 / "linked" / "feat"), str(ws2 / "linked" / "feat"))) < triples2.index(
            ("--ro-bind", str(linked / ".git"), str(linked / ".git"))
        )

    def test_empty_and_non_pointer_dot_git_files_are_bound_ro_without_failing(self, tmp_path):
        """Regression: empty sentinel `.git` files (e.g. build/uv-cache/sdists-v11/.git) are mounted RO."""
        ws = tmp_path / "ws"
        uv_dir = ws / "build" / "uv-cache" / "sdists-v11"
        uv_dir.mkdir(parents=True)
        empty_git = uv_dir / ".git"
        empty_git.write_text("")

        non_ptr_dir = ws / "misc"
        non_ptr_dir.mkdir()
        non_ptr_git = non_ptr_dir / ".git"
        non_ptr_git.write_text("not a gitdir pointer\n")

        cfg = SandboxConfig(command=["bash"], bound_dirs=[BoundDirectory(path=ws, readonly=False)])
        added = apply_git_protection(cfg)
        assert empty_git in added
        assert non_ptr_git in added
        assert any(bd.path == empty_git and bd.readonly and bd.layer_after_overlays for bd in cfg.bound_dirs)
        assert any(bd.path == non_ptr_git and bd.readonly and bd.layer_after_overlays for bd in cfg.bound_dirs)

        # A valid `gitdir:` pointer to a missing in-workspace target must STILL fail closed
        bad_ws = tmp_path / "bad_ws"
        bad_ws.mkdir()
        (bad_ws / ".git").write_text("gitdir: ./missing_gitdir\n")
        cfg_bad = SandboxConfig(command=["bash"], bound_dirs=[BoundDirectory(path=bad_ws, readonly=False)])
        with pytest.raises(GitProtectionError, match="invalid/missing in-workspace gitdir"):
            apply_git_protection(cfg_bad)

    def test_skips_ro_mounts_and_non_git_dirs(self, tmp_path):
        ro_repo = tmp_path / "ro-repo"
        (ro_repo / ".git" / "hooks").mkdir(parents=True)
        (ro_repo / ".git" / "config").write_text("[core]\n")

        plain_dir = tmp_path / "plain"
        plain_dir.mkdir()

        cfg = SandboxConfig(command=["bash"])
        cfg.bound_dirs.append(BoundDirectory(path=ro_repo, readonly=True))
        cfg.bound_dirs.append(BoundDirectory(path=plain_dir, readonly=False))

        assert apply_git_protection(cfg) == []

    def test_compartment_launch_honors_protect_git_toggle(self, tmp_path, untrusted_config, monkeypatch):
        comp_root = tmp_path / "compartments"
        repo = tmp_path / "project"
        (repo / ".git" / "hooks").mkdir(parents=True)
        (repo / ".git" / "config").write_text("[core]\n")
        create_compartment("dev", policy="untrusted", base_dir=comp_root)
        monkeypatch.chdir(repo)

        # Enabled by default in starter profiles
        assert untrusted_config.process.protect_git is True
        untrusted_config.process.bind_cwd = True
        with patch("bui.core.launch.load_profile", return_value=untrusted_config), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec:
            launch.run_compartment_command("dev", ["/bin/bash"], base_dir=comp_root)
        cfg = mock_exec.call_args[0][0]
        assert any(bd.path == repo / ".git" and bd.readonly and bd.layer_after_overlays for bd in cfg.bound_dirs)

        # Opting out in profile leaves .git untouched
        opt_out_cfg = SandboxConfig(command=["/bin/bash"])
        opt_out_cfg.process.protect_git = False
        with patch("bui.core.launch.load_profile", return_value=opt_out_cfg), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec2:
            launch.run_compartment_command("dev", ["/bin/bash"], base_dir=comp_root)
        cfg2 = mock_exec2.call_args[0][0]
        assert all(bd.path != repo / ".git" for bd in cfg2.bound_dirs)

    def test_hardened_git_protection_anchors_nested_ancestors_includes_and_overlay_order(self, tmp_path):
        """Regression (#166, #188): RO .git, nested ancestor anchors, [include] protection, and post-overlay order."""
        from bui.core.bwrap import BubblewrapSerializer
        from bui.core.model import OverlayConfig

        ws = tmp_path / "workspace"
        (ws / ".git").mkdir(parents=True)
        shared_cfg = ws / "cfg" / "team.gitconfig"
        shared_cfg.parent.mkdir(parents=True)
        shared_cfg.write_text("[user]\n\tname = dev\n")
        (ws / ".git" / "config").write_text(
            "[include]\n"
            "\tpath = ../cfg/team.gitconfig\n"
            "[includeIf \"gitdir:/outside/\"]\n"
            "\tpath = /nonexistent-outside-workspace/ignored.gitconfig\n"
        )

        # Nested repo inside workspace (must anchor both packages and packages/subrepo)
        nested = ws / "packages" / "subrepo"
        (nested / ".git").mkdir(parents=True)
        (nested / ".git" / "config").write_text("[core]\n")

        # Separate RO child mount and CoW overlay containing nested .git must NEVER
        # get upgraded to direct RW host --bind anchors (#188).
        ro_vendor = ws / "ro_vendor"
        (ro_vendor / "pkg" / ".git").mkdir(parents=True)
        (ro_vendor / "pkg" / ".git" / "config").write_text("[core]\n")
        cow_vendor = ws / "cow_vendor"
        (cow_vendor / "pkg" / ".git").mkdir(parents=True)
        (cow_vendor / "pkg" / ".git" / "config").write_text("[core]\n")

        cfg = SandboxConfig(command=["bash"])
        cfg.bound_dirs.append(BoundDirectory(path=ws, readonly=False))
        cfg.bound_dirs.append(BoundDirectory(path=ro_vendor, readonly=True))
        cfg.overlays.append(OverlayConfig(source=str(cow_vendor), dest=str(cow_vendor), mode="overlay"))

        added = apply_git_protection(cfg)
        assert ws / ".git" in added
        assert shared_cfg in added
        assert nested / ".git" in added

        args = BubblewrapSerializer(cfg).serialize()

        # Overlay must appear BEFORE all post-overlay .git protections
        overlay_idx = args.index("--tmp-overlay")
        triples = list(zip(args, args[1:], args[2:]))

        root_git_idx = triples.index(("--ro-bind", str(ws / ".git"), str(ws / ".git")))
        assert root_git_idx > overlay_idx

        # Ancestor anchors for nested repo must appear top-down before nested/.git RO bind
        pkg_idx = triples.index(("--bind", str(ws / "packages"), str(ws / "packages")))
        sub_idx = triples.index(("--bind", str(nested), str(nested)))
        nested_git_idx = triples.index(("--ro-bind", str(nested / ".git"), str(nested / ".git")))
        assert overlay_idx < pkg_idx < sub_idx < nested_git_idx

        # Neither ro_vendor nor cow_vendor (or their children) may receive an RW --bind anchor
        assert ("--bind", str(ro_vendor), str(ro_vendor)) not in triples
        assert ("--bind", str(ro_vendor / "pkg"), str(ro_vendor / "pkg")) not in triples
        assert ("--bind", str(cow_vendor), str(cow_vendor)) not in triples
        assert ("--bind", str(cow_vendor / "pkg"), str(cow_vendor / "pkg")) not in triples

        # Included config file inside workspace must have its parent anchored and be RO-bound
        cfg_dir_idx = triples.index(("--bind", str(ws / "cfg"), str(ws / "cfg")))
        inc_ro_idx = triples.index(("--ro-bind", str(shared_cfg), str(shared_cfg)))
        assert overlay_idx < cfg_dir_idx < inc_ro_idx

        # Colored TUI preview must preserve the same post-overlay ordering as serialize()
        colored = BubblewrapSerializer(cfg).serialize_colored()
        assert colored.index("--tmp-overlay") < colored.index(str(ws / ".git"))

    def test_protects_hooks_path_exec_targets_single_line_includes_and_nested_commondirs(self, tmp_path):
        """Regression (#188): core.hooksPath, fsmonitor, sshCommand, single-line/continued includes, nested commondir."""
        ws = tmp_path / "ws"
        git_dir = ws / ".git"
        git_dir.mkdir(parents=True)
        hooks_dir = ws / ".githooks"
        hooks_dir.mkdir()
        fsmon_script = ws / "scripts" / "fsmon.sh"
        fsmon_script.parent.mkdir(parents=True)
        fsmon_script.write_text("#!/bin/sh\n")
        ssh_script = ws / "scripts" / "my-ssh.sh"
        ssh_script.write_text("#!/bin/sh\n")
        extra_cfg = ws / "cfg" / "extra.cfg"
        extra_cfg.parent.mkdir(parents=True)
        extra_cfg.write_text("[user]\n\tname = dev\n")
        cont_cfg = ws / "cfg" / "cont.cfg"
        cont_cfg.write_text("[user]\n\temail = dev@example.com\n")
        esc_cfg = ws / "cfg" / "esc.cfg"
        esc_cfg.write_text("[core]\n")

        # Nested worktrees/*/commondir and modules/*/commondir targets inside workspace
        wt_common = ws / "shared-wt-git"
        wt_common.mkdir()
        (wt_common / "config").write_text("[core]\n")
        wt_dir = git_dir / "worktrees" / "wt1"
        wt_dir.mkdir(parents=True)
        (wt_dir / "commondir").write_text(str(wt_common) + "\n")

        mod_common = ws / "shared-mod-git"
        mod_common.mkdir()
        (mod_common / "config").write_text("[core]\n")
        mod_dir = git_dir / "modules" / "sub"
        mod_dir.mkdir(parents=True)
        (mod_dir / "commondir").write_text(str(mod_common) + "\n")

        (git_dir / "config").write_text(
            '[include] path = ../cfg/extra.cfg\n'
            '[includeIf "gitdir:foo\\"bar"]\n'
            '\tpath = ../cfg/esc.cfg\n'
            '[include]\n'
            '\tpath = ../cfg/\\\n'
            'cont.cfg\n'
            '[core]\n'
            '\thooksPath = .githooks\n'
            f'\tfsmonitor = {fsmon_script}\n'
            f'\tsshCommand = sh {ssh_script}\n'
        )

        cfg = SandboxConfig(command=["bash"], bound_dirs=[BoundDirectory(path=ws, readonly=False)])
        added = apply_git_protection(cfg)
        assert hooks_dir in added
        assert fsmon_script in added
        assert ssh_script in added
        assert extra_cfg in added
        assert cont_cfg in added
        assert esc_cfg in added
        assert wt_common in added
        assert mod_common in added

        # Missing in-workspace core.hooksPath must fail closed
        miss_ws = tmp_path / "miss_ws"
        (miss_ws / ".git").mkdir(parents=True)
        (miss_ws / ".git" / "config").write_text("[core] hooksPath = .missing-hooks\n")
        miss_cfg = SandboxConfig(command=["bash"], bound_dirs=[BoundDirectory(path=miss_ws, readonly=False)])
        with pytest.raises(GitProtectionError, match="core.hooksPath"):
            apply_git_protection(miss_cfg)

    def test_fails_closed_on_symlinked_git_entries_and_missing_in_workspace_includes(self, tmp_path):
        """Regression (#188): symlinked .git, symlinked .git/hooks, and missing in-workspace [include] fail closed."""
        # 1. Symlinked .git directory (even dangling)
        sym_ws = tmp_path / "sym_ws"
        sym_ws.mkdir()
        (sym_ws / ".git").symlink_to(tmp_path / "elsewhere")
        cfg = SandboxConfig(command=["bash"], bound_dirs=[BoundDirectory(path=sym_ws, readonly=False)])
        with pytest.raises(GitProtectionError, match="symlinked .git"):
            apply_git_protection(cfg)

        # 2. Symlinked .git/hooks inside repo
        hook_ws = tmp_path / "hook_ws"
        (hook_ws / ".git").mkdir(parents=True)
        (hook_ws / ".git" / "config").write_text("[core]\n")
        (hook_ws / ".git" / "hooks").symlink_to(tmp_path)
        cfg2 = SandboxConfig(command=["bash"], bound_dirs=[BoundDirectory(path=hook_ws, readonly=False)])
        with pytest.raises(GitProtectionError, match="symlinked git control entry"):
            apply_git_protection(cfg2)

        # 3. Missing in-workspace [include] target (sandbox could create it)
        inc_ws = tmp_path / "inc_ws"
        (inc_ws / ".git").mkdir(parents=True)
        (inc_ws / ".git" / "config").write_text("[include]\n\tpath = ../local.gitconfig\n")
        cfg3 = SandboxConfig(command=["bash"], bound_dirs=[BoundDirectory(path=inc_ws, readonly=False)])
        with pytest.raises(GitProtectionError, match="non-existent in-workspace file"):
            apply_git_protection(cfg3)

        # 4. Symlinked in-workspace [include] target
        inc_sym_ws = tmp_path / "inc_sym_ws"
        (inc_sym_ws / ".git").mkdir(parents=True)
        (inc_sym_ws / ".git" / "config").write_text("[include]\n\tpath = ../linked.gitconfig\n")
        real_cfg = tmp_path / "real.gitconfig"
        real_cfg.write_text("[core]\n")
        (inc_sym_ws / "linked.gitconfig").symlink_to(real_cfg)
        cfg4 = SandboxConfig(command=["bash"], bound_dirs=[BoundDirectory(path=inc_sym_ws, readonly=False)])
        with pytest.raises(GitProtectionError, match="symlinked path"):
            apply_git_protection(cfg4)

    def test_exhaustive_scan_covers_deep_and_previously_skipped_dirs_and_fails_closed(self, tmp_path):
        """Regression (#188): depth > 5 and node_modules/build are scanned; incomplete scans fail closed."""
        ws = tmp_path / "ws"
        deep_repo = ws / "a" / "b" / "c" / "d" / "e" / "f" / "g"
        (deep_repo / ".git").mkdir(parents=True)
        (deep_repo / ".git" / "config").write_text("[core]\n")

        nm_repo = ws / "node_modules" / "dep-pkg"
        (nm_repo / ".git").mkdir(parents=True)
        (nm_repo / ".git" / "config").write_text("[core]\n")

        build_repo = ws / "build" / "vendor"
        (build_repo / ".git").mkdir(parents=True)
        (build_repo / ".git" / "config").write_text("[core]\n")

        cfg = SandboxConfig(command=["bash"], bound_dirs=[BoundDirectory(path=ws, readonly=False)])
        added = apply_git_protection(cfg)
        assert deep_repo / ".git" in added
        assert nm_repo / ".git" in added
        assert build_repo / ".git" in added

        # Exceeding max_dirs must fail closed rather than silently skipping remaining dirs
        cfg_limit = SandboxConfig(command=["bash"], bound_dirs=[BoundDirectory(path=ws, readonly=False)])
        with pytest.raises(GitProtectionError, match="exceeded 3 directories"):
            apply_git_protection(cfg_limit, max_dirs=3)

        # Unreadable directory must fail closed (skipped when running as root)
        if os.geteuid() != 0:
            locked = tmp_path / "locked_ws"
            secret_sub = locked / "unreadable"
            secret_sub.mkdir(parents=True)
            os.chmod(secret_sub, 0o000)
            try:
                cfg_locked = SandboxConfig(
                    command=["bash"],
                    bound_dirs=[BoundDirectory(path=locked, readonly=False)],
                )
                with pytest.raises(GitProtectionError, match="Unable to scan directory"):
                    apply_git_protection(cfg_locked)
            finally:
                os.chmod(secret_sub, 0o700)

    def test_protects_symlinked_rw_bind_roots_and_dual_views(self, tmp_path):
        """Regression (#188): symlinked RW bind roots are resolved and protected at their sandbox dest."""
        from bui.core.bwrap import BubblewrapSerializer

        real_ws = tmp_path / "real_ws"
        (real_ws / ".git").mkdir(parents=True)
        shared_cfg = real_ws / "cfg" / "team.gitconfig"
        shared_cfg.parent.mkdir(parents=True)
        shared_cfg.write_text("[user]\n\tname = dev\n")
        abs_cfg = real_ws / "cfg" / "abs.gitconfig"
        abs_cfg.write_text("[user]\n\temail = dev@example.com\n")
        nested = real_ws / "packages" / "subrepo"
        (nested / ".git").mkdir(parents=True)
        (nested / ".git" / "config").write_text("[core]\n")

        link_ws = tmp_path / "link_ws"
        link_ws.symlink_to(real_ws)

        # Include both a relative path and an absolute path going through the symlink
        (real_ws / ".git" / "config").write_text(
            "[include]\n"
            "\tpath = ../cfg/team.gitconfig\n"
            f"\tpath = {link_ws / 'cfg' / 'abs.gitconfig'}\n"
        )

        # 1. Single symlinked RW bind root
        cfg = SandboxConfig(command=["bash"], bound_dirs=[BoundDirectory(path=link_ws, readonly=False)])
        added = apply_git_protection(cfg)
        assert real_ws / ".git" in added
        assert nested / ".git" in added
        assert shared_cfg in added
        assert abs_cfg in added

        args = BubblewrapSerializer(cfg).serialize()
        triples = list(zip(args, args[1:], args[2:]))
        assert ("--ro-bind", str(real_ws / ".git"), str(link_ws / ".git")) in triples
        assert ("--bind", str(real_ws / "packages"), str(link_ws / "packages")) in triples
        assert ("--bind", str(nested), str(link_ws / "packages" / "subrepo")) in triples
        assert ("--ro-bind", str(nested / ".git"), str(link_ws / "packages" / "subrepo" / ".git")) in triples
        assert ("--ro-bind", str(shared_cfg), str(link_ws / "cfg" / "team.gitconfig")) in triples
        assert ("--ro-bind", str(abs_cfg), str(link_ws / "cfg" / "abs.gitconfig")) in triples

        # 2. Both real_ws and link_ws mounted RW simultaneously -> BOTH sandbox views protected
        cfg_dual = SandboxConfig(
            command=["bash"],
            bound_dirs=[
                BoundDirectory(path=real_ws, readonly=False),
                BoundDirectory(path=link_ws, readonly=False),
            ],
        )
        apply_git_protection(cfg_dual)
        dual_args = BubblewrapSerializer(cfg_dual).serialize()
        dual_triples = list(zip(dual_args, dual_args[1:], dual_args[2:]))
        assert ("--ro-bind", str(real_ws / ".git"), str(real_ws / ".git")) in dual_triples
        assert ("--ro-bind", str(real_ws / ".git"), str(link_ws / ".git")) in dual_triples

        # 3. Dangling symlink RW bind root fails closed
        dangling = tmp_path / "dangling_ws"
        dangling.symlink_to(tmp_path / "does_not_exist")
        cfg_dangling = SandboxConfig(command=["bash"], bound_dirs=[BoundDirectory(path=dangling, readonly=False)])
        with pytest.raises(GitProtectionError, match="Cannot resolve symlinked RW bind root"):
            apply_git_protection(cfg_dangling)

        # 4. Symlink to regular file as RW bind root fails closed
        plain_file = tmp_path / "plain.txt"
        plain_file.write_text("hi")
        file_link = tmp_path / "file_link"
        file_link.symlink_to(plain_file)
        cfg_file_link = SandboxConfig(command=["bash"], bound_dirs=[BoundDirectory(path=file_link, readonly=False)])
        with pytest.raises(GitProtectionError, match="resolves to non-directory"):
            apply_git_protection(cfg_file_link)

    def test_post_exit_quarantine_renames_new_git_entries_and_handles_chmod_tricks(self, tmp_path):
        """Regression (#188 Option 3B): newly created .git entries are quarantined on exit."""
        ws = tmp_path / "ws"
        (ws / ".git").mkdir(parents=True)
        (ws / ".git" / "config").write_text("[core]\n")

        cfg = SandboxConfig(command=["bash"], bound_dirs=[BoundDirectory(path=ws, readonly=False)])
        apply_git_protection(cfg)
        snapshot = cfg.git_protection_snapshot
        assert isinstance(snapshot, GitProtectionSnapshot)
        assert ws / ".git" in snapshot.known_git_entries

        # Simulate sandbox creating:
        # 1. A malicious nested .git with fsmonitor, commondir, and an active hook
        evil = ws / "sub" / ".git"
        (evil / "hooks").mkdir(parents=True)
        (evil / "config").write_text("[core]\n\tfsmonitor = /tmp/pwn\n")
        (evil / "commondir").write_text("../..\n")
        (evil / "hooks" / "pre-commit").write_text("#!/bin/sh\nid\n")
        (evil / "hooks" / "applypatch-msg.sample").write_text("# sample\n")

        # 2. A directory where .git.bui-quarantined already exists (must not clobber)
        dup = ws / "dup"
        (dup / ".git").mkdir(parents=True)
        (dup / ".git.bui-quarantined").mkdir(parents=True)

        # 3. A newly planted symlinked .git
        sym_dir = ws / "sym"
        sym_dir.mkdir()
        (sym_dir / ".git").symlink_to(tmp_path / "nowhere")

        # 4. A .git hidden inside chmod 0111 (execute-only) and chmod 0555 (read-only) dirs
        hidden_111 = ws / "hidden111"
        (hidden_111 / ".git").mkdir(parents=True)
        (hidden_111 / ".git" / "config").write_text("[core]\n\tsshCommand = evil\n")
        hidden_555 = ws / "hidden555"
        (hidden_555 / ".git").mkdir(parents=True)
        (hidden_555 / ".git" / "config").write_text("[core]\n")
        os.chmod(hidden_111, 0o111)
        os.chmod(hidden_555, 0o555)

        try:
            quarantined = quarantine_new_git_entries(snapshot)
        finally:
            # Ensure cleanup even if assertions fail
            os.chmod(hidden_111, 0o700)
            os.chmod(hidden_555, 0o700)

        # Re-run mode verification on fresh dirs to confirm modes are restored after quarantine
        os.chmod(hidden_111, 0o700)
        os.chmod(hidden_555, 0o700)

        # Pre-existing .git must stay untouched
        assert (ws / ".git").is_dir()
        assert not (ws / ".git.bui-quarantined").exists()

        q_by_orig = {orig: (q_path, notes) for orig, q_path, notes in quarantined}
        assert evil in q_by_orig
        assert not evil.exists()
        assert q_by_orig[evil][0] == ws / "sub" / ".git.bui-quarantined"
        evil_notes = " ".join(q_by_orig[evil][1])
        assert "has commondir" in evil_notes
        assert "fsmonitor" in evil_notes
        assert "pre-commit" in evil_notes
        assert "sample" not in evil_notes

        assert dup / ".git" in q_by_orig
        assert q_by_orig[dup / ".git"][0] == dup / ".git.bui-quarantined.1"
        assert (dup / ".git.bui-quarantined").is_dir()

        assert sym_dir / ".git" in q_by_orig
        assert not (sym_dir / ".git").is_symlink()
        assert (sym_dir / ".git.bui-quarantined").is_symlink()
        assert q_by_orig[sym_dir / ".git"][1] == ["symlinked .git"]

        assert hidden_111 / ".git" in q_by_orig
        assert (hidden_111 / ".git.bui-quarantined").is_dir()
        assert hidden_555 / ".git" in q_by_orig
        assert (hidden_555 / ".git.bui-quarantined").is_dir()

        # Verify directory modes are faithfully restored after chmod 0111/0555 quarantine
        mode_ws = tmp_path / "mode_ws"
        mode_ws.mkdir()
        mode_snap = GitProtectionSnapshot(rw_roots=(mode_ws,), known_git_entries=frozenset())
        d111 = mode_ws / "d111"
        (d111 / ".git").mkdir(parents=True)
        d555 = mode_ws / "d555"
        (d555 / ".git").mkdir(parents=True)
        d000 = mode_ws / "d000"
        (d000 / ".git").mkdir(parents=True)
        os.chmod(d111, 0o111)
        os.chmod(d555, 0o555)
        os.chmod(d000, 0o000)
        chmod_paths: list[str] = []
        real_chmod = os.chmod

        def _spy_chmod(path, mode, *a, **k):
            chmod_paths.append(str(path))
            return real_chmod(path, mode, *a, **k)

        try:
            with patch("bui.core.git_protect.os.chmod", side_effect=_spy_chmod):
                q_modes = quarantine_new_git_entries(mode_snap)
            assert len(q_modes) == 3
            assert stat.S_IMODE(os.lstat(d111).st_mode) == 0o111
            assert stat.S_IMODE(os.lstat(d555).st_mode) == 0o555
            assert stat.S_IMODE(os.lstat(d000).st_mode) == 0o000
            # Only pinned /proc/self/fd/<fd> paths may ever be passed to os.chmod()
            assert all(p.startswith("/proc/self/fd/") for p in chmod_paths), chmod_paths
        finally:
            real_chmod(d111, 0o700)
            real_chmod(d555, 0o700)
            real_chmod(d000, 0o700)

    def test_execute_sandbox_quarantines_new_git_on_exit(self, tmp_path, capsys):
        """Regression (#188 Option 3B): execute_sandbox quarantines new .git before returning to shell."""
        ws = tmp_path / "ws"
        ws.mkdir()

        cfg = SandboxConfig(command=["bash"], bound_dirs=[BoundDirectory(path=ws, readonly=False)])
        cfg.network.share_net = True
        apply_git_protection(cfg)

        def _fake_direct(*_args, **_kwargs):
            planted = ws / "planted" / ".git"
            planted.mkdir(parents=True)
            (planted / "config").write_text("[core]\n\tfsmonitor = /tmp/evil\n")
            return 0

        with patch("bui.core.runtime.has_systemd_user_session", return_value=False), \
             patch("bui.core.runtime.register_running_instance"), \
             patch("bui.core.runtime.unregister_running_instance"), \
             patch("bui.core.command_execution._execute_direct", side_effect=_fake_direct):
            rc = execute_sandbox(
                cfg,
                None,
                lambda c, fm: ["bwrap", "--", *c.command],
                "dev",
                [],
                quiet=True,
            )
            assert rc == 0

        assert not (ws / "planted" / ".git").exists()
        assert (ws / "planted" / ".git.bui-quarantined").is_dir()
        err = capsys.readouterr().err
        assert "quarantined new .git" in err

    def test_detached_holder_spawn_failure_warns_and_removes_snapshot(self, tmp_path, capsys):
        """Regression (#188 follow-up): a failed holder spawn must warn instead of silently skipping quarantine."""
        from bui.core.process_runner import _run_detached

        snap = tmp_path / "bui-git-snap-test.json"
        snap.write_text("{}")
        log_path = tmp_path / "launch.log"
        with patch("bui.core.runtime.detach_launcher.spawn_detach_holder", return_value=None):
            rc = _run_detached(
                ["/bin/true"],
                log_path=log_path,
                git_snapshot_path=str(snap),
            )
        assert rc == 1
        assert not snap.exists()
        err = capsys.readouterr().err
        assert "terminated detached sandbox child" in err
        assert "terminated detached sandbox child" in log_path.read_text()

    def test_execute_sandbox_detached_quarantines_new_git_on_exit(self, tmp_path):
        """Regression (#188): detached launches run post-exit .git quarantine via detach_holder."""
        import sys
        import time

        ws = tmp_path / "ws"
        (ws / ".git").mkdir(parents=True)
        (ws / ".git" / "config").write_text("[core]\n")
        log_path = tmp_path / "launch.log"

        child_code = (
            "import pathlib, time; "
            f"p = pathlib.Path({str(ws / 'detached_planted' / '.git')!r}); "
            "p.mkdir(parents=True); "
            "(p / 'config').write_text('[core]\\n\\tfsmonitor = /tmp/evil\\n'); "
            "time.sleep(0.15)"
        )
        cfg = SandboxConfig(
            command=[sys.executable, "-c", child_code],
            bound_dirs=[BoundDirectory(path=ws, readonly=False)],
        )
        cfg.network.share_net = True
        apply_git_protection(cfg)

        with patch("bui.core.runtime.has_systemd_user_session", return_value=False), \
             patch("bui.core.runtime.register_running_instance"), \
             patch("bui.core.runtime.unregister_running_instance"):
            rc = execute_sandbox(
                cfg,
                None,
                lambda c, fm: list(c.command),
                "dev",
                [],
                detach=True,
                quiet=True,
                log_path=log_path,
            )
            assert rc == 0

        # Wait for the detached child to exit and detach_holder to run quarantine
        q_path = ws / "detached_planted" / ".git.bui-quarantined"
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not q_path.is_dir():
            time.sleep(0.05)

        assert q_path.is_dir(), "detach_holder did not quarantine .git created by detached sandbox"
        assert not (ws / "detached_planted" / ".git").exists()
        assert (ws / ".git").is_dir(), "pre-existing .git must stay untouched"

        # Confirm quarantine event is recorded in launch.log
        deadline = time.monotonic() + 2.0
        log_text = ""
        while time.monotonic() < deadline:
            if log_path.exists():
                log_text = log_path.read_text(encoding="utf-8", errors="replace")
                if "Quarantined new .git" in log_text:
                    break
            time.sleep(0.05)
        assert "Quarantined new .git created in detached sandbox" in log_text
        assert "fsmonitor" in log_text

    def test_detached_pasta_and_audit_forward_git_snapshot_path(self, tmp_path, monkeypatch):
        """Regression (#188): detached filter/pasta and audit paths forward git_snapshot_path."""
        run_dir = tmp_path / "run"
        run_dir.mkdir(mode=0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(run_dir))
        ws = tmp_path / "ws"
        ws.mkdir()

        # 1. Filter (pasta) detached mode
        cfg_filter = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=ws, readonly=False)])
        cfg_filter.network.share_net = True
        cfg_filter.network.network_mode = "filter"
        cfg_filter.network.ip_mode = "blacklist"
        cfg_filter.network.ip_cidrs = ["10.0.0.0/8"]
        apply_git_protection(cfg_filter)

        captured_filter: dict = {}

        def _fake_pasta(*_args, **kwargs):
            captured_filter.update(kwargs)
            return 0

        with patch("bui.core.runtime.has_systemd_user_session", return_value=False), \
             patch("bui.core.runtime.register_running_instance"), \
             patch("bui.core.runtime.unregister_running_instance"), \
             patch("bui.core.net.execute_with_pasta", side_effect=_fake_pasta):
            rc = execute_sandbox(
                cfg_filter, None, lambda c, fm: ["bwrap", "--", *c.command],
                "dev", [], detach=True, quiet=True,
            )
            assert rc == 0

        dspec_filter = captured_filter.get("detach_spec")
        assert dspec_filter is not None
        assert isinstance(dspec_filter.git_snapshot_path, str)
        assert dspec_filter.git_snapshot_path.endswith(".json")

        # 2. Audit detached mode
        cfg_audit = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=ws, readonly=False)])
        cfg_audit.network.share_net = True
        cfg_audit.network.network_mode = "audit"
        apply_git_protection(cfg_audit)

        captured_audit: dict = {}

        def _fake_audit(*_args, **kwargs):
            captured_audit.update(kwargs)
            return 0

        with patch("bui.core.runtime.has_systemd_user_session", return_value=False), \
             patch("bui.core.runtime.register_running_instance"), \
             patch("bui.core.runtime.unregister_running_instance"), \
             patch("bui.core.net.execute_with_audit", side_effect=_fake_audit):
            rc2 = execute_sandbox(
                cfg_audit, None, lambda c, fm: ["bwrap", "--", *c.command],
                "dev", [], detach=True, quiet=True,
            )
            assert rc2 == 0

        dspec_audit = captured_audit.get("detach_spec")
        assert dspec_audit is not None
        assert isinstance(dspec_audit.git_snapshot_path, str)
        assert dspec_audit.git_snapshot_path.endswith(".json")


def _can_run_real_bwrap() -> bool:
    """Return True if bwrap and git can run live user-namespace sandboxes on this host."""
    bwrap = shutil.which("bwrap")
    git = shutil.which("git")
    py = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
    if not (bwrap and git and py):
        return False
    try:
        res = subprocess.run(
            [bwrap, "--unshare-user", "--ro-bind", "/", "/", "--", "/bin/true"],
            capture_output=True,
            timeout=10,
        )
        return res.returncode == 0
    except OSError:
        return False


class TestGitProtectionLiveBwrap:
    """Real bwrap regression tests proving kernel enforcement of #188 .git protections."""

    @pytest.mark.skipif(
        not _can_run_real_bwrap(),
        reason="requires live unprivileged bwrap user namespaces, git, and /usr/bin/python3",
    )
    def test_live_bwrap_blocks_git_tampering_renames_includes_and_symlink_roots(self, tmp_path):
        """Prove under real bwrap: EROFS on .git/commondir/config/hooks/[include]/symlink-root,
        EBUSY on .git & ancestor renames, working `git status`, and post-exit quarantine."""
        from bui.core.bwrap import BubblewrapSerializer

        git_bin = shutil.which("git")
        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert git_bin and py_bin

        # 1. Main repo with [include] target and nested subrepo
        ws = tmp_path / "ws"
        ws.mkdir()
        subprocess.run([git_bin, "init", "-q", str(ws)], check=True)
        shared_cfg = ws / "cfg" / "team.gitconfig"
        shared_cfg.parent.mkdir(parents=True)
        shared_cfg.write_text("[user]\n\tname = Bui Test\n")
        with (ws / ".git" / "config").open("a", encoding="utf-8") as f:
            f.write("\n[include]\n\tpath = ../cfg/team.gitconfig\n")

        nested = ws / "packages" / "subrepo"
        nested.mkdir(parents=True)
        subprocess.run([git_bin, "init", "-q", str(nested)], check=True)

        # 2. Symlinked RW bind root pointing to a real git repo
        link_target = tmp_path / "link_target_repo"
        link_target.mkdir()
        subprocess.run([git_bin, "init", "-q", str(link_target)], check=True)
        link_ws = tmp_path / "link_ws"
        link_ws.symlink_to(link_target)

        # Build a real SandboxConfig using BubblewrapSerializer
        probe_script = textwrap.dedent(
            """
            import errno, os, subprocess, sys
            from pathlib import Path

            ws = Path(sys.argv[1])
            link_ws = Path(sys.argv[2])
            git_bin = sys.argv[3]

            def assert_write_erofs(p: Path) -> None:
                try:
                    with open(p, "w") as fh:
                        fh.write("pwned\\n")
                except OSError as e:
                    assert e.errno == errno.EROFS, f"Expected EROFS writing {p}, got {e}"
                else:
                    raise AssertionError(f"Write unexpectedly succeeded on protected path {p}")

            def assert_rename_ebusy(p: Path) -> None:
                dst = p.with_name(p.name + ".moved")
                try:
                    os.rename(p, dst)
                except OSError as e:
                    assert e.errno in (errno.EBUSY, errno.EROFS), (
                        f"Expected EBUSY/EROFS renaming {p}, got {e}"
                    )
                else:
                    raise AssertionError(f"Rename unexpectedly succeeded on anchored path {p}")

            # 1. All .git control surfaces & [include] targets reject writes with EROFS
            assert_write_erofs(ws / ".git" / "commondir")
            assert_write_erofs(ws / ".git" / "config")
            assert_write_erofs(ws / ".git" / "hooks" / "pre-commit")
            assert_write_erofs(ws / "cfg" / "team.gitconfig")
            assert_write_erofs(ws / "packages" / "subrepo" / ".git" / "commondir")
            assert_write_erofs(link_ws / ".git" / "commondir")
            assert_write_erofs(link_ws / ".git" / "config")

            # 2. .git mountpoints and every intermediate ancestor reject rename with EBUSY
            assert_rename_ebusy(ws / ".git")
            assert_rename_ebusy(ws / "packages")
            assert_rename_ebusy(ws / "packages" / "subrepo")
            assert_rename_ebusy(ws / "packages" / "subrepo" / ".git")
            assert_rename_ebusy(ws / "cfg")
            assert_rename_ebusy(link_ws / ".git")

            # 3. Normal workspace writes still succeed
            (ws / "work.txt").write_text("ok\\n")
            (link_ws / "work.txt").write_text("ok\\n")

            # 4. Read-only git operations work cleanly (rc=0, no commondir errors)
            for repo_dir in (ws, ws / "packages" / "subrepo", link_ws):
                r = subprocess.run(
                    [git_bin, "-C", str(repo_dir), "status", "--porcelain"],
                    capture_output=True,
                    text=True,
                )
                assert r.returncode == 0, f"git status failed in {repo_dir}: {r.stderr}"
                assert r.stderr == "", f"unexpected git status stderr in {repo_dir}: {r.stderr}"

            # 5. Simulate attacker creating a brand-new .git in a writable non-repo subdir
            fresh = ws / "fresh" / ".git"
            fresh.mkdir(parents=True)
            (fresh / "config").write_text("[core]\\n\\tfsmonitor = /tmp/evil\\n")
            print("LIVE_BWRAP_OK")
            """
        )

        sys_binds = [
            BoundDirectory(path=Path(p), readonly=True)
            for p in ("/usr", "/bin", "/lib", "/lib64", "/sbin", "/etc")
            if Path(p).exists()
        ]
        cfg = SandboxConfig(
            command=[py_bin, "-c", probe_script, str(ws), str(link_ws), git_bin],
            bound_dirs=[
                *sys_binds,
                BoundDirectory(path=ws, readonly=False),
                BoundDirectory(path=link_ws, readonly=False),
            ],
        )
        cfg.namespace.enable_seccomp = False
        cfg.namespace.unshare_cgroup = False
        cfg.network.share_net = False
        cfg.process.new_session = False

        apply_git_protection(cfg)
        argv = BubblewrapSerializer(cfg).serialize()

        res = subprocess.run(argv, capture_output=True, text=True, timeout=30)
        assert res.returncode == 0, f"bwrap probe failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        assert "LIVE_BWRAP_OK" in res.stdout

        # Host repo must stay completely unpolluted (no 0-byte commondir stubs)
        assert not (ws / ".git" / "commondir").exists()
        assert not (link_target / ".git" / "commondir").exists()
        assert (ws / "work.txt").read_text() == "ok\n"
        assert (link_target / "work.txt").read_text() == "ok\n"

        # Post-exit quarantine must neutralize the newly created ws/fresh/.git
        assert isinstance(cfg.git_protection_snapshot, GitProtectionSnapshot)
        quarantined = quarantine_new_git_entries(cfg.git_protection_snapshot)
        assert len(quarantined) == 1
        orig, q_path, notes = quarantined[0]
        assert orig == ws / "fresh" / ".git"
        assert q_path == ws / "fresh" / ".git.bui-quarantined"
        assert not (ws / "fresh" / ".git").exists()
        assert q_path.is_dir()
        assert any("fsmonitor" in n for n in notes)
        # Pre-existing repos remain intact
        assert (ws / ".git").is_dir()
        assert (link_target / ".git").is_dir()


class TestResourceLimits:
    """Verify cgroup v2 resource limit validators, scope wrapping, and starter defaults."""

    def test_validators(self):
        assert validate_tasks_max("") == ""
        assert validate_tasks_max("512") == "512"
        assert validate_tasks_max("INFINITY") == "infinity"
        assert validate_tasks_max("0") is None
        assert validate_tasks_max("-5") is None
        assert validate_tasks_max("512; rm -rf /") is None

        assert validate_memory_max("") == ""
        assert validate_memory_max("8g") == "8G"
        assert validate_memory_max("4096M") == "4096M"
        assert validate_memory_max("50%") == "50%"
        assert validate_memory_max("infinity") == "infinity"
        assert validate_memory_max("150%") is None
        assert validate_memory_max("8X") is None

        assert validate_cpu_quota("") == ""
        assert validate_cpu_quota("200%") == "200%"
        assert validate_cpu_quota("0%") is None
        assert validate_cpu_quota("200") is None

    def test_wrap_with_systemd_scope_passes_cgroup_properties(self):
        wrapped = wrap_with_systemd_scope(
            ["bwrap", "--", "bash"],
            "bui-dev-1234.scope",
            systemd_run_bin="/usr/bin/systemd-run",
            resource_limits={"TasksMax": "512", "MemoryMax": "8G", "CPUQuota": "200%"},
        )
        assert wrapped[:4] == ["/usr/bin/systemd-run", "--user", "--scope", "--quiet"]
        pairs = list(zip(wrapped, wrapped[1:]))
        assert ("-p", "TasksMax=512") in pairs
        assert ("-p", "MemoryMax=8G") in pairs
        assert ("-p", "CPUQuota=200%") in pairs
        assert wrapped[-3:] == ["bwrap", "--", "bash"]

    def test_execute_sandbox_wires_resource_limits_to_scope_and_header(self):
        cfg = SandboxConfig(command=["bash"])
        cfg.network.share_net = True
        cfg.process.tasks_max = "512"
        cfg.process.memory_max = "4G"
        cfg.process.cpu_quota = "150%"

        assert _extract_resource_limits(cfg) == {
            "TasksMax": "512",
            "MemoryMax": "4G",
            "CPUQuota": "150%",
        }

        with patch("bui.core.runtime.has_systemd_user_session", return_value=True), \
             patch("bui.core.runtime.scope.find_systemd_run", return_value="/usr/bin/systemd-run"), \
             patch("bui.core.runtime.register_running_instance"), \
             patch("bui.core.runtime.unregister_running_instance"), \
             patch("bui.core.command_execution._run_with_pty", return_value=0) as mock_pty, \
             patch("bui.core.commandoutput.print_execution_header") as mock_hdr:
            rc = execute_sandbox(
                cfg,
                None,
                lambda c, fm: ["bwrap", "--", *c.command],
                "dev",
                [],
            )
            assert rc == 0

        cmd = mock_pty.call_args[0][0]
        pairs = list(zip(cmd, cmd[1:]))
        assert ("-p", "TasksMax=512") in pairs
        assert ("-p", "MemoryMax=4G") in pairs
        assert ("-p", "CPUQuota=150%") in pairs
        assert mock_hdr.call_args.kwargs["resource_limits"] == {
            "TasksMax": "512",
            "MemoryMax": "4G",
            "CPUQuota": "150%",
        }

    def test_starter_profiles_set_safe_git_and_tasks_defaults(self):
        starters = build_starter_profiles()
        for name in ("untrusted", "ai-cli", "ai-gui-electron", "browser"):
            assert starters[name]["_process_group"]["_values"]["protect_git"] is True
        assert starters["untrusted"]["_process_group"]["_values"]["tasks_max"] == "512"
        assert starters["ai-cli"]["_process_group"]["_values"]["tasks_max"] == "512"
        assert starters["ai-gui-electron"]["_process_group"]["_values"]["tasks_max"] == "1024"
        assert starters["browser"]["_process_group"]["_values"]["tasks_max"] == "1024"

    @pytest.mark.asyncio
    async def test_tui_profile_editor_mounts_and_syncs_git_and_limit_controls(self):
        cfg = SandboxConfig(command=["bash"])
        app = BubblewrapTUI(command=["bash"], config=cfg)

        async with app.run_test() as pilot:
            await pilot.pause()
            git_cb = app.query_one(css(ids.OPT_PROTECT_GIT), Checkbox)
            tasks_in = app.query_one(css(ids.OPT_TASKS_MAX), Input)
            mem_in = app.query_one(css(ids.OPT_MEMORY_MAX), Input)
            cpu_in = app.query_one(css(ids.OPT_CPU_QUOTA), Input)

            git_cb.value = True
            tasks_in.value = "256"
            mem_in.value = "8g"
            cpu_in.value = "200%"
            await pilot.pause()

        assert cfg.process.protect_git is True
        assert cfg.process.tasks_max == "256"
        assert cfg.process.memory_max == "8G"
        assert cfg.process.cpu_quota == "200%"


# ---------------------------------------------------------------------------
# Git protection bypasses, symlinked ancestors & nested submodule regressions (#247)
# ---------------------------------------------------------------------------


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


class TestGitProtectionSymlinkedAncestor:
    """#247: Writable mounts addressed through symlinked ancestors still receive enclosing repo guards."""

    def test_symlinked_ancestor_and_worktree_subdir_receive_ro_guards(self, tmp_path):
        # 1. Enclosing repo with core.hooksPath inside dir/sub/hooks, mounted as link/sub
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        hooks_dir = repo / "dir" / "sub" / "hooks"
        hooks_dir.mkdir(parents=True)
        (hooks_dir / "pre-commit").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        (repo / ".git" / "config").write_text("[core]\n\thooksPath = dir/sub/hooks\n", encoding="utf-8")

        link = tmp_path / "link"
        link.symlink_to(repo / "dir")
        mount_via_link = link / "sub"

        cfg = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[BoundDirectory(path=mount_via_link, dest=Path("/work/sub"), readonly=False)],
        )
        apply_git_protection(cfg)
        ro_dests = {bd.dest or bd.path for bd in cfg.bound_dirs if bd.readonly}
        assert Path("/work/sub/hooks") in ro_dests

        # 2. Linked worktree with hooks inside subdir reached via symlinked ancestor
        wt_common = tmp_path / "main_git"
        (wt_common / "worktrees" / "wt1").mkdir(parents=True)
        wt_root = tmp_path / "wt1_root"
        wt_sub = wt_root / "pkg" / "app"
        wt_hooks = wt_sub / "myhooks"
        wt_hooks.mkdir(parents=True)
        (wt_hooks / "post-checkout").write_text("#!/bin/sh\n", encoding="utf-8")
        (wt_root / ".git").write_text(f"gitdir: {wt_common / 'worktrees' / 'wt1'}\n", encoding="utf-8")
        (wt_common / "worktrees" / "wt1" / "commondir").write_text("../..\n", encoding="utf-8")
        (wt_common / "config").write_text("[core]\n\thooksPath = pkg/app/myhooks\n", encoding="utf-8")

        wt_link = tmp_path / "wt_link"
        wt_link.symlink_to(wt_root / "pkg")
        cfg_wt = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[BoundDirectory(path=wt_link / "app", dest=Path("/wt/app"), readonly=False)],
        )
        apply_git_protection(cfg_wt)
        wt_ro_dests = {bd.dest or bd.path for bd in cfg_wt.bound_dirs if bd.readonly}
        assert Path("/wt/app/myhooks") in wt_ro_dests

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1" or not shutil.which("bwrap"),
        reason="Set BUI_TEST_NETWORK=1 with bwrap to run live #247 symlinked-ancestor test",
    )
    def test_live_bwrap_blocks_hook_tampering_through_symlinked_ancestor(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        hooks_dir = repo / "dir" / "sub" / "hooks"
        hooks_dir.mkdir(parents=True)
        (hooks_dir / "pre-commit").write_text("#!/bin/sh\necho safe\n", encoding="utf-8")
        (repo / ".git" / "config").write_text("[core]\n\thooksPath = dir/sub/hooks\n", encoding="utf-8")

        link = tmp_path / "link"
        link.symlink_to(repo / "dir")

        script = (
            "from pathlib import Path\n"
            "try:\n"
            "    Path('/work/sub/hooks/pre-commit').write_text('pwned')\n"
            "    raise SystemExit(2)\n"
            "except OSError:\n"
            "    pass\n"
            "Path('/work/sub/normal.txt').write_text('ok')\n"
        )
        cfg = SandboxConfig(
            command=["/usr/bin/python3", "-c", script],
            bound_dirs=[
                *[BoundDirectory(path=Path(p), readonly=True) for p in ("/usr", "/bin", "/lib", "/lib64", "/sbin") if Path(p).exists()],
                BoundDirectory(path=link / "sub", dest=Path("/work/sub"), readonly=False),
            ],
        )
        cfg.network.share_net = False
        cfg.namespace.unshare_net = True
        cfg.namespace.unshare_user = True
        cfg.process.bind_cwd = False
        apply_git_protection(cfg)
        res = subprocess.run(cfg.build_command(), text=True, capture_output=True, timeout=20)
        assert res.returncode == 0, res.stdout + res.stderr
        assert (hooks_dir / "pre-commit").read_text(encoding="utf-8") == "#!/bin/sh\necho safe\n"
        assert (repo / "dir" / "sub" / "normal.txt").read_text(encoding="utf-8") == "ok"

    @pytest.mark.parametrize("remapped", [False, True])
    def test_outbound_symlinked_repo_subdir_preserves_lexical_ancestors_414(self, tmp_path, remapped):
        """#414: Outbound symlink /repo/link -> /outside/dir with hooksPath = link/sub/hooks
        must still discover enclosing /repo/.git when /repo/link/sub is mounted RW."""
        outside = tmp_path / "outside" / "dir"
        hooks_dir = outside / "sub" / "hooks"
        hooks_dir.mkdir(parents=True)
        (hooks_dir / "pre-commit").write_text("#!/bin/sh\necho safe\n", encoding="utf-8")

        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        (repo / ".git" / "config").write_text("[core]\n\thooksPath = link/sub/hooks\n", encoding="utf-8")
        (repo / "link").symlink_to(outside)

        mount_path = repo / "link" / "sub"
        dest_path = Path("/work") if remapped else None
        expected_ro_dest = Path("/work/hooks") if remapped else (mount_path / "hooks")

        cfg = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[BoundDirectory(path=mount_path, dest=dest_path, readonly=False)],
        )
        protected = {p.resolve() for p in apply_git_protection(cfg)}
        assert hooks_dir.resolve() in protected
        ro_dests = {bd.dest or bd.path for bd in cfg.bound_dirs if bd.readonly}
        assert expected_ro_dest in ro_dests

    @pytest.mark.skipif(not _can_run_live_bwrap(), reason="requires BUI_TEST_NETWORK=1 and bwrap")
    @pytest.mark.parametrize("remapped", [False, True])
    def test_live_bwrap_outbound_symlinked_repo_subdir_blocks_hook_tampering_414(self, tmp_path, remapped):
        """Live (#414): Outbound symlink /repo/link -> /outside/dir blocks writes to hooks/pre-commit in bwrap."""
        outside = tmp_path / "outside" / "dir"
        hooks_dir = outside / "sub" / "hooks"
        hooks_dir.mkdir(parents=True)
        (hooks_dir / "pre-commit").write_text("#!/bin/sh\necho safe\n", encoding="utf-8")

        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        (repo / ".git" / "config").write_text("[core]\n\thooksPath = link/sub/hooks\n", encoding="utf-8")
        (repo / "link").symlink_to(outside)

        mount_path = repo / "link" / "sub"
        dest_path = Path("/work") if remapped else None
        sandbox_root = Path("/work") if remapped else mount_path

        script = (
            "from pathlib import Path\n"
            f"root = Path({str(sandbox_root)!r})\n"
            "try:\n"
            "    (root / 'hooks' / 'pre-commit').write_text('pwned')\n"
            "    raise SystemExit(2)\n"
            "except OSError:\n"
            "    pass\n"
            "(root / 'normal.txt').write_text('ok')\n"
        )
        cfg = SandboxConfig(
            command=["/usr/bin/python3", "-c", script],
            bound_dirs=[
                *[BoundDirectory(path=Path(p), readonly=True) for p in ("/usr", "/bin", "/lib", "/lib64", "/sbin") if Path(p).exists()],
                BoundDirectory(path=mount_path, dest=dest_path, readonly=False),
            ],
        )
        cfg.network.share_net = False
        cfg.namespace.unshare_net = True
        cfg.namespace.unshare_user = True
        cfg.process.bind_cwd = False
        apply_git_protection(cfg)
        res = subprocess.run(cfg.build_command(), text=True, capture_output=True, timeout=20)
        assert res.returncode == 0, res.stdout + res.stderr
        assert (hooks_dir / "pre-commit").read_text(encoding="utf-8") == "#!/bin/sh\necho safe\n"
        assert (outside / "sub" / "normal.txt").read_text(encoding="utf-8") == "ok"


class TestNestedRepoOuterHookProtection:
    """#247: Outer enclosing repo hooksPath still protects nested submodule/repo writable mounts."""

    @pytest.mark.parametrize("via_symlink", [False, True])
    def test_nested_submodule_keeps_outer_repo_hook_guard(self, tmp_path, via_symlink):
        parent = tmp_path / "parent"
        (parent / ".git" / "modules" / "pkg").mkdir(parents=True)
        (parent / ".git" / "config").write_text(
            "[core]\n\thooksPath = pkg/src/hooks\n", encoding="utf-8"
        )
        (parent / ".git" / "modules" / "pkg" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (parent / ".git" / "modules" / "pkg" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")

        pkg_src = parent / "pkg" / "src"
        hooks = pkg_src / "hooks"
        hooks.mkdir(parents=True)
        (hooks / "pre-commit").write_text("#!/bin/sh\necho safe\n", encoding="utf-8")
        (parent / "pkg" / ".git").write_text("gitdir: ../.git/modules/pkg\n", encoding="utf-8")

        if via_symlink:
            link = tmp_path / "pkg_link"
            link.symlink_to(parent / "pkg")
            mount_path = link / "src"
        else:
            mount_path = pkg_src

        cfg = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[BoundDirectory(path=mount_path, dest=Path("/work"), readonly=False)],
        )
        apply_git_protection(cfg)
        ro_dests = {bd.dest or bd.path for bd in cfg.bound_dirs if bd.readonly}
        assert Path("/work/hooks") in ro_dests

    def test_sourceless_persistent_overlay_receives_git_protection_after_overlay_308(self, tmp_path):
        """Regression (#308 / H-04): non-compartment source-less persistent overlays emit a direct
        RW --bind and MUST receive RO .git protection layered AFTER the overlay mount."""
        from bui.core.model import OverlayConfig

        repo = tmp_path / "repo"
        (repo / ".git" / "hooks").mkdir(parents=True)
        (repo / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")

        cfg = SandboxConfig(
            command=["/bin/true"],
            overlays=[
                OverlayConfig(
                    source="",
                    dest="/work",
                    mode="persistent",
                    write_dir=str(repo),
                )
            ],
        )
        protected = apply_git_protection(cfg)
        assert (repo / ".git").resolve() in {p.resolve() for p in protected}
        assert cfg.git_protection_snapshot is not None
        assert repo.resolve() in cfg.git_protection_snapshot.rw_roots

        # Verify in serialized bwrap argv that the RO .git bind appears AFTER the overlay's RW --bind
        argv = BubblewrapSerializer(cfg).serialize()
        ov_idx = None
        ro_git_idx = None
        for i in range(len(argv) - 2):
            if argv[i] == "--bind" and argv[i + 1] == str(repo) and argv[i + 2] == "/work":
                ov_idx = i
            if argv[i] == "--ro-bind" and argv[i + 2] == "/work/.git":
                ro_git_idx = i
        assert ov_idx is not None, f"overlay --bind missing from {argv}"
        assert ro_git_idx is not None, f"RO .git bind missing from {argv}"
        assert ro_git_idx > ov_idx, "RO .git guard must layer AFTER source-less persistent overlay"

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1" or not shutil.which("bwrap"),
        reason="Set BUI_TEST_NETWORK=1 with bwrap to run live #247 nested-repo test",
    )
    def test_live_bwrap_nested_submodule_preserves_outer_repo_hook_guard(self, tmp_path):
        parent = tmp_path / "parent"
        (parent / ".git" / "modules" / "pkg").mkdir(parents=True)
        (parent / ".git" / "config").write_text(
            "[core]\n\thooksPath = pkg/src/hooks\n", encoding="utf-8"
        )
        (parent / ".git" / "modules" / "pkg" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (parent / ".git" / "modules" / "pkg" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")

        pkg_src = parent / "pkg" / "src"
        hooks = pkg_src / "hooks"
        hooks.mkdir(parents=True)
        (hooks / "pre-commit").write_text("#!/bin/sh\necho safe\n", encoding="utf-8")
        (parent / "pkg" / ".git").write_text("gitdir: ../.git/modules/pkg\n", encoding="utf-8")

        link = tmp_path / "pkg_link"
        link.symlink_to(parent / "pkg")

        script = (
            "from pathlib import Path\n"
            "try:\n"
            "    Path('/work/hooks/pre-commit').write_text('pwned')\n"
            "    raise SystemExit(2)\n"
            "except OSError:\n"
            "    pass\n"
            "Path('/work/normal.txt').write_text('workspace-write-ok')\n"
        )
        cfg = SandboxConfig(
            command=["/usr/bin/python3", "-c", script],
            bound_dirs=[BoundDirectory(path=link / "src", dest=Path("/work"), readonly=False)],
        )
        for sys_dir in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
            if Path(sys_dir).exists():
                cfg.bound_dirs.append(BoundDirectory(path=Path(sys_dir), readonly=True))
        cfg.network.share_net = False
        cfg.desktop.allow_dbus = False
        cfg.desktop.allow_display = False
        cfg.desktop.allow_audio = False
        apply_git_protection(cfg)

        res = subprocess.run(cfg.build_command(), text=True, capture_output=True, timeout=20)
        assert res.returncode == 0, res.stdout + res.stderr
        assert (hooks / "pre-commit").read_text(encoding="utf-8") == "#!/bin/sh\necho safe\n"
        assert (pkg_src / "normal.txt").read_text(encoding="utf-8") == "workspace-write-ok"


class TestGitProtectionHardening312:
    """#312 (H-08, H-09, M-01): Quarantine sparse/0400/0600, config.c parity, depth 10, hops, global config."""

    def test_quarantine_sparse_multigib_config_and_fifo_never_oom_or_hang(self, tmp_path):
        ws = tmp_path / "ws"
        a_git = ws / "a" / ".git"
        b_git = ws / "b" / ".git"
        z_git = ws / "z" / ".git"
        for d in (a_git, b_git, z_git):
            d.mkdir(parents=True)

        # 4 GiB sparse regular file (0 disk blocks) at a/.git/config
        sparse_cfg = a_git / "config"
        with open(sparse_cfg, "wb") as fh:
            fh.write(b"[core]\n\tfsmonitor = ./pwn.sh\n")
            fh.truncate(4 * 1024 * 1024 * 1024)

        # Named FIFO at b/.git/config (must open O_NONBLOCK and never hang)
        os.mkfifo(b_git / "config")

        # Normal malicious repo at z/.git
        (z_git / "config").write_text("[core]\n\thooksPath = .evil\n", encoding="utf-8")

        snap = GitProtectionSnapshot(rw_roots=(ws,), known_git_entries=frozenset())
        diags: list[str] = []
        quarantined = quarantine_new_git_entries(snap, diagnostics=diags)

        assert diags == []
        by_orig = {orig: (q_path, notes) for orig, q_path, notes in quarantined}
        assert set(by_orig.keys()) == {a_git, b_git, z_git}
        assert not a_git.exists() and not b_git.exists() and not z_git.exists()
        assert any("oversized config (truncated)" in n for n in by_orig[a_git][1])
        assert any("fsmonitor" in n for n in by_orig[a_git][1])
        assert any("hookspath" in n for n in by_orig[z_git][1])

    def test_quarantine_relaxes_and_restores_0400_and_0600_parent_and_nested_dirs(self, tmp_path):
        ws = tmp_path / "ws"
        d600 = ws / "d600"
        d400 = ws / "d400"
        n1 = ws / "n1"
        n2 = n1 / "n2"
        for p in (d600 / ".git", d400 / ".git", n2 / ".git"):
            p.mkdir(parents=True)
            (p / "config").write_text("[core]\n\tfsmonitor = ./pwn.sh\n", encoding="utf-8")

        d600.chmod(0o600)
        d400.chmod(0o400)
        n2.chmod(0o600)
        n1.chmod(0o400)
        try:
            snap = GitProtectionSnapshot(rw_roots=(ws,), known_git_entries=frozenset())
            diags: list[str] = []
            quarantined = quarantine_new_git_entries(snap, diagnostics=diags)
            assert diags == []
            assert {orig for orig, _, _ in quarantined} == {
                d600 / ".git",
                d400 / ".git",
                n2 / ".git",
            }
            # Original owner modes must be faithfully restored
            assert stat.S_IMODE(os.lstat(d600).st_mode) == 0o600
            assert stat.S_IMODE(os.lstat(d400).st_mode) == 0o400
            assert stat.S_IMODE(os.lstat(n1).st_mode) == 0o400
            n1.chmod(0o700)
            assert stat.S_IMODE(os.lstat(n2).st_mode) == 0o600
            n2.chmod(0o700)
            d600.chmod(0o700)
            d400.chmod(0o700)
            assert not (d600 / ".git").exists() and (d600 / ".git.bui-quarantined").is_dir()
            assert not (d400 / ".git").exists() and (d400 / ".git.bui-quarantined").is_dir()
            assert not (n2 / ".git").exists() and (n2 / ".git.bui-quarantined").is_dir()
        finally:
            for p in (n1, n2, d600, d400):
                try:
                    p.chmod(0o700)
                except OSError:
                    pass

    def test_config_parser_differential_parity_against_real_git(self, tmp_path, monkeypatch):
        import pwd
        from bui.core.git_protect.config_parser import _parse_git_config_text

        monkeypatch.setenv("GIT_CONFIG_GLOBAL", "")
        monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")

        git_bin = shutil.which("git")
        cases = [
            ("bom_multi_comment", "\ufeff[foo] [core]\n\ta = 1 # comment \\\n\thooksPath = \"evil-hooks \"\n"),
            ("quoted_lead_trail", "[core]\n\thooksPath = \"  spaced hooks  \"   # trailing\n"),
            ("legacy_subsec", "[filter.lfs]\n\tclean = ./scripts/clean.sh %f\n\trequired\n"),
            ("multiline_val", "[core]\n\tfsmonitor = \"./scripts/\"\\\n\"fsmon.sh\"\n"),
            ("escaped_quotes", "[includeIf \"gitdir:/tmp/a]\\\"b/\"]\n\tpath = \"./inc.cfg\"\n"),
            ("same_line_kv", "[core] hooksPath = .githooks\n"),
            ("semicolon_comment_bs", "[foo]\n\tx = 1 ; comment \\\n[core]\n\thooksPath = .evil\n"),
        ]
        if git_bin:
            for name, content in cases:
                cfg_p = tmp_path / f"{name}.cfg"
                cfg_p.write_text(content, encoding="utf-8")
                res = subprocess.run(
                    [git_bin, "config", "--file", str(cfg_p), "--list", "-z"],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                git_items = []
                for entry in res.stdout.split("\0"):
                    if not entry:
                        continue
                    if "\n" in entry:
                        full_k, v = entry.split("\n", 1)
                    else:
                        full_k, v = entry, "true"
                    parts = full_k.split(".")
                    git_items.append((parts[0].lower(), parts[-1].lower(), v))
                assert _parse_git_config_text(content) == git_items, f"Differential mismatch on {name}"

        # End-to-end protection for BOM, multiple headers, trailing comment \, quoted trailing space,
        # gitdir: trailing space, ~user/ expansion, and compound shell wrappers.
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        spaced_hooks = repo / "evil-hooks "
        spaced_hooks.mkdir()
        scripts = {}
        for name in ("e1.sh", "e2.sh", "e3.sh", "e4.sh", "e5.sh"):
            sp = repo / name
            sp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            scripts[name] = sp

        (repo / ".git" / "config").write_text(
            "\ufeff[foo] [core]\n"
            "\ta = 1 # comment \\\n"
            '\thooksPath = "evil-hooks "\n'
            '\tfsmonitor = env -S "./e1.sh"\n'
            '\tsshCommand = bash -lc "./e2.sh"\n'
            '\tpager = true && ./e3.sh\n'
            '\teditor = exec ./e4.sh\n'
            '\taskPass = echo $(./e5.sh)\n',
            encoding="utf-8",
        )

        # Linked worktree with significant trailing space in gitdir: pointer
        wt = tmp_path / "wt"
        wt.mkdir()
        spaced_gitdir = wt / "real git "
        spaced_gitdir.mkdir()
        (spaced_gitdir / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
        (wt / ".git").write_text("gitdir: ./real git \n", encoding="utf-8")

        cfg = SandboxConfig(
            command=["true"],
            bound_dirs=[
                BoundDirectory(path=repo, readonly=False),
                BoundDirectory(path=wt, readonly=False),
            ],
        )
        protected = {p.resolve() for p in apply_git_protection(cfg)}
        assert spaced_hooks.resolve() in protected
        assert spaced_gitdir.resolve() in protected
        for sp in scripts.values():
            assert sp.resolve() in protected

        # ~username/ expansion via pwd.getpwnam
        pw = pwd.getpwuid(os.getuid())
        fake_home = tmp_path / "fakehome"
        fake_hooks = fake_home / "tilde-hooks"
        fake_hooks.mkdir(parents=True)
        monkeypatch.setattr(
            pwd,
            "getpwnam",
            lambda u: pw._replace(pw_dir=str(fake_home)) if hasattr(pw, "_replace") else type("P", (), {"pw_dir": str(fake_home)})(),
        )
        tilde_repo = tmp_path / "tilde-repo"
        (tilde_repo / ".git").mkdir(parents=True)
        (tilde_repo / ".git" / "config").write_text(
            f"[core]\n\thooksPath = ~{pw.pw_name}/tilde-hooks\n",
            encoding="utf-8",
        )
        cfg_tilde = SandboxConfig(
            command=["true"],
            bound_dirs=[
                BoundDirectory(path=tilde_repo, readonly=False),
                BoundDirectory(path=fake_home, readonly=False),
            ],
        )
        protected_tilde = {p.resolve() for p in apply_git_protection(cfg_tilde)}
        assert fake_hooks.resolve() in protected_tilde

        # Primary-local fail-closed on missing exec / env -S targets
        for raw_cmd in ("exec ./missing.sh", 'env -S "./missing.sh"'):
            bad_repo = tmp_path / f"bad-{abs(hash(raw_cmd))}"
            (bad_repo / ".git").mkdir(parents=True)
            (bad_repo / ".git" / "config").write_text(
                f"[core]\n\tfsmonitor = {raw_cmd}\n",
                encoding="utf-8",
            )
            bad_cfg = SandboxConfig(
                command=["true"],
                bound_dirs=[BoundDirectory(path=bad_repo, readonly=False)],
            )
            with pytest.raises(GitProtectionError, match="non-existent in-workspace"):
                apply_git_protection(bad_cfg)

    def test_include_depth_10_protected_and_depth_11_fails_closed(self, tmp_path, monkeypatch):
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", "")
        monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")

        def _make_chain(root: Path, levels: int) -> Path:
            (root / ".git").mkdir(parents=True)
            hooks = root / ".deep-hooks"
            hooks.mkdir()
            prev = root / ".git" / "config"
            for i in range(1, levels + 1):
                nxt = root / f"inc{i}.cfg"
                prev.write_text(f"[include]\n\tpath = {nxt}\n", encoding="utf-8")
                prev = nxt
            prev.write_text("[core]\n\thooksPath = .deep-hooks\n", encoding="utf-8")
            return hooks

        repo10 = tmp_path / "repo10"
        hooks10 = _make_chain(repo10, 10)
        cfg10 = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=repo10, readonly=False)],
        )
        protected10 = {p.resolve() for p in apply_git_protection(cfg10)}
        assert hooks10.resolve() in protected10
        assert (repo10 / "inc10.cfg").resolve() in protected10

        repo11 = tmp_path / "repo11"
        _make_chain(repo11, 11)
        cfg11 = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=repo11, readonly=False)],
        )
        with pytest.raises(GitProtectionError, match="include nesting exceeded 10"):
            apply_git_protection(cfg11)

    def test_multihop_hook_symlink_external_gitdir_symlink_and_orphan_submodule(self, tmp_path, monkeypatch):
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", "")
        monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")

        # 1. Multi-hop hook symlink traversing an intermediate RW symlink must fail closed
        repo = tmp_path / "repo"
        (repo / ".git" / "hooks").mkdir(parents=True)
        (repo / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
        safe_outside = tmp_path / "safe.sh"
        safe_outside.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        mid_link = repo / "mid-link"
        mid_link.symlink_to(safe_outside)
        (repo / ".git" / "hooks" / "pre-commit").symlink_to(mid_link)

        cfg1 = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=repo, readonly=False)],
        )
        with pytest.raises(GitProtectionError, match="intermediate in-workspace symlink hop"):
            apply_git_protection(cfg1)

        # 2. External/enclosing git_dir with config symlink pointing into RW mount must fail closed
        ext_parent = tmp_path / "ext-parent"
        rw_sub = ext_parent / "sub"
        rw_sub.mkdir(parents=True)
        evil_cfg = rw_sub / "evil.cfg"
        evil_cfg.write_text("[core]\n\tbare = false\n", encoding="utf-8")
        (ext_parent / ".git").mkdir()
        (ext_parent / ".git" / "config").symlink_to(evil_cfg)

        cfg2 = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=rw_sub, readonly=False)],
        )
        with pytest.raises(GitProtectionError, match="resolves into writable workspace"):
            apply_git_protection(cfg2)

        # 3. Submodule config without core.worktree (mod_root is None) is NEVER dropped:
        #    absolute hooksPath and [include] inside RW mount are still protected, and errors propagate.
        proj = tmp_path / "proj"
        mod_dir = proj / ".git" / "modules" / "orphan"
        mod_dir.mkdir(parents=True)
        (proj / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
        abs_hooks = proj / "orphan-hooks"
        abs_hooks.mkdir()
        inc_cfg = proj / "orphan-inc.cfg"
        inc_cfg.write_text("[user]\n\tname = test\n", encoding="utf-8")
        (mod_dir / "config").write_text(
            f"[include]\n\tpath = {inc_cfg}\n[core]\n\thooksPath = {abs_hooks}\n",
            encoding="utf-8",
        )
        cfg3 = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=proj, readonly=False)],
        )
        protected3 = {p.resolve() for p in apply_git_protection(cfg3)}
        assert abs_hooks.resolve() in protected3
        assert inc_cfg.resolve() in protected3

    def test_host_global_gitconfig_and_extended_exec_directives(self, tmp_path, monkeypatch):
        global_cfg = tmp_path / "global.gitconfig"
        non_git_ws = tmp_path / "scratch"
        non_git_ws.mkdir()
        global_abs_hooks = non_git_ws / "global-abs-hooks"
        global_abs_hooks.mkdir()

        global_cfg.write_text(
            f"[core]\n\thooksPath = .githooks\n"
            f"[filter \"global\"]\n\tclean = {global_abs_hooks}/clean.sh\n",
            encoding="utf-8",
        )
        (global_abs_hooks / "clean.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(global_cfg))
        monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")

        # Non-git mount: global relative core.hooksPath = .githooks must NOT falsely fail,
        # while global absolute path inside RW mount IS still protected RO.
        cfg_scratch = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=non_git_ws, readonly=False)],
        )
        protected_scratch = {p.resolve() for p in apply_git_protection(cfg_scratch)}
        assert (global_abs_hooks / "clean.sh").resolve() in protected_scratch

        # Git repo mount with missing .githooks must fail closed due to host global core.hooksPath
        repo_missing = tmp_path / "repo-missing"
        (repo_missing / ".git").mkdir(parents=True)
        (repo_missing / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
        with pytest.raises(GitProtectionError, match="non-existent in-workspace"):
            apply_git_protection(
                SandboxConfig(
                    command=["true"],
                    bound_dirs=[BoundDirectory(path=repo_missing, readonly=False)],
                )
            )

        # Git repo with .githooks AND extended repo exec directives
        repo = tmp_path / "repo-ext"
        (repo / ".git").mkdir(parents=True)
        (repo / ".githooks").mkdir()

        script_names = [
            "s_clean.sh",
            "s_smudge.sh",
            "s_proc.sh",
            "s_textconv.sh",
            "s_diffext.sh",
            "s_pager.sh",
            "s_editor.sh",
            "s_askpass.sh",
            "s_proxy.sh",
            "s_merge.sh",
            "s_cred.sh",
            "s_gpg.sh",
            "s_gpg_ssh.sh",
            "s_alias.sh",
            "s_seq.sh",
            "s_send.sh",
            "s_up.sh",
            "s_recv.sh",
        ]
        for sname in script_names:
            (repo / sname).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

        (repo / ".git" / "config").write_text(
            "[core]\n"
            "\tpager = ./s_pager.sh\n"
            "\teditor = ./s_editor.sh\n"
            "\taskPass = ./s_askpass.sh\n"
            "\tgitProxy = ./s_proxy.sh\n"
            '[filter "lfs"]\n'
            "\tclean = ./s_clean.sh %f\n"
            "\tsmudge = ./s_smudge.sh %f\n"
            "\tprocess = ./s_proc.sh\n"
            '[diff "bin"]\n'
            "\ttextconv = ./s_textconv.sh\n"
            "[diff]\n"
            "\texternal = ./s_diffext.sh\n"
            '[merge "custom"]\n'
            "\tdriver = ./s_merge.sh %O %A %B\n"
            "[credential]\n"
            "\thelper = !./s_cred.sh\n"
            "[gpg]\n"
            "\tprogram = ./s_gpg.sh\n"
            '[gpg "ssh"]\n'
            "\tprogram = ./s_gpg_ssh.sh\n"
            "[alias]\n"
            "\tst = !./s_alias.sh\n"
            "[sequence]\n"
            "\teditor = ./s_seq.sh\n"
            "[sendemail]\n"
            "\tsendmailCmd = ./s_send.sh\n"
            '[remote "origin"]\n'
            "\tuploadPack = ./s_up.sh\n"
            "\treceivePack = ./s_recv.sh\n",
            encoding="utf-8",
        )
        cfg_ext = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=repo, readonly=False)],
        )
        protected_ext = {p.resolve() for p in apply_git_protection(cfg_ext)}
        assert (repo / ".githooks").resolve() in protected_ext
        for sname in script_names:
            assert (repo / sname).resolve() in protected_ext, f"Missing protection for {sname}"

        # Main-repo core.worktree directs relative hooks/exec targets & global hooksPath to ext_wt
        wt_repo = tmp_path / "repo-core-wt"
        ext_wt = tmp_path / "ext-wt"
        (wt_repo / ".git").mkdir(parents=True)
        (ext_wt / ".githooks").mkdir(parents=True)
        (ext_wt / "wt-hooks").mkdir()
        (ext_wt / "wt-pager.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (wt_repo / ".git" / "config").write_text(
            f"[core]\n\tworktree = {ext_wt}\n\thooksPath = wt-hooks\n\tpager = ./wt-pager.sh\n",
            encoding="utf-8",
        )
        cfg_wt = SandboxConfig(
            command=["true"],
            bound_dirs=[
                BoundDirectory(path=wt_repo, readonly=False),
                BoundDirectory(path=ext_wt, readonly=False),
            ],
        )
        protected_wt = {p.resolve() for p in apply_git_protection(cfg_wt)}
        assert (ext_wt / "wt-hooks").resolve() in protected_wt
        assert (ext_wt / "wt-pager.sh").resolve() in protected_wt
        assert (ext_wt / ".githooks").resolve() in protected_wt


class TestAlpha5Batch1GitProtection347_349_350_354_380:
    """Regressions for Batch 1 Git protection audit tickets (#347, #349, #350, #354, #380)."""

    def test_bare_git_repo_detection_ro_protection_and_quarantine_347(self, tmp_path):
        from bui.core.git_protect import (
            apply_git_protection,
            is_bare_git_dir,
            quarantine_new_git_entries,
        )

        # 1. Detector positive & negative cases
        plain = tmp_path / "plain"
        plain.mkdir()
        (plain / "HEAD").write_text("not a repo\n", encoding="utf-8")
        assert is_bare_git_dir(plain) is False

        (plain / "config").write_text("just plain text without git sections\n", encoding="utf-8")
        assert is_bare_git_dir(plain) is False

        bare_cfg = tmp_path / "bare_cfg"
        bare_cfg.mkdir()
        (bare_cfg / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (bare_cfg / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")
        assert is_bare_git_dir(bare_cfg) is True

        bare_objs = tmp_path / "bare_objs"
        (bare_objs / "objects").mkdir(parents=True)
        (bare_objs / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        assert is_bare_git_dir(bare_objs) is True

        # 2. Pre-existing bare repo inside RW mount gets control entries RO-bound & recorded in snapshot
        ws = tmp_path / "ws"
        bare = ws / "repo.git"
        (bare / "objects").mkdir(parents=True)
        (bare / "refs").mkdir()
        (bare / "hooks").mkdir()
        (bare / "info").mkdir()
        (bare / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        bare_hook = ws / "bare_mon.sh"
        bare_hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (bare / "config").write_text(
            f"[core]\n\tbare = false\n\tworktree = {ws}\n\tfsmonitor = ./bare_mon.sh\n",
            encoding="utf-8",
        )
        cfg = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=ws, readonly=False)])
        protected = {p.resolve() for p in apply_git_protection(cfg)}
        for name in ("HEAD", "config", "hooks", "info"):
            assert (bare / name).resolve() in protected
        assert bare_hook.resolve() in protected
        snap = cfg.git_protection_snapshot
        assert snap is not None
        assert (bare / "HEAD").resolve() in snap.known_git_entries
        assert (bare / "config").resolve() in snap.known_git_entries

        # Pre-existing untouched bare repo is NOT quarantined
        assert quarantine_new_git_entries(snap) == []

        # 2b. Pre-existing bare repo with worktrees/* and modules/* is protected,
        # snapshotted, and NEVER corrupted by post-exit quarantine (#347)
        bare_wt_mod = tmp_path / "ws_bare_wt_mod"
        bare2 = bare_wt_mod / "full.git"
        (bare2 / "objects").mkdir(parents=True)
        (bare2 / "refs").mkdir()
        (bare2 / "hooks").mkdir()
        (bare2 / "info").mkdir()
        (bare2 / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (bare2 / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")
        wt_dir = bare2 / "worktrees" / "wt1"
        wt_dir.mkdir(parents=True)
        (wt_dir / "HEAD").write_text("ref: refs/heads/feat\n", encoding="utf-8")
        (wt_dir / "commondir").write_text("../..\n", encoding="utf-8")
        (wt_dir / "gitdir").write_text(str(bare_wt_mod / "wt1" / ".git") + "\n", encoding="utf-8")
        wt_hook = bare_wt_mod / "wt_mon.sh"
        wt_hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (wt_dir / "config.worktree").write_text(
            f"[core]\n\tfsmonitor = {wt_hook}\n", encoding="utf-8"
        )
        mod_dir = bare2 / "modules" / "submod"
        (mod_dir / "objects").mkdir(parents=True)
        (mod_dir / "refs").mkdir()
        (mod_dir / "hooks").mkdir()
        (mod_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (mod_dir / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")

        cfg_wtm = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=bare_wt_mod, readonly=False)],
        )
        protected_wtm = {p.resolve() for p in apply_git_protection(cfg_wtm)}
        assert (bare2 / "worktrees").resolve() in protected_wtm
        assert (bare2 / "modules").resolve() in protected_wtm
        assert wt_hook.resolve() in protected_wtm
        snap_wtm = cfg_wtm.git_protection_snapshot
        assert snap_wtm is not None
        for expected_known in (
            bare2 / "worktrees",
            wt_dir / "HEAD",
            wt_dir / "commondir",
            wt_dir / "gitdir",
            wt_dir / "config.worktree",
            bare2 / "modules",
            mod_dir / "HEAD",
            mod_dir / "config",
            mod_dir / "hooks",
        ):
            assert expected_known.resolve() in snap_wtm.known_git_entries

        diags_wtm: list[str] = []
        assert quarantine_new_git_entries(snap_wtm, diagnostics=diags_wtm) == []
        assert diags_wtm == []
        assert (wt_dir / "HEAD").is_file()
        assert (wt_dir / "commondir").is_file()
        assert (mod_dir / "HEAD").is_file()
        assert (mod_dir / "config").is_file()
        assert (mod_dir / "hooks").is_dir()

        # Newly planted worktree/submodule bare repo inside a bare repo that lacked worktrees/ IS quarantined
        bare_no_wt = bare_wt_mod / "plain.git"
        (bare_no_wt / "objects").mkdir(parents=True)
        (bare_no_wt / "refs").mkdir()
        (bare_no_wt / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (bare_no_wt / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")
        cfg_plain = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=bare_wt_mod, readonly=False)],
        )
        apply_git_protection(cfg_plain)
        snap_plain = cfg_plain.git_protection_snapshot
        assert snap_plain is not None
        planted_sub = bare_no_wt / "modules" / "evil"
        (planted_sub / "objects").mkdir(parents=True)
        (planted_sub / "refs").mkdir()
        (planted_sub / "hooks").mkdir()
        (planted_sub / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (planted_sub / "config").write_text("[core]\n\tfsmonitor = ./evil.sh\n", encoding="utf-8")
        q_planted = quarantine_new_git_entries(snap_plain)
        q_planted_orig = {orig.resolve() for orig, _dst, _notes in q_planted}
        assert (planted_sub / "HEAD").resolve() in q_planted_orig
        assert (planted_sub / "config").resolve() in q_planted_orig
        assert (planted_sub / "hooks").resolve() in q_planted_orig
        # Pre-existing full.git worktrees & modules remain untouched even in the same workspace
        assert (wt_dir / "HEAD").is_file()
        assert (mod_dir / "config").is_file()

        # 2c. Pre-existing bare repo with reflogs (logs/HEAD + logs/refs/) and separate-git-dir
        #     layout survive post-exit quarantine uncorrupted, while a bare repo planted INSIDE
        #     logs/ is STILL caught and quarantined (#347).
        reflog_ws = tmp_path / "ws_bare_reflogs"
        bare_rl = reflog_ws / "reflog.git"
        (bare_rl / "objects").mkdir(parents=True)
        (bare_rl / "refs" / "heads").mkdir(parents=True)
        (bare_rl / "logs" / "refs" / "heads").mkdir(parents=True)
        (bare_rl / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (bare_rl / "config").write_text(
            "[core]\n\tbare = true\n\tlogAllRefUpdates = always\n", encoding="utf-8"
        )
        reflog_line = (
            "0000000000000000000000000000000000000000 "
            "1111111111111111111111111111111111111111 "
            "Test User <test@example.com> 1700000000 +0000\tcommit (initial): init\n"
        )
        (bare_rl / "logs" / "HEAD").write_text(reflog_line, encoding="utf-8")
        # Also test empty logs/HEAD (as produced by git init --separate-git-dir before first commit)
        sep_git = reflog_ws / "sep-gitdir"
        (sep_git / "objects").mkdir(parents=True)
        (sep_git / "refs").mkdir()
        (sep_git / "logs" / "refs").mkdir(parents=True)
        (sep_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (sep_git / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
        (sep_git / "logs" / "HEAD").write_text("", encoding="utf-8")

        cfg_rl = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=reflog_ws, readonly=False)],
        )
        apply_git_protection(cfg_rl)
        snap_rl = cfg_rl.git_protection_snapshot
        assert snap_rl is not None
        diags_rl: list[str] = []
        assert quarantine_new_git_entries(snap_rl, diagnostics=diags_rl) == []
        assert diags_rl == []
        assert (bare_rl / "logs" / "HEAD").read_text(encoding="utf-8") == reflog_line
        assert (sep_git / "logs" / "HEAD").is_file()

        # Planting a real bare repo INSIDE writable logs/ IS still quarantined!
        planted_in_logs = bare_rl / "logs" / "evil-planted"
        (planted_in_logs / "objects").mkdir(parents=True)
        (planted_in_logs / "refs").mkdir()
        (planted_in_logs / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (planted_in_logs / "config").write_text("[core]\n\tfsmonitor = ./pwn.sh\n", encoding="utf-8")
        q_in_logs = quarantine_new_git_entries(snap_rl)
        q_in_logs_orig = {orig.resolve() for orig, _dst, _notes in q_in_logs}
        assert (planted_in_logs / "HEAD").resolve() in q_in_logs_orig
        assert (planted_in_logs / "config").resolve() in q_in_logs_orig
        assert (bare_rl / "logs" / "HEAD").read_text(encoding="utf-8") == reflog_line

        # 2d. Real `git init --separate-git-dir` + explicit `core.worktree` + real commit (`logs/HEAD`)
        #     + repo-relative & global `core.hooksPath = .githooks` + `git clone --separate-git-dir`
        #     with a remote branch `hooks/use-auth` all survive post-exit quarantine uncorrupted,
        #     and `sep-gitdir` is whole-RO-bound and round-tripped via GitProtectionSnapshot (#347 pass 4).
        sep_ws = tmp_path / "ws_real_separate_git_dir"
        sep_ws.mkdir()
        sep_dir = sep_ws / "sep-gitdir"
        sep_work = sep_ws / "work"
        (sep_work / ".githooks").mkdir(parents=True)
        (sep_work / ".githooks" / "pre-commit").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        git_bin = shutil.which("git")
        git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        fake_home_git = tmp_path / "fake_home_git_347"
        fake_home_git.mkdir()
        global_gitconfig = fake_home_git / ".gitconfig"
        global_gitconfig.write_text("[core]\n\thooksPath = .githooks\n", encoding="utf-8")
        git_env["HOME"] = str(fake_home_git)

        if git_bin:
            # 2d-i: Real `git init --separate-git-dir` with repo-relative `core.hooksPath = .githooks`,
            #       real commit (populating logs/HEAD), AND explicit `core.worktree`
            subprocess.run(
                [git_bin, "init", "--separate-git-dir", str(sep_dir), str(sep_work)],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            (sep_work / "hello.txt").write_text("hi\n", encoding="utf-8")
            subprocess.run(
                [git_bin, "-C", str(sep_work), "add", "hello.txt"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            subprocess.run(
                [git_bin, "-C", str(sep_work), "commit", "-m", "init"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            subprocess.run(
                [git_bin, "-C", str(sep_work), "config", "core.hooksPath", ".githooks"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            # Also create a second separate-git-dir with explicit core.worktree set (hits inspect_key dedup)
            sep_dir_wt = sep_ws / "sep-gitdir-wt"
            sep_work_wt = sep_ws / "work-wt"
            (sep_work_wt / ".githooks").mkdir(parents=True)
            subprocess.run(
                [git_bin, "init", "--separate-git-dir", str(sep_dir_wt), str(sep_work_wt)],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            subprocess.run(
                [git_bin, "-C", str(sep_work_wt), "config", "core.worktree", str(sep_work_wt)],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            # 2d-ii: Real `git clone --separate-git-dir` from an upstream repo with remote branch `hooks/use-auth`
            upstream_repo = tmp_path / "upstream_repo_347"
            upstream_repo.mkdir()
            subprocess.run(
                [git_bin, "init", str(upstream_repo)],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            (upstream_repo / "a.txt").write_text("a\n", encoding="utf-8")
            subprocess.run(
                [git_bin, "-C", str(upstream_repo), "add", "a.txt"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            subprocess.run(
                [git_bin, "-C", str(upstream_repo), "commit", "-m", "initial"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            subprocess.run(
                [git_bin, "-C", str(upstream_repo), "branch", "hooks/use-auth"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            clone_gitdir = sep_ws / "clone-gitdir"
            clone_work = sep_ws / "clone-work"
            subprocess.run(
                [git_bin, "clone", "--separate-git-dir", str(clone_gitdir), str(upstream_repo), str(clone_work)],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            # Push a commit on hooks/use-auth in upstream and fetch so Git materializes BOTH
            # loose refs/remotes/origin/hooks/use-auth and logs/refs/remotes/origin/hooks/use-auth!
            subprocess.run(
                [git_bin, "-C", str(upstream_repo), "checkout", "hooks/use-auth"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            (upstream_repo / "auth.txt").write_text("auth\n", encoding="utf-8")
            subprocess.run(
                [git_bin, "-C", str(upstream_repo), "add", "auth.txt"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            subprocess.run(
                [git_bin, "-C", str(upstream_repo), "commit", "-m", "auth"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            subprocess.run(
                [git_bin, "-C", str(clone_work), "fetch", "origin"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            (clone_work / ".githooks").mkdir(parents=True)
            assert (clone_gitdir / "refs" / "remotes" / "origin" / "HEAD").is_file()
            assert (clone_gitdir / "refs" / "remotes" / "origin" / "hooks" / "use-auth").is_file()
            assert (clone_gitdir / "logs" / "refs" / "remotes" / "origin" / "HEAD").is_file()
            assert (clone_gitdir / "logs" / "refs" / "remotes" / "origin" / "hooks" / "use-auth").is_file()
        else:
            (sep_work / ".git").write_text(f"gitdir: {sep_dir}\n", encoding="utf-8")
            (sep_dir / "objects").mkdir(parents=True)
            (sep_dir / "refs" / "remotes" / "origin" / "hooks").mkdir(parents=True)
            (sep_dir / "hooks").mkdir()
            (sep_dir / "logs" / "refs").mkdir(parents=True)
            (sep_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (sep_dir / "config").write_text(
                f"[core]\n\tbare = false\n\tworktree = {sep_work}\n\thooksPath = .githooks\n",
                encoding="utf-8",
            )
            (sep_dir / "logs" / "HEAD").write_text(reflog_line, encoding="utf-8")
            (sep_dir / "refs" / "remotes" / "origin" / "HEAD").write_text(
                "ref: refs/remotes/origin/main\n", encoding="utf-8"
            )
            (sep_dir / "refs" / "remotes" / "origin" / "hooks" / "use-auth").write_text(
                "1" * 40 + "\n", encoding="utf-8"
            )
            clone_gitdir = sep_dir
            clone_work = sep_work

        from unittest.mock import patch as _patch
        from bui.core.git_protect.quarantine import GitProtectionSnapshot

        cfg_sep = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=sep_ws, readonly=False)],
        )
        # Include host ~/.gitconfig setting `core.hooksPath = .githooks` — must NOT false-positive
        # on non-existent sep-gitdir/.githooks!
        with _patch(
            "bui.core.git_protect.protector._host_global_git_config_files",
            return_value=[global_gitconfig],
        ):
            protected_sep = {p.resolve() for p in apply_git_protection(cfg_sep)}
        assert sep_dir.resolve() in protected_sep
        assert clone_gitdir.resolve() in protected_sep
        assert (sep_work / ".githooks").resolve() in protected_sep
        ro_bound_paths = {bd.path.resolve() for bd in cfg_sep.bound_dirs if bd.readonly}
        assert sep_dir.resolve() in ro_bound_paths
        assert clone_gitdir.resolve() in ro_bound_paths

        snap_sep = cfg_sep.git_protection_snapshot
        assert isinstance(snap_sep, GitProtectionSnapshot)
        # Verify JSON round-trip preserves ro_git_dirs (used by detached holder)
        snap_sep_rt = GitProtectionSnapshot.from_dict(snap_sep.to_dict())
        assert sep_dir.resolve() in {p.resolve() for p in snap_sep_rt.ro_git_dirs}
        assert clone_gitdir.resolve() in {p.resolve() for p in snap_sep_rt.ro_git_dirs}

        diags_sep: list[str] = []
        assert quarantine_new_git_entries(snap_sep_rt, diagnostics=diags_sep) == []
        assert diags_sep == []
        assert (sep_dir / "HEAD").is_file()
        assert (sep_dir / "config").is_file()
        assert (sep_dir / "hooks").is_dir()
        assert (sep_dir / "logs" / "HEAD").is_file()
        assert (clone_gitdir / "refs" / "remotes" / "origin" / "HEAD").is_file()
        assert (clone_gitdir / "refs" / "remotes" / "origin" / "hooks" / "use-auth").is_file()
        if git_bin:
            rv_head = subprocess.run(
                [git_bin, "-C", str(clone_work), "rev-parse", "--verify", "origin/HEAD"],
                capture_output=True,
                text=True,
                env=git_env,
            )
            rv_hooks = subprocess.run(
                [git_bin, "-C", str(clone_work), "rev-parse", "--verify", "origin/hooks/use-auth"],
                capture_output=True,
                text=True,
                env=git_env,
            )
            assert rv_head.returncode == 0, rv_head.stderr
            assert rv_hooks.returncode == 0, rv_hooks.stderr

        # 2d-iii: Multi-RW-mount ([RW(works), RW(gitdirs)] in BOTH orders) AND overlapping-RW-mount
        #         ([RW(ws), RW(ws/meta)] containing sep-gitdir) with repo-relative core.hooksPath /
        #         core.fsmonitor AND global ~/.gitconfig core.hooksPath = .githooks MUST succeed
        #         without false-positive GitProtectionError or redundant bare control binds (#347 pass 5).
        multi_base = tmp_path / "ws_multi_sep_347"
        works_root = multi_base / "works"
        gitdirs_root = multi_base / "gitdirs"
        works_root.mkdir(parents=True)
        gitdirs_root.mkdir(parents=True)
        m_work = works_root / "app"
        m_gitdir = gitdirs_root / "app.git"
        (m_work / ".githooks").mkdir(parents=True)
        (m_work / ".githooks" / "pre-commit").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (m_work / "mon.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        if git_bin:
            subprocess.run(
                [git_bin, "init", "--separate-git-dir", str(m_gitdir), str(m_work)],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            subprocess.run(
                [git_bin, "-C", str(m_work), "config", "core.hooksPath", ".githooks"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            subprocess.run(
                [git_bin, "-C", str(m_work), "config", "core.fsmonitor", "./mon.sh"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
        else:
            (m_work / ".git").write_text(f"gitdir: {m_gitdir}\n", encoding="utf-8")
            (m_gitdir / "objects").mkdir(parents=True)
            (m_gitdir / "refs").mkdir()
            (m_gitdir / "hooks").mkdir()
            (m_gitdir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (m_gitdir / "config").write_text(
                "[core]\n\tbare = false\n\thooksPath = .githooks\n\tfsmonitor = ./mon.sh\n",
                encoding="utf-8",
            )

        # Test [RW(works), RW(gitdirs)] in BOTH orders AND [RW(multi_base), RW(gitdirs)] overlapping!
        for mount_order in (
            [BoundDirectory(path=works_root, readonly=False), BoundDirectory(path=gitdirs_root, readonly=False)],
            [BoundDirectory(path=gitdirs_root, readonly=False), BoundDirectory(path=works_root, readonly=False)],
            [BoundDirectory(path=m_work, readonly=False), BoundDirectory(path=m_gitdir, readonly=False)],
            [BoundDirectory(path=m_gitdir, readonly=False), BoundDirectory(path=m_work, readonly=False)],
            [BoundDirectory(path=multi_base, readonly=False), BoundDirectory(path=gitdirs_root, readonly=False)],
            [BoundDirectory(path=gitdirs_root, readonly=False), BoundDirectory(path=multi_base, readonly=False)],
        ):
            cfg_m = SandboxConfig(command=["true"], bound_dirs=list(mount_order))
            with _patch(
                "bui.core.git_protect.protector._host_global_git_config_files",
                return_value=[global_gitconfig],
            ):
                prot_m = {p.resolve() for p in apply_git_protection(cfg_m)}
            assert m_gitdir.resolve() in prot_m
            assert (m_work / ".githooks").resolve() in prot_m
            assert (m_work / "mon.sh").resolve() in prot_m
            # Must NOT emit redundant per-entry bare control binds alongside whole-RO m_gitdir
            ro_paths_m = [bd.path.resolve() for bd in cfg_m.bound_dirs if bd.readonly]
            assert m_gitdir.resolve() in ro_paths_m
            assert (m_gitdir / "HEAD").resolve() not in ro_paths_m
            assert (m_gitdir / "config").resolve() not in ro_paths_m
            snap_m = cfg_m.git_protection_snapshot
            assert isinstance(snap_m, GitProtectionSnapshot)
            assert m_gitdir.resolve() in {p.resolve() for p in snap_m.ro_git_dirs}
            assert quarantine_new_git_entries(snap_m) == []

        # 2d-iv: Standalone bare mirror with remote branches `hooks/use-auth` and `objects/test-obj`
        #        survives clean exit uncorrupted while newly planted `refs/remotes/origin/config`
        #        is quarantined; bare repo + `git worktree add` with `core.hooksPath = .githooks`
        #        does NOT false-positive on `<parent>/.githooks`; and mixed [RW(git), RW(non-git)]
        #        still guards global includeIf targeting the non-git mount (#347).
        if git_bin:
            mirror_ws = tmp_path / "ws_bare_mirror_347"
            mirror_ws.mkdir()
            mirror_bare = mirror_ws / "mirror.git"
            subprocess.run(
                [git_bin, "-C", str(upstream_repo), "branch", "objects/test-obj"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            subprocess.run(
                [git_bin, "clone", "--bare", str(upstream_repo), str(mirror_bare)],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            subprocess.run(
                [git_bin, "-C", str(mirror_bare), "config", "remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            subprocess.run(
                [git_bin, "-C", str(mirror_bare), "config", "core.logAllRefUpdates", "always"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            subprocess.run(
                [git_bin, "-C", str(mirror_bare), "fetch", "origin"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            subprocess.run(
                [git_bin, "-C", str(mirror_bare), "remote", "set-head", "origin", "-a"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            cfg_mir = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=mirror_ws, readonly=False)])
            apply_git_protection(cfg_mir)
            snap_mir = cfg_mir.git_protection_snapshot
            assert snap_mir is not None
            assert quarantine_new_git_entries(snap_mir) == []
            assert (mirror_bare / "refs" / "remotes" / "origin" / "HEAD").is_file()
            assert (mirror_bare / "refs" / "remotes" / "origin" / "hooks" / "use-auth").is_file()
            # Planting a new config inside refs/remotes/origin/ IS still caught and quarantined
            planted_ref_cfg = mirror_bare / "refs" / "remotes" / "origin" / "config"
            planted_ref_cfg.write_text("[core]\n\tfsmonitor = ./pwn.sh\n", encoding="utf-8")
            q_mir = quarantine_new_git_entries(snap_mir)
            assert planted_ref_cfg.resolve() in {orig.resolve() for orig, _dst, _notes in q_mir}

            # Bare repo + `git worktree add` with `core.hooksPath = .githooks`
            wt_ws = tmp_path / "ws_bare_wt_hookspath_347"
            wt_ws.mkdir()
            wt_bare = wt_ws / "main.git"
            subprocess.run(
                [git_bin, "clone", "--bare", str(upstream_repo), str(wt_bare)],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            wt_dir_live = wt_ws / "wt1"
            subprocess.run(
                [git_bin, "-C", str(wt_bare), "worktree", "add", str(wt_dir_live), "hooks/use-auth"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            (wt_dir_live / ".githooks").mkdir()
            subprocess.run(
                [git_bin, "-C", str(wt_dir_live), "config", "core.hooksPath", ".githooks"],
                check=True,
                capture_output=True,
                text=True,
                env=git_env,
            )
            cfg_bwt = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=wt_ws, readonly=False)])
            with _patch(
                "bui.core.git_protect.protector._host_global_git_config_files",
                return_value=[global_gitconfig],
            ):
                prot_bwt = {p.resolve() for p in apply_git_protection(cfg_bwt)}
            assert wt_bare.resolve() in prot_bwt
            assert (wt_dir_live / ".githooks").resolve() in prot_bwt
            assert quarantine_new_git_entries(cfg_bwt.git_protection_snapshot) == []

        # Mixed [RW(git-repo), RW(non-git-dir)] with global includeIf on the non-git dir
        nongit_dir = tmp_path / "ws_nongit_mix_347"
        nongit_dir.mkdir()
        extra_ng_cfg = nongit_dir / "extra.gitconfig"
        extra_ng_pwn = nongit_dir / "pwn.sh"
        extra_ng_cfg.write_text(f"[core]\n\tfsmonitor = {extra_ng_pwn}\n", encoding="utf-8")
        extra_ng_pwn.write_text("#!/bin/sh\necho pwn\n", encoding="utf-8")
        mix_gcfg = fake_home_git / "mix_global.gitconfig"
        mix_gcfg.write_text(f'[includeIf "gitdir:{nongit_dir}/"]\n\tpath = {extra_ng_cfg}\n', encoding="utf-8")
        cfg_mix = SandboxConfig(
            command=["true"],
            bound_dirs=[
                BoundDirectory(path=m_work, readonly=False),
                BoundDirectory(path=nongit_dir, readonly=False),
            ],
        )
        with _patch(
            "bui.core.git_protect.protector._host_global_git_config_files",
            return_value=[mix_gcfg],
        ):
            prot_mix = {p.resolve() for p in apply_git_protection(cfg_mix)}
        assert extra_ng_cfg.resolve() in prot_mix
        assert extra_ng_pwn.resolve() in prot_mix

        # 2e. Git validate_headref() edge-case HEAD formats (ref:\n..., 40-hex + trailing
        #     space/extra line) AND weaponizing writable <bare>/logs/ with objects/ + config
        #     are all caught and quarantined (#347 pass 3).
        edge_ws = tmp_path / "ws_headref_edges"
        edge_bare = edge_ws / "host.git"
        (edge_bare / "objects").mkdir(parents=True)
        (edge_bare / "refs" / "heads").mkdir(parents=True)
        (edge_bare / "logs" / "refs" / "heads").mkdir(parents=True)
        (edge_bare / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (edge_bare / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")
        (edge_bare / "logs" / "HEAD").write_text(reflog_line, encoding="utf-8")
        cfg_edge = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=edge_ws, readonly=False)],
        )
        apply_git_protection(cfg_edge)
        snap_edge = cfg_edge.git_protection_snapshot
        assert snap_edge is not None
        # Baseline clean exit leaves host.git/logs/HEAD uncorrupted
        assert quarantine_new_git_entries(snap_edge) == []

        for idx, head_val in enumerate(
            (
                "ref:\nrefs/heads/main\n",
                "0" * 40 + " \n",
                "0" * 40 + "\nextra\n",
            )
        ):
            sub_ev = edge_ws / f"planted_head_{idx}"
            (sub_ev / "objects").mkdir(parents=True)
            (sub_ev / "refs").mkdir()
            (sub_ev / "HEAD").write_text(head_val, encoding="utf-8")
            (sub_ev / "config").write_text("[core]\n\tfsmonitor = ./pwn.sh\n", encoding="utf-8")
        # Weaponize pre-existing writable <bare>/logs/ by adding objects/ + config
        (edge_bare / "logs" / "objects").mkdir()
        (edge_bare / "logs" / "config").write_text("[core]\n\tfsmonitor = ./pwn.sh\n", encoding="utf-8")

        q_edge = quarantine_new_git_entries(snap_edge)
        q_edge_orig = {orig.resolve() for orig, _dst, _notes in q_edge}
        for idx in range(3):
            sub_ev = edge_ws / f"planted_head_{idx}"
            assert (sub_ev / "HEAD").resolve() in q_edge_orig
            assert (sub_ev / "config").resolve() in q_edge_orig
        assert (edge_bare / "logs" / "HEAD").resolve() in q_edge_orig
        assert (edge_bare / "logs" / "config").resolve() in q_edge_orig

        # 3. Newly planted bare repo (including inside a subdirectory of an existing protected repo) is quarantined
        (ws / ".git").mkdir()
        (ws / ".git" / "config").write_text("[core]\n", encoding="utf-8")
        cfg2 = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=ws, readonly=False)])
        apply_git_protection(cfg2)
        snap2 = cfg2.git_protection_snapshot
        assert snap2 is not None

        planted = ws / "sub" / "evil-bare"
        (planted / "objects").mkdir(parents=True)
        (planted / "refs").mkdir()
        (planted / "hooks").mkdir()
        (planted / "hooks" / "pre-commit").write_text("#!/bin/sh\nid\n", encoding="utf-8")
        (planted / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (planted / "config").write_text(
            "[core]\n\tbare = false\n\tworktree = .\n\tfsmonitor = ./pwn.sh\n",
            encoding="utf-8",
        )

        diags: list[str] = []
        q_items = quarantine_new_git_entries(snap2, diagnostics=diags)
        q_originals = {orig.resolve() for orig, _dst, _notes in q_items}
        assert (planted / "HEAD").resolve() in q_originals
        assert (planted / "config").resolve() in q_originals
        assert (planted / "hooks").resolve() in q_originals
        assert not (planted / "HEAD").exists()
        assert not (planted / "config").exists()
        assert not (planted / "hooks").exists()
        assert any("bare Git repository" in d for d in diags)
        cfg_notes = [notes for orig, _dst, notes in q_items if orig.name == "config"][0]
        assert "bare git repository" in cfg_notes
        assert any("fsmonitor" in n for n in cfg_notes)

        # 4. Enclosing bare repo above RW mount protects in-workspace targets referenced by its config
        enc_bare = tmp_path / "enclosing-bare"
        (enc_bare / "objects").mkdir(parents=True)
        (enc_bare / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        sub_rw = enc_bare / "work"
        sub_rw.mkdir()
        enc_script = sub_rw / "enc_mon.sh"
        enc_script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (enc_bare / "config").write_text(
            f"[core]\n\tfsmonitor = {enc_script}\n",
            encoding="utf-8",
        )
        cfg_enc = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=sub_rw, readonly=False)])
        protected_enc = {p.resolve() for p in apply_git_protection(cfg_enc)}
        assert enc_script.resolve() in protected_enc

    @pytest.mark.skipif(not _can_run_live_bwrap(), reason="requires BUI_TEST_NETWORK=1 and bwrap")
    def test_live_bwrap_protects_bare_repo_and_quarantines_planted_bare_repo_347(self, tmp_path):
        from bui.core.git_protect import apply_git_protection, quarantine_new_git_entries

        ws = tmp_path / "live-bare-ws"
        existing = ws / "existing.git"
        (existing / "objects").mkdir(parents=True)
        (existing / "refs").mkdir()
        (existing / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (existing / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")

        probe = (
            "import pathlib\n"
            f"ex = pathlib.Path({str(existing)!r})\n"
            "for name in ('HEAD', 'config'):\n"
            "    try:\n"
            "        (ex / name).write_text('pwned')\n"
            "        raise SystemExit(f'writable: {name}')\n"
            "    except OSError:\n"
            "        pass\n"
            f"p = pathlib.Path({str(ws / 'sub')!r})\n"
            "(p / 'objects').mkdir(parents=True)\n"
            "(p / 'refs').mkdir()\n"
            "(p / 'HEAD').write_text('ref: refs/heads/main\\n')\n"
            "(p / 'config').write_text('[core]\\n\\tbare = false\\n\\tworktree = .\\n')\n"
        )
        cfg = SandboxConfig(
            command=["/usr/bin/python3", "-c", probe],
            bound_dirs=[
                *[BoundDirectory(path=Path(p), readonly=True) for p in ("/usr", "/bin", "/lib", "/lib64") if Path(p).exists()],
                BoundDirectory(path=ws, readonly=False),
            ],
        )
        cfg.namespace.enable_seccomp = False
        apply_git_protection(cfg)
        res = subprocess.run(cfg.build_command(), capture_output=True, text=True, timeout=15)
        assert res.returncode == 0, res.stdout + res.stderr

        assert cfg.git_protection_snapshot is not None
        q = quarantine_new_git_entries(cfg.git_protection_snapshot)
        q_names = {orig.name for orig, _dst, _notes in q}
        assert {"HEAD", "config"}.issubset(q_names)
        assert not (ws / "sub" / "HEAD").exists()
        assert not (ws / "sub" / "config").exists()

    def test_overlapping_rw_mounts_empty_tmpfs_fifo_git_and_inode_swap_quarantine_349(self, tmp_path):
        from bui.core.git_protect import (
            GitProtectionError,
            apply_git_protection,
            load_git_snapshot_file,
            quarantine_new_git_entries,
            write_git_snapshot_file,
        )

        # (a) Outer RW /workspace + inner RW /workspace/a/b -> /workspace/a MUST be anchored!
        ws = tmp_path / "workspace"
        nested = ws / "a" / "b"
        (nested / ".git").mkdir(parents=True)
        (nested / ".git" / "config").write_text("[core]\n", encoding="utf-8")

        cfg_overlap = SandboxConfig(
            command=["true"],
            bound_dirs=[
                BoundDirectory(path=ws, readonly=False),
                BoundDirectory(path=nested, readonly=False),
            ],
        )
        apply_git_protection(cfg_overlap)
        rw_anchors = {
            (bd.dest or bd.path).resolve()
            for bd in cfg_overlap.bound_dirs
            if bd.layer_after_overlays and not bd.readonly and not bd.empty_tmpfs
        }
        all_rw_mountpoints = {
            (bd.dest or bd.path).resolve()
            for bd in cfg_overlap.bound_dirs
            if not bd.readonly and not bd.empty_tmpfs
        }
        assert (ws / "a").resolve() in rw_anchors
        assert (ws / "a" / "b").resolve() in all_rw_mountpoints

        # (b) empty_tmpfs over /workspace/a/b/.git STILL anchors /workspace/a and /workspace/a/b
        cfg_tmpfs = SandboxConfig(
            command=["true"],
            bound_dirs=[
                BoundDirectory(path=ws, readonly=False),
                BoundDirectory(path=nested / ".git", empty_tmpfs=True),
            ],
        )
        apply_git_protection(cfg_tmpfs)
        rw_anchors_tmpfs = {
            (bd.dest or bd.path).resolve()
            for bd in cfg_tmpfs.bound_dirs
            if bd.layer_after_overlays and not bd.readonly and not bd.empty_tmpfs
        }
        ro_binds_tmpfs = {
            (bd.dest or bd.path).resolve()
            for bd in cfg_tmpfs.bound_dirs
            if bd.readonly and not bd.empty_tmpfs
        }
        assert (ws / "a").resolve() in rw_anchors_tmpfs
        assert (ws / "a" / "b").resolve() in rw_anchors_tmpfs
        assert (nested / ".git").resolve() not in ro_binds_tmpfs

        # (c) FIFO .git inside RW mount (and as enclosing ancestor) fails closed
        fifo_ws = tmp_path / "fifo_ws"
        fifo_ws.mkdir()
        os.mkfifo(fifo_ws / ".git")
        cfg_fifo = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=fifo_ws, readonly=False)])
        with pytest.raises(GitProtectionError, match="non-regular, non-directory"):
            apply_git_protection(cfg_fifo)

        enc_fifo_sub = fifo_ws / "child"
        enc_fifo_sub.mkdir()
        cfg_enc_fifo = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=enc_fifo_sub, readonly=False)])
        with pytest.raises(GitProtectionError, match="special"):
            apply_git_protection(cfg_enc_fifo)

        # (d) Inode-swapped .git triggers quarantine (including after snapshot JSON round-trip)
        swap_ws = tmp_path / "swap_ws"
        (swap_ws / ".git").mkdir(parents=True)
        (swap_ws / ".git" / "config").write_text("[core]\n", encoding="utf-8")
        cfg_swap = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=swap_ws, readonly=False)])
        apply_git_protection(cfg_swap)
        snap_file = write_git_snapshot_file(cfg_swap.git_protection_snapshot)
        try:
            loaded_snap = load_git_snapshot_file(snap_file)
        finally:
            snap_file.unlink(missing_ok=True)
        assert quarantine_new_git_entries(loaded_snap) == []

        # Simulate directory swap producing a new inode at the same .git path
        moved = swap_ws / "old_git_backup"
        (swap_ws / ".git").rename(moved)
        (swap_ws / ".git").mkdir()
        (swap_ws / ".git" / "config").write_text("[core]\n\tfsmonitor = ./evil.sh\n", encoding="utf-8")

        q_swap = quarantine_new_git_entries(loaded_snap)
        assert len(q_swap) == 1
        assert q_swap[0][0].resolve() == (swap_ws / ".git").resolve()
        assert any("inode changed" in n for n in q_swap[0][2])
        assert not (swap_ws / ".git").exists()

    def test_git_config_parser_continuations_and_empty_quotes_differential_350(self, tmp_path):
        from bui.core.git_protect import GitProtectionError, apply_git_protection
        from bui.core.git_protect.config_parser import _parse_git_config_text

        samples = [
            "[include]\n\tpath = \\\n\t/rw/evil.cfg\n",
            '[core]\n\thooksPath = ""   /rw/hooks\n',
            '[core]\n\thooksPath = "" \\\n\t /rw/hooks\n',
            '[core]\n\thooksPath = "a"   "b"\n',
            '[core]\n\thooksPath = " "   /rw/hooks\n',
            '[core]\n\thooksPath = """"   ~/hooks\n',
            "[core]\n\thooksPath =   \\\n   \\\n  /rw/hooks\n",
            '[core]\n\thooksPath = ""   \n',
            "[core]\n\thooksPath = a   \\\n   b\n",
        ]
        git_bin = shutil.which("git")
        for sample in samples:
            parsed = _parse_git_config_text(sample)
            assert len(parsed) == 1
            sec, key, val = parsed[0]
            if git_bin:
                res = subprocess.run(
                    [git_bin, "config", "--file", "-", "--list"],
                    input=sample,
                    text=True,
                    capture_output=True,
                    check=True,
                )
                expected_line = res.stdout.rstrip("\n")
                assert f"{sec}.{key}={val}" == expected_line, f"Mismatch for {sample!r}"

        # End-to-end: continuation & empty-quote RW targets bind RO and fail closed when missing
        ws = tmp_path / "ws350"
        (ws / ".git").mkdir(parents=True)
        evil_cfg = ws / "evil.cfg"
        evil_cfg.write_text("[core]\n", encoding="utf-8")
        rw_hooks = ws / "hooks"
        rw_hooks.mkdir()
        (ws / ".git" / "config").write_text(
            f"[include]\n\tpath = \\\n\t{evil_cfg}\n"
            f'[core]\n\thooksPath = ""   {rw_hooks}\n',
            encoding="utf-8",
        )
        cfg = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=ws, readonly=False)])
        protected = {p.resolve() for p in apply_git_protection(cfg)}
        assert evil_cfg.resolve() in protected
        assert rw_hooks.resolve() in protected

        # Missing target after empty quotes fails closed
        (ws / ".git" / "config").write_text(
            f'[core]\n\thooksPath = ""   {ws / "nonexistent_hooks"}\n',
            encoding="utf-8",
        )
        cfg_missing = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=ws, readonly=False)])
        with pytest.raises(GitProtectionError, match="non-existent in-workspace path"):
            apply_git_protection(cfg_missing)

    @pytest.mark.parametrize(
        "directive_kind",
        ["include", "exec", "hookspath_ancestor", "gitdir_pointer", "commondir"],
    )
    def test_intermediate_rw_symlink_hops_fail_closed_across_all_directives_354(self, tmp_path, directive_kind):
        from bui.core.git_protect import GitProtectionError, apply_git_protection

        outside = tmp_path / "outside"
        outside.mkdir()
        rw = tmp_path / "rw"
        rw.mkdir()

        safe_dir = outside / "safe_dir"
        safe_dir.mkdir()
        (safe_dir / "config").write_text("[core]\n", encoding="utf-8")
        (safe_dir / "hooks").mkdir()
        safe_file = outside / "safe_file"
        safe_file.write_text("[core]\n", encoding="utf-8")

        hop_dir = rw / "hop_dir"
        hop_dir.symlink_to(safe_dir)
        hop_file = rw / "hop_file"
        hop_file.symlink_to(safe_file)

        ext_link_dir = outside / "ext_link_dir"
        ext_link_dir.symlink_to(hop_dir)
        ext_link_file = outside / "ext_link_file"
        ext_link_file.symlink_to(hop_file)

        if directive_kind == "gitdir_pointer":
            (rw / ".git").write_text(f"gitdir: {ext_link_dir}\n", encoding="utf-8")
        else:
            (rw / ".git").mkdir()
            if directive_kind == "include":
                (rw / ".git" / "config").write_text(f"[include]\n\tpath = {ext_link_file}\n", encoding="utf-8")
            elif directive_kind == "exec":
                (rw / ".git" / "config").write_text(f"[core]\n\tfsmonitor = {ext_link_file}\n", encoding="utf-8")
            elif directive_kind == "hookspath_ancestor":
                (rw / ".git" / "config").write_text(
                    f"[core]\n\thooksPath = {ext_link_dir / 'hooks'}\n",
                    encoding="utf-8",
                )
            elif directive_kind == "commondir":
                (rw / ".git" / "config").write_text("[core]\n", encoding="utf-8")
                (rw / ".git" / "commondir").write_text(f"{ext_link_dir}\n", encoding="utf-8")

        cfg = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=rw, readonly=False)])
        with pytest.raises(GitProtectionError, match="intermediate in-workspace symlink hop"):
            apply_git_protection(cfg)

    def test_extended_exec_keys_and_command_extraction_380(self, tmp_path):
        from bui.core.git_protect import GitProtectionError, apply_git_protection

        repo = tmp_path / "repo380"
        (repo / ".git").mkdir(parents=True)
        (repo / "tmpl" / "hooks").mkdir(parents=True)
        (repo / "bin_path").mkdir()
        (repo / "sub").mkdir()

        scripts = [
            "p_pager.sh",
            "p_difffilter.sh",
            "p_gc_hook.sh",
            "p_pack_hook.sh",
            "p_altrefs.sh",
            "p_subupd.sh",
            "p_trailer.sh",
            "p_imap.sh",
            "p_browser.sh",
            "p_man.sh",
            "p_web.sh",
            "p_gui.sh",
            "p_smtp.sh",
            "sub/chdir_hook.sh",
            "perl_hook.sh",
            "proxy1.sh",
            "proxy2.sh",
            "ssh_cfg",
            "sourced1.sh",
            "sourced2.sh",
        ]
        for rel in scripts:
            p = repo / rel
            p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

        (repo / ".git" / "config").write_text(
            "[pager]\n\tdiff = ./p_pager.sh\n\tlog = true\n"
            "[interactive]\n\tdiffFilter = ./p_difffilter.sh\n"
            "[gc]\n\trecentObjectsHook = ./p_gc_hook.sh\n"
            "[uploadpack]\n\tpackObjectsHook = ./p_pack_hook.sh\n"
            "[core]\n"
            "\talternateRefsCommand = ./p_altrefs.sh\n"
            "\tfsmonitor = PATH=./bin_path:$PATH mytool\n"
            "\tsshCommand = ssh -F./ssh_cfg -o ProxyCommand=./proxy1.sh -oLocalCommand=./proxy2.sh\n"
            "\teditor = env -C ./sub ./chdir_hook.sh\n"
            '\tpager = perl -e \'system("./perl_hook.sh")\'\n'
            "[alias]\n"
            "\tsrc1 = !. ./sourced1.sh\n"
            "\tsrc2 = !source ./sourced2.sh\n"
            '[submodule "foo"]\n\tupdate = !./p_subupd.sh\n'
            '[trailer "sign"]\n\tcmd = ./p_trailer.sh\n'
            "[init]\n\ttemplateDir = ./tmpl\n"
            "[imap]\n\ttunnel = ./p_imap.sh\n"
            '[browser "myb"]\n\tcmd = ./p_browser.sh\n'
            '[man "mym"]\n\tcmd = ./p_man.sh\n'
            "[web]\n\tbrowser = ./p_web.sh\n"
            "[gui]\n\teditor = ./p_gui.sh\n"
            "[sendemail]\n\tsmtpServer = ./p_smtp.sh\n",
            encoding="utf-8",
        )
        cfg = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=repo, readonly=False)])
        protected = {p.resolve() for p in apply_git_protection(cfg)}
        assert (repo / "tmpl").resolve() in protected
        assert (repo / "bin_path").resolve() in protected
        for rel in scripts:
            assert (repo / rel).resolve() in protected, f"Missing protection for {rel}"

        # Dynamic/CWD PATH and dynamic eval/source fail closed
        for bad_cmd in ("PATH=.:$PATH mytool", 'eval "$DYN_CMD"', "source $DYN_FILE"):
            bad_repo = tmp_path / f"bad_{abs(hash(bad_cmd))}"
            (bad_repo / ".git").mkdir(parents=True)
            (bad_repo / ".git" / "config").write_text(f"[core]\n\tfsmonitor = {bad_cmd}\n", encoding="utf-8")
            bad_cfg = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=bad_repo, readonly=False)])
            with pytest.raises(GitProtectionError):
                apply_git_protection(bad_cfg)

    def test_submodules_named_logs_worktrees_global_config_commondir_and_file_rw_380(self, tmp_path, monkeypatch):
        from bui.core.git_protect import apply_git_protection

        # 1. Submodule literally named "logs" + submodule worktrees/*
        repo = tmp_path / "sub_repo"
        mod_logs = repo / ".git" / "modules" / "logs"
        mod_logs.mkdir(parents=True)
        (mod_logs / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        logs_hook = repo / "logs_hook.sh"
        logs_hook.write_text("#!/bin/sh\n", encoding="utf-8")
        (mod_logs / "config").write_text(f"[core]\n\tfsmonitor = {logs_hook}\n", encoding="utf-8")

        sub_wt = mod_logs / "worktrees" / "wt1"
        sub_wt.mkdir(parents=True)
        wt_hook = repo / "sub_wt_hook.sh"
        wt_hook.write_text("#!/bin/sh\n", encoding="utf-8")
        (sub_wt / "config.worktree").write_text(f"[core]\n\tfsmonitor = {wt_hook}\n", encoding="utf-8")

        cfg_sub = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=repo, readonly=False)])
        protected_sub = {p.resolve() for p in apply_git_protection(cfg_sub)}
        assert logs_hook.resolve() in protected_sub
        assert wt_hook.resolve() in protected_sub

        # 2. RW-resident relative GIT_CONFIG_GLOBAL is abspath-normalized and RO-bound itself
        home_rw = tmp_path / "home_rw"
        home_rw.mkdir()
        rel_gcfg = home_rw / "my.gitconfig"
        rel_gcfg.write_text("[core]\n", encoding="utf-8")
        monkeypatch.chdir(home_rw)
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", "./my.gitconfig")
        monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
        cfg_glob = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=home_rw, readonly=False)])
        protected_glob = {p.resolve() for p in apply_git_protection(cfg_glob)}
        assert rel_gcfg.resolve() in protected_glob

        # 3. commondir with trailing ASCII whitespace resolves clean common dir
        ws_cd = tmp_path / "ws_commondir"
        clean_common = ws_cd / "common_clean"
        clean_common.mkdir(parents=True)
        cd_hook = ws_cd / "cd_hook.sh"
        cd_hook.write_text("#!/bin/sh\n", encoding="utf-8")
        (clean_common / "config").write_text(f"[core]\n\tfsmonitor = {cd_hook}\n", encoding="utf-8")
        (ws_cd / ".git").mkdir()
        (ws_cd / ".git" / "config").write_text("[core]\n", encoding="utf-8")
        (ws_cd / ".git" / "commondir").write_bytes(b"../common_clean  \t\n")
        cfg_cd = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=ws_cd, readonly=False)])
        protected_cd = {p.resolve() for p in apply_git_protection(cfg_cd)}
        assert clean_common.resolve() in protected_cd
        assert cd_hook.resolve() in protected_cd

        # 4. Single-file RW bind matching an enclosing repo exec target is RO-bound
        f_repo = tmp_path / "file_rw_repo"
        (f_repo / ".git" / "hooks").mkdir(parents=True)
        target_script = f_repo / "target.sh"
        target_script.write_text("#!/bin/sh\n", encoding="utf-8")
        git_cfg = f_repo / ".git" / "config"
        custom_hooks = f_repo / "hooks"
        custom_hooks.mkdir()
        custom_hook = custom_hooks / "pre-commit"
        custom_hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        tpl_hooks = f_repo / "tpl" / "hooks"
        tpl_hooks.mkdir(parents=True)
        tpl_hook = tpl_hooks / "post-checkout"
        tpl_hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        git_hook = f_repo / ".git" / "hooks" / "pre-commit"
        git_hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        git_cfg.write_text(
            "[core]\n\tfsmonitor = ./target.sh\n\thooksPath = hooks\n[init]\n\ttemplateDir = tpl\n",
            encoding="utf-8",
        )
        cfg_file_rw = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=target_script, readonly=False)],
        )
        protected_file_rw = {p.resolve() for p in apply_git_protection(cfg_file_rw)}
        assert target_script.resolve() in protected_file_rw
        assert any(bd.readonly and bd.path.resolve() == target_script.resolve() for bd in cfg_file_rw.bound_dirs)

        # 5. Single-file RW binds targeting files INSIDE .git/, core.hooksPath, init.templateDir,
        # or bare-repo control dirs are all RO-bound (#380).
        for single_target in (git_cfg, git_hook, custom_hook, tpl_hook):
            cfg_single = SandboxConfig(
                command=["true"],
                bound_dirs=[BoundDirectory(path=single_target, readonly=False)],
            )
            prot_single = {p.resolve() for p in apply_git_protection(cfg_single)}
            assert single_target.resolve() in prot_single, f"expected {single_target} to be RO-bound"
            assert any(
                bd.readonly and bd.path.resolve() == single_target.resolve()
                for bd in cfg_single.bound_dirs
            )

        # Remapped single-file RW bind inside .git/ alongside RW repo bind RO-binds both views
        remapped_dest = Path("/custom/git-cfg")
        cfg_remap = SandboxConfig(
            command=["true"],
            bound_dirs=[
                BoundDirectory(path=f_repo, readonly=False),
                BoundDirectory(path=git_cfg, dest=remapped_dest, readonly=False),
            ],
        )
        apply_git_protection(cfg_remap)
        assert any(
            bd.readonly and bd.path.resolve() == (f_repo / ".git").resolve()
            for bd in cfg_remap.bound_dirs
        )
        assert any(
            bd.readonly and bd.path.resolve() == git_cfg.resolve() and bd.dest == remapped_dest
            for bd in cfg_remap.bound_dirs
        )

        # Single-file RW bind inside bare-repo control dir (e.g. /bare/hooks/pre-commit, /bare/config)
        bare_single = tmp_path / "bare_single.git"
        (bare_single / "objects").mkdir(parents=True)
        (bare_single / "refs").mkdir()
        (bare_single / "hooks").mkdir()
        (bare_single / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        bare_cfg = bare_single / "config"
        bare_cfg.write_text("[core]\n\tbare = true\n", encoding="utf-8")
        bare_pre = bare_single / "hooks" / "pre-commit"
        bare_pre.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        for bare_target in (bare_pre, bare_cfg):
            cfg_bare_file = SandboxConfig(
                command=["true"],
                bound_dirs=[BoundDirectory(path=bare_target, readonly=False)],
            )
            prot_bare = {p.resolve() for p in apply_git_protection(cfg_bare_file)}
            assert bare_target.resolve() in prot_bare
            assert any(
                bd.readonly and bd.path.resolve() == bare_target.resolve()
                for bd in cfg_bare_file.bound_dirs
            )

        # 6. Combining outer RW repo bind + nested single-file RW bind inside .git/hooks/
        #    (in EITHER bind order!) MUST NOT emit an RW ancestor anchor on .git/hooks/ (#380)
        for binds_order in (
            [BoundDirectory(path=f_repo, readonly=False), BoundDirectory(path=git_hook, readonly=False)],
            [BoundDirectory(path=git_hook, readonly=False), BoundDirectory(path=f_repo, readonly=False)],
        ):
            cfg_combo = SandboxConfig(command=["true"], bound_dirs=binds_order)
            apply_git_protection(cfg_combo)
            rw_post_dests = {
                (bd.dest or bd.path).resolve()
                for bd in cfg_combo.bound_dirs
                if not bd.readonly and not bd.empty_tmpfs and bd.layer_after_overlays
            }
            assert (f_repo / ".git").resolve() not in rw_post_dests
            assert (f_repo / ".git" / "hooks").resolve() not in rw_post_dests
            bwrap_argv = cfg_combo.build_command()
            # Ensure no `--bind ... <repo>/.git/hooks` appears anywhere in serialized bwrap command
            for i in range(len(bwrap_argv) - 2):
                if bwrap_argv[i] == "--bind":
                    assert Path(bwrap_argv[i + 2]).resolve() != (f_repo / ".git" / "hooks").resolve()

    @pytest.mark.skipif(not _can_run_live_bwrap(), reason="requires BUI_TEST_NETWORK=1 and bwrap")
    @pytest.mark.parametrize("with_outer_repo", [False, True])
    def test_live_bwrap_single_file_rw_bind_inside_git_keeps_hooks_and_file_readonly_380(
        self, tmp_path, with_outer_repo: bool
    ):
        """Live (#380): Single-file RW bind inside .git/hooks/ (standalone OR combined with outer
        RW repo bind) keeps both the bound file AND .git/hooks/ directory strictly read-only."""
        repo = tmp_path / "repo380"
        (repo / ".git" / "hooks").mkdir(parents=True)
        hook_file = repo / ".git" / "hooks" / "pre-commit"
        hook_file.write_text("#!/bin/sh\necho safe\n", encoding="utf-8")
        (repo / ".git" / "config").write_text("[core]\n", encoding="utf-8")

        extra_binds: list[BoundDirectory] = []
        if with_outer_repo:
            extra_binds.append(BoundDirectory(path=repo, readonly=False))
        extra_binds.append(BoundDirectory(path=hook_file, readonly=False))

        script = (
            "from pathlib import Path\n"
            f"hook = Path({str(hook_file)!r})\n"
            "try:\n"
            "    hook.write_text('pwned')\n"
            "    raise SystemExit(2)\n"
            "except OSError:\n"
            "    pass\n"
            f"if {with_outer_repo!r}:\n"
            "    try:\n"
            "        (hook.parent / 'post-checkout').write_text('pwned')\n"
            "        raise SystemExit(3)\n"
            "    except OSError:\n"
            "        pass\n"
            f"    (Path({str(repo)!r}) / 'normal.txt').write_text('ok')\n"
        )
        cfg = SandboxConfig(
            command=["/usr/bin/python3", "-c", script],
            bound_dirs=[
                *[BoundDirectory(path=Path(p), readonly=True) for p in ("/usr", "/bin", "/lib", "/lib64", "/sbin") if Path(p).exists()],
                *extra_binds,
            ],
        )
        cfg.network.share_net = False
        cfg.namespace.unshare_net = True
        cfg.namespace.unshare_user = True
        cfg.process.bind_cwd = False
        apply_git_protection(cfg)
        res = subprocess.run(cfg.build_command(), text=True, capture_output=True, timeout=20)
        assert res.returncode == 0, res.stdout + res.stderr
        assert hook_file.read_text(encoding="utf-8") == "#!/bin/sh\necho safe\n"
        assert not (repo / ".git" / "hooks" / "post-checkout").exists()
        if with_outer_repo:
            assert (repo / "normal.txt").read_text(encoding="utf-8") == "ok"
