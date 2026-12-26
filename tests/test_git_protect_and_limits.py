"""Tests for .git/config & hooks RO protection and systemd cgroup v2 resource limits."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from textual.widgets import Checkbox, Input

from bui.core import launch
from bui.core.command_execution import _extract_resource_limits, execute_sandbox
from bui.core.compartments import create_compartment
from bui.core.default_profiles import build_starter_profiles
from bui.core.git_protect import apply_git_protection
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


class TestGitProtection:
    """Verify .git/config and .git/hooks read-only overlay protection."""

    def test_protects_git_config_hooks_and_submodules_on_rw_mount(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / ".git" / "hooks").mkdir(parents=True)
        (repo / ".git" / "config").write_text("[core]\n")
        sub_hooks = repo / ".git" / "modules" / "sub" / "hooks"
        sub_hooks.mkdir(parents=True)
        (repo / ".git" / "modules" / "sub" / "config").write_text("[core]\n")

        cfg = SandboxConfig(command=["bash"])
        cfg.bound_dirs.append(BoundDirectory(path=repo, readonly=False))

        added = apply_git_protection(cfg)
        assert repo / ".git" / "config" in added
        assert repo / ".git" / "hooks" in added
        assert repo / ".git" / "modules" / "sub" / "config" in added
        assert sub_hooks in added

        # Must appear AFTER the RW mount and be strictly readonly
        rw_idx = next(i for i, bd in enumerate(cfg.bound_dirs) if bd.path == repo and not bd.readonly)
        for p in added:
            ro_idx = next(i for i, bd in enumerate(cfg.bound_dirs) if bd.path == p and bd.readonly)
            assert ro_idx > rw_idx

    def test_protects_git_worktree_pointer_file(self, tmp_path):
        wt = tmp_path / "worktree"
        wt.mkdir()
        (wt / ".git").write_text("gitdir: /some/main/.git/worktrees/wt\n")

        cfg = SandboxConfig(command=["bash"])
        cfg.bound_dirs.append(BoundDirectory(path=wt, readonly=False))

        added = apply_git_protection(cfg)
        assert added == [wt / ".git"]
        assert cfg.bound_dirs[-1].readonly is True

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
        assert untrusted_config._process_group.get("protect_git") is True
        with patch("bui.core.launch.load_profile", return_value=untrusted_config), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec:
            launch.run_compartment_command("dev", ["/bin/bash"], base_dir=comp_root)
        cfg = mock_exec.call_args[0][0]
        assert any(bd.path == repo / ".git" / "config" and bd.readonly for bd in cfg.bound_dirs)
        assert any(bd.path == repo / ".git" / "hooks" and bd.readonly for bd in cfg.bound_dirs)

        # Opting out in profile leaves .git untouched
        opt_out_cfg = SandboxConfig(command=["/bin/bash"])
        opt_out_cfg._process_group.set("protect_git", False)
        with patch("bui.core.launch.load_profile", return_value=opt_out_cfg), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec2:
            launch.run_compartment_command("dev", ["/bin/bash"], base_dir=comp_root)
        cfg2 = mock_exec2.call_args[0][0]
        assert all(bd.path != repo / ".git" / "config" for bd in cfg2.bound_dirs)

    def test_hardened_git_protection_anchors_dir_missing_hooks_worktree_nested_and_overlay_order(self, tmp_path):
        """Regression (#166): anchor .git RW mountpoint, protect missing hooks, config.worktree, nested repos, and post-overlay order."""
        from bui.core.bwrap import BubblewrapSerializer
        from bui.core.model import OverlayConfig

        ws = tmp_path / "workspace"
        # Repo without .git/hooks and with worktreeConfig enabled
        (ws / ".git").mkdir(parents=True)
        (ws / ".git" / "config").write_text("[extensions]\n\tworktreeConfig = true\n")
        wt_dir = ws / ".git" / "worktrees" / "feat"
        wt_dir.mkdir(parents=True)
        (wt_dir / "gitdir").write_text(str(tmp_path / "feat" / ".git") + "\n")

        # Nested repo inside workspace
        nested = ws / "packages" / "subrepo"
        (nested / ".git").mkdir(parents=True)
        (nested / ".git" / "config").write_text("[core]\n")

        # Symlink trap inside .git/hooks of another repo must be skipped safely
        sym_repo = ws / "symrepo"
        (sym_repo / ".git").mkdir(parents=True)
        (sym_repo / ".git" / "config").write_text("[core]\n")
        (sym_repo / ".git" / "hooks").symlink_to(tmp_path)

        cfg = SandboxConfig(command=["bash"])
        cfg.bound_dirs.append(BoundDirectory(path=ws, readonly=False))
        cfg.overlays.append(OverlayConfig(source=str(ws), dest=str(ws), mode="overlay"))

        added = apply_git_protection(cfg)
        assert ws / ".git" / "config" in added
        assert ws / ".git" / "hooks" in added
        assert ws / ".git" / "config.worktree" in added
        assert wt_dir / "gitdir" in added
        assert wt_dir / "config.worktree" in added
        assert nested / ".git" / "config" in added
        assert nested / ".git" / "hooks" in added
        # Symlink hooks must not be bound
        assert sym_repo / ".git" / "hooks" not in added

        args = BubblewrapSerializer(cfg).serialize()

        # Overlay must appear BEFORE the post-overlay .git mountpoint anchor and RO children
        overlay_idx = args.index("--tmp-overlay")
        git_anchor_pairs = [
            i for i in range(len(args) - 2)
            if args[i] == "--bind" and args[i + 1] == str(ws / ".git") and args[i + 2] == str(ws / ".git")
        ]
        assert git_anchor_pairs, "Expected .git RW mountpoint anchor"
        anchor_idx = git_anchor_pairs[0]
        assert anchor_idx > overlay_idx

        # Missing .git/hooks must be protected with empty RO tmpfs AFTER .git anchor
        hooks_tmpfs = [
            i for i in range(len(args) - 3)
            if args[i : i + 4] == ["--tmpfs", str(ws / ".git" / "hooks"), "--remount-ro", str(ws / ".git" / "hooks")]
        ]
        assert hooks_tmpfs and hooks_tmpfs[0] > anchor_idx

        # Missing .git/config.worktree (with worktreeConfig enabled) must be bound to /dev/null RO
        wt_null = [
            i for i in range(len(args) - 2)
            if args[i : i + 3] == ["--ro-bind", "/dev/null", str(ws / ".git" / "config.worktree")]
        ]
        assert wt_null and wt_null[0] > anchor_idx

        # Colored TUI preview must preserve the same post-overlay ordering as serialize()
        colored = BubblewrapSerializer(cfg).serialize_colored()
        assert colored.index("--tmp-overlay") < colored.index(str(ws / ".git"))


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
        cfg._process_group.set("tasks_max", "512")
        cfg._process_group.set("memory_max", "4G")
        cfg._process_group.set("cpu_quota", "150%")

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
            with pytest.raises(SystemExit) as exc:
                execute_sandbox(
                    cfg,
                    None,
                    lambda c, fm: ["bwrap", "--", *c.command],
                    "dev",
                    [],
                    None,
                )
            assert exc.value.code == 0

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

        assert cfg._process_group.get("protect_git") is True
        assert cfg._process_group.get("tasks_max") == "256"
        assert cfg._process_group.get("memory_max") == "8G"
        assert cfg._process_group.get("cpu_quota") == "200%"
