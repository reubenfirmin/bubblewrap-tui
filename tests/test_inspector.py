"""Tests for cgroup v2 process inspection, lifecycle control, and CLI (T7)."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from bui import cli
from bui.core.runtime.registry import _is_pid_alive
from bui.core.runtime import (
    RunningInstance,
    RuntimeControlError,
    build_process_tree,
    format_bytes,
    format_cpu_usec,
    inspect_all_running,
    inspect_instance,
    kill_instance,
    kill_pid_in_instance,
    pause_instance,
    read_process_info,
    register_running_instance,
    render_process_tree,
    resume_instance,
)


def _write_fake_proc(
    proc_root: Path,
    *,
    pid: int,
    ppid: int,
    name: str,
    cmdline: list[str],
    ns_pid: int | None = None,
    state: str = "S",
    rss_kb: int = 1024,
    utime: int = 10,
    stime: int = 5,
) -> None:
    pdir = proc_root / str(pid)
    pdir.mkdir(parents=True, exist_ok=True)
    nspid_line = f"NSpid:\t{pid}\t{ns_pid}\n" if ns_pid is not None else f"NSpid:\t{pid}\n"
    (pdir / "status").write_text(
        f"Name:\t{name}\n"
        f"State:\t{state} (sleeping)\n"
        f"PPid:\t{ppid}\n"
        f"{nspid_line}"
        f"VmRSS:\t{rss_kb} kB\n"
    )
    (pdir / "cmdline").write_bytes(b"\x00".join(c.encode() for c in cmdline) + b"\x00")
    # /proc/<pid>/stat: pid (comm) state ppid pgrp session tty_nr tpgid flags minflt cminflt majflt cmajflt utime stime
    (pdir / "stat").write_text(
        f"{pid} ({name}) {state} {ppid} 1 1 0 -1 0 0 0 0 0 {utime} {stime} 0 0 20 0 1 0 0 0 0\n"
    )


class TestProcessInspectionAndTree:
    """Test /proc parsing, cgroup v2 stats, and tree building."""

    def test_read_process_info_extracts_nspid_rss_and_cpu(self, tmp_path):
        proc_root = tmp_path / "proc"
        _write_fake_proc(
            proc_root,
            pid=20001,
            ppid=20000,
            name="claude",
            cmdline=["/home/sandbox/.local/bin/claude", "--dangerously-skip-permissions"],
            ns_pid=1,
            state="R",
            rss_kb=4096,
            utime=120,
            stime=30,
        )

        info = read_process_info(20001, proc_root=proc_root)
        assert info is not None
        assert info.pid == 20001
        assert info.ppid == 20000
        assert info.ns_pid == 1
        assert info.state == "R"
        assert info.rss_bytes == 4096 * 1024
        assert info.cpu_ticks == 150
        assert "claude" in info.cmdline

    def test_inspect_instance_reads_cgroup_v2_stats_and_tree(self, tmp_path):
        proc_root = tmp_path / "proc"
        _write_fake_proc(proc_root, pid=100, ppid=1, name="bwrap", cmdline=["bwrap", "--", "bash"], ns_pid=None, rss_kb=512)
        _write_fake_proc(proc_root, pid=101, ppid=100, name="bash", cmdline=["/bin/bash"], ns_pid=1, rss_kb=2048)
        _write_fake_proc(proc_root, pid=102, ppid=101, name="python3", cmdline=["python3", "agent.py"], ns_pid=7, rss_kb=8192)

        cg_dir = tmp_path / "bui-ai-abcd.scope"
        cg_dir.mkdir()
        (cg_dir / "cgroup.procs").write_text("100\n101\n102\n")
        (cg_dir / "memory.current").write_text(str(64 * 1024 * 1024))
        (cg_dir / "cpu.stat").write_text("usage_usec 2500000\nuser_usec 2000000\nsystem_usec 500000\n")
        (cg_dir / "cgroup.freeze").write_text("0\n")

        inst = RunningInstance(
            instance_id="abcd",
            compartment="ai",
            command=["/bin/bash"],
            root_pid=100,
            systemd_unit="bui-ai-abcd.scope",
            cgroup_path=str(cg_dir),
            network_mode="filter",
        )

        snap = inspect_instance(inst, proc_root=proc_root, cgroup_root=tmp_path)
        assert snap.status == "running"
        assert len(snap.processes) == 3
        assert snap.memory_bytes == 64 * 1024 * 1024
        assert snap.cpu_usage_usec == 2_500_000

        # Tree hierarchy: 100 -> 101 -> 102
        assert len(snap.process_tree) == 1
        root = snap.process_tree[0]
        assert root.pid == 100
        assert [c.pid for c in root.children] == [101]
        assert [c.pid for c in root.children[0].children] == [102]
        assert root.children[0].ns_pid == 1
        assert root.children[0].children[0].ns_pid == 7

        rendered = "\n".join(render_process_tree(snap.process_tree))
        assert "(ns:1)" in rendered
        assert "(ns:7)" in rendered
        assert "python3 agent.py" in rendered

    def test_format_helpers(self):
        assert format_bytes(500) == "500 B"
        assert format_bytes(2048) == "2.0 KiB"
        assert format_bytes(10 * 1024 * 1024) == "10.0 MiB"
        assert format_cpu_usec(None) == "-"
        assert format_cpu_usec(1_500_000) == "1.50s"
        assert format_cpu_usec(125_000_000) == "2m05.0s"


class TestLifecycleControls:
    """Test pause/resume via cgroup.freeze and real process-tree pause/resume/kill."""

    def test_pause_and_resume_via_cgroup_freeze(self, tmp_path):
        proc_root = tmp_path / "proc"
        _write_fake_proc(proc_root, pid=500, ppid=1, name="app", cmdline=["app"], ns_pid=1)

        cg_dir = tmp_path / "bui-work-1234.scope"
        cg_dir.mkdir()
        (cg_dir / "cgroup.procs").write_text("500\n")
        freeze_file = cg_dir / "cgroup.freeze"
        freeze_file.write_text("0\n")

        inst = RunningInstance(
            instance_id="1234",
            compartment="work",
            command=["app"],
            root_pid=500,
            cgroup_path=str(cg_dir),
        )

        assert pause_instance(inst, proc_root=proc_root, cgroup_root=tmp_path) == "cgroup.freeze"
        assert freeze_file.read_text().strip() == "1"
        assert inspect_instance(inst, proc_root=proc_root, cgroup_root=tmp_path).status == "paused"

        assert resume_instance(inst, proc_root=proc_root, cgroup_root=tmp_path) == "cgroup.freeze"
        assert freeze_file.read_text().strip() == "0"
        assert inspect_instance(inst, proc_root=proc_root, cgroup_root=tmp_path).status == "running"

    def test_real_process_tree_pause_resume_and_kill(self, tmp_path):
        """Spawn a real parent + child process tree, pause, resume, then kill all."""
        rdir = tmp_path / "running"
        child_pid_file = tmp_path / "child.pid"

        # Spawn shell that spawns a background sleep child and records child PID
        proc = subprocess.Popen(
            [
                "/bin/sh",
                "-c",
                f"sleep 30 & echo $! > {child_pid_file}; wait",
            ],
            start_new_session=True,
        )
        try:
            deadline = time.monotonic() + 3.0
            while not child_pid_file.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert child_pid_file.exists()
            child_pid = int(child_pid_file.read_text().strip())

            inst = RunningInstance(
                instance_id="liveproc",
                compartment="test-tree",
                command=["/bin/sh"],
                root_pid=proc.pid,
            )
            register_running_instance(inst, running_dir=rdir)

            # Inspect real /proc tree: both parent and child should be discovered
            snap = inspect_instance(inst)
            discovered = {p.pid for p in snap.processes}
            assert proc.pid in discovered
            assert child_pid in discovered

            # Pause (SIGSTOP fallback) and resume (SIGCONT fallback)
            assert pause_instance(inst) == "sigstop"
            assert resume_instance(inst) == "sigcont"

            # Kill entire tree
            kill_instance(inst, running_dir=rdir, timeout=2.0)
            proc.wait(timeout=3.0)

            # Verify child is also dead (terminated or zombie waiting for PID 1 reap)
            deadline = time.monotonic() + 2.0
            while _is_pid_alive(child_pid) and time.monotonic() < deadline:
                time.sleep(0.05)
            assert not _is_pid_alive(child_pid)
            assert not (rdir / "liveproc.json").exists()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_kill_pid_in_instance_rejects_foreign_pid(self, tmp_path):
        cg_dir = tmp_path / "bui-x-1.scope"
        cg_dir.mkdir()
        (cg_dir / "cgroup.procs").write_text("12345\n")
        inst = RunningInstance(
            instance_id="1",
            compartment="x",
            command=["app"],
            root_pid=12345,
            cgroup_path=str(cg_dir),
        )
        with pytest.raises(RuntimeControlError, match="does not belong"):
            kill_pid_in_instance(inst, target_pid=99999)


class TestRuntimeCLI:
    """Test `bui ps`, `bui top`, `bui pause`, `bui resume`, `bui kill`, `bui shell`."""

    def test_ps_top_pause_resume_and_kill_cli(self, tmp_path, capsys):
        rdir = tmp_path / "running"
        proc_root = tmp_path / "proc"
        _write_fake_proc(proc_root, pid=700, ppid=1, name="pi", cmdline=["pi", "--chat"], ns_pid=1, rss_kb=4096)

        cg_dir = tmp_path / "bui-pi-abcd.scope"
        cg_dir.mkdir()
        (cg_dir / "cgroup.procs").write_text("700\n")
        (cg_dir / "memory.current").write_text(str(8 * 1024 * 1024))
        (cg_dir / "cpu.stat").write_text("usage_usec 500000\n")
        (cg_dir / "cgroup.freeze").write_text("0\n")

        inst = RunningInstance(
            instance_id="abcd",
            compartment="pi",
            command=["pi", "--chat"],
            root_pid=700,
            cgroup_path=str(cg_dir),
            network_mode="filter",
        )
        register_running_instance(inst, running_dir=rdir)

        # bui ps --tree
        cli.handle_ps_command(["--tree"], running_dir=rdir, proc_root=proc_root, cgroup_root=tmp_path)
        ps_out = capsys.readouterr().out
        assert "abcd" in ps_out
        assert "pi" in ps_out
        assert "8.0 MiB" in ps_out
        assert "(ns:1)" in ps_out

        # bui ps --json
        cli.handle_ps_command(["--json"], running_dir=rdir, proc_root=proc_root, cgroup_root=tmp_path)
        data = json.loads(capsys.readouterr().out)
        assert len(data) == 1
        assert data[0]["instance"]["compartment"] == "pi"
        assert data[0]["process_count"] == 1

        # bui top --once
        cli.handle_top_command(["--once"], running_dir=rdir, proc_root=proc_root, cgroup_root=tmp_path)
        assert "pi --chat" in capsys.readouterr().out

        # bui pause / resume
        cli.handle_lifecycle_command("pause", ["pi"], running_dir=rdir, proc_root=proc_root, cgroup_root=tmp_path)
        assert "Paused pi" in capsys.readouterr().out
        assert (cg_dir / "cgroup.freeze").read_text().strip() == "1"

        cli.handle_lifecycle_command("resume", ["pi"], running_dir=rdir, proc_root=proc_root, cgroup_root=tmp_path)
        assert "Resumed pi" in capsys.readouterr().out
        assert (cg_dir / "cgroup.freeze").read_text().strip() == "0"

        # bui kill
        with patch("bui.core.runtime.lifecycle.os.kill"):
            cli.handle_lifecycle_command("kill", ["pi"], running_dir=rdir, proc_root=proc_root, cgroup_root=tmp_path)
        assert "Killed pi" in capsys.readouterr().out
        assert not (rdir / "abcd.json").exists()

    def test_shell_cli_uses_user_shell_and_accepts_custom_cmd(self, tmp_path, monkeypatch):
        fake_shell = tmp_path / "bash"
        fake_shell.write_text("#!/bin/sh\n")
        fake_shell.chmod(0o755)
        monkeypatch.setenv("SHELL", str(fake_shell))

        with patch("bui.cli.run_compartment_command") as mock_run:
            cli.handle_shell_command(["work", "--bind-cwd"], [], base_dir=tmp_path)
            mock_run.assert_called_once()
            assert mock_run.call_args.kwargs["compartment_name"] == "work"
            assert mock_run.call_args.kwargs["command"] == [str(fake_shell)]
            assert mock_run.call_args.kwargs["bind_cwd"] is True
            assert any(e.startswith("PS1=") and "[bui:work]" in e for e in mock_run.call_args.kwargs["bind_env"])

        with patch("bui.cli.run_compartment_command") as mock_run:
            cli.handle_shell_command(["work"], ["/bin/zsh", "-l"], base_dir=tmp_path)
            assert mock_run.call_args.kwargs["command"] == ["/bin/zsh", "-l"]
            assert mock_run.call_args.kwargs["bind_env"] == []

    def test_double_dash_preserves_ps_and_kill_as_commands(self):
        with patch.object(sys, "argv", ["bui", "--", "ps", "aux"]):
            parsed = cli.parse_args()
            assert parsed.command == ["ps", "aux"]
        with patch.object(sys, "argv", ["bui", "--", "kill", "-0", "1"]):
            parsed = cli.parse_args()
            assert parsed.command == ["kill", "-0", "1"]

    def test_collect_descendant_pids_uses_task_children_without_full_proc_scan(self, tmp_path):
        from bui.core.runtime.inspector import _collect_descendant_pids

        proc_root = tmp_path / "proc"
        # Seed PID 100 -> child 101 via task/100/children
        (proc_root / "100" / "task" / "100").mkdir(parents=True)
        (proc_root / "100" / "task" / "100" / "children").write_text("101\n")
        (proc_root / "101" / "task" / "101").mkdir(parents=True)
        (proc_root / "101" / "task" / "101" / "children").write_text("")
        # Unrelated host PID 999 with an unreadable status directory (would blow up or slow down full scan)
        (proc_root / "999").mkdir(parents=True)
        (proc_root / "999" / "status").mkdir()

        orig_iterdir = Path.iterdir
        iterated_paths: list[Path] = []

        def _spy_iterdir(self_path: Path):
            iterated_paths.append(self_path)
            return orig_iterdir(self_path)

        with patch.object(Path, "iterdir", _spy_iterdir):
            pids = _collect_descendant_pids([100], proc_root=proc_root)
            assert pids == [100, 101]
            # Verify proc_root itself was NEVER iterated when task/*/children existed
            assert proc_root not in iterated_paths

    def test_lazy_cgroup_resolution_and_proc_cpu_fallback(self, tmp_path):
        import os
        from bui.core.runtime.registry import list_running_instances

        proc_root = tmp_path / "proc"
        cgroup_root = tmp_path / "cgroup"
        running_dir = tmp_path / "running"
        running_dir.mkdir()
        live_pid = os.getpid()

        # Case 1: cgroup_path was None at spawn time (pty.fork -> systemd-run race)
        unit = "bui-tuneconsole-abcd.scope"
        cg_rel = f"user.slice/user-1000.slice/user@1000.service/app.slice/{unit}"
        cg_dir = cgroup_root / cg_rel
        cg_dir.mkdir(parents=True)
        (cg_dir / "cgroup.procs").write_text(f"{live_pid}\n")
        (cg_dir / "memory.current").write_text(str(64 * 1024 * 1024))
        (cg_dir / "cpu.stat").write_text("usage_usec 3750000\n")
        (cg_dir / "cgroup.freeze").write_text("0\n")

        _write_fake_proc(proc_root, pid=live_pid, ppid=1, name="fish", cmdline=["/usr/bin/fish"])
        (proc_root / str(live_pid) / "cgroup").write_text(f"0::/{cg_rel}\n")

        register_running_instance(
            RunningInstance(
                instance_id="abcd",
                compartment="tuneconsole",
                command=["/usr/bin/fish"],
                root_pid=live_pid,
                systemd_unit=unit,
                cgroup_path=None,  # missed at spawn
            ),
            running_dir=running_dir,
        )

        snaps = inspect_all_running(
            prune_stale=False,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=cgroup_root,
        )
        assert len(snaps) == 1
        assert snaps[0].cpu_usage_usec == 3_750_000
        assert snaps[0].memory_bytes == 64 * 1024 * 1024
        # Persisted back to the running record for future polls
        reloaded = [
            i for i in list_running_instances(prune_stale=False, running_dir=running_dir, cgroup_root=cgroup_root)
            if i.instance_id == "abcd"
        ]
        assert reloaded and reloaded[0].cgroup_path == str(cg_dir)

        # Case 2: No cgroup at all -> falls back to summing /proc/<pid>/stat cpu_ticks
        _write_fake_proc(proc_root, pid=4200, ppid=1, name="python", cmdline=["python"])
        inst_no_cg = RunningInstance(
            instance_id="efgh",
            compartment="nocg",
            command=["python"],
            root_pid=4200,
            cgroup_path=None,
        )
        snap_fallback = inspect_instance(inst_no_cg, proc_root=proc_root, cgroup_root=cgroup_root)
        assert snap_fallback.cpu_usage_usec is not None
        assert snap_fallback.cpu_usage_usec > 0

    def test_cpu_rate_tracker_computes_live_percentage_and_handles_fast_repoll(self):
        from bui.core.runtime import CpuRateTracker, format_cpu_percent

        tracker = CpuRateTracker(min_interval=0.2)
        # First sample has no prior delta yet
        assert tracker.update("inst1", 1_000_000, now=10.0) is None
        # 2.0s elapsed, 1.5s CPU used -> 75.0%
        pct = tracker.update("inst1", 2_500_000, now=12.0)
        assert pct == pytest.approx(75.0)
        assert format_cpu_percent(pct) == "75.0%"
        # Sub-threshold rapid repoll keeps previous reading instead of flickering to None
        assert tracker.update("inst1", 2_510_000, now=12.05) == pytest.approx(75.0)
        # Multi-core burst: 2.0s elapsed, 4.0s CPU used -> 200.0%
        pct2 = tracker.update("inst1", 6_500_000, now=14.0)
        assert pct2 == pytest.approx(200.0)
        assert format_cpu_percent(None, pending="…") == "…"
