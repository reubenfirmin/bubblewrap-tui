"""Tests for transient systemd user scopes, bwrap --info-fd fallback, and runtime registry (T6)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from bui.core.command_execution import execute_sandbox
from bui.core.model import SandboxConfig
from bui.core.runtime import (
    RunningInstance,
    find_scope_cgroup_path,
    get_running_instances_for,
    has_systemd_user_session,
    is_instance_alive,
    list_running_instances,
    make_scope_unit_name,
    parse_bwrap_info,
    prepare_info_fd,
    read_info_fd,
    register_running_instance,
    unregister_running_instance,
    update_running_instance,
    wrap_with_systemd_scope,
)


class TestSystemdScopeHelpers:
    """Test transient scope unit naming, command wrapping, and cgroup discovery."""

    def test_make_scope_unit_name(self):
        assert make_scope_unit_name("antigravity", "a1b2c3d4") == "bui-antigravity-a1b2c3d4.scope"
        assert make_scope_unit_name(None, "deadbeef") == "bui-adhoc-deadbeef.scope"
        assert make_scope_unit_name("my/bad name!", "1234") == "bui-my-bad-name-1234.scope"

    def test_wrap_with_systemd_scope(self):
        wrapped = wrap_with_systemd_scope(
            ["bwrap", "--ro-bind", "/usr", "/usr", "--", "bash"],
            "bui-work-12345678.scope",
            systemd_run_bin="/usr/bin/systemd-run",
        )
        assert wrapped[:6] == [
            "/usr/bin/systemd-run",
            "--user",
            "--scope",
            "--quiet",
            "--collect",
            "--unit=bui-work-12345678.scope",
        ]
        sep = wrapped.index("--")
        assert wrapped[sep + 1 :] == ["bwrap", "--ro-bind", "/usr", "/usr", "--", "bash"]

    def test_has_systemd_user_session_respects_disable_env(self, monkeypatch):
        monkeypatch.setenv("BUI_DISABLE_SYSTEMD", "1")
        assert has_systemd_user_session() is False

    def test_has_systemd_user_session_checks_private_socket_and_systemctl(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.delenv("BUI_DISABLE_SYSTEMD", raising=False)
        runtime_dir = tmp_path / "run"
        runtime_dir.mkdir(mode=0o700)
        (runtime_dir / "systemd").mkdir()
        (runtime_dir / "systemd" / "private").write_text("")
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime_dir))

        with patch("bui.core.runtime.scope.find_systemd_run", return_value="/usr/bin/systemd-run"), \
             patch("bui.core.runtime.scope.shutil.which", return_value="/usr/bin/systemctl"), \
             patch("bui.core.runtime.scope.subprocess.run", return_value=subprocess.CompletedProcess([], 0)):
            assert has_systemd_user_session() is True

        with patch("bui.core.runtime.scope.find_systemd_run", return_value="/usr/bin/systemd-run"), \
             patch("bui.core.runtime.scope.shutil.which", return_value="/usr/bin/systemctl"), \
             patch("bui.core.runtime.scope.subprocess.run", return_value=subprocess.CompletedProcess([], 1)):
            assert has_systemd_user_session() is False

    def test_find_scope_cgroup_path_from_proc_cgroup(self, tmp_path):
        cgroup_root = tmp_path / "cgroup"
        unit_rel = "user.slice/user-1000.slice/user@1000.service/app.slice/bui-work-abcd.scope"
        unit_dir = cgroup_root / unit_rel
        unit_dir.mkdir(parents=True)

        proc_root = tmp_path / "proc"
        (proc_root / "9999").mkdir(parents=True)
        (proc_root / "9999" / "cgroup").write_text(f"0::/{unit_rel}\n")

        found = find_scope_cgroup_path(
            "bui-work-abcd.scope",
            pid=9999,
            cgroup_root=cgroup_root,
            proc_root=proc_root,
        )
        assert found == unit_dir


class TestBwrapInfoFdFallback:
    """Test --info-fd injection and JSON parsing."""

    def test_prepare_and_read_info_fd(self):
        cmd, r_fd, w_fd = prepare_info_fd(["bwrap", "--unshare-pid", "--", "true"])
        assert cmd[0] == "bwrap"
        assert cmd[1] == "--info-fd"
        assert cmd[2] == str(w_fd)
        assert r_fd is not None and w_fd is not None

        payload = json.dumps({
            "child-pid": 4321,
            "mnt-namespace": 4026532200,
            "pid-namespace": 4026532201,
            "net-namespace": 4026532202,
        }).encode()
        os.write(w_fd, payload)
        os.close(w_fd)

        parsed = read_info_fd(r_fd, timeout=1.0)
        assert parsed["child-pid"] == 4321
        assert parsed["mnt-namespace"] == 4026532200

        # r_fd should be closed
        with pytest.raises(OSError):
            os.fstat(r_fd)

    def test_prepare_info_fd_skips_non_bwrap(self):
        cmd, r_fd, w_fd = prepare_info_fd(["pasta", "--config-net", "--", "sh"])
        assert cmd == ["pasta", "--config-net", "--", "sh"]
        assert r_fd is None and w_fd is None

    def test_parse_bwrap_info_handles_invalid_json(self):
        assert parse_bwrap_info(b"") == {}
        assert parse_bwrap_info(b"not-json") == {}


class TestRuntimeRegistry:
    """Test runtime JSON persistence, liveness checks, and stale pruning."""

    def test_register_update_unregister_and_permissions(self, tmp_path):
        rdir = tmp_path / "running"
        inst = RunningInstance(
            instance_id="abcd1234",
            compartment="antigravity",
            command=["/opt/antigravity/app"],
            root_pid=os.getpid(),
            systemd_unit="bui-antigravity-abcd1234.scope",
            network_mode="filter",
            bound_dirs=[{"path": "/home/u/proj", "readonly": False}],
        )

        record_path = register_running_instance(inst, running_dir=rdir)
        assert record_path.exists()
        assert stat.S_IMODE(rdir.stat().st_mode) == 0o700
        assert stat.S_IMODE(record_path.stat().st_mode) == 0o600

        inst.child_pid = os.getpid()
        inst.namespaces = {"mnt": 111, "pid": 222}
        update_running_instance(inst, running_dir=rdir)

        reloaded = RunningInstance.from_dict(json.loads(record_path.read_text()))
        assert reloaded.compartment == "antigravity"
        assert reloaded.child_pid == os.getpid()
        assert reloaded.namespaces == {"mnt": 111, "pid": 222}

        unregister_running_instance("abcd1234", running_dir=rdir)
        assert not record_path.exists()

    def test_liveness_prefers_cgroup_procs(self, tmp_path):
        cg_dir = tmp_path / "bui-work-1111.scope"
        cg_dir.mkdir()
        procs = cg_dir / "cgroup.procs"
        procs.write_text("12345\n12346\n")

        inst = RunningInstance(
            instance_id="1111",
            compartment="work",
            command=["bash"],
            root_pid=99999999,  # non-existent PID, but cgroup still has live procs
            cgroup_path=str(cg_dir),
        )
        assert is_instance_alive(inst, cgroup_root=tmp_path) is True

        procs.write_text("")
        assert is_instance_alive(inst, cgroup_root=tmp_path) is False

        procs.unlink()
        cg_dir.rmdir()
        assert is_instance_alive(inst, cgroup_root=tmp_path) is False

    def test_list_prunes_stale_and_corrupt_entries(self, tmp_path):
        rdir = tmp_path / "running"
        live_inst = RunningInstance(
            instance_id="live0001",
            compartment="pi",
            command=["pi"],
            root_pid=os.getpid(),
        )
        dead_inst = RunningInstance(
            instance_id="dead0002",
            compartment="old",
            command=["bash"],
            root_pid=99999999,
        )
        register_running_instance(live_inst, running_dir=rdir)
        register_running_instance(dead_inst, running_dir=rdir)
        corrupt_file = rdir / "corrupt.json"
        corrupt_file.write_text("{broken")

        live = list_running_instances(prune_stale=True, running_dir=rdir)
        assert [i.instance_id for i in live] == ["live0001"]
        assert not (rdir / "dead0002.json").exists()
        # Malformed/corrupt records must NEVER be silently deleted (#191)
        assert corrupt_file.exists()

        # Lookup by compartment name or instance_id
        assert len(get_running_instances_for("pi", running_dir=rdir)) == 1
        assert len(get_running_instances_for("live0001", running_dir=rdir)) == 1
        assert get_running_instances_for("nonexistent", running_dir=rdir) == []

    def test_registry_validation_pid_starttime_and_private_fallback(self, tmp_path, monkeypatch):
        """Regression (#164): reject bad units/IDs, detect PID reuse via starttime, avoid /tmp fallback."""
        from bui.core.detection import RuntimeDirError
        from bui.core.runtime.lifecycle import RuntimeControlError, kill_instance
        from bui.core.runtime.registry import get_running_dir, read_pid_starttime

        # Reject invalid instance_id, non-bui systemd unit, and path traversal in sockets
        with pytest.raises(ValueError, match="instance_id"):
            RunningInstance(instance_id="../evil", compartment="a", command=["sh"], root_pid=1)
        with pytest.raises(ValueError, match="systemd scope unit"):
            RunningInstance(
                instance_id="ok1",
                compartment="a",
                command=["sh"],
                root_pid=1,
                systemd_unit="dbus.service",
            )
        with pytest.raises(ValueError, match="Path traversal"):
            RunningInstance(
                instance_id="ok2",
                compartment="a",
                command=["sh"],
                root_pid=1,
                net_control_socket="/tmp/../../etc/passwd",
            )

        # PID starttime mismatch detects PID reuse
        real_start = read_pid_starttime(os.getpid())
        assert real_start is not None
        live = RunningInstance(
            instance_id="st1",
            compartment="a",
            command=["sh"],
            root_pid=os.getpid(),
            root_pid_starttime=real_start,
        )
        assert is_instance_alive(live) is True
        reused = RunningInstance(
            instance_id="st2",
            compartment="a",
            command=["sh"],
            root_pid=os.getpid(),
            root_pid_starttime=real_start + 99999,
        )
        assert is_instance_alive(reused) is False

        # Fallback running dir uses XDG_STATE_HOME/bui/runtime/running, NOT /tmp/bui-running-<uid>
        state_home = tmp_path / "state"
        monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
        with patch("bui.core.runtime.registry.get_runtime_dir", side_effect=RuntimeDirError("missing")):
            fb = get_running_dir()
        assert fb == state_home / "bui" / "runtime" / "running"
        assert stat.S_IMODE(fb.stat().st_mode) == 0o700

        # kill_instance refuses mutated invalid systemd_unit
        bad_inst = RunningInstance(instance_id="k1", compartment="a", command=["sh"], root_pid=99999999)
        bad_inst.systemd_unit = "ssh-agent.service"
        with pytest.raises(RuntimeControlError, match="invalid systemd unit"):
            kill_instance(bad_inst, running_dir=tmp_path / "r")


class TestExecuteSandboxRuntimeIntegration:
    """Verify execute_sandbox wires both systemd-scope and --info-fd fallback paths."""

    def test_systemd_scope_path_registers_and_cleans_up_on_foreground_exit(
        self, minimal_config, tmp_path
    ):
        rdir = tmp_path / "running"
        cg_dir = tmp_path / "fake.scope"
        cg_dir.mkdir()
        (cg_dir / "cgroup.procs").write_text(f"{os.getpid()}\n")

        captured_cmds: list[list[str]] = []
        seen_during_run: list[list[RunningInstance]] = []

        def fake_run_without_pty(cmd, seccomp_fd=None, extra_pass_fds=(), on_spawn=None):
            captured_cmds.append(cmd)
            if on_spawn:
                on_spawn(os.getpid())
            seen_during_run.append(list_running_instances(running_dir=rdir, cgroup_root=tmp_path))
            return 0

        with patch("bui.core.runtime.has_systemd_user_session", return_value=True), \
             patch("bui.core.runtime.scope.find_systemd_run", return_value="/usr/bin/systemd-run"), \
             patch("bui.core.runtime.find_scope_cgroup_path", return_value=cg_dir), \
             patch("bui.core.runtime.registry.get_running_dir", return_value=rdir), \
             patch("bui.core.command_execution._run_without_pty", side_effect=fake_run_without_pty), \
             patch("bui.core.commandoutput.print_execution_header"):
            with pytest.raises(SystemExit) as exc:
                execute_sandbox(
                    minimal_config,
                    None,
                    lambda cfg, files: cfg.build_command(files),
                    "work",
                    [],
                    use_pty=False,
                )

        assert exc.value.code == 0
        # Command was wrapped in systemd-run --user --scope
        assert captured_cmds[0][0] == "/usr/bin/systemd-run"
        assert "--scope" in captured_cmds[0]
        assert any(a.startswith("--unit=bui-work-") and a.endswith(".scope") for a in captured_cmds[0])

        # Record existed while running with cgroup_path populated
        assert len(seen_during_run[0]) == 1
        assert seen_during_run[0][0].compartment == "work"
        assert seen_during_run[0][0].cgroup_path == str(cg_dir)

        # Record cleaned up automatically after foreground exit
        assert list(rdir.glob("*.json")) == []

    def test_detached_launch_keeps_runtime_record(self, minimal_config, tmp_path):
        rdir = tmp_path / "running"
        cg_dir = tmp_path / "det.scope"
        cg_dir.mkdir()
        (cg_dir / "cgroup.procs").write_text(f"{os.getpid()}\n")

        def fake_detached(cmd, seccomp_fd=None, extra_pass_fds=(), on_spawn=None, **kwargs):
            handoff = kwargs.get("on_cleanup_handoff")
            if handoff is not None:
                handoff()
            if on_spawn:
                on_spawn(os.getpid())
            return 0

        with patch("bui.core.runtime.has_systemd_user_session", return_value=True), \
             patch("bui.core.runtime.scope.find_systemd_run", return_value="/usr/bin/systemd-run"), \
             patch("bui.core.runtime.find_scope_cgroup_path", return_value=cg_dir), \
             patch("bui.core.runtime.registry.get_running_dir", return_value=rdir), \
             patch("bui.core.command_execution._run_detached", side_effect=fake_detached):
            with pytest.raises(SystemExit) as exc:
                execute_sandbox(
                    minimal_config,
                    None,
                    lambda cfg, files: cfg.build_command(files),
                    "chrome",
                    [],
                    detach=True,
                )

        assert exc.value.code == 0
        live = list_running_instances(running_dir=rdir, cgroup_root=tmp_path)
        assert len(live) == 1
        assert live[0].compartment == "chrome"
        assert live[0].detached is True

    def test_fallback_without_systemd_uses_bwrap_info_fd(self, minimal_config, tmp_path):
        rdir = tmp_path / "running"
        seen_after_info: list[list[RunningInstance]] = []

        def fake_run_without_pty(cmd, seccomp_fd=None, extra_pass_fds=(), on_spawn=None):
            assert cmd[0] == "bwrap"
            assert cmd[1] == "--info-fd"
            info_w_fd = int(cmd[2])
            # Simulate bwrap writing JSON to --info-fd and closing it
            os.write(
                info_w_fd,
                json.dumps({"child-pid": os.getpid(), "pid-namespace": 987654}).encode(),
            )
            for fd in extra_pass_fds:
                os.close(fd)
            if on_spawn:
                on_spawn(os.getpid())
            seen_after_info.append(list_running_instances(running_dir=rdir))
            return 0

        with patch("bui.core.runtime.has_systemd_user_session", return_value=False), \
             patch("bui.core.runtime.registry.get_running_dir", return_value=rdir), \
             patch("bui.core.command_execution._run_without_pty", side_effect=fake_run_without_pty), \
             patch("bui.core.commandoutput.print_execution_header"):
            with pytest.raises(SystemExit) as exc:
                execute_sandbox(
                    minimal_config,
                    None,
                    lambda cfg, files: cfg.build_command(files),
                    "pi",
                    [],
                    use_pty=False,
                )

        assert exc.value.code == 0
        assert len(seen_after_info[0]) == 1
        rec = seen_after_info[0][0]
        assert rec.systemd_unit is None
        assert rec.child_pid == os.getpid()
        assert rec.namespaces == {"pid": 987654}
        assert list(rdir.glob("*.json")) == []

    def test_delegated_payload_cgroup_freeze_keeps_parent_unfrozen(self, tmp_path):
        """Regression (#192, #191): pause freezes payload child cgroup; get_instance_pids reads both."""
        from bui.core.runtime.inspector import get_instance_pids, inspect_instance
        from bui.core.runtime.lifecycle import RuntimeControlError, pause_instance, resume_instance

        cg = tmp_path / "bui-dev-1.scope"
        payload = cg / "payload"
        payload.mkdir(parents=True)
        (cg / "cgroup.freeze").write_text("0\n")
        (cg / "cgroup.events").write_text("populated 1\nfrozen 0\n")
        (cg / "cgroup.procs").write_text("101\n")
        (payload / "cgroup.freeze").write_text("0\n")
        (payload / "cgroup.events").write_text("populated 1\nfrozen 0\n")
        (payload / "cgroup.procs").write_text("202\n")

        inst = RunningInstance(
            instance_id="dev1",
            compartment="dev",
            command=["bash"],
            root_pid=101,
            cgroup_path=str(cg),
        )
        assert get_instance_pids(inst, cgroup_root=tmp_path) == [101, 202]
        # Before kernel confirms frozen 1 in cgroup.events, pause_instance fails closed
        with pytest.raises(RuntimeControlError, match="Timed out waiting for cgroup.freeze"):
            pause_instance(inst, cgroup_root=tmp_path, timeout=0.05)
        # Parent scope stays unfrozen (control_server.py stays responsive); payload requested freeze
        assert (cg / "cgroup.freeze").read_text().strip() == "0"
        assert (payload / "cgroup.freeze").read_text().strip() == "1"

        # Before kernel confirms frozen 1 in cgroup.events, status is not yet paused
        snap_pending = inspect_instance(inst, proc_root=tmp_path, cgroup_root=tmp_path)
        assert snap_pending.status != "paused"

        (payload / "cgroup.events").write_text("populated 1\nfrozen 1\n")
        assert pause_instance(inst, cgroup_root=tmp_path, timeout=0.05) == "cgroup.freeze"
        snap_frozen = inspect_instance(inst, proc_root=tmp_path, cgroup_root=tmp_path)
        assert snap_frozen.status == "paused"

        (payload / "cgroup.events").write_text("populated 1\nfrozen 0\n")
        assert resume_instance(inst, cgroup_root=tmp_path, timeout=0.05) == "cgroup.freeze"
        assert (payload / "cgroup.freeze").read_text().strip() == "0"

    def test_kill_instance_checks_starttime_and_keeps_registry_on_survivors(self, tmp_path):
        """Regression (#191): kill_instance never signals reused PID and keeps record if survivors remain."""
        from bui.core.runtime.lifecycle import RuntimeControlError, kill_instance

        rdir = tmp_path / "running"
        rdir.mkdir()
        inst = RunningInstance(instance_id="surv1", compartment="dev", command=["sh"], root_pid=99999)
        register_running_instance(inst, running_dir=rdir)

        killed: list[tuple[int, int]] = []

        # 1. Starttime mismatch -> treated as already exited (no SIGTERM/SIGKILL sent to reused PID)
        with patch("bui.core.runtime.lifecycle.get_instance_pids", return_value=[99999]), \
             patch("bui.core.runtime.lifecycle.read_pid_starttime", side_effect=[111, 222, 222, 222]), \
             patch("bui.core.runtime.lifecycle.os.kill", side_effect=lambda p, s: killed.append((p, s))):
            kill_instance(inst, running_dir=rdir, timeout=0.05)
        assert killed == []

        # 2. Persistent survivor -> raises RuntimeControlError and retains registry file
        register_running_instance(inst, running_dir=rdir)
        with patch("bui.core.runtime.lifecycle.get_instance_pids", return_value=[99999]), \
             patch("bui.core.runtime.lifecycle.read_pid_starttime", return_value=111), \
             patch("bui.core.runtime.lifecycle._is_pid_alive", return_value=True), \
             patch("bui.core.runtime.lifecycle.os.kill"):
            with pytest.raises(RuntimeControlError, match="PIDs still alive"):
                kill_instance(inst, running_dir=rdir, timeout=0.05)
        assert (rdir / "surv1.json").exists()

    def test_sigstop_pause_persists_and_resumes_with_thawed_parent_cgroup(self, tmp_path):
        """Regression (#192): pause via SIGSTOP with thawed parent cgroup resumes child out of state T."""
        import signal
        import subprocess
        import sys
        import time

        from bui.core.runtime.inspector import inspect_instance, read_process_info
        from bui.core.runtime.lifecycle import pause_instance, resume_instance

        rdir = tmp_path / "running"
        rdir.mkdir()
        cg = tmp_path / "bui-sigstop.scope"
        cg.mkdir()
        # Unfrozen parent cgroup with no populated payload child
        (cg / "cgroup.freeze").write_text("0\n")
        (cg / "cgroup.events").write_text("populated 1\nfrozen 0\n")

        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            (cg / "cgroup.procs").write_text(f"{child.pid}\n")
            inst = RunningInstance(
                instance_id="sigstop1",
                compartment="dev",
                command=["python3"],
                root_pid=child.pid,
                cgroup_path=str(cg),
                network_mode="filter",
                net_control_socket=str(tmp_path / "net.sock"),
            )
            register_running_instance(inst, running_dir=rdir)

            method = pause_instance(inst, running_dir=rdir, cgroup_root=tmp_path)
            assert method == "sigstop"
            assert (cg / "cgroup.freeze").read_text().strip() == "0"
            assert inst.paused_mode == "sigstop"
            assert inst.paused_pids and inst.paused_pids[0]["pid"] == child.pid

            # Simulate fresh CLI invocation reloading from disk
            reloaded = list_running_instances(prune_stale=False, running_dir=rdir, cgroup_root=tmp_path)[0]
            assert reloaded.paused_mode == "sigstop"
            snap_paused = inspect_instance(reloaded, cgroup_root=tmp_path)
            assert snap_paused.status == "paused"
            assert read_process_info(child.pid).state in ("T", "t")

            # Resume MUST send SIGCONT even though parent cgroup.freeze is already 0
            res_method = resume_instance(reloaded, running_dir=rdir, cgroup_root=tmp_path, timeout=1.0)
            assert res_method == "sigcont"
            assert reloaded.paused_mode is None
            assert reloaded.paused_pids == []
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                info = read_process_info(child.pid)
                if info is not None and info.state not in ("T", "t"):
                    break
                time.sleep(0.02)
            assert read_process_info(child.pid).state not in ("T", "t")
            assert inspect_instance(reloaded, cgroup_root=tmp_path).status == "running"
        finally:
            if child.poll() is None:
                try:
                    os.kill(child.pid, signal.SIGCONT)
                except OSError:
                    pass
                child.terminate()
                child.wait(timeout=3.0)

    def test_sigcont_permission_error_retains_unresolved_targets_and_fails(self, tmp_path):
        """Regression (#192): SIGCONT PermissionError keeps paused_mode/paused_pids and raises."""
        import signal
        import subprocess
        import sys

        from bui.core.runtime.inspector import read_process_info
        from bui.core.runtime.lifecycle import RuntimeControlError, pause_instance, resume_instance

        rdir = tmp_path / "running"
        rdir.mkdir()
        cg = tmp_path / "bui-sigstop-err.scope"
        cg.mkdir()
        (cg / "cgroup.freeze").write_text("0\n")
        (cg / "cgroup.events").write_text("populated 1\nfrozen 0\n")

        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            (cg / "cgroup.procs").write_text(f"{child.pid}\n")
            inst = RunningInstance(
                instance_id="sigstoperr1",
                compartment="dev",
                command=["python3"],
                root_pid=child.pid,
                cgroup_path=str(cg),
                network_mode="filter",
                net_control_socket=str(tmp_path / "net.sock"),
            )
            register_running_instance(inst, running_dir=rdir)
            assert pause_instance(inst, running_dir=rdir, cgroup_root=tmp_path) == "sigstop"

            reloaded = list_running_instances(prune_stale=False, running_dir=rdir, cgroup_root=tmp_path)[0]
            orig_kill = os.kill

            def _deny_child_sigcont(pid: int, sig: int) -> None:
                if pid == child.pid and sig == signal.SIGCONT:
                    raise PermissionError("simulated EPERM")
                orig_kill(pid, sig)

            with (
                patch("bui.core.runtime.lifecycle.os.kill", side_effect=_deny_child_sigcont),
                pytest.raises(RuntimeControlError, match="Failed to resume all stopped processes"),
            ):
                resume_instance(reloaded, running_dir=rdir, cgroup_root=tmp_path, timeout=0.5)

            assert reloaded.paused_mode == "sigstop"
            assert [p["pid"] for p in reloaded.paused_pids] == [child.pid]
            persisted = list_running_instances(prune_stale=False, running_dir=rdir, cgroup_root=tmp_path)[0]
            assert persisted.paused_mode == "sigstop"
            assert [p["pid"] for p in persisted.paused_pids] == [child.pid]
            assert read_process_info(child.pid).state in ("T", "t")
        finally:
            if child.poll() is None:
                try:
                    os.kill(child.pid, signal.SIGCONT)
                except OSError:
                    pass
                child.terminate()
                child.wait(timeout=3.0)

    def test_strict_lookup_rejects_invalid_xdg_runtime_dir_mode(self, tmp_path, monkeypatch):
        """Regression (#191): 0700 -> 0750 -> 0700 transition must raise RegistryStateError in strict mode."""
        from bui.core.compartments.storage import (
            create_compartment,
            destroy_compartment,
            reset_compartment,
        )
        from bui.core.runtime.registry import RegistryStateError

        rt_dir = tmp_path / "rt"
        rt_dir.mkdir(mode=0o700)
        state_dir = tmp_path / "state"
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))
        monkeypatch.setenv("XDG_STATE_HOME", str(state_dir))

        comp_root = tmp_path / "compartments"
        create_compartment("guarded", base_dir=comp_root)
        inst = RunningInstance(
            instance_id="rtmode1",
            compartment="guarded",
            command=["sleep", "10"],
            root_pid=os.getpid(),
        )
        register_running_instance(inst)
        assert [i.instance_id for i in list_running_instances(prune_stale=False, strict=True)] == ["rtmode1"]

        os.chmod(rt_dir, 0o750)
        try:
            from bui.core.compartments.model import CompartmentError

            with pytest.raises(RegistryStateError, match="XDG_RUNTIME_DIR"):
                list_running_instances(prune_stale=False, strict=True)
            with pytest.raises(CompartmentError, match="Cannot verify running instances"):
                reset_compartment("guarded", base_dir=comp_root)
            with pytest.raises(CompartmentError, match="Cannot verify running instances"):
                destroy_compartment("guarded", base_dir=comp_root)
        finally:
            os.chmod(rt_dir, 0o700)

        assert [i.instance_id for i in list_running_instances(prune_stale=False, strict=True)] == ["rtmode1"]

        # Non-existent XDG_RUNTIME_DIR still falls back cleanly to XDG_STATE_HOME under strict=True
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "does-not-exist"))
        assert list_running_instances(prune_stale=False, strict=True) == []
