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
import io
import shutil
import signal
import socket
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from bui.cli.runtime import follow_log_stream, handle_logs_command
from bui.core.compartments import Compartment, create_compartment
from bui.core.model.network_filter import AuditConfig, NetworkFilter, NetworkMode
from bui.core.net import pasta_exec
from bui.core.net.pasta_exec import execute_with_audit, execute_with_pasta
from bui.core.net.control import NetControlClient
from bui.core.net.dns_forward import read_dns_forwarding
from bui.core.net.filtering import (
    build_pasta_bootstrap_cmd,
    create_launch_plan,
    validate_filtering_requirements,
)
from bui.core.net.pasta_args import generate_pasta_args
from bui.core.process_runner import _read_log_snippet, _run_detached, _run_without_pty
from bui.core.runtime.detach_holder import _BoundedLogRelay, clear_safe_log, open_safe_log_fd
from bui.core.runtime.inspector import (
    InstanceSnapshot,
    ProcessInfo,
    classify_inner_sandbox_pids,
    inspect_instance,
    is_dns_proxy_proc,
    is_infra_proc,
    read_process_info,
)
from bui.core.runtime.lifecycle import (
    RuntimeControlError,
    kill_instance,
    kill_pid_in_instance,
    pause_instance,
    resume_instance,
    signal_verified_pid,
)
from bui.core.runtime.ports import inspect_instance_ports
from bui.core.runtime.registry import RunningInstance, read_pid_starttime
from helpers.procfs import encode_v4 as _encode_v4, proc_net_line as _proc_net_line
from bui.core.process_runner import _read_log_snippet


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
            root_pid_starttime=read_pid_starttime(os.getpid()),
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
            rc = execute_sandbox(
                minimal_config,
                None,
                lambda cfg, files: cfg.build_command(files),
                "work",
                [],
                use_pty=False,
            )

        assert rc == 0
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
            rc = execute_sandbox(
                minimal_config,
                None,
                lambda cfg, files: cfg.build_command(files),
                "chrome",
                [],
                detach=True,
            )

        assert rc == 0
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
            rc = execute_sandbox(
                minimal_config,
                None,
                lambda cfg, files: cfg.build_command(files),
                "pi",
                [],
                use_pty=False,
            )

        assert rc == 0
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
        from bui.core.compartments.lifecycle import destroy_compartment
        from bui.core.compartments.storage import (
            create_compartment,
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
            root_pid_starttime=read_pid_starttime(os.getpid()),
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

    def test_transient_helper_cleanup_manifest_shared_and_preserves_pcap(self, tmp_path):
        """Regression (#274, #344): process_runner and detach_holder share one 11-entry cleanup manifest (including launch.json) and preserve PCAPs."""
        from bui.core import process_runner
        from bui.core.runtime import detach_holder, launch_log

        assert process_runner._TRANSIENT_HELPER_FILENAMES is detach_holder.TRANSIENT_HELPER_FILENAMES
        assert launch_log.TRANSIENT_HELPER_FILENAMES is detach_holder.TRANSIENT_HELPER_FILENAMES
        assert "launch.json" in detach_holder.TRANSIENT_HELPER_FILENAMES
        assert len(detach_holder.TRANSIENT_HELPER_FILENAMES) == 11

        # Both host cleanup and detach_holder cleanup remove all 10 helpers while keeping audit.pcap
        for idx, cleaner in enumerate((process_runner._cleanup_transient_launch_path, detach_holder._cleanup_path)):
            audit_dir = tmp_path / f"bui-audit-manifest-{idx}"
            audit_dir.mkdir()
            for fname in detach_holder.TRANSIENT_HELPER_FILENAMES:
                (audit_dir / fname).write_text("helper", encoding="utf-8")
            pcap = audit_dir / "audit.pcap"
            pcap.write_bytes(b"pcap-bytes")

            cleaner(str(audit_dir))
            assert pcap.exists() and pcap.read_bytes() == b"pcap-bytes"
            for fname in detach_holder.TRANSIENT_HELPER_FILENAMES:
                assert not (audit_dir / fname).exists()

            # Once retained PCAP is removed, re-running cleanup removes the now-empty bui-audit-* dir
            pcap.unlink()
            cleaner(str(audit_dir))
            assert not audit_dir.exists()

    def test_launch_log_public_api_and_detach_holder_isolated_mode(self, tmp_path):
        """Regression (#274): launch_log works cleanly and detach_holder.py stays python3 -I isolated."""
        import subprocess
        import sys
        from bui.core.runtime import detach_holder, launch_log

        log_path = tmp_path / "launch.log"
        opened = launch_log.open_bounded_log(
            log_path,
            header="launch test",
            details=["detail-1"],
            max_log_bytes=4096,
        )
        assert opened is not None
        fd, offset = opened
        os.close(fd)
        launch_log.append_log_line(log_path, "after-header", max_log_bytes=4096)
        assert "after-header" in launch_log.read_log_snippet(log_path, offset)
        assert launch_log.clear_safe_log(log_path) is True
        assert log_path.read_bytes() == b""

        # Standalone python3 -I execution of detach_holder.py imports zero bui.* modules
        iso = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                f"import runpy, sys; runpy.run_path({str(Path(detach_holder.__file__).resolve())!r}, run_name='test_iso'); "
                "assert not any(m == 'bui' or m.startswith('bui.') for m in sys.modules)",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert iso.returncode == 0, iso.stderr

    def test_host_modules_have_zero_imports_from_detach_holder(self):
        """Regression (#274): host modules depend on launch_log, never on standalone detach_holder."""
        import ast
        from bui.core import command_execution, process_runner
        from bui.core.runtime import detach_launcher, launch_log

        for mod in (launch_log, detach_launcher, command_execution, process_runner):
            src = Path(mod.__file__).read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(mod.__file__))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        assert "detach_holder" not in alias.name, (
                            f"{mod.__name__} must not import {alias.name}"
                        )
                elif isinstance(node, ast.ImportFrom):
                    target = node.module or ""
                    imported = [a.name for a in node.names]
                    assert "detach_holder" not in target and "detach_holder" not in imported, (
                        f"{mod.__name__} must not import from detach_holder ({target}: {imported})"
                    )


# ---------------------------------------------------------------------------
# Detached cleanup, dir_fd logs, pasta PID-ns classification, and PID reuse (#232, #233, #246, #259)
# ---------------------------------------------------------------------------


class TestDetachedWrapperCleanup:
    """Verify Filter and Audit detached failures clean up helpers & secrets while preserving PCAPs (#232)."""

    @pytest.mark.parametrize("failure_mode", ["popen_oserror", "on_spawn_error", "holder_none"])
    def test_detached_filter_cleans_wrapper_and_scoped_secret(self, tmp_path, monkeypatch, failure_mode):
        marker = "BUI_SYNTH_MARKER_FILTER_9876"
        scoped_secret = tmp_path / "bui-scoped-secrets-123-abcdef.env"
        scoped_secret.write_text(f"{marker}=1\n", encoding="utf-8")
        unrelated = tmp_path / "keep-me.txt"
        unrelated.write_text("safe", encoding="utf-8")

        created_dirs: list[Path] = []
        orig_mkdtemp = tempfile.mkdtemp

        def _track_mkdtemp(prefix="", suffix="", dir=None):
            d = orig_mkdtemp(prefix=prefix, suffix=suffix, dir=str(tmp_path) if prefix == "bui-net-" else dir)
            if prefix == "bui-net-":
                created_dirs.append(Path(d))
            return d

        observed_modes: list[int] = []

        def _capture_mode(cmd, *args, **kwargs):
            for part in cmd:
                if str(part).endswith("launch.json") and Path(part).exists():
                    observed_modes.append(stat.S_IMODE(Path(part).stat().st_mode))
                    assert list(Path(part).parent.glob("*.sh")) == []
            if failure_mode == "popen_oserror":
                raise OSError("simulated spawn failure")
            mock_proc = MagicMock(pid=999999)
            mock_proc.poll.return_value = 0
            mock_proc.wait.return_value = 0
            return mock_proc

        def _on_spawn(_pid: int) -> None:
            if failure_mode == "on_spawn_error":
                raise RuntimeError("simulated registration failure")

        cfg = SandboxConfig(command=["/usr/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "filter"
        cfg.network.ip_mode = "blacklist"
        cfg.network.ip_cidrs = ["10.0.0.0/8"]
        cfg.network.bind_resolv_conf = False
        cfg.environment.custom_env_vars = {"SYNTH": marker}

        monkeypatch.setattr(tempfile, "mkdtemp", _track_mkdtemp)
        with (
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch("bui.core.net.utils.discover_host_and_lan_cidrs_with_status", return_value=([], [])),
            patch("bui.core.net.pasta_exec.pasta_supports_scoped_auto", return_value=True),
            patch("bui.core.net.pasta_exec._check_port_availability", return_value=set()),
            patch("bui.core.process_runner.subprocess.Popen", side_effect=_capture_mode),
            patch("bui.core.runtime.detach_launcher.spawn_detach_holder", return_value=None if failure_mode == "holder_none" else MagicMock()),
        ):
            if failure_mode == "on_spawn_error":
                with pytest.raises(RuntimeError, match="simulated registration failure"):
                    execute_with_pasta(
                        cfg,
                        None,
                        lambda c, fm: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/usr/bin/true"],
                        "flt",
                        detach=True,
                        quiet=True,
                        cleanup_paths=(str(scoped_secret),),
                        on_spawn=_on_spawn,
                    )
            else:
                execute_with_pasta(
                    cfg,
                    None,
                    lambda c, fm: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/usr/bin/true"],
                    "flt",
                    detach=True,
                    quiet=True,
                    cleanup_paths=(str(scoped_secret),),
                    on_spawn=_on_spawn,
                )

        assert observed_modes == [0o600]
        assert created_dirs and all(not d.exists() for d in created_dirs)
        assert not scoped_secret.exists()
        assert unrelated.read_text(encoding="utf-8") == "safe"

    @pytest.mark.parametrize("external_pcap", [False, True])
    @pytest.mark.parametrize("failure_mode", ["popen_oserror", "on_spawn_error", "holder_none"])
    def test_detached_audit_cleans_helpers_and_preserves_pcap(
        self, tmp_path, monkeypatch, external_pcap, failure_mode
    ):
        marker = "BUI_SYNTH_MARKER_AUDIT_5432"
        scoped_secret = tmp_path / "bui-scoped-secrets-456-fedcba.env"
        scoped_secret.write_text(f"{marker}=1\n", encoding="utf-8")
        unrelated = tmp_path / "unrelated.txt"
        unrelated.write_text("intact", encoding="utf-8")
        ext_pcap = tmp_path / "capture.pcap"
        if external_pcap:
            ext_pcap.write_bytes(b"pcap-header")

        created_dirs: list[Path] = []
        orig_mkdtemp = tempfile.mkdtemp

        def _track_mkdtemp(prefix="", suffix="", dir=None):
            d = orig_mkdtemp(prefix=prefix, suffix=suffix, dir=str(tmp_path) if prefix == "bui-audit-" else dir)
            if prefix == "bui-audit-":
                created_dirs.append(Path(d))
            return d

        observed_modes: list[int] = []

        def _capture_mode(cmd, *args, **kwargs):
            for part in cmd:
                if str(part).endswith("launch.json") and Path(part).exists():
                    observed_modes.append(stat.S_IMODE(Path(part).stat().st_mode))
                    assert list(Path(part).parent.glob("*.sh")) == []
            if not external_pcap and created_dirs:
                (created_dirs[0] / "audit.pcap").write_bytes(b"pcap-in-tmp")
            if failure_mode == "popen_oserror":
                raise OSError("simulated audit spawn failure")
            mock_proc = MagicMock(pid=999998)
            mock_proc.poll.return_value = 0
            mock_proc.wait.return_value = 0
            return mock_proc

        def _on_spawn(_pid: int) -> None:
            if failure_mode == "on_spawn_error":
                raise RuntimeError("simulated audit reg failure")

        cfg = SandboxConfig(command=["/usr/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "audit"
        cfg.network.ip_mode = "off"
        cfg.network.bind_resolv_conf = False
        cfg.environment.custom_env_vars = {"SYNTH": marker}
        nf = cfg.network_filter
        if external_pcap:
            nf.audit.pcap_path = ext_pcap

        monkeypatch.setattr(tempfile, "mkdtemp", _track_mkdtemp)
        from unittest.mock import PropertyMock
        with (
            patch.object(SandboxConfig, "network_filter", new_callable=PropertyMock, return_value=nf),
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch("bui.core.net.utils.discover_host_and_lan_cidrs_with_status", return_value=([], [])),
            patch("bui.core.process_runner.subprocess.Popen", side_effect=_capture_mode),
            patch("bui.core.runtime.detach_launcher.spawn_detach_holder", return_value=None if failure_mode == "holder_none" else MagicMock()),
        ):
            if failure_mode == "on_spawn_error":
                with pytest.raises(RuntimeError, match="simulated audit reg failure"):
                    execute_with_audit(
                        cfg,
                        None,
                        lambda c, fm: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/usr/bin/true"],
                        "aud",
                        detach=True,
                        quiet=True,
                        cleanup_paths=(str(scoped_secret),),
                        on_spawn=_on_spawn,
                    )
            else:
                execute_with_audit(
                    cfg,
                    None,
                    lambda c, fm: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/usr/bin/true"],
                    "aud",
                    detach=True,
                    quiet=True,
                    cleanup_paths=(str(scoped_secret),),
                    on_spawn=_on_spawn,
                )

        assert observed_modes == [0o600]
        assert not scoped_secret.exists()
        assert unrelated.read_text(encoding="utf-8") == "intact"
        if external_pcap:
            assert ext_pcap.read_bytes() == b"pcap-header"
            assert created_dirs and not created_dirs[0].exists()
        else:
            assert created_dirs and created_dirs[0].exists()
            assert (created_dirs[0] / "audit.pcap").read_bytes() == b"pcap-in-tmp"
            assert not (created_dirs[0] / "launch.json").exists()
            assert not (created_dirs[0] / "audit-wrapper.sh").exists()
            assert not (created_dirs[0] / "dns_config.json").exists()


class TestSafeLogOperations:
    """Verify descriptor-based dir_fd + O_NOFOLLOW + S_ISREG checks in bui logs (#233)."""

    def test_logs_read_clear_and_follow_across_rotation(self, tmp_path, capsys):
        comp = create_compartment("logcomp", policy="untrusted", base_dir=tmp_path)
        log_path = comp.get_log_path(tmp_path)
        relay = _BoundedLogRelay(log_path, max_bytes=120)
        try:
            relay.write(b"line1\nline2\nline3\n")
            handle_logs_command(["logcomp", "-n", "2"], base_dir=tmp_path)
            assert capsys.readouterr().out == "line2\nline3\n"

            handle_logs_command(["logcomp", "-n", "0"], base_dir=tmp_path)
            assert capsys.readouterr().out == "line1\nline2\nline3\n"

            # Clear coordinates with the writer lock and preserves private 0600 mode.
            handle_logs_command(["logcomp", "--clear"], base_dir=tmp_path)
            assert log_path.read_bytes() == b""
            assert stat.S_IMODE(log_path.stat().st_mode) == 0o600

            # Follow streams new lines across atomic rotation.
            out = io.StringIO()
            t = threading.Thread(
                target=follow_log_stream,
                args=(log_path, out),
                kwargs={"poll_interval": 0.02, "max_idle_polls": 20},
                daemon=True,
            )
            t.start()
            import time
            time.sleep(0.05)
            relay.write(b"A" * 80 + b"\n")
            relay.write(b"B" * 80 + b"\n")
            t.join(timeout=2.0)
            captured = out.getvalue()
            assert "BBBBBBBB" in captured
        finally:
            relay.close()

    def test_logs_refuses_symlinks_and_fifos_without_touching_target(self, tmp_path):
        comp = create_compartment("symcomp", policy="untrusted", base_dir=tmp_path)
        log_path = comp.get_log_path(tmp_path)
        log_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

        secret_target = tmp_path / "host-secret.txt"
        secret_target.write_text("do-not-read-or-truncate", encoding="utf-8")

        # Symlink target refused on read, clear, and follow
        log_path.symlink_to(secret_target)
        for args in (
            ["symcomp", "--clear"],
            ["symcomp", "-n", "10"],
            ["symcomp", "-n", "0"],
            ["symcomp", "-f"],
        ):
            with pytest.raises(SystemExit) as exc:
                handle_logs_command(args, base_dir=tmp_path)
            assert exc.value.code == 1
        assert secret_target.read_text(encoding="utf-8") == "do-not-read-or-truncate"

        # FIFO refused without blocking on clear, read, or follow
        log_path.unlink()
        os.mkfifo(log_path, 0o600)
        for args in (
            ["symcomp", "--clear"],
            ["symcomp", "-n", "10"],
            ["symcomp", "-f"],
        ):
            with pytest.raises(SystemExit) as exc:
                handle_logs_command(args, base_dir=tmp_path)
            assert exc.value.code == 1

        # Mid-follow symlink swap refuses cleanly without leaking target contents
        log_path.unlink()
        log_path.write_text("ok\n", encoding="utf-8")
        out = io.StringIO()
        errors: list[BaseException] = []

        def _run_follow() -> None:
            try:
                follow_log_stream(log_path, out, poll_interval=0.02, max_idle_polls=40)
            except BaseException as exc:
                errors.append(exc)

        t = threading.Thread(target=_run_follow, daemon=True)
        t.start()
        import time
        time.sleep(0.05)
        log_path.unlink()
        log_path.symlink_to(secret_target)
        t.join(timeout=2.0)
        assert errors and isinstance(errors[0], OSError)
        assert "do-not-read-or-truncate" not in out.getvalue()
        assert secret_target.read_text(encoding="utf-8") == "do-not-read-or-truncate"


class TestPastaPidnsClassificationAndPause:
    """#246: Distinguish pasta-layer infra (depth 2) from inner bwrap payload (depth >= 3 / inner userns)."""

    def test_depth2_pasta_infra_excluded_from_sigstop_and_port53_hidden(self, tmp_path):
        proc_root = tmp_path / "proc"
        (proc_root / "self" / "ns").mkdir(parents=True)
        os.symlink("net:[1000]", proc_root / "self" / "ns" / "net")
        os.symlink("user:[1000]", proc_root / "self" / "ns" / "user")

        def _mk_proc(
            pid: int,
            ppid: int,
            name: str,
            cmdline: str,
            nspids: list[int],
            *,
            netns: str,
            userns: str,
            sock_inode: int | None = None,
            tcp_text: str | None = None,
        ) -> None:
            pdir = proc_root / str(pid)
            (pdir / "ns").mkdir(parents=True)
            os.symlink(netns, pdir / "ns" / "net")
            os.symlink(userns, pdir / "ns" / "user")
            (pdir / "status").write_text(
                f"Name:\t{name}\nState:\tS (sleeping)\nPPid:\t{ppid}\n"
                f"NSpid:\t{' '.join(str(x) for x in nspids)}\nVmRSS:\t1024 kB\n"
            )
            (pdir / "cmdline").write_bytes(cmdline.replace(" ", "\x00").encode() + b"\x00")
            # /proc/<pid>/stat with starttime=5000 at field 22 (index 19 after ') ')
            stat_fields = ["S"] + ["0"] * 18 + ["5000"] + ["0"] * 5
            (pdir / "stat").write_text(f"{pid} ({name}) " + " ".join(stat_fields) + "\n")
            (pdir / "fd").mkdir()
            if sock_inode is not None:
                os.symlink(f"socket:[{sock_inode}]", pdir / "fd" / "3")
            if tcp_text is not None:
                (pdir / "net").mkdir()
                header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                (pdir / "net" / "tcp").write_text(header + tcp_text)
                (pdir / "net" / "tcp6").write_text(header)
                (pdir / "net" / "udp").write_text(header)
                (pdir / "net" / "udp6").write_text(header)

        tcp_lines = (
            _proc_net_line(0, _encode_v4("127.0.0.1", 53), _encode_v4("0.0.0.0", 0), "0A", 8053)
            + _proc_net_line(1, _encode_v4("127.0.0.1", 8080), _encode_v4("0.0.0.0", 0), "0A", 8080)
            + _proc_net_line(2, _encode_v4("127.0.0.1", 9999), _encode_v4("0.0.0.0", 0), "0A", 8999)
        )
        # Depth 1: host pasta
        _mk_proc(100, 1, "pasta", "pasta --config-net", [100], netns="net:[1000]", userns="user:[1000]")
        # Depth 2 (pasta pidns + pasta userns): bwrap, control_server.py, dns_proxy_script.py
        _mk_proc(101, 100, "bwrap", "bwrap --unshare-user", [101, 1], netns="net:[2000]", userns="user:[2000]")
        _mk_proc(102, 101, "python3", "python3 /path/control_server.py --socket /tmp/c.sock", [102, 2], netns="net:[2000]", userns="user:[2000]")
        _mk_proc(103, 101, "python3", "python3 /path/dns_proxy_script.py --config /tmp/bui-net-1/dns_config.json", [103, 3], netns="net:[2000]", userns="user:[2000]", sock_inode=8053, tcp_text=tcp_lines)
        # Depth 3 (inner bwrap pidns + inner userns): real app + spoofer claiming control_server.py
        _mk_proc(200, 101, "python3", "python3 -m http.server 8080", [200, 10, 1], netns="net:[2000]", userns="user:[3000]", sock_inode=8080, tcp_text=tcp_lines)
        _mk_proc(201, 200, "python3", "python3 /tmp/bui-net-fake/dns_proxy_script.py --config /tmp/x", [201, 11, 2], netns="net:[2000]", userns="user:[3000]", sock_inode=8999, tcp_text=tcp_lines)

        infos = [read_process_info(p, proc_root=proc_root) for p in (100, 101, 102, 103, 200, 201)]
        assert all(i is not None for i in infos)
        procs = [i for i in infos if i is not None]
        assert procs[0].pidns_depth == 1
        assert procs[2].pidns_depth == 2
        assert procs[4].pidns_depth == 3

        inner = classify_inner_sandbox_pids(procs, proc_root=proc_root, host_netns="net:[1000]")
        assert inner == {200, 201}
        assert is_dns_proxy_proc(procs[3], inner_pids=inner) is True
        assert is_dns_proxy_proc(procs[5], inner_pids=inner) is False  # spoofer rejected
        assert is_infra_proc(procs[2], proc_root=proc_root, host_netns="net:[1000]", inner_pids=inner) is True

        # Port inspection hides internal DNS proxy :53 while listing app :8080 & spoofer :9999
        inst = RunningInstance(
            instance_id="p246",
            compartment="dev",
            command=["sh"],
            root_pid=100,
            network_mode="filter",
            net_control_socket="/tmp/fake-ctrl.sock",
        )
        snap = InstanceSnapshot(instance=inst, status="running", processes=procs, process_tree=procs, memory_bytes=0)
        ports = inspect_instance_ports(snap, proc_root=proc_root)
        assert sorted(p.port for p in ports) == [8080, 9999]

        # SIGSTOP fallback pause_instance() must signal ONLY inner payload {200, 201}, NEVER control_server/dns_proxy
        sent_signals: list[tuple[int, int]] = []

        def _fake_sigstop(p: int, s: int) -> None:
            sent_signals.append((p, s))
            if s == signal.SIGSTOP:
                stat_f = proc_root / str(p) / "stat"
                if stat_f.exists():
                    stat_f.write_text(stat_f.read_text().replace(") S ", ") T ", 1))
                status_f = proc_root / str(p) / "status"
                if status_f.exists():
                    status_f.write_text(status_f.read_text().replace("State:\tS (sleeping)", "State:\tT (stopped)", 1))

        with (
            patch("bui.core.runtime.lifecycle.get_instance_pids", return_value=[100, 101, 102, 103, 200, 201]),
            patch("bui.core.runtime.lifecycle.os.kill", side_effect=_fake_sigstop),
        ):
            method = pause_instance(
                inst,
                proc_root=proc_root,
                cgroup_root=tmp_path / "no-cgroup",
                timeout=0.3,
            )
        assert method == "sigstop"
        assert {p for p, s in sent_signals if s == signal.SIGSTOP} == {200, 201}
        assert 102 not in {p for p, _ in sent_signals}
        assert 103 not in {p for p, _ in sent_signals}

    def test_depth2_without_unshare_pid_distinguished_by_nested_userns(self):
        pasta = ProcessInfo(pid=100, ppid=1, name="pasta", state="S", cmdline="pasta", pidns_depth=1, userns="user:[1000]")
        bwrap = ProcessInfo(pid=101, ppid=100, name="bwrap", state="S", cmdline="bwrap", pidns_depth=2, in_inner_pidns=True, userns="user:[2000]")
        ctrl = ProcessInfo(pid=102, ppid=101, name="python3", state="S", cmdline="python3 control_server.py", pidns_depth=2, in_inner_pidns=True, userns="user:[2000]")
        app = ProcessInfo(pid=200, ppid=101, name="python3", state="S", cmdline="python3 control_server.py", pidns_depth=2, in_inner_pidns=True, userns="user:[3000]")
        inner = classify_inner_sandbox_pids([pasta, bwrap, ctrl, app])
        assert inner == {200}

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1"
        or not shutil.which("pasta")
        or not shutil.which("bwrap"),
        reason="Set BUI_TEST_NETWORK=1 with pasta and bwrap to run live #246 verification",
    )
    def test_live_pasta_pause_keeps_control_server_alive_and_hides_port53(self, untrusted_config, tmp_path):
        host_resolv = tmp_path / "host-resolv.conf"
        host_resolv.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
        dns = read_dns_forwarding(host_resolv)

        untrusted_config.overlays = []
        untrusted_config.network.ip_mode = "blacklist"
        untrusted_config.network.ip_cidrs = ["10.0.0.0/8"]
        untrusted_config.network.hostname_mode = "whitelist"
        untrusted_config.network.hostname_hosts = ["example.com"]
        untrusted_config.command = [
            "python3",
            "-c",
            "import socket, time; s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); "
            "s.bind(('127.0.0.1', 18442)); s.listen(4); print('LISTENING', flush=True); time.sleep(30)",
        ]

        nf = untrusted_config.network_filter
        iptables, ip6tables, multicall = validate_filtering_requirements(nf)
        work_dir = tmp_path / "work"
        work_dir.mkdir(mode=0o700)
        ctrl_sock = tmp_path / "live-ctrl.sock"
        plan_path = create_launch_plan(
            nf,
            untrusted_config.build_command(),
            iptables,
            ip6tables,
            multicall,
            work_dir,
            dns_forwarding=dns,
            control_socket_path=ctrl_sock,
        )
        cmd = generate_pasta_args(nf, dns_forwarding=dns) + ["--", *build_pasta_bootstrap_cmd(plan_path)]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            # Wait for inner listener & control_server socket
            deadline = time.monotonic() + 15.0
            while not ctrl_sock.exists() and time.monotonic() < deadline:
                assert proc.poll() is None, proc.stderr.read() if proc.stderr else ""
                time.sleep(0.05)
            assert ctrl_sock.exists(), "control_server.py socket never appeared"
            assert proc.stdout is not None
            ready_line = proc.stdout.readline()
            assert "LISTENING" in ready_line, f"sandbox did not start listener: {ready_line!r}"

            inst = RunningInstance(
                instance_id="live-246",
                compartment="dev",
                command=["python3"],
                root_pid=proc.pid,
                root_pid_starttime=read_pid_starttime(proc.pid),
                network_mode="filter",
                net_control_socket=str(ctrl_sock),
            )
            snap = inspect_instance(inst, cgroup_root=tmp_path / "no-cg")
            ports = inspect_instance_ports(snap)
            port_nums = {p.port for p in ports}
            assert 18442 in port_nums
            assert 53 not in port_nums, f"Internal DNS proxy port 53 leaked in ports: {ports}"

            # Pause via SIGSTOP fallback (no delegated cgroup) and verify control_server stays responsive!
            method = pause_instance(inst, cgroup_root=tmp_path / "no-cg", timeout=1.0)
            assert method == "sigstop"
            client = NetControlClient(ctrl_sock, timeout=2.0)
            cut_resp = client.cut_network()
            assert cut_resp.get("cut") is True

            res_method = resume_instance(inst, cgroup_root=tmp_path / "no-cg", timeout=1.0)
            assert res_method == "sigcont"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3.0)


class TestPidReuseVerification:
    """#259: Recycled or unverified PIDs are never signaled."""

    def test_signal_verified_pid_refuses_mismatched_or_missing_starttime(self, tmp_path):
        proc_root = tmp_path / "proc"
        (proc_root / "777").mkdir(parents=True)
        stat_fields = ["S"] + ["0"] * 18 + ["9999"] + ["0"] * 5
        (proc_root / "777" / "stat").write_text("777 (victim) " + " ".join(stat_fields) + "\n")

        killed: list[tuple[int, int]] = []
        with patch("bui.core.runtime.lifecycle.os.kill", side_effect=lambda p, s: killed.append((p, s))):
            assert signal_verified_pid(777, None, signal.SIGKILL, proc_root=proc_root) is False
            assert signal_verified_pid(777, 1234, signal.SIGKILL, proc_root=proc_root) is False
            assert killed == []
            assert signal_verified_pid(777, 9999, signal.SIGTERM, proc_root=proc_root) is True
            assert killed == [(777, signal.SIGTERM)]

    def test_kill_pid_in_instance_refuses_identity_change_before_signal(self, tmp_path):
        proc_root = tmp_path / "proc"
        (proc_root / "888").mkdir(parents=True)
        stat_fields = ["S"] + ["0"] * 18 + ["4242"] + ["0"] * 5
        (proc_root / "888" / "stat").write_text("888 (app) " + " ".join(stat_fields) + "\n")
        inst = RunningInstance(instance_id="i259", compartment="dev", command=["sh"], root_pid=888)

        calls = {"n": 0}

        def _shifting_starttime(_pid: int, *, proc_root: Path = Path("/proc")) -> int | None:
            calls["n"] += 1
            return 4242 if calls["n"] == 1 else 7777  # PID reused between check & signal

        killed: list[tuple[int, int]] = []
        with (
            patch("bui.core.runtime.lifecycle.get_instance_pids", return_value=[888]),
            patch("bui.core.runtime.lifecycle.read_pid_starttime", side_effect=_shifting_starttime),
            patch("bui.core.runtime.lifecycle.os.kill", side_effect=lambda p, s: killed.append((p, s))),
        ):
            with pytest.raises(RuntimeControlError, match="exited or no longer belongs"):
                kill_pid_in_instance(inst, 888, proc_root=proc_root)
        assert killed == []

    def test_run_detached_refuses_unverified_bare_terminate_pid(self, tmp_path):
        sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            with patch("bui.core.runtime.detach_launcher.spawn_detach_holder", return_value=None):
                rc = _run_detached(
                    [sys.executable, "-c", "pass"],
                    terminate_pids=(sleeper.pid,),
                    log_path=tmp_path / "launch.log",
                )
            assert rc == 1
            time.sleep(0.15)
            # Bare unverified PID must NOT be signaled (#259)
            assert sleeper.poll() is None
        finally:
            sleeper.kill()
            sleeper.wait()

    def test_run_without_pty_reap_does_not_sigkill_reused_descendant_pid(self):
        fake_proc = MagicMock()
        fake_proc.pid = 50000
        fake_proc.wait.side_effect = [subprocess.TimeoutExpired(["cmd"], 2), 0]
        killed: list[tuple[int, int]] = []
        # Two starttime reads during verified _snapshot_descendants, one during SIGTERM, then recycled (9999) before SIGKILL
        st_values = iter([1111, 1111, 1111, 9999])

        def _fake_read_st(_pid: int, *, proc_root: Path = Path("/proc")) -> int | None:
            try:
                return next(st_values)
            except StopIteration:
                return 9999

        with (
            patch("bui.core.process_runner.subprocess.Popen", return_value=fake_proc),
            patch("bui.core.process_runner._get_descendants", side_effect=[[50001], [50001], []]),
            patch("bui.core.runtime.registry.read_pid_starttime", side_effect=_fake_read_st),
            patch("bui.core.runtime.lifecycle.read_pid_starttime", side_effect=_fake_read_st),
            patch("bui.core.runtime.lifecycle.os.kill", side_effect=lambda p, s: killed.append((p, s))),
        ):
            with pytest.raises(RuntimeError, match="boom"):
                _run_without_pty(["cmd"], on_spawn=lambda _p: (_ for _ in ()).throw(RuntimeError("boom")))
        assert (50001, signal.SIGTERM) in killed
        assert (50001, signal.SIGKILL) not in killed


class TestDetachedAuditAndSecretsCleanup:
    """#232: Clean empty bui-audit-* pre-PCAP, terminate audit handoff, and cover pre-Popen setup errors."""

    def test_detached_audit_pre_pcap_failure_removes_empty_dir_and_stops_handoff(self, tmp_path, monkeypatch):
        from bui.core.runtime_bindings import RuntimeBindings

        rt_dir = tmp_path / "rt"
        rt_dir.mkdir(mode=0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))

        created_dirs: list[Path] = []
        orig_mkdtemp = pasta_exec.tempfile.mkdtemp

        def _track_mkdtemp(*args, **kwargs):
            d = orig_mkdtemp(*args, **kwargs)
            created_dirs.append(Path(d))
            return d

        cfg = SimpleNamespace(
            network=SimpleNamespace(bind_resolv_conf=False),
            network_filter=NetworkFilter(mode=NetworkMode.AUDIT, audit=AuditConfig(pcap_path=None)),
            runtime_bindings=RuntimeBindings(secrets_payload="API_KEY='supersecret'\n"),
        )

        real_popen = subprocess.Popen
        spawned_handoffs: list[subprocess.Popen] = []

        def _selective_popen(cmd, *args, **kwargs):
            if cmd and Path(str(cmd[0])).name == "pasta":
                raise OSError("simulated pre-pcap failure")
            proc = real_popen(cmd, *args, **kwargs)
            spawned_handoffs.append(proc)
            return proc

        with (
            patch("bui.core.net.pasta_exec.tempfile.mkdtemp", side_effect=_track_mkdtemp),
            patch("bui.core.net.utils.discover_host_and_lan_cidrs_with_status", return_value=([], [])),
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch("bui.core.net.pasta_exec.read_dns_forwarding", return_value=None),
            patch("bui.core.process_runner.subprocess.Popen", side_effect=_selective_popen),
        ):
            rc = pasta_exec.execute_with_audit(
                cfg,
                None,
                lambda _c, _f: [
                    "bwrap", "--unshare-user", "--cap-drop", "ALL",
                    "--ro-bind", "__bui_memfd_secrets__", "/run/bui-secrets.env",
                    "--", "/bin/true",
                ],
                detach=True,
                quiet=True,
            )
        assert rc == 1
        # No audit.pcap was created -> empty bui-audit-* dir & runtime secrets handoff files MUST be removed (#232, #320)
        assert created_dirs and not created_dirs[0].exists()
        assert spawned_handoffs
        for hp in spawned_handoffs:
            hp.wait(timeout=3.0)
            assert hp.poll() is not None
        bui_rt = rt_dir / "bui"
        if bui_rt.exists():
            assert list(bui_rt.glob("s-*.sock")) == []
            assert list(bui_rt.glob("s-*.tok")) == []

    def test_run_detached_pre_popen_log_error_still_cleans_helpers(self, tmp_path):
        helper = tmp_path / "wrapper.sh"
        helper.write_text("#!/bin/sh\n", encoding="utf-8")
        sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            st = read_pid_starttime(sleeper.pid)
            assert st is not None
            with patch("bui.core.process_runner._open_bounded_log", side_effect=RuntimeError("disk fail")):
                with pytest.raises(RuntimeError, match="disk fail"):
                    _run_detached(
                        [sys.executable, "-c", "pass"],
                        log_path=tmp_path / "launch.log",
                        cleanup_paths=(str(helper),),
                        terminate_pids=(f"{sleeper.pid}:{st}",),
                    )
            assert not helper.exists()
            sleeper.wait(timeout=3.0)
            assert sleeper.poll() is not None
        finally:
            if sleeper.poll() is None:
                sleeper.kill()
                sleeper.wait()


class TestDirFdAnchoredLogs:
    """#233: Refuse directory/FIFO/symlink parent/lock, keep missing clear lock-free, and verify concurrent rotation."""

    def test_refuses_directory_fifo_symlink_parent_and_symlink_lock(self, tmp_path):
        # 1. Directory as log file
        dlog = tmp_path / "dir.log"
        dlog.mkdir()
        with pytest.raises(OSError):
            open_safe_log_fd(dlog, os.O_RDONLY)
        with pytest.raises(OSError):
            clear_safe_log(dlog)

        # 2. FIFO as log file -> must NOT block in open_safe_log_fd, clear_safe_log, or _read_log_snippet
        fifo = tmp_path / "fifo.log"
        os.mkfifo(fifo)
        with pytest.raises(OSError):
            open_safe_log_fd(fifo, os.O_RDONLY)
        with pytest.raises(OSError):
            clear_safe_log(fifo)
        assert _read_log_snippet(fifo, 0) == ""

        # 3. Symlinked parent directory refused
        real_dir = tmp_path / "real_dir"
        real_dir.mkdir()
        (real_dir / "launch.log").write_text("hi\n", encoding="utf-8")
        sym_dir = tmp_path / "sym_dir"
        sym_dir.symlink_to(real_dir)
        with pytest.raises(OSError):
            open_safe_log_fd(sym_dir / "launch.log", os.O_RDONLY)
        with pytest.raises(OSError):
            clear_safe_log(sym_dir / "launch.log")

        # 4. Symlinked .launch.log.lock refused
        lock_dir = tmp_path / "lock_dir"
        lock_dir.mkdir()
        log_f = lock_dir / "launch.log"
        log_f.write_text("data\n", encoding="utf-8")
        unrelated = tmp_path / "unrelated.txt"
        unrelated.write_text("keep-me", encoding="utf-8")
        (lock_dir / ".launch.log.lock").symlink_to(unrelated)
        with pytest.raises(OSError):
            clear_safe_log(log_f)
        assert unrelated.read_text(encoding="utf-8") == "keep-me"

    def test_clear_safe_log_missing_or_symlink_does_not_create_lock(self, tmp_path):
        missing = tmp_path / "absent.log"
        assert clear_safe_log(missing) is False
        assert not (tmp_path / ".absent.log.lock").exists()

        target = tmp_path / "target.txt"
        target.write_text("untouched", encoding="utf-8")
        sym = tmp_path / "sym.log"
        sym.symlink_to(target)
        with pytest.raises(OSError):
            clear_safe_log(sym)
        assert not (tmp_path / ".sym.log.lock").exists()
        assert target.read_text(encoding="utf-8") == "untouched"

    def test_concurrent_clear_and_bounded_relay_rotation(self, tmp_path):
        log_f = tmp_path / "launch.log"
        relay = _BoundedLogRelay(log_f, max_bytes=256)
        errors: list[Exception] = []

        def _writer():
            try:
                for i in range(40):
                    relay.write(f"line-{i:03d}-" + ("x" * 30) + "\n".encode().decode() if False else f"line-{i:03d}-{'x'*30}\n".encode())
            except Exception as e:
                errors.append(e)

        def _clearer():
            try:
                for _ in range(15):
                    clear_safe_log(log_f)
                    time.sleep(0.002)
            except Exception as e:
                errors.append(e)

        t1 = threading.Thread(target=_writer)
        t2 = threading.Thread(target=_clearer)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)
        relay.close()
        assert not errors
        assert log_f.is_file() and not log_f.is_symlink()
        assert stat.S_IMODE(log_f.stat().st_mode) == 0o600
        assert log_f.stat().st_size <= 256


class TestDescendantMembershipBeforeFirstStarttime:
    """#259: Reject PIDs that leave the descendant tree before their first starttime read."""

    def test_run_without_pty_does_not_signal_pid_recycled_before_first_starttime(self):
        from bui.core.process_runner import _run_without_pty

        fake_proc = MagicMock()
        fake_proc.pid = 4000
        fake_proc.wait.side_effect = [KeyboardInterrupt(), 0]

        enum_calls = {"n": 0}

        def _enum_once(root_pid: int) -> list[int]:
            assert root_pid == 4000
            enum_calls["n"] += 1
            # PID 7777 is only a descendant on the very first enumeration; recycled before re-check!
            return [7777] if enum_calls["n"] == 1 else []

        sent: list[tuple[int, int, int]] = []

        with (
            patch("bui.core.process_runner.subprocess.Popen", return_value=fake_proc),
            patch("bui.core.process_runner._get_descendants", side_effect=_enum_once),
            patch("bui.core.runtime.registry.read_pid_starttime", return_value=9999),
            patch(
                "bui.core.runtime.lifecycle.signal_verified_pid",
                side_effect=lambda p, st, s, **_kw: sent.append((p, st, s)) or True,
            ),
        ):
            rc = _run_without_pty(["/bin/true"])

        assert rc == 130
        assert enum_calls["n"] >= 2
        assert sent == [], f"Recycled PID must never be signaled: {sent}"

    def test_grace_period_new_child_verified_and_signaled_while_recycled_child_skipped(self):
        from bui.core.process_runner import _run_without_pty

        fake_proc = MagicMock()
        fake_proc.pid = 4100
        # 1st wait (main loop) raises KeyboardInterrupt -> _reap_proc();
        # 2nd wait (grace timeout) raises TimeoutExpired -> refresh descendants -> SIGKILL;
        # 3rd wait returns 0.
        fake_proc.wait.side_effect = [
            KeyboardInterrupt(),
            subprocess.TimeoutExpired(cmd=["app"], timeout=2),
            0,
        ]

        # 1st _snapshot_descendants (TERM): initial=[], no candidates
        # 2nd _snapshot_descendants (KILL): initial=[8888, 8889], confirmed=[8888] (8889 vanished!)
        enums = iter([[], [8888, 8889], [8888]])
        sent: list[tuple[int, int, int]] = []

        with (
            patch("bui.core.process_runner.subprocess.Popen", return_value=fake_proc),
            patch("bui.core.process_runner._get_descendants", side_effect=lambda _p: next(enums)),
            patch("bui.core.runtime.registry.read_pid_starttime", side_effect=lambda p: 1000 + p),
            patch(
                "bui.core.runtime.lifecycle.signal_verified_pid",
                side_effect=lambda p, st, s, **_kw: sent.append((p, st, s)) or True,
            ),
        ):
            rc = _run_without_pty(["/bin/true"])

        assert rc == 130
        assert sent == [(8888, 9888, signal.SIGKILL)]


# ---------------------------------------------------------------------------
# Log snippet symlink refusal
# ---------------------------------------------------------------------------


class TestLogSnippetSymlinkRefusal:
    """Log snippet reader refuses symlinks."""

    def test_read_log_snippet_refuses_symlinks(self, tmp_path):
        secret_file = tmp_path / "secret.txt"
        secret_file.write_text("TOP_SECRET\n", encoding="utf-8")
        link = tmp_path / "launch.log"
        link.symlink_to(secret_file)
        assert _read_log_snippet(link, 0) == ""


class TestBatch6VfilesTrackingAndSigstopRace372_375:
    """#372 & #375: RunningInstance.vfiles_dir protection, orphaned git snapshot cleanup, RLIMIT_NPROC, and SIGSTOP pause race."""

    def test_clean_spares_live_vfiles_dir_with_huge_cmdline_and_cleans_orphan_git_snap_372(self, tmp_path):
        from bui.core.runtime.cleanup import clean_temp_files, plan_temp_cleanup

        rdir = tmp_path / "running"
        rdir.mkdir(mode=0o700)
        proc_root = tmp_path / "proc"
        helpers_dir = tmp_path / "helpers"
        helpers_dir.mkdir(mode=0o700)

        # Fake live process (real live PID so os.kill(pid, 0) succeeds) with >16 KiB cmdline
        # so vfiles path is past the 16 KiB /proc/<pid>/cmdline read cap!
        live_pid = os.getpid()
        pdir = proc_root / str(live_pid)
        pdir.mkdir(parents=True)
        stat_fields = ["S"] + ["0"] * 18 + ["55555"] + ["0"] * 5
        (pdir / "stat").write_text(f"{live_pid} (app) " + " ".join(stat_fields) + "\n")
        (pdir / "status").write_text(f"Name:\tapp\nState:\tS (sleeping)\nPPid:\t1\nNSpid:\t{live_pid}\n")
        live_vfiles = helpers_dir / "bui-vfiles-live372"
        live_vfiles.mkdir(mode=0o700)
        (live_vfiles / "seccomp.bpf").write_bytes(b"BPF")
        os.utime(live_vfiles, (1_000_000, 1_000_000))
        (pdir / "cmdline").write_bytes((b"x" * 20000) + b"\x00" + str(live_vfiles).encode())

        # Stale vfiles dir (NOT tracked)
        stale_vfiles = helpers_dir / "bui-vfiles-stale372"
        stale_vfiles.mkdir(mode=0o700)
        (stale_vfiles / "seccomp.bpf").write_bytes(b"BPF")
        os.utime(stale_vfiles, (1_000_000, 1_000_000))

        # Active vs orphaned git snapshot files
        active_snap = helpers_dir / "bui-git-snap-active372.json"
        active_snap.write_text('{"rw_roots": [], "known_git_entries": []}')
        active_snap.chmod(0o600)
        os.utime(active_snap, (1_000_000, 1_000_000))
        holder_pid = 8702
        hdir = proc_root / str(holder_pid)
        hdir.mkdir(parents=True)
        (hdir / "cmdline").write_bytes(f"python3\x00detach_holder.py\x00--git-snapshot\x00{active_snap}".encode())

        orphan_snap = helpers_dir / "bui-git-snap-orphan372.json"
        orphan_snap.write_text('{"rw_roots": [], "known_git_entries": []}')
        orphan_snap.chmod(0o600)
        os.utime(orphan_snap, (1_000_000, 1_000_000))

        inst = RunningInstance(
            instance_id="vf372",
            compartment="dev",
            command=["app"],
            root_pid=live_pid,
            root_pid_starttime=55555,
            vfiles_dir=str(live_vfiles),
        )
        register_running_instance(inst, running_dir=rdir)
        assert RunningInstance.from_dict(inst.to_dict()).vfiles_dir == str(live_vfiles)

        plan = plan_temp_cleanup(
            tmp_dir=tmp_path / "empty-tmp",
            running_dir=rdir,
            proc_root=proc_root,
            min_age_seconds=10.0,
            extra_helper_dirs=[helpers_dir],
        )
        assert live_vfiles in plan.active_retained
        assert live_vfiles not in plan.to_remove
        assert stale_vfiles in plan.to_remove
        assert active_snap in plan.active_retained
        assert orphan_snap in plan.to_remove_files

        # clean_temp_files removes stale_vfiles and orphan_snap while sparing live_vfiles & active_snap
        clean_temp_files(
            tmp_dir=helpers_dir,
            running_dir=rdir,
            proc_root=proc_root,
            min_age_seconds=10.0,
        )
        assert live_vfiles.is_dir()
        assert active_snap.is_file()
        assert not stale_vfiles.exists()
        assert not orphan_snap.exists()

    def test_sigstop_pause_race_forking_child_never_reports_paused_and_converges_or_fails_375(self, tmp_path):
        proc_root = tmp_path / "proc"

        def _write_proc(pid: int, ppid: int, state: str, starttime: int, nspid: list[int]) -> None:
            pdir = proc_root / str(pid)
            pdir.mkdir(parents=True, exist_ok=True)
            stat_fields = [state, str(ppid)] + ["0"] * 17 + [str(starttime)] + ["0"] * 5
            (pdir / "stat").write_text(f"{pid} (worker) " + " ".join(stat_fields) + "\n")
            (pdir / "status").write_text(
                f"Name:\tworker\nState:\t{state} (state)\nPPid:\t{ppid}\n"
                f"NSpid:\t{' '.join(str(x) for x in nspid)}\n"
            )
            (pdir / "cmdline").write_bytes(b"worker\x00")

        _write_proc(500, 1, "S", 1000, [500, 1])
        inst = RunningInstance(
            instance_id="race375",
            compartment="work",
            command=["worker"],
            root_pid=500,
            root_pid_starttime=1000,
        )

        # Case 1: Parent transitions to T, but forks a stubborn child 501 that stays in S -> MUST fail closed!
        def _fork_stubborn(p: int, s: int) -> None:
            if p == 500 and s == signal.SIGSTOP:
                _write_proc(500, 1, "T", 1000, [500, 1])
                _write_proc(501, 500, "S", 1001, [501, 2])

        with (
            patch("bui.core.runtime.lifecycle.os.kill", side_effect=_fork_stubborn),
            pytest.raises(RuntimeControlError, match="Timed out waiting for all processes"),
        ):
            pause_instance(inst, proc_root=proc_root, cgroup_root=tmp_path / "no-cg", timeout=0.12)

        # Even if paused_mode/paused_pids recorded only parent 500, inspect_instance MUST report "running"!
        inst.paused_mode = "sigstop"
        inst.paused_pids = [{"pid": 500, "starttime": 1000}]
        snap = inspect_instance(inst, proc_root=proc_root, cgroup_root=tmp_path / "no-cg")
        assert snap.status == "running"

        # Case 2: Child forks on first SIGSTOP, then transitions to T when signaled on next iteration -> converges!
        _write_proc(500, 1, "S", 1000, [500, 1])
        if (proc_root / "501").exists():
            import shutil

            shutil.rmtree(proc_root / "501")
        inst2 = RunningInstance(
            instance_id="race375b",
            compartment="work",
            command=["worker"],
            root_pid=500,
            root_pid_starttime=1000,
        )
        forked = {"done": False}

        def _fork_then_stop(p: int, s: int) -> None:
            if s != signal.SIGSTOP:
                return
            if p == 500:
                _write_proc(500, 1, "T", 1000, [500, 1])
                if not forked["done"]:
                    forked["done"] = True
                    _write_proc(501, 500, "S", 1001, [501, 2])
            elif p == 501:
                _write_proc(501, 500, "T", 1001, [501, 2])

        with patch("bui.core.runtime.lifecycle.os.kill", side_effect=_fork_then_stop):
            method = pause_instance(
                inst2, proc_root=proc_root, cgroup_root=tmp_path / "no-cg", timeout=0.5
            )
        assert method == "sigstop"
        assert {entry["pid"] for entry in inst2.paused_pids} == {500, 501}
        snap2 = inspect_instance(inst2, proc_root=proc_root, cgroup_root=tmp_path / "no-cg")
        assert snap2.status == "paused"

        # Case 3: pasta instance with net_control_socket set — depth-2 infra helpers stay S
        # while depth-3 payload PIDs are SIGSTOP-paused -> inspect_instance MUST report "paused" (#375).
        pasta_proc_root = tmp_path / "proc_pasta"
        (pasta_proc_root / "self" / "ns").mkdir(parents=True)
        os.symlink("net:[100]", pasta_proc_root / "self" / "ns" / "net")
        os.symlink("user:[100]", pasta_proc_root / "self" / "ns" / "user")

        def _write_pasta_proc(
            pid: int,
            ppid: int,
            name: str,
            cmdline: bytes,
            state: str,
            starttime: int,
            nspid: list[int],
            netns: str,
            userns: str,
        ) -> None:
            pdir = pasta_proc_root / str(pid)
            (pdir / "ns").mkdir(parents=True, exist_ok=True)
            stat_fields = [state, str(ppid)] + ["0"] * 17 + [str(starttime)] + ["0"] * 5
            (pdir / "stat").write_text(f"{pid} ({name}) " + " ".join(stat_fields) + "\n")
            (pdir / "status").write_text(
                f"Name:\t{name}\nState:\t{state} (state)\nPPid:\t{ppid}\n"
                f"NSpid:\t{' '.join(str(x) for x in nspid)}\n"
            )
            (pdir / "cmdline").write_bytes(cmdline)
            for ns_name, ns_val in (("net", netns), ("user", userns)):
                link = pdir / "ns" / ns_name
                if link.is_symlink():
                    link.unlink()
                os.symlink(ns_val, link)

        _write_pasta_proc(700, 1, "pasta", b"pasta\x00--netns\x00", "S", 2000, [700], "net:[100]", "user:[100]")
        _write_pasta_proc(
            701, 700, "python3", b"python3\x00-I\x00control_server.py\x00", "S", 2001, [701, 1], "net:[200]", "user:[200]"
        )
        _write_pasta_proc(
            702, 701, "python3", b"python3\x00-I\x00dns_proxy_script.py\x00--config\x00/tmp/x\x00",
            "S", 2002, [702, 2], "net:[200]", "user:[200]",
        )
        _write_pasta_proc(703, 701, "bwrap", b"bwrap\x00--unshare-pid\x00", "S", 2003, [703, 3], "net:[200]", "user:[200]")
        _write_pasta_proc(704, 703, "worker", b"worker\x00", "T", 2004, [704, 4, 1], "net:[200]", "user:[300]")

        pasta_inst = RunningInstance(
            instance_id="pasta375",
            compartment="work",
            command=["worker"],
            root_pid=700,
            root_pid_starttime=2000,
            net_control_socket=str(tmp_path / "control.sock"),
        )
        pasta_snap = inspect_instance(
            pasta_inst, proc_root=pasta_proc_root, cgroup_root=tmp_path / "no-cg"
        )
        assert pasta_snap.status == "paused"

        # If a depth-3 child is still running (S), status must return to "running"
        _write_pasta_proc(705, 704, "worker", b"worker\x00", "S", 2005, [705, 5, 2], "net:[200]", "user:[300]")
        pasta_snap2 = inspect_instance(
            pasta_inst, proc_root=pasta_proc_root, cgroup_root=tmp_path / "no-cg"
        )
        assert pasta_snap2.status == "running"

    def test_make_rlimit_nproc_preexec_clamps_downward_only_375(self, capfd):
        import resource as res_mod
        from bui.core.runtime.scope import make_rlimit_nproc_preexec

        assert make_rlimit_nproc_preexec(None) is None
        assert make_rlimit_nproc_preexec({"MemoryMax": "1G"}) is None
        assert make_rlimit_nproc_preexec({"TasksMax": "infinity"}) is None

        fn = make_rlimit_nproc_preexec({"TasksMax": "256"})
        assert callable(fn)
        applied: list[tuple[int, tuple[int, int]]] = []
        with (
            patch.object(res_mod, "getrlimit", return_value=(65536, 65536)),
            patch.object(res_mod, "setrlimit", side_effect=lambda k, v: applied.append((k, v))),
        ):
            fn()
        assert len(applied) == 1
        assert applied[0][0] == res_mod.RLIMIT_NPROC
        soft_cap, hard_cap = applied[0][1]
        assert 256 <= soft_cap <= 65536
        # Both soft and hard limits must be lowered to cap so ulimit -Su cannot undo it (#375)
        assert hard_cap == soft_cap

        # Failure in setrlimit surfaces a warning on stderr instead of silent pass (#375)
        with (
            patch.object(res_mod, "getrlimit", return_value=(65536, 65536)),
            patch.object(res_mod, "setrlimit", side_effect=OSError("EPERM denied")),
        ):
            fn()
        captured = capfd.readouterr()
        assert "Failed to apply RLIMIT_NPROC fallback" in captured.err
        assert "EPERM denied" in captured.err


class TestRegistryValidationAndCleanupXdgStateHome:
    """Verify RunningInstance compartment validation (#381) and cleanup.py XDG_STATE_HOME (#385)."""

    def test_running_instance_rejects_malicious_compartment_name(self):
        from bui.core.runtime.registry import RunningInstance

        for bad in ("../escape", "evil\x1b[31m", "bad;cmd", "-leading-dash"):
            with pytest.raises(ValueError):
                RunningInstance(
                    instance_id="id1",
                    compartment=bad,
                    command=["/bin/true"],
                    root_pid=os.getpid(),
                )

    def test_plan_temp_cleanup_respects_xdg_state_home_for_legacy_hint(self, tmp_path, monkeypatch):
        from bui.core.runtime.cleanup import plan_temp_cleanup

        custom_state = tmp_path / "custom-state"
        legacy_sandboxes = custom_state / "bui" / "sandboxes"
        legacy_sandboxes.mkdir(parents=True, mode=0o700)
        monkeypatch.setenv("XDG_STATE_HOME", str(custom_state))
        plan = plan_temp_cleanup(tmp_dir=tmp_path / "empty-tmp")
        assert legacy_sandboxes in plan.legacy_paths
