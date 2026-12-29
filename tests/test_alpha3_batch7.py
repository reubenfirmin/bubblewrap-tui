"""Regression and live tests for 2.0.0-alpha3 Batch 5 (#246, #259, #231, #253, #232, #233, #234, #235)."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from bui.core.compartments import Compartment
from bui.core.model.network_filter import AuditConfig, NetworkFilter, NetworkMode
from bui.core.net import pasta_exec, port_forwarder
from bui.core.net.control import NetControlClient
from bui.core.net.dns_forward import read_dns_forwarding
from bui.core.net.filtering import create_wrapper_script, validate_filtering_requirements
from bui.core.net.pasta_args import generate_pasta_args
from bui.core.net.port_forwarder import HostPortForwarderServer, PortForwardClient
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
    kill_pid_in_instance,
    pause_instance,
    resume_instance,
    signal_verified_pid,
)
from bui.core.runtime.ports import inspect_instance_ports
from bui.core.runtime.registry import RunningInstance, read_pid_starttime


def _encode_v4(ip: str, port: int) -> str:
    raw = socket.inet_aton(ip)
    word = int.from_bytes(raw, sys.byteorder)
    return f"{word:08X}:{port:04X}"


def _proc_net_line(idx: int, local: str, rem: str, state: str, inode: int) -> str:
    return f"  {idx}: {local} {rem} {state} 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0000000000000000 100 0 0 10 0\n"


# =============================================================================
# #246: pasta PID-namespace depth & userns classification
# =============================================================================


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
        with (
            patch("bui.core.runtime.lifecycle.get_instance_pids", return_value=[100, 101, 102, 103, 200, 201]),
            patch("bui.core.runtime.lifecycle.os.kill", side_effect=lambda p, s: sent_signals.append((p, s))),
            patch("bui.core.runtime.lifecycle._wait_for_pids_stopped", return_value=True),
        ):
            method = pause_instance(
                inst,
                proc_root=proc_root,
                cgroup_root=tmp_path / "no-cgroup",
                timeout=0.1,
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
        work_dir.mkdir()
        ctrl_sock = tmp_path / "live-ctrl.sock"
        wrapper = create_wrapper_script(
            nf,
            untrusted_config.build_command(),
            iptables,
            ip6tables,
            multicall,
            work_dir,
            dns_forwarding=dns,
            control_socket_path=ctrl_sock,
        )
        cmd = generate_pasta_args(nf, dns_forwarding=dns) + ["--", "/bin/sh", str(wrapper)]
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


# =============================================================================
# #259: PID-reuse verification across signal/kill/cleanup paths
# =============================================================================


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
            with patch("bui.core.runtime.detach_holder.spawn_detach_holder", return_value=None):
                rc = _run_detached(
                    [sys.executable, "-c", "pass"],
                    terminate_pids=(sleeper.pid,),
                    log_path=tmp_path / "launch.log",
                )
            assert rc == 0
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


# =============================================================================
# #231 & #253: Port forwarder locking, drain accuracy, FD leak & executor isolation
# =============================================================================


class TestPortForwarderHardening:
    """#231 & #253: Transition serialization, accurate incomplete status, FD safety & watch-loop isolation."""

    def test_concurrent_status_during_drain_pause_after_rebind_error_and_single_budget(self, tmp_path):
        async def _run():
            ctl_sock = tmp_path / "fwd.sock"
            net_sock = tmp_path / "net.sock"
            net_sock.write_text("")
            srv = HostPortForwarderServer(
                control_socket=ctl_sock,
                net_socket=net_sock,
                exit_when_empty=False,
                shutdown_timeout=0.15,
            )
            serve_task = asyncio.create_task(srv.serve())
            for _ in range(50):
                if ctl_sock.exists():
                    break
                await asyncio.sleep(0.01)
            assert ctl_sock.exists()

            async def _req(payload: dict) -> dict:
                r, w = await asyncio.open_unix_connection(str(ctl_sock))
                w.write((json.dumps(payload) + "\n").encode())
                await w.drain()
                raw = await r.readline()
                w.close()
                return json.loads(raw.decode())

            try:
                # Pick a free local port for the host listener
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                    probe.bind(("127.0.0.1", 0))
                    free_port = probe.getsockname()[1]
                add = await _req({"cmd": "expose", "sandbox_port": 8080, "host_port": free_port})
                assert add["ok"] is True, add
                entry = next(iter(srv._forwards.values()))

                # Inject a slow-to-cancel task to observe live status DURING drain + single budget
                release_task = asyncio.Event()

                async def _sticky_relay():
                    try:
                        await release_task.wait()
                    except asyncio.CancelledError:
                        await asyncio.sleep(0.08)

                sticky = asyncio.create_task(_sticky_relay())
                entry.active_tasks.add(sticky)
                sticky.add_done_callback(entry.active_tasks.discard)

                t0 = time.monotonic()
                pause_task = asyncio.create_task(_req({"cmd": "pause"}))
                await asyncio.sleep(0.02)
                mid_status = await _req({"cmd": "status"})
                assert mid_status["suspended"] is True
                assert mid_status["incomplete"] is True  # draining task still active (#231)

                pause_resp = await pause_task
                elapsed = time.monotonic() - t0
                assert pause_resp["ok"] is True
                assert pause_resp["incomplete"] is False
                assert elapsed < 0.25

                # Pause after a failed rebind clears stale rebind_error -> incomplete is False (#231)
                entry.rebind_error = "EADDRINUSE simulated"
                pause_after_err = await _req({"cmd": "pause"})
                assert pause_after_err["incomplete"] is False
                assert entry.rebind_error is None

                # Unexpose with a task exceeding shutdown_timeout keeps status["incomplete"] True until done
                res_resume = await _req({"cmd": "resume"})
                assert res_resume["ok"] is True
                stall_gate = asyncio.Event()

                async def _unyielding_relay():
                    while not stall_gate.is_set():
                        try:
                            await stall_gate.wait()
                        except asyncio.CancelledError:
                            await asyncio.sleep(0.02)

                stuck = asyncio.create_task(_unyielding_relay())
                entry.active_tasks.add(stuck)
                stuck.add_done_callback(entry.active_tasks.discard)

                t1 = time.monotonic()
                unex = await _req({"cmd": "unexpose", "sandbox_port": 8080})
                unex_elapsed = time.monotonic() - t1
                assert unex["ok"] is True
                assert unex["incomplete"] is True
                # Single shutdown_timeout budget (~0.15s), NOT 2x (~0.30s)
                assert unex_elapsed < 0.26
                st_during = await _req({"cmd": "status"})
                assert st_during["incomplete"] is True

                stall_gate.set()
                await stuck
                st_after = await _req({"cmd": "status"})
                assert st_after["incomplete"] is False
            finally:
                srv._stop_event.set()
                await serve_task

        asyncio.run(_run())

    def test_cancelled_relay_closes_late_dial_socket_and_watch_loop_not_starved(self, tmp_path):
        async def _run():
            ctl_sock = tmp_path / "fwd2.sock"
            net_sock = tmp_path / "net2.sock"
            net_sock.write_text("")
            srv = HostPortForwarderServer(
                control_socket=ctl_sock,
                net_socket=net_sock,
                exit_when_empty=False,
                shutdown_timeout=0.2,
            )
            dial_started = threading.Event()
            release_dial = threading.Event()
            created_sock = MagicMock(spec=socket.socket)

            def _slow_dial(*_args, **_kwargs):
                dial_started.set()
                release_dial.wait(timeout=3.0)
                return created_sock

            # 1. Cancel _relay_connection mid-dial -> late socket closed cleanly (#231)
            entry = port_forwarder._ForwardEntry("127.0.0.1", 12345, "auto", 8080, None)
            client_w = MagicMock()
            with patch.object(port_forwarder, "_dial_via_net_socket", side_effect=_slow_dial):
                relay_task = asyncio.create_task(srv._relay_connection(entry, MagicMock(), client_w))
                for _ in range(50):
                    if dial_started.is_set():
                        break
                    await asyncio.sleep(0.01)
                assert dial_started.is_set()
                relay_task.cancel()
                await asyncio.gather(relay_task, return_exceptions=True)
                release_dial.set()
                # Let executor done-callback fire
                for _ in range(50):
                    if created_sock.close.called:
                        break
                    await asyncio.sleep(0.01)
            created_sock.close.assert_called_once()

            # 2. Saturate _relay_executor with blocked dials -> _watch_loop STILL polls cut promptly (#253)
            block_relays = threading.Event()
            for _ in range(16):
                srv._relay_executor.submit(block_relays.wait, 3.0)

            watch_called = threading.Event()

            def _fake_cut(_path):
                watch_called.set()
                return True

            with patch.object(port_forwarder, "_query_net_cut_active", side_effect=_fake_cut):
                watch_task = asyncio.create_task(srv._watch_loop())
                for _ in range(50):
                    if watch_called.is_set() and srv._net_cut:
                        break
                    await asyncio.sleep(0.02)
                assert watch_called.is_set()
                assert srv._net_cut is True
                srv._stop_event.set()
                await asyncio.wait_for(watch_task, timeout=1.0)
            block_relays.set()
            srv._relay_executor.shutdown(wait=False, cancel_futures=True)
            srv._watch_executor.shutdown(wait=False, cancel_futures=True)

        asyncio.run(_run())


# =============================================================================
# #232: Detached audit empty dir + secrets handoff + pre-try cleanup
# =============================================================================


class TestDetachedAuditAndSecretsCleanup:
    """#232: Clean empty bui-audit-* pre-PCAP, terminate audit handoff, and cover pre-Popen setup errors."""

    def test_detached_audit_pre_pcap_failure_removes_empty_dir_and_stops_handoff(self, tmp_path):
        from bui.core.runtime_bindings import RuntimeBindings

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
        # No audit.pcap was created -> empty bui-audit-* dir & secrets.sock MUST be removed (#232)
        assert created_dirs and not created_dirs[0].exists()
        assert spawned_handoffs
        for hp in spawned_handoffs:
            hp.wait(timeout=3.0)
            assert hp.poll() is not None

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


# =============================================================================
# #233: dir_fd-anchored log opens, clear, snippet, and lock contention
# =============================================================================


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


# =============================================================================
# #234: Media CLI status consistency on second-read mismatch & recovery
# =============================================================================


class TestMediaStatusConsistencyAndRecovery:
    """#234: No contradictory ACTIVE/ready=True on second-read validation failure; restart/recovery & Unknown UI."""

    def test_cli_status_contradiction_closed_and_restart_recovery_cycle(self, tmp_path, capsys):
        from bui.cli.media import handle_media_command
        from bui.core.desktop.pipewire_media import (
            BUI_MEDIA_POLICY_VERSION,
            MediaPermissions,
            MediaPolicyStatus,
            MediaReadError,
            MediaState,
        )

        # 1. Second-read fallback raises MediaReadError -> text & JSON both report INACTIVE / ready=False
        stale_status = MediaPolicyStatus(
            pipewire_available=True,
            pw_container_available=True,
            pw_metadata_available=True,
            wireplumber_version=(0, 5, 15),
            policy_files_installed=True,
            policy_active=True,
            policy_version=BUI_MEDIA_POLICY_VERSION,
            state=None,
        )
        with (
            patch("bui.cli.media.check_media_policy_status", return_value=stale_status),
            patch("bui.cli.media.read_media_state", side_effect=MediaReadError("policy version vanished during restart")),
        ):
            handle_media_command(["status"], base_dir=tmp_path)
        out_text = capsys.readouterr().out
        assert "INACTIVE (fail-closed)" in out_text
        assert "ACTIVE" not in out_text.replace("INACTIVE", "")
        assert "UNKNOWN" in out_text

        stale_status_json = MediaPolicyStatus(
            pipewire_available=True,
            pw_container_available=True,
            pw_metadata_available=True,
            wireplumber_version=(0, 5, 15),
            policy_files_installed=True,
            policy_active=True,
            policy_version=BUI_MEDIA_POLICY_VERSION,
            state=None,
        )
        with (
            patch("bui.cli.media.check_media_policy_status", return_value=stale_status_json),
            patch("bui.cli.media.read_media_state", side_effect=MediaReadError("version mismatch")),
        ):
            handle_media_command(["status", "--json"], base_dir=tmp_path)
        payload = json.loads(capsys.readouterr().out)
        assert payload["policy"]["ready"] is False
        assert payload["policy"]["policy_active"] is False
        assert payload["policy"]["read_error"] == "version mismatch"
        assert payload["state"] is None
        assert payload["read_error"] == "version mismatch"

        # 2. Single-snapshot recovery to valid all-off state makes zero extra read_media_state calls
        recovered_state = MediaState(
            global_perms=MediaPermissions(speaker=False, camera=False, mic=False),
            compartments={},
            policy_version=BUI_MEDIA_POLICY_VERSION,
        )
        recovered_status = MediaPolicyStatus(
            pipewire_available=True,
            pw_container_available=True,
            pw_metadata_available=True,
            wireplumber_version=(0, 5, 15),
            policy_files_installed=True,
            policy_active=True,
            policy_version=BUI_MEDIA_POLICY_VERSION,
            state=recovered_state,
        )
        with (
            patch("bui.cli.media.check_media_policy_status", return_value=recovered_status),
            patch("bui.cli.media.read_media_state") as mock_read,
        ):
            handle_media_command(["status", "--json"], base_dir=tmp_path)
        mock_read.assert_not_called()
        rec_payload = json.loads(capsys.readouterr().out)
        assert rec_payload["policy"]["ready"] is True
        assert rec_payload["state"]["global"] == {"speaker": False, "camera": False, "mic": False}

    def test_dashboard_media_cell_and_unknown_state_render_question_mark(self):
        from bui.core.desktop.pipewire_media import MediaPermissions
        from bui.manager.media_ui import format_media_cell

        cell = format_media_cell(MediaPermissions(), MediaPermissions(), ready=False, unknown=True)
        assert "?" in cell.plain


# =============================================================================
# #235: Narrow-terminal compartment picker suffix & description layout
# =============================================================================


class TestNarrowPickerLayoutAndSelection:
    """#235: Distinguish long-prefix compartments at narrow width and select highlighted target."""

    def test_narrow_picker_preserves_suffix_full_identity_and_down_enter_target(self):
        from textual.widgets import OptionList, Static

        from bui.manager.picker import CompartmentPickerApp

        c1 = Compartment(
            name="engineering-europe-services-prod-0123456789abcdef0123456789abcd",
            policy="ai-cli-strict-long-policy-name",
            color="blue",
            description="",
        )
        c2 = Compartment(
            name="engineering-europe-services-test-0123456789abcdef0123456789ef99",
            policy="ai-cli-strict-long-policy-name",
            color="blue",
            description="",
        )

        async def _run():
            app = CompartmentPickerApp(compartments=[c1, c2], running_names={c2.name})
            async with app.run_test(size=(40, 22)) as pilot:
                await pilot.pause()
                opt_list = app.query_one("#picker-list", OptionList)
                avail_w = opt_list.content_size.width
                assert avail_w > 0

                row0 = opt_list.get_option_at_index(0).prompt.plain
                row1 = opt_list.get_option_at_index(1).prompt.plain
                # Both rows must fit within content_size.width without right-clipping the suffix!
                assert len(row0) <= avail_w, f"row0 ({len(row0)} > {avail_w}): {row0!r}"
                assert len(row1) <= avail_w, f"row1 ({len(row1)} > {avail_w}): {row1!r}"
                assert row0 != row1
                assert row0.strip().endswith(("abcd", "○", "●")) and "abcd" in row0
                assert "ef99" in row1

                # Move down to second compartment and verify #picker-desc shows FULL untruncated name + policy
                await pilot.press("down")
                await pilot.pause()
                desc_widget = app.query_one("#picker-desc", Static)
                rendered_desc = str(desc_widget.render())
                assert c2.name in rendered_desc
                assert c2.policy in rendered_desc

                # Pressing Enter launches the exact displayed second compartment
                await pilot.press("enter")
                await pilot.pause()
            return app.return_value

        chosen = asyncio.run(_run())
        assert chosen == c2.name
