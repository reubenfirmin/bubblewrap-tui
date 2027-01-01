"""End-to-end tests for live SCM_RIGHTS port dialing, host forwarder daemon, and `bui net` port CLI (T22)."""

from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import threading
import time
from pathlib import Path

import pytest

from bui import cli
from bui.core.compartments import create_compartment, load_compartment
from bui.core.net.control import NetControlClient, NetControlError
from bui.core.net.control_server import LiveNetController, serve_control_socket
from bui.core.net.port_forwarder import (
    PortForwardError,
    PortForwardResult,
    expose_instance_port,
    get_port_forward_socket_path,
    list_instance_forwards,
    stop_instance_forwarder,
    unexpose_instance_port,
)
from bui.core.runtime import RunningInstance, register_running_instance, unregister_running_instance
import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from bui.core.net import port_forwarder
from bui.core.net.port_forwarder import HostPortForwarderServer, PortForwardClient
import array
import shutil
import sys
from bui.cli import net as net_cli
from bui.core.model import SandboxConfig
from bui.core.net import NetControlError, PortForwardError
from bui.core.net.control import NetControlClient
from bui.core.net.port_forwarder import PortForwardNotFoundError, _dial_via_net_socket
from bui.core.runtime.registry import RunningInstance
from helpers.dns import fd_count as _open_fd_count, free_port as _free_tcp_port
from helpers.procfs import can_run_live_bwrap as _can_run_real_bwrap


def _free_tcp_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def _start_echo_server(host: str = "127.0.0.1") -> tuple[int, threading.Event, threading.Thread]:
    """Start a real local TCP echo server on an ephemeral port."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, 0))
    srv.listen(16)
    srv.settimeout(0.1)
    port = srv.getsockname()[1]
    stop_ev = threading.Event()

    def _handle(conn: socket.socket) -> None:
        with conn:
            conn.settimeout(2.0)
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(b"echo:" + data)

    def _serve() -> None:
        try:
            while not stop_ev.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=_handle, args=(conn,), daemon=True).start()
        finally:
            srv.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return port, stop_ev, t


@pytest.fixture
def live_control_env(tmp_path):
    """Spin up a real control_server Unix socket + echo server + registered instance."""
    rdir = tmp_path / "running"
    rdir.mkdir()
    sock_path = rdir / "inst1.net.sock"
    ctrl = LiveNetController(
        iptables_path="/sbin/iptables",
        ip6tables_path="/sbin/ip6tables",
        initial_state={"expose_ports": [9090]},
        dry_run=True,
    )
    stopper = subprocess.Popen(["/bin/sleep", "30"])
    server_thread = threading.Thread(
        target=serve_control_socket,
        args=(sock_path, ctrl),
        kwargs={"watch_pid": stopper.pid},
        daemon=True,
    )
    server_thread.start()

    deadline = time.monotonic() + 3.0
    while not sock_path.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert sock_path.exists()

    echo_port, echo_stop, _echo_thread = _start_echo_server()
    from bui.core.runtime.registry import read_pid_starttime

    inst = RunningInstance(
        instance_id="inst1",
        compartment="agents",
        command=["node", "server.js"],
        root_pid=stopper.pid,
        root_pid_starttime=read_pid_starttime(stopper.pid),
        network_mode="filter",
        net_control_socket=str(sock_path),
    )
    register_running_instance(inst, running_dir=rdir)

    try:
        yield {
            "running_dir": rdir,
            "net_sock": sock_path,
            "ctrl": ctrl,
            "instance": inst,
            "echo_port": echo_port,
            "stopper": stopper,
        }
    finally:
        stop_instance_forwarder("inst1", running_dir=rdir)
        echo_stop.set()
        stopper.terminate()
        stopper.wait(timeout=3)
        server_thread.join(timeout=3)


class TestControlServerPortDial:
    """Verify SCM_RIGHTS port.dial and non-local address rejection."""

    def test_dial_port_returns_connected_socket_fd(self, live_control_env):
        client = NetControlClient(live_control_env["net_sock"])
        with client.dial_port(live_control_env["echo_port"], addr="127.0.0.1") as s:
            s.settimeout(2.0)
            s.sendall(b"hello-scm-rights")
            assert s.recv(1024) == b"echo:hello-scm-rights"

    def test_dial_port_rejects_external_ip_and_bad_args(self, live_control_env):
        client = NetControlClient(live_control_env["net_sock"])
        with pytest.raises(NetControlError, match="non-local"):
            client.dial_port(443, addr="8.8.8.8")
        with pytest.raises(NetControlError, match="Unsupported"):
            client.dial_port(53, addr="127.0.0.1", proto="udp")
        with pytest.raises(NetControlError, match="out of range"):
            client.dial_port(70000, addr="127.0.0.1")

    def test_status_exposes_static_expose_ports(self, live_control_env):
        client = NetControlClient(live_control_env["net_sock"])
        st = client.status()
        assert st["ports"]["static_expose_ports"] == [9090]

    def test_port_dial_rejects_when_concurrency_limit_reached(self, tmp_path):
        """Regression (#170): bounded ThreadPoolExecutor/Semaphore prevents unbounded dial thread spawns."""
        sock_path = tmp_path / "bounded.net.sock"
        gate = threading.Event()
        entered = threading.Event()

        class _SlowCtrl(LiveNetController):
            def dial_local_port(self, req):
                entered.set()
                gate.wait(timeout=3.0)
                raise OSError("closed")

        ctrl = _SlowCtrl(dry_run=True)
        stopper = subprocess.Popen(["/bin/sleep", "30"])
        srv_t = threading.Thread(
            target=serve_control_socket,
            args=(sock_path, ctrl),
            kwargs={"watch_pid": stopper.pid, "max_dial_workers": 1, "max_pending_dials": 1},
            daemon=True,
        )
        srv_t.start()
        try:
            deadline = time.monotonic() + 3.0
            while not sock_path.exists() and time.monotonic() < deadline:
                time.sleep(0.02)

            # Hold the single allowed dial slot open
            t1 = threading.Thread(
                target=lambda: _safe_dial(sock_path, 8080),
                daemon=True,
            )
            t1.start()
            assert entered.wait(timeout=2.0)

            # Second concurrent dial must be rejected immediately
            client = NetControlClient(sock_path)
            with pytest.raises(NetControlError, match="Too many concurrent"):
                client.dial_port(8080, addr="127.0.0.1")
        finally:
            gate.set()
            stopper.terminate()
            stopper.wait(timeout=3)
            srv_t.join(timeout=3)


def _safe_dial(sock_path: Path, port: int) -> None:
    try:
        NetControlClient(sock_path).dial_port(port, addr="127.0.0.1")
    except NetControlError:
        pass


class TestHostPortForwarderDaemon:
    """Verify end-to-end TCP relay, remapping, conflict errors, unexpose, and auto-cleanup."""

    def test_expose_remap_relay_and_unexpose_lifecycle(self, live_control_env):
        rdir = live_control_env["running_dir"]
        inst = live_control_env["instance"]
        echo_port = live_control_env["echo_port"]
        host_port = _free_tcp_port()

        assert list_instance_forwards(inst, running_dir=rdir) == []

        fwd = expose_instance_port(
            inst,
            echo_port,
            host_port=host_port,
            host_addr="127.0.0.1",
            sandbox_addr="127.0.0.1",
            running_dir=rdir,
        )
        assert fwd["host_port"] == host_port
        assert fwd["sandbox_port"] == echo_port
        assert fwd["host_label"] == f"127.0.0.1:{host_port}"

        fwd_sock = get_port_forward_socket_path(inst.instance_id, running_dir=rdir)
        assert stat.S_IMODE(fwd_sock.stat().st_mode) == 0o600

        # Relay multiple sequential connections over the forwarded host port
        for payload in (b"first-request", b"second-request"):
            with socket.create_connection(("127.0.0.1", host_port), timeout=2.0) as c:
                c.settimeout(2.0)
                c.sendall(payload)
                c.shutdown(socket.SHUT_WR)
                data = b""
                while True:
                    chunk = c.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                assert data == b"echo:" + payload

        active = list_instance_forwards(inst, running_dir=rdir)
        assert len(active) == 1
        assert active[0]["total_connections"] >= 2

        # Idempotent expose of same tuple succeeds
        fwd_again = expose_instance_port(
            inst,
            echo_port,
            host_port=host_port,
            host_addr="127.0.0.1",
            sandbox_addr="127.0.0.1",
            running_dir=rdir,
        )
        assert fwd_again["host_port"] == host_port

        # Unexpose closes listener and daemon auto-exits when last forward is removed
        removed = unexpose_instance_port(inst, sandbox_port=echo_port, running_dir=rdir)
        assert len(removed) == 1
        assert removed[0]["host_port"] == host_port

        deadline = time.monotonic() + 2.0
        while fwd_sock.exists() and time.monotonic() < deadline:
            time.sleep(0.03)
        assert not fwd_sock.exists()

        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", host_port), timeout=0.5)

    def test_host_port_in_use_returns_clear_error(self, live_control_env):
        rdir = live_control_env["running_dir"]
        inst = live_control_env["instance"]
        echo_port = live_control_env["echo_port"]

        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        busy_port = blocker.getsockname()[1]
        try:
            with pytest.raises(PortForwardError, match="already in use"):
                expose_instance_port(
                    inst,
                    echo_port,
                    host_port=busy_port,
                    host_addr="127.0.0.1",
                    running_dir=rdir,
                )
        finally:
            blocker.close()

    def test_unregister_stops_forwarder_daemon(self, live_control_env):
        rdir = live_control_env["running_dir"]
        inst = live_control_env["instance"]
        host_port = _free_tcp_port()

        expose_instance_port(inst, live_control_env["echo_port"], host_port=host_port, running_dir=rdir)
        fwd_sock = get_port_forward_socket_path(inst.instance_id, running_dir=rdir)
        assert fwd_sock.exists()

        unregister_running_instance(inst.instance_id, running_dir=rdir)
        assert not fwd_sock.exists()
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", host_port), timeout=0.5)


class TestBuiNetPortCli:
    """Verify `bui net ports|expose|unexpose` CLI commands and --persist."""

    def test_cli_expose_list_persist_and_unexpose(self, live_control_env, tmp_path, capsys):
        rdir = live_control_env["running_dir"]
        comp_root = tmp_path / "compartments"
        create_compartment("agents", policy="ai-cli", color="blue", base_dir=comp_root)

        echo_port = live_control_env["echo_port"]
        host_port = _free_tcp_port()

        cli.handle_net_command(
            ["expose", "agents", str(echo_port), "--host-port", str(host_port), "--persist"],
            running_dir=rdir,
            base_dir=comp_root,
        )
        out = capsys.readouterr().out
        assert f"127.0.0.1:{host_port}" in out
        assert "(persisted)" in out

        # Persisted to compartment.json as host:sandbox mapping
        comp = load_compartment("agents", base_dir=comp_root)
        assert f"{host_port}:{echo_port}" in comp.network.expose_ports

        # `bui net ports agents --json` includes live + static forwards
        cli.handle_net_command(["ports", "agents", "--json"], running_dir=rdir, base_dir=comp_root)
        data = json.loads(capsys.readouterr().out)
        assert len(data) == 1
        assert data[0]["live_forwards"][0]["host_port"] == host_port
        assert data[0]["static_forwards"][0]["sandbox_port"] == 9090

        # Unexpose + remove from compartment.json
        cli.handle_net_command(
            ["unexpose", "agents", str(echo_port), "--persist"],
            running_dir=rdir,
            base_dir=comp_root,
        )
        out2 = capsys.readouterr().out
        assert "stopped 1 live forward(s)" in out2
        assert "removed from compartment" in out2
        comp_after = load_compartment("agents", base_dir=comp_root)
        assert comp_after.network.expose_ports == []

    def test_cut_blocks_dial_and_forwarder_suspends_and_checks_pid_starttime(self, live_control_env):
        """Regression (#192): cut rejects port.dial, forwarder closes listeners/relays, PID reuse exits."""
        import asyncio

        from bui.core.net.port_forwarder import HostPortForwarderServer, _read_pid_starttime

        rdir = live_control_env["running_dir"]
        inst = live_control_env["instance"]
        ctrl = live_control_env["ctrl"]
        echo_port = live_control_env["echo_port"]
        net_sock = live_control_env["net_sock"]
        host_port = _free_tcp_port()

        # Expose live forward and verify it works while open
        expose_instance_port(inst, echo_port, host_port=host_port, running_dir=rdir)
        with socket.create_connection(("127.0.0.1", host_port), timeout=1.0) as s:
            s.sendall(b"before-cut")
            assert s.recv(1024) == b"echo:before-cut"

        # Cut network -> control_server rejects direct port.dial immediately
        ctrl.cut = True
        with pytest.raises(NetControlError, match="cut"):
            NetControlClient(net_sock).dial_port(echo_port, addr="127.0.0.1")

        # Forwarder watch loop detects cut and suspends listener
        deadline = time.monotonic() + 2.0
        suspended = False
        while time.monotonic() < deadline:
            fwds = list_instance_forwards(inst, running_dir=rdir)
            if fwds and fwds[0].get("suspended") is True:
                suspended = True
                break
            time.sleep(0.05)
        assert suspended is True
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", host_port), timeout=0.3)

        # Restore network -> listener rebinds automatically
        ctrl.cut = False
        deadline = time.monotonic() + 2.0
        resumed = False
        while time.monotonic() < deadline:
            fwds = list_instance_forwards(inst, running_dir=rdir)
            if fwds and fwds[0].get("suspended") is False:
                resumed = True
                break
            time.sleep(0.05)
        assert resumed is True
        with socket.create_connection(("127.0.0.1", host_port), timeout=1.0) as s:
            s.sendall(b"after-restore")
            assert s.recv(1024) == b"echo:after-restore"

        # Mismatched watch_pid_starttime causes HostPortForwarderServer to exit immediately
        real_start = _read_pid_starttime(live_control_env["stopper"].pid)
        assert real_start is not None
        mismatch_sock = rdir / "mismatch.fwd.sock"
        srv = HostPortForwarderServer(
            control_socket=mismatch_sock,
            net_socket=net_sock,
            watch_pid=live_control_env["stopper"].pid,
            watch_pid_starttime=real_start + 99999,
            exit_when_empty=False,
        )
        asyncio.run(asyncio.wait_for(srv.serve(), timeout=2.0))

    @pytest.mark.parametrize("host_addr,family", [("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)])
    def test_ipv4_and_ipv6_listener_lifecycle_state_machine_and_typed_client(
        self, live_control_env, tmp_path, host_addr, family
    ):
        """Regression (#271): unified IPv4/IPv6 listener factory, state transitions, busy port, and unexpose-during-relay."""
        import asyncio

        from bui.core.net.port_forward_client import PortForwardClient, PortForwardError
        from bui.core.net.port_forwarder import HostPortForwarderServer

        # Probe whether this host supports binding the target address family
        try:
            with socket.socket(family, socket.SOCK_STREAM) as probe:
                probe.bind((host_addr, 0))
                host_port = probe.getsockname()[1]
        except OSError:
            pytest.skip(f"Address family for {host_addr} unavailable on host")

        async def _run():
            ctl_sock = tmp_path / f"fwd-{family.name}.sock"
            srv = HostPortForwarderServer(
                control_socket=ctl_sock,
                net_socket=live_control_env["net_sock"],
                exit_when_empty=False,
                shutdown_timeout=0.4,
            )
            serve_task = asyncio.create_task(srv.serve())
            for _ in range(50):
                if ctl_sock.exists():
                    break
                await asyncio.sleep(0.01)

            loop = asyncio.get_running_loop()
            client = PortForwardClient(ctl_sock, timeout=2.0)
            echo_port = live_control_env["echo_port"]

            try:
                # 1. Busy port fails cleanly with consistent message on add
                busy = socket.socket(family, socket.SOCK_STREAM)
                busy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                busy.bind((host_addr, host_port))
                busy.listen(1)
                try:
                    with pytest.raises(PortForwardError, match="already in use"):
                        await loop.run_in_executor(
                            None,
                            lambda: client.expose_result(echo_port, host_port=host_port, host_addr=host_addr),
                        )
                finally:
                    busy.close()

                # 2. Expose succeeds, state is "active", and relay passes traffic
                add_res = await loop.run_in_executor(
                    None,
                    lambda: client.expose_result(echo_port, host_port=host_port, host_addr=host_addr),
                )
                assert add_res.ok is True
                assert add_res.forward is not None
                assert add_res.forward["state"] == "active"

                def _roundtrip(msg: bytes) -> bytes:
                    with socket.create_connection((host_addr, host_port), timeout=1.0) as conn:
                        conn.sendall(msg)
                        return conn.recv(1024)

                assert await loop.run_in_executor(None, _roundtrip, b"ping-v") == b"echo:ping-v"

                # 3. Pause transitions to "suspended"; squatting on port makes resume transition to "rebind_failed"
                pause_res = await loop.run_in_executor(None, client.pause_result)
                assert pause_res.suspended is True
                assert pause_res.incomplete is False
                assert pause_res.forwards[0]["state"] == "suspended"

                squatter = socket.socket(family, socket.SOCK_STREAM)
                squatter.bind((host_addr, host_port))
                squatter.listen(1)
                try:
                    bad_resume = await loop.run_in_executor(None, client.resume_result)
                    assert bad_resume.incomplete is True
                    assert bad_resume.forwards[0]["state"] == "rebind_failed"
                    assert "already in use" in bad_resume.forwards[0]["rebind_error"]
                finally:
                    squatter.close()

                # Re-resume succeeds and transitions back to "active"
                ok_resume = await loop.run_in_executor(None, client.resume_result)
                assert ok_resume.incomplete is False
                assert ok_resume.forwards[0]["state"] == "active"
                assert await loop.run_in_executor(None, _roundtrip, b"after-resume") == b"echo:after-resume"

                # 4. Unexpose during an active open connection drains cleanly and marks removed
                held_conn = await loop.run_in_executor(
                    None, lambda: socket.create_connection((host_addr, host_port), timeout=1.0)
                )
                try:
                    await asyncio.sleep(0.05)
                    unex_res = await loop.run_in_executor(
                        None,
                        lambda: client.unexpose_result(host_port=host_port, host_addr=host_addr),
                    )
                    assert unex_res.ok is True
                    assert unex_res.incomplete is False
                    assert unex_res.removed[0]["state"] == "removed"
                    assert unex_res.forwards == ()
                finally:
                    held_conn.close()
            finally:
                srv._stop_event.set()
                await serve_task

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# Port forwarder hardening, unexpose windows, and paused drain recovery (#231)
# ---------------------------------------------------------------------------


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

        with patch("bui.core.net.port_forwarder._query_net_cut_active", return_value=False):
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


class TestPortForwarderUnexposeWindowAndClientRebind:
    """#231: Concurrent status during unexpose sees incomplete=True; client surfaces failed rebind."""

    def test_concurrent_status_during_unexpose_and_client_failed_rebind(self, tmp_path):
        async def _run():
            ctl_sock = tmp_path / "fwd231.sock"
            net_sock = tmp_path / "net231.sock"
            net_sock.write_text("")
            srv = HostPortForwarderServer(
                control_socket=ctl_sock,
                net_socket=net_sock,
                exit_when_empty=False,
                shutdown_timeout=0.4,
            )
            serve_task = asyncio.create_task(srv.serve())
            for _ in range(50):
                if ctl_sock.exists():
                    break
                await asyncio.sleep(0.01)

            async def _req(payload: dict) -> dict:
                r, w = await asyncio.open_unix_connection(str(ctl_sock))
                w.write((json.dumps(payload) + "\n").encode())
                await w.drain()
                raw = await r.readline()
                w.close()
                return json.loads(raw.decode())

            async def _expose_free_port(sandbox_port: int) -> int:
                last_resp: dict = {}
                for _ in range(5):
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                        probe.bind(("127.0.0.1", 0))
                        cand = probe.getsockname()[1]
                    last_resp = await _req({"cmd": "expose", "sandbox_port": sandbox_port, "host_port": cand})
                    if last_resp.get("ok") is True:
                        return cand
                raise AssertionError(f"Failed to expose port for {sandbox_port}: {last_resp}")

            try:
                await _expose_free_port(9001)
                entry = next(iter(srv._forwards.values()))

                # 1. Delay cancellation cleanup during _remove_forward() -> concurrent status MUST see incomplete=True
                async def _delayed_cancel():
                    try:
                        await asyncio.sleep(10)
                    except asyncio.CancelledError:
                        await asyncio.sleep(0.12)

                t = asyncio.create_task(_delayed_cancel())
                entry.active_tasks.add(t)
                t.add_done_callback(entry.active_tasks.discard)

                unex_task = asyncio.create_task(_req({"cmd": "unexpose", "sandbox_port": 9001}))
                await asyncio.sleep(0.03)
                mid_status = await _req({"cmd": "status"})
                assert mid_status["incomplete"] is True, f"Missed in-flight unexpose drain: {mid_status}"
                unex_resp = await unex_task
                assert unex_resp["ok"] is True
                assert unex_resp["incomplete"] is False
                assert (await _req({"cmd": "status"}))["incomplete"] is False

                # 2. Client-level failed-rebind check: occupy port while paused, then resume via PortForwardClient
                port2 = await _expose_free_port(9002)
                loop = asyncio.get_running_loop()
                client = PortForwardClient(ctl_sock, timeout=2.0)
                pause_res = await loop.run_in_executor(None, client.pause_forwards)
                assert pause_res["incomplete"] is False

                # Squat on port2 so resume fails to rebind
                squatter = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                squatter.bind(("127.0.0.1", port2))
                squatter.listen(1)
                try:
                    resume_result = await loop.run_in_executor(None, client.resume_result)
                    assert resume_result.incomplete is True
                    assert not hasattr(client, "last_incomplete")
                    assert not hasattr(client, "last_response")
                    assert any(f.get("rebind_error") for f in resume_result.forwards)
                finally:
                    squatter.close()
            finally:
                srv._stop_event.set()
                await serve_task

        with patch("bui.core.net.port_forwarder._query_net_cut_active", return_value=False):
            asyncio.run(_run())


class TestPauseResumePersistentDrainAndCliPartialUnexpose:
    """#231: Timed-out pause drain stays incomplete across resume; CLI/lifecycle surface partial outcomes."""

    def test_timed_out_pause_drain_remains_incomplete_across_successful_resume(self, tmp_path):
        async def _run():
            ctl_sock = tmp_path / "fwd231_drain.sock"
            net_sock = tmp_path / "net231_drain.sock"
            net_sock.write_text("")
            srv = HostPortForwarderServer(
                control_socket=ctl_sock,
                net_socket=net_sock,
                exit_when_empty=False,
                shutdown_timeout=0.06,
            )
            serve_task = asyncio.create_task(srv.serve())
            for _ in range(50):
                if ctl_sock.exists():
                    break
                await asyncio.sleep(0.01)

            async def _req(payload: dict) -> dict:
                r, w = await asyncio.open_unix_connection(str(ctl_sock))
                w.write((json.dumps(payload) + "\n").encode())
                await w.drain()
                raw = await r.readline()
                w.close()
                return json.loads(raw.decode())

            release_old = asyncio.Event()
            try:
                for _ in range(5):
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                        probe.bind(("127.0.0.1", 0))
                        cand = probe.getsockname()[1]
                    resp = await _req({"cmd": "expose", "sandbox_port": 9101, "host_port": cand})
                    if resp.get("ok"):
                        break
                assert resp["ok"] is True
                entry = next(iter(srv._forwards.values()))

                async def _stubborn_relay():
                    try:
                        await asyncio.sleep(10)
                    except asyncio.CancelledError:
                        await release_old.wait()

                t = asyncio.create_task(_stubborn_relay())
                entry.active_tasks.add(t)
                t.add_done_callback(entry.active_tasks.discard)

                pause_resp = await _req({"cmd": "pause"})
                assert pause_resp["ok"] is True
                assert pause_resp["incomplete"] is True

                # Resume succeeds in rebinding the listener while the old draining task is still alive
                resume_resp = await _req({"cmd": "resume"})
                assert resume_resp["ok"] is True
                assert resume_resp["suspended"] is False
                assert resume_resp["incomplete"] is True, (
                    f"Resume cleared incomplete while old task was still draining: {resume_resp}"
                )
                assert (await _req({"cmd": "status"}))["incomplete"] is True

                # Once the old draining task finally finishes, status clears incomplete to False
                release_old.set()
                await asyncio.wait_for(t, timeout=1.0)
                await asyncio.sleep(0.02)
                assert (await _req({"cmd": "status"}))["incomplete"] is False
            finally:
                release_old.set()
                srv._stop_event.set()
                await serve_task

        with patch("bui.core.net.port_forwarder._query_net_cut_active", return_value=False):
            asyncio.run(_run())

    def test_cli_unexpose_and_lifecycle_surface_incomplete_forwarder_outcomes(self, tmp_path, capsys):
        import argparse
        from bui.cli.net import _cmd_unexpose
        from bui.core.runtime.lifecycle import _suspend_forwarder_best_effort

        inst = RunningInstance(
            instance_id="p231",
            compartment="dev",
            command=["app"],
            root_pid=12345,
            network_mode="full",
        )
        args = argparse.Namespace(port=9001, persist=False)
        incomplete_removed = PortForwardResult(
            ok=True,
            removed=(
                {
                    "host_addr": "127.0.0.1",
                    "sandbox_port": 9001,
                    "host_port": 9001,
                    "incomplete": True,
                    "drain_error": "Timed out draining active connections",
                },
            ),
            incomplete=True,
        )
        with patch("bui.cli.net.unexpose_instance_port_result", return_value=incomplete_removed):
            with pytest.raises(SystemExit) as exc_info:
                _cmd_unexpose([inst], args, running_dir=tmp_path, base_dir=tmp_path)
        assert exc_info.value.code == 2
        captured = capsys.readouterr()
        assert "stopped 1 live forward" in captured.out
        assert "Timed out draining active connections" in captured.err

        # Lifecycle helper surfaces partial resume outcome instead of silently discarding it
        partial_resp = {
            "ok": True,
            "incomplete": True,
            "forwards": [{"host_label": "127.0.0.1:9001", "rebind_error": "Address already in use"}],
        }
        with patch("bui.core.net.port_forwarder.suspend_instance_forwarder", return_value=partial_resp):
            got = _suspend_forwarder_best_effort("p231", paused=False, running_dir=tmp_path)
        assert got == partial_resp
        err = capsys.readouterr().err
        assert "completed partially" in err and "Address already in use" in err


class TestPausedDrainRecoveryAndUnreachableForwarder:
    """#231: Status clears incomplete after delayed drain finishes while paused; unreachable socket warns."""

    def test_status_clears_incomplete_while_staying_paused_after_delayed_relay_exits(self, tmp_path):
        async def _run():
            ctl_sock = tmp_path / "fwd231_stay_paused.sock"
            net_sock = tmp_path / "net231_stay_paused.sock"
            net_sock.write_text("")
            srv = HostPortForwarderServer(
                control_socket=ctl_sock,
                net_socket=net_sock,
                exit_when_empty=False,
                shutdown_timeout=0.06,
            )
            serve_task = asyncio.create_task(srv.serve())
            for _ in range(50):
                if ctl_sock.exists():
                    break
                await asyncio.sleep(0.01)

            async def _req(payload: dict) -> dict:
                r, w = await asyncio.open_unix_connection(str(ctl_sock))
                w.write((json.dumps(payload) + "\n").encode())
                await w.drain()
                raw = await r.readline()
                w.close()
                return json.loads(raw.decode())

            release_old = asyncio.Event()
            try:
                for _ in range(5):
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                        probe.bind(("127.0.0.1", 0))
                        cand = probe.getsockname()[1]
                    resp = await _req({"cmd": "expose", "sandbox_port": 9102, "host_port": cand})
                    if resp.get("ok"):
                        break
                assert resp["ok"] is True
                entry = next(iter(srv._forwards.values()))

                async def _delayed_relay():
                    try:
                        await asyncio.sleep(10)
                    except asyncio.CancelledError:
                        await release_old.wait()

                t = asyncio.create_task(_delayed_relay())
                entry.active_tasks.add(t)
                t.add_done_callback(entry.active_tasks.discard)

                pause_resp = await _req({"cmd": "pause"})
                assert pause_resp["ok"] is True
                assert pause_resp["suspended"] is True
                assert pause_resp["incomplete"] is True

                # Release the delayed relay WITHOUT resuming — status must clear incomplete=False while still paused!
                release_old.set()
                await asyncio.wait_for(t, timeout=1.0)
                await asyncio.sleep(0.02)

                st1 = await _req({"cmd": "status"})
                st2 = await _req({"cmd": "status"})
                for st in (st1, st2):
                    assert st["paused"] is True
                    assert st["forwards"][0]["active_connections"] == 0
                    assert st["incomplete"] is False, f"Stale incomplete while paused: {st}"
            finally:
                release_old.set()
                srv._stop_event.set()
                await serve_task

        with patch("bui.core.net.port_forwarder._query_net_cut_active", return_value=False):
            asyncio.run(_run())

    def test_unreachable_forwarder_socket_raises_and_warns_in_lifecycle(self, tmp_path, capsys):
        from bui.core.net.port_forwarder import (
            PortForwardError,
            get_port_forward_socket_path,
            suspend_instance_forwarder,
        )
        from bui.core.runtime.lifecycle import _suspend_forwarder_best_effort

        # Absent socket -> None, no warning
        assert suspend_instance_forwarder("absent231", paused=True, running_dir=tmp_path) is None
        assert _suspend_forwarder_best_effort("absent231", paused=True, running_dir=tmp_path) is None
        assert capsys.readouterr().err == ""

        # Existing Unix socket with NO listener -> real client raises PortForwardError, lifecycle warns!
        dead_sock_path = get_port_forward_socket_path("dead231", running_dir=tmp_path)
        dead_sock_path.parent.mkdir(parents=True, exist_ok=True)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.bind(str(dead_sock_path))
        finally:
            s.close()
        assert dead_sock_path.exists()

        with pytest.raises(PortForwardError):
            suspend_instance_forwarder("dead231", paused=True, running_dir=tmp_path)

        got = _suspend_forwarder_best_effort("dead231", paused=True, running_dir=tmp_path)
        assert got is None
        err = capsys.readouterr().err
        assert "Failed to pause live port forwarder" in err and "dead231" in err

    def test_manager_unexpose_surfaces_incomplete_relay_drain(self, tmp_path):
        """Regression (#271, #281): Manager unexpose_compartment_port surfaces incomplete relay drain."""
        from bui.core.net.port_forward_client import PortForwardResult
        from bui.core.runtime import InstanceSnapshot, RunningInstance
        from bui.manager.services import ManagerContext, unexpose_compartment_port
        from bui.manager.tabs.network_models import PortRow

        inst = RunningInstance(
            instance_id="pf1",
            compartment="work",
            command=["python3"],
            root_pid=12345,
            network_mode="filter",
        )
        snap = InstanceSnapshot(
            instance=inst,
            processes=[],
            process_tree=[],
            memory_bytes=0,
            status="running",
        )
        row = PortRow(
            proto="tcp",
            sandbox_port=80,
            sandbox_display="127.0.0.1:80",
            dial_address="127.0.0.1",
            process_label="http (12345)",
            instance_id="pf1",
            network_mode="filter",
            live_forward={"host_addr": "127.0.0.1", "host_port": 8080, "sandbox_port": 80},
            static_spec=None,
            persisted_spec=None,
        )
        ctx = ManagerContext(
            base_dir=tmp_path / "compartments",
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "policies",
        )
        incomplete_res = PortForwardResult(
            ok=True,
            removed=({"host_port": 8080, "sandbox_port": 80, "incomplete": True, "drain_error": "Timed out draining active connections"},),
            incomplete=True,
        )
        with patch("bui.manager.services.unexpose_instance_port_result", return_value=incomplete_res):
            svc_res = unexpose_compartment_port(None, [snap], row=row, persist=False, ctx=ctx)
        assert svc_res.ok is False
        assert "incomplete" in svc_res.status_message.lower()
        assert "Timed out draining active connections" in svc_res.status_message


# ---------------------------------------------------------------------------
# #225 & #221: Static pasta unexpose and SCM_RIGHTS hardening
# ---------------------------------------------------------------------------


class TestStaticPastaUnexpose:
    def _make_inst(self, tmp_path: Path, iid: str = "inst-1", comp: str = "web", sock: str | None = "ok") -> RunningInstance:
        return RunningInstance(
            instance_id=iid,
            root_pid=os.getpid(),
            compartment=comp,
            command=["true"],
            network_mode="filtered",
            net_control_socket=str(tmp_path / f"{iid}.sock") if sock else None,
        )

    def test_unexpose_static_only_warns_and_exits_nonzero(self, tmp_path, capsys):
        comp_root = tmp_path / "compartments"
        comp = create_compartment("web", policy="ai-cli", color="blue", base_dir=comp_root)
        from bui.core.compartments.storage import save_compartment

        comp.network.expose_ports = ["9090"]
        save_compartment(comp, base_dir=comp_root)

        inst = self._make_inst(tmp_path)
        mock_ctrl = MagicMock()
        mock_ctrl.status.return_value = {"ports": {"static_expose_ports": [9090]}}

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(
                net_cli,
                "unexpose_instance_port_result",
                side_effect=PortForwardNotFoundError("not found"),
            ),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
        ):
            with pytest.raises(SystemExit) as exc:
                net_cli.handle_net_command(
                    ["unexpose", "web", "9090", "--persist"],
                    running_dir=tmp_path,
                    base_dir=comp_root,
                )
        assert exc.value.code == 2
        captured = capsys.readouterr()
        assert "removed from compartment" in captured.out
        assert "static pasta forward" in captured.err
        assert "stop/restart" in captured.err
        assert load_compartment("web", base_dir=comp_root).network.expose_ports == []

    def test_unexpose_mixed_dynamic_and_static_exits_nonzero(self, tmp_path, capsys):
        inst = self._make_inst(tmp_path)
        mock_ctrl = MagicMock()
        mock_ctrl.status.return_value = {"ports": {"static_expose_ports": ["127.0.0.1:9090:9090"]}}

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(
                net_cli,
                "unexpose_instance_port_result",
                return_value=PortForwardResult(
                    ok=True,
                    removed=({"host_addr": "127.0.0.1", "host_port": 9090, "sandbox_port": 9090},),
                ),
            ),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
        ):
            with pytest.raises(SystemExit) as exc:
                net_cli.handle_net_command(
                    ["unexpose", "web", "9090"],
                    running_dir=tmp_path,
                    base_dir=tmp_path / "comp",
                )
        assert exc.value.code == 2
        captured = capsys.readouterr()
        assert "stopped 1 live forward(s)" in captured.out
        assert "still open as a launch-time static pasta forward" in captured.err

    def test_unexpose_unreachable_controller_exits_nonzero(self, tmp_path, capsys):
        inst = self._make_inst(tmp_path)
        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(
                net_cli,
                "unexpose_instance_port_result",
                side_effect=PortForwardNotFoundError("not found"),
            ),
            patch.object(
                net_cli,
                "connect_instance_net_control",
                side_effect=NetControlError("socket refused"),
            ),
        ):
            with pytest.raises(SystemExit) as exc:
                net_cli.handle_net_command(
                    ["unexpose", "web", "9090"],
                    running_dir=tmp_path,
                    base_dir=tmp_path / "comp",
                )
        assert exc.value.code == 2
        assert "Could not verify" in capsys.readouterr().err

    def test_unexpose_full_mode_without_control_socket_exits_zero(self, tmp_path, capsys):
        comp_root = tmp_path / "compartments"
        comp = create_compartment("hostnet", policy="ai-cli", color="blue", base_dir=comp_root)
        from bui.core.compartments.storage import save_compartment

        comp.network.expose_ports = ["9090"]
        save_compartment(comp, base_dir=comp_root)

        inst = RunningInstance(
            instance_id="full-1",
            root_pid=os.getpid(),
            compartment="hostnet",
            command=["true"],
            network_mode="full",
            net_control_socket=None,
        )
        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(
                net_cli,
                "unexpose_instance_port_result",
                side_effect=PortForwardNotFoundError("not found"),
            ),
        ):
            net_cli.handle_net_command(
                ["unexpose", "hostnet", "9090", "--persist"],
                running_dir=tmp_path,
                base_dir=comp_root,
            )
        captured = capsys.readouterr()
        assert "removed from compartment" in captured.out
        assert captured.err == ""
        assert load_compartment("hostnet", base_dir=comp_root).network.expose_ports == []

    def test_ports_table_lists_orphan_static_forwards(self, tmp_path, capsys):
        inst = self._make_inst(tmp_path)
        mock_ctrl = MagicMock()
        mock_ctrl.status.return_value = {"ports": {"static_expose_ports": [9090]}}

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "inspect_instance", return_value=SimpleNamespace(pids=[])),
            patch.object(net_cli, "inspect_instance_ports", return_value=[]),
            patch.object(net_cli, "list_instance_forwards", return_value=[]),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
        ):
            net_cli.handle_net_command(["ports", "web"], running_dir=tmp_path, base_dir=tmp_path)

        out = capsys.readouterr().out
        assert "sandbox:9090" in out
        assert "static, restart to remove" in out

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1" or not shutil.which("pasta"),
        reason="requires BUI_TEST_NETWORK=1 and pasta",
    )
    def test_live_pasta_static_forward_stays_open_until_restart(self, tmp_path, capsys):
        port = _free_tcp_port()
        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert py_bin
        comp_root = tmp_path / "compartments"
        comp = create_compartment("livestatic", policy="ai-cli", color="blue", base_dir=comp_root)
        from bui.core.compartments.storage import save_compartment

        comp.network.expose_ports = [f"127.0.0.1:{port}:{port}"]
        save_compartment(comp, base_dir=comp_root)

        srv_code = (
            "import socket\n"
            f"s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
            f"s.bind(('127.0.0.1', {port})); s.listen(5)\n"
            "while True:\n"
            "    c, _ = s.accept(); c.sendall(b'ok'); c.close()\n"
        )
        proc = subprocess.Popen(
            [
                "pasta",
                "--config-net",
                "--foreground",
                "--quiet",
                "--map-host-loopback", "none",
                "--host-lo-to-ns-lo",
                "-t", f"127.0.0.1/{port}",
                "-u", "none",
                "-T", "none",
                "-U", "none",
                "--",
                py_bin, "-c", srv_code,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 5.0
            connected = False
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.3) as c:
                        if c.recv(2) == b"ok":
                            connected = True
                            break
                except OSError:
                    time.sleep(0.05)
            assert connected, f"pasta static forward on port {port} did not come up"

            inst = self._make_inst(tmp_path, iid="live-1", comp="livestatic")
            mock_ctrl = MagicMock()
            mock_ctrl.status.return_value = {
                "ports": {"static_expose_ports": [f"127.0.0.1:{port}:{port}"]}
            }
            with (
                patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
                patch.object(
                    net_cli,
                    "unexpose_instance_port_result",
                    side_effect=PortForwardNotFoundError("not found"),
                ),
                patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
            ):
                with pytest.raises(SystemExit) as exc:
                    net_cli.handle_net_command(
                        ["unexpose", "livestatic", str(port), "--persist"],
                        running_dir=tmp_path,
                        base_dir=comp_root,
                    )
            assert exc.value.code == 2
            assert load_compartment("livestatic", base_dir=comp_root).network.expose_ports == []

            # Still listening until pasta restarts
            with socket.create_connection(("127.0.0.1", port), timeout=0.5) as c:
                assert c.recv(2) == b"ok"

            # With missing controller + listening row, `bui net ports` must say unknown (NOT 'not exposed')
            from bui.core.runtime.ports import ListeningPort

            inst_no_ctrl = self._make_inst(tmp_path, iid="live-noctrl", comp="livestatic", sock=None)
            lp = ListeningPort(
                proto="tcp",
                address="127.0.0.1",
                port=port,
                inode=1,
                instance_id=inst_no_ctrl.instance_id,
                network_mode="filtered",
                pid=123,
                ns_pid=1,
                process_name="srv",
                cmdline="srv",
            )
            with (
                patch.object(net_cli, "get_running_instances_for", return_value=[inst_no_ctrl]),
                patch.object(net_cli, "inspect_instance", return_value=SimpleNamespace(pids=[123])),
                patch.object(net_cli, "inspect_instance_ports", return_value=[lp]),
                patch.object(net_cli, "list_instance_forwards", return_value=[]),
            ):
                net_cli.handle_net_command(["ports", "livestatic"], running_dir=tmp_path, base_dir=comp_root)
            cap_nc = capsys.readouterr()
            assert "not exposed" not in cap_nc.out
            assert "unknown (static unavailable)" in cap_nc.out
            assert "unavailable" in cap_nc.err
            with socket.create_connection(("127.0.0.1", port), timeout=0.5) as c:
                assert c.recv(2) == b"ok"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)

        # After pasta stops (restart without removed persisted port), host port is closed
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=0.3)

    def test_ports_displays_both_live_and_static_mappings_and_reports_unavailable_state(self, tmp_path, capsys):
        import json as _json

        inst = self._make_inst(tmp_path)
        mock_ctrl = MagicMock()
        mock_ctrl.status.return_value = {"ports": {"static_expose_ports": ["127.0.0.1:9010:9000"]}}
        live_fwds = [{"host_addr": "127.0.0.1", "host_port": 9020, "host_label": "127.0.0.1:9020", "sandbox_port": 9000}]

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "inspect_instance", return_value=SimpleNamespace(pids=[])),
            patch.object(net_cli, "inspect_instance_ports", return_value=[]),
            patch.object(net_cli, "list_instance_forwards", return_value=live_fwds),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
        ):
            net_cli.handle_net_command(["ports", "web"], running_dir=tmp_path, base_dir=tmp_path)
        out = capsys.readouterr().out
        assert "9010" in out
        assert "9020" in out
        assert "(live)" in out
        assert "(static" in out

        # Unavailable controller with no other rows must warn and report in JSON
        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "inspect_instance", return_value=SimpleNamespace(pids=[])),
            patch.object(net_cli, "inspect_instance_ports", return_value=[]),
            patch.object(net_cli, "list_instance_forwards", return_value=[]),
            patch.object(net_cli, "connect_instance_net_control", side_effect=NetControlError("refused")),
        ):
            net_cli.handle_net_command(["ports", "web"], running_dir=tmp_path, base_dir=tmp_path)
        captured = capsys.readouterr()
        assert "No listening ports or active forwards" not in captured.out
        assert "unavailable" in captured.err

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "inspect_instance", return_value=SimpleNamespace(pids=[])),
            patch.object(net_cli, "inspect_instance_ports", return_value=[]),
            patch.object(net_cli, "list_instance_forwards", return_value=[]),
            patch.object(net_cli, "connect_instance_net_control", side_effect=NetControlError("refused")),
        ):
            net_cli.handle_net_command(["ports", "web", "--json"], running_dir=tmp_path, base_dir=tmp_path)
        data = _json.loads(capsys.readouterr().out)
        assert data[0]["static_state"] == "unavailable"
        assert "refused" in data[0]["static_error"]

        # Listening row + unavailable controller must print unknown (NOT 'not exposed')
        from bui.core.runtime.ports import ListeningPort

        lp = ListeningPort(
            proto="tcp",
            address="127.0.0.1",
            port=9000,
            inode=1,
            instance_id=inst.instance_id,
            network_mode="filtered",
            pid=123,
            ns_pid=1,
            process_name="srv",
            cmdline="srv",
        )
        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "inspect_instance", return_value=SimpleNamespace(pids=[123])),
            patch.object(net_cli, "inspect_instance_ports", return_value=[lp]),
            patch.object(net_cli, "list_instance_forwards", return_value=[]),
            patch.object(net_cli, "connect_instance_net_control", side_effect=NetControlError("refused")),
        ):
            net_cli.handle_net_command(["ports", "web"], running_dir=tmp_path, base_dir=tmp_path)
        cap_lp = capsys.readouterr()
        assert "not exposed" not in cap_lp.out
        assert "unknown (static unavailable)" in cap_lp.out
        assert "unavailable" in cap_lp.err

    def test_unexpose_multi_instance_preserves_second_forwarder_timeout(self, tmp_path, capsys):
        inst1 = self._make_inst(tmp_path, iid="inst-1")
        inst2 = self._make_inst(tmp_path, iid="inst-2")
        mock_ctrl = MagicMock()
        mock_ctrl.status.return_value = {"ports": {"static_expose_ports": []}}

        def _fake_unexpose(inst, **_kw):
            if inst.instance_id == "inst-1":
                return PortForwardResult(
                    ok=True,
                    removed=({"host_addr": "127.0.0.1", "host_port": 9090, "sandbox_port": 9090},),
                )
            raise PortForwardError("timed out contacting forwarder")

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst1, inst2]),
            patch.object(net_cli, "unexpose_instance_port_result", side_effect=_fake_unexpose),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
        ):
            with pytest.raises(SystemExit) as exc:
                net_cli.handle_net_command(["unexpose", "web", "9090"], running_dir=tmp_path, base_dir=tmp_path)
        assert exc.value.code == 2
        captured = capsys.readouterr()
        assert "stopped 1 live forward(s)" in captured.out
        assert "inst-2" in captured.err
        assert "timed out" in captured.err

    def test_unexpose_transport_timeout_does_not_fallback_to_host_port(self, tmp_path, capsys):
        """Regression (#225): a transport error on sandbox_port must not fall back to host_port and claim success."""
        inst = self._make_inst(tmp_path, iid="inst-timeout")
        mock_ctrl = MagicMock()
        mock_ctrl.status.return_value = {"ports": {"static_expose_ports": []}}
        calls: list[dict] = []

        def _fake_unexpose(_inst, **kw):
            calls.append(dict(kw))
            if kw.get("sandbox_port") is not None:
                raise PortForwardError("timed out contacting forwarder")
            # Simulate P->P listener that would succeed on host_port fallback while Q->P stays open
            return PortForwardResult(
                ok=True,
                removed=(
                    {
                        "host_addr": "127.0.0.1",
                        "host_port": kw.get("host_port"),
                        "sandbox_port": kw.get("host_port"),
                    },
                ),
            )

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "unexpose_instance_port_result", side_effect=_fake_unexpose),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
        ):
            with pytest.raises(SystemExit) as exc:
                net_cli.handle_net_command(["unexpose", "web", "8080"], running_dir=tmp_path, base_dir=tmp_path)
        assert exc.value.code == 2
        assert len(calls) == 1
        assert calls[0].get("sandbox_port") == 8080
        assert calls[0].get("host_port") is None
        captured = capsys.readouterr()
        assert "stopped " not in captured.out
        assert "Could not check or stop live port forwarder" in captured.err
        assert "timed out" in captured.err

    def test_unexpose_persist_targets_only_selected_rule_handles_fallback_timeout_ambiguity_and_persist_error(
        self, tmp_path, capsys
    ):
        """Regression (#292): exact (bind_addr, host_port, sandbox_port) unpersist across live, fallback, timeout, static, saved-only, and error paths."""
        from bui.core.compartments import CompartmentError
        from bui.core.compartments.storage import save_compartment

        comp_root = tmp_path / "compartments"
        comp = create_compartment("intro", policy="untrusted", color="blue", base_dir=comp_root)
        comp.network.expose_ports = [
            "18080:8080",
            "8080:9000",
            "127.0.0.2:18080:8080",
        ]
        save_compartment(comp, base_dir=comp_root)

        inst = self._make_inst(tmp_path, iid="intro-1", comp="intro")
        mock_ctrl = MagicMock()
        mock_ctrl.status.return_value = {"ports": {"static_expose_ports": []}}

        # 1. Live removal of 127.0.0.1:18080 -> sandbox:8080 preserves 8080:9000 AND 127.0.0.2:18080:8080
        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(
                net_cli,
                "unexpose_instance_port_result",
                return_value=PortForwardResult(
                    ok=True,
                    removed=({"host_addr": "127.0.0.1", "host_port": 18080, "sandbox_port": 8080},),
                ),
            ),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
        ):
            net_cli.handle_net_command(
                ["unexpose", "intro", "8080", "--persist"],
                running_dir=tmp_path,
                base_dir=comp_root,
            )
        out = capsys.readouterr().out
        assert "stopped 1 live forward(s)" in out
        assert "removed from compartment" in out
        assert load_compartment("intro", base_dir=comp_root).network.expose_ports == [
            "8080:9000",
            "127.0.0.2:18080:8080",
        ]

        # 2. Definite miss on sandbox_port falls back to host_port and removes only that exact bind_addr/ports rule
        comp = load_compartment("intro", base_dir=comp_root)
        comp.network.expose_ports = ["8080:9000", "127.0.0.2:8080:9000"]
        save_compartment(comp, base_dir=comp_root)
        fallback_calls: list[dict] = []

        def _miss_then_hit(_inst, **kw):
            fallback_calls.append(dict(kw))
            if kw.get("sandbox_port") is not None:
                raise PortForwardNotFoundError("no sandbox port 8080")
            return PortForwardResult(
                ok=True,
                removed=({"host_addr": "127.0.0.1", "host_port": 8080, "sandbox_port": 9000},),
            )

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "unexpose_instance_port_result", side_effect=_miss_then_hit),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
        ):
            net_cli.handle_net_command(
                ["unexpose", "intro", "8080", "--persist"],
                running_dir=tmp_path,
                base_dir=comp_root,
            )
        capsys.readouterr()
        assert len(fallback_calls) == 2
        assert fallback_calls[0].get("sandbox_port") == 8080
        assert fallback_calls[1].get("host_port") == 8080
        assert load_compartment("intro", base_dir=comp_root).network.expose_ports == [
            "127.0.0.2:8080:9000"
        ]

        # 3. Timeout leaves saved rules intact (never falls back or wipes saved entries)
        comp = load_compartment("intro", base_dir=comp_root)
        comp.network.expose_ports = ["18080:8080", "8080:9000"]
        save_compartment(comp, base_dir=comp_root)
        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(
                net_cli,
                "unexpose_instance_port_result",
                side_effect=PortForwardError("timed out"),
            ),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
            pytest.raises(SystemExit) as exc,
        ):
            net_cli.handle_net_command(
                ["unexpose", "intro", "8080", "--persist"],
                running_dir=tmp_path,
                base_dir=comp_root,
            )
        assert exc.value.code == 2
        capsys.readouterr()
        assert load_compartment("intro", base_dir=comp_root).network.expose_ports == [
            "18080:8080",
            "8080:9000",
        ]

        # 4. Static-only rule removes only the selected static rule and preserves 8080:9000
        mock_ctrl_static = MagicMock()
        mock_ctrl_static.status.return_value = {
            "ports": {"static_expose_ports": ["127.0.0.1:18080:8080", "127.0.0.1:8080:9000"]}
        }
        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(
                net_cli,
                "unexpose_instance_port_result",
                side_effect=PortForwardNotFoundError("not live"),
            ),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl_static),
            pytest.raises(SystemExit) as exc,
        ):
            net_cli.handle_net_command(
                ["unexpose", "intro", "8080", "--persist"],
                running_dir=tmp_path,
                base_dir=comp_root,
            )
        assert exc.value.code == 2
        capsys.readouterr()
        assert load_compartment("intro", base_dir=comp_root).network.expose_ports == ["8080:9000"]

        # 5. Saved-only rules: unambiguous removes only sandbox match; ambiguous refuses to guess
        comp = load_compartment("intro", base_dir=comp_root)
        comp.network.expose_ports = ["18080:8080", "8080:9000"]
        save_compartment(comp, base_dir=comp_root)
        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(
                net_cli,
                "unexpose_instance_port_result",
                side_effect=PortForwardNotFoundError("not live"),
            ),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
        ):
            net_cli.handle_net_command(
                ["unexpose", "intro", "8080", "--persist"],
                running_dir=tmp_path,
                base_dir=comp_root,
            )
        capsys.readouterr()
        assert load_compartment("intro", base_dir=comp_root).network.expose_ports == ["8080:9000"]

        comp = load_compartment("intro", base_dir=comp_root)
        comp.network.expose_ports = ["127.0.0.1:18080:8080", "127.0.0.2:18080:8080"]
        save_compartment(comp, base_dir=comp_root)
        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(
                net_cli,
                "unexpose_instance_port_result",
                side_effect=PortForwardNotFoundError("not live"),
            ),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
            pytest.raises(SystemExit) as exc,
        ):
            net_cli.handle_net_command(
                ["unexpose", "intro", "8080", "--persist"],
                running_dir=tmp_path,
                base_dir=comp_root,
            )
        assert exc.value.code == 2
        assert "Multiple saved port forwards match port 8080" in capsys.readouterr().err
        assert load_compartment("intro", base_dir=comp_root).network.expose_ports == [
            "18080:8080",
            "127.0.0.2:18080:8080",
        ]

        # 6. Live success + persistence failure reports BOTH outcomes clearly
        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(
                net_cli,
                "unexpose_instance_port_result",
                return_value=PortForwardResult(
                    ok=True,
                    removed=({"host_addr": "127.0.0.1", "host_port": 18080, "sandbox_port": 8080},),
                ),
            ),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
            patch(
                "bui.core.net.port_selection.update_compartment",
                side_effect=CompartmentError("read-only metadata"),
            ),
            pytest.raises(SystemExit) as exc,
        ):
            net_cli.handle_net_command(
                ["unexpose", "intro", "8080", "--persist"],
                running_dir=tmp_path,
                base_dir=comp_root,
            )
        assert exc.value.code == 2
        both = capsys.readouterr()
        assert "stopped 1 live forward(s)" in both.out
        assert "Failed to update saved port forwards" in both.err
        assert "read-only metadata" in both.err

    def test_execute_with_pasta_excludes_skipped_busy_port_from_control_state(self, tmp_path, monkeypatch):
        import json as _json
        from bui.core.net import pasta_exec

        busy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        busy_sock.bind(("127.0.0.1", 0))
        busy_sock.listen(1)
        busy_port = int(busy_sock.getsockname()[1])
        free_port = _free_tcp_port()
        try:
            cfg = SandboxConfig(command=["true"])
            cfg.network.share_net = True
            cfg.network.network_mode = "filter"
            cfg.network.bind_resolv_conf = False
            cfg.network.expose_ports = [f"127.0.0.1:{busy_port}:{busy_port}", f"127.0.0.1:{free_port}:{free_port}"]

            net_tmp = tmp_path / "bui-net-busy"
            net_tmp.mkdir()
            ctrl_sock = tmp_path / "net.sock"
            from bui.core.net import secrets_handoff

            monkeypatch.setattr(secrets_handoff, "create_private_helper_dir", lambda prefix="": net_tmp)
            monkeypatch.setattr(pasta_exec, "pasta_supports_scoped_auto", lambda: False)
            monkeypatch.setattr(
                pasta_exec,
                "validate_filtering_requirements",
                lambda _f: ("/sbin/iptables", "/sbin/ip6tables", False),
            )
            captured_state: dict = {}

            def _capture_run(*_a, **_k):
                state_file = net_tmp / "net_state.json"
                if state_file.exists():
                    captured_state.update(_json.loads(state_file.read_text(encoding="utf-8")))
                return 0

            monkeypatch.setattr(pasta_exec, "_run_without_pty", _capture_run)
            monkeypatch.setattr(pasta_exec, "_run_with_pty", _capture_run)

            pasta_exec.execute_with_pasta(
                cfg,
                None,
                lambda *_: ["bwrap", "--", "true"],
                quiet=True,
                net_control_socket=ctrl_sock,
            )
            assert captured_state.get("expose_ports") == [f"127.0.0.1:{free_port}:{free_port}"]
        finally:
            busy_sock.close()


def _serve_once(
    sock_path: Path,
    payload_bytes: bytes,
    send_fds: list[int],
) -> tuple[threading.Thread, list[Exception]]:
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(1)
    errors: list[Exception] = []

    def _run() -> None:
        try:
            conn, _ = srv.accept()
            with conn:
                conn.recv(4096)
                ancdata = []
                if send_fds:
                    ancdata.append(
                        (socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", send_fds).tobytes())
                    )
                conn.sendmsg([payload_bytes], ancdata)
        except Exception as exc:
            errors.append(exc)
        finally:
            srv.close()

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return t, errors


class TestScmRightsHardening:
    def test_both_clients_return_non_inheritable_socket(self, tmp_path):
        for label in ("control", "forwarder"):
            sock_path = tmp_path / f"{label}.sock"
            a, b = socket.socketpair()
            try:
                t, errs = _serve_once(sock_path, b'{"ok": true}\n', [b.fileno()])
                if label == "control":
                    got = NetControlClient(sock_path).dial_port(8080, addr="127.0.0.1")
                else:
                    got = _dial_via_net_socket(sock_path, 8080, "127.0.0.1")
                with got:
                    assert got.get_inheritable() is False
                    got.sendall(b"ping")
                    assert a.recv(4) == b"ping"
                t.join(timeout=2.0)
                assert not errs
            finally:
                a.close()
                b.close()

    @pytest.mark.parametrize(
        ("label", "payload", "num_fds"),
        [
            ("malformed_json", b"{not-json\n", 1),
            ("truncated_no_newline", b'{"ok": true}', 1),
            ("error_response", b'{"ok": false, "error": "denied"}\n', 1),
            ("extra_fds", b'{"ok": true}\n', 2),
            ("zero_fds", b'{"ok": true}\n', 0),
        ],
    )
    def test_error_paths_reject_and_never_leak_fds(self, tmp_path, label, payload, num_fds):
        pairs = [socket.socketpair() for _ in range(num_fds)]
        try:
            send_fds = [b.fileno() for _a, b in pairs]
            for client_kind in ("control", "forwarder"):
                sock_path = tmp_path / f"{label}-{client_kind}.sock"
                baseline = _open_fd_count()
                t, errs = _serve_once(sock_path, payload, send_fds)
                if client_kind == "control":
                    with pytest.raises(NetControlError):
                        NetControlClient(sock_path).dial_port(8080, addr="127.0.0.1")
                else:
                    with pytest.raises(OSError):
                        _dial_via_net_socket(sock_path, 8080, "127.0.0.1")
                t.join(timeout=2.0)
                assert not errs
                assert _open_fd_count() == baseline
        finally:
            for a, b in pairs:
                a.close()
                b.close()

    def test_port_forwarder_remains_stdlib_only_under_isolated_mode(self):
        script = Path("src/bui/core/net/port_forwarder.py").resolve()
        res = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                (
                    "import importlib.util, sys; "
                    f"spec = importlib.util.spec_from_file_location('pf', {str(script)!r}); "
                    "mod = importlib.util.module_from_spec(spec); "
                    "sys.modules['pf'] = mod; "
                    "spec.loader.exec_module(mod); "
                    "assert hasattr(mod, 'recv_scm_rights_socket'); "
                    "assert not any(k == 'bui' or k.startswith('bui.') for k in sys.modules)"
                ),
            ],
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, res.stderr


class TestUnexposeAmbiguousLiveAndTimeoutPersist292:
    """#292: Exercise real HostPortForwarderServer ambiguous multi-bind removal and controller-timeout persistence."""

    def test_ambiguous_real_forwarder_refuses_to_stop_both_and_disambiguates_with_bind(
        self, tmp_path, capsys
    ):
        """Real HostPortForwarderServer with 127.0.0.1:P and 127.0.0.2:P -> sandbox:8080:
        bare `unexpose intro 8080 --persist` must stop NEITHER listener and leave saved rules intact;
        passing `--bind 127.0.0.1` stops and unpersists ONLY 127.0.0.1."""
        import threading
        from bui.core.compartments.storage import save_compartment
        from bui.core.net.port_forwarder import HostPortForwarderServer
        from bui.core.net.port_forward_client import get_port_forward_socket_path

        comp_root = tmp_path / "compartments"
        rdir = tmp_path / "running"
        rdir.mkdir()
        p1 = _free_tcp_port()

        comp = create_compartment("intro", policy="untrusted", color="blue", base_dir=comp_root)
        comp.network.expose_ports = [
            f"127.0.0.1:{p1}:8080",
            f"127.0.0.2:{p1}:8080",
            "8080:9000",
        ]
        save_compartment(comp, base_dir=comp_root)

        ctrl_sock = rdir / "intro-live.net.sock"
        ctrl_sock.write_text("", encoding="utf-8")
        inst = RunningInstance(
            instance_id="intro-live",
            compartment="intro",
            command=["/bin/sleep", "60"],
            root_pid=os.getpid(),
            network_mode="filter",
            net_control_socket=str(ctrl_sock),
        )
        fwd_sock = get_port_forward_socket_path(inst.instance_id, running_dir=rdir)

        server = HostPortForwarderServer(
            control_socket=fwd_sock,
            net_socket=ctrl_sock,
            watch_pid=os.getpid(),
            exit_when_empty=False,
        )
        ready = threading.Event()
        loop_holder: list[asyncio.AbstractEventLoop] = []

        def _run_server() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            loop_holder.append(loop)

            async def _main() -> None:
                with patch("bui.core.net.port_forwarder._query_net_cut_active", return_value=False):
                    task = asyncio.create_task(server.serve())
                    for _ in range(100):
                        if fwd_sock.exists():
                            break
                        await asyncio.sleep(0.02)
                    ready.set()
                    await task

            try:
                loop.run_until_complete(_main())
            finally:
                loop.close()

        thread = threading.Thread(target=_run_server, daemon=True)
        thread.start()
        assert ready.wait(timeout=5.0)

        mock_ctrl = MagicMock()
        mock_ctrl.status.return_value = {"ports": {"static_expose_ports": []}}

        try:
            client = PortForwardClient(fwd_sock, timeout=3.0)
            client.expose(8080, host_port=p1, host_addr="127.0.0.1")
            client.expose(8080, host_port=p1, host_addr="127.0.0.2")
            assert len(client.list_forwards()) == 2

            # 1. Ambiguous bare port: MUST NOT stop either live listener AND MUST preserve all saved rules
            with (
                patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
                patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
                pytest.raises(SystemExit) as exc,
            ):
                net_cli.handle_net_command(
                    ["unexpose", "intro", "8080", "--persist"],
                    running_dir=rdir,
                    base_dir=comp_root,
                )
            assert exc.value.code == 2
            captured = capsys.readouterr()
            assert "Multiple active port forwards match" in captured.err
            assert len(client.list_forwards()) == 2
            assert load_compartment("intro", base_dir=comp_root).network.expose_ports == [
                f"{p1}:8080",
                f"127.0.0.2:{p1}:8080",
                "8080:9000",
            ]

            # 2. Explicit --bind 127.0.0.1 stops & unpersists ONLY 127.0.0.1, leaving 127.0.0.2 and 8080:9000
            with (
                patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
                patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
            ):
                net_cli.handle_net_command(
                    ["unexpose", "intro", "8080", "--bind", "127.0.0.1", "--persist"],
                    running_dir=rdir,
                    base_dir=comp_root,
                )
            out = capsys.readouterr().out
            assert "stopped 1 live forward(s)" in out
            assert "removed from compartment" in out
            remaining_live = client.list_forwards()
            assert len(remaining_live) == 1
            assert remaining_live[0]["host_addr"] == "127.0.0.2"
            assert load_compartment("intro", base_dir=comp_root).network.expose_ports == [
                f"127.0.0.2:{p1}:8080",
                "8080:9000",
            ]
        finally:
            try:
                PortForwardClient(fwd_sock, timeout=1.0).request({"cmd": "shutdown"})
            except Exception:
                pass
            thread.join(timeout=3.0)

    def test_live_removal_followed_by_controller_timeout_preserves_saved_rules(self, tmp_path, capsys):
        """Regression (#292): when live unexpose succeeds but static-forward controller check times out,
        CLI reports the live stop, warns, exits 2, and leaves saved compartment rules untouched."""
        from bui.core.compartments.storage import save_compartment

        comp_root = tmp_path / "compartments"
        comp = create_compartment("intro", policy="untrusted", color="blue", base_dir=comp_root)
        comp.network.expose_ports = ["18080:8080", "8080:9000"]
        save_compartment(comp, base_dir=comp_root)

        ctrl_sock = tmp_path / "intro-t.net.sock"
        ctrl_sock.write_text("", encoding="utf-8")
        inst = RunningInstance(
            instance_id="intro-t",
            compartment="intro",
            command=["/bin/sleep", "60"],
            root_pid=os.getpid(),
            network_mode="filter",
            net_control_socket=str(ctrl_sock),
        )
        mock_ctrl = MagicMock()
        mock_ctrl.status.side_effect = NetControlError("controller status timed out")

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(
                net_cli,
                "unexpose_instance_port_result",
                return_value=PortForwardResult(
                    ok=True,
                    removed=({"host_addr": "127.0.0.1", "host_port": 18080, "sandbox_port": 8080},),
                ),
            ),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
            pytest.raises(SystemExit) as exc,
        ):
            net_cli.handle_net_command(
                ["unexpose", "intro", "8080", "--persist"],
                running_dir=tmp_path,
                base_dir=comp_root,
            )

        assert exc.value.code == 2
        captured = capsys.readouterr()
        assert "stopped 1 live forward(s)" in captured.out
        assert "removed from compartment" not in captured.out
        assert "saved rules were not modified" in captured.err
        assert load_compartment("intro", base_dir=comp_root).network.expose_ports == [
            "18080:8080",
            "8080:9000",
        ]


class TestPortForwarderPeerVerification308:
    """Regression (#308 / H-04): port_forwarder.py enforces fail-closed SO_PEERCRED verification."""

    def test_verify_control_peer_unit_cases(self, monkeypatch):
        import struct
        from bui.core.net import port_forwarder

        class FakeSock:
            def __init__(self, pid: int, uid: int, gid: int = 0):
                self._creds = struct.pack("3i", pid, uid, gid)

            def getsockopt(self, level, optname, buflen):
                return self._creds

        my_uid = os.getuid()
        my_pid = os.getpid()

        # Host peer passes
        assert port_forwarder._verify_control_peer(FakeSock(my_pid, my_uid)) is True

        # None socket, pid <= 0, wrong UID fail closed
        assert port_forwarder._verify_control_peer(None) is False
        assert port_forwarder._verify_control_peer(FakeSock(0, my_uid)) is False
        assert port_forwarder._verify_control_peer(FakeSock(my_pid, my_uid + 1)) is False

        # Missing SO_PEERCRED fails closed
        monkeypatch.setattr(port_forwarder.socket, "SO_PEERCRED", None, raising=False)
        assert port_forwarder._verify_control_peer(FakeSock(my_pid, my_uid)) is False
        monkeypatch.undo()

        # Mismatched userns fails closed
        orig_readlink = os.readlink

        def _fake_readlink(p):
            if str(p).startswith(f"/proc/{my_pid}/ns/user"):
                return "user:[8888888888]"
            return orig_readlink(p)

        with patch.object(port_forwarder.os, "readlink", side_effect=_fake_readlink):
            assert port_forwarder._verify_control_peer(FakeSock(my_pid, my_uid)) is False

        # Mismatched root mount fails closed
        with patch.object(
            port_forwarder,
            "_read_root_mount_identity",
            side_effect=lambda who: ("0:1", "/", "ext4", "/dev/root") if who == "self" else ("0:99", "/newroot", "tmpfs", "tmpfs"),
        ):
            assert port_forwarder._verify_control_peer(FakeSock(my_pid, my_uid)) is False

        # bwrap ancestor fails closed
        with patch.object(port_forwarder, "_has_bwrap_ancestor", return_value=True):
            assert port_forwarder._verify_control_peer(FakeSock(my_pid, my_uid)) is False

        # Foreign bui-*.scope fails closed
        with patch.object(
            port_forwarder,
            "_read_bui_cgroup_scopes",
            side_effect=lambda who: set() if who == "self" else {"bui-other-9999.scope"},
        ):
            assert port_forwarder._verify_control_peer(FakeSock(my_pid, my_uid)) is False

    @pytest.mark.asyncio
    async def test_port_forwarder_drops_untrusted_peer_connection(self, tmp_path):
        from bui.core.net import port_forwarder
        from bui.core.net.port_forwarder import HostPortForwarderServer

        fwd_sock = tmp_path / "fwd.sock"
        net_sock = tmp_path / "net.sock"
        net_sock.write_text("", encoding="utf-8")

        server = HostPortForwarderServer(
            control_socket=fwd_sock,
            net_socket=net_sock,
            watch_pid=os.getpid(),
            exit_when_empty=False,
        )
        serve_task = asyncio.create_task(server.serve())
        try:
            for _ in range(100):
                if fwd_sock.exists():
                    break
                await asyncio.sleep(0.02)
            assert fwd_sock.exists()

            with patch.object(port_forwarder, "_verify_control_peer", return_value=False):
                reader, writer = await asyncio.open_unix_connection(str(fwd_sock))
                try:
                    writer.write(b'{"cmd": "status"}\n')
                    await writer.drain()
                    data = await asyncio.wait_for(reader.read(4096), timeout=2.0)
                except (ConnectionResetError, BrokenPipeError):
                    data = b""
                finally:
                    writer.close()
                assert data == b""
        finally:
            server._stop_event.set()
            await asyncio.wait_for(serve_task, timeout=3.0)
