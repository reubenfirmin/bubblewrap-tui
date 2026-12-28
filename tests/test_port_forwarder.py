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
    expose_instance_port,
    get_port_forward_socket_path,
    list_instance_forwards,
    stop_instance_forwarder,
    unexpose_instance_port,
)
from bui.core.runtime import RunningInstance, register_running_instance, unregister_running_instance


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
    inst = RunningInstance(
        instance_id="inst1",
        compartment="agents",
        command=["node", "server.js"],
        root_pid=stopper.pid,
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
