"""Lifecycle and branch-coverage tests for port forwarder & control server (#229, #278)."""

from __future__ import annotations

import array
import asyncio
import json
import os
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

from bui.core.net.control import NetControlClient
from bui.core.net.control_server import (
    LiveNetController,
    _is_local_netns_address,
    _parse_pid_token,
    _read_pid_starttime,
    main as control_server_main,
    serve_control_socket,
)
from bui.core.net.port_forwarder import (
    HostPortForwarderServer,
    PortForwardClient,
    PortForwardError,
    PortForwardNotFoundError,
    _pid_alive,
    _query_net_cut_active,
    _read_pid_starttime as fwd_read_pid_starttime,
    ensure_port_forwarder,
    expose_instance_port,
    get_port_forward_socket_path,
    list_instance_forwards,
    recv_scm_rights_socket,
    stop_instance_forwarder,
    suspend_instance_forwarder,
    unexpose_instance_port,
)
from bui.core.runtime import RunningInstance, register_running_instance
from helpers.dns import (
    PrefixEchoServer as _PrefixEchoServer,
    fd_count as _fd_count,
    free_port as _free_port,
    wait_for as _wait_for,
)


class TestPortForwarderAndControlServerLifecycle:
    """In-process async lifecycle + isolated daemon crash/restart + branch coverage."""

    def test_inprocess_forwarder_expose_remap_cut_resume_and_unexpose(self, tmp_path: Path) -> None:
        rdir = tmp_path / "running"
        rdir.mkdir()
        net_sock = rdir / "inst.net.sock"
        fwd_sock = rdir / "inst.fwd.sock"
        echo1 = _PrefixEchoServer(b"e1:")
        echo2 = _PrefixEchoServer(b"e2:")
        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            initial_state={"expose_ports": [9090]},
            dry_run=True,
        )
        stopper = subprocess.Popen(["/bin/sleep", "30"])
        ctl_thread = threading.Thread(
            target=serve_control_socket,
            args=(net_sock, ctrl),
            kwargs={"watch_pid": stopper.pid},
            daemon=True,
        )
        ctl_thread.start()
        try:
            def _ctl_ready() -> bool:
                try:
                    return bool(NetControlClient(net_sock, timeout=0.5).status().get("ok"))
                except Exception:
                    return False

            assert _wait_for(_ctl_ready, timeout=2.0)
            net_client = NetControlClient(net_sock)

            async def _await_for(pred, timeout: float = 2.0, interval: float = 0.02) -> bool:
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    if pred():
                        return True
                    await asyncio.sleep(interval)
                return bool(pred())

            async def _exercise() -> None:
                async def _await_for(pred, timeout: float = 2.0) -> bool:
                    deadline = time.monotonic() + timeout
                    while time.monotonic() < deadline:
                        if pred():
                            return True
                        await asyncio.sleep(0.02)
                    return bool(pred())

                srv = HostPortForwarderServer(
                    control_socket=fwd_sock,
                    net_socket=net_sock,
                    watch_pid=stopper.pid,
                    exit_when_empty=True,
                    max_connections=2,
                )
                task = asyncio.create_task(srv.serve())
                try:
                    for _ in range(100):
                        if fwd_sock.exists():
                            break
                        await asyncio.sleep(0.02)
                    assert fwd_sock.exists()

                    def _req(payload: dict) -> dict:
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                            s.settimeout(2.0)
                            s.connect(str(fwd_sock))
                            s.sendall((json.dumps(payload) + "\n").encode())
                            return json.loads(s.recv(65536).split(b"\n", 1)[0].decode())

                    async def req(payload: dict) -> dict:
                        return await asyncio.get_running_loop().run_in_executor(None, _req, payload)

                    # Validation & error branches
                    assert (await req({"cmd": "bogus"}))["ok"] is False
                    assert (await req({"cmd": "expose", "sandbox_port": True}))["ok"] is False
                    assert (await req({"cmd": "expose", "sandbox_port": "abc"}))["ok"] is False
                    assert (await req({"cmd": "expose", "sandbox_port": 70000}))["ok"] is False
                    assert (await req({"cmd": "expose", "sandbox_port": 80, "host_addr": "bad"}))["ok"] is False
                    assert (await req({"cmd": "expose", "sandbox_port": 80, "sandbox_addr": "bad"}))["ok"] is False
                    assert (await req({"cmd": "unexpose", "sandbox_port": 12345}))["ok"] is False

                    # Invalid JSON over raw socket
                    def _send_raw_bad() -> dict:
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                            s.settimeout(2.0)
                            s.connect(str(fwd_sock))
                            s.sendall(b"{not-json\n")
                            return json.loads(s.recv(4096).split(b"\n", 1)[0].decode())

                    assert (await asyncio.get_running_loop().run_in_executor(None, _send_raw_bad))["ok"] is False

                    # Expose IPv4 + duplicate idempotent + conflict + EADDRINUSE
                    hport1 = _free_port()
                    r1 = await req({"cmd": "expose", "sandbox_port": echo1.port, "host_port": hport1})
                    assert r1["ok"] is True
                    assert (await req({"cmd": "expose", "sandbox_port": echo1.port, "host_port": hport1}))["ok"] is True
                    assert (await req({"cmd": "expose", "sandbox_port": echo2.port, "host_port": hport1}))["ok"] is False

                    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    blocker.bind(("127.0.0.1", 0))
                    blocker.listen(1)
                    bport = blocker.getsockname()[1]
                    try:
                        assert (await req({"cmd": "expose", "sandbox_port": echo1.port, "host_port": bport}))["ok"] is False
                    finally:
                        blocker.close()

                    # Expose IPv6 [::1]
                    hv6 = _free_port("::1")
                    rv6 = await req({"cmd": "expose", "sandbox_port": echo1.port, "host_port": hv6, "host_addr": "::1"})
                    assert rv6["ok"] is True
                    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as cv6:
                        cv6.settimeout(2.0)
                        cv6.connect(("::1", hv6))
                        cv6.sendall(b"v6")
                        assert await asyncio.get_running_loop().run_in_executor(None, cv6.recv, 64) == b"e1:v6"

                    # Persistent existing + new connection; max_connections=2 drops 3rd
                    r_a, w_a = await asyncio.open_connection("127.0.0.1", hport1)
                    w_a.write(b"one")
                    await w_a.drain()
                    assert await asyncio.wait_for(r_a.readexactly(6), timeout=2.0) == b"e1:one"

                    r_b, w_b = await asyncio.open_connection("127.0.0.1", hport1)
                    w_b.write(b"two")
                    await w_b.drain()
                    assert await asyncio.wait_for(r_b.readexactly(6), timeout=2.0) == b"e1:two"

                    r_c, w_c = await asyncio.open_connection("127.0.0.1", hport1)
                    assert await asyncio.wait_for(r_c.read(16), timeout=2.0) == b""
                    w_c.close()

                    # Remap hport1 from echo1 -> echo2 while existing conn open
                    w_b.close()
                    unex = await req({"cmd": "unexpose", "host_port": hport1, "host_addr": "127.0.0.1"})
                    assert unex["ok"] is True
                    assert await asyncio.wait_for(r_a.read(16), timeout=2.0) == b""
                    w_a.close()

                    remap = await req({"cmd": "expose", "sandbox_port": echo2.port, "host_port": hport1})
                    assert remap["ok"] is True
                    r_new, w_new = await asyncio.open_connection("127.0.0.1", hport1)
                    try:
                        w_new.write(b"hi")
                        await w_new.drain()
                        assert await asyncio.wait_for(r_new.readexactly(5), timeout=2.0) == b"e2:hi"

                        # Network cut via control_server suspends forwarder & severs active connection.
                        # Keep w_new open across BOTH Cut AND Restore so listener recovery is proven
                        # not to wait for the pre-cut client to close its socket (#229/#231).
                        await asyncio.get_running_loop().run_in_executor(None, net_client.cut_network)
                        assert await _await_for(lambda: srv._net_cut is True, timeout=2.0)
                        assert await asyncio.wait_for(r_new.read(16), timeout=2.0) == b""
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                            probe.settimeout(0.3)
                            assert probe.connect_ex(("127.0.0.1", hport1)) != 0
                        assert (await req({"cmd": "expose", "sandbox_port": echo1.port, "host_port": _free_port()}))["ok"] is False

                        # Network restore rebinds listener even while pre-cut w_new remains open.
                        # Wait until _sync_suspension() finishes rebinding the target listener (#231).
                        await asyncio.get_running_loop().run_in_executor(None, net_client.restore_network)
                        restored = await _await_for(
                            lambda: (
                                srv._net_cut is False
                                and not srv.is_suspended
                                and any(
                                    e.host_port == hport1 and e.server is not None and not e.rebind_error
                                    for e in srv._forwards.values()
                                )
                            ),
                            timeout=2.0,
                        )
                        assert restored, (
                            f"Forwarder listener on {hport1} did not finish rebinding after Restore: "
                            f"net_cut={srv._net_cut}, suspended={srv.is_suspended}, "
                            f"incomplete={srv._has_incomplete_transitions()}, forwards={srv.list_forwards()}"
                        )
                        r_res, w_res = await asyncio.open_connection("127.0.0.1", hport1)
                        w_res.write(b"ok")
                        await w_res.drain()
                        assert await asyncio.wait_for(r_res.readexactly(5), timeout=2.0) == b"e2:ok"
                        w_res.close()
                    finally:
                        w_new.close()

                    # Manual pause + port steal triggers rebind_error cleanly; release + resume recovers
                    assert (await req({"cmd": "pause"}))["suspended"] is True
                    thief = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    thief.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    thief.bind(("127.0.0.1", hport1))
                    thief.listen(1)
                    try:
                        await req({"cmd": "resume"})
                        st = await req({"cmd": "status"})
                        e_match = [f for f in st["forwards"] if f["host_port"] == hport1][0]
                        assert "rebind_error" in e_match
                    finally:
                        thief.close()
                    await req({"cmd": "pause"})
                    await req({"cmd": "resume"})
                    st2 = await req({"cmd": "status"})
                    e_match2 = [f for f in st2["forwards"] if f["host_port"] == hport1][0]
                    assert "rebind_error" not in e_match2

                    # Unexpose remaining forwards -> exit_when_empty stops server & unlinks socket
                    assert (await req({"cmd": "unexpose", "sandbox_port": echo2.port}))["ok"] is True
                    assert (await req({"cmd": "unexpose", "sandbox_port": echo1.port}))["ok"] is True
                    await asyncio.wait_for(task, timeout=2.0)
                    assert not fwd_sock.exists()
                finally:
                    srv._stop_event.set()
                    if not task.done():
                        await asyncio.wait_for(task, timeout=2.0)

            asyncio.run(_exercise())
        finally:
            stopper.terminate()
            stopper.wait(timeout=2.0)
            ctl_thread.join(timeout=2.0)
            echo1.stop()
            echo2.stop()

    def test_two_port_cut_restore_pause_rebind_and_bounded_drain(self, tmp_path: Path) -> None:
        """Regression (#231): two open clients across Cut, pause/resume-while-cut, Restore, unexpose, and drain timeout."""
        rdir = tmp_path / "running"
        rdir.mkdir()
        net_sock = rdir / "inst231.net.sock"
        fwd_sock = rdir / "inst231.fwd.sock"
        echo1 = _PrefixEchoServer(b"p1:")
        echo2 = _PrefixEchoServer(b"p2:")
        ctrl = LiveNetController(initial_state={}, dry_run=True)
        stopper = subprocess.Popen(["/bin/sleep", "30"])
        ctl_thread = threading.Thread(
            target=serve_control_socket,
            args=(net_sock, ctrl),
            kwargs={"watch_pid": stopper.pid},
            daemon=True,
        )
        ctl_thread.start()
        try:
            assert _wait_for(lambda: net_sock.exists(), timeout=2.0)
            net_client = NetControlClient(net_sock, timeout=2.0)

            async def _exercise() -> None:
                async def _await_for(pred, timeout: float = 2.0) -> bool:
                    deadline = time.monotonic() + timeout
                    while time.monotonic() < deadline:
                        if pred():
                            return True
                        await asyncio.sleep(0.02)
                    return bool(pred())

                srv = HostPortForwarderServer(
                    control_socket=fwd_sock,
                    net_socket=net_sock,
                    watch_pid=stopper.pid,
                    exit_when_empty=False,
                    shutdown_timeout=0.05,
                )
                task = asyncio.create_task(srv.serve())

                async def req(payload: dict) -> dict:
                    r, w = await asyncio.open_unix_connection(str(fwd_sock))
                    try:
                        w.write((json.dumps(payload) + "\n").encode("utf-8"))
                        await w.drain()
                        line = await asyncio.wait_for(r.readline(), timeout=2.0)
                        return json.loads(line.decode("utf-8"))
                    finally:
                        w.close()

                w1 = None
                w2 = None
                try:
                    assert await _await_for(lambda: fwd_sock.exists(), timeout=2.0)
                    hport1 = _free_port()
                    hport2 = _free_port()
                    assert (await req({"cmd": "expose", "sandbox_port": echo1.port, "host_port": hport1}))["ok"] is True
                    assert (await req({"cmd": "expose", "sandbox_port": echo2.port, "host_port": hport2}))["ok"] is True

                    r1, w1 = await asyncio.open_connection("127.0.0.1", hport1)
                    r2, w2 = await asyncio.open_connection("127.0.0.1", hport2)
                    w1.write(b"a")
                    w2.write(b"b")
                    await asyncio.gather(w1.drain(), w2.drain())
                    assert await asyncio.wait_for(r1.readexactly(4), timeout=2.0) == b"p1:a"
                    assert await asyncio.wait_for(r2.readexactly(4), timeout=2.0) == b"p2:b"

                    # Cut suspends both listeners & closes both active relays while w1/w2 remain unclosed.
                    await asyncio.get_running_loop().run_in_executor(None, net_client.cut_network)
                    assert await _await_for(lambda: srv._net_cut is True, timeout=2.0)
                    assert await asyncio.wait_for(r1.read(16), timeout=2.0) == b""
                    assert await asyncio.wait_for(r2.read(16), timeout=2.0) == b""
                    st_cut = await req({"cmd": "status"})
                    assert st_cut["suspended"] is True and st_cut["incomplete"] is False
                    for hp in (hport1, hport2):
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                            probe.settimeout(0.3)
                            assert probe.connect_ex(("127.0.0.1", hp)) != 0

                    # Pause + resume while still cut MUST keep both listeners suspended.
                    p_resp = await req({"cmd": "pause"})
                    assert p_resp["suspended"] is True and p_resp["incomplete"] is False
                    r_resp = await req({"cmd": "resume"})
                    assert r_resp["suspended"] is True and r_resp["incomplete"] is False

                    # Restore rebinds BOTH ports without closing w1 or w2.
                    await asyncio.get_running_loop().run_in_executor(None, net_client.restore_network)
                    assert await _await_for(lambda: srv._net_cut is False, timeout=2.0)
                    st_res = await req({"cmd": "status"})
                    assert st_res["suspended"] is False and st_res["incomplete"] is False
                    for hp, msg, expected in ((hport1, b"x", b"p1:x"), (hport2, b"y", b"p2:y")):
                        rn, wn = await asyncio.open_connection("127.0.0.1", hp)
                        wn.write(msg)
                        await wn.drain()
                        assert await asyncio.wait_for(rn.readexactly(4), timeout=2.0) == expected
                        wn.close()

                    # Explicit unexpose on hport1 while client is open closes it; hport2 keeps working.
                    ru, wu = await asyncio.open_connection("127.0.0.1", hport1)
                    wu.write(b"z")
                    await wu.drain()
                    assert await asyncio.wait_for(ru.readexactly(4), timeout=2.0) == b"p1:z"
                    assert (await req({"cmd": "unexpose", "host_port": hport1}))["ok"] is True
                    assert await asyncio.wait_for(ru.read(16), timeout=2.0) == b""
                    wu.close()

                    # Rebind failure surfaces rebind_error & incomplete=True; releasing recovers cleanly.
                    assert (await req({"cmd": "pause"}))["suspended"] is True
                    thief = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    thief.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    thief.bind(("127.0.0.1", hport2))
                    thief.listen(1)
                    try:
                        res_fail = await req({"cmd": "resume"})
                        assert res_fail["incomplete"] is True
                        assert any("rebind_error" in f for f in res_fail["forwards"])
                    finally:
                        thief.close()
                    await req({"cmd": "pause"})
                    res_ok = await req({"cmd": "resume"})
                    assert res_ok["incomplete"] is False

                    # Bounded drain timeout reports drain_error & incomplete=True without hanging control.
                    entry2 = next(iter(srv._forwards.values()))
                    stuck_release = asyncio.Event()

                    async def _stuck_task() -> None:
                        while not stuck_release.is_set():
                            try:
                                await asyncio.sleep(1.0)
                            except asyncio.CancelledError:
                                await stuck_release.wait()

                    stuck = asyncio.create_task(_stuck_task())
                    entry2.active_tasks.add(stuck)
                    try:
                        t0 = time.monotonic()
                        p_to = await req({"cmd": "pause"})
                        assert time.monotonic() - t0 < 1.0
                        assert p_to["incomplete"] is True
                        assert any("drain_error" in f for f in p_to["forwards"])
                        # Status remains responsive immediately even with a timed-out drain.
                        assert (await req({"cmd": "status"}))["incomplete"] is True
                    finally:
                        stuck_release.set()
                        entry2.active_tasks.discard(stuck)
                        await asyncio.gather(stuck, return_exceptions=True)

                    await req({"cmd": "shutdown"})
                    await asyncio.wait_for(task, timeout=2.0)
                finally:
                    for w in (w1, w2):
                        if w is not None:
                            w.close()
                    srv._stop_event.set()
                    if not task.done():
                        await asyncio.wait_for(task, timeout=2.0)

            asyncio.run(_exercise())
        finally:
            stopper.terminate()
            stopper.wait(timeout=2.0)
            ctl_thread.join(timeout=2.0)
            echo1.stop()
            echo2.stop()

    def test_daemon_crash_restart_failed_launches_and_static_port_not_found(self, tmp_path: Path) -> None:
        rdir = tmp_path / "running"
        rdir.mkdir()
        net_sock = rdir / "inst2.net.sock"
        echo = _PrefixEchoServer(b"d:")
        ctrl = LiveNetController(initial_state={"expose_ports": [9090]}, dry_run=True)
        stopper = subprocess.Popen(["/bin/sleep", "30"])
        ctl_thread = threading.Thread(
            target=serve_control_socket,
            args=(net_sock, ctrl),
            kwargs={"watch_pid": stopper.pid},
            daemon=True,
        )
        ctl_thread.start()
        inst = RunningInstance(
            instance_id="inst2",
            compartment="web",
            command=["python3"],
            root_pid=stopper.pid,
            network_mode="filter",
            net_control_socket=str(net_sock),
        )
        register_running_instance(inst, running_dir=rdir)
        try:
            def _ctl_ready() -> bool:
                try:
                    return bool(NetControlClient(net_sock, timeout=0.5).status().get("ok"))
                except Exception:
                    return False

            assert _wait_for(_ctl_ready, timeout=2.0)
            assert NetControlClient(net_sock).status()["ports"]["static_expose_ports"] == [9090]
            with pytest.raises(PortForwardNotFoundError):
                unexpose_instance_port(inst, sandbox_port=9090, running_dir=rdir)
            assert list_instance_forwards(inst, running_dir=rdir) == []

            # Spawn real python3 -I forwarder daemon, expose, suspend, resume
            hport = _free_port()
            fwd = expose_instance_port(inst, echo.port, host_port=hport, running_dir=rdir)
            assert fwd["host_port"] == hport
            suspend_instance_forwarder(inst.instance_id, paused=True, running_dir=rdir)
            suspend_instance_forwarder(inst.instance_id, paused=False, running_dir=rdir)

            # Simulate daemon crash leaving stale socket file -> ensure_port_forwarder recovers
            fwd_sock = get_port_forward_socket_path(inst.instance_id, running_dir=rdir)
            stale_bytes = fwd_sock
            assert stale_bytes.exists()
            stop_instance_forwarder(inst.instance_id, running_dir=rdir)
            assert _wait_for(lambda: not fwd_sock.exists(), timeout=2.0)
            stale_bytes.write_text("")  # stale regular file mimicking dead socket
            client = ensure_port_forwarder(inst, running_dir=rdir)
            assert client.list_forwards() == []
            hport2 = _free_port()
            while hport2 == hport:
                hport2 = _free_port()
            client.expose(echo.port, host_port=hport2)
            with socket.create_connection(("127.0.0.1", hport2), timeout=2.0) as c:
                c.sendall(b"ok")
                assert c.recv(64) == b"d:ok"
            stop_instance_forwarder(inst.instance_id, running_dir=rdir)

            # Failed launch branches
            no_sock_inst = RunningInstance(
                instance_id="nosock", compartment="x", command=["true"], root_pid=stopper.pid, net_control_socket=None
            )
            with pytest.raises(PortForwardError, match="does not have a live network control socket"):
                ensure_port_forwarder(no_sock_inst, running_dir=rdir)
            missing_sock_inst = RunningInstance(
                instance_id="miss", compartment="x", command=["true"], root_pid=stopper.pid, net_control_socket=str(tmp_path / "nope.sock")
            )
            with pytest.raises(PortForwardError, match="not found"):
                ensure_port_forwarder(missing_sock_inst, running_dir=rdir)

            dead_proc = MagicMock()
            dead_proc.poll.return_value = 1
            dead_proc.returncode = 1
            with patch("bui.core.net.port_forwarder.subprocess.Popen", return_value=dead_proc):
                with pytest.raises(PortForwardError, match="prematurely"):
                    ensure_port_forwarder(inst, running_dir=rdir)

            hang_proc = MagicMock()
            hang_proc.poll.return_value = None
            with patch("bui.core.net.port_forwarder.subprocess.Popen", return_value=hang_proc):
                with pytest.raises(PortForwardError, match="Timed out"):
                    ensure_port_forwarder(inst, running_dir=rdir, startup_timeout=0.1)

            # Helper predicates
            assert fwd_read_pid_starttime(0) is None
            assert fwd_read_pid_starttime(99999999) is None
            assert _pid_alive(0) is True
            assert _pid_alive(99999999) is False
            assert _query_net_cut_active(tmp_path / "missing.sock") is None
            assert PortForwardClient(tmp_path / "missing.sock").socket_path.name == "missing.sock"
            with pytest.raises(PortForwardError):
                PortForwardClient(tmp_path / "missing.sock").list_forwards()
        finally:
            stop_instance_forwarder(inst.instance_id, running_dir=rdir)
            stopper.terminate()
            stopper.wait(timeout=2.0)
            ctl_thread.join(timeout=2.0)
            echo.stop()

    @pytest.mark.parametrize(
        "mode",
        ["missing", "empty", "bad_json", "not_dict", "ok_false", "zero_fds", "two_fds"],
    )
    def test_recv_scm_rights_socket_closes_all_fds_on_every_error(self, tmp_path: Path, mode: str) -> None:
        if mode == "missing":
            fds_before = _fd_count()
            with pytest.raises(OSError):
                recv_scm_rights_socket(tmp_path / "nope.sock", {"cmd": "port.dial"})
            assert _fd_count() == fds_before
            return

        fds_before = _fd_count()
        sock_path = tmp_path / f"scm-{mode}.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(1)

        def _respond() -> None:
            conn, _ = srv.accept()
            with conn:
                conn.recv(4096)
                if mode == "empty":
                    return
                if mode == "bad_json":
                    conn.sendall(b"{bad\n")
                elif mode == "not_dict":
                    conn.sendall(b"[]\n")
                elif mode == "ok_false":
                    conn.sendall(b'{"ok": false, "error": "denied"}\n')
                elif mode == "zero_fds":
                    conn.sendall(b'{"ok": true}\n')
                elif mode == "two_fds":
                    a, b = socket.socketpair()
                    try:
                        conn.sendmsg(
                            [b'{"ok": true}\n'],
                            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [a.fileno(), b.fileno()]))],
                        )
                    finally:
                        a.close()
                        b.close()

        t = threading.Thread(target=_respond, daemon=True)
        t.start()
        try:
            with pytest.raises(OSError):
                recv_scm_rights_socket(sock_path, {"cmd": "port.dial"}, timeout=1.0)
        finally:
            t.join(timeout=2.0)
            srv.close()
        assert _fd_count() == fds_before

    def test_control_server_policy_rollback_dial_and_main_branches(self, tmp_path: Path) -> None:
        assert _parse_pid_token("123:456") == (123, 456)
        assert _parse_pid_token("123") == (123, None)
        for bad in ("0", "abc", "1:x", "0:5"):
            with pytest.raises(ValueError):
                _parse_pid_token(bad)
        assert _read_pid_starttime(0) is None
        assert _read_pid_starttime(99999999) is None
        assert _is_local_netns_address("127.0.0.1") is True
        assert _is_local_netns_address("198.51.100.1") is False

        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=tmp_path / "rules.json",
            dns_pid_file=tmp_path / "dns.pid",
            dry_run=True,
        )
        assert ctrl._ipt_restore_cmd(False) is None or isinstance(ctrl._ipt_restore_cmd(False), list)

        # dial_local_port error branches
        with pytest.raises(ValueError, match="protocol"):
            ctrl.dial_local_port({"proto": "udp", "port": 80})
        with pytest.raises(ValueError, match="Invalid port"):
            ctrl.dial_local_port({"port": True})
        with pytest.raises(ValueError, match="range"):
            ctrl.dial_local_port({"port": 70000})
        with pytest.raises(ValueError, match="non-local"):
            ctrl.dial_local_port({"addr": "198.51.100.1", "port": 80})
        with pytest.raises(OSError):
            ctrl.dial_local_port({"addr": "::", "port": _free_port()})

        # Non-atomic _apply_family_rules fallback when iptables-restore missing
        with patch.object(ctrl, "_ipt_restore_cmd", return_value=None):
            ctrl._apply_family_rules(False, keep_cut=False)
            assert any("-P" in c and "DROP" in c for c in ctrl.applied_commands)
            assert any("-P" in c and "ACCEPT" in c for c in ctrl.applied_commands)

        # _signal_dns_proxy error branches (non-dry-run)
        live_ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=tmp_path / "live_rules.json",
            dns_pid_file=tmp_path / "live_dns.pid",
            dry_run=False,
            dns_ack_timeout=0.05,
        )
        with pytest.raises(RuntimeError, match="missing"):
            live_ctrl._signal_dns_proxy(signal.SIGHUP)
        live_ctrl.dns_pid_file.write_text("bad-token")
        with pytest.raises(RuntimeError, match="Invalid"):
            live_ctrl._signal_dns_proxy(signal.SIGHUP)
        live_ctrl.dns_pid_file.write_text(f"{os.getpid()}")
        with pytest.raises(RuntimeError, match="starttime"):
            live_ctrl._signal_dns_proxy(signal.SIGHUP)
        live_ctrl.dns_pid_file.write_text(f"{os.getpid()}:999999999")
        with pytest.raises(RuntimeError, match="mismatch"):
            live_ctrl._signal_dns_proxy(signal.SIGHUP)

        # _apply_firewall rollback -> unresolved policy blocks edits until policy.reconcile
        with (
            patch.object(live_ctrl, "_engage_killswitch_guard", return_value=True),
            patch.object(live_ctrl, "_apply_family_rules", side_effect=[RuntimeError("ipt fail"), RuntimeError("rb fail"), RuntimeError("rb fail")]),
            patch.object(live_ctrl, "_rollback_dns_rules_verified", return_value=False),
        ):
            r = live_ctrl.handle_request({"cmd": "firewall.reload", "ip_mode": "blacklist", "ip_cidrs": ["10.0.0.0/8"]})
            assert r["ok"] is False
            assert live_ctrl._policy_unresolved is True
        blocked = live_ctrl.handle_request({"cmd": "dns.block", "host": "a.com"})
        assert blocked["ok"] is False and "unresolved" in blocked["error"]
        with (
            patch.object(live_ctrl, "_apply_family_rules"),
            patch.object(live_ctrl, "_write_dns_rules_and_reload"),
            patch.object(live_ctrl, "_release_killswitch_guard", return_value=True),
        ):
            rec = live_ctrl.handle_request({"cmd": "policy.reconcile"})
            assert rec["ok"] is True and rec["policy_unresolved"] is False

        # control_server.main() with --init-state (dns_servers fallback) + --cleanup-dir
        cleanup_dir = tmp_path / "cleanup-me"
        cleanup_dir.mkdir()
        token_file = tmp_path / "main.net.token"
        token_file.write_text("test-lifecycle-token-123\n", encoding="utf-8")
        token_file.chmod(0o600)
        init_state = tmp_path / "init.json"
        init_state.write_text(
            json.dumps({
                "dns_servers": [["169.254.53.53", 53]],
                "auth_token_file": str(token_file),
            })
        )
        csock = tmp_path / "main.net.sock"
        child = subprocess.Popen(["/bin/sleep", "0.2"])
        reaper = threading.Thread(target=child.wait, daemon=True)
        reaper.start()
        try:
            control_server_main([
                "--socket", str(csock),
                "--watch-pid", str(child.pid),
                "--init-state", str(init_state),
                "--cleanup-dir", str(cleanup_dir),
                "--dry-run",
            ])
        finally:
            reaper.join(timeout=2.0)
        assert not init_state.exists()
        assert not token_file.exists()
        assert not csock.exists()
        assert not cleanup_dir.exists()


class TestPortForwarderFailClosedAndLimitOverrun:
    """Verify consecutive cut-query failure fail-closed suspension and LimitOverrunError handling (#385)."""

    def test_port_forwarder_fails_closed_after_consecutive_cut_query_failures_and_handles_limit_overrun(
        self, tmp_path
    ):
        import asyncio
        from unittest.mock import MagicMock, patch
        from bui.core.net.port_forwarder import HostPortForwarderServer

        async def _run() -> None:
            net_sock = tmp_path / "inst.net.sock"
            net_sock.write_text("sock", encoding="utf-8")
            ctl_sock = tmp_path / "inst.fwd.sock"
            srv = HostPortForwarderServer(
                control_socket=ctl_sock,
                net_socket=net_sock,
                max_cut_query_failures=2,
            )
            calls = 0

            def _fake_query(_path):
                nonlocal calls
                calls += 1
                if calls >= 3:
                    srv._stop_event.set()
                return None

            with (
                patch("bui.core.net.port_forwarder._query_net_cut_active", side_effect=_fake_query),
                patch("bui.core.net.port_forwarder.asyncio.sleep", return_value=None),
            ):
                await srv._watch_loop()
            assert srv._net_cut is True

            bad_reader = MagicMock()
            bad_reader.readline = MagicMock(side_effect=asyncio.LimitOverrunError("too long", 0))
            writer = MagicMock()
            writer.get_extra_info.return_value = MagicMock()
            with patch("bui.core.net.port_forwarder._verify_control_peer", return_value=True):
                await srv._handle_control_client(bad_reader, writer)
            writer.close.assert_called_once()

        asyncio.run(_run())

    def test_serve_fails_closed_when_initial_cut_state_is_unknown_316(self, tmp_path):
        """#316: An unavailable initial cut query (None) leaves HostPortForwarderServer suspended until confirmed open."""
        import asyncio
        from unittest.mock import patch
        from bui.core.net.port_forwarder import HostPortForwarderServer

        async def _run() -> None:
            net_sock = tmp_path / "init-unknown.net.sock"
            net_sock.write_text("sock", encoding="utf-8")
            ctl_sock = tmp_path / "init-unknown.fwd.sock"
            srv = HostPortForwarderServer(
                control_socket=ctl_sock,
                net_socket=net_sock,
                max_cut_query_failures=2,
            )
            responses = iter([None, None, False])
            observed_states: list[bool] = []

            def _fake_query(_path):
                val = next(responses, False)
                observed_states.append(srv._net_cut)
                return val

            async def _fake_sleep(_delay):
                if srv._net_cut is False:
                    srv._stop_event.set()

            with (
                patch("bui.core.net.port_forwarder._query_net_cut_active", side_effect=_fake_query),
                patch("bui.core.net.port_forwarder.asyncio.sleep", side_effect=_fake_sleep),
            ):
                await srv.serve()

            # Before first watch-loop poll (after initial None in serve()), _net_cut MUST be True
            assert len(observed_states) >= 3
            assert observed_states[1] is True
            assert observed_states[2] is True
            # Once confirmed False, _net_cut transitions to open (False)
            assert srv._net_cut is False

        asyncio.run(_run())
