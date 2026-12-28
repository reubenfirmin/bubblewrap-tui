"""Textual pilot tests for live Network tab and dashboard kill-switch (T13)."""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
from textual.widgets import Button, Checkbox, DataTable, Static, TabbedContent

from bui.core.compartments import create_compartment, load_compartment
from bui.core.net.control_server import LiveNetController, serve_control_socket
from bui.core.runtime import RunningInstance, register_running_instance
from bui.manager.app import CompartmentManagerApp
from bui.manager.inspector import CompartmentInspectorScreen


def _write_fake_proc(proc_root: Path, *, pid: int, name: str = "agent") -> None:
    pdir = proc_root / str(pid)
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "status").write_text(
        f"Name:\t{name}\nState:\tS (sleeping)\nPPid:\t1\nNSpid:\t{pid}\t1\nVmRSS:\t4096 kB\n"
    )
    (pdir / "cmdline").write_bytes(f"{name}\x00".encode())
    (pdir / "stat").write_text(f"{pid} ({name}) S 1 1 1 0 -1 0 0 0 0 0 1 1 0 0 20 0 1 0 0 0 0\n")


def _write_fake_cgroup(tmp_path: Path, name: str, pid: int) -> Path:
    cg_dir = tmp_path / f"bui-{name}-net1.scope"
    cg_dir.mkdir(exist_ok=True)
    (cg_dir / "cgroup.procs").write_text(f"{pid}\n")
    (cg_dir / "memory.current").write_text(str(16 * 1024 * 1024))
    (cg_dir / "cpu.stat").write_text("usage_usec 250000\n")
    (cg_dir / "cgroup.freeze").write_text("0\n")
    return cg_dir


@contextmanager
def _running_live_net_server(tmp_path: Path, *, initial_entries: list[dict] | None = None):
    """Run a real Unix-socket LiveNetController (dry_run=True) in a background thread."""
    rdir = tmp_path / "running"
    rdir.mkdir(parents=True, exist_ok=True)
    sock_path = rdir / "net1.net.sock"
    rules_file = tmp_path / "dns_rules.json"
    log_file = tmp_path / "dns_log.jsonl"
    if initial_entries:
        log_file.write_text("\n".join(json.dumps(e) for e in initial_entries) + "\n")
    else:
        log_file.write_text("")

    ctrl = LiveNetController(
        iptables_path="/sbin/iptables",
        ip6tables_path="/sbin/ip6tables",
        dns_rules_file=rules_file,
        dns_log_file=log_file,
        initial_state={
            "cut": False,
            "ip_mode": "blacklist",
            "ip_cidrs": ["10.0.0.0/8"],
            "dns_mode": "off",
            "dns_hosts": [],
        },
        dry_run=True,
    )

    stopper = subprocess.Popen(["/bin/sleep", "30"])
    thread = threading.Thread(
        target=serve_control_socket,
        args=(sock_path, ctrl),
        kwargs={"watch_pid": stopper.pid},
        daemon=True,
    )
    thread.start()

    deadline = time.monotonic() + 3.0
    while not sock_path.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert sock_path.exists()

    try:
        yield rdir, sock_path, log_file, ctrl
    finally:
        stopper.terminate()
        stopper.wait(timeout=3)
        thread.join(timeout=3)


class TestLiveNetworkUI:
    """End-to-end Textual pilot tests for T13 live network controls."""

    @pytest.mark.asyncio
    async def test_dashboard_kill_switch_toggle_updates_controller_and_row(self, tmp_path):
        comp_root = tmp_path / "compartments"
        proc_root = tmp_path / "proc"
        create_compartment("agents", policy="ai-cli", color="green", base_dir=comp_root)
        _write_fake_proc(proc_root, pid=7001, name="pi")
        cg_dir = _write_fake_cgroup(tmp_path, "agents", 7001)

        with _running_live_net_server(tmp_path) as (rdir, sock_path, _log_file, ctrl):
            register_running_instance(
                RunningInstance(
                    instance_id="net1",
                    compartment="agents",
                    command=["pi"],
                    root_pid=7001,
                    cgroup_path=str(cg_dir),
                    network_mode="filter",
                    net_control_socket=str(sock_path),
                ),
                running_dir=rdir,
            )

            app = CompartmentManagerApp(
                base_dir=comp_root,
                running_dir=rdir,
                proc_root=proc_root,
                cgroup_root=tmp_path,
                profiles_dir=tmp_path / "profiles",
                refresh_interval=0,
            )
            async with app.run_test(size=(120, 32)) as pilot:
                await pilot.pause()
                assert app._rows["agents"].has_net_control is True
                assert app._rows["agents"].net_cut is False
                net_btn = app.query_one("#btn-net-cut", Button)
                assert str(net_btn.label) == "Cut Net"
                assert net_btn.variant == "error"
                assert net_btn.disabled is False

                # Press 'w' on dashboard to cut network immediately -> button flips to Restore Net
                await pilot.press("w")
                await pilot.pause()
                assert ctrl.cut is True
                assert app._rows["agents"].net_cut is True
                assert str(net_btn.label) == "Restore Net"
                assert net_btn.variant == "success"
                assert "Cut network" in str(app.query_one("#status-bar", Static).render())

                # Click Net Cut button to restore -> button flips back to Cut Net
                await pilot.click("#btn-net-cut")
                await pilot.pause()
                assert ctrl.cut is False
                assert app._rows["agents"].net_cut is False
                assert str(net_btn.label) == "Cut Net"
                assert net_btn.variant == "error"
                assert "Restored network" in str(app.query_one("#status-bar", Static).render())

    @pytest.mark.asyncio
    async def test_inspector_network_tab_dns_stream_allow_block_persist_and_cut(self, tmp_path):
        comp_root = tmp_path / "compartments"
        proc_root = tmp_path / "proc"
        create_compartment("agents", policy="ai-cli", color="blue", base_dir=comp_root)
        _write_fake_proc(proc_root, pid=7101, name="claude")
        cg_dir = _write_fake_cgroup(tmp_path, "agents", 7101)

        initial_entries = [
            {"ts": 1700000100.0, "hostname": "api.anthropic.com", "action": "allow", "mode": "off"},
            {"ts": 1700000200.0, "hostname": "telemetry.evil.example", "action": "allow", "mode": "off"},
        ]

        with _running_live_net_server(tmp_path, initial_entries=initial_entries) as (
            rdir,
            sock_path,
            log_file,
            ctrl,
        ):
            register_running_instance(
                RunningInstance(
                    instance_id="net1",
                    compartment="agents",
                    command=["claude"],
                    root_pid=7101,
                    cgroup_path=str(cg_dir),
                    network_mode="filter",
                    net_control_socket=str(sock_path),
                ),
                running_dir=rdir,
            )

            app = CompartmentManagerApp(
                base_dir=comp_root,
                running_dir=rdir,
                proc_root=proc_root,
                cgroup_root=tmp_path,
                profiles_dir=tmp_path / "profiles",
                refresh_interval=0,
            )
            async with app.run_test(size=(120, 36)) as pilot:
                await pilot.pause()
                await pilot.press("i")
                await pilot.pause()
                assert isinstance(app.screen, CompartmentInspectorScreen)

                # Switch to Network tab
                await pilot.click("#--content-tab-tab-network")
                await pilot.pause()

                dns_table = app.screen.query_one("#dns-log-table", DataTable)
                assert dns_table.row_count == 2
                # Newest entry first -> telemetry.evil.example is row 0
                assert app.screen._dns_log_rows[0][1]["hostname"] == "telemetry.evil.example"

                summary_text = str(app.screen.query_one("#net-summary", Static).render())
                assert "NETWORK ACTIVE" in summary_text
                assert "10.0.0.0/8" in summary_text

                # Block selected hostname (telemetry.evil.example) live via button (not persisted)
                await pilot.click("#btn-net-block")
                await pilot.pause()
                assert ctrl.dns_mode == "blacklist"
                assert ctrl.dns_hosts == ["telemetry.evil.example"]
                # Not persisted because checkbox is unchecked
                comp_after_live = load_compartment("agents", base_dir=comp_root)
                assert comp_after_live.network.extra_hosts == []

                # Append a new blocked DNS event to simulate live streaming, then refresh
                with log_file.open("a", encoding="utf-8") as f:
                    f.write(
                        json.dumps({
                            "ts": 1700000300.0,
                            "hostname": "telemetry.evil.example",
                            "action": "block",
                            "mode": "blacklist",
                        })
                        + "\n"
                    )
                await pilot.click("#btn-net-refresh")
                await pilot.pause()
                assert dns_table.row_count == 3
                assert app.screen._dns_log_rows[0][1]["action"] == "block"

                # Enable Persist checkbox and block again, then verify compartment.json updated
                app.screen.query_one("#net-persist-checkbox", Checkbox).value = True
                await pilot.press("x")
                await pilot.pause()
                comp_persisted = load_compartment("agents", base_dir=comp_root)
                assert comp_persisted.network.hostname_mode == "blacklist"
                assert comp_persisted.network.extra_hosts == ["telemetry.evil.example"]
                # Live network change should NOT trigger restart-required banner
                assert "hidden" in app.screen.query_one("#restart-banner").classes

                # Allow the domain with 'a' -> removed from blacklist live & persisted
                await pilot.press("a")
                await pilot.pause()
                assert ctrl.dns_hosts == []
                comp_allowed = load_compartment("agents", base_dir=comp_root)
                assert comp_allowed.network.extra_hosts == []

                # Toggle Cut Network button inside Network tab
                cut_btn = app.screen.query_one("#btn-net-toggle-cut", Button)
                assert str(cut_btn.label) == "Cut Network"
                await pilot.click("#btn-net-toggle-cut")
                await pilot.pause()
                assert ctrl.cut is True
                assert str(cut_btn.label) == "Restore Network"
                assert "net-cut-active" in app.screen.query_one("#net-summary").classes

                # Restore via button (wait for Button's 200ms -active click debounce)
                await pilot.pause(0.25)
                await pilot.click("#btn-net-toggle-cut")
                await pilot.pause()
                assert ctrl.cut is False
                assert str(cut_btn.label) == "Cut Network"
                assert "net-cut-active" not in app.screen.query_one("#net-summary").classes

                # Also verify 'w' keybinding toggles kill switch inside Inspector
                await pilot.press("w")
                await pilot.pause()
                assert ctrl.cut is True
                await pilot.press("w")
                await pilot.pause()
                assert ctrl.cut is False

    @pytest.mark.asyncio
    async def test_inspector_network_tab_graceful_when_stopped(self, tmp_path):
        comp_root = tmp_path / "compartments"
        create_compartment("offline-box", policy="untrusted", base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            # Dashboard 'w' reports gracefully when stopped
            await pilot.press("w")
            await pilot.pause()
            assert "No live network controller" in str(app.query_one("#status-bar", Static).render())

            # Open Inspector -> Network tab
            await pilot.press("i")
            await pilot.pause()
            await pilot.click("#--content-tab-tab-network")
            await pilot.pause()
            assert "inactive" in str(app.screen.query_one("#net-summary", Static).render())
            assert "hidden" in app.screen.query_one("#dns-log-table").classes
            assert "hidden" not in app.screen.query_one("#dns-log-empty").classes

            await pilot.click("#btn-net-toggle-cut")
            await pilot.pause()
            assert "No active live network controller" in str(
                app.screen.query_one("#inspector-status", Static).render()
            )
            assert "hidden" in app.screen.query_one("#ports-table").classes
            assert "none listening" in str(app.screen.query_one("#ports-header", Static).render())

    @pytest.mark.asyncio
    async def test_inspector_network_tab_ports_discovery_expose_remap_persist_and_unexpose(self, tmp_path):
        import socket
        import struct
        from textual.widgets import Input
        from bui.core.net.port_forwarder import stop_instance_forwarder
        from bui.manager.inspector_modals import ExposePortModal

        comp_root = tmp_path / "compartments"
        proc_root = tmp_path / "proc"
        create_compartment("devbox", policy="ai-cli", color="blue", base_dir=comp_root)

        # Start a real local TCP echo server to simulate the sandbox listening process
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        srv.settimeout(0.1)
        sandbox_port = srv.getsockname()[1]
        echo_stop = threading.Event()

        def _echo_loop() -> None:
            try:
                while not echo_stop.is_set():
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        data = conn.recv(1024)
                        if data:
                            conn.sendall(b"ok:" + data)
            finally:
                srv.close()

        echo_thread = threading.Thread(target=_echo_loop, daemon=True)
        echo_thread.start()

        # Pick a distinct free host port to test host-port remapping
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            remapped_host_port = probe.getsockname()[1]

        # Build fake /proc with segregated host vs sandbox netns and listening socket inode
        (proc_root / "self" / "ns").mkdir(parents=True)
        os.symlink("net:[1000]", proc_root / "self" / "ns" / "net")

        pid = os.getpid()
        _write_fake_proc(proc_root, pid=pid, name="vite")
        pdir = proc_root / str(pid)
        (pdir / "ns").mkdir(parents=True, exist_ok=True)
        os.symlink("net:[2000]", pdir / "ns" / "net")
        (pdir / "fd").mkdir(parents=True, exist_ok=True)
        os.symlink("socket:[424242]", pdir / "fd" / "5")
        (pdir / "net").mkdir(parents=True, exist_ok=True)
        word = struct.unpack("=I", socket.inet_pton(socket.AF_INET, "127.0.0.1"))[0]
        header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        (pdir / "net" / "tcp").write_text(
            header
            + f"  0: {word:08X}:{sandbox_port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 424242 1 0 0 0 0 0 0\n"
        )
        (pdir / "net" / "tcp6").write_text(header)
        (pdir / "net" / "udp").write_text(header)
        (pdir / "net" / "udp6").write_text(header)

        cg_dir = _write_fake_cgroup(tmp_path, "devbox", pid)

        try:
            with _running_live_net_server(tmp_path) as (rdir, sock_path, _log_file, _ctrl):
                register_running_instance(
                    RunningInstance(
                        instance_id="net1",
                        compartment="devbox",
                        command=["vite"],
                        root_pid=pid,
                        cgroup_path=str(cg_dir),
                        network_mode="filter",
                        net_control_socket=str(sock_path),
                    ),
                    running_dir=rdir,
                )

                app = CompartmentManagerApp(
                    base_dir=comp_root,
                    running_dir=rdir,
                    proc_root=proc_root,
                    cgroup_root=tmp_path,
                    profiles_dir=tmp_path / "profiles",
                    refresh_interval=0,
                )
                try:
                    async with app.run_test(size=(120, 38)) as pilot:
                        await pilot.pause()
                        await pilot.press("i")
                        await pilot.pause()
                        await pilot.click("#--content-tab-tab-network")
                        await pilot.pause()

                        ports_table = app.screen.query_one("#ports-table", DataTable)
                        assert "hidden" not in ports_table.classes
                        assert ports_table.row_count == 1
                        assert app.screen._port_rows[0].sandbox_port == sandbox_port
                        assert app.screen._port_rows[0].live_forward is None
                        assert "1 listening, 0 exposed" in str(
                            app.screen.query_one("#net-summary", Static).render()
                        )

                        # Check Persist checkbox, press 'e' to open ExposePortModal
                        app.screen.query_one("#net-persist-checkbox", Checkbox).value = True
                        await pilot.press("e")
                        await pilot.pause()
                        assert isinstance(app.screen, ExposePortModal)
                        # Modal inherits Persist checkbox state and pre-fills selected port
                        assert app.screen.query_one("#expose-persist-checkbox", Checkbox).value is True
                        assert app.screen.query_one("#expose-sandbox-port-input", Input).value == str(sandbox_port)

                        # Remap host port to remapped_host_port and submit
                        app.screen.query_one("#expose-host-port-input", Input).value = str(remapped_host_port)
                        await pilot.click("#expose-port-ok-btn")
                        await pilot.pause()
                        assert isinstance(app.screen, CompartmentInspectorScreen)

                        # Verify live exposure reflected in table, summary, and compartment.json
                        assert app.screen._port_rows[0].live_forward is not None
                        assert app.screen._port_rows[0].live_forward["host_port"] == remapped_host_port
                        assert "1 listening, 1 exposed" in str(
                            app.screen.query_one("#net-summary", Static).render()
                        )
                        assert "hidden" in app.screen.query_one("#restart-banner").classes

                        comp_saved = load_compartment("devbox", base_dir=comp_root)
                        assert f"{remapped_host_port}:{sandbox_port}" in comp_saved.network.expose_ports

                        # Verify real TCP traffic flows through the exposed host port!
                        with socket.create_connection(("127.0.0.1", remapped_host_port), timeout=2.0) as c:
                            c.settimeout(2.0)
                            c.sendall(b"ping-ui")
                            assert c.recv(1024) == b"ok:ping-ui"

                        # Click Unexpose -> stops live forward AND removes from compartment.json
                        await pilot.click("#btn-port-unexpose")
                        await pilot.pause()
                        assert app.screen._port_rows[0].live_forward is None
                        comp_after = load_compartment("devbox", base_dir=comp_root)
                        assert comp_after.network.expose_ports == []
                        with pytest.raises(OSError):
                            socket.create_connection(("127.0.0.1", remapped_host_port), timeout=0.5)
                finally:
                    stop_instance_forwarder("net1", running_dir=rdir)
        finally:
            echo_stop.set()
            echo_thread.join(timeout=2)

    @pytest.mark.asyncio
    async def test_inspector_network_tab_blocks_expose_in_offline_and_full_modes(self, tmp_path):
        import socket
        import struct

        comp_root = tmp_path / "compartments"
        proc_root = tmp_path / "proc"
        rdir = tmp_path / "running"
        rdir.mkdir()
        create_compartment("isolated", policy="untrusted", color="gray", base_dir=comp_root)

        (proc_root / "self" / "ns").mkdir(parents=True)
        os.symlink("net:[1000]", proc_root / "self" / "ns" / "net")
        pid = os.getpid()
        _write_fake_proc(proc_root, pid=pid, name="python3")
        pdir = proc_root / str(pid)
        (pdir / "ns").mkdir(parents=True, exist_ok=True)
        os.symlink("net:[2000]", pdir / "ns" / "net")
        (pdir / "fd").mkdir(parents=True, exist_ok=True)
        os.symlink("socket:[77777]", pdir / "fd" / "4")
        (pdir / "net").mkdir(parents=True, exist_ok=True)
        word = struct.unpack("=I", socket.inet_pton(socket.AF_INET, "127.0.0.1"))[0]
        header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        (pdir / "net" / "tcp").write_text(
            header + f"  0: {word:08X}:{8000:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 77777 1 0 0 0 0 0 0\n"
        )
        (pdir / "net" / "tcp6").write_text(header)
        (pdir / "net" / "udp").write_text(header)
        (pdir / "net" / "udp6").write_text(header)
        cg_dir = _write_fake_cgroup(tmp_path, "isolated", pid)

        register_running_instance(
            RunningInstance(
                instance_id="off1",
                compartment="isolated",
                command=["python3", "-m", "http.server"],
                root_pid=pid,
                cgroup_path=str(cg_dir),
                network_mode="offline",
            ),
            running_dir=rdir,
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=rdir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await pilot.click("#--content-tab-tab-network")
            await pilot.pause()

            assert app.screen.query_one("#ports-table", DataTable).row_count == 1
            await pilot.click("#btn-port-expose")
            await pilot.pause()
            assert "offline" in str(app.screen.query_one("#inspector-status", Static).render()).lower()

    @pytest.mark.asyncio
    async def test_ports_table_newest_first_and_preserves_scroll_on_refresh(self, tmp_path):
        import socket
        import struct

        comp_root = tmp_path / "compartments"
        proc_root = tmp_path / "proc"
        create_compartment("manyports", policy="ai-cli", color="blue", base_dir=comp_root)

        (proc_root / "self" / "ns").mkdir(parents=True)
        os.symlink("net:[1000]", proc_root / "self" / "ns" / "net")
        pid = os.getpid()
        _write_fake_proc(proc_root, pid=pid, name="devserver")
        pdir = proc_root / str(pid)
        (pdir / "ns").mkdir(parents=True, exist_ok=True)
        os.symlink("net:[2000]", pdir / "ns" / "net")
        (pdir / "fd").mkdir(parents=True, exist_ok=True)
        (pdir / "net").mkdir(parents=True, exist_ok=True)

        word = struct.unpack("=I", socket.inet_pton(socket.AF_INET, "127.0.0.1"))[0]
        header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

        # 12 initial ports (9000..9011) with increasing inodes (10000..10011)
        initial_ports = [(9000 + i, 10000 + i) for i in range(12)]

        def _write_tcp(entries: list[tuple[int, int]]) -> None:
            lines = [header]
            for idx, (port, inode) in enumerate(entries):
                fd_link = pdir / "fd" / str(idx + 10)
                if fd_link.exists() or fd_link.is_symlink():
                    fd_link.unlink()
                os.symlink(f"socket:[{inode}]", fd_link)
                lines.append(
                    f"  {idx}: {word:08X}:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 {inode} 1 0 0 0 0 0 0\n"
                )
            (pdir / "net" / "tcp").write_text("".join(lines))

        _write_tcp(initial_ports)
        (pdir / "net" / "tcp6").write_text(header)
        (pdir / "net" / "udp").write_text(header)
        (pdir / "net" / "udp6").write_text(header)
        cg_dir = _write_fake_cgroup(tmp_path, "manyports", pid)

        with _running_live_net_server(tmp_path) as (rdir, sock_path, _log_file, _ctrl):
            register_running_instance(
                RunningInstance(
                    instance_id="net1",
                    compartment="manyports",
                    command=["devserver"],
                    root_pid=pid,
                    cgroup_path=str(cg_dir),
                    network_mode="filter",
                    net_control_socket=str(sock_path),
                ),
                running_dir=rdir,
            )

            app = CompartmentManagerApp(
                base_dir=comp_root,
                running_dir=rdir,
                proc_root=proc_root,
                cgroup_root=tmp_path,
                profiles_dir=tmp_path / "profiles",
                refresh_interval=0,
            )
            async with app.run_test(size=(120, 36)) as pilot:
                await pilot.pause()
                await pilot.press("i")
                await pilot.pause()
                await pilot.click("#--content-tab-tab-network")
                await pilot.pause()

                ports_table = app.screen.query_one("#ports-table", DataTable)
                assert ports_table.row_count == 12
                # Newest initial socket (port 9011, inode 10011) is at row 0
                assert [r.sandbox_port for r in app.screen._port_rows[:3]] == [9011, 9010, 9009]

                # Scroll down and select a lower port (row 8 -> port 9003)
                ports_table.move_cursor(row=8, animate=False, scroll=True)
                await pilot.pause()
                saved_scroll_y = ports_table.scroll_y
                assert saved_scroll_y > 0
                selected_before = app.screen._port_rows[ports_table.cursor_row].sandbox_port
                assert selected_before == 9003

                # Unchanged refresh must NOT reset scroll position or cursor
                app.screen._poll_live_views()
                await pilot.pause()
                assert ports_table.scroll_y == saved_scroll_y
                assert app.screen._port_rows[ports_table.cursor_row].sandbox_port == 9003

                # Open a brand-new port with a LOWER port number (3000): must jump to row 0!
                _write_tcp([*initial_ports, (3000, 10050)])
                app.screen._poll_live_views()
                await pilot.pause()
                assert app.screen._port_rows[0].sandbox_port == 3000
                assert app.screen._port_rows[1].sandbox_port == 9011
                # Scroll offset and selected port stay preserved while user is scrolled down
                assert ports_table.scroll_y == saved_scroll_y
                assert app.screen._port_rows[ports_table.cursor_row].sandbox_port == 9003

                # Now scroll back to top (row 0, scroll_y == 0) and open another new port (4000)
                ports_table.move_cursor(row=0, animate=False, scroll=True)
                ports_table.scroll_to(y=0, animate=False, immediate=True, force=True)
                await pilot.pause()
                assert ports_table.scroll_y == 0
                _write_tcp([*initial_ports, (3000, 10050), (4000, 10051)])
                app.screen._poll_live_views()
                await pilot.pause()
                assert app.screen._port_rows[0].sandbox_port == 4000
                assert app.screen._port_rows[1].sandbox_port == 3000
                assert ports_table.cursor_row == 0
                assert ports_table.scroll_y == 0

    @pytest.mark.asyncio
    async def test_inspector_dns_persist_refused_when_instances_disagree(self, tmp_path):
        """Regression (#193): Do not persist DNS state when successful instances report different rules."""
        from unittest.mock import patch

        from textual.widgets import Static

        comp_root = tmp_path / "compartments"
        proc_root = tmp_path / "proc"
        rdir = tmp_path / "running"
        rdir.mkdir()
        (rdir / "m1.net.sock").touch()
        (rdir / "m2.net.sock").touch()
        create_compartment("multi", policy="ai-cli", base_dir=comp_root)
        pid = os.getpid()
        _write_fake_proc(proc_root, pid=pid, name="python3")
        cg_dir = _write_fake_cgroup(tmp_path, "multi", pid)

        register_running_instance(
            RunningInstance(
                instance_id="m1",
                compartment="multi",
                command=["app"],
                root_pid=pid,
                cgroup_path=str(cg_dir),
                network_mode="filter",
                net_control_socket=str(rdir / "m1.net.sock"),
            ),
            running_dir=rdir,
        )
        register_running_instance(
            RunningInstance(
                instance_id="m2",
                compartment="multi",
                command=["app"],
                root_pid=pid,
                cgroup_path=str(cg_dir),
                network_mode="filter",
                net_control_socket=str(rdir / "m2.net.sock"),
            ),
            running_dir=rdir,
        )

        class _FakeClient:
            def __init__(self, hosts: list[str]):
                self._hosts = hosts

            def status(self):
                return {"ok": True, "cut": False, "dns": {"mode": "whitelist", "hosts": self._hosts, "deny_hosts": []}}

            def allow_host(self, _h: str):
                return {"ok": True, "dns": {"mode": "whitelist", "hosts": self._hosts, "deny_hosts": []}}

            def block_host(self, _h: str):
                return {"ok": True, "dns": {"mode": "whitelist", "hosts": self._hosts, "deny_hosts": []}}

        def _connect(inst):
            return _FakeClient(["a.example"] if inst.instance_id == "m1" else ["b.example"])

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=rdir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        with patch("bui.manager.tabs.network.connect_instance_net_control", side_effect=_connect):
            async with app.run_test(size=(130, 36)) as pilot:
                await pilot.pause()
                app.push_screen(CompartmentInspectorScreen("multi"))
                await pilot.pause()
                net_tab = app.screen.query_one("#network-tab-widget")
                net_tab.query_one("#net-persist-checkbox").value = True
                dns_panel = net_tab.query_one("#dns-log-panel")
                dns_panel.selected_hostname = lambda: "c.example"  # type: ignore[method-assign]
                net_tab.apply_dns_action("allow")
                await pilot.pause()
                status_msg = str(app.screen.query_one("#inspector-status", Static).render())
                assert "NOT persisted" in status_msg
                assert "differing DNS rules" in status_msg
                comp = load_compartment("multi", base_dir=comp_root)
                assert comp.network.extra_hosts == []

    def test_single_instance_partial_cut_never_renders_active(self):
        """Regression (#192): Inspector banner and dashboard row render PARTIAL CUT for per-family cut."""
        from bui.core.runtime.inspector import InstanceSnapshot
        from bui.core.runtime.registry import RunningInstance
        from bui.manager.models import CompartmentRowData
        from bui.manager.tabs.network_models import format_network_summary

        inst = RunningInstance(instance_id="p1", compartment="dev", command=["sh"], root_pid=101, network_mode="filter")
        snap = InstanceSnapshot(
            instance=inst,
            status="running",
            processes=[],
            process_tree=[],
            memory_bytes=0,
        )
        partial_st = {
            "ok": True,
            "cut": False,
            "partial_cut": True,
            "cut_families": {"ipv4": "cut", "ipv6": "unknown"},
            "policy_unresolved": True,
            "firewall": {"ip_mode": "off", "ip_cidrs": []},
            "dns": {"mode": "off", "hosts": []},
        }
        banner, all_cut = format_network_summary(
            compartment=None,
            snapshots=[snap],
            net_statuses=[(snap, partial_st)],
            listening_count=0,
            exposed_count=0,
        )
        rendered = str(banner)
        assert all_cut is False
        assert "NETWORK ACTIVE" not in rendered
        assert "PARTIAL CUT" in rendered
        assert "POLICY UNRESOLVED" in rendered

        row = CompartmentRowData(
            compartment=None,  # type: ignore[arg-type]
            snapshots=[snap],
            net_cut=False,
            net_cut_count=0,
            net_partial_count=1,
            net_total_count=1,
            net_policy_unresolved=True,
        )
        assert row.net_partial_cut is True
