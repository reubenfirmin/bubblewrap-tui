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


from functools import partial
from helpers.procfs import write_fake_proc

_write_fake_proc = partial(write_fake_proc, ns_pid=1, rss_kb=4096)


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

    @pytest.mark.asyncio
    async def test_inspector_stale_poll_never_reverts_cut_or_restore_and_discards_on_switch_or_close(
        self, tmp_path
    ):
        """Regression (#291): late pre-mutation polls cannot revert Cut/Restore, newer poll, switch, or close."""
        import asyncio
        from unittest.mock import patch

        from bui.manager import inspector as insp_mod
        from bui.manager.tabs import network_models

        comp_root = tmp_path / "compartments"
        proc_root = tmp_path / "proc"
        rdir = tmp_path / "running"
        rdir.mkdir(parents=True, exist_ok=True)
        create_compartment("agents", policy="ai-cli", color="green", base_dir=comp_root)
        create_compartment("other", policy="untrusted", color="blue", base_dir=comp_root)
        _write_fake_proc(proc_root, pid=7301, name="pi")
        cg_dir = _write_fake_cgroup(tmp_path, "agents", 7301)

        register_running_instance(
            RunningInstance(
                instance_id="net-race",
                compartment="agents",
                command=["pi"],
                root_pid=7301,
                cgroup_path=str(cg_dir),
                network_mode="filter",
                net_control_socket=str(rdir / "fake.sock"),
            ),
            running_dir=rdir,
        )

        class _FakeController:
            def __init__(self) -> None:
                self.cut = False
                self.cut_calls = 0
                self.restore_calls = 0
                self.timeout = 0.35

            def status(self) -> dict:
                return {
                    "ok": True,
                    "cut": self.cut,
                    "firewall": {"ip_mode": "blacklist", "ip_cidrs": ["10.0.0.0/8"]},
                    "dns": {"mode": "off", "hosts": [], "deny_hosts": []},
                    "ports": {"static_expose_ports": []},
                }

            def status_with_log(self, limit: int = 80) -> tuple[dict, list[dict]]:
                return self.status(), []

            def dns_log(self, limit: int = 80) -> list[dict]:
                return []

            def cut_network(self) -> dict:
                self.cut = True
                self.cut_calls += 1
                return self.status()

            def restore_network(self) -> dict:
                self.cut = False
                self.restore_calls += 1
                return self.status()

        ctrl = _FakeController()
        hold_gate: list[tuple[threading.Event, threading.Event] | None] = [None]
        real_poll_net = insp_mod.poll_network_data

        def _controlled_poll_net(*args, **kwargs):
            data = real_poll_net(*args, **kwargs)
            gate = hold_gate[0]
            if gate is not None:
                entered, release = gate
                hold_gate[0] = None
                entered.set()
                release.wait(timeout=5.0)
            return data

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=rdir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )

        with (
            patch("bui.manager.tabs.network.connect_instance_net_control", return_value=ctrl),
            patch.object(network_models, "connect_instance_net_control", return_value=ctrl),
            patch("bui.manager.services.connect_instance_net_control", return_value=ctrl),
            patch.object(insp_mod, "poll_network_data", side_effect=_controlled_poll_net),
        ):
            async with app.run_test(size=(130, 36)) as pilot:
                await app.workers.wait_for_complete()
                await pilot.pause()

                screen = CompartmentInspectorScreen("agents", initial_tab="tab-network")
                app.push_screen(screen)
                await pilot.pause()

                net_tab = screen.query_one("#network-tab-widget")
                cut_btn = net_tab.query_one("#btn-net-toggle-cut", Button)
                cut_btn.active_effect_duration = 0
                assert str(cut_btn.label) == "Cut Network"
                assert net_tab.net_cut is False

                # --- 1. Cut Network while an uncut poll is held ---
                entered1, release1 = threading.Event(), threading.Event()
                hold_gate[0] = (entered1, release1)
                screen._request_live_poll()
                for _ in range(100):
                    if entered1.is_set():
                        break
                    await asyncio.sleep(0.01)
                assert entered1.is_set()

                await pilot.click("#btn-net-toggle-cut")
                await pilot.pause()
                assert ctrl.cut is True
                assert ctrl.cut_calls == 1
                assert str(cut_btn.label) == "Restore Network"
                assert net_tab.net_cut is True

                # Release the stale uncut poll -> button MUST remain "Restore Network"
                release1.set()
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert str(cut_btn.label) == "Restore Network"
                assert net_tab.net_cut is True

                # Next click restores exactly once (not repeating Cut)
                await pilot.click("#btn-net-toggle-cut")
                await pilot.pause()
                assert ctrl.cut is False
                assert ctrl.cut_calls == 1
                assert ctrl.restore_calls == 1
                assert str(cut_btn.label) == "Cut Network"

                # --- 2. Reversed: Restore Network while a cut poll is held ---
                await pilot.click("#btn-net-toggle-cut")
                await pilot.pause()
                assert ctrl.cut is True and ctrl.cut_calls == 2
                assert str(cut_btn.label) == "Restore Network"

                entered2, release2 = threading.Event(), threading.Event()
                hold_gate[0] = (entered2, release2)
                screen._request_live_poll()
                for _ in range(100):
                    if entered2.is_set():
                        break
                    await asyncio.sleep(0.01)
                assert entered2.is_set()

                await pilot.click("#btn-net-toggle-cut")
                await pilot.pause()
                assert ctrl.cut is False
                assert ctrl.restore_calls == 2
                assert str(cut_btn.label) == "Cut Network"
                assert net_tab.net_cut is False

                release2.set()
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert str(cut_btn.label) == "Cut Network"
                assert net_tab.net_cut is False

                # Next click cuts exactly once
                await pilot.click("#btn-net-toggle-cut")
                await pilot.pause()
                assert ctrl.cut is True
                assert ctrl.cut_calls == 3
                assert ctrl.restore_calls == 2
                assert str(cut_btn.label) == "Restore Network"

                # --- 3. Discard late poll after starting a newer read ---
                stale_gen = screen._poll_generation
                stale_net_data = real_poll_net(
                    screen._snapshots, proc_root=proc_root, running_dir=rdir
                )
                ctrl.cut = False
                screen._poll_live_views()
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert str(cut_btn.label) == "Cut Network"
                screen._apply_live_poll(
                    screen._snapshots,
                    stale_net_data,
                    insp_mod.read_media_snapshot(),
                    generation=stale_gen,
                    compartment_name="agents",
                )
                assert str(cut_btn.label) == "Cut Network"

                # --- 4. Discard late poll after switching compartments ---
                gen_before_switch = screen._poll_generation
                screen.compartment_name = "other"
                assert screen._poll_generation > gen_before_switch
                screen._apply_live_poll(
                    screen._snapshots,
                    stale_net_data,
                    insp_mod.read_media_snapshot(),
                    generation=screen._poll_generation,
                    compartment_name="agents",
                )
                assert str(cut_btn.label) == "Cut Network"

                # --- 5. Discard late poll after closing Inspector ---
                screen.compartment_name = "agents"
                entered3, release3 = threading.Event(), threading.Event()
                hold_gate[0] = (entered3, release3)
                screen._request_live_poll()
                for _ in range(100):
                    if entered3.is_set():
                        break
                    await asyncio.sleep(0.01)
                assert entered3.is_set()
                render_after_close: list[bool] = []
                orig_render = net_tab.render_state
                net_tab.render_state = lambda *a, **kw: (  # type: ignore[method-assign]
                    render_after_close.append(True),
                    orig_render(*a, **kw),
                )[1]
                screen.action_back()
                await pilot.pause()
                assert screen not in app.screen_stack
                release3.set()
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert render_after_close == []

    def test_inspector_unexpose_persists_only_selected_rule_and_reports_persist_failure(
        self, tmp_path
    ):
        """Regression (#292): Inspector unexpose removes only the exact (bind_addr, host_port, sandbox_port) rule."""
        from unittest.mock import patch

        from bui.core.compartments import CompartmentError
        from bui.core.compartments.storage import save_compartment
        from bui.core.net.port_forward_client import PortForwardResult
        from bui.core.net.utils import ExposePortSpec
        from bui.core.runtime.inspector import InstanceSnapshot
        from bui.manager.services import ManagerContext, unexpose_compartment_port
        from bui.manager.tabs.network_models import PortRow

        comp_root = tmp_path / "compartments"
        comp = create_compartment("intro", policy="untrusted", color="blue", base_dir=comp_root)
        comp.network.expose_ports = [
            "18080:8080",
            "8080:9000",
            "127.0.0.2:18080:8080",
        ]
        save_compartment(comp, base_dir=comp_root)

        inst = RunningInstance(
            instance_id="i-intro",
            compartment="intro",
            command=["sh"],
            root_pid=os.getpid(),
            network_mode="filter",
            net_control_socket=str(tmp_path / "net.sock"),
        )
        snap = InstanceSnapshot(
            instance=inst,
            status="running",
            processes=[],
            process_tree=[],
            memory_bytes=0,
        )
        ctx = ManagerContext(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "policies",
        )

        # 1. Live row unexpose preserves 8080:9000 and alternate bind address 127.0.0.2:18080:8080
        live_row = PortRow(
            proto="tcp",
            sandbox_port=8080,
            sandbox_display="127.0.0.1:8080",
            dial_address="127.0.0.1",
            process_label="app",
            instance_id="i-intro",
            network_mode="filter",
            live_forward={"host_addr": "127.0.0.1", "host_port": 18080, "sandbox_port": 8080},
        )
        typed_res = PortForwardResult(
            ok=True,
            removed=({"host_addr": "127.0.0.1", "host_port": 18080, "sandbox_port": 8080},),
        )
        with patch("bui.manager.services.unexpose_instance_port_result", return_value=typed_res):
            res = unexpose_compartment_port(
                load_compartment("intro", base_dir=comp_root),
                [snap],
                row=live_row,
                persist=True,
                ctx=ctx,
            )
        assert res.ok is True
        assert "removed from compartment" in res.status_message
        assert load_compartment("intro", base_dir=comp_root).network.expose_ports == [
            "8080:9000",
            "127.0.0.2:18080:8080",
        ]

        # 2. Static-only row unpersist removes only that exact bind_addr/ports tuple
        comp = load_compartment("intro", base_dir=comp_root)
        comp.network.expose_ports = ["18080:8080", "8080:9000", "127.0.0.2:18080:8080"]
        save_compartment(comp, base_dir=comp_root)
        static_row = PortRow(
            proto="tcp",
            sandbox_port=8080,
            sandbox_display="127.0.0.1:8080",
            dial_address="127.0.0.1",
            process_label="app",
            instance_id="i-intro",
            network_mode="filter",
            static_spec=ExposePortSpec(sandbox_port=8080, host_port=18080, bind_addr="127.0.0.1"),
        )
        res_static = unexpose_compartment_port(
            load_compartment("intro", base_dir=comp_root),
            [snap],
            row=static_row,
            persist=True,
            ctx=ctx,
        )
        assert res_static.ok is True
        assert res_static.restart_required is True
        assert load_compartment("intro", base_dir=comp_root).network.expose_ports == [
            "8080:9000",
            "127.0.0.2:18080:8080",
        ]

        # 3. Saved-only row removes only its exact spec
        saved_row = PortRow(
            proto="tcp",
            sandbox_port=8080,
            sandbox_display="sandbox:8080",
            dial_address="auto",
            process_label="-",
            instance_id="-",
            network_mode="filter",
            persisted_spec=ExposePortSpec(sandbox_port=8080, host_port=18080, bind_addr="127.0.0.2"),
        )
        res_saved = unexpose_compartment_port(
            load_compartment("intro", base_dir=comp_root),
            [snap],
            row=saved_row,
            persist=True,
            ctx=ctx,
        )
        assert res_saved.ok is True
        assert load_compartment("intro", base_dir=comp_root).network.expose_ports == ["8080:9000"]

        # 4. Live success + persistence failure reports both outcomes
        with (
            patch("bui.manager.services.unexpose_instance_port_result", return_value=typed_res),
            patch(
                "bui.core.net.port_selection.update_compartment",
                side_effect=CompartmentError("permission denied"),
            ),
        ):
            res_err = unexpose_compartment_port(
                load_compartment("intro", base_dir=comp_root),
                [snap],
                row=live_row,
                persist=True,
                ctx=ctx,
            )
        assert res_err.ok is False
        assert res_err.live_changed is True
        assert res_err.persisted is False
        assert "Stopped live forward" in res_err.status_message
        assert "permission denied" in res_err.status_message

    @pytest.mark.asyncio
    async def test_delayed_controller_keeps_keyboard_responsive_and_snapshot_render_has_zero_io(
        self, tmp_path
    ):
        """Regression (#301): delayed controller does not block tab navigation; render_state does zero I/O."""
        import asyncio
        from unittest.mock import patch

        from bui.manager import inspector as insp_mod
        from bui.manager.tabs import network as net_tab_mod
        from bui.manager.tabs import network_models
        from bui.manager.tabs.network_models import NetworkPollData

        comp_root = tmp_path / "compartments"
        proc_root = tmp_path / "proc"
        rdir = tmp_path / "running"
        rdir.mkdir(parents=True, exist_ok=True)
        create_compartment("slowbox", policy="ai-cli", color="blue", base_dir=comp_root)
        _write_fake_proc(proc_root, pid=7401, name="app")
        cg_dir = _write_fake_cgroup(tmp_path, "slowbox", 7401)
        register_running_instance(
            RunningInstance(
                instance_id="slow1",
                compartment="slowbox",
                command=["app"],
                root_pid=7401,
                cgroup_path=str(cg_dir),
                network_mode="filter",
                net_control_socket=str(rdir / "slow.sock"),
            ),
            running_dir=rdir,
        )

        entered = threading.Event()
        release = threading.Event()

        def _slow_poll(*_a, **_kw):
            entered.set()
            release.wait(timeout=5.0)
            return NetworkPollData()

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=rdir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )

        try:
            with patch.object(insp_mod, "poll_network_data", side_effect=_slow_poll):
                async with app.run_test(size=(130, 36)) as pilot:
                    await app.workers.wait_for_complete()
                    await pilot.pause()

                    screen = CompartmentInspectorScreen("slowbox", initial_tab="tab-processes")
                    app.push_screen(screen)
                    for _ in range(100):
                        if entered.is_set():
                            break
                        await asyncio.sleep(0.01)
                    assert entered.is_set(), "Background poll did not start on mount"

                    # While controller poll is still blocked, keyboard navigation remains responsive
                    assert screen.active_tab == "tab-processes"
                    await pilot.press("right")
                    await pilot.pause()
                    assert screen.active_tab == "tab-network"
                    await pilot.press("right")
                    await pilot.pause()
                    assert screen.active_tab == "tab-media"

                    # Rendering a supplied snapshot performs zero controller or /proc I/O
                    net_tab = screen.query_one("#network-tab-widget")
                    prepared = NetworkPollData(
                        net_statuses=[],
                        dns_log_rows=[],
                        listening_ports=[],
                        live_forwards={},
                    )
                    with (
                        patch.object(
                            network_models,
                            "poll_network_data",
                            side_effect=AssertionError("must not poll inside render_state"),
                        ),
                        patch.object(
                            net_tab_mod,
                            "poll_network_data",
                            side_effect=AssertionError("must not poll inside render_state"),
                        ),
                        patch.object(
                            net_tab_mod,
                            "connect_instance_net_control",
                            side_effect=AssertionError("must not connect inside render_state"),
                        ),
                    ):
                        net_tab.render_state(screen._compartment, screen._snapshots, prefetched=prepared)
                        # Even without prefetched, render_state never initiates socket/process I/O
                        net_tab.render_state(screen._compartment, screen._snapshots)

                    release.set()
                    await app.workers.wait_for_complete()
                    await pilot.pause()
        finally:
            release.set()

    @pytest.mark.asyncio
    async def test_mutation_triggers_single_refresh_independent_of_status_wording(self, tmp_path):
        """Regression (#301): live success + persistence failure triggers exactly one background refresh
        regardless of English message text, while non-mutating results trigger zero refreshes."""
        import asyncio
        from unittest.mock import patch

        from bui.core.compartments import CompartmentError
        from bui.manager import inspector as insp_mod
        from bui.manager.services import ServiceResult
        from bui.manager.tabs.network_models import NetworkPollData, PortRow

        comp_root = tmp_path / "compartments"
        proc_root = tmp_path / "proc"
        rdir = tmp_path / "running"
        rdir.mkdir(parents=True, exist_ok=True)
        create_compartment("wording", policy="ai-cli", color="green", base_dir=comp_root)
        _write_fake_proc(proc_root, pid=7501, name="app")
        cg_dir = _write_fake_cgroup(tmp_path, "wording", 7501)
        register_running_instance(
            RunningInstance(
                instance_id="w1",
                compartment="wording",
                command=["app"],
                root_pid=7501,
                cgroup_path=str(cg_dir),
                network_mode="filter",
                net_control_socket=str(rdir / "w1.sock"),
            ),
            running_dir=rdir,
        )

        class _FakeCtrl:
            def __init__(self) -> None:
                self.timeout = 0.35

            def status(self) -> dict:
                return {
                    "ok": True,
                    "cut": False,
                    "firewall": {"ip_mode": "off", "ip_cidrs": []},
                    "dns": {"mode": "whitelist", "hosts": ["ok.example"], "deny_hosts": []},
                    "ports": {"static_expose_ports": []},
                }

            def status_with_log(self, limit: int = 80) -> tuple[dict, list[dict]]:
                return self.status(), []

            def allow_host(self, _h: str) -> dict:
                return self.status()

        poll_calls = 0

        def _counting_poll(*_a, **_kw):
            nonlocal poll_calls
            poll_calls += 1
            return NetworkPollData()

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=rdir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )

        with patch.object(insp_mod, "poll_network_data", side_effect=_counting_poll):
            async with app.run_test(size=(130, 36)) as pilot:
                await app.workers.wait_for_complete()
                await pilot.pause()

                screen = CompartmentInspectorScreen("wording", initial_tab="tab-network")
                app.push_screen(screen)
                await app.workers.wait_for_complete()
                await pilot.pause()

                net_tab = screen.query_one("#network-tab-widget")
                net_tab.query_one("#net-persist-checkbox", Checkbox).value = True
                dns_panel = net_tab.query_one("#dns-log-panel")
                dns_panel.selected_hostname = lambda: "ok.example"  # type: ignore[method-assign]

                # 1. Real service: live DNS success + persistence failure sets live_changed=True, persisted=False
                # and triggers exactly ONE refresh.
                poll_calls = 0
                with (
                    patch("bui.manager.tabs.network.connect_instance_net_control", return_value=_FakeCtrl()),
                    patch("bui.manager.services.persist_dns_state", side_effect=CompartmentError("disk full")),
                ):
                    net_tab.apply_dns_action("allow")
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert poll_calls == 1
                assert "disk full" in str(screen.query_one("#inspector-status", Static).render())

                # 2. Vary status_message to completely arbitrary wording (no English keywords at all):
                # live_changed=True, persisted=False MUST still trigger exactly 1 refresh for DNS, expose, unexpose.
                for idx, action_kind in enumerate(("dns", "expose", "unexpose")):
                    poll_calls = 0
                    opaque_res = ServiceResult(
                        ok=False,
                        status_message=f"opaque-outcome-{idx}",
                        live_changed=True,
                        persisted=False,
                    )
                    if action_kind == "dns":
                        with patch("bui.manager.tabs.network.apply_dns_rule", return_value=opaque_res):
                            net_tab.apply_dns_action("allow")
                    elif action_kind == "expose":
                        with patch("bui.manager.tabs.network.expose_compartment_port", return_value=opaque_res):
                            net_tab._apply_expose_result(
                                {"sandbox_port": 8080, "host_port": 18080, "host_addr": "127.0.0.1", "persist": True},
                                None,
                            )
                    else:
                        dummy_row = PortRow(
                            proto="tcp",
                            sandbox_port=8080,
                            sandbox_display="127.0.0.1:8080",
                            dial_address="127.0.0.1",
                            process_label="app",
                            instance_id="w1",
                            network_mode="filter",
                        )
                        ports_panel = net_tab.query_one("#ports-panel")
                        ports_panel.selected_row = lambda r=dummy_row: r  # type: ignore[method-assign]
                        with patch("bui.manager.tabs.network.unexpose_compartment_port", return_value=opaque_res):
                            net_tab.unexpose_selected_port()

                    await app.workers.wait_for_complete()
                    await pilot.pause()
                    assert poll_calls == 1, f"{action_kind} should trigger exactly 1 refresh"

                # 3. Converse: deceptive English message ("Live rule applied" / "Port exposed live" / "Error:")
                # with live_changed=False, persisted=False MUST trigger ZERO refreshes!
                poll_calls = 0
                deceptive_dns = ServiceResult(
                    ok=False,
                    status_message="Live rule applied (fake prose)",
                    live_changed=False,
                    persisted=False,
                )
                with patch("bui.manager.tabs.network.apply_dns_rule", return_value=deceptive_dns):
                    net_tab.apply_dns_action("allow")
                deceptive_cut = ServiceResult(
                    ok=False,
                    status_message="Error: transient failure",
                    live_changed=False,
                )
                with patch("bui.manager.tabs.network.toggle_network_cut", return_value=deceptive_cut):
                    net_tab.toggle_cut()
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert poll_calls == 0

    @pytest.mark.asyncio
    async def test_periodic_timer_coalesces_slow_polls_so_cut_reaches_restore_and_restores_once(
        self, tmp_path
    ):
        """Regression (#291): when periodic refresh ticks faster than slow network polls,
        in-flight polls are coalesced so Cut reaches Restore and the next click restores exactly once."""
        import asyncio
        import time
        from unittest.mock import patch

        from bui.manager import inspector as insp_mod
        from bui.manager.tabs.network_models import NetworkPollData

        comp_root = tmp_path / "compartments"
        proc_root = tmp_path / "proc"
        rdir = tmp_path / "running"
        rdir.mkdir(parents=True, exist_ok=True)
        create_compartment("slowpoll", policy="ai-cli", color="red", base_dir=comp_root)
        _write_fake_proc(proc_root, pid=7601, name="app")
        cg_dir = _write_fake_cgroup(tmp_path, "slowpoll", 7601)
        register_running_instance(
            RunningInstance(
                instance_id="sp1",
                compartment="slowpoll",
                command=["app"],
                root_pid=7601,
                cgroup_path=str(cg_dir),
                network_mode="filter",
                net_control_socket=str(rdir / "sp1.sock"),
            ),
            running_dir=rdir,
        )

        state = {"cut": False, "cut_calls": 0, "restore_calls": 0, "delay_polls": False}

        class _FakeCtrl:
            def __init__(self) -> None:
                self.timeout = 1.0

            def status(self) -> dict:
                if state["delay_polls"]:
                    # Slower than the 0.12s periodic refresh timer (ratio ~2.5x, mirroring 2.4s vs 2.0s / 750ms vs 400ms)
                    time.sleep(0.30)
                return {
                    "ok": True,
                    "cut": state["cut"],
                    "firewall": {"ip_mode": "off", "ip_cidrs": []},
                    "dns": {"mode": "whitelist", "hosts": [], "deny_hosts": []},
                    "ports": {"static_expose_ports": []},
                }

            def status_with_log(self, limit: int = 80) -> tuple[dict, list[dict]]:
                return self.status(), []

            def cut_network(self) -> dict:
                state["cut"] = True
                state["cut_calls"] += 1
                return {"ok": True, "cut": True}

            def restore_network(self) -> dict:
                state["cut"] = False
                state["restore_calls"] += 1
                return {"ok": True, "cut": False}

        fake_ctrl = _FakeCtrl()
        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=rdir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0.12,
        )

        with (
            patch("bui.manager.tabs.network_models.connect_instance_net_control", return_value=fake_ctrl),
            patch("bui.manager.services.connect_instance_net_control", return_value=fake_ctrl),
            patch("bui.manager.tabs.network.connect_instance_net_control", return_value=fake_ctrl),
        ):
            async with app.run_test(size=(130, 36)) as pilot:
                await pilot.pause(0.05)
                screen = CompartmentInspectorScreen("slowpoll", initial_tab="tab-network")
                app.push_screen(screen)
                await asyncio.sleep(0.10)
                await pilot.pause(0.05)

                net_tab = screen.query_one("#network-tab-widget")
                cut_btn = net_tab.query_one("#btn-net-toggle-cut", Button)
                assert net_tab.net_cut is False
                assert "Cut" in str(cut_btn.label)

                # Enable slow polls (>2x timer interval) and click Cut
                state["delay_polls"] = True
                await pilot.click("#btn-net-toggle-cut")
                # Wait past multiple timer intervals (> 3x 0.12s) so slow post-Cut poll finishes
                await asyncio.sleep(0.55)
                await pilot.pause(0.05)

                assert state["cut_calls"] == 1
                assert state["restore_calls"] == 0
                assert net_tab.net_cut is True
                assert "Restore" in str(cut_btn.label)

                # Clicking the button again must call Restore exactly once (never Cut a second time)
                await pilot.click("#btn-net-toggle-cut")
                await asyncio.sleep(0.55)
                await pilot.pause(0.05)

                assert state["cut_calls"] == 1
                assert state["restore_calls"] == 1
                assert net_tab.net_cut is False
                assert "Cut" in str(cut_btn.label)

    @pytest.mark.asyncio
    async def test_inspector_network_tab_shows_degraded_controller_and_blacklist_doh_note_365_370(
        self, tmp_path
    ):
        """#365 & #370: Inspector Network tab surfaces controller errors as DEGRADED and shows DoH note in blacklist mode."""
        from unittest.mock import patch
        from bui.core.net.control import NetControlError
        from bui.core.runtime import InstanceSnapshot
        from bui.manager.tabs.network_models import format_network_summary

        # 1. Pure summary formatting for blacklist mode (DoH/hardcoded-IP note) + degraded warning
        snap = InstanceSnapshot(
            instance=RunningInstance(
                instance_id="bl-ui-1",
                compartment="work",
                command=["bash"],
                root_pid=5000,
                network_mode="filter",
                net_control_socket="/tmp/fake.sock",
            ),
            status="running",
            processes=[],
            process_tree=[],
            memory_bytes=0,
        )
        summary_bl, is_cut = format_network_summary(
            compartment=None,
            snapshots=[snap],
            net_statuses=[(snap, {"ok": True, "cut": False, "firewall": {"ip_mode": "off", "ip_cidrs": []}, "dns": {"mode": "blacklist", "hosts": ["evil.example"], "deny_hosts": []}})],
            listening_count=0,
            exposed_count=0,
            control_errors=[("bl-ui-2", "timeout")],
        )
        bl_str = str(summary_bl)
        assert is_cut is False
        assert "BUI_DNS_DENY" in bl_str
        assert "DoH (:443)" in bl_str
        assert "Controller degraded" in bl_str

        # 2. Live Inspector Network tab when all running controllers fail -> CONTROLLER DEGRADED
        comp_root = tmp_path / "compartments"
        proc_root = tmp_path / "proc"
        rdir = tmp_path / "running"
        rdir.mkdir(parents=True, exist_ok=True)
        create_compartment("degnet", policy="ai-cli", color="yellow", base_dir=comp_root)
        _write_fake_proc(proc_root, pid=7701, name="app")
        cg_dir = _write_fake_cgroup(tmp_path, "degnet", 7701)
        register_running_instance(
            RunningInstance(
                instance_id="dg1",
                compartment="degnet",
                command=["app"],
                root_pid=7701,
                cgroup_path=str(cg_dir),
                network_mode="filter",
                net_control_socket=str(rdir / "dg1.sock"),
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
        with (
            patch(
                "bui.manager.tabs.network_models.connect_instance_net_control",
                side_effect=NetControlError("socket dead"),
            ),
            patch(
                "bui.manager.services.connect_instance_net_control",
                side_effect=NetControlError("socket dead"),
            ),
        ):
            async with app.run_test(size=(130, 36)) as pilot:
                await app.workers.wait_for_complete()
                await pilot.pause()
                screen = CompartmentInspectorScreen("degnet", initial_tab="tab-network")
                app.push_screen(screen)
                await app.workers.wait_for_complete()
                await pilot.pause()
                summary = str(screen.query_one("#net-summary", Static).render())
                assert "CONTROLLER DEGRADED" in summary
                assert "socket dead" in summary
