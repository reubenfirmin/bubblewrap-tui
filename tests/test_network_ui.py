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
                profiles_dir=tmp_path / "profiles",
                refresh_interval=0,
            )
            async with app.run_test(size=(120, 32)) as pilot:
                await pilot.pause()
                assert app._rows["agents"].has_net_control is True
                assert app._rows["agents"].net_cut is False

                # Press 'w' on dashboard to cut network immediately
                await pilot.press("w")
                await pilot.pause()
                assert ctrl.cut is True
                assert app._rows["agents"].net_cut is True
                assert "Cut network" in str(app.query_one("#status-bar", Static).render())

                # Click Net Cut button to restore
                await pilot.click("#btn-net-cut")
                await pilot.pause()
                assert ctrl.cut is False
                assert app._rows["agents"].net_cut is False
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
