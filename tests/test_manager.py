"""Textual pilot tests for CompartmentManagerApp dashboard and lifecycle actions (T10)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from textual.widgets import Button, Checkbox, DataTable, Input, Select, Static

from bui.core.compartments import create_compartment, list_compartments, load_compartment
from bui.core.desktop import install_manager_desktop_entry
from bui.core.runtime import RunningInstance, register_running_instance, unregister_running_instance
from bui.manager.app import CompartmentManagerApp


from helpers.procfs import write_fake_proc
from types import SimpleNamespace
from unittest.mock import MagicMock
from rich.text import Text
from bui.core.desktop import DesktopEntryInfo
from bui.manager.inspector_modals import SandboxAppPickerModal
from bui.manager.tabs.apps import AppsTab
from bui.manager.tabs.secrets import SecretsTab
from bui.core.net import NetControlError
from bui.core.runtime import InstanceSnapshot, RuntimeControlError
from bui.manager.services import (
    ManagerContext,
    apply_dns_rule,
    destroy_compartment_with_instances,
    stop_compartment_instances,
    toggle_network_cut,
)


def _make_running_scope(
    tmp_path: Path,
    *,
    running_dir: Path,
    proc_root: Path,
    instance_id: str,
    compartment: str,
    pid: int,
    command: list[str],
    frozen: bool = False,
) -> Path:
    write_fake_proc(proc_root, pid=pid, ppid=1, name=Path(command[0]).name, cmdline=command, ns_pid=1)
    cg_dir = tmp_path / f"bui-{compartment}-{instance_id}.scope"
    cg_dir.mkdir(exist_ok=True)
    (cg_dir / "cgroup.procs").write_text(f"{pid}\n")
    (cg_dir / "memory.current").write_text(str(16 * 1024 * 1024))
    (cg_dir / "cpu.stat").write_text("usage_usec 1200000\n")
    (cg_dir / "cgroup.freeze").write_text("1\n" if frozen else "0\n")

    inst = RunningInstance(
        instance_id=instance_id,
        compartment=compartment,
        command=command,
        root_pid=pid,
        cgroup_path=str(cg_dir),
        network_mode="filter",
    )
    register_running_instance(inst, running_dir=running_dir)
    return cg_dir


class TestCompartmentManagerDashboard:
    """Verify rendering, live refresh, and lifecycle modals in CompartmentManagerApp."""

    @pytest.mark.asyncio
    async def test_empty_state_shown_when_no_compartments(self, tmp_path):
        app = CompartmentManagerApp(
            base_dir=tmp_path / "compartments",
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        async with app.run_test() as pilot:
            await pilot.pause()
            table = app.query_one("#compartments-table", DataTable)
            empty = app.query_one("#empty-state", Static)
            assert "hidden" in table.classes
            assert "hidden" not in empty.classes
            assert "Compartments: 0" in str(app.query_one("#summary-bar", Static).render())

    @pytest.mark.asyncio
    async def test_renders_compartments_and_refreshes_external_changes(self, tmp_path):
        comp_root = tmp_path / "compartments"
        running_dir = tmp_path / "running"
        proc_root = tmp_path / "proc"

        create_compartment("alpha", policy="ai-cli", color="green", base_dir=comp_root)
        create_compartment("beta", policy="browser", color="red", disposable=True, base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        async with app.run_test() as pilot:
            await pilot.pause()
            table = app.query_one("#compartments-table", DataTable)
            assert table.row_count == 2
            assert app._rows["alpha"].status == "stopped"
            assert app._rows["beta"].status == "stopped"

            # Simulate an external .desktop or shim launch starting 'alpha'
            cg_dir = _make_running_scope(
                tmp_path,
                running_dir=running_dir,
                proc_root=proc_root,
                instance_id="ext1",
                compartment="alpha",
                pid=4001,
                command=["pi"],
            )
            app.refresh_compartments()
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

            assert app._rows["alpha"].status == "running"
            assert app._rows["alpha"].process_count == 1
            assert "Running: 1" in str(app.query_one("#summary-bar", Static).render())

            # Simulate external exit
            (cg_dir / "cgroup.procs").write_text("")
            unregister_running_instance("ext1", running_dir=running_dir)
            app.refresh_compartments()
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert app._rows["alpha"].status == "stopped"

    @pytest.mark.asyncio
    async def test_new_modal_and_streamlined_action_bar(self, tmp_path):
        comp_root = tmp_path / "compartments"
        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()

            # Removed clutter buttons must not exist on main action bar
            for removed_id in ("#btn-shell", "#btn-clone", "#btn-reset", "#btn-kill"):
                assert app.query(removed_id).first() is None if len(app.query(removed_id)) else True
                assert len(app.query(removed_id)) == 0

            # With zero compartments, selection-dependent controls are disabled
            assert app.query_one("#btn-pause", Button).disabled is True
            assert app.query_one("#btn-net-cut", Button).disabled is True
            assert app.query_one("#btn-stop", Button).disabled is True
            assert app.query_one("#btn-destroy", Button).disabled is True

            # Press 'n' to open NewCompartmentModal
            await pilot.press("n")
            await pilot.pause()
            app.screen.query_one("#new-comp-name", Input).value = "antigravity"
            app.screen.query_one("#new-comp-policy", Select).value = "ai-gui-electron"
            app.screen.query_one("#new-comp-color", Select).value = "purple"
            await pilot.click("#new-comp-create-btn")
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

            loaded = load_compartment("antigravity", base_dir=comp_root)
            assert loaded.policy == "ai-gui-electron"
            assert loaded.color == "purple"
            assert app.query_one("#compartments-table", DataTable).row_count == 1

            # Stopped compartment: Inspect/Launch/Destroy enabled; Pause/Cut Net/Stop disabled
            assert app.query_one("#btn-inspect", Button).disabled is False
            assert app.query_one("#btn-launch", Button).disabled is False
            assert app.query_one("#btn-destroy", Button).disabled is False
            assert app.query_one("#btn-pause", Button).disabled is True
            assert app.query_one("#btn-net-cut", Button).disabled is True
            assert app.query_one("#btn-stop", Button).disabled is True

    @pytest.mark.asyncio
    async def test_pause_resume_stop_and_destroy_with_dynamic_labels_and_confirmations(self, tmp_path):
        comp_root = tmp_path / "compartments"
        running_dir = tmp_path / "running"
        proc_root = tmp_path / "proc"

        comp = create_compartment("work", policy="ai-cli", base_dir=comp_root)
        (comp.get_home_dir(comp_root) / "file.txt").write_text("hello")
        cg_dir = _make_running_scope(
            tmp_path,
            running_dir=running_dir,
            proc_root=proc_root,
            instance_id="run1",
            compartment="work",
            pid=5001,
            command=["/bin/bash"],
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=tmp_path / "profiles",
            applications_dir=tmp_path / "apps",
            bin_dir=tmp_path / "bin",
            icons_dir=tmp_path / "icons",
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert app._rows["work"].status == "running"

            pause_btn = app.query_one("#btn-pause", Button)
            stop_btn = app.query_one("#btn-stop", Button)
            assert str(pause_btn.label) == "Pause"
            assert pause_btn.variant == "warning"
            assert pause_btn.disabled is False
            assert str(stop_btn.label) == "Stop"
            assert stop_btn.disabled is False

            # Pause via 'p' -> button flips dynamically to Resume (success)
            await pilot.press("p")
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert (cg_dir / "cgroup.freeze").read_text().strip() == "1"
            assert app._rows["work"].status == "paused"
            assert str(pause_btn.label) == "Resume"
            assert pause_btn.variant == "success"

            # Resume via 'p' -> button flips back to Pause (warning)
            await pilot.press("p")
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert (cg_dir / "cgroup.freeze").read_text().strip() == "0"
            assert app._rows["work"].status == "running"
            assert str(pause_btn.label) == "Pause"
            assert pause_btn.variant == "warning"

            # Stop via 's' -> Cancel first (must stay running)
            await pilot.press("s")
            await pilot.pause()
            await pilot.click("#confirm-cancel-btn")
            await pilot.pause()
            assert app._rows["work"].status == "running"

            # Stop via 's' -> Confirm stops compartment and disables Pause/Stop
            with patch("bui.core.runtime.lifecycle.os.kill"):
                await pilot.press("s")
                await pilot.pause()
                await pilot.click("#confirm-ok-btn")
                await pilot.pause()
                await app.workers.wait_for_complete()
                await pilot.pause()
            assert app._rows["work"].status == "stopped"
            assert pause_btn.disabled is True
            assert stop_btn.disabled is True

            # Destroy via 'd' -> Confirm deletes compartment completely
            await pilot.press("d")
            await pilot.pause()
            await pilot.click("#confirm-ok-btn")
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert list_compartments(base_dir=comp_root) == []

    @pytest.mark.asyncio
    async def test_new_modal_lists_builtin_and_custom_profiles_even_when_dir_preexisted(self, tmp_path):
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir()
        # Simulate pre-existing profiles dir without .defaults/ having only ai-cli + custom profile
        (profiles_dir / "ai-cli.json").write_text("{}")
        (profiles_dir / "my-custom.json").write_text("{}")

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            sel = app.screen.query_one("#new-comp-policy", Select)
            option_values = [val for _label, val in sel._options if val != Select.NULL]
            assert option_values == [
                "ai-cli",
                "ai-gui-electron",
                "browser",
                "my-custom",
                "untrusted",
            ]

    @pytest.mark.asyncio
    async def test_launch_modal_invokes_launcher(self, tmp_path):
        comp_root = tmp_path / "compartments"
        create_compartment("ai", base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            with patch.object(app, "_spawn_launcher") as mock_spawn:
                await pilot.press("l")
                await pilot.pause()
                app.screen.query_one("#launch-cmd-input", Input).value = "/usr/bin/chrome --incognito"
                app.screen.query_one("#launch-bind-cwd", Checkbox).value = True
                await pilot.click("#launch-ok-btn")
                await pilot.pause()

                mock_spawn.assert_called_once_with(
                    "ai",
                    ["/usr/bin/chrome", "--incognito"],
                    detach=True,
                    bind_cwd=True,
                )


def _write_fake_net_dev(proc_root: Path, pid: int, *, rx_bytes: int, tx_bytes: int, iface: str = "tap0", lo_bytes: int = 999999) -> None:
    net_dir = proc_root / str(pid) / "net"
    net_dir.mkdir(parents=True, exist_ok=True)
    (net_dir / "dev").write_text(
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
        f"    lo: {lo_bytes} 100 0 0 0 0 0 0 {lo_bytes} 100 0 0 0 0 0 0\n"
        f"  {iface}: {rx_bytes} 42 0 0 0 0 0 0 {tx_bytes} 24 0 0 0 0 0 0\n"
    )


def test_net_dev_parsing_rate_tracker_and_formatting(tmp_path):
    from bui.core.runtime import (
        InstanceSnapshot,
        NetRateTracker,
        ProcessInfo,
        format_byte_rate,
        parse_proc_net_dev,
        read_instance_net_bytes,
    )

    proc_root = tmp_path / "proc"
    _write_fake_net_dev(proc_root, 5001, rx_bytes=1024 * 100, tx_bytes=1024 * 25, lo_bytes=5_000_000)

    # Loopback is excluded; only tap0 non-lo bytes are returned
    assert parse_proc_net_dev(proc_root / "5001" / "net" / "dev") == (102400, 25600)

    # Offline / lo-only returns None
    lo_only = tmp_path / "lo_only"
    lo_only.write_text(
        "Inter-| Receive | Transmit\n"
        " face | bytes ... | bytes ...\n"
        "    lo: 1234 1 0 0 0 0 0 0 5678 1 0 0 0 0 0 0\n"
    )
    assert parse_proc_net_dev(lo_only) is None

    # Full mode never reports host-wide net/dev traffic
    full_inst = RunningInstance(instance_id="f1", compartment="c", command=["sh"], root_pid=5001, network_mode="full")
    proc_info = ProcessInfo(pid=5001, ppid=1, name="sh", state="S", cmdline="sh", ns_pid=1)
    assert read_instance_net_bytes(full_inst, [proc_info], proc_root=proc_root) == (None, None)

    # Isolated filter mode reads tap0 bytes and ignores host-side pasta process
    pasta_info = ProcessInfo(pid=5000, ppid=1, name="pasta", state="S", cmdline="pasta --config-net", ns_pid=5000)
    _write_fake_net_dev(proc_root, 5000, rx_bytes=999_999_999, tx_bytes=888_888_888, iface="enp0s3")
    filt_inst = RunningInstance(instance_id="p1", compartment="c", command=["sh"], root_pid=5000, network_mode="filter")
    assert read_instance_net_bytes(filt_inst, [pasta_info, proc_info], proc_root=proc_root) == (102400, 25600)

    # Rate tracker computes live B/s across monotonic ticks and formats cleanly
    tracker = NetRateTracker(min_interval=0.1)
    s1 = InstanceSnapshot(
        instance=filt_inst, status="running", processes=[proc_info], process_tree=[],
        memory_bytes=0, net_rx_bytes=102400, net_tx_bytes=25600,
    )
    tracker.apply_to_snapshots([s1], now=10.0)
    assert s1.net_rx_rate is None and s1.net_tx_rate is None

    s2 = InstanceSnapshot(
        instance=filt_inst, status="running", processes=[proc_info], process_tree=[],
        memory_bytes=0, net_rx_bytes=102400 + 2 * 1024 * 1024, net_tx_bytes=25600 + 512 * 1024,
    )
    tracker.apply_to_snapshots([s2], now=12.0)
    assert s2.net_rx_rate == pytest.approx(1024 * 1024.0)
    assert s2.net_tx_rate == pytest.approx(256 * 1024.0)
    assert format_byte_rate(s2.net_rx_rate) == "1.0 MiB/s"
    assert format_byte_rate(s2.net_tx_rate) == "256.0 KiB/s"
    assert format_byte_rate(0.0) == "0 B/s"
    assert format_byte_rate(None, pending="…") == "…"


@pytest.mark.asyncio
async def test_dashboard_live_net_columns_and_inspector_cumulative_details(tmp_path):
    comp_root = tmp_path / "compartments"
    running_dir = tmp_path / "running"
    proc_root = tmp_path / "proc"

    create_compartment("browser-a", policy="browser", color="orange", base_dir=comp_root)
    create_compartment("idle-b", policy="ai-cli", color="blue", base_dir=comp_root)

    _make_running_scope(
        tmp_path,
        running_dir=running_dir,
        proc_root=proc_root,
        instance_id="net1",
        compartment="browser-a",
        pid=6001,
        command=["chrome"],
    )
    _write_fake_net_dev(proc_root, 6001, rx_bytes=1024 * 1024, tx_bytes=256 * 1024)

    t_now = [100.0]

    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=running_dir,
        proc_root=proc_root,
        cgroup_root=tmp_path,
        profiles_dir=tmp_path / "profiles",
        refresh_interval=0,
    )
    orig_apply = app._net_tracker.apply_to_snapshots

    def _apply_with_clock(snaps, **kwargs):
        return orig_apply(snaps, now=t_now[0], **kwargs)

    with patch.object(app._net_tracker, "apply_to_snapshots", side_effect=_apply_with_clock):
        async with app.run_test(size=(140, 34)) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            table = app.query_one("#compartments-table", DataTable)
            col_labels = [str(col.label) for col in table.columns.values()]
            assert "Net ↓" in col_labels
            assert "Net ↑" in col_labels
            down_idx = col_labels.index("Net ↓")
            up_idx = col_labels.index("Net ↑")

            # First sample shows pending "…" for running isolated compartment, "-" for stopped
            row0 = table.get_row_at(0)
            row1 = table.get_row_at(1)
            assert str(row0[down_idx]) == "…"
            assert str(row0[up_idx]) == "…"
            assert str(row1[down_idx]) == "-"
            assert str(row1[up_idx]) == "-"

            # Advance counters (+2 MiB RX, +512 KiB TX over 2.0s -> 1.0 MiB/s down, 256.0 KiB/s up)
            t_now[0] = 102.0
            _write_fake_net_dev(
                proc_root,
                6001,
                rx_bytes=3 * 1024 * 1024,
                tx_bytes=768 * 1024,
            )
            app.refresh_compartments()
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

            row0 = table.get_row_at(0)
            assert str(row0[down_idx]) == "1.0 MiB/s"
            assert str(row0[up_idx]) == "256.0 KiB/s"

            # Open Inspector details: header shows cumulative totals, Network tab shows live + cumulative
            await pilot.press("i")
            await pilot.pause()
            header_text = str(app.screen.query_one("#inspector-header", Static).render())
            assert "↓3.0 MiB" in header_text
            assert "↑768.0 KiB" in header_text

            net_summary = str(app.screen.query_one("#net-summary", Static).render())
            assert "Traffic:" in net_summary
            assert "1.0 MiB/s" in net_summary
            assert "total 3.0 MiB" in net_summary
            assert "256.0 KiB/s" in net_summary
            assert "total 768.0 KiB" in net_summary


@pytest.mark.asyncio
async def test_dashboard_disk_usage_column_and_async_worker(tmp_path):
    comp_root = tmp_path / "compartments"
    comp_a = create_compartment("alpha", policy="ai-cli", base_dir=comp_root)
    create_compartment("beta", policy="browser", disposable=True, base_dir=comp_root)

    # Seed 2 KiB inside alpha's persistent home plus a symlink that must not double-count
    nested = comp_a.get_home_dir(comp_root) / "cache"
    nested.mkdir(parents=True, exist_ok=True)
    data_file = nested / "blob.bin"
    data_file.write_bytes(b"x" * 2048)
    (nested / "link.bin").symlink_to(data_file)

    # Timer-disabled mode (refresh_interval=0) still polls via background worker
    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=tmp_path / "running",
        proc_root=tmp_path / "proc",
        profiles_dir=tmp_path / "profiles",
        refresh_interval=0,
    )
    async with app.run_test(size=(140, 34)) as pilot:
        await pilot.pause()
        await app.workers.wait_for_complete()
        await pilot.pause()
        table = app.query_one("#compartments-table", DataTable)
        col_labels = [str(col.label) for col in table.columns.values()]
        assert "Disk" in col_labels
        disk_idx = col_labels.index("Disk")

        row_alpha = table.get_row_at(0)
        row_beta = table.get_row_at(1)
        assert str(row_alpha[disk_idx]) == "2.0 KiB"
        assert str(row_beta[disk_idx]) == "tmpfs"
        assert "Disk: 2.0 KiB" in str(app.query_one("#summary-bar", Static).render())

    # Async background worker mode (refresh_interval > 0)
    app_bg = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=tmp_path / "running",
        proc_root=tmp_path / "proc",
        profiles_dir=tmp_path / "profiles",
        refresh_interval=10.0,
    )
    async with app_bg.run_test(size=(140, 34)) as pilot:
        await pilot.pause()
        await app_bg.workers.wait_for_complete()
        await pilot.pause()
        table = app_bg.query_one("#compartments-table", DataTable)
        disk_idx = [str(col.label) for col in table.columns.values()].index("Disk")
        assert str(table.get_row_at(0)[disk_idx]) == "2.0 KiB"
        assert str(table.get_row_at(1)[disk_idx]) == "tmpfs"
        assert "Disk: 2.0 KiB" in str(app_bg.query_one("#summary-bar", Static).render())


def test_install_manager_desktop_entry_validates(tmp_path):
    path = install_manager_desktop_entry(applications_dir=tmp_path)
    assert path.is_file()
    assert path.name == "bui.desktop"
    content = path.read_text()
    assert "Name=bui Compartment Manager" in content
    exec_line = next(line for line in content.splitlines() if line.startswith("Exec="))
    assert exec_line == "Exec=bui" or exec_line.endswith("/bui")
    assert "Terminal=true" in content

    validator = shutil.which("desktop-file-validate")
    if validator:
        res = subprocess.run([validator, str(path)], capture_output=True, text=True)
        assert res.returncode == 0, f"desktop-file-validate failed:\n{res.stdout}\n{res.stderr}"


@pytest.mark.asyncio
async def test_new_compartment_modal_autoslugify_with_live_preview(tmp_path):
    comp_root = tmp_path / "compartments"
    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=tmp_path / "running",
        proc_root=tmp_path / "proc",
        profiles_dir=tmp_path / "profiles",
        refresh_interval=0.0,
    )
    async with app.run_test(size=(140, 34)) as pilot:
        await pilot.pause()

        # NewCompartmentModal auto-slugifies "new compartment" -> "new-compartment"
        await pilot.press("n")
        await pilot.pause()
        name_input = app.screen.query_one("#new-comp-name", Input)
        hint_label = app.screen.query_one("#new-comp-name-hint", Static)
        name_input.value = "new compartment"
        await pilot.pause()
        assert not hint_label.has_class("hidden")
        assert "new-compartment" in str(hint_label.render())
        await pilot.click("#new-comp-create-btn")
        await pilot.pause()

        created = load_compartment("new-compartment", base_dir=comp_root)
        assert created.name == "new-compartment"
        assert created.compact_header is False

        # Verify compact_header checkbox on NewCompartmentModal creates with compact_header=True
        await pilot.press("n")
        await pilot.pause()
        app.screen.query_one("#new-comp-name", Input).value = "ergo"
        app.screen.query_one("#new-comp-compact-header", Checkbox).value = True
        await pilot.click("#new-comp-create-btn")
        await pilot.pause()
        assert load_compartment("ergo", base_dir=comp_root).compact_header is True


@pytest.mark.asyncio
@pytest.mark.parametrize("term_size", [(85, 34), (80, 24)])
async def test_narrow_mode_layout_summary_columns_and_media_button(tmp_path, term_size):
    """Narrow dashboard keeps single-line summary, aligned 1-cell media icons, combined Net column, and styled Media button."""
    import unicodedata
    from rich.cells import cell_len
    from bui.manager.media_ui import MEDIA_ICONS

    for icon in MEDIA_ICONS.values():
        assert cell_len(icon) == 1
        assert all(unicodedata.east_asian_width(ch) == "Na" for ch in icon)

    comp_root = tmp_path / "compartments"
    running_dir = tmp_path / "running"
    proc_root = tmp_path / "proc"

    create_compartment("chrome", policy="browser", color="orange", base_dir=comp_root)
    create_compartment("tuneconsole", policy="ai-cli", color="blue", base_dir=comp_root)
    cg_dir = _make_running_scope(
        tmp_path,
        running_dir=running_dir,
        proc_root=proc_root,
        instance_id="tc1",
        compartment="tuneconsole",
        pid=7001,
        command=["tuneconsole"],
    )
    (cg_dir / "memory.current").write_text(str(int(1.5 * 1024**3)))
    _write_fake_net_dev(proc_root, 7001, rx_bytes=1024, tx_bytes=1024)

    t_now = [200.0]
    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=running_dir,
        proc_root=proc_root,
        cgroup_root=tmp_path,
        profiles_dir=tmp_path / "profiles",
        refresh_interval=0,
    )
    orig_apply = app._net_tracker.apply_to_snapshots

    def _apply_with_clock(snaps, **kwargs):
        return orig_apply(snaps, now=t_now[0], **kwargs)

    with patch.object(app._net_tracker, "apply_to_snapshots", side_effect=_apply_with_clock):
        async with app.run_test(size=term_size) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            # Advance net counters so both RX and TX rates display
            t_now[0] = 202.0
            _write_fake_net_dev(proc_root, 7001, rx_bytes=1024 + 74, tx_bytes=1024 + 74)
            app.refresh_compartments()
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

            summary = app.query_one("#summary-bar", Static)
            summary_str = str(summary.render())
            assert summary.display is False
            assert "Comps:" in summary_str or "Compartments:" in summary_str
            assert "Run:" in summary_str or "Running:" in summary_str
            assert "Disk:" in summary_str or "B" in summary_str
            assert app.BINDINGS[0].key == "q"
            assert app.BINDINGS[0].description == "Quit"
            assert app.query_one("#btn-new", Button).outer_size.height == 1
            assert app.query_one("#btn-media", Button).outer_size.height == 1

            table = app.query_one("#compartments-table", DataTable)
            col_labels = [str(col.label) for col in table.columns.values()]
            assert "Net ↓/↑" in col_labels
            assert "Net ↓" not in col_labels
            assert "Net ↑" not in col_labels
            net_idx = col_labels.index("Net ↓/↑")
            media_idx = col_labels.index("Media")
            row_tc = table.get_row_at(1)
            assert "↓37B" in str(row_tc[net_idx])
            assert "↑37B" in str(row_tc[net_idx])
            assert cell_len(str(row_tc[media_idx])) == 5

            if term_size == (85, 34):
                assert table.show_horizontal_scrollbar is False

            media_btn = app.query_one("#btn-media", Button)
            assert str(media_btn.label) == "Media"
            assert media_btn.variant == "primary"


@pytest.mark.asyncio
async def test_enter_in_control_panel_always_inspects_even_after_button_click_or_hover(tmp_path):
    """Pressing Enter after clicking a button or while hovering a row always opens Inspector."""
    from bui.manager.inspector import CompartmentInspectorScreen

    comp_root = tmp_path / "compartments"
    running_dir = tmp_path / "running"
    proc_root = tmp_path / "proc"
    create_compartment("alpha", policy="ai-cli", color="blue", base_dir=comp_root)
    create_compartment("beta", policy="browser", color="orange", base_dir=comp_root)
    _make_running_scope(
        tmp_path,
        running_dir=running_dir,
        proc_root=proc_root,
        instance_id="a1",
        compartment="alpha",
        pid=8101,
        command=["alpha"],
    )

    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=running_dir,
        proc_root=proc_root,
        cgroup_root=tmp_path,
        profiles_dir=tmp_path / "profiles",
        refresh_interval=0,
    )
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        # 1. Click New, cancel with Esc, press Enter -> opens Inspector (not New modal again)
        await pilot.click("#btn-new")
        await pilot.pause()
        await pilot.press("escape")
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, CompartmentInspectorScreen)
        assert app.screen.compartment_name == "alpha"

        # Return to dashboard
        await pilot.press("escape")
        await pilot.pause()

        # 2. Explicitly focus Destroy button, hover row 1 ("beta"), press Enter -> inspects "beta"
        table = app.query_one("#compartments-table", DataTable)
        app.query_one("#btn-destroy", Button).focus()
        await pilot.pause()
        with (
            patch.object(type(table), "is_mouse_over", new_callable=lambda: property(lambda _self: True)),
            patch.object(type(table), "hover_row", new_callable=lambda: property(lambda _self: 1)),
        ):
            await pilot.press("enter")
            await pilot.pause()
        assert isinstance(app.screen, CompartmentInspectorScreen)
        assert app.screen.compartment_name == "beta"


@pytest.mark.asyncio
async def test_control_panel_hides_empty_ready_status_bar(tmp_path):
    """Control panel does not render an errant 'Ready' line above the footer ribbon."""
    comp_root = tmp_path / "compartments"
    create_compartment("alpha", policy="ai-cli", color="blue", base_dir=comp_root)
    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=tmp_path / "running",
        proc_root=tmp_path / "proc",
        cgroup_root=tmp_path,
        profiles_dir=tmp_path / "profiles",
        refresh_interval=0,
    )
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        bar = app.query_one("#status-bar", Static)
        assert "Ready" not in str(bar.render())
        assert bar.has_class("hidden")
        assert bar.display is False

        app._set_status("Saved")
        await pilot.pause()
        assert not bar.has_class("hidden")
        assert bar.display is True
        assert "Saved" in str(bar.render())


@pytest.mark.asyncio
async def test_narrow_dynamic_action_buttons_resize_for_resume_and_restore_net(tmp_path):
    """Switching Pause -> Resume and Cut Net -> Restore Net relayouts buttons so labels never clip."""
    from bui.core.runtime import InstanceSnapshot, RunningInstance

    comp_root = tmp_path / "compartments"
    running_dir = tmp_path / "running"
    proc_root = tmp_path / "proc"
    create_compartment("alpha", policy="ai-cli", color="blue", base_dir=comp_root)
    create_compartment("beta", policy="ai-cli", color="green", base_dir=comp_root)

    inst = RunningInstance(
        instance_id="b1",
        compartment="beta",
        command=["beta"],
        root_pid=9002,
        network_mode="filter",
        net_control_socket="/tmp/fake.sock",
    )
    paused_snap = InstanceSnapshot(
        instance=inst,
        status="paused",
        processes=[],
        process_tree=[],
        memory_bytes=0,
    )

    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=running_dir,
        proc_root=proc_root,
        cgroup_root=tmp_path,
        profiles_dir=tmp_path / "profiles",
        refresh_interval=0,
    )
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        pause_btn = app.query_one("#btn-pause", Button)
        net_btn = app.query_one("#btn-net-cut", Button)
        assert str(pause_btn.label) == "Pause"
        assert str(net_btn.label) == "Cut Net"

        # Swap selected row to a paused + net-cut compartment
        app._rows["alpha"].snapshots = [paused_snap]
        app._rows["alpha"].has_net_control = True
        app._rows["alpha"].net_cut = True
        app._update_action_bar()
        await pilot.pause()

        assert str(pause_btn.label) == "Resume"
        assert pause_btn.content_size.width >= len("Resume") + 2
        assert str(net_btn.label) == "Restore Net"
        assert net_btn.content_size.width >= len("Restore Net") + 2


@pytest.mark.asyncio
async def test_delayed_first_poll_cannot_overwrite_manual_refresh_or_rate_trackers(tmp_path):
    """Regression (#281): delayed first poll is rejected before mutating rows or rate trackers,
    manual refresh stays off the UI thread with --refresh 0, and burst refreshes coalesce."""
    import asyncio
    import threading
    from bui.manager import services as mgr_services

    comp_root = tmp_path / "compartments"
    running_dir = tmp_path / "running"
    proc_root = tmp_path / "proc"
    create_compartment("alpha", policy="ai-cli", color="green", base_dir=comp_root)

    ui_thread_id = threading.get_ident()
    poll1_entered = threading.Event()
    release_poll1 = threading.Event()
    poll_threads: list[int] = []
    call_counter = [0]
    real_inspect = mgr_services.inspect_all_running

    def _controlled_inspect(*args, **kwargs):
        poll_threads.append(threading.get_ident())
        call_counter[0] += 1
        call_num = call_counter[0]
        snaps = real_inspect(*args, **kwargs)
        if call_num == 1:
            # First poll saw alpha stopped; pause it until manual refresh completes.
            poll1_entered.set()
            release_poll1.wait(timeout=5.0)
        return snaps

    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=running_dir,
        proc_root=proc_root,
        cgroup_root=tmp_path,
        profiles_dir=tmp_path / "profiles",
        refresh_interval=0,  # --refresh 0: timer disabled, manual refresh must still use worker
    )
    rate_calls: list[int] = []
    orig_apply_net = app._net_tracker.apply_to_snapshots

    def _spy_net_rates(snaps, **kwargs):
        rate_calls.append(len(snaps))
        return orig_apply_net(snaps, **kwargs)

    with (
        patch.object(mgr_services, "inspect_all_running", side_effect=_controlled_inspect),
        patch.object(app._net_tracker, "apply_to_snapshots", side_effect=_spy_net_rates),
    ):
        async with app.run_test(size=(120, 32)) as pilot:
            # Wait for initial background poll (#1) to enter and block on release_poll1
            for _ in range(100):
                if poll1_entered.is_set():
                    break
                await asyncio.sleep(0.01)
            assert poll1_entered.is_set(), "Initial poll did not start on background worker"

            # Now start alpha and trigger a manual refresh ('r') while poll #1 is still blocked
            _make_running_scope(
                tmp_path,
                running_dir=running_dir,
                proc_root=proc_root,
                instance_id="m1",
                compartment="alpha",
                pid=9101,
                command=["/bin/bash"],
            )
            _write_fake_net_dev(proc_root, 9101, rx_bytes=4096, tx_bytes=1024)

            # Burst of manual refreshes in the same UI tick coalesces into one worker poll
            app.action_refresh()
            app.refresh_compartments(refresh_disk=True)
            app.refresh_compartments(refresh_disk=False)
            await pilot.pause()

            # Wait for poll #2 to finish and update rows while poll #1 is still blocked
            for _ in range(100):
                if app._rows.get("alpha") and app._rows["alpha"].status == "running":
                    break
                await asyncio.sleep(0.01)
                await pilot.pause()

            assert app._rows["alpha"].status == "running"
            assert call_counter[0] == 2  # Burst of 3 refreshes coalesced into 1 poll (#2)
            assert rate_calls == [1]  # Only poll #2 updated rate trackers

            # Now release delayed poll #1 (which captured stale stopped state)
            release_poll1.set()
            await app.workers.wait_for_complete()
            await pilot.pause()

            # Stale poll #1 must NOT overwrite UI rows or mutate rate trackers
            assert app._rows["alpha"].status == "running"
            assert rate_calls == [1]
            # Every poll (including --refresh 0 manual refresh) ran off the UI thread
            assert all(tid != ui_thread_id for tid in poll_threads)


# ---------------------------------------------------------------------------
# Manager table Rich Text escaping for untrusted strings
# ---------------------------------------------------------------------------


class TestManagerTableEscaping:
    """Manager tables wrap untrusted strings in Rich Text to prevent markup injection."""

    def test_manager_tables_wrap_untrusted_strings_in_rich_text(self, tmp_path):
        evil = "[red]boom[/red]"

        # AppsTab.render_launchers()
        fake_table = MagicMock()
        fake_empty = MagicMock()
        apps_tab = AppsTab("alpha")
        apps_tab._fake_app = SimpleNamespace(
            applications_dir=tmp_path,
            bin_dir=tmp_path,
        )
        with (
            patch.object(AppsTab, "manager_app", property(lambda self: self._fake_app)),
            patch.object(
                apps_tab,
                "query_one",
                side_effect=lambda sel, *_a: fake_table if "table" in sel else fake_empty,
            ),
            patch(
                "bui.manager.tabs.apps.list_managed_desktop_entries",
                return_value=[SimpleNamespace(entry_id=evil, name=evil)],
            ),
            patch(
                "bui.manager.tabs.apps.list_shims",
                return_value=[SimpleNamespace(name=evil, target_binary=evil)],
            ),
        ):
            apps_tab.render_launchers()

        assert fake_table.add_row.call_count == 2
        for call in fake_table.add_row.call_args_list:
            assert isinstance(call.args[1], Text)
            assert isinstance(call.args[2], Text)
            assert call.args[1].plain == evil
            assert call.args[2].plain == evil

        # SandboxAppPickerModal._populate()
        modal_table = MagicMock()
        modal = SandboxAppPickerModal("alpha")
        modal._all_entries = [
            DesktopEntryInfo(
                desktop_id=evil,
                path=tmp_path / "x.desktop",
                name=evil,
                exec_line="/bin/true",
                comment=evil,
            )
        ]
        with patch.object(modal, "query_one", return_value=modal_table):
            modal._populate("")
        args = modal_table.add_row.call_args.args
        assert all(isinstance(a, Text) for a in args[:3])
        assert args[0].plain == evil
        assert args[2].plain == evil

        # SecretsTab.render_secrets()
        sec_table = MagicMock()
        sec_table.cursor_row = 0
        sec_tab = SecretsTab("alpha")
        sec_tab._fake_app = SimpleNamespace(base_dir=tmp_path)
        sec_tab._revealed = {"API_KEY"}
        with (
            patch.object(SecretsTab, "manager_app", property(lambda self: self._fake_app)),
            patch.object(sec_tab, "query_one", return_value=sec_table),
            patch("bui.manager.tabs.secrets.list_compartment_secret_keys", return_value=["API_KEY"]),
            patch("bui.manager.tabs.secrets.load_compartment_secrets", return_value={"API_KEY": evil}),
        ):
            sec_tab.render_secrets()
        sargs = sec_table.add_row.call_args.args
        assert isinstance(sargs[0], Text) and isinstance(sargs[1], Text)
        assert sargs[1].plain == evil

# ---------------------------------------------------------------------------
# Headless Manager services behavior (#281)
# ---------------------------------------------------------------------------


def _make_snap(
    instance_id: str,
    compartment: str = "work",
    *,
    net_socket: str | None = "/tmp/sock",
    network_mode: str = "filter",
    status: str = "running",
) -> InstanceSnapshot:
    inst = RunningInstance(
        instance_id=instance_id,
        compartment=compartment,
        command=["sleep", "60"],
        root_pid=12345,
        net_control_socket=net_socket,
        network_mode=network_mode,
    )
    return InstanceSnapshot(
        instance=inst,
        processes=[],
        process_tree=[],
        memory_bytes=0,
        status=status,
    )


class TestHeadlessManagerServiceBehavior:
    """#281: headless Manager service operations and async manual refresh."""

    def test_toggle_network_cut_and_dns_consensus_headless(self, tmp_path):
        comp_root = tmp_path / "compartments"
        comp = create_compartment("work", base_dir=comp_root)
        ctx = ManagerContext(base_dir=comp_root, running_dir=tmp_path / "running")

        s1 = _make_snap("i1", "work", net_socket="/tmp/s1")
        s2 = _make_snap("i2", "work", net_socket="/tmp/s2")

        # Full network cut across 2 instances
        clients = {
            "i1": MagicMock(),
            "i2": MagicMock(),
        }
        res_cut = toggle_network_cut(
            "work",
            [s1, s2],
            currently_cut=False,
            connect_fn=lambda inst: clients[inst.instance_id],
        )
        assert res_cut.ok is True
        assert "all 2 running instance(s)" in res_cut.status_message
        clients["i1"].cut_network.assert_called_once()
        clients["i2"].cut_network.assert_called_once()

        # Partial failure when one socket errors
        bad_client = MagicMock()
        bad_client.restore_network.side_effect = NetControlError("timeout")
        res_partial = toggle_network_cut(
            "work",
            [s1, s2],
            currently_cut=True,
            connect_fn=lambda inst: clients["i1"] if inst.instance_id == "i1" else bad_client,
        )
        assert "Partial:" in res_partial.status_message
        assert "1 failed" in res_partial.status_message

        # DNS consensus: disagreeing instances must NOT persist
        c_a = MagicMock()
        c_a.allow_host.return_value = {"dns": {"mode": "whitelist", "hosts": ["a.com"], "deny_hosts": []}}
        c_b = MagicMock()
        c_b.allow_host.return_value = {"dns": {"mode": "whitelist", "hosts": ["b.com"], "deny_hosts": []}}
        res_disagree = apply_dns_rule(
            comp,
            [s1, s2],
            "example.com",
            "allow",
            persist=True,
            ctx=ctx,
            connect_fn=lambda inst: c_a if inst.instance_id == "i1" else c_b,
        )
        assert "NOT persisted" in res_disagree.status_message
        assert load_compartment("work", base_dir=comp_root).network.extra_hosts == []

        # DNS consensus: agreeing instances persist cleanly
        c_b.allow_host.return_value = {"dns": {"mode": "whitelist", "hosts": ["a.com"], "deny_hosts": []}}
        res_agree = apply_dns_rule(
            comp,
            [s1, s2],
            "a.com",
            "allow",
            persist=True,
            ctx=ctx,
            connect_fn=lambda inst: c_a if inst.instance_id == "i1" else c_b,
        )
        assert res_agree.ok is True
        assert "(persisted)" in res_agree.status_message
        assert load_compartment("work", base_dir=comp_root).network.extra_hosts == ["a.com"]

    def test_destroy_refuses_when_kill_fails_and_stop_reports_failures(self, tmp_path):
        comp_root = tmp_path / "compartments"
        create_compartment("victim", base_dir=comp_root)
        ctx = ManagerContext(base_dir=comp_root, running_dir=tmp_path / "running")
        snap = _make_snap("i9", "victim")

        res_stop = stop_compartment_instances(
            "victim",
            [snap],
            ctx=ctx,
            kill_fn=MagicMock(side_effect=RuntimeControlError("eperm")),
        )
        assert res_stop.ok is False
        assert "Error stopping" in res_stop.status_message

        res_destroy = destroy_compartment_with_instances(
            "victim",
            [snap],
            ctx=ctx,
            kill_fn=MagicMock(side_effect=RuntimeControlError("eperm")),
        )
        assert res_destroy.ok is False
        assert "Refused to destroy" in res_destroy.status_message
        assert (comp_root / "victim").is_dir()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("refresh_interval", [10.0, 0.0])
    async def test_manual_refresh_uses_background_sampler_when_async_enabled(
        self, tmp_path, refresh_interval
    ):
        comp_root = tmp_path / "compartments"
        create_compartment("demo", base_dir=comp_root)
        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            refresh_interval=refresh_interval,
        )
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            with patch.object(app, "_poll_compartments_bg") as mock_bg:
                app.action_refresh()
                await pilot.pause()
                mock_bg.assert_called_once()
                assert mock_bg.call_args.kwargs["include_disk"] is True
                assert mock_bg.call_args.kwargs["generation"] == app._poll_generation


@pytest.mark.asyncio
@pytest.mark.parametrize("refresh_interval", [10.0, 0.0])
async def test_initial_poll_pending_state_never_misreports_running_or_paused_as_stopped(
    tmp_path, refresh_interval
):
    """Regression (#288): running/paused/stopped compartments show pending until first sample,
    then confirmed statuses; subsequent refreshes preserve last confirmed state."""
    import asyncio
    import threading
    from bui.manager import services as mgr_services

    comp_root = tmp_path / "compartments"
    running_dir = tmp_path / "running"
    proc_root = tmp_path / "proc"

    create_compartment("alpha", policy="ai-cli", color="green", base_dir=comp_root)
    create_compartment("beta", policy="browser", color="orange", base_dir=comp_root)
    create_compartment("gamma", policy="untrusted", color="blue", base_dir=comp_root)

    _make_running_scope(
        tmp_path,
        running_dir=running_dir,
        proc_root=proc_root,
        instance_id="run1",
        compartment="alpha",
        pid=9201,
        command=["/bin/bash"],
    )
    _make_running_scope(
        tmp_path,
        running_dir=running_dir,
        proc_root=proc_root,
        instance_id="pause1",
        compartment="beta",
        pid=9202,
        command=["/bin/bash"],
        frozen=True,
    )

    poll1_entered = threading.Event()
    release_poll1 = threading.Event()
    poll2_entered = threading.Event()
    release_poll2 = threading.Event()
    call_counter = [0]
    real_inspect = mgr_services.inspect_all_running

    def _controlled_inspect(*args, **kwargs):
        call_counter[0] += 1
        num = call_counter[0]
        snaps = real_inspect(*args, **kwargs)
        if num == 1:
            poll1_entered.set()
            release_poll1.wait(timeout=5.0)
        elif num == 2:
            poll2_entered.set()
            release_poll2.wait(timeout=5.0)
            raise RuntimeError("transient proc read error")
        return snaps

    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=running_dir,
        proc_root=proc_root,
        cgroup_root=tmp_path,
        profiles_dir=tmp_path / "profiles",
        refresh_interval=refresh_interval,
    )

    with patch.object(mgr_services, "inspect_all_running", side_effect=_controlled_inspect):
        async with app.run_test(size=(130, 32)) as pilot:
            for _ in range(100):
                if poll1_entered.is_set():
                    break
                await asyncio.sleep(0.01)
            await pilot.pause()
            assert poll1_entered.is_set()

            # Before first sample returns: all rows show pending, never stopped; summary does not claim Running: 0
            for name in ("alpha", "beta", "gamma"):
                assert app._rows[name].status == "pending"
            table = app.query_one("#compartments-table", DataTable)
            for row_key in ("alpha", "beta", "gamma"):
                status_cell = str(table.get_row(row_key)[3])
                assert "Pending" in status_cell
                assert "Stopped" not in status_cell
            summary_pending = str(app.query_one("#summary-bar", Static).render())
            assert "Running: …" in summary_pending
            assert "Running: 0" not in summary_pending

            # Live-state-dependent controls stay disabled until live state is confirmed
            assert app.query_one("#btn-pause", Button).disabled is True
            assert app.query_one("#btn-net-cut", Button).disabled is True
            assert app.query_one("#btn-stop", Button).disabled is True
            assert app.query_one("#btn-destroy", Button).disabled is True

            # Release first poll -> confirmed running, paused, stopped
            release_poll1.set()
            for _ in range(100):
                if app._has_confirmed_sample:
                    break
                await asyncio.sleep(0.01)
                await pilot.pause()
            assert app._has_confirmed_sample is True

            assert app._rows["alpha"].status == "running"
            assert app._rows["beta"].status == "paused"
            assert app._rows["gamma"].status == "stopped"
            assert "Running" in str(table.get_row("alpha")[3])
            assert "Paused" in str(table.get_row("beta")[3])
            assert "Stopped" in str(table.get_row("gamma")[3])
            summary_confirmed = str(app.query_one("#summary-bar", Static).render())
            assert "Running: 1" in summary_confirmed
            assert "Paused: 1" in summary_confirmed
            # alpha is selected -> running controls are enabled
            assert app.query_one("#btn-pause", Button).disabled is False
            assert app.query_one("#btn-stop", Button).disabled is False
            assert app.query_one("#btn-destroy", Button).disabled is False

            # Trigger a later refresh that hangs and then fails: last confirmed state stays intact
            app.action_refresh()
            for _ in range(100):
                if poll2_entered.is_set():
                    break
                await asyncio.sleep(0.01)
                await pilot.pause()
            assert poll2_entered.is_set()
            assert app._rows["alpha"].status == "running"
            assert app._rows["beta"].status == "paused"
            assert app._rows["gamma"].status == "stopped"

            release_poll2.set()
            await app.workers.wait_for_complete()
            await pilot.pause()
            # Failed subsequent refresh preserves confirmed statuses instead of flipping to stopped/unknown
            assert app._rows["alpha"].status == "running"
            assert app._rows["beta"].status == "paused"
            assert app._rows["gamma"].status == "stopped"
            assert "Refresh failed" in str(app.query_one("#status-bar", Static).render())


@pytest.mark.asyncio
async def test_failed_initial_poll_is_distinguished_from_confirmed_stopped_and_recovers(tmp_path):
    """Regression (#288): failed initial poll renders unknown (not stopped) and recovers on retry."""
    import asyncio
    from bui.manager import services as mgr_services

    comp_root = tmp_path / "compartments"
    running_dir = tmp_path / "running"
    proc_root = tmp_path / "proc"
    create_compartment("alpha", policy="ai-cli", color="green", base_dir=comp_root)

    fail_first = [True]
    real_inspect = mgr_services.inspect_all_running

    def _flaky_inspect(*args, **kwargs):
        if fail_first[0]:
            fail_first[0] = False
            raise RuntimeError("registry unreadable")
        return real_inspect(*args, **kwargs)

    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=running_dir,
        proc_root=proc_root,
        cgroup_root=tmp_path,
        profiles_dir=tmp_path / "profiles",
        refresh_interval=0,
    )

    with patch.object(mgr_services, "inspect_all_running", side_effect=_flaky_inspect):
        async with app.run_test(size=(130, 32)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()

            assert app._has_confirmed_sample is False
            assert app._rows["alpha"].status == "unknown"
            table = app.query_one("#compartments-table", DataTable)
            status_cell = str(table.get_row("alpha")[3])
            assert "Unknown" in status_cell
            assert "Stopped" not in status_cell
            summary_err = str(app.query_one("#summary-bar", Static).render())
            assert "Running: ?" in summary_err
            assert "Running: 0" not in summary_err
            assert "Live status unavailable" in str(app.query_one("#status-bar", Static).render())
            assert app.query_one("#btn-destroy", Button).disabled is True

            # Retry succeeds with empty live snapshots -> NOW transitions to confirmed stopped
            app.action_refresh()
            for _ in range(100):
                if app._has_confirmed_sample:
                    break
                await asyncio.sleep(0.01)
                await pilot.pause()
            assert app._has_confirmed_sample is True
            assert app._rows["alpha"].status == "stopped"
            assert "Stopped" in str(table.get_row("alpha")[3])
            assert "Running: 0" in str(app.query_one("#summary-bar", Static).render())
            assert app.query_one("#btn-destroy", Button).disabled is False


@pytest.mark.asyncio
async def test_unreadable_registry_directory_shows_unknown_recovers_and_retains_confirmed_state(
    tmp_path,
):
    """Regression (#288): real unreadable registry dir propagates RegistryStateError instead of looking Stopped."""
    import os

    if os.geteuid() == 0:
        pytest.skip("root bypasses chmod 0o000 directory permissions")

    comp_root = tmp_path / "compartments"
    running_dir = tmp_path / "running"
    proc_root = tmp_path / "proc"

    create_compartment("alpha", policy="ai-cli", color="green", base_dir=comp_root)
    _make_running_scope(
        tmp_path,
        running_dir=running_dir,
        proc_root=proc_root,
        instance_id="live-io-1",
        compartment="alpha",
        pid=9301,
        command=["/bin/bash"],
    )

    running_dir.chmod(0o000)
    try:
        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        async with app.run_test(size=(130, 32)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()

            # 1. First poll fails on unreadable registry -> Unknown, NOT Stopped; controls disabled
            assert app._has_confirmed_sample is False
            assert app._rows["alpha"].status == "unknown"
            table = app.query_one("#compartments-table", DataTable)
            assert "Unknown" in str(table.get_row("alpha")[3])
            assert "Stopped" not in str(table.get_row("alpha")[3])
            summary_unknown = str(app.query_one("#summary-bar", Static).render())
            assert "Running: ?" in summary_unknown
            assert "Running: 0" not in summary_unknown
            assert app.query_one("#btn-pause", Button).disabled is True
            assert app.query_one("#btn-net-cut", Button).disabled is True
            assert app.query_one("#btn-stop", Button).disabled is True
            assert app.query_one("#btn-destroy", Button).disabled is True
            assert "Live status unavailable" in str(app.query_one("#status-bar", Static).render())

            # Keyboard Destroy action is also blocked while live state is unknown
            app.action_destroy_compartment()
            await pilot.pause()
            assert len(app.screen_stack) == 1

            # 2. Restoring read access and refreshing recovers to confirmed Running
            running_dir.chmod(0o700)
            app.action_refresh()
            await app.workers.wait_for_complete()
            await pilot.pause()

            assert app._has_confirmed_sample is True
            assert app._rows["alpha"].status == "running"
            assert "Running" in str(table.get_row("alpha")[3])
            assert "Running: 1" in str(app.query_one("#summary-bar", Static).render())
            assert app.query_one("#btn-pause", Button).disabled is False
            assert app.query_one("#btn-stop", Button).disabled is False
            assert app.query_one("#btn-destroy", Button).disabled is False

            # 3. Removing read access again preserves the last confirmed Running state (never flips to Stopped)
            running_dir.chmod(0o000)
            app.action_refresh()
            await app.workers.wait_for_complete()
            await pilot.pause()

            assert app._has_confirmed_sample is True
            assert app._rows["alpha"].status == "running"
            assert "Running" in str(table.get_row("alpha")[3])
            assert "Stopped" not in str(table.get_row("alpha")[3])
            assert "Running: 1" in str(app.query_one("#summary-bar", Static).render())
            assert app.query_one("#btn-pause", Button).disabled is False
            assert app.query_one("#btn-stop", Button).disabled is False
            assert app.query_one("#btn-destroy", Button).disabled is False
            assert "Refresh failed" in str(app.query_one("#status-bar", Static).render())
    finally:
        running_dir.chmod(0o700)


@pytest.mark.asyncio
async def test_divergent_simultaneous_instances_split_rows_and_aggregate_network_mode_364(
    tmp_path,
):
    """#364 (M-01): Divergent simultaneous runs render as separate table rows and never mask 'full'."""
    from bui.core.runtime import InstanceSnapshot, RunningInstance
    from bui.manager.models import CompartmentRowData

    comp_root = tmp_path / "compartments"
    running_dir = tmp_path / "running"
    proc_root = tmp_path / "proc"
    comp = create_compartment("work", policy="ai-cli", color="blue", base_dir=comp_root)

    # 1. Defense-in-depth aggregation on CompartmentRowData across all ordering permutations
    def _snap(iid: str, mode: str) -> InstanceSnapshot:
        return InstanceSnapshot(
            instance=RunningInstance(
                instance_id=iid, compartment="work", command=["sleep"], root_pid=7000, network_mode=mode
            ),
            status="running",
            processes=[],
            process_tree=[],
            memory_bytes=0,
        )

    for pair, expected in (
        ([_snap("a", "offline"), _snap("b", "full")], "mixed (full:1, offline:1)"),
        ([_snap("a", "full"), _snap("b", "offline")], "mixed (full:1, offline:1)"),
        ([_snap("a", "filter"), _snap("b", "full")], "mixed (full:1, filter:1)"),
        ([_snap("a", "full"), _snap("b", "filter")], "mixed (full:1, filter:1)"),
    ):
        row_data = CompartmentRowData(compartment=comp, snapshots=pair)
        assert row_data.network_mode == expected
        assert row_data.has_full_network is True

    # 2. Dashboard splits simultaneous divergent runs into distinct rows sharing the compartment
    _make_running_scope(
        tmp_path,
        running_dir=running_dir,
        proc_root=proc_root,
        instance_id="w-filter",
        compartment="work",
        pid=9401,
        command=["claude"],
    )
    _make_running_scope(
        tmp_path,
        running_dir=running_dir,
        proc_root=proc_root,
        instance_id="w-full",
        compartment="work",
        pid=9402,
        command=["curl"],
    )
    # Mark second instance with explicit policy override "direct" and network_mode "full"
    meta_file = running_dir / "w-full.json"
    import json

    raw = json.loads(meta_file.read_text(encoding="utf-8"))
    raw["policy"] = "direct"
    raw["network_mode"] = "full"
    meta_file.write_text(json.dumps(raw), encoding="utf-8")

    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=running_dir,
        proc_root=proc_root,
        cgroup_root=tmp_path,
        profiles_dir=tmp_path / "profiles",
        refresh_interval=0,
    )
    async with app.run_test(size=(140, 32)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.pause()

        assert len(app._row_order) == 2
        primary_key, secondary_key = app._row_order
        assert primary_key == "work"
        assert secondary_key.startswith("work::")

        table = app.query_one("#compartments-table", DataTable)
        assert table.row_count == 2
        row0 = table.get_row(primary_key)
        row1 = table.get_row(secondary_key)
        assert "ai-cli" in str(row0[2])
        assert "filter" in str(row0[9])
        assert "direct" in str(row1[2])
        assert "full" in str(row1[9])
        assert "shared" in str(row1[7])

        # Summary bar counts 1 unique compartment (no double-counting) and 2 processes
        summary_str = str(app.query_one("#summary-bar", Static).render())
        assert "Compartments: 1" in summary_str
        assert "Running: 1" in summary_str
        assert "Processes: 2" in summary_str

        # Stopping the secondary row kills ONLY the secondary row's instance
        table.move_cursor(row=1)
        await pilot.pause()
        killed_ids: list[str] = []
        with patch(
            "bui.manager.app.kill_instance",
            side_effect=lambda inst, **_kw: killed_ids.append(inst.instance_id),
        ):
            await pilot.press("k")
            await pilot.pause()
            await pilot.click("#confirm-ok-btn")
            await pilot.pause()
        assert killed_ids == ["w-full"]


@pytest.mark.asyncio
async def test_new_compartment_modal_defaults_to_untrusted_matching_cli_366(tmp_path):
    """#366 (D-01): Manager NewCompartmentModal defaults Base Policy to 'untrusted', matching CLI."""
    from textual.widgets import Select
    from bui.manager.modals import NewCompartmentModal

    comp_root = tmp_path / "compartments"
    profiles_dir = tmp_path / "policies"
    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=tmp_path / "running",
        proc_root=tmp_path / "proc",
        profiles_dir=profiles_dir,
        refresh_interval=0,
    )
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        await pilot.press("n")
        await pilot.pause()
        assert isinstance(app.screen, NewCompartmentModal)
        policy_select = app.screen.query_one("#new-comp-policy", Select)
        assert policy_select.value == "untrusted"

        app.screen.query_one("#new-comp-name", Input).value = "fresh-box"
        await pilot.click("#new-comp-create-btn")
        await pilot.pause()
        created = load_compartment("fresh-box", base_dir=comp_root)
        assert created.policy == "untrusted"


@pytest.mark.asyncio
async def test_manager_dashboard_surfaces_degraded_net_controller_365(tmp_path):
    """#365: Running controllable instance with unreachable controller surfaces DEGRADED in NET column."""
    comp_root = tmp_path / "compartments"
    running_dir = tmp_path / "running"
    proc_root = tmp_path / "proc"
    create_compartment("degraded-box", policy="ai-cli", color="blue", base_dir=comp_root)
    _make_running_scope(
        tmp_path,
        running_dir=running_dir,
        proc_root=proc_root,
        instance_id="deg1",
        compartment="degraded-box",
        pid=9501,
        command=["sleep", "60"],
    )
    import json

    meta_file = running_dir / "deg1.json"
    raw = json.loads(meta_file.read_text(encoding="utf-8"))
    raw["net_control_socket"] = str(tmp_path / "dead.sock")
    raw["network_mode"] = "filter"
    meta_file.write_text(json.dumps(raw), encoding="utf-8")

    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=running_dir,
        proc_root=proc_root,
        cgroup_root=tmp_path,
        profiles_dir=tmp_path / "profiles",
        refresh_interval=0,
    )
    with patch(
        "bui.manager.services.connect_instance_net_control",
        side_effect=NetControlError("connection refused"),
    ):
        async with app.run_test(size=(140, 32)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            table = app.query_one("#compartments-table", DataTable)
            row = table.get_row("degraded-box")
            assert "DEGRADED" in str(row[9])


@pytest.mark.asyncio
async def test_manager_and_inspector_surface_unenforced_cgroup_limits_375(tmp_path):
    """#375: Running instance with resource_limits and limits_enforced=False displays prominent warnings."""
    import json
    from bui.manager.inspector import CompartmentInspectorScreen

    comp_root = tmp_path / "compartments"
    running_dir = tmp_path / "running"
    proc_root = tmp_path / "proc"
    create_compartment("unlim-box", policy="untrusted", color="blue", base_dir=comp_root)
    _make_running_scope(
        tmp_path,
        running_dir=running_dir,
        proc_root=proc_root,
        instance_id="ul1",
        compartment="unlim-box",
        pid=9601,
        command=["sleep", "60"],
    )
    meta_file = running_dir / "ul1.json"
    raw = json.loads(meta_file.read_text(encoding="utf-8"))
    raw["resource_limits"] = {"TasksMax": "512", "MemoryMax": "1G"}
    raw["limits_enforced"] = False
    meta_file.write_text(json.dumps(raw), encoding="utf-8")

    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=running_dir,
        proc_root=proc_root,
        cgroup_root=tmp_path,
        profiles_dir=tmp_path / "profiles",
        refresh_interval=0,
    )
    async with app.run_test(size=(150, 32)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.pause()

        table = app.query_one("#compartments-table", DataTable)
        row = table.get_row("unlim-box")
        assert "⚠" in str(row[5])
        summary_str = str(app.query_one("#summary-bar", Static).render())
        assert "Limits unenforced" in summary_str

        # Open Inspector and confirm header shows unenforced limits warning
        screen = CompartmentInspectorScreen("unlim-box")
        app.push_screen(screen)
        await app.workers.wait_for_complete()
        await pilot.pause()
        hdr = str(screen.query_one("#inspector-header", Static).render())
        assert "Limits UNENFORCED" in hdr
        assert "TasksMax=512" in hdr
