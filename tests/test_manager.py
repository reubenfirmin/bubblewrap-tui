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


def _write_fake_proc(proc_root: Path, *, pid: int, ppid: int, name: str, cmdline: list[str], rss_kb: int = 2048) -> None:
    pdir = proc_root / str(pid)
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "status").write_text(
        f"Name:\t{name}\nState:\tS (sleeping)\nPPid:\t{ppid}\nNSpid:\t{pid}\t1\nVmRSS:\t{rss_kb} kB\n"
    )
    (pdir / "cmdline").write_bytes(b"\x00".join(c.encode() for c in cmdline) + b"\x00")
    (pdir / "stat").write_text(f"{pid} ({name}) S {ppid} 1 1 0 -1 0 0 0 0 0 10 5 0 0 20 0 1 0 0 0 0\n")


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
    _write_fake_proc(proc_root, pid=pid, ppid=1, name=Path(command[0]).name, cmdline=command)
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

            assert app._rows["alpha"].status == "running"
            assert app._rows["alpha"].process_count == 1
            assert "Running: 1" in str(app.query_one("#summary-bar", Static).render())

            # Simulate external exit
            (cg_dir / "cgroup.procs").write_text("")
            unregister_running_instance("ext1", running_dir=running_dir)
            app.refresh_compartments()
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
            assert (cg_dir / "cgroup.freeze").read_text().strip() == "1"
            assert app._rows["work"].status == "paused"
            assert str(pause_btn.label) == "Resume"
            assert pause_btn.variant == "success"

            # Resume via 'p' -> button flips back to Pause (warning)
            await pilot.press("p")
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
            assert app._rows["work"].status == "stopped"
            assert pause_btn.disabled is True
            assert stop_btn.disabled is True

            # Destroy via 'd' -> Confirm deletes compartment completely
            await pilot.press("d")
            await pilot.pause()
            await pilot.click("#confirm-ok-btn")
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

    # Synchronous mode (refresh_interval=0)
    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=tmp_path / "running",
        proc_root=tmp_path / "proc",
        profiles_dir=tmp_path / "profiles",
        refresh_interval=0,
    )
    async with app.run_test(size=(140, 34)) as pilot:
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
    assert "Exec=bui\n" in content
    assert "Terminal=true" in content

    validator = shutil.which("desktop-file-validate")
    if validator:
        res = subprocess.run([validator, str(path)], capture_output=True, text=True)
        assert res.returncode == 0, f"desktop-file-validate failed:\n{res.stdout}\n{res.stderr}"


@pytest.mark.asyncio
async def test_new_and_clone_modals_autoslugify_with_live_preview(tmp_path):
    from bui.manager.modals import CloneCompartmentModal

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

        # CloneCompartmentModal auto-slugifies "new copy" -> "new-copy"
        results: list[dict | None] = []
        app.push_screen(CloneCompartmentModal("new-compartment"), results.append)
        await pilot.pause()
        dst_input = app.screen.query_one("#clone-dst-name", Input)
        dst_hint = app.screen.query_one("#clone-dst-name-hint", Static)
        dst_input.value = "new copy"
        await pilot.pause()
        assert not dst_hint.has_class("hidden")
        assert "new-copy" in str(dst_hint.render())
        await pilot.click("#clone-ok-btn")
        await pilot.pause()

        assert results and results[0] is not None
        assert results[0]["dst"] == "new-copy"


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
            # Advance net counters so both RX and TX rates display
            t_now[0] = 202.0
            _write_fake_net_dev(proc_root, 7001, rx_bytes=1024 + 74, tx_bytes=1024 + 74)
            app.refresh_compartments()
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
