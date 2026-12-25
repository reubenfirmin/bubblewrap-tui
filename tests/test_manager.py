"""Textual pilot tests for CompartmentManagerApp dashboard and lifecycle actions (T10)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from textual.widgets import Button, Checkbox, DataTable, Input, Select, Static

from bui.core.compartments import create_compartment, list_compartments, load_compartment
from bui.core.runtime import RunningInstance, register_running_instance, unregister_running_instance
from bui.manager.app import CompartmentManagerApp, install_manager_desktop_entry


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
    async def test_new_and_clone_modals_create_compartments(self, tmp_path):
        comp_root = tmp_path / "compartments"
        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        async with app.run_test() as pilot:
            await pilot.pause()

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

            # Seed a file in home, then press 'c' to clone
            (loaded.get_home_dir(comp_root) / "state.txt").write_text("persisted")
            await pilot.press("c")
            await pilot.pause()
            app.screen.query_one("#clone-dst-name", Input).value = "antigravity-2"
            await pilot.click("#clone-ok-btn")
            await pilot.pause()

            assert [c.name for c in list_compartments(base_dir=comp_root)] == [
                "antigravity",
                "antigravity-2",
            ]
            assert (comp_root / "antigravity-2" / "home" / "state.txt").read_text() == "persisted"

    @pytest.mark.asyncio
    async def test_pause_resume_kill_reset_and_destroy_with_confirmations(self, tmp_path):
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
            profiles_dir=tmp_path / "profiles",
            applications_dir=tmp_path / "apps",
            bin_dir=tmp_path / "bin",
            icons_dir=tmp_path / "icons",
            refresh_interval=0,
        )
        async with app.run_test() as pilot:
            await pilot.pause()
            assert app._rows["work"].status == "running"

            # Pause via 'p'
            await pilot.press("p")
            await pilot.pause()
            assert (cg_dir / "cgroup.freeze").read_text().strip() == "1"
            assert app._rows["work"].status == "paused"

            # Resume via 'p'
            await pilot.press("p")
            await pilot.pause()
            assert (cg_dir / "cgroup.freeze").read_text().strip() == "0"
            assert app._rows["work"].status == "running"

            # Kill via 'k' -> Cancel first (must stay running)
            await pilot.press("k")
            await pilot.pause()
            await pilot.click("#confirm-cancel-btn")
            await pilot.pause()
            assert app._rows["work"].status == "running"

            # Kill via 'k' -> Confirm
            with patch("bui.core.runtime.inspector.os.kill"):
                await pilot.press("k")
                await pilot.pause()
                await pilot.click("#confirm-ok-btn")
                await pilot.pause()
            assert app._rows["work"].status == "stopped"

            # Reset Home via 'x' -> Confirm wipes home/file.txt
            await pilot.press("x")
            await pilot.pause()
            await pilot.click("#confirm-ok-btn")
            await pilot.pause()
            assert not (comp.get_home_dir(comp_root) / "file.txt").exists()
            assert comp.get_home_dir(comp_root).is_dir()

            # Destroy via 'd' -> Confirm deletes compartment completely
            await pilot.press("d")
            await pilot.pause()
            await pilot.click("#confirm-ok-btn")
            await pilot.pause()
            assert list_compartments(base_dir=comp_root) == []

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
        async with app.run_test() as pilot:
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


def test_install_manager_desktop_entry_validates(tmp_path):
    path = install_manager_desktop_entry(applications_dir=tmp_path)
    assert path.is_file()
    content = path.read_text()
    assert "Name=bui Compartment Manager" in content
    assert "Exec=bui-manager" in content
    assert "Terminal=true" in content

    validator = shutil.which("desktop-file-validate")
    if validator:
        res = subprocess.run([validator, str(path)], capture_output=True, text=True)
        assert res.returncode == 0, f"desktop-file-validate failed:\n{res.stdout}\n{res.stderr}"
