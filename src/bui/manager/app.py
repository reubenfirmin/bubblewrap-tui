"""Qubes-style Compartment Manager TUI (`bui-manager` / default `bui`)."""

from __future__ import annotations

import argparse
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rich.text import Text
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.widgets import Button, DataTable, Footer, Header, Static

from bui import BUI_VERSION
from bui.core.compartments import (
    Compartment,
    CompartmentError,
    clone_compartment,
    create_compartment,
    destroy_compartment,
    list_compartments,
    reset_compartment,
)
from bui.core.desktop import BUI_APPLICATIONS_DIR, COLOR_HEX
from bui.core.model.bound_directory import BoundDirectory
from bui.core.net import NetControlError, connect_instance_net_control
from bui.core.profiles import BUI_PROFILES_DIR, Profile
from bui.core.runtime import (
    InstanceSnapshot,
    RuntimeControlError,
    format_bytes,
    format_cpu_usec,
    inspect_all_running,
    kill_instance,
    pause_instance,
    resume_instance,
)
from bui.manager.inspector import CompartmentInspectorScreen
from bui.manager.modals import (
    CloneCompartmentModal,
    ConfirmActionModal,
    LaunchCommandModal,
    NewCompartmentModal,
)

MANAGER_CSS = (Path(__file__).parent / "styles.css").read_text(encoding="utf-8")


@dataclass
class CompartmentRowData:
    """Aggregated view-model combining a Compartment with its live snapshots."""

    compartment: Compartment
    snapshots: list[InstanceSnapshot] = field(default_factory=list)
    net_cut: bool = False
    has_net_control: bool = False

    @property
    def status(self) -> str:
        if not self.snapshots:
            return "stopped"
        if all(s.status == "paused" for s in self.snapshots):
            return "paused"
        return "running"

    @property
    def process_count(self) -> int:
        return sum(len(s.processes) for s in self.snapshots)

    @property
    def memory_bytes(self) -> int:
        return sum(s.memory_bytes for s in self.snapshots)

    @property
    def cpu_usage_usec(self) -> int | None:
        vals = [s.cpu_usage_usec for s in self.snapshots if s.cpu_usage_usec is not None]
        return sum(vals) if vals else None

    @property
    def network_mode(self) -> str:
        if self.snapshots:
            return self.snapshots[0].instance.network_mode
        net = self.compartment.network
        if net.share_net is False:
            return "offline"
        if net.network_mode:
            return net.network_mode
        return "policy"


def _status_badge(status: str) -> Text:
    if status == "running":
        return Text("● Running", style="bold #22C55E")
    if status == "paused":
        return Text("⏸ Paused", style="bold #EAB308")
    return Text("○ Stopped", style="dim")


def _color_badge(color: str) -> Text:
    hex_col = COLOR_HEX.get(color, "#3B82F6")
    return Text(f"● {color}", style=f"bold {hex_col}")


def install_manager_desktop_entry(
    *,
    applications_dir: Path | None = None,
    exec_cmd: str = "bui-manager",
) -> Path:
    """Create a `.desktop` launcher so the Host Admin TUI can be launched from desktop menus."""
    apps_dir = applications_dir if applications_dir is not None else BUI_APPLICATIONS_DIR
    apps_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
    desktop_path = apps_dir / "bui-manager.desktop"
    content = (
        "[Desktop Entry]\n"
        "Version=1.0\n"
        "Type=Application\n"
        "Name=bui Compartment Manager\n"
        "Comment=Qubes-style sandbox and compartment manager for Bubblewrap\n"
        f"Exec={exec_cmd}\n"
        "Terminal=true\n"
        "Categories=System;Security;Utility;\n"
        "Keywords=sandbox;bubblewrap;qubes;bui;compartments;\n"
    )
    desktop_path.write_text(content, encoding="utf-8")
    return desktop_path


class CompartmentManagerApp(App):
    """Qubes-style Host Admin TUI for inspecting and controlling bui compartments."""

    TITLE = f"bui Compartment Manager v{BUI_VERSION}"
    CSS = MANAGER_CSS
    ENABLE_COMMAND_PALETTE = False

    BINDINGS = [
        Binding("i", "inspect_compartment", "Inspect", show=True),
        Binding("n", "new_compartment", "New", show=True),
        Binding("l", "launch_app", "Launch", show=True),
        Binding("s", "open_shell", "Shell", show=True),
        Binding("p", "toggle_pause", "Pause/Resume", show=True),
        Binding("w", "toggle_network_cut", "Cut/Restore Net", show=True),
        Binding("k", "kill_compartment", "Kill", show=True),
        Binding("c", "clone_compartment", "Clone", show=True),
        Binding("x", "reset_compartment", "Reset", show=True),
        Binding("d", "destroy_compartment", "Destroy", show=True),
        Binding("r", "refresh", "Refresh", show=True),
        Binding("q", "quit", "Quit", show=True),
    ]

    def __init__(
        self,
        *,
        base_dir: Path | None = None,
        running_dir: Path | None = None,
        proc_root: Path = Path("/proc"),
        profiles_dir: Path | None = None,
        applications_dir: Path | None = None,
        bin_dir: Path | None = None,
        icons_dir: Path | None = None,
        host_desktop_dirs: list[Path] | tuple[Path, ...] | None = None,
        refresh_interval: float = 2.0,
    ) -> None:
        super().__init__()
        self.base_dir = base_dir
        self.running_dir = running_dir
        self.proc_root = proc_root
        self.profiles_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR
        self.applications_dir = applications_dir
        self.bin_dir = bin_dir
        self.icons_dir = icons_dir
        self.host_desktop_dirs = host_desktop_dirs
        self.refresh_interval = refresh_interval

        self._rows: dict[str, CompartmentRowData] = {}
        self._row_order: list[str] = []

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static("", id="summary-bar")
        yield DataTable(id="compartments-table", cursor_type="row", zebra_stripes=True)
        yield Static(
            "No compartments yet. Press 'n' to create one (or run: bui compartment create <name>).",
            id="empty-state",
            classes="hidden",
        )
        yield Static("", id="selected-details")
        with Horizontal(id="action-bar"):
            yield Button("Inspect", id="btn-inspect", variant="primary")
            yield Button("New", id="btn-new", variant="success")
            yield Button("Launch", id="btn-launch", variant="primary")
            yield Button("Shell", id="btn-shell", variant="default")
            yield Button("Pause/Resume", id="btn-pause", variant="warning")
            yield Button("Net Cut", id="btn-net-cut", variant="error")
            yield Button("Kill", id="btn-kill", variant="error")
            yield Button("Clone", id="btn-clone", variant="default")
            yield Button("Reset", id="btn-reset", variant="warning")
            yield Button("Destroy", id="btn-destroy", variant="error")
        yield Static("Ready", id="status-bar")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#compartments-table", DataTable)
        table.add_columns(
            "Tag",
            "Compartment",
            "Policy",
            "Status",
            "Procs",
            "Memory",
            "CPU",
            "Net",
            "Mode",
        )
        self.refresh_compartments()
        if self.refresh_interval > 0:
            self.set_interval(self.refresh_interval, self.refresh_compartments)

    def _set_status(self, message: str) -> None:
        self.query_one("#status-bar", Static).update(message)

    def _get_selected_name(self) -> str | None:
        if not self._row_order:
            return None
        table = self.query_one("#compartments-table", DataTable)
        idx = table.cursor_row
        if idx is None or idx < 0 or idx >= len(self._row_order):
            return self._row_order[0]
        return self._row_order[idx]

    def _get_selected_row(self) -> CompartmentRowData | None:
        name = self._get_selected_name()
        return self._rows.get(name) if name else None

    def refresh_compartments(self) -> None:
        """Reload compartments and live cgroup/proc snapshots, preserving row selection."""
        prev_selected = self._get_selected_name()

        compartments = list_compartments(base_dir=self.base_dir)
        snapshots = inspect_all_running(
            prune_stale=True,
            running_dir=self.running_dir,
            proc_root=self.proc_root,
        )

        by_comp: dict[str, list[InstanceSnapshot]] = {}
        for snap in snapshots:
            key = snap.instance.compartment
            if key:
                by_comp.setdefault(key, []).append(snap)

        self._rows = {}
        for c in compartments:
            snaps = by_comp.get(c.name, [])
            net_cut = False
            has_net_ctrl = False
            for snap in snaps:
                if snap.instance.net_control_socket:
                    try:
                        client = connect_instance_net_control(snap.instance)
                        client.timeout = 0.35
                        st = client.status()
                        has_net_ctrl = True
                        if st.get("cut"):
                            net_cut = True
                    except NetControlError:
                        pass
            self._rows[c.name] = CompartmentRowData(
                compartment=c,
                snapshots=snaps,
                net_cut=net_cut,
                has_net_control=has_net_ctrl,
            )
        self._row_order = [c.name for c in compartments]

        table = self.query_one("#compartments-table", DataTable)
        empty = self.query_one("#empty-state", Static)

        table.clear(columns=False)
        if not self._row_order:
            table.add_class("hidden")
            empty.remove_class("hidden")
        else:
            empty.add_class("hidden")
            table.remove_class("hidden")
            for name in self._row_order:
                row = self._rows[name]
                comp = row.compartment
                mode = "disposable" if comp.disposable else "persistent"
                mem = format_bytes(row.memory_bytes) if row.snapshots else "-"
                cpu = format_cpu_usec(row.cpu_usage_usec) if row.snapshots else "-"
                procs = str(row.process_count) if row.snapshots else "-"
                net_cell: str | Text = (
                    Text("⛔ CUT", style="bold #EF4444") if row.net_cut else row.network_mode
                )
                table.add_row(
                    _color_badge(comp.color),
                    comp.name,
                    comp.policy,
                    _status_badge(row.status),
                    procs,
                    mem,
                    cpu,
                    net_cell,
                    mode,
                    key=comp.name,
                )

            # Restore cursor on previously selected compartment if still present
            target_idx = 0
            if prev_selected and prev_selected in self._row_order:
                target_idx = self._row_order.index(prev_selected)
            table.move_cursor(row=target_idx)

        self._update_summary_bar()
        self._update_selected_details()

    def _update_summary_bar(self) -> None:
        total = len(self._rows)
        running = sum(1 for r in self._rows.values() if r.status == "running")
        paused = sum(1 for r in self._rows.values() if r.status == "paused")
        procs = sum(r.process_count for r in self._rows.values())
        mem = sum(r.memory_bytes for r in self._rows.values())
        summary = (
            f"Compartments: {total}   |   Running: {running}   |   Paused: {paused}   |   "
            f"Processes: {procs}   |   Memory: {format_bytes(mem)}"
        )
        self.query_one("#summary-bar", Static).update(summary)

    def _update_selected_details(self) -> None:
        details = self.query_one("#selected-details", Static)
        row = self._get_selected_row()
        if row is None:
            details.update("Select a compartment to inspect or control.")
            return

        comp = row.compartment
        home_str = "tmpfs (disposable)" if comp.disposable else str(comp.get_home_dir(self.base_dir))
        launchers_count = len(comp.launchers.desktop_entries) + len(comp.launchers.shims)
        lines = [
            f"[bold]{comp.name}[/bold]  (policy={comp.policy}, home={home_str}, mounts={len(comp.bound_dirs)}, launchers={launchers_count})"
        ]
        if comp.description:
            lines.append(f"Description: {comp.description}")
        if row.snapshots:
            active_cmds = ", ".join(" ".join(s.instance.command) for s in row.snapshots[:3])
            lines.append(f"Active ({len(row.snapshots)} instance(s)): {active_cmds}")
        details.update("\n".join(lines))

    @on(DataTable.RowHighlighted, "#compartments-table")
    def on_row_highlighted(self, _event: DataTable.RowHighlighted) -> None:
        self._update_selected_details()

    @on(DataTable.RowSelected, "#compartments-table")
    def on_row_selected(self, _event: DataTable.RowSelected) -> None:
        self.action_inspect_compartment()

    # ------------------------------------------------------------------
    # Button handlers
    # ------------------------------------------------------------------
    @on(Button.Pressed, "#btn-inspect")
    def _on_btn_inspect(self) -> None:
        self.action_inspect_compartment()

    @on(Button.Pressed, "#btn-new")
    def _on_btn_new(self) -> None:
        self.action_new_compartment()

    @on(Button.Pressed, "#btn-launch")
    def _on_btn_launch(self) -> None:
        self.action_launch_app()

    @on(Button.Pressed, "#btn-shell")
    def _on_btn_shell(self) -> None:
        self.action_open_shell()

    @on(Button.Pressed, "#btn-pause")
    def _on_btn_pause(self) -> None:
        self.action_toggle_pause()

    @on(Button.Pressed, "#btn-net-cut")
    def _on_btn_net_cut(self) -> None:
        self.action_toggle_network_cut()

    @on(Button.Pressed, "#btn-kill")
    def _on_btn_kill(self) -> None:
        self.action_kill_compartment()

    @on(Button.Pressed, "#btn-clone")
    def _on_btn_clone(self) -> None:
        self.action_clone_compartment()

    @on(Button.Pressed, "#btn-reset")
    def _on_btn_reset(self) -> None:
        self.action_reset_compartment()

    @on(Button.Pressed, "#btn-destroy")
    def _on_btn_destroy(self) -> None:
        self.action_destroy_compartment()

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def action_inspect_compartment(self) -> None:
        row = self._get_selected_row()
        if row is None:
            self._set_status("No compartment selected")
            return
        self.push_screen(CompartmentInspectorScreen(row.compartment.name))

    def action_refresh(self) -> None:
        self.refresh_compartments()
        self._set_status("Refreshed")

    def action_new_compartment(self) -> None:
        available = [p.name for p in Profile.list_profiles(self.profiles_dir)]

        def _handle_result(result: dict[str, Any] | None) -> None:
            if not result:
                return
            try:
                bound_dirs = [
                    BoundDirectory(path=p, readonly=ro) for p, ro in result.get("bound_dirs", [])
                ]
                comp = create_compartment(
                    result["name"],
                    policy=result["policy"],
                    color=result["color"],
                    disposable=result["disposable"],
                    bound_dirs=bound_dirs,
                    description=result["description"],
                    base_dir=self.base_dir,
                )
                self.refresh_compartments()
                self._set_status(f"Created compartment '{comp.name}'")
            except CompartmentError as e:
                self._set_status(f"Error: {e}")

        self.push_screen(NewCompartmentModal(available), _handle_result)

    def action_clone_compartment(self) -> None:
        row = self._get_selected_row()
        if row is None:
            self._set_status("No compartment selected")
            return
        src_name = row.compartment.name

        def _handle_result(result: dict[str, Any] | None) -> None:
            if not result:
                return
            try:
                cloned = clone_compartment(
                    src_name,
                    result["dst"],
                    copy_home=result["copy_home"],
                    base_dir=self.base_dir,
                )
                self.refresh_compartments()
                self._set_status(f"Cloned '{src_name}' -> '{cloned.name}'")
            except CompartmentError as e:
                self._set_status(f"Error: {e}")

        self.push_screen(CloneCompartmentModal(src_name), _handle_result)

    def action_toggle_pause(self) -> None:
        row = self._get_selected_row()
        if row is None:
            self._set_status("No compartment selected")
            return
        if not row.snapshots:
            self._set_status(f"'{row.compartment.name}' is not running")
            return

        name = row.compartment.name
        try:
            if row.status == "paused":
                for snap in row.snapshots:
                    resume_instance(snap.instance, proc_root=self.proc_root)
                self._set_status(f"Resumed '{name}'")
            else:
                for snap in row.snapshots:
                    pause_instance(snap.instance, proc_root=self.proc_root)
                self._set_status(f"Paused '{name}'")
        except RuntimeControlError as e:
            self._set_status(f"Error: {e}")
        self.refresh_compartments()

    def action_toggle_network_cut(self) -> None:
        row = self._get_selected_row()
        if row is None:
            self._set_status("No compartment selected")
            return
        controllable = [s for s in row.snapshots if s.instance.net_control_socket]
        if not controllable:
            self._set_status(
                f"No live network controller for '{row.compartment.name}' (requires running pasta filter)"
            )
            return

        name = row.compartment.name
        target_cut = not row.net_cut
        applied = 0
        last_err = ""
        for snap in controllable:
            try:
                client = connect_instance_net_control(snap.instance)
                if target_cut:
                    client.cut_network()
                else:
                    client.restore_network()
                applied += 1
            except NetControlError as e:
                last_err = str(e)

        self.refresh_compartments()
        if applied == 0:
            self._set_status(f"Error: {last_err or 'Failed to toggle network'}")
        elif target_cut:
            self._set_status(f"Cut network for '{name}'")
        else:
            self._set_status(f"Restored network for '{name}'")

    def action_kill_compartment(self) -> None:
        row = self._get_selected_row()
        if row is None:
            self._set_status("No compartment selected")
            return
        if not row.snapshots:
            self._set_status(f"'{row.compartment.name}' is not running")
            return

        name = row.compartment.name
        snapshots = list(row.snapshots)

        def _on_confirm(confirmed: bool) -> None:
            if not confirmed:
                return
            for snap in snapshots:
                kill_instance(
                    snap.instance,
                    running_dir=self.running_dir,
                    proc_root=self.proc_root,
                )
            self.refresh_compartments()
            self._set_status(f"Killed '{name}' ({len(snapshots)} instance(s))")

        self.push_screen(
            ConfirmActionModal(
                f"Kill '{name}'?",
                f"Terminate all {row.process_count} process(es) across {len(snapshots)} running instance(s)?",
                confirm_label="Kill",
                confirm_variant="error",
            ),
            _on_confirm,
        )

    def action_reset_compartment(self) -> None:
        row = self._get_selected_row()
        if row is None:
            self._set_status("No compartment selected")
            return
        name = row.compartment.name

        def _on_confirm(confirmed: bool) -> None:
            if not confirmed:
                return
            try:
                reset_compartment(name, base_dir=self.base_dir)
                self.refresh_compartments()
                self._set_status(f"Reset home directory for '{name}'")
            except CompartmentError as e:
                self._set_status(f"Error: {e}")

        self.push_screen(
            ConfirmActionModal(
                f"Reset home for '{name}'?",
                "This permanently wipes all files inside the compartment's persistent home directory "
                "(installed tools, configs, browser state). Compartment policy and launchers are kept.",
                confirm_label="Reset Home",
                confirm_variant="warning",
            ),
            _on_confirm,
        )

    def action_destroy_compartment(self) -> None:
        row = self._get_selected_row()
        if row is None:
            self._set_status("No compartment selected")
            return
        name = row.compartment.name
        snapshots = list(row.snapshots)

        def _on_confirm(confirmed: bool) -> None:
            if not confirmed:
                return
            for snap in snapshots:
                kill_instance(
                    snap.instance,
                    running_dir=self.running_dir,
                    proc_root=self.proc_root,
                )
            try:
                destroy_compartment(
                    name,
                    base_dir=self.base_dir,
                    bin_dir=self.bin_dir,
                    applications_dir=self.applications_dir,
                    icons_dir=self.icons_dir,
                )
                self.refresh_compartments()
                self._set_status(f"Destroyed compartment '{name}'")
            except CompartmentError as e:
                self._set_status(f"Error: {e}")

        extra = (
            f" It currently has {len(snapshots)} running instance(s) which will be killed first."
            if snapshots
            else ""
        )
        self.push_screen(
            ConfirmActionModal(
                f"Destroy '{name}'?",
                f"Permanently delete compartment '{name}', its home directory, and all tracked "
                f".desktop launchers and CLI shims.{extra}",
                confirm_label="Destroy",
                confirm_variant="error",
            ),
            _on_confirm,
        )

    def _spawn_launcher(
        self,
        compartment: str,
        command: list[str],
        *,
        detach: bool,
        bind_cwd: bool = False,
    ) -> None:
        """Invoke ``bui-launch`` (detached in background or suspended in foreground)."""
        launcher = shutil.which("bui-launch")
        base_cmd = [launcher] if launcher else [sys.executable, "-m", "bui.core.launch"]
        full_cmd = [*base_cmd, compartment]
        if detach:
            full_cmd.append("--detach")
        if bind_cwd:
            full_cmd.append("--bind-cwd")
        full_cmd.extend(["--", *command])

        if detach:
            res = subprocess.run(full_cmd, capture_output=True, text=True)
            if res.returncode != 0:
                err = res.stderr.strip() or f"exit code {res.returncode}"
                self._set_status(f"Launch failed: {err}")
            else:
                self._set_status(f"Launched in '{compartment}': {' '.join(command)}")
            self.refresh_compartments()
        else:
            with self.suspend():
                subprocess.run(full_cmd)
            self.refresh_compartments()
            self._set_status(f"Session exited in '{compartment}'")

    def action_open_shell(self) -> None:
        row = self._get_selected_row()
        if row is None:
            self._set_status("No compartment selected")
            return
        self._spawn_launcher(row.compartment.name, ["/bin/bash"], detach=False)

    def action_launch_app(self) -> None:
        row = self._get_selected_row()
        if row is None:
            self._set_status("No compartment selected")
            return
        name = row.compartment.name

        def _handle_result(result: dict[str, Any] | None) -> None:
            if not result:
                return
            try:
                cmd = shlex.split(result["command"])
            except ValueError as e:
                self._set_status(f"Invalid command: {e}")
                return
            if not cmd:
                return
            self._spawn_launcher(
                name,
                cmd,
                detach=result["detach"],
                bind_cwd=result["bind_cwd"],
            )

        self.push_screen(LaunchCommandModal(name), _handle_result)


def create_parser() -> argparse.ArgumentParser:
    """Create argument parser for ``bui-manager``."""
    parser = argparse.ArgumentParser(
        prog="bui-manager",
        description="Qubes-style Compartment Manager TUI for bui.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"bui-manager {BUI_VERSION}",
    )
    parser.add_argument(
        "--refresh",
        type=float,
        default=2.0,
        metavar="SECONDS",
        help="Live refresh interval in seconds (default: 2.0)",
    )
    parser.add_argument(
        "--install-desktop",
        action="store_true",
        help="Install a .desktop launcher for bui Compartment Manager in ~/.local/share/applications",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    """Main entry point for ``bui-manager``."""
    parser = create_parser()
    args = parser.parse_args(argv)

    if args.install_desktop:
        path = install_manager_desktop_entry()
        print(f"Installed desktop entry: {path}")
        sys.exit(0)

    app = CompartmentManagerApp(refresh_interval=args.refresh)
    app.run()


if __name__ == "__main__":
    main()
