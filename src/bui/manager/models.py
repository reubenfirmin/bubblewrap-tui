"""View-models, badge helpers, and launcher helper for bui-manager."""

from __future__ import annotations

import shutil
import subprocess
import sys
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field

from rich.text import Text

from bui.core.compartments import Compartment
from bui.core.desktop import COLOR_HEX
from bui.core.runtime import InstanceSnapshot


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
    def cpu_percent(self) -> float | None:
        vals = [s.cpu_percent for s in self.snapshots if s.cpu_percent is not None]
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


def status_badge(status: str) -> Text:
    """Render a styled status badge for a compartment row."""
    if status == "running":
        return Text("● Running", style="bold #22C55E")
    if status == "paused":
        return Text("⏸ Paused", style="bold #EAB308")
    return Text("○ Stopped", style="dim")


def color_badge(color: str) -> Text:
    """Render a Qubes-style color dot + name."""
    hex_col = COLOR_HEX.get(color, "#3B82F6")
    return Text(f"● {color}", style=f"bold {hex_col}")


def spawn_compartment_launcher(
    compartment: str,
    command: list[str],
    *,
    detach: bool,
    bind_cwd: bool = False,
    suspend_ctx: AbstractContextManager | None = None,
) -> tuple[bool, str]:
    """Invoke ``bui-launch`` (detached in background or suspended in foreground).

    Returns ``(ok, status_message)``.
    """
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
            return False, f"Launch failed: {err}"
        return True, f"Launched in '{compartment}': {' '.join(command)}"

    ctx = suspend_ctx if suspend_ctx is not None else nullcontext()
    with ctx:
        subprocess.run(full_cmd)
    return True, f"Session exited in '{compartment}'"
