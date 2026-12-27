"""View-models, badge helpers, and launcher helper for the bui Compartment Manager."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field

from rich.style import Style
from rich.text import Text

from bui.core.compartments import Compartment
from bui.core.desktop import COLOR_HEX
from bui.core.desktop.pipewire_media import MediaPermissions
from bui.core.runtime import InstanceSnapshot


@dataclass
class CompartmentRowData:
    """Aggregated view-model combining a Compartment with its live snapshots."""

    compartment: Compartment
    snapshots: list[InstanceSnapshot] = field(default_factory=list)
    net_cut: bool = False
    net_cut_count: int = 0
    net_total_count: int = 0
    has_net_control: bool = False
    disk_bytes: int | None = None
    media_ready: bool = False
    media_perms: MediaPermissions = field(default_factory=MediaPermissions)
    media_effective: MediaPermissions = field(default_factory=MediaPermissions)

    @property
    def net_partial_cut(self) -> bool:
        """True when some (but not all) non-offline instances have network cut (#192)."""
        return 0 < self.net_cut_count < self.net_total_count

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
    def net_rx_bytes(self) -> int | None:
        vals = [s.net_rx_bytes for s in self.snapshots if s.net_rx_bytes is not None]
        return sum(vals) if vals else None

    @property
    def net_tx_bytes(self) -> int | None:
        vals = [s.net_tx_bytes for s in self.snapshots if s.net_tx_bytes is not None]
        return sum(vals) if vals else None

    @property
    def net_rx_rate(self) -> float | None:
        vals = [s.net_rx_rate for s in self.snapshots if s.net_rx_rate is not None]
        return sum(vals) if vals else None

    @property
    def net_tx_rate(self) -> float | None:
        vals = [s.net_tx_rate for s in self.snapshots if s.net_tx_rate is not None]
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
    """Render a Qubes-style colored dot indicator."""
    hex_col = COLOR_HEX.get(color, "#3B82F6")
    return Text("●", style=f"bold {hex_col}")


_TRUSTED_LOG_URI_RE = re.compile(r"\(See log: (file://[^\s)\]>'\"]+)\)")


def format_status_text(message: str) -> Text:
    """Build Rich ``Text`` for status bars, linkifying only trusted ``(See log: file://...)`` URIs."""
    from bui.core.fileutils import sanitize_terminal_text

    safe_msg = sanitize_terminal_text(message, preserve_newlines=True)
    text = Text()
    pos = 0
    for match in _TRUSTED_LOG_URI_RE.finditer(safe_msg):
        uri_start, uri_end = match.span(1)
        if uri_start > pos:
            text.append(safe_msg[pos:uri_start])
        uri = match.group(1)
        text.append(uri, style=Style(link=uri, underline=True))
        pos = uri_end
    if pos < len(safe_msg):
        text.append(safe_msg[pos:])
    return text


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
    base_cmd = [launcher] if launcher else [sys.executable, "-I", "-m", "bui.core.launch"]
    full_cmd = [*base_cmd, compartment]
    if detach:
        full_cmd.append("--detach")
    full_cmd.append("--bind-cwd" if bind_cwd else "--no-bind-cwd")
    full_cmd.extend(["--", *command])

    if detach:
        res = subprocess.run(full_cmd, capture_output=True, text=True)
        if res.returncode != 0:
            lines = [line.strip() for line in res.stderr.splitlines() if line.strip()]
            if not lines:
                return False, f"Launch failed: exit code {res.returncode}"
            if len(lines) == 1 and lines[0].startswith("(See log:"):
                return False, f"Launch failed (exit {res.returncode}): {lines[0]}"
            if len(lines) > 3 and lines[-1].startswith("(See log:"):
                lines = [*lines[-3:-1], lines[-1]]
            joined = "\n".join(lines)
            return False, f"Launch failed: {joined}"
        return True, f"Launched in '{compartment}': {' '.join(command)}"

    ctx = suspend_ctx if suspend_ctx is not None else nullcontext()
    with ctx:
        res = subprocess.run(full_cmd)
        if res.returncode != 0 and sys.stdin.isatty():
            try:
                input(f"\n[bui] Command exited with code {res.returncode}. Press Enter to return...")
            except EOFError:
                pass
    if res.returncode != 0:
        return False, f"Command exited with code {res.returncode} in '{compartment}'"
    return True, f"Session exited in '{compartment}'"
