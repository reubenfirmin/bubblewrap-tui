"""View-models, badge helpers, and launcher helper for the bui Compartment Manager."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from collections.abc import Sequence
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field
from pathlib import Path

from rich.style import Style
from rich.text import Text

from bui.core.compartments import Compartment
from bui.core.desktop import COLOR_HEX
from bui.core.desktop.pipewire_media import MediaPermissions
from bui.core.runtime import InstanceSnapshot


_DISPLAY_MODE_RISK: dict[str, int] = {
    "none": 0,
    "wayland-sec": 1,
    "wayland-raw": 2,
    "wayland-sec+x11": 3,
    "wayland-raw+x11": 4,
    "x11": 5,
}


def highest_risk_display_mode(modes: list[str] | tuple[str, ...]) -> str:
    """Return the highest-risk display mode string among active sandbox snapshots."""
    best = "none"
    best_rank = 0
    for mode in modes:
        rank = _DISPLAY_MODE_RISK.get(mode, 0)
        if rank > best_rank:
            best = mode
            best_rank = rank
    return best


def format_display_mode_badge(mode: str) -> Text | None:
    """Return a styled Rich ``Text`` badge for active display isolation mode, or ``None``."""
    if mode == "wayland-sec":
        return Text("Wayland (isolated)", style="bold #22C55E")
    if mode == "wayland-raw":
        return Text("Wayland (raw)", style="bold #EAB308")
    if mode in ("wayland-sec+x11", "wayland-raw+x11"):
        return Text("Wayland+X11 (UNSAFE)", style="bold #EF4444")
    if mode == "x11":
        return Text("X11 (UNSAFE)", style="bold #EF4444")
    return None


def summarize_media_mode(modes: list[str] | tuple[str, ...]) -> str:
    """Classify PipeWire media isolation across instances: mixed/raw/mediated/muted/none (#209)."""
    present = {m for m in modes if m and m != "none"}
    has_raw = "raw" in present
    has_mediated = "mediated" in present
    if has_raw and has_mediated:
        return "mixed"
    if has_raw:
        return "raw"
    if has_mediated:
        return "mediated"
    if "muted" in present:
        return "muted"
    return "none"


def format_media_mode_badge(mode: str) -> Text | None:
    """Return a styled Rich ``Text`` badge describing active PipeWire media mode."""
    if mode == "mixed":
        return Text("PipeWire (MIXED: raw+mediated)", style="bold #EF4444")
    if mode == "raw":
        return Text("PipeWire (RAW)", style="bold #EF4444")
    if mode == "mediated":
        return Text("PipeWire (mediated)", style="bold #22C55E")
    if mode == "muted":
        return Text("PipeWire (muted)", style="dim")
    return None


_NETWORK_MODE_RISK: dict[str, int] = {
    "full": 4,
    "audit": 3,
    "filter": 2,
    "offline": 1,
    "off": 1,
}


def summarize_network_mode(modes: Sequence[str]) -> tuple[str, dict[str, int]]:
    """Aggregate runtime network modes across snapshots, surfacing ``full`` first (#364)."""
    counts: dict[str, int] = {}
    for raw in modes:
        m = (raw or "off").strip().lower()
        counts[m] = counts.get(m, 0) + 1
    if not counts:
        return "policy", {}
    if len(counts) == 1:
        only_mode = next(iter(counts))
        return only_mode, counts
    ordered = sorted(
        counts.items(),
        key=lambda kv: (-_NETWORK_MODE_RISK.get(kv[0], 0), kv[0]),
    )
    parts = ", ".join(f"{mode}:{cnt}" for mode, cnt in ordered)
    return f"mixed ({parts})", dict(ordered)


@dataclass
class CompartmentRowData:
    """Aggregated view-model combining a Compartment with its live snapshots."""

    compartment: Compartment
    snapshots: list[InstanceSnapshot] = field(default_factory=list)
    live_state: str = "confirmed"  # "pending" | "confirmed" | "error"
    net_cut: bool = False
    net_cut_count: int = 0
    net_partial_count: int = 0
    net_total_count: int = 0
    net_policy_unresolved: bool = False
    has_net_control: bool = False
    net_control_error_count: int = 0
    net_control_error: str = ""
    disk_bytes: int | None = None
    media_ready: bool = False
    media_unknown: bool = False
    media_perms: MediaPermissions = field(default_factory=MediaPermissions)
    media_effective: MediaPermissions = field(default_factory=MediaPermissions)
    row_key: str = ""
    variant_label: str = ""
    is_secondary_variant: bool = False

    @property
    def net_partial_cut(self) -> bool:
        """True when some instances or address families have cut/unknown network state (#192)."""
        return (not self.net_cut) and (self.net_cut_count > 0 or self.net_partial_count > 0)

    @property
    def net_control_degraded(self) -> bool:
        """True when one or more controllable instances had an unreachable/stale controller (#365)."""
        return self.net_control_error_count > 0

    @property
    def has_unenforced_limits(self) -> bool:
        """True when any running instance configured cgroup limits without systemd enforcement (#375)."""
        return any(
            bool(getattr(s.instance, "resource_limits", None))
            and not bool(getattr(s.instance, "limits_enforced", True))
            for s in self.snapshots
        )

    @property
    def unenforced_limits_summary(self) -> str:
        """Return compact summary of unenforced cgroup limits across snapshots (#375)."""
        merged: dict[str, str] = {}
        for snap in self.snapshots:
            limits = getattr(snap.instance, "resource_limits", None)
            if limits and not bool(getattr(snap.instance, "limits_enforced", True)):
                for k, v in limits.items():
                    merged.setdefault(k, v)
        return ", ".join(f"{k}={v}" for k, v in merged.items())

    @property
    def status(self) -> str:
        if self.live_state == "pending":
            return "pending"
        if self.live_state == "error":
            return "unknown"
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
    def display_mode(self) -> str:
        """Return highest-risk active display isolation mode across snapshots."""
        return highest_risk_display_mode(
            [getattr(s.instance, "display_mode", "none") for s in self.snapshots]
        )

    @property
    def media_mode(self) -> str:
        """Return summarized PipeWire media mode across active instances (#209)."""
        return summarize_media_mode(
            [getattr(s.instance, "media_mode", "none") for s in self.snapshots]
        )

    @property
    def effective_policy(self) -> str:
        """Return effective policy name for this row's running instances (or compartment default)."""
        if self.snapshots:
            policies = list(
                dict.fromkeys(
                    (getattr(s.instance, "policy", "") or self.compartment.policy)
                    for s in self.snapshots
                )
            )
            if len(policies) == 1:
                return policies[0]
            return ", ".join(policies)
        return self.compartment.policy

    @property
    def network_mode_counts(self) -> dict[str, int]:
        """Return per-mode snapshot counts ordered highest-risk first (#364)."""
        if not self.snapshots:
            return {}
        _label, counts = summarize_network_mode(
            [s.instance.network_mode for s in self.snapshots]
        )
        return counts

    @property
    def has_full_network(self) -> bool:
        """Return True if any live instance on this row uses Direct (``full``) networking (#364)."""
        return any(
            (getattr(s.instance, "network_mode", "") or "").lower() == "full"
            for s in self.snapshots
        )

    @property
    def network_mode(self) -> str:
        if self.snapshots:
            label, _counts = summarize_network_mode(
                [s.instance.network_mode for s in self.snapshots]
            )
            return label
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
    if status == "pending":
        return Text("… Pending", style="dim")
    if status == "unknown":
        return Text("⚠ Unknown", style="bold #F59E0B")
    return Text("○ Stopped", style="dim")


def color_badge(color: str) -> Text:
    """Render a Qubes-style colored dot indicator."""
    hex_col = COLOR_HEX.get(color, "#3B82F6")
    return Text("●", style=f"bold {hex_col}")


def format_status_text(
    message: str,
    *,
    trusted_log_uri: str | None = None,
) -> Text:
    """Build Rich ``Text`` for status bars, linkifying ONLY an exact trusted log URI (#306).

    When ``trusted_log_uri`` is ``None``, zero ``file://`` hyperlinks are created
    so sandbox-printed stderr snippets like ``(See log: file:///etc/passwd)`` can
    never spoof clickable host OSC 8 hyperlinks.
    """
    from bui.core.fileutils import sanitize_terminal_text

    safe_msg = sanitize_terminal_text(message, preserve_newlines=True)
    if not trusted_log_uri or not trusted_log_uri.startswith("file://"):
        return Text(safe_msg)

    safe_uri = sanitize_terminal_text(trusted_log_uri)
    marker = f"(See log: {safe_uri})"
    text = Text()
    pos = 0
    while True:
        idx = safe_msg.find(marker, pos)
        if idx == -1:
            break
        uri_start = idx + len("(See log: ")
        uri_end = uri_start + len(safe_uri)
        if uri_start > pos:
            text.append(safe_msg[pos:uri_start])
        text.append(safe_uri, style=Style(link=safe_uri, underline=True))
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
    no_secrets: bool = False,
    secret_names: list[str] | None = None,
    extra_binds: Sequence[str | Path] | None = None,
    extra_env: Sequence[str] | None = None,
    suspend_ctx: AbstractContextManager | None = None,
) -> tuple[bool, str]:
    """Invoke ``bui-launch`` (detached in background or suspended in foreground).

    Returns ``(ok, status_message)``.
    """
    from bui.core.desktop.shims import resolve_trusted_bui_bin

    trusted_launcher = resolve_trusted_bui_bin("bui-launch")
    base_cmd = (
        [str(trusted_launcher)]
        if trusted_launcher is not None
        else [sys.executable, "-I", "-m", "bui.cli.launch_cli"]
    )
    full_cmd = [*base_cmd, compartment]
    if detach:
        full_cmd.append("--detach")
    full_cmd.append("--bind-cwd" if bind_cwd else "--no-bind-cwd")
    if no_secrets:
        full_cmd.append("--no-secrets")
    for key in secret_names or []:
        full_cmd.extend(["--secret", key])
    for bind_path in extra_binds or []:
        full_cmd.extend(["--bind", str(bind_path)])
    for env_spec in extra_env or []:
        full_cmd.extend(["--bind-env", str(env_spec)])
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
        stderr_text = getattr(res, "stderr", "") or ""
        note = next(
            (line.strip() for line in stderr_text.splitlines() if "withheld" in line.lower()),
            "",
        )
        msg = f"Launched in '{compartment}': {' '.join(command)}"
        if note:
            msg = f"{msg} ({note})"
        return True, msg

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
