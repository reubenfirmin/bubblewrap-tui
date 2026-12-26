"""Rate trackers and terminal formatters for runtime CPU, memory, network, and process trees."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

from bui.core.fileutils import sanitize_terminal_text

if TYPE_CHECKING:
    from bui.core.runtime.inspector import InstanceSnapshot, ProcessInfo


class CpuRateTracker:
    """Computes live CPU percentage from consecutive monotonic ``cpu_usage_usec`` samples."""

    def __init__(self, *, min_interval: float = 0.2) -> None:
        self._min_interval = min_interval
        # key -> (monotonic_sec, cpu_usec, last_percent)
        self._samples: dict[str, tuple[float, int, float | None]] = {}

    def update(
        self,
        key: str,
        cpu_usec: int | None,
        *,
        now: float | None = None,
    ) -> float | None:
        if cpu_usec is None:
            self._samples.pop(key, None)
            return None
        t = time.monotonic() if now is None else now
        prev = self._samples.get(key)
        if prev is None:
            self._samples[key] = (t, cpu_usec, None)
            return None
        prev_t, prev_usec, prev_pct = prev
        dt = t - prev_t
        if dt < self._min_interval:
            return prev_pct
        dusec = max(0, cpu_usec - prev_usec)
        pct = (dusec / (dt * 1_000_000.0)) * 100.0
        self._samples[key] = (t, cpu_usec, pct)
        return pct

    def apply_to_snapshots(
        self,
        snapshots: list[InstanceSnapshot],
        *,
        now: float | None = None,
        prune: bool = True,
    ) -> None:
        """Populate ``snap.cpu_percent`` in place for each snapshot."""
        t = time.monotonic() if now is None else now
        active: set[str] = set()
        for snap in snapshots:
            iid = snap.instance.instance_id
            active.add(iid)
            snap.cpu_percent = self.update(iid, snap.cpu_usage_usec, now=t)
        if prune:
            for k in list(self._samples):
                if k not in active:
                    del self._samples[k]


class NetRateTracker:
    """Computes live RX/TX byte rates (bytes/sec) from consecutive monotonic samples."""

    def __init__(self, *, min_interval: float = 0.2) -> None:
        self._min_interval = min_interval
        # key -> (monotonic_sec, rx_bytes, tx_bytes, last_rx_rate, last_tx_rate)
        self._samples: dict[str, tuple[float, int, int, float | None, float | None]] = {}

    def update(
        self,
        key: str,
        rx_bytes: int | None,
        tx_bytes: int | None,
        *,
        now: float | None = None,
    ) -> tuple[float | None, float | None]:
        if rx_bytes is None or tx_bytes is None:
            self._samples.pop(key, None)
            return None, None
        t = time.monotonic() if now is None else now
        prev = self._samples.get(key)
        if prev is None:
            self._samples[key] = (t, rx_bytes, tx_bytes, None, None)
            return None, None
        prev_t, prev_rx, prev_tx, prev_rx_rate, prev_tx_rate = prev
        dt = t - prev_t
        if dt < self._min_interval:
            return prev_rx_rate, prev_tx_rate
        drx = max(0, rx_bytes - prev_rx)
        dtx = max(0, tx_bytes - prev_tx)
        rx_rate = drx / dt
        tx_rate = dtx / dt
        self._samples[key] = (t, rx_bytes, tx_bytes, rx_rate, tx_rate)
        return rx_rate, tx_rate

    def apply_to_snapshots(
        self,
        snapshots: list[InstanceSnapshot],
        *,
        now: float | None = None,
        prune: bool = True,
    ) -> None:
        """Populate ``snap.net_rx_rate`` and ``snap.net_tx_rate`` in place."""
        t = time.monotonic() if now is None else now
        active: set[str] = set()
        for snap in snapshots:
            iid = snap.instance.instance_id
            active.add(iid)
            rx_rate, tx_rate = self.update(
                iid, snap.net_rx_bytes, snap.net_tx_bytes, now=t
            )
            snap.net_rx_rate = rx_rate
            snap.net_tx_rate = tx_rate
        if prune:
            for k in list(self._samples):
                if k not in active:
                    del self._samples[k]


def format_bytes(num_bytes: int) -> str:
    """Format a byte count into human-readable units."""
    val = float(max(0, num_bytes))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num_bytes} B"


def format_byte_rate(bytes_per_sec: float | None, *, pending: str = "-") -> str:
    """Format a live network byte rate (e.g. ``0 B/s``, ``45.2 KiB/s``, ``1.4 MiB/s``)."""
    if bytes_per_sec is None:
        return pending
    val = float(max(0.0, bytes_per_sec))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{val:.1f} {unit}/s" if unit != "B" else f"{int(round(val))} B/s"
        val /= 1024.0
    return f"{int(round(bytes_per_sec))} B/s"


def format_cpu_usec(usec: int | None) -> str:
    """Format cgroup cumulative CPU microseconds."""
    if usec is None:
        return "-"
    secs = usec / 1_000_000.0
    if secs < 60.0:
        return f"{secs:.2f}s"
    mins, rem = divmod(secs, 60.0)
    return f"{int(mins)}m{rem:04.1f}s"


def format_cpu_percent(pct: float | None, *, pending: str = "-") -> str:
    """Format live CPU percentage (e.g. ``14.2%``, ``185.0%``)."""
    if pct is None:
        return pending
    return f"{pct:.1f}%"


def render_process_tree(roots: list[ProcessInfo], *, indent: str = "") -> list[str]:
    """Render a process tree with Unicode box-drawing connectors (sanitized for terminals)."""
    lines: list[str] = []

    def _walk(nodes: list[ProcessInfo], prefix: str) -> None:
        for idx, node in enumerate(nodes):
            is_last = idx == len(nodes) - 1
            branch = "└─ " if is_last else "├─ "
            ns_tag = f" (ns:{node.ns_pid})" if node.ns_pid is not None and node.ns_pid != node.pid else ""
            rss_tag = format_bytes(node.rss_bytes) if node.rss_bytes else "-"
            safe_state = sanitize_terminal_text(node.state)
            safe_cmd = sanitize_terminal_text(node.cmdline)
            lines.append(
                f"{prefix}{branch}{node.pid}{ns_tag} [{safe_state}] {rss_tag}  {safe_cmd}"
            )
            child_prefix = prefix + ("   " if is_last else "│  ")
            _walk(node.children, child_prefix)

    _walk(roots, indent)
    return lines
