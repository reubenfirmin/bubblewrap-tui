"""Human-readable byte and rate formatting primitives (stdlib-only)."""

from __future__ import annotations


def format_bytes(num_bytes: int, *, iec: bool = True) -> str:
    """Format a byte count into human-readable units.

    Args:
        num_bytes: Non-negative byte count (negative values are clamped to 0).
        iec: When True (default), format with binary IEC labels (``KiB``, ``MiB``,
            ``GiB``, ``TiB``). When False, format with legacy short labels
            (``KB``, ``MB``, ``GB``) using 1024-byte steps.
    """
    val = float(max(0, num_bytes))
    units = ("B", "KiB", "MiB", "GiB", "TiB") if iec else ("B", "KB", "MB", "GB")
    last = units[-1]
    for unit in units:
        if val < 1024.0 or unit == last:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{int(val)} B"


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
