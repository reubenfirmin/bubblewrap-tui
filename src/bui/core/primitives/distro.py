"""Linux distribution detection primitive (stdlib-only)."""

from __future__ import annotations

from pathlib import Path


def detect_distro(os_release: Path = Path("/etc/os-release")) -> str | None:
    """Detect Linux distribution ID from ``/etc/os-release``.

    Returns:
        Lowercase distribution ID (e.g. ``'fedora'``, ``'ubuntu'``, ``'arch'``)
        or ``None`` if not detected.
    """
    if not os_release.exists():
        return None

    try:
        content = os_release.read_text()
        for line in content.splitlines():
            if line.startswith("ID="):
                return line.split("=", 1)[1].strip().strip('"').lower()
    except OSError:
        pass
    return None
