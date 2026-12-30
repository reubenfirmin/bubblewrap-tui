"""Secret Service D-Bus probing and ``SearchItems`` wire parsers (#236, #282)."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from bui.core.compartments.model import CompartmentError

KEYRING_SERVICE_ATTR = "bui-secrets"
_SECRET_SERVICE_DEST = "org.freedesktop.secrets"
_SECRET_SERVICE_PATH = "/org/freedesktop/secrets"
_SECRET_SERVICE_IFACE = "org.freedesktop.Secret.Service"
_SECRET_DEFAULT_COLLECTION_PATH = "/org/freedesktop/secrets/aliases/default"
_SECRET_COLLECTION_IFACE = "org.freedesktop.Secret.Collection"

_T = TypeVar("_T")


def _facade_attr(name: str, default: _T) -> _T:
    """Resolve ``name`` on the ``bui.core.compartments.secrets`` package facade when loaded."""
    facade = sys.modules.get("bui.core.compartments.secrets")
    if facade is not None:
        return getattr(facade, name, default)
    return default


@dataclass(frozen=True)
class KeyringStatus:
    """Availability and lock status of the host Secret Service keyring."""

    available: bool
    ready: bool
    locked: bool
    tool_path: str | None
    reason: str

    def to_dict(self) -> dict[str, object]:
        return {
            "available": self.available,
            "ready": self.ready,
            "locked": self.locked,
            "tool_path": self.tool_path,
            "reason": self.reason,
        }


def _has_session_bus() -> bool:
    if os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        return True
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg and (Path(xdg) / "bus").exists():
        return True
    return False


def _is_locked_error(text: str) -> bool:
    lower = text.lower()
    return any(tok in lower for tok in ("locked", "unlock", "prompt", "user cancelled", "dismissed"))


def _probe_secret_service_locked(*, timeout: float = 2.0) -> tuple[bool, bool, str]:
    """Query Secret Service default collection ``Locked`` property via D-Bus without decrypting secrets (#236).

    Returns ``(service_available, is_locked, diagnostic_reason)``.
    """
    busctl = shutil.which("busctl")
    gdbus = shutil.which("gdbus")
    dbus_send = shutil.which("dbus-send")

    if busctl:
        cmd = [
            busctl,
            "--user",
            "get-property",
            _SECRET_SERVICE_DEST,
            _SECRET_DEFAULT_COLLECTION_PATH,
            _SECRET_COLLECTION_IFACE,
            "Locked",
        ]
    elif gdbus:
        cmd = [
            gdbus,
            "call",
            "--session",
            "--dest",
            _SECRET_SERVICE_DEST,
            "--object-path",
            _SECRET_DEFAULT_COLLECTION_PATH,
            "--method",
            "org.freedesktop.DBus.Properties.Get",
            _SECRET_COLLECTION_IFACE,
            "Locked",
        ]
    elif dbus_send:
        cmd = [
            dbus_send,
            "--session",
            "--print-reply=literal",
            f"--dest={_SECRET_SERVICE_DEST}",
            _SECRET_DEFAULT_COLLECTION_PATH,
            "org.freedesktop.DBus.Properties.Get",
            f"string:{_SECRET_COLLECTION_IFACE}",
            "string:Locked",
        ]
    else:
        return False, False, "No D-Bus CLI probe tool (busctl/gdbus/dbus-send) found on host"

    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        return False, False, f"Secret Service D-Bus probe failed: {e}"

    if res.returncode != 0:
        err = (res.stderr or "").strip()
        if _is_locked_error(err):
            return True, True, "Host Secret Service keyring is locked"
        first_line = err.splitlines()[0][:200] if err else f"exit {res.returncode}"
        return False, False, f"Secret Service keyring unavailable: {first_line}"

    out = (res.stdout or "").strip().lower()
    if re.search(r"\btrue\b", out):
        return True, True, "Host Secret Service keyring is locked"
    if re.search(r"\bfalse\b", out):
        return True, False, "Host Secret Service keyring is ready"
    return False, False, "Secret Service returned unexpected Locked property response"


def detect_keyring_status(*, timeout: float = 2.0) -> KeyringStatus:
    """Probe host ``secret-tool`` / Secret Service availability without unlocking or decrypting (#236)."""
    tool = shutil.which("secret-tool")
    if not tool:
        return KeyringStatus(
            available=False,
            ready=False,
            locked=False,
            tool_path=None,
            reason="secret-tool (libsecret) is not installed on host",
        )
    if not _facade_attr("_has_session_bus", _has_session_bus)():
        return KeyringStatus(
            available=False,
            ready=False,
            locked=False,
            tool_path=tool,
            reason="No D-Bus session bus available for Secret Service keyring",
        )
    available, locked, reason = _probe_secret_service_locked(timeout=timeout)
    return KeyringStatus(
        available=available,
        ready=available and not locked,
        locked=locked,
        tool_path=tool,
        reason=reason,
    )


def _parse_busctl_search_items(stdout: str) -> tuple[list[str], list[str]] | None:
    """Parse ``busctl`` ``SearchItems`` output (JSON or ``ao N ... ao M ...`` text)."""
    text = stdout.strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return None
        data = payload.get("data") if isinstance(payload, dict) else None
        if (
            isinstance(data, list)
            and len(data) == 2
            and all(isinstance(arr, list) and all(isinstance(p, str) for p in arr) for arr in data)
        ):
            return list(data[0]), list(data[1])
        return None
    try:
        tokens = shlex.split(text)
    except ValueError:
        return None
    idx = 0
    arrays: list[list[str]] = []
    for _ in range(2):
        if idx + 1 >= len(tokens) or tokens[idx] != "ao":
            return None
        try:
            count = int(tokens[idx + 1])
        except ValueError:
            return None
        if count < 0 or idx + 2 + count > len(tokens):
            return None
        items = tokens[idx + 2 : idx + 2 + count]
        if any(not p.startswith("/") for p in items):
            return None
        arrays.append(items)
        idx += 2 + count
    if idx != len(tokens):
        return None
    return arrays[0], arrays[1]


def _parse_gdbus_search_items(stdout: str) -> tuple[list[str], list[str]] | None:
    """Parse ``gdbus call ... SearchItems`` GVariant tuple output."""
    text = stdout.strip()
    if not (text.startswith("(") and text.endswith(")")):
        return None
    inner = text[1:-1].strip()
    depth = 0
    in_quote = False
    split_pos = -1
    for i, ch in enumerate(inner):
        if ch == "'" and (i == 0 or inner[i - 1] != "\\"):
            in_quote = not in_quote
        elif not in_quote:
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
            elif ch == "," and depth == 0:
                if split_pos != -1:
                    return None
                split_pos = i
    if split_pos == -1 or depth != 0 or in_quote:
        return None
    parts = [inner[:split_pos].strip(), inner[split_pos + 1 :].strip()]
    arrays: list[list[str]] = []
    for part in parts:
        if part.startswith("@ao "):
            part = part[4:].strip()
        if not (part.startswith("[") and part.endswith("]")):
            return None
        body = part[1:-1].strip()
        if not body:
            arrays.append([])
            continue
        items: list[str] = []
        for elem in body.split(","):
            tok = elem.strip()
            if tok.startswith("objectpath "):
                tok = tok[len("objectpath ") :].strip()
            if len(tok) >= 2 and tok[0] in ("'", '"') and tok[-1] == tok[0]:
                val = tok[1:-1]
                if not val.startswith("/"):
                    return None
                items.append(val)
            else:
                return None
        arrays.append(items)
    return arrays[0], arrays[1]


def _parse_dbus_send_search_items(stdout: str) -> tuple[list[str], list[str]] | None:
    """Parse ``dbus-send --print-reply ... SearchItems`` output into ``(unlocked, locked)``."""
    arrays: list[list[str]] = []
    current: list[str] | None = None
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if line == "array [":
            if current is not None:
                return None
            current = []
        elif line == "array []":
            if current is not None:
                return None
            arrays.append([])
        elif line == "]":
            if current is None:
                return None
            arrays.append(current)
            current = None
        elif current is not None and line.startswith("object path "):
            m = re.match(r'^object path "([^"]+)"$', line)
            if not m or not m.group(1).startswith("/"):
                return None
            current.append(m.group(1))
    if current is not None or len(arrays) != 2:
        return None
    return arrays[0], arrays[1]


def _dbus_search_items(
    media_id: str,
    key: str | None = None,
    *,
    timeout: float = 5.0,
) -> tuple[list[str], list[str]]:
    """Query Secret Service ``SearchItems`` without unlocking/decrypting; returns ``(unlocked, locked)`` (#236)."""
    if not _facade_attr("_has_session_bus", _has_session_bus)():
        raise CompartmentError("No D-Bus session bus available to inspect Secret Service records.")

    attrs: list[tuple[str, str]] = [
        ("bui.service", KEYRING_SERVICE_ATTR),
        ("bui.media_id", media_id),
    ]
    if key is not None:
        attrs.append(("bui.key", key))

    busctl = shutil.which("busctl")
    gdbus = shutil.which("gdbus")
    dbus_send = shutil.which("dbus-send")

    if busctl:
        flat_attrs: list[str] = []
        for ak, av in attrs:
            flat_attrs.extend([ak, av])
        cmd = [
            busctl,
            "--user",
            "--json=short",
            "call",
            _SECRET_SERVICE_DEST,
            _SECRET_SERVICE_PATH,
            _SECRET_SERVICE_IFACE,
            "SearchItems",
            "a{ss}",
            str(len(attrs)),
            *flat_attrs,
        ]
        parser: Any = _parse_busctl_search_items
    elif gdbus:
        gv_dict = "{" + ", ".join(f"'{ak}': '{av}'" for ak, av in attrs) + "}"
        cmd = [
            gdbus,
            "call",
            "--session",
            "--dest",
            _SECRET_SERVICE_DEST,
            "--object-path",
            _SECRET_SERVICE_PATH,
            "--method",
            f"{_SECRET_SERVICE_IFACE}.SearchItems",
            gv_dict,
        ]
        parser = _parse_gdbus_search_items
    elif dbus_send:
        dict_arg = "dict:string:string:" + ",".join(f"{ak},{av}" for ak, av in attrs)
        cmd = [
            dbus_send,
            "--session",
            "--print-reply",
            f"--dest={_SECRET_SERVICE_DEST}",
            _SECRET_SERVICE_PATH,
            f"{_SECRET_SERVICE_IFACE}.SearchItems",
            dict_arg,
        ]
        parser = _parse_dbus_send_search_items
    else:
        raise CompartmentError(
            "No D-Bus CLI probe tool (busctl/gdbus/dbus-send) found to verify keyring records."
        )

    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise CompartmentError(f"Secret Service SearchItems probe failed: {e}") from e

    if res.returncode != 0:
        err = (res.stderr or "").strip()
        if _is_locked_error(err):
            raise CompartmentError("Host Secret Service keyring is locked; cannot inspect records.")
        first_line = err.splitlines()[0][:200] if err else f"exit {res.returncode}"
        raise CompartmentError(f"Secret Service SearchItems failed: {first_line}")

    parsed = parser(res.stdout or "")
    if parsed is None:
        raise CompartmentError("Secret Service SearchItems returned an unexpected response.")
    return parsed
