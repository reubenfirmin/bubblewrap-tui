"""Minimal pure-stdlib D-Bus v1 wire-protocol client and test service.

Used to exercise real ``dbus-daemon`` + ``xdg-dbus-proxy`` filtering in tests
without requiring third-party Python D-Bus bindings or shell CLI wrappers.
"""

from __future__ import annotations

import os
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Any

# D-Bus message types
MSG_METHOD_CALL = 1
MSG_METHOD_RETURN = 2
MSG_ERROR = 3
MSG_SIGNAL = 4

# D-Bus header field codes
FIELD_PATH = 1
FIELD_INTERFACE = 2
FIELD_MEMBER = 3
FIELD_ERROR_NAME = 4
FIELD_REPLY_SERIAL = 5
FIELD_DESTINATION = 6
FIELD_SENDER = 7
FIELD_SIGNATURE = 8

_FIELD_SIGS: dict[int, str] = {
    FIELD_PATH: "o",
    FIELD_INTERFACE: "s",
    FIELD_MEMBER: "s",
    FIELD_ERROR_NAME: "s",
    FIELD_REPLY_SERIAL: "u",
    FIELD_DESTINATION: "s",
    FIELD_SENDER: "s",
    FIELD_SIGNATURE: "g",
}


class DBusWireError(Exception):
    """Low-level D-Bus protocol or transport error."""


class DBusRemoteError(Exception):
    """D-Bus ERROR message returned by the bus or remote service."""

    def __init__(self, error_name: str, message: str = "") -> None:
        self.error_name = error_name
        self.message = message
        super().__init__(f"{error_name}: {message}" if message else error_name)


def _pad(buf: bytearray, alignment: int) -> None:
    rem = len(buf) % alignment
    if rem:
        buf.extend(b"\x00" * (alignment - rem))


def _align_pos(pos: int, alignment: int) -> int:
    rem = pos % alignment
    return pos if rem == 0 else pos + (alignment - rem)


def _encode_string(buf: bytearray, value: str) -> None:
    _pad(buf, 4)
    raw = value.encode("utf-8")
    buf.extend(struct.pack("<I", len(raw)))
    buf.extend(raw)
    buf.append(0)


def _encode_signature(buf: bytearray, sig: str) -> None:
    raw = sig.encode("ascii")
    buf.append(len(raw))
    buf.extend(raw)
    buf.append(0)


def _encode_header_field(buf: bytearray, code: int, value: Any) -> None:
    _pad(buf, 8)
    sig = _FIELD_SIGS[code]
    buf.append(code)
    _encode_signature(buf, sig)
    if sig in ("s", "o"):
        _encode_string(buf, str(value))
    elif sig == "u":
        _pad(buf, 4)
        buf.extend(struct.pack("<I", int(value)))
    elif sig == "g":
        _encode_signature(buf, str(value))
    else:
        raise DBusWireError(f"Unsupported header field signature: {sig}")


def _decode_string(data: bytes, pos: int) -> tuple[str, int]:
    pos = _align_pos(pos, 4)
    if pos + 4 > len(data):
        raise DBusWireError("Truncated string length")
    length = struct.unpack_from("<I", data, pos)[0]
    pos += 4
    end = pos + length
    if end + 1 > len(data):
        raise DBusWireError("Truncated string payload")
    return data[pos:end].decode("utf-8", errors="replace"), end + 1


def _decode_signature(data: bytes, pos: int) -> tuple[str, int]:
    if pos + 1 > len(data):
        raise DBusWireError("Truncated signature length")
    length = data[pos]
    pos += 1
    end = pos + length
    if end + 1 > len(data):
        raise DBusWireError("Truncated signature payload")
    return data[pos:end].decode("ascii"), end + 1


def _decode_uint32(data: bytes, pos: int) -> tuple[int, int]:
    pos = _align_pos(pos, 4)
    if pos + 4 > len(data):
        raise DBusWireError("Truncated uint32")
    return struct.unpack_from("<I", data, pos)[0], pos + 4


def _decode_body(sig: str, body: bytes) -> list[Any]:
    values: list[Any] = []
    pos = 0
    for ch in sig:
        if ch in ("s", "o"):
            val, pos = _decode_string(body, pos)
            values.append(val)
        elif ch == "u":
            val, pos = _decode_uint32(body, pos)
            values.append(val)
        elif ch == "g":
            val, pos = _decode_signature(body, pos)
            values.append(val)
        else:
            break
    return values


def _build_message(
    msg_type: int,
    serial: int,
    fields: list[tuple[int, Any]],
    body: bytes = b"",
    flags: int = 0,
) -> bytes:
    header_fields = bytearray()
    for code, value in fields:
        _encode_header_field(header_fields, code, value)
    buf = bytearray(struct.pack("<BBBBIII", ord("l"), msg_type, flags, 1, len(body), serial, len(header_fields)))
    buf.extend(header_fields)
    _pad(buf, 8)
    buf.extend(body)
    return bytes(buf)


class DBusConnection:
    """Blocking little-endian Unix-socket D-Bus connection with SASL EXTERNAL auth."""

    def __init__(self, socket_path: Path | str, *, timeout: float = 3.0) -> None:
        self.socket_path = str(socket_path)
        self.timeout = timeout
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.settimeout(timeout)
        self._sock.connect(self.socket_path)
        self._send_lock = threading.Lock()
        self._serial = 0
        self._handshake()
        self.unique_name = self.call_method(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
        ) or ""

    def _next_serial(self) -> int:
        self._serial += 1
        return self._serial

    def _handshake(self) -> None:
        uid_hex = str(os.getuid()).encode("ascii").hex().encode("ascii")
        self._sock.sendall(b"\x00AUTH EXTERNAL " + uid_hex + b"\r\n")
        line = bytearray()
        while not line.endswith(b"\r\n"):
            ch = self._sock.recv(1)
            if not ch:
                raise DBusWireError("EOF during D-Bus SASL handshake")
            line.extend(ch)
            if len(line) > 4096:
                raise DBusWireError("Oversized D-Bus SASL reply")
        if not line.startswith(b"OK "):
            raise DBusWireError(f"D-Bus SASL auth rejected: {line!r}")
        self._sock.sendall(b"BEGIN\r\n")

    def _recv_exact(self, count: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < count:
            part = self._sock.recv(count - len(chunks))
            if not part:
                raise EOFError("D-Bus socket closed")
            chunks.extend(part)
        return bytes(chunks)

    def _send_raw(self, data: bytes) -> None:
        with self._send_lock:
            self._sock.sendall(data)

    def recv_message(self, *, timeout: float | None = None) -> dict[str, Any] | None:
        """Read one D-Bus message; return None on clean EOF or socket timeout."""
        old_timeout = self._sock.gettimeout()
        if timeout is not None:
            self._sock.settimeout(timeout)
        try:
            try:
                fixed = self._recv_exact(16)
            except (EOFError, TimeoutError, OSError):
                return None
            endian, msg_type, _flags, _ver, body_len, serial, fields_len = struct.unpack("<BBBBIII", fixed)
            if endian != ord("l"):
                raise DBusWireError(f"Unsupported D-Bus endianness: {endian!r}")
            pad_len = (8 - ((16 + fields_len) % 8)) % 8
            try:
                fields_bytes = self._recv_exact(fields_len)
                if pad_len:
                    self._recv_exact(pad_len)
                body_bytes = self._recv_exact(body_len) if body_len else b""
            except (EOFError, TimeoutError, OSError):
                return None

            headers: dict[int, Any] = {}
            pos = 0
            while pos < len(fields_bytes):
                pos = _align_pos(pos, 8)
                if pos >= len(fields_bytes):
                    break
                code = fields_bytes[pos]
                pos += 1
                sig, pos = _decode_signature(fields_bytes, pos)
                if sig in ("s", "o"):
                    val, pos = _decode_string(fields_bytes, pos)
                elif sig == "u":
                    val, pos = _decode_uint32(fields_bytes, pos)
                elif sig == "g":
                    val, pos = _decode_signature(fields_bytes, pos)
                else:
                    raise DBusWireError(f"Unsupported header field signature {sig!r} for code {code}")
                headers[code] = val

            body_sig = str(headers.get(FIELD_SIGNATURE, ""))
            args = _decode_body(body_sig, body_bytes) if body_sig else []
            return {
                "type": msg_type,
                "serial": serial,
                "headers": headers,
                "args": args,
            }
        finally:
            if timeout is not None:
                try:
                    self._sock.settimeout(old_timeout)
                except OSError:
                    pass

    def call_method(
        self,
        destination: str,
        path: str,
        interface: str,
        member: str,
        *,
        signature: str = "",
        body_args: tuple[Any, ...] = (),
        timeout: float | None = None,
    ) -> Any:
        serial = self._next_serial()
        body = bytearray()
        for ch, val in zip(signature, body_args):
            if ch in ("s", "o"):
                _encode_string(body, str(val))
            elif ch == "u":
                _pad(body, 4)
                body.extend(struct.pack("<I", int(val)))
            else:
                raise DBusWireError(f"Unsupported body signature char: {ch!r}")
        fields: list[tuple[int, Any]] = [
            (FIELD_PATH, path),
            (FIELD_INTERFACE, interface),
            (FIELD_MEMBER, member),
            (FIELD_DESTINATION, destination),
        ]
        if signature:
            fields.append((FIELD_SIGNATURE, signature))
        self._send_raw(_build_message(MSG_METHOD_CALL, serial, fields, bytes(body)))

        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise DBusWireError(f"Timed out waiting for D-Bus reply to {interface}.{member}")
            msg = self.recv_message(timeout=rem)
            if msg is None:
                raise DBusWireError(f"D-Bus connection closed waiting for {interface}.{member}")
            if msg["headers"].get(FIELD_REPLY_SERIAL) != serial:
                continue
            if msg["type"] == MSG_METHOD_RETURN:
                return msg["args"][0] if msg["args"] else None
            if msg["type"] == MSG_ERROR:
                err_name = str(msg["headers"].get(FIELD_ERROR_NAME, "org.freedesktop.DBus.Error.Failed"))
                err_msg = str(msg["args"][0]) if msg["args"] else ""
                raise DBusRemoteError(err_name, err_msg)

    def request_name(self, name: str) -> int:
        return int(
            self.call_method(
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "RequestName",
                signature="su",
                body_args=(name, 0),
            )
        )

    def send_method_return(self, reply_serial: int, destination: str, reply_str: str) -> None:
        body = bytearray()
        _encode_string(body, reply_str)
        fields: list[tuple[int, Any]] = [
            (FIELD_REPLY_SERIAL, reply_serial),
            (FIELD_DESTINATION, destination),
            (FIELD_SIGNATURE, "s"),
        ]
        self._send_raw(_build_message(MSG_METHOD_RETURN, self._next_serial(), fields, bytes(body)))

    def send_signal(
        self,
        path: str,
        interface: str,
        member: str,
        *,
        signature: str = "",
        body_args: tuple[Any, ...] = (),
    ) -> None:
        body = bytearray()
        for ch, val in zip(signature, body_args):
            if ch in ("s", "o"):
                _encode_string(body, str(val))
            elif ch == "u":
                _pad(body, 4)
                body.extend(struct.pack("<I", int(val)))
            else:
                raise DBusWireError(f"Unsupported body signature char: {ch!r}")
        fields: list[tuple[int, Any]] = [
            (FIELD_PATH, path),
            (FIELD_INTERFACE, interface),
            (FIELD_MEMBER, member),
        ]
        if signature:
            fields.append((FIELD_SIGNATURE, signature))
        self._send_raw(_build_message(MSG_SIGNAL, self._next_serial(), fields, bytes(body)))

    def send_error(self, reply_serial: int, destination: str, error_name: str, message: str) -> None:
        body = bytearray()
        _encode_string(body, message)
        fields: list[tuple[int, Any]] = [
            (FIELD_ERROR_NAME, error_name),
            (FIELD_REPLY_SERIAL, reply_serial),
            (FIELD_DESTINATION, destination),
            (FIELD_SIGNATURE, "s"),
        ]
        self._send_raw(_build_message(MSG_ERROR, self._next_serial(), fields, bytes(body)))

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


class LocalDBusService:
    """In-process D-Bus service on a private bus recording every method invocation."""

    def __init__(
        self,
        bus_socket_path: Path | str,
        bus_name: str = "org.example.BuiTest",
        *,
        extra_names: tuple[str, ...] | list[str] = (),
    ) -> None:
        self.bus_name = bus_name
        self._conn = DBusConnection(bus_socket_path, timeout=3.0)
        self.unique_name = self._conn.unique_name
        for name in (bus_name, *extra_names):
            rc = self._conn.request_name(name)
            if rc != 1:
                self._conn.close()
                raise DBusWireError(f"Failed to own D-Bus name {name} (code={rc})")
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._received_calls: list[tuple[str, str, str]] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def received_calls(self) -> list[tuple[str, str, str]]:
        with self._lock:
            return list(self._received_calls)

    def _serve(self) -> None:
        while not self._stop.is_set():
            msg = self._conn.recv_message(timeout=0.1)
            if msg is None:
                continue
            if msg["type"] != MSG_METHOD_CALL:
                continue
            headers = msg["headers"]
            iface = str(headers.get(FIELD_INTERFACE, ""))
            member = str(headers.get(FIELD_MEMBER, ""))
            path = str(headers.get(FIELD_PATH, ""))
            sender = str(headers.get(FIELD_SENDER, ""))
            with self._lock:
                self._received_calls.append((iface, member, path))
            if iface == f"{self.bus_name}.Allowed" and member == "Ping":
                self._conn.send_method_return(msg["serial"], sender, "pong")
            elif iface == "org.freedesktop.Notifications" and member == "GetServerInformation":
                self._conn.send_method_return(msg["serial"], sender, "test-notifyd")
            elif iface == "org.freedesktop.Notifications" and member in (
                "GetCapabilities",
                "Notify",
                "CloseNotification",
            ):
                self._conn.send_method_return(msg["serial"], sender, f"ok:{member}")
            elif iface == "org.kde.PlasmaShell" and member == "evaluateScript":
                self._conn.send_method_return(msg["serial"], sender, "PWNED")
            elif iface == f"{self.bus_name}.Restricted" and member == "Secret":
                self._conn.send_method_return(msg["serial"], sender, "top-secret")
            else:
                self._conn.send_error(
                    msg["serial"],
                    sender,
                    "org.freedesktop.DBus.Error.UnknownMethod",
                    f"Unknown method {iface}.{member}",
                )

    def emit_signal(
        self,
        path: str,
        interface: str,
        member: str,
        *,
        signature: str = "",
        body_args: tuple[Any, ...] = (),
    ) -> None:
        self._conn.send_signal(
            path,
            interface,
            member,
            signature=signature,
            body_args=body_args,
        )

    def stop(self) -> None:
        self._stop.set()
        self._conn.close()
        self._thread.join(timeout=2.0)
