"""Shared DNS wire helpers and local network test fixtures."""

from __future__ import annotations

import os
import socket
import struct
import threading
import time

from bui.core.net.dns_proxy_script import parse_query_question


def encode_qname(name: str) -> bytes:
    """Encode a domain name into wire-format DNS labels terminated by NUL."""
    out = bytearray()
    for label in name.strip(".").split("."):
        enc = label.encode("ascii")
        out.append(len(enc))
        out.extend(enc)
    out.append(0)
    return bytes(out)


def build_dns_query(hostname: str, *, qtype: int = 1, txid: int = 0x1234) -> bytes:
    """Build a minimal standard DNS query packet (optional args keyword-only per #278)."""
    return (
        struct.pack("!6H", txid, 0x0100, 1, 0, 0, 0)
        + encode_qname(hostname)
        + struct.pack("!HH", qtype, 1)
    )


def build_dns_response(txid: int, name: str, ip_str: str) -> bytes:
    """Build a minimal standard DNS A-record response packet."""
    question = encode_qname(name) + struct.pack("!HH", 1, 1)
    header = struct.pack("!6H", txid, 0x8180, 1, 1, 0, 0)
    rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip_str)
    return header + question + rr


def make_cname_rr(owner: str, target: str) -> bytes:
    """Build a wire-format DNS CNAME resource record."""
    rdata = encode_qname(target)
    return encode_qname(owner) + struct.pack("!HHIH", 5, 1, 60, len(rdata)) + rdata


def free_port(host: str = "127.0.0.1", *, sock_type: int = socket.SOCK_STREAM) -> int:
    """Reserve and release an ephemeral local port on ``host``."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, sock_type) as s:
        if family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((host, 0))
        return int(s.getsockname()[1])


def free_dual_port(host: str = "127.0.0.1") -> int:
    """Find a local port free for both UDP and TCP on ``host``."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    for _ in range(32):
        with socket.socket(family, socket.SOCK_DGRAM) as u:
            if family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
                u.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            u.bind((host, 0))
            port = int(u.getsockname()[1])
            with socket.socket(family, socket.SOCK_STREAM) as t:
                if family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
                    t.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                try:
                    t.bind((host, port))
                    return port
                except OSError:
                    continue
    raise RuntimeError(f"Could not find free UDP+TCP port on {host}")


def recv_exact_sock(sock: socket.socket, count: int) -> bytes:
    """Read up to ``count`` bytes from ``sock`` until EOF or satisfied."""
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def send_dns_udp(host: str, port: int, query: bytes, *, timeout: float = 2.0) -> bytes:
    """Send a UDP DNS query and return the raw reply."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(query, (host, port))
        return s.recv(4096)


def send_dns_tcp(host: str, port: int, query: bytes, *, timeout: float = 2.0) -> bytes:
    """Send a length-prefixed TCP DNS query and return the raw reply."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect((host, port))
        s.sendall(struct.pack("!H", len(query)) + query)
        hdr = recv_exact_sock(s, 2)
        if len(hdr) < 2:
            return b""
        resp_len = struct.unpack("!H", hdr)[0]
        return recv_exact_sock(s, resp_len)


def wait_for(predicate, *, timeout: float = 3.0, interval: float = 0.02) -> bool:
    """Poll ``predicate`` until truthy or ``timeout`` elapses."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return bool(predicate())


def fd_count() -> int:
    """Return the current process's open file descriptor count."""
    return len(os.listdir("/proc/self/fd"))


class ControlledDnsUpstream:
    """Local IPv4 or IPv6 UDP+TCP DNS upstream supporting reply/stall/bad_txid modes."""

    def __init__(self, host: str = "127.0.0.1") -> None:
        self.host = host
        self.family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.mode = "reply"
        self.queries_seen: list[tuple[str, str]] = []
        self._lock = threading.Lock()
        self.stalled_event = threading.Event()
        self._release_stall = threading.Event()
        self._stop = threading.Event()

        self.udp = socket.socket(self.family, socket.SOCK_DGRAM)
        self.tcp = socket.socket(self.family, socket.SOCK_STREAM)
        for s in (self.udp, self.tcp):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if self.family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self.port = free_dual_port(host)
        self.udp.bind((host, self.port))
        self.tcp.bind((host, self.port))
        self.tcp.listen(16)
        self.udp.settimeout(0.1)
        self.tcp.settimeout(0.1)
        self._threads = [
            threading.Thread(target=self._serve_udp, daemon=True),
            threading.Thread(target=self._serve_tcp, daemon=True),
        ]
        for t in self._threads:
            t.start()

    def set_mode(self, mode: str) -> None:
        with self._lock:
            self.mode = mode
        if mode == "stall":
            self.stalled_event.clear()
            self._release_stall.clear()
        else:
            self._release_stall.set()

    def _build_reply(self, query: bytes) -> bytes | None:
        qname, qtype, _qclass, ok = parse_query_question(query)
        with self._lock:
            cur_mode = self.mode
        if cur_mode == "stall":
            self.stalled_event.set()
            self._release_stall.wait(timeout=2.0)
            return None
        txid = query[:2]
        if cur_mode == "bad_txid":
            txid = bytes([txid[0] ^ 0xFF, txid[1]])
        if not ok:
            return txid + struct.pack("!5H", 0x8181, 0, 0, 0, 0)
        qend = 12
        while qend < len(query) and query[qend] != 0:
            qend += 1 + query[qend]
        question = query[12 : qend + 5]
        header = txid + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
        if qtype == 28 or ":" in self.host:
            rdata = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
            rr = b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16) + rdata
        else:
            rdata = socket.inet_pton(socket.AF_INET, "93.184.216.34")
            rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + rdata
        return header + question + rr

    def _record(self, proto: str, query: bytes) -> None:
        qname, _qt, _qc, _ok = parse_query_question(query)
        with self._lock:
            self.queries_seen.append((proto, qname.lower()))

    def _serve_udp(self) -> None:
        while not self._stop.is_set():
            try:
                data, peer = self.udp.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            self._record("udp", data)
            reply = self._build_reply(data)
            if reply:
                try:
                    self.udp.sendto(reply, peer)
                except OSError:
                    pass

    def _handle_tcp_conn(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(2.0)
            hdr = recv_exact_sock(conn, 2)
            if len(hdr) < 2:
                return
            qlen = struct.unpack("!H", hdr)[0]
            data = recv_exact_sock(conn, qlen)
            if len(data) != qlen:
                return
            self._record("tcp", data)
            reply = self._build_reply(data)
            if reply:
                try:
                    conn.sendall(struct.pack("!H", len(reply)) + reply)
                except OSError:
                    pass

    def _serve_tcp(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.tcp.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_tcp_conn, args=(conn,), daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self._release_stall.set()
        for s in (self.udp, self.tcp):
            try:
                s.close()
            except OSError:
                pass
        for t in self._threads:
            t.join(timeout=1.5)


class PrefixEchoServer:
    """Local TCP echo server returning ``prefix + data`` for remap assertions."""

    def __init__(self, prefix: bytes, host: str = "127.0.0.1") -> None:
        self.prefix = prefix
        self.host = host
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._sock = socket.socket(family, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
            self._sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self._sock.bind((host, 0))
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(10.0)
            while not self._stop.is_set():
                try:
                    data = conn.recv(4096)
                except (TimeoutError, OSError):
                    break
                if not data:
                    break
                try:
                    conn.sendall(self.prefix + data)
                except OSError:
                    break

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.5)
