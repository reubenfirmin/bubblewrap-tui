"""Lifecycle and branch-coverage tests for proxies, forwarders, and helpers (#229).

Covers:
  - DNS proxy (`dns_proxy_script.py`): real IPv4/IPv6 UDP+TCP upstream fixtures,
    allow/deny, live SIGHUP reload + ack, timeout, recovery, shutdown during an
    in-flight request, isolated `python3 -I` execution, and error/TTL/cache branches.
  - D-Bus proxy (`dbus_proxy.py`): real private `dbus-daemon` + `xdg-dbus-proxy`
    filtering (permitted succeeds, restricted never reaches service), readiness
    failure, foreground exit, detached handover via `detach_holder`, socket cleanup,
    and FD/timeout branches.
  - Port forwarder (`port_forwarder.py`) & control server (`control_server.py`):
    existing and new connections across expose, remap, unexpose, cut, resume,
    helper crash/restart, failed launches, SCM_RIGHTS FD closure, and error branches.
  - Process runner (`process_runner.py`) & detach holder (`detach_holder.py`):
    PTY/non-PTY/detached lifecycle, FD hygiene, log rotation, verified PID signals,
    git quarantine, readiness handshake, and isolated `python3 -I` execution.
"""

from __future__ import annotations

import array
import asyncio
import errno
import json
import os
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from bui.core.desktop import dbus_proxy
from bui.core.desktop.dbus_proxy import (
    DBusProxyError,
    DBusProxySession,
    build_dbus_proxy_args,
    check_dbus_proxy,
    get_effective_call_rules,
    get_upstream_dbus_address,
    validate_dbus_call_rule,
    validate_dbus_name,
)
from bui.core.detection import RuntimeDirError
from bui.core.net import dns_proxy_script
from bui.core.net.control import NetControlClient
from bui.core.net.control_server import (
    LiveNetController,
    _is_local_netns_address,
    _parse_pid_token,
    _read_pid_starttime,
    main as control_server_main,
    serve_control_socket,
)
from bui.core.net.dns_proxy_script import (
    DNS_ALLOW_CHAIN,
    DnsProxy,
    _parse_response_answers,
    parse_qname,
    parse_query_question,
    validate_response,
)
from bui.core.net.port_forwarder import (
    HostPortForwarderServer,
    PortForwardClient,
    PortForwardError,
    PortForwardNotFoundError,
    _pid_alive,
    _query_net_cut_active,
    _read_pid_starttime as fwd_read_pid_starttime,
    ensure_port_forwarder,
    expose_instance_port,
    get_port_forward_socket_path,
    list_instance_forwards,
    recv_scm_rights_socket,
    stop_instance_forwarder,
    suspend_instance_forwarder,
    unexpose_instance_port,
)
from bui.core.process_runner import (
    _close_log_lock,
    _close_stray_child_fds,
    _drain_pty,
    _format_exit_status,
    _open_bounded_log,
    _open_log_lock,
    _read_bounded_tail_bytes,
    _read_log_snippet,
    _run_detached,
    _run_with_pty,
    _run_without_pty,
    format_file_link,
    prepare_seccomp_fd,
    prepare_secrets_fd,
    redact_command_for_log,
)
from bui.core.runtime import RunningInstance, register_running_instance
from bui.core.runtime import detach_holder
from bui.core.runtime.detach_holder import (
    _BoundedLogRelay,
    _cleanup_path,
    _open_verified_terminate_pidfd,
    _reap_unready_holder,
    _relay_log_and_wait,
    _run_git_quarantine,
    _wait_for_pid_poll,
    _wait_for_pidfd,
    _wait_for_ready,
    append_bounded_log,
    format_terminate_target,
    main as detach_holder_main,
    parse_terminate_target,
    spawn_detach_holder,
    terminate_verified_pid,
)

sys.path.insert(0, str(Path(__file__).parent / "helpers"))
from dbus_wire import DBusConnection, DBusRemoteError, LocalDBusService  # noqa: E402


# ---------------------------------------------------------------------------
# Shared local test helpers
# ---------------------------------------------------------------------------

def _free_port(host: str = "127.0.0.1", sock_type: int = socket.SOCK_STREAM) -> int:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, sock_type) as s:
        if family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((host, 0))
        return int(s.getsockname()[1])


def _free_dual_port(host: str = "127.0.0.1") -> int:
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


def _encode_qname(name: str) -> bytes:
    out = bytearray()
    for label in name.strip(".").split("."):
        enc = label.encode("ascii")
        out.append(len(enc))
        out.extend(enc)
    out.append(0)
    return bytes(out)


def _make_dns_query(name: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    return struct.pack("!6H", txid, 0x0100, 1, 0, 0, 0) + _encode_qname(name) + struct.pack("!HH", qtype, 1)


def _recv_exact_sock(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _send_dns_udp(host: str, port: int, query: bytes, timeout: float = 2.0) -> bytes:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(query, (host, port))
        return s.recv(4096)


def _send_dns_tcp(host: str, port: int, query: bytes, timeout: float = 2.0) -> bytes:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect((host, port))
        s.sendall(struct.pack("!H", len(query)) + query)
        hdr = _recv_exact_sock(s, 2)
        if len(hdr) < 2:
            return b""
        resp_len = struct.unpack("!H", hdr)[0]
        return _recv_exact_sock(s, resp_len)


def _wait_for(predicate, timeout: float = 3.0, interval: float = 0.02) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def _fd_count() -> int:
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
        self.port = _free_dual_port(host)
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
            hdr = _recv_exact_sock(conn, 2)
            if len(hdr) < 2:
                return
            qlen = struct.unpack("!H", hdr)[0]
            data = _recv_exact_sock(conn, qlen)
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


class _PrefixEchoServer:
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


# ---------------------------------------------------------------------------
# 4A. Real DNS Proxy Lifecycle & Branch Coverage
# ---------------------------------------------------------------------------

class TestDnsProxyLifecycle:
    """Real UDP+TCP DNS proxy against controlled IPv4 and IPv6 upstream fixtures."""

    @pytest.mark.parametrize("family_host", ["127.0.0.1", "::1"])
    def test_inprocess_dns_proxy_udp_tcp_reload_timeout_recovery_and_shutdown(
        self, tmp_path: Path, family_host: str
    ) -> None:
        upstream = ControlledDnsUpstream(family_host)
        rules_file = tmp_path / "rules.json"
        ack_file = tmp_path / "rules.json.ack"
        ready_file = tmp_path / "proxy.ready"
        log_file = tmp_path / "dns.jsonl"
        rules_file.write_text(
            json.dumps({
                "generation": 1,
                "mode": "whitelist",
                "hosts": ["allowed.example"],
                "deny_hosts": ["sub.allowed.example"],
            }),
            encoding="utf-8",
        )
        listen_port = _free_dual_port(family_host)
        proxy = DnsProxy(
            upstream_dns=family_host,
            upstream_port=upstream.port,
            rules_file=str(rules_file),
            log_file=str(log_file),
            ready_file=str(ready_file),
            ready_fd=None,
            upstream_timeout=0.25,
            expiry_interval=0.1,
            bind_host=family_host,
            bind_port=listen_port,
        )
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        try:
            assert _wait_for(ready_file.exists, timeout=2.0)
            assert ready_file.read_text(encoding="utf-8").strip() == "udp+tcp"
            assert ack_file.read_text(encoding="utf-8").strip() == "1"

            # Allow over UDP and TCP
            q_allow = _make_dns_query("allowed.example", qtype=28 if ":" in family_host else 1, txid=0x1111)
            for fn in (_send_dns_udp, _send_dns_tcp):
                resp = fn(family_host, listen_port, q_allow)
                assert len(resp) >= 12
                assert resp[:2] == b"\x11\x11"
                assert (struct.unpack("!H", resp[2:4])[0] & 0x0F) == 0

            # Deny + explicit deny_hosts override -> NXDOMAIN without hitting upstream
            seen_before = len(upstream.queries_seen)
            for denied_name in ("denied.example", "sub.allowed.example"):
                q_deny = _make_dns_query(denied_name, txid=0x2222)
                for fn in (_send_dns_udp, _send_dns_tcp):
                    resp = fn(family_host, listen_port, q_deny)
                    assert (struct.unpack("!H", resp[2:4])[0] & 0x0F) == 3
            assert len(upstream.queries_seen) == seen_before

            # Malformed query -> FORMERR over UDP and TCP
            bad_query = b"\x33\x33\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00"
            for fn in (_send_dns_udp, _send_dns_tcp):
                resp = fn(family_host, listen_port, bad_query)
                assert (struct.unpack("!H", resp[2:4])[0] & 0x0F) == 1

            # Live reload generation 2 flips allowed/denied
            rules_file.write_text(
                json.dumps({
                    "generation": 2,
                    "mode": "whitelist",
                    "hosts": ["flipped.example"],
                    "deny_hosts": [],
                }),
                encoding="utf-8",
            )
            proxy._handle_sighup()
            assert _wait_for(lambda: ack_file.read_text(encoding="utf-8").strip() == "2", timeout=2.0)

            for fn in (_send_dns_udp, _send_dns_tcp):
                resp_old = fn(family_host, listen_port, _make_dns_query("allowed.example", txid=0x4444))
                assert (struct.unpack("!H", resp_old[2:4])[0] & 0x0F) == 3
                resp_new = fn(family_host, listen_port, _make_dns_query("flipped.example", txid=0x5555))
                assert (struct.unpack("!H", resp_new[2:4])[0] & 0x0F) == 0

            # Upstream timeout over UDP and TCP
            upstream.set_mode("stall")
            t0 = time.monotonic()
            with pytest.raises((TimeoutError, OSError)):
                _send_dns_udp(family_host, listen_port, _make_dns_query("flipped.example", txid=0x6666), timeout=0.6)
            assert _send_dns_tcp(family_host, listen_port, _make_dns_query("flipped.example", txid=0x6667), timeout=1.0) == b""
            assert (time.monotonic() - t0) < 2.0

            # Recovery after upstream resumes
            upstream.set_mode("reply")
            for fn in (_send_dns_udp, _send_dns_tcp):
                resp = fn(family_host, listen_port, _make_dns_query("flipped.example", txid=0x7777))
                assert (struct.unpack("!H", resp[2:4])[0] & 0x0F) == 0

            # Shutdown while a request is actively stalled upstream
            upstream.set_mode("stall")
            inflight_done = threading.Event()

            def _inflight() -> None:
                try:
                    _send_dns_tcp(family_host, listen_port, _make_dns_query("flipped.example", txid=0x8888), timeout=1.5)
                except OSError:
                    pass
                finally:
                    inflight_done.set()

            inflight_t = threading.Thread(target=_inflight, daemon=True)
            inflight_t.start()
            assert upstream.stalled_event.wait(timeout=1.5)
            t_stop = time.monotonic()
            proxy.stop()
            thread.join(timeout=1.5)
            assert not thread.is_alive()
            assert (time.monotonic() - t_stop) < 1.5
            upstream._release_stall.set()
            inflight_done.wait(timeout=1.5)

            # Listening port is closed
            family = socket.AF_INET6 if ":" in family_host else socket.AF_INET
            with socket.socket(family, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.3)
                assert probe.connect_ex((family_host, listen_port)) != 0
        finally:
            proxy.stop()
            thread.join(timeout=1.5)
            upstream.stop()

    @pytest.mark.parametrize("family_host", ["127.0.0.1", "::1"])
    def test_isolated_subprocess_dns_proxy_sighup_and_sigterm_during_request(
        self, tmp_path: Path, family_host: str
    ) -> None:
        """Real python3 -I subprocess handles SIGHUP reload+ack and clean SIGTERM under stall."""
        upstream = ControlledDnsUpstream(family_host)
        rules_file = tmp_path / "rules.json"
        ack_file = tmp_path / "rules.json.ack"
        ready_file = tmp_path / "proxy.ready"
        cfg_file = tmp_path / "dns_config.json"
        listen_port = _free_dual_port(family_host)
        rules_file.write_text(
            json.dumps({"generation": 1, "mode": "whitelist", "hosts": ["alpha.example"], "deny_hosts": []}),
            encoding="utf-8",
        )
        cfg_file.write_text(
            json.dumps({
                "upstream_dns": family_host,
                "upstream_port": upstream.port,
                "rules_file": str(rules_file),
                "ready_file": str(ready_file),
                "upstream_timeout": 0.4,
                "bind_host": family_host,
                "bind_port": listen_port,
            }),
            encoding="utf-8",
        )
        script_path = Path(dns_proxy_script.__file__).resolve()
        proc = subprocess.Popen(
            [sys.executable, "-I", str(script_path), "--config", str(cfg_file), "--ready-file", str(ready_file)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            assert _wait_for(ready_file.exists, timeout=3.0), (
                proc.stderr.read().decode(errors="replace") if proc.poll() is not None and proc.stderr else "not ready"
            )
            resp = _send_dns_udp(family_host, listen_port, _make_dns_query("alpha.example", txid=0x1001))
            assert (struct.unpack("!H", resp[2:4])[0] & 0x0F) == 0
            resp = _send_dns_tcp(family_host, listen_port, _make_dns_query("beta.example", txid=0x1002))
            assert (struct.unpack("!H", resp[2:4])[0] & 0x0F) == 3

            # Real SIGHUP reload
            rules_file.write_text(
                json.dumps({"generation": 2, "mode": "whitelist", "hosts": ["beta.example"], "deny_hosts": []}),
                encoding="utf-8",
            )
            os.kill(proc.pid, signal.SIGHUP)
            assert _wait_for(lambda: ack_file.exists() and ack_file.read_text().strip() == "2", timeout=2.0)
            resp = _send_dns_tcp(family_host, listen_port, _make_dns_query("beta.example", txid=0x1003))
            assert (struct.unpack("!H", resp[2:4])[0] & 0x0F) == 0

            # Real SIGTERM during active stalled upstream query
            upstream.set_mode("stall")
            t = threading.Thread(
                target=lambda: _send_dns_tcp(family_host, listen_port, _make_dns_query("beta.example", txid=0x1004), timeout=1.5),
                daemon=True,
            )
            t.start()
            assert upstream.stalled_event.wait(timeout=1.5)
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=2.0)
            assert rc == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2.0)
            if proc.stderr:
                proc.stderr.close()
            upstream.stop()

    def test_dns_proxy_protocol_and_allowlist_edge_branches(self, tmp_path: Path, monkeypatch) -> None:
        # parse_qname edge cases
        assert parse_qname(b"\x00", -1)[2] is False
        assert parse_qname(b"\x00", 5)[2] is False
        assert parse_qname(b"\xc0", 0)[2] is False  # truncated pointer
        assert parse_qname(b"\xc0\x7f", 0)[2] is False  # OOB pointer
        assert parse_qname(b"\x40abc\x00", 0)[2] is False  # reserved bits
        assert parse_qname(b"\x05ab", 0)[2] is False  # truncated label
        assert parse_qname(b"\x03a\x01b\x00", 0)[2] is False  # control byte
        long_name = b"".join(b"\x3f" + b"a" * 63 for _ in range(4)) + b"\x05aaaaa\x00"
        assert parse_qname(long_name, 0)[2] is False  # >253 chars
        assert parse_qname(b"\xc0\x00", 0)[2] is False  # cycle

        # parse_query_question / validate_response edge cases
        q = _make_dns_query("example.com", qtype=1, txid=0x1234)
        qr_set = q[:2] + struct.pack("!H", 0x8100) + q[4:]
        assert parse_query_question(qr_set)[3] is False
        assert validate_response(b"short", q) is False
        assert validate_response(qr_set, q) is False
        wrong_txid = b"\xff\xff" + qr_set[2:]
        assert validate_response(q, wrong_txid) is False
        wrong_name = wrong_txid[:0] + q[:2] + struct.pack("!5H", 0x8180, 1, 0, 0, 0) + _encode_qname("other.com") + struct.pack("!HH", 1, 1)
        assert validate_response(q, wrong_name) is False

        # _parse_response_answers edge cases: non-zero rcode, mismatched qname, CNAME deny, CNAME cycle, root owner, truncated RR
        nx = q[:2] + struct.pack("!5H", 0x8183, 1, 0, 0, 0) + q[12:]
        assert _parse_response_answers(nx)[0] == []
        ok_hdr = q[:2] + struct.pack("!5H", 0x8180, 1, 0, 0, 0) + q[12:]
        assert _parse_response_answers(ok_hdr, expected_qname="other.com")[0] == []

        # CNAME pointing to denied host
        cname_target = _encode_qname("evil.example")
        cname_rr = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(cname_target)) + cname_target
        cname_resp = q[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + q[12:] + cname_rr
        assert _parse_response_answers(cname_resp, deny_hosts=["evil.example"])[2] is True

        # Root owner RR + truncated RR
        root_rr = b"\x00" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\x01\x02\x03\x04"
        trunc_rr = b"\xc0\x0c\x00\x01"
        mix_resp = q[:2] + struct.pack("!5H", 0x8180, 1, 2, 0, 0) + q[12:] + root_rr + trunc_rr
        assert _parse_response_answers(mix_resp)[0] == []

        # Allowlist / iptables helper branches
        rules_file = tmp_path / "r.json"
        log_file = tmp_path / "l.jsonl"
        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["example.com"],
            rules_file=str(rules_file),
            log_file=str(log_file),
            iptables_path="/sbin/xtables-nft-multi",
            ip6tables_path="/sbin/xtables-nft-multi",
            is_multicall=True,
            allowed_cidrs=["10.20.30.40/32"],
            blocked_cidrs=["bad-cidr", "198.51.100.0/24", "2001:db8:bad::/48"],
        )
        assert proxy._ipt_base_cmd(False) == ["/sbin/xtables-nft-multi", "iptables"]
        assert proxy._ipt_base_cmd(True) == ["/sbin/xtables-nft-multi", "ip6tables"]
        assert proxy._run_ipt(False, ["-L"], timeout=0) is False

        # _rule_exists exit codes: 0, 1, 4, OSError
        with patch("bui.core.net.dns_proxy_script.subprocess.run") as mock_run:
            mock_run.return_value = SimpleNamespace(returncode=0)
            assert proxy._rule_exists(False, "1.2.3.4/32") is True
            mock_run.return_value = SimpleNamespace(returncode=1)
            assert proxy._rule_exists(False, "1.2.3.4/32") is False
            mock_run.return_value = SimpleNamespace(returncode=4)
            assert proxy._rule_exists(False, "1.2.3.4/32") is None
            mock_run.side_effect = subprocess.TimeoutExpired(["iptables"], 1)
            assert proxy._rule_exists(False, "1.2.3.4/32") is None
        assert proxy._rule_exists(False, "1.2.3.4/32", timeout=0) is None

        # flush_dynamic_allowlist partial failure -> retry via prune_expired writes delayed ack
        calls: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            calls.append(list(cmd))
            if "ip6tables" in cmd and "-F" in cmd and len(calls) <= 2:
                return SimpleNamespace(returncode=1)
            return SimpleNamespace(returncode=0)

        with patch("bui.core.net.dns_proxy_script.subprocess.run", side_effect=fake_run):
            rules_file.write_text(
                json.dumps({"generation": 7, "mode": "whitelist", "hosts": ["example.com"]}),
                encoding="utf-8",
            )
            proxy.reload_rules()
            assert proxy._pending_flush_retry is True
            assert not Path(f"{rules_file}.ack").exists()
            proxy.prune_expired()
            assert proxy._pending_flush_retry is False
            assert Path(f"{rules_file}.ack").read_text(encoding="utf-8") == "7"

        # allow_resolved_ips edge cases: invalid IP, wrong family, blacklisted, allowed private, eviction
        monkeypatch.setattr(dns_proxy_script, "MAX_DYNAMIC_ALLOW_IPS", 2)
        with patch("bui.core.net.dns_proxy_script.subprocess.run", return_value=SimpleNamespace(returncode=0)):
            assert proxy.allow_resolved_ips(
                ["not-an-ip", "2606:4700:4700::1111", "198.51.100.5", "192.168.1.1", "10.20.30.40", "93.184.216.1", "93.184.216.2", "93.184.216.3"],
                ["2001:db8:bad::1", "2606:4700:4700::1001"],
                now=100.0,
            ) is True
            assert "10.20.30.40" not in proxy._allowed_v4  # evicted due to cap=2
            assert len(proxy._allowed_v4) == 2
            assert "2606:4700:4700::1001" in proxy._allowed_v6
            # Refresh existing entry
            assert proxy.allow_resolved_ips(["93.184.216.3"], [], v4_ttls={"93.184.216.3": 9999}, now=101.0) is True
            # Already-expired deadline returns False
            assert proxy.allow_resolved_ips(["93.184.216.4"], [], deadline=time.monotonic() - 1.0) is False

        # Pending removal reuse: exists True -> reused; exists None -> skipped
        proxy._pending_removals[(False, "93.184.216.9")] = 1
        with patch.object(proxy, "_rule_exists", return_value=True):
            assert proxy.allow_resolved_ips(["93.184.216.9"], [], now=200.0) is True
            assert "93.184.216.9" in proxy._allowed_v4
        proxy._pending_removals[(False, "93.184.216.10")] = 1
        with patch.object(proxy, "_rule_exists", return_value=None):
            assert proxy.allow_resolved_ips(["93.184.216.10"], [], now=200.0) is True
            assert "93.184.216.10" not in proxy._allowed_v4

        # Async log writer with deadline + queue-full drop + rotation
        proxy.max_log_bytes = 200
        for i in range(15):
            proxy.log_query(f"h-{i}.example", False, deadline=time.monotonic() + 1.0)
        proxy._log_queue.join()
        assert log_file.exists() and log_file.stat().st_size <= 400

        # TCP client invalid length & expired deadline
        c1, c2 = socket.socketpair()
        try:
            c2.sendall(struct.pack("!H", 4))
            c2.close()
            proxy._tcp_inflight_sem.acquire()
            proxy.handle_tcp_client(c1, total_timeout=0.5)
        finally:
            c1.close()

        # _tcp_accept_loop semaphore saturation closes incoming connection
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        sport = srv.getsockname()[1]
        for _ in range(4):
            proxy._tcp_inflight_sem.acquire()
        from concurrent.futures import ThreadPoolExecutor
        pool = ThreadPoolExecutor(max_workers=1)
        proxy._stop_event.clear()
        acc_t = threading.Thread(target=proxy._tcp_accept_loop, args=(srv, pool), daemon=True)
        acc_t.start()
        try:
            with socket.create_connection(("127.0.0.1", sport), timeout=1.0) as cli_s:
                cli_s.settimeout(1.0)
                assert cli_s.recv(16) == b""
        finally:
            proxy.stop()
            srv.close()
            acc_t.join(timeout=1.5)
            pool.shutdown(wait=False)
            for _ in range(4):
                proxy._tcp_inflight_sem.release()


# ---------------------------------------------------------------------------
# 4B. Real D-Bus Proxy Lifecycle & Branch Coverage
# ---------------------------------------------------------------------------

class TestDBusProxyBranchesAndLive:
    """Unit branch coverage + real private dbus-daemon / xdg-dbus-proxy lifecycle."""

    def test_dbus_proxy_validation_and_error_branches(self, tmp_path: Path, monkeypatch) -> None:
        assert isinstance(check_dbus_proxy(), bool)
        with pytest.raises(DBusProxyError):
            validate_dbus_name(123)  # type: ignore[arg-type]
        with pytest.raises(DBusProxyError):
            validate_dbus_call_rule(123)  # type: ignore[arg-type]

        calls = get_effective_call_rules([
            "org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.*",
            "org.example.Svc=org.example.Svc.Ping",
        ])
        assert calls.count("org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.*") == 1
        assert "org.example.Svc=org.example.Svc.Ping" in calls

        args_nodef = build_dbus_proxy_args(
            "unix:path=/tmp/bus",
            tmp_path / "pbus",
            talk=["org.example.Talk"],
            include_defaults=False,
            proxy_bin="/usr/bin/xdg-dbus-proxy",
        )
        assert "--talk=org.freedesktop.Notifications" not in args_nodef
        assert "--talk=org.example.Talk" in args_nodef

        # get_upstream_dbus_address branches
        with patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=[]):
            with pytest.raises(DBusProxyError):
                get_upstream_dbus_address()
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/custom/bus")
        with patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=["/custom/bus"]):
            assert get_upstream_dbus_address() == ("unix:path=/custom/bus", "/custom/bus")
        monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
        with patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=["/fallback/bus"]):
            assert get_upstream_dbus_address() == ("unix:path=/fallback/bus", "/fallback/bus")

        # _create_proxy_dir normal + fallback
        rt = tmp_path / "rt"
        rt.mkdir(mode=0o700)
        with patch("bui.core.desktop.dbus_proxy.get_runtime_dir", return_value=rt):
            pdir = dbus_proxy._create_proxy_dir()
            assert pdir.is_dir() and stat.S_IMODE(pdir.stat().st_mode) == 0o700
            shutil.rmtree(pdir)
        with patch("bui.core.desktop.dbus_proxy.get_runtime_dir", side_effect=RuntimeDirError("missing")):
            pdir2 = dbus_proxy._create_proxy_dir()
            assert pdir2.is_dir()
            shutil.rmtree(pdir2)

    def test_session_popen_failure_timeout_detach_and_force_kill(self, tmp_path: Path) -> None:
        host_bus = tmp_path / "host-bus"
        host_bus.write_text("")

        # 1. Popen OSError closes both pipe FDs and cleans proxy_dir
        pdir_err = tmp_path / "p-err"
        pdir_err.mkdir()
        fds_before = _fd_count()
        with (
            patch("bui.core.desktop.dbus_proxy.find_dbus_proxy", return_value="/bin/true"),
            patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=[str(host_bus)]),
            patch("bui.core.desktop.dbus_proxy._create_proxy_dir", return_value=pdir_err),
            patch("bui.core.desktop.dbus_proxy.subprocess.Popen", side_effect=OSError("exec failed")),
        ):
            with pytest.raises(OSError, match="exec failed"):
                DBusProxySession.start()
        assert not pdir_err.exists()
        assert _fd_count() == fds_before

        # 2. Startup timeout terminates unresponsive proxy, cleans dir, closes FDs
        hang_proxy = tmp_path / "hang-proxy"
        hang_proxy.write_text(f"#!{sys.executable}\nimport signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\ntime.sleep(10)\n")
        hang_proxy.chmod(0o755)
        pdir_to = tmp_path / "p-to"
        pdir_to.mkdir()
        fds_before_to = _fd_count()
        with (
            patch("bui.core.desktop.dbus_proxy.find_dbus_proxy", return_value=str(hang_proxy)),
            patch("bui.core.desktop.dbus_proxy.detect_dbus_session", return_value=[str(host_bus)]),
            patch("bui.core.desktop.dbus_proxy._create_proxy_dir", return_value=pdir_to),
        ):
            with pytest.raises(DBusProxyError, match="Timed out"):
                DBusProxySession.start(startup_timeout=0.15)
        assert not pdir_to.exists()
        assert _fd_count() <= fds_before_to + 1  # allow stderr pipe GC variance only

        # 3. detach_handover idempotent & stop() is no-op; stop() force-kills stubborn proxy
        fake_proc = MagicMock()
        fake_proc.poll.return_value = None
        fake_proc.wait.side_effect = [subprocess.TimeoutExpired(["p"], 1.5), subprocess.TimeoutExpired(["p"], 1.0), 0]
        pdir_stub = tmp_path / "p-stub"
        pdir_stub.mkdir()
        r_fd, w_fd = os.pipe()
        os.close(r_fd)
        sess = DBusProxySession(
            proxy_dir=pdir_stub,
            socket_path=pdir_stub / "bus",
            sandbox_socket_path="/run/user/1000/bus",
            process=fake_proc,
            hold_fd=w_fd,
        )
        sess.stop()
        fake_proc.terminate.assert_called_once()
        fake_proc.kill.assert_called_once()
        assert not pdir_stub.exists()

        # Handover prevents stop() from killing or removing dir
        pdir_ho = tmp_path / "p-ho"
        pdir_ho.mkdir()
        r2, w2 = os.pipe()
        os.close(r2)
        sess2 = DBusProxySession(
            proxy_dir=pdir_ho,
            socket_path=pdir_ho / "bus",
            sandbox_socket_path="/run/user/1000/bus",
            process=MagicMock(),
            hold_fd=w2,
        )
        handed = sess2.detach_handover()
        assert handed == w2
        assert os.get_inheritable(handed) is True
        assert sess2.detach_handover() is None
        sess2.stop()
        assert pdir_ho.exists()
        os.close(handed)

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1",
        reason="Set BUI_TEST_NETWORK=1 to exercise real dbus-daemon and xdg-dbus-proxy",
    )
    def test_real_dbus_daemon_and_xdg_dbus_proxy_lifecycle(self, tmp_path: Path, monkeypatch) -> None:
        dbus_daemon = shutil.which("dbus-daemon")
        xdg_proxy = shutil.which("xdg-dbus-proxy")
        assert dbus_daemon, "dbus-daemon is required when BUI_TEST_NETWORK=1"
        assert xdg_proxy, "xdg-dbus-proxy is required when BUI_TEST_NETWORK=1"

        bus_sock = tmp_path / "host.bus"
        bus_cfg = tmp_path / "session.conf"
        bus_cfg.write_text(
            "<busconfig>\n"
            "  <type>session</type>\n"
            f"  <listen>unix:path={bus_sock}</listen>\n"
            "  <auth>EXTERNAL</auth>\n"
            '  <policy context="default">\n'
            '    <allow send_destination="*" eavesdrop="true"/>\n'
            '    <allow eavesdrop="true"/>\n'
            '    <allow own="*"/>\n'
            "  </policy>\n"
            "</busconfig>\n",
            encoding="utf-8",
        )
        daemon = subprocess.Popen(
            [dbus_daemon, f"--config-file={bus_cfg}", "--nofork", "--nopidfile"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        service: LocalDBusService | None = None
        try:
            assert _wait_for(bus_sock.exists, timeout=3.0)
            service = LocalDBusService(bus_sock, bus_name="org.example.BuiTest")

            # Point dbus_proxy strictly at our private session bus
            monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={bus_sock}")
            monkeypatch.setattr("bui.core.desktop.dbus_proxy.detect_dbus_session", lambda: [str(bus_sock)])
            rt = tmp_path / "rt"
            rt.mkdir(mode=0o700)
            monkeypatch.setattr("bui.core.desktop.dbus_proxy.get_runtime_dir", lambda: rt)

            # 1. Permitted method succeeds; restricted method NEVER reaches service
            sess = DBusProxySession.start(
                call=["org.example.BuiTest=org.example.BuiTest.Allowed.Ping"],
            )
            try:
                assert sess.socket_path.exists()
                conn = DBusConnection(sess.socket_path, timeout=3.0)
                try:
                    res = conn.call_method(
                        "org.example.BuiTest",
                        "/org/example/BuiTest",
                        "org.example.BuiTest.Allowed",
                        "Ping",
                    )
                    assert res == "pong"
                    with pytest.raises(DBusRemoteError):
                        conn.call_method(
                            "org.example.BuiTest",
                            "/org/example/BuiTest",
                            "org.example.BuiTest.Restricted",
                            "Secret",
                        )
                    with pytest.raises(DBusRemoteError):
                        conn.call_method(
                            "org.freedesktop.systemd1",
                            "/org/freedesktop/systemd1",
                            "org.freedesktop.systemd1.Manager",
                            "ListUnits",
                        )
                finally:
                    conn.close()

                calls = service.received_calls
                assert ("org.example.BuiTest.Allowed", "Ping", "/org/example/BuiTest") in calls
                assert not any(iface.endswith(".Restricted") for iface, _m, _p in calls)
            finally:
                # 2. Foreground stop exits cleanly and removes socket & dir
                proxy_dir = sess.proxy_dir
                sock_path = sess.socket_path
                sess.stop()
                assert sess.process.poll() == 0
                assert not sock_path.exists()
                assert not proxy_dir.exists()

            # 3. Readiness failure (nonexistent AND dead/stale upstream sockets)
            missing_bus = tmp_path / "does-not-exist.bus"
            monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={missing_bus}")
            monkeypatch.setattr("bui.core.desktop.dbus_proxy.detect_dbus_session", lambda: [str(missing_bus)])
            fds_before = _fd_count()
            unexpected_sess = None
            try:
                with pytest.raises(DBusProxyError):
                    unexpected_sess = DBusProxySession.start(startup_timeout=1.5)
            finally:
                if unexpected_sess is not None:
                    unexpected_sess.stop()
            assert list((rt / "bui").glob("dbus-*")) == []
            assert _fd_count() == fds_before

            dead_bus = tmp_path / "dead.bus"
            dead_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            dead_srv.bind(str(dead_bus))
            dead_srv.close()
            monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={dead_bus}")
            monkeypatch.setattr("bui.core.desktop.dbus_proxy.detect_dbus_session", lambda: [str(dead_bus)])
            unexpected_sess2 = None
            try:
                with pytest.raises(DBusProxyError, match="not accepting"):
                    unexpected_sess2 = DBusProxySession.start(startup_timeout=1.5)
            finally:
                if unexpected_sess2 is not None:
                    unexpected_sess2.stop()
            assert list((rt / "bui").glob("dbus-*")) == []
            assert _fd_count() == fds_before

            # 4. Detached handover via detach_holder keeps proxy alive until sandbox exits
            monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={bus_sock}")
            monkeypatch.setattr("bui.core.desktop.dbus_proxy.detect_dbus_session", lambda: [str(bus_sock)])
            sess_det = DBusProxySession.start(
                call=["org.example.BuiTest=org.example.BuiTest.Allowed.Ping"],
            )
            child = subprocess.Popen(["/bin/sleep", "30"])
            holder = None
            try:
                hold_fd = sess_det.detach_handover()
                assert hold_fd is not None
                sess_det.stop()  # must be a no-op after handover
                assert sess_det.process.poll() is None

                holder = spawn_detach_holder(
                    child.pid,
                    hold_fds=(hold_fd,),
                    cleanup_paths=(str(sess_det.proxy_dir),),
                )
                os.close(hold_fd)
                assert holder is not None

                # Proxy stays alive and serves calls while child lives
                conn2 = DBusConnection(sess_det.socket_path, timeout=3.0)
                try:
                    assert conn2.call_method(
                        "org.example.BuiTest",
                        "/org/example/BuiTest",
                        "org.example.BuiTest.Allowed",
                        "Ping",
                    ) == "pong"
                finally:
                    conn2.close()

                # Exiting child triggers detach_holder -> closes hold FD -> proxy exits -> dir removed
                child.terminate()
                child.wait(timeout=2.0)
                assert holder.wait(timeout=3.0) == 0
                assert _wait_for(lambda: sess_det.process.poll() is not None, timeout=3.0)
                assert not sess_det.socket_path.exists()
                assert not sess_det.proxy_dir.exists()
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=2.0)
                if holder is not None and holder.poll() is None:
                    holder.kill()
                    holder.wait(timeout=2.0)
                if sess_det.process.poll() is None:
                    sess_det.process.kill()
                    sess_det.process.wait(timeout=2.0)
        finally:
            if service is not None:
                service.stop()
            if daemon.poll() is None:
                daemon.terminate()
                try:
                    daemon.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=2.0)
            if daemon.stderr:
                daemon.stderr.close()


# ---------------------------------------------------------------------------
# 4C. Port Forwarder & Control Server Lifecycle & Branch Coverage
# ---------------------------------------------------------------------------

class TestPortForwarderAndControlServerLifecycle:
    """In-process async lifecycle + isolated daemon crash/restart + branch coverage."""

    def test_inprocess_forwarder_expose_remap_cut_resume_and_unexpose(self, tmp_path: Path) -> None:
        rdir = tmp_path / "running"
        rdir.mkdir()
        net_sock = rdir / "inst.net.sock"
        fwd_sock = rdir / "inst.fwd.sock"
        echo1 = _PrefixEchoServer(b"e1:")
        echo2 = _PrefixEchoServer(b"e2:")
        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            initial_state={"expose_ports": [9090]},
            dry_run=True,
        )
        stopper = subprocess.Popen(["/bin/sleep", "30"])
        ctl_thread = threading.Thread(
            target=serve_control_socket,
            args=(net_sock, ctrl),
            kwargs={"watch_pid": stopper.pid},
            daemon=True,
        )
        ctl_thread.start()
        try:
            def _ctl_ready() -> bool:
                try:
                    return bool(NetControlClient(net_sock, timeout=0.5).status().get("ok"))
                except Exception:
                    return False

            assert _wait_for(_ctl_ready, timeout=2.0)
            net_client = NetControlClient(net_sock)

            async def _await_for(pred, timeout: float = 2.0, interval: float = 0.02) -> bool:
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    if pred():
                        return True
                    await asyncio.sleep(interval)
                return bool(pred())

            async def _exercise() -> None:
                async def _await_for(pred, timeout: float = 2.0) -> bool:
                    deadline = time.monotonic() + timeout
                    while time.monotonic() < deadline:
                        if pred():
                            return True
                        await asyncio.sleep(0.02)
                    return bool(pred())

                srv = HostPortForwarderServer(
                    control_socket=fwd_sock,
                    net_socket=net_sock,
                    watch_pid=stopper.pid,
                    exit_when_empty=True,
                    max_connections=2,
                )
                task = asyncio.create_task(srv.serve())
                try:
                    for _ in range(100):
                        if fwd_sock.exists():
                            break
                        await asyncio.sleep(0.02)
                    assert fwd_sock.exists()

                    def _req(payload: dict) -> dict:
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                            s.settimeout(2.0)
                            s.connect(str(fwd_sock))
                            s.sendall((json.dumps(payload) + "\n").encode())
                            return json.loads(s.recv(65536).split(b"\n", 1)[0].decode())

                    async def req(payload: dict) -> dict:
                        return await asyncio.get_running_loop().run_in_executor(None, _req, payload)

                    # Validation & error branches
                    assert (await req({"cmd": "bogus"}))["ok"] is False
                    assert (await req({"cmd": "expose", "sandbox_port": True}))["ok"] is False
                    assert (await req({"cmd": "expose", "sandbox_port": "abc"}))["ok"] is False
                    assert (await req({"cmd": "expose", "sandbox_port": 70000}))["ok"] is False
                    assert (await req({"cmd": "expose", "sandbox_port": 80, "host_addr": "bad"}))["ok"] is False
                    assert (await req({"cmd": "expose", "sandbox_port": 80, "sandbox_addr": "bad"}))["ok"] is False
                    assert (await req({"cmd": "unexpose", "sandbox_port": 12345}))["ok"] is False

                    # Invalid JSON over raw socket
                    def _send_raw_bad() -> dict:
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                            s.settimeout(2.0)
                            s.connect(str(fwd_sock))
                            s.sendall(b"{not-json\n")
                            return json.loads(s.recv(4096).split(b"\n", 1)[0].decode())

                    assert (await asyncio.get_running_loop().run_in_executor(None, _send_raw_bad))["ok"] is False

                    # Expose IPv4 + duplicate idempotent + conflict + EADDRINUSE
                    hport1 = _free_port()
                    r1 = await req({"cmd": "expose", "sandbox_port": echo1.port, "host_port": hport1})
                    assert r1["ok"] is True
                    assert (await req({"cmd": "expose", "sandbox_port": echo1.port, "host_port": hport1}))["ok"] is True
                    assert (await req({"cmd": "expose", "sandbox_port": echo2.port, "host_port": hport1}))["ok"] is False

                    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    blocker.bind(("127.0.0.1", 0))
                    blocker.listen(1)
                    bport = blocker.getsockname()[1]
                    try:
                        assert (await req({"cmd": "expose", "sandbox_port": echo1.port, "host_port": bport}))["ok"] is False
                    finally:
                        blocker.close()

                    # Expose IPv6 [::1]
                    hv6 = _free_port("::1")
                    rv6 = await req({"cmd": "expose", "sandbox_port": echo1.port, "host_port": hv6, "host_addr": "::1"})
                    assert rv6["ok"] is True
                    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as cv6:
                        cv6.settimeout(2.0)
                        cv6.connect(("::1", hv6))
                        cv6.sendall(b"v6")
                        assert await asyncio.get_running_loop().run_in_executor(None, cv6.recv, 64) == b"e1:v6"

                    # Persistent existing + new connection; max_connections=2 drops 3rd
                    r_a, w_a = await asyncio.open_connection("127.0.0.1", hport1)
                    w_a.write(b"one")
                    await w_a.drain()
                    assert await asyncio.wait_for(r_a.readexactly(6), timeout=2.0) == b"e1:one"

                    r_b, w_b = await asyncio.open_connection("127.0.0.1", hport1)
                    w_b.write(b"two")
                    await w_b.drain()
                    assert await asyncio.wait_for(r_b.readexactly(6), timeout=2.0) == b"e1:two"

                    r_c, w_c = await asyncio.open_connection("127.0.0.1", hport1)
                    assert await asyncio.wait_for(r_c.read(16), timeout=2.0) == b""
                    w_c.close()

                    # Remap hport1 from echo1 -> echo2 while existing conn open
                    w_b.close()
                    unex = await req({"cmd": "unexpose", "host_port": hport1, "host_addr": "127.0.0.1"})
                    assert unex["ok"] is True
                    assert await asyncio.wait_for(r_a.read(16), timeout=2.0) == b""
                    w_a.close()

                    remap = await req({"cmd": "expose", "sandbox_port": echo2.port, "host_port": hport1})
                    assert remap["ok"] is True
                    r_new, w_new = await asyncio.open_connection("127.0.0.1", hport1)
                    try:
                        w_new.write(b"hi")
                        await w_new.drain()
                        assert await asyncio.wait_for(r_new.readexactly(5), timeout=2.0) == b"e2:hi"

                        # Network cut via control_server suspends forwarder & severs active connection.
                        # Keep w_new open across BOTH Cut AND Restore so listener recovery is proven
                        # not to wait for the pre-cut client to close its socket (#229/#231).
                        await asyncio.get_running_loop().run_in_executor(None, net_client.cut_network)
                        assert await _await_for(lambda: srv._net_cut is True, timeout=2.0)
                        assert await asyncio.wait_for(r_new.read(16), timeout=2.0) == b""
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                            probe.settimeout(0.3)
                            assert probe.connect_ex(("127.0.0.1", hport1)) != 0
                        assert (await req({"cmd": "expose", "sandbox_port": echo1.port, "host_port": _free_port()}))["ok"] is False

                        # Network restore rebinds listener even while pre-cut w_new remains open.
                        # Wait until _sync_suspension() finishes rebinding the target listener (#231).
                        await asyncio.get_running_loop().run_in_executor(None, net_client.restore_network)
                        restored = await _await_for(
                            lambda: (
                                srv._net_cut is False
                                and not srv.is_suspended
                                and any(
                                    e.host_port == hport1 and e.server is not None and not e.rebind_error
                                    for e in srv._forwards.values()
                                )
                            ),
                            timeout=2.0,
                        )
                        assert restored, (
                            f"Forwarder listener on {hport1} did not finish rebinding after Restore: "
                            f"net_cut={srv._net_cut}, suspended={srv.is_suspended}, "
                            f"incomplete={srv._has_incomplete_transitions()}, forwards={srv.list_forwards()}"
                        )
                        r_res, w_res = await asyncio.open_connection("127.0.0.1", hport1)
                        w_res.write(b"ok")
                        await w_res.drain()
                        assert await asyncio.wait_for(r_res.readexactly(5), timeout=2.0) == b"e2:ok"
                        w_res.close()
                    finally:
                        w_new.close()

                    # Manual pause + port steal triggers rebind_error cleanly; release + resume recovers
                    assert (await req({"cmd": "pause"}))["suspended"] is True
                    thief = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    thief.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    thief.bind(("127.0.0.1", hport1))
                    thief.listen(1)
                    try:
                        await req({"cmd": "resume"})
                        st = await req({"cmd": "status"})
                        e_match = [f for f in st["forwards"] if f["host_port"] == hport1][0]
                        assert "rebind_error" in e_match
                    finally:
                        thief.close()
                    await req({"cmd": "pause"})
                    await req({"cmd": "resume"})
                    st2 = await req({"cmd": "status"})
                    e_match2 = [f for f in st2["forwards"] if f["host_port"] == hport1][0]
                    assert "rebind_error" not in e_match2

                    # Unexpose remaining forwards -> exit_when_empty stops server & unlinks socket
                    assert (await req({"cmd": "unexpose", "sandbox_port": echo2.port}))["ok"] is True
                    assert (await req({"cmd": "unexpose", "sandbox_port": echo1.port}))["ok"] is True
                    await asyncio.wait_for(task, timeout=2.0)
                    assert not fwd_sock.exists()
                finally:
                    srv._stop_event.set()
                    if not task.done():
                        await asyncio.wait_for(task, timeout=2.0)

            asyncio.run(_exercise())
        finally:
            stopper.terminate()
            stopper.wait(timeout=2.0)
            ctl_thread.join(timeout=2.0)
            echo1.stop()
            echo2.stop()

    def test_two_port_cut_restore_pause_rebind_and_bounded_drain(self, tmp_path: Path) -> None:
        """Regression (#231): two open clients across Cut, pause/resume-while-cut, Restore, unexpose, and drain timeout."""
        rdir = tmp_path / "running"
        rdir.mkdir()
        net_sock = rdir / "inst231.net.sock"
        fwd_sock = rdir / "inst231.fwd.sock"
        echo1 = _PrefixEchoServer(b"p1:")
        echo2 = _PrefixEchoServer(b"p2:")
        ctrl = LiveNetController(initial_state={}, dry_run=True)
        stopper = subprocess.Popen(["/bin/sleep", "30"])
        ctl_thread = threading.Thread(
            target=serve_control_socket,
            args=(net_sock, ctrl),
            kwargs={"watch_pid": stopper.pid},
            daemon=True,
        )
        ctl_thread.start()
        try:
            assert _wait_for(lambda: net_sock.exists(), timeout=2.0)
            net_client = NetControlClient(net_sock, timeout=2.0)

            async def _exercise() -> None:
                async def _await_for(pred, timeout: float = 2.0) -> bool:
                    deadline = time.monotonic() + timeout
                    while time.monotonic() < deadline:
                        if pred():
                            return True
                        await asyncio.sleep(0.02)
                    return bool(pred())

                srv = HostPortForwarderServer(
                    control_socket=fwd_sock,
                    net_socket=net_sock,
                    watch_pid=stopper.pid,
                    exit_when_empty=False,
                    shutdown_timeout=0.05,
                )
                task = asyncio.create_task(srv.serve())

                async def req(payload: dict) -> dict:
                    r, w = await asyncio.open_unix_connection(str(fwd_sock))
                    try:
                        w.write((json.dumps(payload) + "\n").encode("utf-8"))
                        await w.drain()
                        line = await asyncio.wait_for(r.readline(), timeout=2.0)
                        return json.loads(line.decode("utf-8"))
                    finally:
                        w.close()

                w1 = None
                w2 = None
                try:
                    assert await _await_for(lambda: fwd_sock.exists(), timeout=2.0)
                    hport1 = _free_port()
                    hport2 = _free_port()
                    assert (await req({"cmd": "expose", "sandbox_port": echo1.port, "host_port": hport1}))["ok"] is True
                    assert (await req({"cmd": "expose", "sandbox_port": echo2.port, "host_port": hport2}))["ok"] is True

                    r1, w1 = await asyncio.open_connection("127.0.0.1", hport1)
                    r2, w2 = await asyncio.open_connection("127.0.0.1", hport2)
                    w1.write(b"a")
                    w2.write(b"b")
                    await asyncio.gather(w1.drain(), w2.drain())
                    assert await asyncio.wait_for(r1.readexactly(4), timeout=2.0) == b"p1:a"
                    assert await asyncio.wait_for(r2.readexactly(4), timeout=2.0) == b"p2:b"

                    # Cut suspends both listeners & closes both active relays while w1/w2 remain unclosed.
                    await asyncio.get_running_loop().run_in_executor(None, net_client.cut_network)
                    assert await _await_for(lambda: srv._net_cut is True, timeout=2.0)
                    assert await asyncio.wait_for(r1.read(16), timeout=2.0) == b""
                    assert await asyncio.wait_for(r2.read(16), timeout=2.0) == b""
                    st_cut = await req({"cmd": "status"})
                    assert st_cut["suspended"] is True and st_cut["incomplete"] is False
                    for hp in (hport1, hport2):
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                            probe.settimeout(0.3)
                            assert probe.connect_ex(("127.0.0.1", hp)) != 0

                    # Pause + resume while still cut MUST keep both listeners suspended.
                    p_resp = await req({"cmd": "pause"})
                    assert p_resp["suspended"] is True and p_resp["incomplete"] is False
                    r_resp = await req({"cmd": "resume"})
                    assert r_resp["suspended"] is True and r_resp["incomplete"] is False

                    # Restore rebinds BOTH ports without closing w1 or w2.
                    await asyncio.get_running_loop().run_in_executor(None, net_client.restore_network)
                    assert await _await_for(lambda: srv._net_cut is False, timeout=2.0)
                    st_res = await req({"cmd": "status"})
                    assert st_res["suspended"] is False and st_res["incomplete"] is False
                    for hp, msg, expected in ((hport1, b"x", b"p1:x"), (hport2, b"y", b"p2:y")):
                        rn, wn = await asyncio.open_connection("127.0.0.1", hp)
                        wn.write(msg)
                        await wn.drain()
                        assert await asyncio.wait_for(rn.readexactly(4), timeout=2.0) == expected
                        wn.close()

                    # Explicit unexpose on hport1 while client is open closes it; hport2 keeps working.
                    ru, wu = await asyncio.open_connection("127.0.0.1", hport1)
                    wu.write(b"z")
                    await wu.drain()
                    assert await asyncio.wait_for(ru.readexactly(4), timeout=2.0) == b"p1:z"
                    assert (await req({"cmd": "unexpose", "host_port": hport1}))["ok"] is True
                    assert await asyncio.wait_for(ru.read(16), timeout=2.0) == b""
                    wu.close()

                    # Rebind failure surfaces rebind_error & incomplete=True; releasing recovers cleanly.
                    assert (await req({"cmd": "pause"}))["suspended"] is True
                    thief = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    thief.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    thief.bind(("127.0.0.1", hport2))
                    thief.listen(1)
                    try:
                        res_fail = await req({"cmd": "resume"})
                        assert res_fail["incomplete"] is True
                        assert any("rebind_error" in f for f in res_fail["forwards"])
                    finally:
                        thief.close()
                    await req({"cmd": "pause"})
                    res_ok = await req({"cmd": "resume"})
                    assert res_ok["incomplete"] is False

                    # Bounded drain timeout reports drain_error & incomplete=True without hanging control.
                    entry2 = next(iter(srv._forwards.values()))
                    stuck_release = asyncio.Event()

                    async def _stuck_task() -> None:
                        while not stuck_release.is_set():
                            try:
                                await asyncio.sleep(1.0)
                            except asyncio.CancelledError:
                                await stuck_release.wait()

                    stuck = asyncio.create_task(_stuck_task())
                    entry2.active_tasks.add(stuck)
                    try:
                        t0 = time.monotonic()
                        p_to = await req({"cmd": "pause"})
                        assert time.monotonic() - t0 < 1.0
                        assert p_to["incomplete"] is True
                        assert any("drain_error" in f for f in p_to["forwards"])
                        # Status remains responsive immediately even with a timed-out drain.
                        assert (await req({"cmd": "status"}))["incomplete"] is True
                    finally:
                        stuck_release.set()
                        entry2.active_tasks.discard(stuck)
                        await asyncio.gather(stuck, return_exceptions=True)

                    await req({"cmd": "shutdown"})
                    await asyncio.wait_for(task, timeout=2.0)
                finally:
                    for w in (w1, w2):
                        if w is not None:
                            w.close()
                    srv._stop_event.set()
                    if not task.done():
                        await asyncio.wait_for(task, timeout=2.0)

            asyncio.run(_exercise())
        finally:
            stopper.terminate()
            stopper.wait(timeout=2.0)
            ctl_thread.join(timeout=2.0)
            echo1.stop()
            echo2.stop()

    def test_daemon_crash_restart_failed_launches_and_static_port_not_found(self, tmp_path: Path) -> None:
        rdir = tmp_path / "running"
        rdir.mkdir()
        net_sock = rdir / "inst2.net.sock"
        echo = _PrefixEchoServer(b"d:")
        ctrl = LiveNetController(initial_state={"expose_ports": [9090]}, dry_run=True)
        stopper = subprocess.Popen(["/bin/sleep", "30"])
        ctl_thread = threading.Thread(
            target=serve_control_socket,
            args=(net_sock, ctrl),
            kwargs={"watch_pid": stopper.pid},
            daemon=True,
        )
        ctl_thread.start()
        inst = RunningInstance(
            instance_id="inst2",
            compartment="web",
            command=["python3"],
            root_pid=stopper.pid,
            network_mode="filter",
            net_control_socket=str(net_sock),
        )
        register_running_instance(inst, running_dir=rdir)
        try:
            def _ctl_ready() -> bool:
                try:
                    return bool(NetControlClient(net_sock, timeout=0.5).status().get("ok"))
                except Exception:
                    return False

            assert _wait_for(_ctl_ready, timeout=2.0)
            assert NetControlClient(net_sock).status()["ports"]["static_expose_ports"] == [9090]
            with pytest.raises(PortForwardNotFoundError):
                unexpose_instance_port(inst, sandbox_port=9090, running_dir=rdir)
            assert list_instance_forwards(inst, running_dir=rdir) == []

            # Spawn real python3 -I forwarder daemon, expose, suspend, resume
            hport = _free_port()
            fwd = expose_instance_port(inst, echo.port, host_port=hport, running_dir=rdir)
            assert fwd["host_port"] == hport
            suspend_instance_forwarder(inst.instance_id, paused=True, running_dir=rdir)
            suspend_instance_forwarder(inst.instance_id, paused=False, running_dir=rdir)

            # Simulate daemon crash leaving stale socket file -> ensure_port_forwarder recovers
            fwd_sock = get_port_forward_socket_path(inst.instance_id, running_dir=rdir)
            stale_bytes = fwd_sock
            assert stale_bytes.exists()
            stop_instance_forwarder(inst.instance_id, running_dir=rdir)
            assert _wait_for(lambda: not fwd_sock.exists(), timeout=2.0)
            stale_bytes.write_text("")  # stale regular file mimicking dead socket
            client = ensure_port_forwarder(inst, running_dir=rdir)
            assert client.list_forwards() == []
            hport2 = _free_port()
            while hport2 == hport:
                hport2 = _free_port()
            client.expose(echo.port, host_port=hport2)
            with socket.create_connection(("127.0.0.1", hport2), timeout=2.0) as c:
                c.sendall(b"ok")
                assert c.recv(64) == b"d:ok"
            stop_instance_forwarder(inst.instance_id, running_dir=rdir)

            # Failed launch branches
            no_sock_inst = RunningInstance(
                instance_id="nosock", compartment="x", command=["true"], root_pid=stopper.pid, net_control_socket=None
            )
            with pytest.raises(PortForwardError, match="does not have a live network control socket"):
                ensure_port_forwarder(no_sock_inst, running_dir=rdir)
            missing_sock_inst = RunningInstance(
                instance_id="miss", compartment="x", command=["true"], root_pid=stopper.pid, net_control_socket=str(tmp_path / "nope.sock")
            )
            with pytest.raises(PortForwardError, match="not found"):
                ensure_port_forwarder(missing_sock_inst, running_dir=rdir)

            dead_proc = MagicMock()
            dead_proc.poll.return_value = 1
            dead_proc.returncode = 1
            with patch("bui.core.net.port_forwarder.subprocess.Popen", return_value=dead_proc):
                with pytest.raises(PortForwardError, match="prematurely"):
                    ensure_port_forwarder(inst, running_dir=rdir)

            hang_proc = MagicMock()
            hang_proc.poll.return_value = None
            with patch("bui.core.net.port_forwarder.subprocess.Popen", return_value=hang_proc):
                with pytest.raises(PortForwardError, match="Timed out"):
                    ensure_port_forwarder(inst, running_dir=rdir, startup_timeout=0.1)

            # Helper predicates
            assert fwd_read_pid_starttime(0) is None
            assert fwd_read_pid_starttime(99999999) is None
            assert _pid_alive(0) is True
            assert _pid_alive(99999999) is False
            assert _query_net_cut_active(tmp_path / "missing.sock") is None
            assert PortForwardClient(tmp_path / "missing.sock").socket_path.name == "missing.sock"
            with pytest.raises(PortForwardError):
                PortForwardClient(tmp_path / "missing.sock").list_forwards()
        finally:
            stop_instance_forwarder(inst.instance_id, running_dir=rdir)
            stopper.terminate()
            stopper.wait(timeout=2.0)
            ctl_thread.join(timeout=2.0)
            echo.stop()

    @pytest.mark.parametrize(
        "mode",
        ["missing", "empty", "bad_json", "not_dict", "ok_false", "zero_fds", "two_fds"],
    )
    def test_recv_scm_rights_socket_closes_all_fds_on_every_error(self, tmp_path: Path, mode: str) -> None:
        if mode == "missing":
            fds_before = _fd_count()
            with pytest.raises(OSError):
                recv_scm_rights_socket(tmp_path / "nope.sock", {"cmd": "port.dial"})
            assert _fd_count() == fds_before
            return

        fds_before = _fd_count()
        sock_path = tmp_path / f"scm-{mode}.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(1)

        def _respond() -> None:
            conn, _ = srv.accept()
            with conn:
                conn.recv(4096)
                if mode == "empty":
                    return
                if mode == "bad_json":
                    conn.sendall(b"{bad\n")
                elif mode == "not_dict":
                    conn.sendall(b"[]\n")
                elif mode == "ok_false":
                    conn.sendall(b'{"ok": false, "error": "denied"}\n')
                elif mode == "zero_fds":
                    conn.sendall(b'{"ok": true}\n')
                elif mode == "two_fds":
                    a, b = socket.socketpair()
                    try:
                        conn.sendmsg(
                            [b'{"ok": true}\n'],
                            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [a.fileno(), b.fileno()]))],
                        )
                    finally:
                        a.close()
                        b.close()

        t = threading.Thread(target=_respond, daemon=True)
        t.start()
        try:
            with pytest.raises(OSError):
                recv_scm_rights_socket(sock_path, {"cmd": "port.dial"}, timeout=1.0)
        finally:
            t.join(timeout=2.0)
            srv.close()
        assert _fd_count() == fds_before

    def test_control_server_policy_rollback_dial_and_main_branches(self, tmp_path: Path) -> None:
        assert _parse_pid_token("123:456") == (123, 456)
        assert _parse_pid_token("123") == (123, None)
        for bad in ("0", "abc", "1:x", "0:5"):
            with pytest.raises(ValueError):
                _parse_pid_token(bad)
        assert _read_pid_starttime(0) is None
        assert _read_pid_starttime(99999999) is None
        assert _is_local_netns_address("127.0.0.1") is True
        assert _is_local_netns_address("198.51.100.1") is False

        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=tmp_path / "rules.json",
            dns_pid_file=tmp_path / "dns.pid",
            dry_run=True,
        )
        assert ctrl._ipt_restore_cmd(False) is None or isinstance(ctrl._ipt_restore_cmd(False), list)

        # dial_local_port error branches
        with pytest.raises(ValueError, match="protocol"):
            ctrl.dial_local_port({"proto": "udp", "port": 80})
        with pytest.raises(ValueError, match="Invalid port"):
            ctrl.dial_local_port({"port": True})
        with pytest.raises(ValueError, match="range"):
            ctrl.dial_local_port({"port": 70000})
        with pytest.raises(ValueError, match="non-local"):
            ctrl.dial_local_port({"addr": "198.51.100.1", "port": 80})
        with pytest.raises(OSError):
            ctrl.dial_local_port({"addr": "::", "port": _free_port()})

        # Non-atomic _apply_family_rules fallback when iptables-restore missing
        with patch.object(ctrl, "_ipt_restore_cmd", return_value=None):
            ctrl._apply_family_rules(False, keep_cut=False)
            assert any("-P" in c and "DROP" in c for c in ctrl.applied_commands)
            assert any("-P" in c and "ACCEPT" in c for c in ctrl.applied_commands)

        # _signal_dns_proxy error branches (non-dry-run)
        live_ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=tmp_path / "live_rules.json",
            dns_pid_file=tmp_path / "live_dns.pid",
            dry_run=False,
            dns_ack_timeout=0.05,
        )
        with pytest.raises(RuntimeError, match="missing"):
            live_ctrl._signal_dns_proxy(signal.SIGHUP)
        live_ctrl.dns_pid_file.write_text("bad-token")
        with pytest.raises(RuntimeError, match="Invalid"):
            live_ctrl._signal_dns_proxy(signal.SIGHUP)
        live_ctrl.dns_pid_file.write_text(f"{os.getpid()}")
        with pytest.raises(RuntimeError, match="starttime"):
            live_ctrl._signal_dns_proxy(signal.SIGHUP)
        live_ctrl.dns_pid_file.write_text(f"{os.getpid()}:999999999")
        with pytest.raises(RuntimeError, match="mismatch"):
            live_ctrl._signal_dns_proxy(signal.SIGHUP)

        # _apply_firewall rollback -> unresolved policy blocks edits until policy.reconcile
        with (
            patch.object(live_ctrl, "_engage_killswitch_guard", return_value=True),
            patch.object(live_ctrl, "_apply_family_rules", side_effect=[RuntimeError("ipt fail"), RuntimeError("rb fail"), RuntimeError("rb fail")]),
            patch.object(live_ctrl, "_rollback_dns_rules_verified", return_value=False),
        ):
            r = live_ctrl.handle_request({"cmd": "firewall.reload", "ip_mode": "blacklist", "ip_cidrs": ["10.0.0.0/8"]})
            assert r["ok"] is False
            assert live_ctrl._policy_unresolved is True
        blocked = live_ctrl.handle_request({"cmd": "dns.block", "host": "a.com"})
        assert blocked["ok"] is False and "unresolved" in blocked["error"]
        with (
            patch.object(live_ctrl, "_apply_family_rules"),
            patch.object(live_ctrl, "_write_dns_rules_and_reload"),
            patch.object(live_ctrl, "_release_killswitch_guard", return_value=True),
        ):
            rec = live_ctrl.handle_request({"cmd": "policy.reconcile"})
            assert rec["ok"] is True and rec["policy_unresolved"] is False

        # control_server.main() with --init-state (dns_servers fallback) + --cleanup-dir
        cleanup_dir = tmp_path / "cleanup-me"
        cleanup_dir.mkdir()
        init_state = tmp_path / "init.json"
        init_state.write_text(json.dumps({"dns_servers": [["169.254.53.53", 53]]}))
        csock = tmp_path / "main.net.sock"
        child = subprocess.Popen(["/bin/sleep", "0.2"])
        reaper = threading.Thread(target=child.wait, daemon=True)
        reaper.start()
        try:
            control_server_main([
                "--socket", str(csock),
                "--watch-pid", str(child.pid),
                "--init-state", str(init_state),
                "--cleanup-dir", str(cleanup_dir),
                "--dry-run",
            ])
        finally:
            reaper.join(timeout=2.0)
        assert not csock.exists()
        assert not cleanup_dir.exists()


# ---------------------------------------------------------------------------
# 4D. Process Runner & Detach Holder Lifecycle & Branch Coverage
# ---------------------------------------------------------------------------

class TestProcessRunnerAndDetachHolder:
    """Lifecycle, FD hygiene, log rotation, verified PID signals, and python3 -I holder tests."""

    def test_prepare_fds_redaction_and_log_helpers(self, tmp_path: Path) -> None:
        seccomp = tmp_path / "seccomp.bpf"
        seccomp.write_bytes(b"BPF")
        cmd_sc, fd_sc = prepare_seccomp_fd(["bwrap", "--", "/bin/true"], {"/seccomp.bpf": str(seccomp)})
        try:
            assert fd_sc is not None and os.get_inheritable(fd_sc) is True
            assert cmd_sc[:3] == ["bwrap", "--seccomp", str(fd_sc)]
        finally:
            if fd_sc is not None:
                os.close(fd_sc)
        assert prepare_seccomp_fd(["bwrap"], None) == (["bwrap"], None)

        secret = tmp_path / "secrets.env"
        secret.write_text("TOKEN=abc\n")
        cmd_sec, fd_sec = prepare_secrets_fd(
            ["bwrap", "--ro-bind", str(secret), "/run/bui-secrets.env", "--", "/bin/true"]
        )
        try:
            assert fd_sec is not None and "--perms" in cmd_sec and "0600" in cmd_sec
            assert "--file" in cmd_sec and "/run/bui-secrets.env" in cmd_sec
        finally:
            if fd_sec is not None:
                os.close(fd_sec)

        redacted = redact_command_for_log([
            "systemd-run", "--", "pasta", "--", "bwrap",
            "--setenv", "API_KEY", "s3cr3t",
            "--bind-env", "FOO=bar",
            "--bind-env=BAZ=qux",
            "--", "/bin/app", "--setenv", "keep", "literal",
        ])
        assert "s3cr3t" not in redacted and "bar" not in redacted and "qux" not in redacted
        assert redacted[-4:] == ["/bin/app", "--setenv", "keep", "literal"]

        # _close_stray_child_fds fallback closerange path (mocked safely)
        with (
            patch("bui.core.process_runner.os.listdir", side_effect=OSError("no /proc")),
            patch("bui.core.process_runner.os.closerange") as mock_cr,
            patch("bui.core.process_runner.os.sysconf", return_value=128),
        ):
            _close_stray_child_fds({0, 1, 2, 10})
            assert mock_cr.call_args_list[0].args == (3, 10)
            assert mock_cr.call_args_list[1].args == (11, 128)

        # Log helpers
        log_file = tmp_path / "app.log"
        opened = _open_bounded_log(log_file, header="start", details=["line1", ""])
        assert opened is not None
        os.close(opened[0])
        assert _read_bounded_tail_bytes(log_file, 16)
        lock_fd = _open_log_lock(log_file)
        assert lock_fd is not None
        _close_log_lock(lock_fd)
        sym_lock = tmp_path / ".sym.log.lock"
        sym_lock.symlink_to(tmp_path / "target")
        assert _open_log_lock(tmp_path / "sym.log") is None
        assert "killed by signal 9" in _format_exit_status(-9)
        assert "killed by signal 999" in _format_exit_status(-999)
        assert "signal 9" in _format_exit_status(137)
        assert "exited with code 0" in _format_exit_status(0)
        assert _read_log_snippet(tmp_path / "missing.log", 0) == ""
        log_file.write_text("\x1b[31mred\x1b[0m\nline2\n")
        snip = _read_log_snippet(log_file, 0)
        assert "red" in snip and "\x1b" not in snip
        assert format_file_link(log_file, osc8=True).startswith("\x1b]8;;file://")
        assert format_file_link(log_file, osc8=False).startswith("file://")

    def test_run_with_pty_and_without_pty_lifecycle(self) -> None:
        # _run_with_pty normal exit + stray FD closed in child + extra_pass_fds closed in parent
        stray_r, stray_w = os.pipe()
        pass_r, pass_w = os.pipe()
        try:
            rc = _run_with_pty(
                [sys.executable, "-c", f"import os, sys; os.fstat({stray_r})"],
                extra_pass_fds=(pass_r,),
            )
            assert rc != 0  # stray_r was closed in child -> OSError EBADF
        finally:
            os.close(stray_r)
            os.close(stray_w)
            os.close(pass_w)
        with pytest.raises(OSError):
            os.fstat(pass_r)  # parent copy closed

        assert _run_with_pty(["/no/such/binary-xyz"]) == 127
        assert _run_with_pty([sys.executable, "-c", "raise SystemExit(7)"]) == 7

        # on_spawn exception reaps child cleanly
        spawned: list[int] = []
        with pytest.raises(RuntimeError, match="reg fail"):
            _run_with_pty(
                ["/bin/sleep", "30"],
                on_spawn=lambda pid: (spawned.append(pid), (_ for _ in ()).throw(RuntimeError("reg fail"))),
            )
        assert spawned and _wait_for(lambda: not _pid_alive(spawned[0]), timeout=2.0)

        # _run_without_pty paths
        assert _run_without_pty([sys.executable, "-c", "raise SystemExit(0)"]) == 0
        assert _run_without_pty(["/no/such/binary-xyz"]) == 127
        with patch("bui.core.process_runner.subprocess.Popen", side_effect=OSError("boom")):
            assert _run_without_pty(["/bin/true"]) == 1
        spawned2: list[int] = []
        with pytest.raises(RuntimeError, match="reg2"):
            _run_without_pty(
                ["/bin/sleep", "30"],
                on_spawn=lambda pid: (spawned2.append(pid), (_ for _ in ()).throw(RuntimeError("reg2"))),
            )
        assert spawned2 and _wait_for(lambda: not _pid_alive(spawned2[0]), timeout=2.0)

        # KeyboardInterrupt triggers SIGTERM cleanup -> 130
        with patch("bui.core.process_runner.subprocess.Popen.wait", side_effect=[KeyboardInterrupt(), 0]):
            assert _run_without_pty(["/bin/sleep", "5"]) == 130

        # _drain_pty on closed FD exits safely
        r_fd, w_fd = os.pipe()
        os.close(r_fd)
        os.close(w_fd)
        _drain_pty(r_fd)

    def test_run_detached_crash_snippet_and_cleanup_on_errors(self, tmp_path: Path, capsys) -> None:
        log_out = tmp_path / "out.log"
        temp_clean = tmp_path / "bui-scoped-secrets-test1.env"
        temp_clean.write_text("x")
        snap = tmp_path / "snap.json"
        snap.write_text("{}")

        # Fast crash WITH output prints snippet + log link
        rc = _run_detached(
            [sys.executable, "-c", "import sys; sys.stderr.write('boom-detail\\n'); raise SystemExit(3)"],
            log_path=log_out,
            log_header="test-crash",
            crash_check_seconds=0.5,
        )
        assert rc == 3
        err = capsys.readouterr().err
        assert "boom-detail" in err
        assert "file://" in err

        # Fast crash with NO output
        log_empty = tmp_path / "empty.log"
        rc_empty = _run_detached(
            [sys.executable, "-c", "raise SystemExit(2)"],
            log_path=log_empty,
            crash_check_seconds=0.5,
        )
        assert rc_empty == 2
        assert "no output" in capsys.readouterr().err

        # on_spawn failure reaps child and cleans paths + snapshot
        spawned: list[int] = []
        with pytest.raises(RuntimeError, match="on_spawn fail"):
            _run_detached(
                ["/bin/sleep", "30"],
                cleanup_paths=(str(temp_clean),),
                git_snapshot_path=str(snap),
                on_spawn=lambda pid: (spawned.append(pid), (_ for _ in ()).throw(RuntimeError("on_spawn fail"))),
            )
        assert not temp_clean.exists()
        assert not snap.exists()
        assert spawned and _wait_for(lambda: not _pid_alive(spawned[0]), timeout=2.0)

        # FileNotFoundError & OSError cleanup
        temp_clean2 = tmp_path / "bui-scoped-secrets-test2.env"
        temp_clean2.write_text("x")
        assert _run_detached(["/no/such/binary-xyz"], cleanup_paths=(str(temp_clean2),), log_path=tmp_path / "fnf.log") == 127
        assert not temp_clean2.exists()
        temp_clean3 = tmp_path / "bui-scoped-secrets-test3.env"
        temp_clean3.write_text("x")
        with patch("bui.core.process_runner.subprocess.Popen", side_effect=OSError("bad")):
            assert _run_detached(["/bin/true"], cleanup_paths=(str(temp_clean3),), log_path=tmp_path / "ose.log") == 1
        assert not temp_clean3.exists()

        # spawn_detach_holder returning None with git_snapshot_path prints warning & removes snapshot
        snap2 = tmp_path / "snap2.json"
        snap2.write_text("{}")
        with patch("bui.core.runtime.detach_holder.spawn_detach_holder", return_value=None):
            assert _run_detached(["/bin/true"], git_snapshot_path=str(snap2), log_path=tmp_path / "warn.log") == 0
        assert not snap2.exists()
        assert "NOT be quarantined" in capsys.readouterr().err

    def test_detach_holder_log_relay_signals_quarantine_and_main(self, tmp_path: Path) -> None:
        # _BoundedLogRelay: normal, oversize trim, incoming > max_bytes with trailing \n, symlink rejection, inode swap
        log_path = tmp_path / "relay.log"
        relay = _BoundedLogRelay(log_path, max_bytes=100)
        try:
            assert relay.write(b"line1\nline2\n") == 12
            # Force external inode replacement
            new_tmp = tmp_path / "swap.log"
            new_tmp.write_bytes(b"replaced\n")
            os.replace(new_tmp, log_path)
            assert relay.write(b"after\n") == 15
            # Incoming > max_bytes retains newest record ending with \n
            big = b"x" * 120 + b"\nnewest\n"
            res = relay.write(big)
            assert res is not None and res <= 100
            assert log_path.read_bytes().endswith(b"newest\n")
            # Oversized existing file trimmed by empty write
            log_path.write_bytes(b"a\n" * 120)
            trimmed = relay.write(b"")
            assert trimmed is not None and trimmed <= 100
            # Normal rotation keeping partial tail + incoming
            log_path.write_bytes(b"old1\nold2\n" * 8)
            assert relay.write(b"tail\n") is not None
            assert log_path.read_bytes().endswith(b"tail\n")
        finally:
            relay.close()

        sym_log = tmp_path / "sym.log"
        sym_log.symlink_to(tmp_path / "nowhere")
        assert append_bounded_log(sym_log, b"nope") is None

        # _cleanup_path across file, symlink, dir, missing
        f = tmp_path / "f"
        f.write_text("x")
        s = tmp_path / "s"
        s.symlink_to(f)
        d = tmp_path / "d"
        (d / "sub").mkdir(parents=True)
        (d / "sub" / "a").write_text("x")
        for p in (s, f, d, tmp_path / "missing"):
            _cleanup_path(str(p))
        assert not f.exists() and not s.is_symlink() and not d.exists()

        # parse_terminate_target / format / terminate_verified_pid / _open_verified_terminate_pidfd
        assert parse_terminate_target(42) == (42, None)
        assert parse_terminate_target("42:99") == (42, 99)
        assert format_terminate_target(42, 99) == "42:99"
        assert format_terminate_target(42, None) == "42"
        for bad in (True, 0, [], "abc", "1:x", "0:1"):
            with pytest.raises(ValueError):
                parse_terminate_target(bad)  # type: ignore[arg-type]
        assert terminate_verified_pid(os.getpid(), None) is False
        assert terminate_verified_pid(os.getpid(), 999999999) is False
        assert _open_verified_terminate_pidfd(99999999, 1) == -1
        assert _open_verified_terminate_pidfd(os.getpid(), 999999999) == -1

        victim = subprocess.Popen(["/bin/sleep", "30"])
        try:
            start = fwd_read_pid_starttime(victim.pid)
            assert start is not None
            pfd = _open_verified_terminate_pidfd(victim.pid, start)
            if pfd is not None and pfd >= 0:
                os.close(pfd)
            assert terminate_verified_pid(victim.pid, start) is True
            victim.wait(timeout=2.0)
        finally:
            if victim.poll() is None:
                victim.kill()
                victim.wait(timeout=2.0)

        # _wait_for_ready & _reap_unready_holder
        rr, rw = os.pipe()
        os.write(rw, b"OK\n")
        os.close(rw)
        alive_p = subprocess.Popen(["/bin/sleep", "30"])
        try:
            assert _wait_for_ready(rr, alive_p, 0.5) is True
            _reap_unready_holder(alive_p)
            assert alive_p.poll() is not None
        finally:
            os.close(rr)
            if alive_p.poll() is None:
                alive_p.kill()
                alive_p.wait(timeout=2.0)
        rr2, rw2 = os.pipe()
        os.close(rw2)
        assert _wait_for_ready(rr2, MagicMock(poll=lambda: None), 0.2) is False
        os.close(rr2)

        # _run_git_quarantine: missing snapshot, corrupt snapshot, real snapshot with new .git
        qlog = tmp_path / "q.log"
        _run_git_quarantine(str(tmp_path / "no-snap.json"), str(qlog))
        assert "snapshot missing" in qlog.read_text()
        bad_snap = tmp_path / "bad.json"
        bad_snap.write_text("{corrupt")
        _run_git_quarantine(str(bad_snap), str(qlog))
        assert not bad_snap.exists()
        assert "quarantine failed" in qlog.read_text()

        # Real snapshot detecting new .git entry
        from bui.core.git_protect import GitProtectionSnapshot, write_git_snapshot_file

        work = tmp_path / "work"
        work.mkdir()
        snap_data = GitProtectionSnapshot(rw_roots=(work,), known_git_entries=frozenset())
        (work / ".git").mkdir()
        real_snap = write_git_snapshot_file(snap_data)
        _run_git_quarantine(str(real_snap), str(qlog))
        assert not real_snap.exists()
        assert "Quarantined new .git" in qlog.read_text()

        # _wait_for_pidfd and _wait_for_pid_poll
        short = subprocess.Popen(["/bin/sleep", "0.05"])
        if hasattr(os, "pidfd_open"):
            _wait_for_pidfd(os.pidfd_open(short.pid, 0))
        short.wait(timeout=2.0)
        short2 = subprocess.Popen(["/bin/sleep", "0.05"])
        r2 = threading.Thread(target=short2.wait, daemon=True)
        r2.start()
        _wait_for_pid_poll(short2.pid)
        r2.join(timeout=2.0)

        # _relay_log_and_wait (poll fallback)
        p_r, p_w = os.pipe()
        os.write(p_w, b"hello-relay\n")
        os.close(p_w)
        rlog = tmp_path / "rlog.log"
        short3 = subprocess.Popen(["/bin/sleep", "0.05"])
        r3 = threading.Thread(target=short3.wait, daemon=True)
        r3.start()
        _relay_log_and_wait(
            pid=short3.pid, watch_pidfd=None, log_pipe_fd=p_r, log_path=str(rlog), max_log_bytes=4096
        )
        r3.join(timeout=2.0)
        assert b"hello-relay\n" in rlog.read_bytes()

        # In-process detach_holder.main()
        m_r, m_w = os.pipe()
        os.write(m_w, b"from-main\n")
        os.close(m_w)
        m_log = tmp_path / "main.log"
        m_clean = tmp_path / "mclean"
        m_clean.write_text("bye")
        m_child = subprocess.Popen(["/bin/sleep", "0.05"])
        m_reap = threading.Thread(target=m_child.wait, daemon=True)
        m_reap.start()
        m_helper = subprocess.Popen(["/bin/sleep", "30"])
        try:
            hstart = fwd_read_pid_starttime(m_helper.pid)
            assert detach_holder_main([
                "--pid", str(m_child.pid),
                "--log-pipe-fd", str(m_r),
                "--log-path", str(m_log),
                "--cleanup", str(m_clean),
                "--terminate-pid", format_terminate_target(m_helper.pid, hstart),
                "--min-exit-log-seconds", "0",
            ]) == 0
            m_reap.join(timeout=2.0)
            m_helper.wait(timeout=2.0)
            assert not m_clean.exists()
            text = m_log.read_text()
            assert "from-main" in text and "Detached sandbox" in text
        finally:
            if m_helper.poll() is None:
                m_helper.kill()
                m_helper.wait(timeout=2.0)

        # Real python3 -I spawn_detach_holder end-to-end
        e_child = subprocess.Popen(["/bin/sleep", "0.15"])
        e_helper = subprocess.Popen(["/bin/sleep", "30"])
        e_r, e_w = os.pipe()
        e_clean = tmp_path / "eclean"
        e_clean.write_text("x")
        e_log = tmp_path / "e.log"
        try:
            from bui.core.runtime.registry import read_pid_starttime

            e_helper_start = read_pid_starttime(e_helper.pid)
            assert e_helper_start is not None
            holder = spawn_detach_holder(
                e_child.pid,
                hold_fds=(e_w,),
                cleanup_paths=(str(e_clean),),
                terminate_pids=(format_terminate_target(e_helper.pid, e_helper_start),),
                log_path=e_log,
            )
            os.close(e_w)
            assert holder is not None
            assert holder.wait(timeout=3.0) == 0
            e_child.wait(timeout=2.0)
            e_helper.wait(timeout=2.0)
            # Holder closed its copy of e_w -> EOF on e_r
            assert os.read(e_r, 1) == b""
            assert not e_clean.exists()
            assert "Detached sandbox" in e_log.read_text()
        finally:
            os.close(e_r)
            if e_helper.poll() is None:
                e_helper.kill()
                e_helper.wait(timeout=2.0)

    def test_extra_process_runner_and_detach_holder_branches(self, tmp_path: Path) -> None:
        # _BoundedLogRelay lock failure (symlinked lock file)
        sym_lock_log = tmp_path / "sym-lock.log"
        (tmp_path / ".sym-lock.log.lock").symlink_to(tmp_path / "nope")
        assert append_bounded_log(sym_lock_log, b"blocked\n") is None

        # _relay_log_and_wait with real watch_pidfd
        if hasattr(os, "pidfd_open"):
            pr, pw = os.pipe()
            os.write(pw, b"pidfd-relay\n")
            os.close(pw)
            plog = tmp_path / "pidfd.log"
            pchild = subprocess.Popen(["/bin/sleep", "0.05"])
            pfd = os.pidfd_open(pchild.pid, 0)
            try:
                _relay_log_and_wait(
                    pid=pchild.pid,
                    watch_pidfd=pfd,
                    log_pipe_fd=pr,
                    log_path=str(plog),
                    max_log_bytes=4096,
                )
            finally:
                pchild.wait(timeout=2.0)
            assert b"pidfd-relay\n" in plog.read_bytes()

        # spawn_detach_holder early-return and error paths
        assert spawn_detach_holder(os.getpid()) is None
        assert spawn_detach_holder(os.getpid(), terminate_pids=("invalid", "99999999:1")) is None
        with patch("bui.core.runtime.detach_holder.os.pipe", side_effect=OSError("no fds")):
            assert spawn_detach_holder(os.getpid(), cleanup_paths=(str(tmp_path / "x"),)) is None
        with patch("bui.core.runtime.detach_holder.subprocess.Popen", side_effect=OSError("no exec")):
            assert spawn_detach_holder(os.getpid(), cleanup_paths=(str(tmp_path / "x"),)) is None

        # detach_holder_main with --watch-pidfd, --hold-fd, --terminate-pidfd, --ready-fd
        if hasattr(os, "pidfd_open"):
            hr, hw = os.pipe()
            rr, rw = os.pipe()
            wc = subprocess.Popen(["/bin/sleep", "0.05"])
            tc = subprocess.Popen(["/bin/sleep", "30"])
            try:
                assert detach_holder_main([
                    "--pid", str(wc.pid),
                    "--watch-pidfd", str(os.pidfd_open(wc.pid, 0)),
                    "--hold-fd", str(hw),
                    "--terminate-pidfd", str(os.pidfd_open(tc.pid, 0)),
                    "--ready-fd", str(rw),
                ]) == 0
                assert os.read(rr, 16).startswith(b"OK")
                assert os.read(hr, 1) == b""
                wc.wait(timeout=2.0)
                tc.wait(timeout=2.0)
            finally:
                os.close(hr)
                os.close(rr)
                if tc.poll() is None:
                    tc.kill()
                    tc.wait(timeout=2.0)

        # _run_with_pty KeyboardInterrupt cleanup (SIGTERM path) + _run_without_pty SIGKILL path
        import select as _real_select_mod

        real_select = _real_select_mod.select
        fired = [False]

        def _one_shot_ki(*args, **kwargs):
            if not fired[0]:
                fired[0] = True
                raise KeyboardInterrupt()
            return real_select(*args, **kwargs)

        with patch("bui.core.process_runner.select.select", side_effect=_one_shot_ki):
            rc = _run_with_pty(["/bin/sleep", "30"])
            assert rc != 0

        stubborn_py = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)"
        real_wait = subprocess.Popen.wait

        def _fake_wait(self_proc, timeout=None):
            if not getattr(self_proc, "_ki_raised", False):
                self_proc._ki_raised = True
                raise KeyboardInterrupt()
            return real_wait(self_proc, timeout=0.05 if timeout else timeout)

        with patch.object(subprocess.Popen, "wait", _fake_wait):
            assert _run_without_pty([sys.executable, "-c", stubborn_py]) == 130

        # _run_detached terminate_pids helper paths + on_cleanup_handoff
        h1 = subprocess.Popen(["/bin/sleep", "30"])
        handed: list[bool] = []
        try:
            start1 = fwd_read_pid_starttime(h1.pid)
            with patch("bui.core.process_runner.subprocess.Popen", side_effect=OSError("fail")):
                assert _run_detached(
                    ["/bin/true"],
                    terminate_pids=("bad", f"{h1.pid}:{start1}"),
                    log_path=tmp_path / "term.log",
                ) == 1
            h1.wait(timeout=2.0)
        finally:
            if h1.poll() is None:
                h1.kill()
                h1.wait(timeout=2.0)
        c1 = tmp_path / "handoff-clean"
        c1.write_text("x")
        assert _run_detached(
            ["/bin/true"],
            cleanup_paths=(str(c1),),
            on_cleanup_handoff=lambda: handed.append(True),
        ) == 0
        assert handed == [True]
