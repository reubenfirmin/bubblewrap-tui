"""Lifecycle and branch-coverage tests for the DNS proxy (#229, #278)."""

from __future__ import annotations

import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from bui.core.net import dns_proxy_script
from bui.core.net.dns_proxy_script import (
    DNS_ALLOW_CHAIN,
    DnsProxy,
    _parse_response_answers,
    parse_qname,
    parse_query_question,
    validate_response,
)
from helpers.dns import (
    ControlledDnsUpstream,
    build_dns_query as _make_dns_query,
    encode_qname as _encode_qname,
    fd_count as _fd_count,
    free_dual_port as _free_dual_port,
    free_port as _free_port,
    recv_exact_sock as _recv_exact_sock,
    send_dns_tcp as _send_dns_tcp,
    send_dns_udp as _send_dns_udp,
    wait_for as _wait_for,
)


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

        # Pending removal reuse: exists True -> reused; exists None -> fail-closed rollback (#417)
        proxy._pending_removals[(False, "93.184.216.9")] = 1
        with patch.object(proxy, "_rule_exists", return_value=True):
            assert proxy.allow_resolved_ips(["93.184.216.9"], [], now=200.0) is True
            assert "93.184.216.9" in proxy._allowed_v4
        proxy._pending_removals[(False, "93.184.216.10")] = 1
        with patch.object(proxy, "_rule_exists", return_value=None):
            assert proxy.allow_resolved_ips(["93.184.216.10"], [], now=200.0) is False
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
