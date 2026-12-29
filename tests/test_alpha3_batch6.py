"""Regression and live tests for 2.0.0-alpha3 Batch 4 (#244, #250, #252, #254, #255, #257, #258).

Covers:
- #244: DNS tunneling blocked in IP-whitelist-only & empty-hostname-whitelist modes
- #250: DNS rebinding blocked for 100.64.0.0/10, 100.100.100.200, fec0::/10, and host/IPv6 LAN CIDRs
- #252: On-link VPN/tunnel routes preserved with and without iproute2 -d fields
- #254: Audit PCAP per-packet caplen cap, bounded pending_queries, O_NOFOLLOW/S_ISREG open & chmod
- #255: DnsProxy defaults ready_fd=None (never writes/closes arbitrary FD 3)
- #257: Live dns.block covers subdomains & wildcards in whitelist mode & normalizes initial state
- #258: CNAME LAN-recon rejection, fail-closed RR/CNAME truncation, and IDN/punycode normalization
"""

from __future__ import annotations

import ipaddress
import json
import os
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

from bui.core.model.network_filter import (
    AuditConfig,
    FilterMode,
    HostnameFilter,
    IPFilter,
    NetworkFilter,
    NetworkMode,
)
from bui.core.net import audit as audit_mod
from bui.core.net.control_server import LiveNetController
from bui.core.net.dns_forward import DNSForwarding, read_dns_forwarding
from bui.core.net.dns_proxy import build_dns_proxy_config, needs_dns_proxy
from bui.core.net.dns_proxy_script import (
    DnsProxy,
    _is_non_public_ip,
    _normalize_domain_pattern,
    _parse_response_answers,
    matches_pattern,
)
from bui.core.net.filtering import create_wrapper_script, validate_filtering_requirements
from bui.core.net.iptables import generate_iptables_rules
from bui.core.net.pasta_args import generate_pasta_args
from bui.core.net.utils import _parse_ip_route_json, discover_host_and_lan_cidrs_with_status


def _encode_qname(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode("ascii")
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def _make_query(name: str, qtype: int = 1, txid: int = 0x4242) -> bytes:
    header = struct.pack("!6H", txid, 0x0100, 1, 0, 0, 0)
    return header + _encode_qname(name) + struct.pack("!HH", qtype, 1)


def _make_response(qname: str, answers: list[bytes], *, txid: int = 0x4242, ancount: int | None = None) -> bytes:
    q = _encode_qname(qname) + struct.pack("!HH", 1, 1)
    count = len(answers) if ancount is None else ancount
    hdr = struct.pack("!6H", txid, 0x8180, 1, count, 0, 0)
    return hdr + q + b"".join(answers)


def _make_cname_rr(owner: str, target: str, ttl: int = 60) -> bytes:
    rdata = _encode_qname(target)
    return _encode_qname(owner) + struct.pack("!HHIH", 5, 1, ttl, len(rdata)) + rdata


def _make_a_rr(owner: str, ip: str, ttl: int = 60) -> bytes:
    rdata = socket.inet_aton(ip)
    return _encode_qname(owner) + struct.pack("!HHIH", 1, 1, ttl, 4) + rdata


def _pcap_global_header(*, big_endian: bool = False) -> bytes:
    magic = 0xD4C3B2A1 if big_endian else 0xA1B2C3D4
    endian = ">" if big_endian else "<"
    return struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, 1)


def _pcap_packet(payload: bytes, *, incl_len: int | None = None) -> bytes:
    length = len(payload) if incl_len is None else incl_len
    return struct.pack("<IIII", 1700000000, 0, length, length) + payload


# =============================================================================
# #244: DNS tunneling in IP-whitelist-only & empty-whitelist modes
# =============================================================================


class TestDnsTunnelingBlockedInWhitelistModes:
    """#244: Close recursive DNS exfiltration in IP-whitelist-only and empty-hostname-whitelist modes."""

    def test_needs_dns_proxy_true_for_empty_whitelist_and_deny_hosts(self):
        assert needs_dns_proxy(HostnameFilter(mode=FilterMode.WHITELIST, hosts=[])) is True
        assert needs_dns_proxy(HostnameFilter(mode=FilterMode.OFF, hosts=[], deny_hosts=["evil.com"])) is True
        assert needs_dns_proxy(HostnameFilter(mode=FilterMode.BLACKLIST, hosts=[], deny_hosts=["evil.com"])) is True
        assert needs_dns_proxy(HostnameFilter(mode=FilterMode.OFF, hosts=["example.com"])) is False
        assert needs_dns_proxy(HostnameFilter(mode=FilterMode.BLACKLIST, hosts=[])) is False

    def test_iptables_withholds_upstream_dns_accept_for_ip_whitelist_only(self):
        dns_fwd = DNSForwarding(servers=(("169.254.53.53", "127.0.0.53"), ("fd00::53", "::1")))
        nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            ip_filter=IPFilter(mode=FilterMode.WHITELIST, cidrs=[]),
            hostname_filter=HostnameFilter(mode=FilterMode.OFF),
        )
        # Without proxy
        v4, v6 = generate_iptables_rules(nf, dns_forwarding=dns_fwd, force_dns_proxy=False)
        assert not any("169.254.53.53" in r and "-j ACCEPT" in r for r in v4)
        assert not any("fd00::53" in r and "-j ACCEPT" in r for r in v6)
        assert "iptables -A OUTPUT -d 169.254.53.53 -j DROP" in v4
        assert "ip6tables -A OUTPUT -d fd00::53 -j DROP" in v6
        assert "iptables -A OUTPUT -j DROP" in v4
        assert "ip6tables -A OUTPUT -j DROP" in v6

        # With proxy (e.g. live control active)
        v4_p, v6_p = generate_iptables_rules(nf, dns_forwarding=dns_fwd, force_dns_proxy=True)
        assert not any("169.254.53.53" in r and "-j ACCEPT" in r for r in v4_p)
        assert not any("--mark 0x53 -j ACCEPT" in r for r in v4_p)
        assert not any("--mark 0x53 -j ACCEPT" in r for r in v6_p)
        # Local proxy loopback still reachable so apps get fast NXDOMAIN
        assert "iptables -A OUTPUT -o lo -p udp --dport 53 -j ACCEPT" in v4_p

    def test_dns_proxy_blocks_all_queries_when_ip_mode_whitelist_and_dns_off(self):
        proxy = DnsProxy(upstream_dns="127.0.0.1", mode="off", ip_mode="whitelist")
        assert proxy.should_block("example.com") is True
        assert proxy.should_block("exfil.attacker.example") is True
        q = _make_query("exfil.attacker.example")
        resp = proxy._process_query(q)
        assert len(resp) >= 12
        assert (resp[3] & 0x0F) == 3  # NXDOMAIN

    def test_empty_hostname_whitelist_enables_proxy_without_control_socket(self, tmp_path):
        dns_fwd = DNSForwarding(servers=(("169.254.53.53", "127.0.0.53"),))
        nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            hostname_filter=HostnameFilter(mode=FilterMode.WHITELIST, hosts=[]),
        )
        bwrap_cmd = ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"]
        wrapper = create_wrapper_script(
            nf,
            bwrap_cmd,
            "/sbin/iptables",
            "/sbin/ip6tables",
            False,
            tmp_path=tmp_path,
            dns_forwarding=dns_fwd,
            control_socket_path=None,
        )
        script = wrapper.read_text(encoding="utf-8")
        assert "dns_proxy_script.py" in script
        cfg = json.loads((tmp_path / "dns_config.json").read_text(encoding="utf-8"))
        assert cfg["mode"] == "whitelist"
        assert cfg["hosts"] == []

    def test_control_server_ip_whitelist_dns_off_block_does_not_open_blacklist_and_reload_updates_fw(self, tmp_path):
        rules_file = tmp_path / "dns_rules.json"
        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=rules_file,
            dns_aliases=["169.254.53.53"],
            initial_state={"ip_mode": "whitelist", "ip_cidrs": [], "dns_mode": "off"},
            dry_run=True,
        )
        v4_rules = ctrl._build_family_rules(ipv6=False)
        assert not any("0x53" in r and "ACCEPT" in r for r in v4_rules)

        # Calling dns.block in ip_mode="whitelist", dns_mode="off" must NOT switch to blacklist mode
        res = ctrl.handle_request({"cmd": "dns.block", "host": "evil.example"})
        assert res["ok"] is True
        assert ctrl.dns_mode == "off"
        assert "evil.example" in ctrl.dns_deny_hosts
        written = json.loads(rules_file.read_text(encoding="utf-8"))
        assert written["ip_mode"] == "whitelist"
        assert written["mode"] == "off"

        # Switching dns_mode -> whitelist via dns.reload triggers firewall rebuild enabling 0x53
        ctrl.applied_commands.clear()
        res2 = ctrl.handle_request({"cmd": "dns.reload", "mode": "whitelist", "hosts": ["example.com"]})
        assert res2["ok"] is True
        assert ctrl.applied_commands  # firewall was re-applied
        v4_rules_after = ctrl._build_family_rules(ipv6=False)
        assert any("0x53" in r and "ACCEPT" in r for r in v4_rules_after)


# =============================================================================
# #250: DNS rebinding bypass into 100.64.0.0/10, fec0::/10, and host/IPv6 LAN
# =============================================================================


class TestDnsRebindingHardening:
    """#250: Block CGNAT, Alibaba IMDS, fec0::/10, and discovered host/IPv6 LAN CIDRs in BUI_DNS_ALLOW."""

    @pytest.mark.parametrize(
        "ip_str",
        [
            "100.64.0.1",
            "100.100.100.200",
            "::ffff:100.64.0.1",
            "::ffff:100.100.100.200",
            "fec0::1",
            "169.254.169.254",
            "127.0.0.1",
            "10.0.0.1",
            "fc00::1",
            "fe80::1",
        ],
    )
    def test_is_non_public_ip_rejects_cgnat_imds_and_site_local(self, ip_str):
        assert _is_non_public_ip(ipaddress.ip_address(ip_str)) is True

    @pytest.mark.parametrize("ip_str", ["93.184.216.34", "140.82.121.4", "2606:2800:220:1:248:1893:25c8:1946"])
    def test_is_non_public_ip_allows_global_public_ips(self, ip_str):
        assert _is_non_public_ip(ipaddress.ip_address(ip_str)) is False

    def test_allow_resolved_ips_blocks_cgnat_sitelocal_and_host_lan_unless_explicitly_allowed(self):
        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["rebind.example"],
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            blocked_cidrs=["93.184.216.34/32", "2606:2800:220::/64"],
            allowed_cidrs=["100.64.0.99/32", "93.184.216.34/32"],
        )
        calls: list[list[str]] = []
        with patch(
            "bui.core.net.dns_proxy_script.subprocess.run",
            side_effect=lambda cmd, **_kw: calls.append(list(cmd)) or SimpleNamespace(returncode=0),
        ):
            ok = proxy.allow_resolved_ips(
                ["100.64.0.1", "100.100.100.200", "100.64.0.99", "93.184.216.34", "140.82.121.4"],
                ["fec0::1", "2606:2800:220::5", "2606:50c0:8000::153"],
                now=100.0,
            )
        assert ok is True
        added_dsts = {cmd[cmd.index("-d") + 1] for cmd in calls if "-A" in cmd and "-d" in cmd}
        # Blocked: CGNAT, IMDS, site-local, discovered IPv6 LAN subnet
        assert "100.64.0.1/32" not in added_dsts
        assert "100.100.100.200/32" not in added_dsts
        assert "fec0::1/128" not in added_dsts
        assert "2606:2800:220::5/128" not in added_dsts
        # Allowed: explicit allowed_cidrs overrides + unrelated global public IPs
        assert "100.64.0.99/32" in added_dsts
        assert "93.184.216.34/32" in added_dsts
        assert "140.82.121.4/32" in added_dsts
        assert "2606:50c0:8000::153/128" in added_dsts

    def test_execute_with_pasta_passes_discovered_host_lan_into_hostname_whitelist_proxy(self, tmp_path):
        from bui.core.model.sandbox_config import SandboxConfig
        from bui.core.net import pasta_exec

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "filter"
        cfg.network.ip_mode = "off"
        cfg.network.hostname_mode = "whitelist"
        cfg.network.hostname_hosts = ["example.com"]
        cfg.network.dns_server = "1.1.1.1"

        captured_cfg: dict = {}

        def _fake_run_without_pty(cmd, **_kwargs):
            wrapper_path = Path(cmd[-1])
            cfg_path = wrapper_path.parent / "dns_config.json"
            captured_cfg.update(json.loads(cfg_path.read_text(encoding="utf-8")))
            return 0

        with (
            patch(
                "bui.core.net.utils.discover_host_and_lan_cidrs_with_status",
                return_value=(["93.184.216.34/32", "2606:2800:220::/64"], []),
            ),
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch("bui.core.net.pasta_exec.pasta_supports_scoped_auto", return_value=True),
            patch("bui.core.net.pasta_exec._run_without_pty", side_effect=_fake_run_without_pty),
        ):
            rc = pasta_exec.execute_with_pasta(
                cfg,
                None,
                lambda _c, _f: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"],
                use_pty=False,
                quiet=True,
            )
        assert rc == 0
        assert "93.184.216.34/32" in captured_cfg["blocked_cidrs"]
        assert "2606:2800:220::/64" in captured_cfg["blocked_cidrs"]


# =============================================================================
# #252: On-link VPN / tunnel routes in dynamic host/LAN discovery
# =============================================================================


class TestVpnAndTunnelRouteDiscovery:
    """#252: Preserve on-link VPN/tunnel routes with and without iproute2 -d fields."""

    def test_parse_ip_route_json_handles_wg_quick_with_and_without_d_fields(self):
        # Output from `ip -4 -j route show` (omits default scope=global & protocol=boot)
        raw_v4_no_d = json.dumps([
            {"dst": "203.0.113.0/24", "dev": "wg0", "flags": []},
            {"dst": "198.51.100.0/24", "dev": "tun0", "flags": []},
            {"dst": "192.0.2.0/24", "gateway": "192.168.1.1", "dev": "eth0"},
            {"dst": "default", "gateway": "192.168.1.1", "dev": "eth0"},
        ])
        v4_no_d, _ = _parse_ip_route_json(raw_v4_no_d, ipv6=False)
        assert [str(n) for n in v4_no_d] == ["203.0.113.0/24", "198.51.100.0/24"]

        # Output from `ip -4 -d -j route show` (explicit type/protocol/scope)
        raw_v4_with_d = json.dumps([
            {"type": "unicast", "dst": "203.0.113.0/24", "dev": "wg0", "protocol": "boot", "scope": "global", "flags": []},
            {"type": "unicast", "dst": "198.51.100.0/24", "dev": "tun0", "protocol": "static", "scope": "global"},
            {"type": "blackhole", "dst": "198.18.0.0/16", "dev": "eth0", "protocol": "boot", "scope": "global"},
            {"type": "unreachable", "dst": "198.19.0.0/16", "dev": "eth0", "protocol": "boot", "scope": "global"},
            {"type": "unicast", "dst": "10.99.0.0/24", "dev": "eth0", "protocol": "kernel", "scope": "host"},
            {"type": "unicast", "dst": "10.88.0.0/24", "dev": "eth0", "nexthops": [{"gateway": "10.0.0.1"}]},
        ])
        v4_with_d, _ = _parse_ip_route_json(raw_v4_with_d, ipv6=False)
        assert [str(n) for n in v4_with_d] == ["203.0.113.0/24", "198.51.100.0/24"]

        # IPv6 tunnel without explicit scope/protocol
        raw_v6 = json.dumps([
            {"dst": "2606:2800:220::/64", "dev": "wg0", "flags": []},
            {"type": "unicast", "dst": "fd42::/64", "dev": "tun0", "protocol": "boot", "scope": "global"},
            {"type": "prohibit", "dst": "2606:2800:221::/64", "dev": "wg0", "protocol": "boot", "scope": "global"},
        ])
        _, v6 = _parse_ip_route_json(raw_v6, ipv6=True)
        assert [str(n) for n in v6] == ["2606:2800:220::/64", "fd42::/64"]

    def test_discover_passes_detail_flag_to_ip_route(self):
        seen_cmds: list[list[str]] = []

        class _FakeProc:
            def __init__(self, cmd):
                seen_cmds.append(list(cmd))
                self.returncode = 0

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def communicate(self, timeout=None):
                return ("[]", "")

        with (
            patch("bui.core.net.utils.shutil.which", return_value="/sbin/ip"),
            patch("bui.core.net.utils.subprocess.Popen", side_effect=lambda cmd, **_kw: _FakeProc(cmd)),
        ):
            cidrs, warnings = discover_host_and_lan_cidrs_with_status()
        assert cidrs == []
        assert warnings == []
        assert ["/sbin/ip", "-4", "-d", "-j", "route", "show"] in seen_cmds
        assert ["/sbin/ip", "-6", "-d", "-j", "route", "show"] in seen_cmds


# =============================================================================
# #254: Audit PCAP caplen cap, bounded pending_queries, safe open & chmod
# =============================================================================


class TestAuditPcapHardening:
    """#254: Reject oversized caplen, bound pending_queries per key, and block symlink/FIFO PCAP opens."""

    def test_parse_pcap_dpkt_rejects_oversized_caplen_before_allocation(self, tmp_path):
        pcap_file = tmp_path / "malicious.pcap"
        pcap_file.write_bytes(
            _pcap_global_header() + struct.pack("<IIII", 1700000000, 0, 0xFFFFFFFF, 0xFFFFFFFF)
        )
        res = audit_mod.parse_pcap(pcap_file)
        assert res.truncated is True
        assert "oversized" in res.truncation_reason.lower()
        assert res.packets_processed == 0

        res_basic = audit_mod._parse_basic(pcap_file)
        assert res_basic.truncated is True
        assert "oversized" in res_basic.truncation_reason.lower()

    def test_pending_queries_per_key_is_bounded(self):
        dpkt = pytest.importorskip("dpkt")
        result = audit_mod.AuditResult()
        pending: dict[tuple[str, str, int, int], set[str]] = {}
        for i in range(50):
            dns_q = dpkt.dns.DNS(
                id=0x1337,
                qr=dpkt.dns.DNS_Q,
                opcode=dpkt.dns.DNS_QUERY,
                qd=[dpkt.dns.DNS.Q(name=f"host-{i}.example.com", type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN)],
            )
            udp = dpkt.udp.UDP(sport=54321, dport=53, data=bytes(dns_q))
            audit_mod._extract_dns_from_transport(
                udp,
                dpkt,
                result,
                src_ip="127.0.0.1",
                dst_ip="127.0.0.1",
                pending_queries=pending,
            )
        key = ("127.0.0.1", "127.0.0.1", 54321, 0x1337)
        assert len(pending[key]) == audit_mod.MAX_PENDING_QNAMES_PER_KEY

    def test_parse_pcap_refuses_symlink_and_fifo(self, tmp_path):
        real_file = tmp_path / "real.pcap"
        real_file.write_bytes(_pcap_global_header())
        symlink_file = tmp_path / "link.pcap"
        symlink_file.symlink_to(real_file)

        with pytest.raises(OSError):
            audit_mod.parse_pcap(symlink_file)
        with pytest.raises(OSError):
            audit_mod._parse_basic(symlink_file)

        fifo_file = tmp_path / "pipe.pcap"
        os.mkfifo(fifo_file)
        with pytest.raises(ValueError, match="non-regular"):
            audit_mod.parse_pcap(fifo_file)
        with pytest.raises(ValueError, match="non-regular"):
            audit_mod._parse_basic(fifo_file)

    def test_execute_with_audit_rejects_symlink_and_hardens_custom_pcap_mode(self, tmp_path):
        from bui.core.model.sandbox_config import SandboxConfig
        from bui.core.net import pasta_exec

        target = tmp_path / "target.pcap"
        target.write_bytes(_pcap_global_header())
        sym = tmp_path / "sym.pcap"
        sym.symlink_to(target)

        cfg = SimpleNamespace(
            network=SimpleNamespace(bind_resolv_conf=False),
            network_filter=NetworkFilter(
                mode=NetworkMode.AUDIT,
                audit=AuditConfig(pcap_path=sym),
            ),
            runtime_bindings=None,
        )

        with pytest.raises(ValueError, match="symlink"):
            pasta_exec.execute_with_audit(
                cfg,
                None,
                lambda _c, _f: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"],
                quiet=True,
            )

        # Custom regular pcap_path outside tmp_dir gets chmod 0o600 after pasta exits
        custom_pcap = tmp_path / "custom.pcap"
        cfg.network_filter.audit.pcap_path = custom_pcap

        def _fake_run(cmd, **_kwargs):
            if cmd and cmd[0] == "pasta":
                custom_pcap.write_bytes(_pcap_global_header())
                os.chmod(custom_pcap, 0o644)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with (
            patch("bui.core.net.utils.discover_host_and_lan_cidrs_with_status", return_value=([], [])),
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch("bui.core.net.pasta_exec.read_dns_forwarding", return_value=None),
            patch("bui.core.net.pasta_exec.subprocess.run", side_effect=_fake_run),
            patch("bui.core.net.audit.print_audit_summary"),
        ):
            rc = pasta_exec.execute_with_audit(
                cfg,
                None,
                lambda _c, _f: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"],
                quiet=True,
            )
        assert rc == 0
        assert stat.S_IMODE(custom_pcap.stat().st_mode) == 0o600


# =============================================================================
# #255: DnsProxy defaults ready_fd=None (never touches FD 3)
# =============================================================================


class TestDnsProxyReadyFdDefault:
    """#255: DnsProxy must not write to or close FD 3 unless ready_fd is explicitly set."""

    def test_ready_fd_defaults_to_none_and_does_not_touch_fd3(self, tmp_path):
        proxy = DnsProxy(upstream_dns="127.0.0.1")
        assert proxy.ready_fd is None
        proxy2 = DnsProxy.from_config_dict({"upstream_dns": "127.0.0.1"})
        assert proxy2.ready_fd is None

        # Run a real subprocess with a writable pipe dup2'd onto FD 3 and confirm
        # DnsProxy.serve_forever() never writes to or closes FD 3 when ready_fd is omitted.
        ready_file = tmp_path / "ready"
        cfg_file = tmp_path / "cfg.json"
        cfg_file.write_text(
            json.dumps({
                "upstream_dns": "127.0.0.1",
                "mode": "whitelist",
                "hosts": ["example.com"],
                "bind_host": "127.0.0.1",
                "bind_port": 0,
                "ready_file": str(ready_file),
            }),
            encoding="utf-8",
        )
        script = f"""
import fcntl, json, os, threading, time
from pathlib import Path
from bui.core.net.dns_proxy_script import DnsProxy

r_fd, w_fd = os.pipe()
r_hi = fcntl.fcntl(r_fd, fcntl.F_DUPFD, 20)
os.close(r_fd)
os.dup2(w_fd, 3)
if w_fd != 3:
    os.close(w_fd)
cfg = json.loads(Path({str(cfg_file)!r}).read_text())
proxy = DnsProxy.from_config_dict(cfg)
t = threading.Thread(target=proxy.serve_forever, daemon=True)
t.start()
deadline = time.monotonic() + 5.0
while not Path({str(ready_file)!r}).exists() and time.monotonic() < deadline:
    time.sleep(0.01)
assert Path({str(ready_file)!r}).exists(), "ready_file not created"
# FD 3 must still be open and writable with zero bytes written by DnsProxy
os.write(3, b"sentinel")
os.close(3)
data = os.read(r_hi, 64)
os.close(r_hi)
proxy.stop()
t.join(timeout=2.0)
assert data == b"sentinel", f"unexpected FD 3 data: {{data!r}}"
"""
        res = subprocess.run([sys.executable, "-c", script], text=True, capture_output=True, timeout=15)
        assert res.returncode == 0, res.stdout + res.stderr


# =============================================================================
# #257: Live dns.block against wildcards & subdomains in whitelist mode
# =============================================================================


class TestLiveBlockHostWhitelistCoverage:
    """#257: Blocking a parent domain in whitelist mode removes covered wildcards/subdomains."""

    def test_initial_dns_hosts_and_deny_hosts_normalized(self):
        ctrl = LiveNetController(
            initial_state={
                "dns_mode": "whitelist",
                "dns_hosts": ["  GitHub.COM. ", "*.Bücher.EXAMPLE."],
                "dns_deny_hosts": ["API.GitHub.COM."],
            },
            dry_run=True,
        )
        assert ctrl.dns_hosts == ["github.com", "*.xn--bcher-kva.example"]
        assert ctrl.dns_deny_hosts == ["api.github.com"]

    def test_block_parent_removes_wildcard_and_subdomains_in_whitelist(self, tmp_path):
        rules_file = tmp_path / "dns_rules.json"
        ctrl = LiveNetController(
            dns_rules_file=rules_file,
            initial_state={
                "dns_mode": "whitelist",
                "dns_hosts": ["*.github.com", "api.github.com", "raw.github.com", "example.com"],
            },
            dry_run=True,
        )
        res = ctrl.handle_request({"cmd": "dns.block", "host": "github.com"})
        assert res["ok"] is True
        assert ctrl.dns_hosts == ["example.com"]
        assert ctrl.dns_deny_hosts == []

        proxy = DnsProxy(upstream_dns="127.0.0.1", rules_file=str(rules_file))
        proxy.reload_rules()
        assert proxy.should_block("github.com") is True
        assert proxy.should_block("api.github.com") is True
        assert proxy.should_block("raw.github.com") is True
        assert proxy.should_block("example.com") is False

    def test_block_subdomain_or_wildcard_adds_deny_override_under_broader_whitelist(self, tmp_path):
        rules_file = tmp_path / "dns_rules.json"
        ctrl = LiveNetController(
            dns_rules_file=rules_file,
            initial_state={
                "dns_mode": "whitelist",
                "dns_hosts": ["*.github.com", "example.com"],
            },
            dry_run=True,
        )
        # Blocking subdomain under *.github.com adds explicit deny override
        res1 = ctrl.handle_request({"cmd": "dns.block", "host": "api.github.com"})
        assert res1["ok"] is True
        assert "*.github.com" in ctrl.dns_hosts
        assert "api.github.com" in ctrl.dns_deny_hosts

        # Blocking wildcard under bare parent domain keeps bare parent and denies subdomains
        res2 = ctrl.handle_request({"cmd": "dns.block", "host": "*.example.com"})
        assert res2["ok"] is True
        assert "example.com" in ctrl.dns_hosts
        assert "*.example.com" in ctrl.dns_deny_hosts

        proxy = DnsProxy(upstream_dns="127.0.0.1", rules_file=str(rules_file))
        proxy.reload_rules()
        assert proxy.should_block("api.github.com") is True
        assert proxy.should_block("v2.api.github.com") is True
        assert proxy.should_block("raw.github.com") is False
        assert proxy.should_block("sub.example.com") is True
        assert proxy.should_block("example.com") is False


# =============================================================================
# #258: CNAME LAN-recon, fail-closed truncation, and IDN/punycode matching
# =============================================================================


class TestDnsProxyCnameTruncationAndIdn:
    """#258: Reject LAN-recon CNAMEs, fail closed on >64 RRs / >16 CNAMEs / malformed CNAMEs, normalize IDNs."""

    @pytest.mark.parametrize(
        "lan_target",
        ["printer.local", "1.0.0.127.in-addr.arpa", "1.0.0.0.ip6.arpa", "router.home.arpa"],
    )
    def test_cname_to_lan_recon_rejected_unless_explicitly_whitelisted(self, lan_target):
        resp = _make_response(
            "attacker.example",
            [_make_cname_rr("attacker.example", lan_target), _make_a_rr(lan_target, "93.184.216.34")],
        )
        # Rejected by default (off / blacklist / whitelist without explicit allow)
        _, _, hit_denied, _, _ = _parse_response_answers(resp, expected_qname="attacker.example")
        assert hit_denied is True

        # End-to-end in DnsProxy off/blacklist/whitelist modes
        for mode, hosts in (("off", []), ("blacklist", []), ("whitelist", ["attacker.example"])):
            proxy = DnsProxy(upstream_dns="127.0.0.1", mode=mode, hosts=hosts)
            with patch.object(proxy, "forward", return_value=resp):
                out = proxy._process_query(_make_query("attacker.example"))
            assert (out[3] & 0x0F) == 3  # NXDOMAIN

        # Allowed ONLY when explicitly whitelisted
        v4, _, hit_allowed, _, _ = _parse_response_answers(
            resp,
            expected_qname="attacker.example",
            allowed_hosts=[lan_target],
        )
        assert hit_allowed is False
        assert v4 == ["93.184.216.34"]

    def test_fail_closed_on_over_64_answers_over_16_cnames_and_malformed_cname(self):
        # 1. >64 answers -> fail closed
        answers_65 = [_make_a_rr("many.example", f"93.184.216.{(i % 200) + 1}") for i in range(65)]
        resp_65 = _make_response("many.example", answers_65)
        _, _, denied_65, _, _ = _parse_response_answers(resp_65, expected_qname="many.example")
        assert denied_65 is True

        proxy = DnsProxy(upstream_dns="127.0.0.1", mode="blacklist", hosts=["evil.example"])
        with patch.object(proxy, "forward", return_value=resp_65):
            out = proxy._process_query(_make_query("many.example"))
        assert (out[3] & 0x0F) == 3  # NXDOMAIN

        # 2. >16 CNAME chain nodes -> fail closed
        chain = [_make_cname_rr("start.example", "c1.example")]
        for i in range(1, 17):
            chain.append(_make_cname_rr(f"c{i}.example", f"c{i + 1}.example"))
        chain.append(_make_a_rr("c17.example", "93.184.216.34"))
        resp_chain = _make_response("start.example", chain)
        _, _, denied_chain, _, _ = _parse_response_answers(resp_chain, expected_qname="start.example")
        assert denied_chain is True

        # 3. Malformed CNAME rdata -> fail closed
        bad_cname_rr = _encode_qname("bad.example") + struct.pack("!HHIH", 5, 1, 60, 2) + b"\x3f\x00"
        resp_bad = _make_response("bad.example", [bad_cname_rr])
        _, _, denied_bad, _, _ = _parse_response_answers(resp_bad, expected_qname="bad.example")
        assert denied_bad is True

        # 4. Truncated answer RR -> fail closed
        trunc_rr = _encode_qname("trunc.example") + struct.pack("!HHIH", 1, 1, 60, 4) + b"\x01\x02"
        resp_trunc = _make_response("trunc.example", [trunc_rr])
        _, _, denied_trunc, _, _ = _parse_response_answers(resp_trunc, expected_qname="trunc.example")
        assert denied_trunc is True

    def test_idn_punycode_normalization_in_proxy_and_control_server(self):
        assert _normalize_domain_pattern("Bücher.example.") == "xn--bcher-kva.example"
        assert _normalize_domain_pattern("*.Bücher.example") == "*.xn--bcher-kva.example"
        assert matches_pattern("xn--bcher-kva.example", "bücher.example") is True
        assert matches_pattern("sub.xn--bcher-kva.example", "*.bücher.example") is True

        proxy_bl = DnsProxy(upstream_dns="127.0.0.1", mode="blacklist", hosts=["bücher.example"])
        assert proxy_bl.should_block("xn--bcher-kva.example") is True
        assert proxy_bl.should_block("sub.xn--bcher-kva.example") is True
        assert proxy_bl.should_block("safe.example") is False

        proxy_wl = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["*.bücher.example"],
            deny_hosts=["secret.bücher.example"],
        )
        assert proxy_wl.should_block("app.xn--bcher-kva.example") is False
        assert proxy_wl.should_block("secret.xn--bcher-kva.example") is True

        ctrl = LiveNetController(
            dns_rules_file=Path("/tmp/unused-dry-run-rules.json"),
            initial_state={"dns_mode": "whitelist", "dns_hosts": ["*.bücher.example"]},
            dry_run=True,
        )
        res = ctrl.handle_request({"cmd": "dns.block", "host": "bücher.example"})
        assert res["ok"] is True
        assert ctrl.dns_hosts == []


# =============================================================================
# Live pasta/bwrap test (#244): DNS tunneling blocked end-to-end
# =============================================================================


class TestLiveWhitelistDnsTunnelingBlocked:
    """#244: End-to-end rootless pasta + bwrap test proving DNS tunneling is blocked."""

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1",
        reason="Set BUI_TEST_NETWORK=1 to exercise real rootless DNS/pasta networking",
    )
    @pytest.mark.parametrize("case", ["ip_whitelist_empty", "hostname_whitelist_empty"])
    @pytest.mark.parametrize("with_control", [False, True])
    def test_live_pasta_blocks_dns_tunneling_in_empty_and_ip_only_whitelists(
        self, untrusted_config, tmp_path, case, with_control
    ):
        host_resolv = tmp_path / "host-resolv.conf"
        host_resolv.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
        dns = read_dns_forwarding(host_resolv)

        untrusted_config.overlays = []
        if case == "ip_whitelist_empty":
            untrusted_config.network.ip_mode = "whitelist"
            untrusted_config.network.ip_cidrs = []
            untrusted_config.network.hostname_mode = "off"
            untrusted_config.network.hostname_hosts = []
        else:
            untrusted_config.network.ip_mode = "off"
            untrusted_config.network.ip_cidrs = []
            untrusted_config.network.hostname_mode = "whitelist"
            untrusted_config.network.hostname_hosts = []

        nf = untrusted_config.network_filter
        iptables, ip6tables, multicall = validate_filtering_requirements(nf)
        expect_proxy = (case == "hostname_whitelist_empty") or with_control

        probe_script = f"""
import errno, socket, struct
from pathlib import Path

expect_proxy = {expect_proxy!r}
resolver = next(
    line.split()[1]
    for line in Path("/etc/resolv.conf").read_text().splitlines()
    if line.startswith("nameserver ")
)
query = struct.pack("!6H", 0x55AA, 0x0100, 1, 0, 0, 0) + b"\\x05exfil\\x07example\\x03com\\x00" + struct.pack("!HH", 1, 1)

# 1. UDP query to configured resolver must NOT resolve
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(0.8)
    try:
        s.sendto(query, (resolver, 53))
        resp, _ = s.recvfrom(4096)
    except (TimeoutError, OSError):
        assert not expect_proxy, "Expected fast NXDOMAIN from local DNS proxy"
        print("UDP_DROPPED", flush=True)
    else:
        rcode = resp[3] & 0x0F
        ancount = struct.unpack("!H", resp[6:8])[0]
        assert rcode == 3 and ancount == 0, f"DNS leaked! rcode={{rcode}} ancount={{ancount}}"
        print("UDP_NXDOMAIN", flush=True)

# 2. TCP query to configured resolver must NOT resolve
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.settimeout(0.8)
    err = s.connect_ex((resolver, 53))
    if err != 0:
        assert not expect_proxy, f"Expected proxy TCP listener on {{resolver}}:53, got errno {{err}}"
        print("TCP_DROPPED", flush=True)
    else:
        s.sendall(struct.pack("!H", len(query)) + query)
        hdr = s.recv(2)
        assert len(hdr) == 2, f"Truncated TCP DNS response: {{hdr!r}}"
        rlen = struct.unpack("!H", hdr)[0]
        resp = s.recv(rlen)
        rcode = resp[3] & 0x0F
        ancount = struct.unpack("!H", resp[6:8])[0]
        assert rcode == 3 and ancount == 0, f"TCP DNS leaked! rcode={{rcode}} ancount={{ancount}}"
        print("TCP_NXDOMAIN", flush=True)

# 3. Direct UDP query to pasta DNS alias 169.254.53.53:53 must NEVER succeed
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(0.5)
    try:
        s.sendto(query, ("169.254.53.53", 53))
        resp, _ = s.recvfrom(4096)
        raise AssertionError(f"Direct pasta DNS alias leaked: {{resp!r}}")
    except (TimeoutError, OSError):
        print("DIRECT_ALIAS_BLOCKED", flush=True)
"""
        untrusted_config.command = ["python3", "-c", probe_script]
        work_dir = tmp_path / f"{case}_{with_control}"
        work_dir.mkdir()
        ctrl_sock = (tmp_path / f"ctrl_{case}_{with_control}.sock") if with_control else None
        wrapper = create_wrapper_script(
            nf,
            untrusted_config.build_command(),
            iptables,
            ip6tables,
            multicall,
            work_dir,
            dns_forwarding=dns,
            control_socket_path=ctrl_sock,
        )
        inner = generate_pasta_args(nf, dns_forwarding=dns) + ["--", "/bin/sh", str(wrapper)]
        fixture = Path(__file__).parent / "helpers" / "dns_server.py"
        outer = [
            "pasta", "--config-net", "--quiet",
            "-a", "192.0.2.2", "-n", "24", "-g", "192.0.2.1",
            "-a", "fd00:1::2", "-g", "fd00:1::1",
            "-t", "none", "-u", "none", "-T", "none", "-U", "none",
            "--", "/bin/sh", "-c", 'exec "$@"', "bui-dns-test",
            str(Path(sys.executable).resolve()), str(fixture), "127.0.0.53",
        ]
        drop_root = ["unshare", "--user", "--map-user", "1000", "--map-group", "1000", "--"]
        result = subprocess.run(outer + drop_root + inner, text=True, capture_output=True, timeout=45)
        assert result.returncode == 0, result.stdout + result.stderr
        assert "DIRECT_ALIAS_BLOCKED" in result.stdout
        if expect_proxy:
            assert "UDP_NXDOMAIN" in result.stdout
            assert "TCP_NXDOMAIN" in result.stdout
        else:
            assert "UDP_DROPPED" in result.stdout
            assert "TCP_DROPPED" in result.stdout
