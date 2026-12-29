"""Regression tests for Alpha2 Batch 2 security fixes (#215, #219, #220, #225, #226)."""

from __future__ import annotations

import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from bui.cli import net as net_cli
from bui.core.bwrap import BubblewrapSerializer
from bui.core.compartments import create_compartment, load_compartment
from bui.core.desktop.dbus_proxy import DEFAULT_DBUS_CALL, build_dbus_proxy_args
from bui.core.detection import find_gpu_paths
from bui.core.model import SandboxConfig
from bui.core.net.audit import (
    _is_private_ip,
    _is_private_ipv6,
    _parse_basic,
    parse_pcap,
    print_audit_summary,
)
from bui.core.net import NetControlError, PortForwardError
from bui.core.net.port_forwarder import PortForwardNotFoundError
from bui.core.runtime.registry import RunningInstance
from bui.core.seccomp_filter import (
    AF_NETLINK,
    BLOCKED_NETLINK_PROTOCOLS,
    build_seccomp_filter,
    check_seccomp,
    generate_seccomp_filter,
)


def _can_run_real_bwrap() -> bool:
    if not shutil.which("bwrap"):
        return False
    res = subprocess.run(
        ["bwrap", "--ro-bind", "/", "/", "--unshare-user", "--uid", "0", "--gid", "0", "--", "true"],
        capture_output=True,
    )
    return res.returncode == 0


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _pcap_global_header() -> bytes:
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def _pcap_record(packet: bytes) -> bytes:
    return struct.pack("<IIII", 0, 0, len(packet), len(packet)) + packet


def _eth_ipv4_udp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    eth = b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x02\x08\x00"
    udp_len = 8 + len(payload)
    udp = struct.pack(">HHHH", sport, dport, udp_len, 0) + payload
    ip_len = 20 + len(udp)
    ip = (
        struct.pack(
            ">BBHHHBBH",
            0x45,
            0,
            ip_len,
            0,
            0x4000,
            64,
            17,
            0,
        )
        + socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
    )
    return eth + ip + udp


def _eth_ipv4_tcp(dst_ip: str, src_ip: str = "192.168.1.100") -> bytes:
    eth = b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x02\x08\x00"
    ip = (
        struct.pack(">BBHHHBBH", 0x45, 0, 40, 0, 0x4000, 64, 6, 0)
        + socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
    )
    return eth + ip + b"\x00" * 20


def _build_dns_query(txid: int, name: str) -> bytes:
    import dpkt

    dns = dpkt.dns.DNS(
        id=txid,
        qr=dpkt.dns.DNS_Q,
        opcode=dpkt.dns.DNS_QUERY,
        qd=[dpkt.dns.DNS.Q(name=name, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN)],
    )
    return bytes(dns)


def _build_dns_response(txid: int, name: str, ip_str: str) -> bytes:
    import dpkt

    rr = dpkt.dns.DNS.RR(
        name=name,
        type=dpkt.dns.DNS_A,
        cls=dpkt.dns.DNS_IN,
        ttl=60,
        rdata=socket.inet_aton(ip_str),
    )
    dns = dpkt.dns.DNS(
        id=txid,
        qr=dpkt.dns.DNS_R,
        opcode=dpkt.dns.DNS_QUERY,
        qd=[dpkt.dns.DNS.Q(name=name, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN)],
        an=[rr],
    )
    return bytes(dns)


# =============================================================================
# #215: Expanded AF_NETLINK seccomp blocklist & accurate summary
# =============================================================================


class TestNetlinkExpansionAndSummary:
    def test_expanded_blocked_netlink_protocols(self):
        names = {name for name, _num in BLOCKED_NETLINK_PROTOCOLS}
        nums = {num for _name, num in BLOCKED_NETLINK_PROTOCOLS}
        expected = {
            "NETLINK_SOCK_DIAG",
            "NETLINK_XFRM",
            "NETLINK_AUDIT",
            "NETLINK_FIB_LOOKUP",
            "NETLINK_CONNECTOR",
            "NETLINK_NETFILTER",
            "NETLINK_IP6_FW",
            "NETLINK_DNRTMSG",
            "NETLINK_GENERIC",
            "NETLINK_SCSITRANSPORT",
            "NETLINK_ECRYPTFS",
            "NETLINK_RDMA",
            "NETLINK_CRYPTO",
            "NETLINK_SMC",
        }
        assert expected.issubset(names)
        assert 0 not in nums  # NETLINK_ROUTE allowed
        assert 15 not in nums  # NETLINK_KOBJECT_UEVENT allowed

    def test_pfc_blocks_all_configured_netlink_protocols_with_32bit_mask(self):
        if not check_seccomp():
            pytest.skip("libseccomp not available")

        flt = build_seccomp_filter()
        assert flt is not None
        with tempfile.TemporaryFile("w+") as tf:
            flt.export_pfc(tf)
            tf.seek(0)
            pfc = tf.read()

        assert f"$a0.lo32 == {AF_NETLINK}" in pfc
        assert "$a2.hi32 > 0" in pfc
        assert "$a2.lo32 > 15" in pfc
        for _name, proto in BLOCKED_NETLINK_PROTOCOLS:
            if proto < 15:
                assert f"$a2.lo32 == {proto}" in pfc
        assert "socketpair" in pfc

    @pytest.mark.parametrize("enable_seccomp", [False, True])
    @pytest.mark.parametrize("seccomp_strict", [False, True])
    @pytest.mark.parametrize("disable_userns", [False, True])
    def test_isolation_summary_matches_seccomp_bpf_all_8_combinations(
        self, enable_seccomp, seccomp_strict, disable_userns
    ):
        from bui.core.virtual_files import create_virtual_files

        cfg = SandboxConfig(command=["true"])
        cfg.namespace.unshare_pid = True
        cfg.namespace.enable_seccomp = enable_seccomp
        cfg.namespace.seccomp_strict = seccomp_strict
        cfg.namespace.disable_userns = disable_userns
        summary = cfg.namespace.to_summary() or ""

        has_seccomp = enable_seccomp or seccomp_strict
        if check_seccomp():
            vfiles = create_virtual_files(cfg)
            try:
                assert ("/seccomp.bpf" in vfiles.get_file_map()) is has_seccomp
            finally:
                vfiles.cleanup()

        if disable_userns:
            assert "DISABLED" in summary
            assert "ALLOWED" not in summary
        else:
            assert "ALLOWED" in summary
            if has_seccomp:
                assert "blocked by seccomp" in summary
                assert "NOT filtered" not in summary
                assert "NETLINK_NETFILTER" in summary
            else:
                assert "NOT filtered" in summary
                assert "blocked by seccomp" not in summary

    @pytest.mark.skipif(
        not _can_run_real_bwrap() or not check_seccomp(),
        reason="requires live unprivileged bwrap user namespaces and libseccomp",
    )
    def test_live_bwrap_blocks_expanded_netlink_protocols(self, tmp_path):
        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert py_bin
        bpf = generate_seccomp_filter()
        assert bpf is not None
        bpf_path = tmp_path / "seccomp.bpf"
        bpf_path.write_bytes(bpf)

        blocked_nums = [num for _name, num in BLOCKED_NETLINK_PROTOCOLS]
        probe = (
            "import ctypes, errno, socket\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "AF_NETLINK = 16\n"
            "for allowed in (0, 15):\n"
            "    s = socket.socket(AF_NETLINK, socket.SOCK_RAW, allowed)\n"
            "    s.close()\n"
            f"for blocked in {blocked_nums!r}:\n"
            "    for dom, p in ((AF_NETLINK, blocked), (AF_NETLINK | (1 << 32), blocked | (1 << 32))):\n"
            "        fd = libc.syscall(41, ctypes.c_uint64(dom), ctypes.c_uint64(socket.SOCK_RAW), ctypes.c_uint64(p))\n"
            "        err = ctypes.get_errno()\n"
            "        assert fd == -1 and err == errno.EPERM, f'socket proto={blocked} dom={dom:#x} fd={fd} err={err}'\n"
            "        sv = (ctypes.c_int * 2)()\n"
            "        rc = libc.syscall(53, ctypes.c_uint64(dom), ctypes.c_uint64(socket.SOCK_RAW), ctypes.c_uint64(p), sv)\n"
            "        err2 = ctypes.get_errno()\n"
            "        assert rc == -1 and err2 == errno.EPERM, f'socketpair proto={blocked} dom={dom:#x} rc={rc} err={err2}'\n"
            "print('OK')\n"
        )

        with bpf_path.open("rb") as bpf_fp:
            res = subprocess.run(
                [
                    "bwrap",
                    "--ro-bind", "/", "/",
                    "--dev", "/dev",
                    "--proc", "/proc",
                    "--unshare-user",
                    "--uid", "0",
                    "--gid", "0",
                    "--seccomp", str(bpf_fp.fileno()),
                    "--",
                    py_bin, "-c", probe,
                ],
                pass_fds=(bpf_fp.fileno(),),
                capture_output=True,
                text=True,
            )
        assert res.returncode == 0, res.stderr
        assert res.stdout.strip() == "OK"


# =============================================================================
# #219: Audit mode DNS anti-spoofing, bounds, IP classification, retention
# =============================================================================


class TestAuditHardening:
    @pytest.mark.parametrize(
        "ip",
        ["100.64.0.1", "255.255.255.255", "0.0.0.0", "224.0.0.1", "240.0.0.1"],
    )
    def test_ipv4_non_public_classification(self, ip):
        assert _is_private_ip(ip) is True

    @pytest.mark.parametrize(
        "ip",
        [
            "fe90::1",
            "febf::1",
            "fec0::1",
            "::",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
        ],
    )
    def test_ipv6_non_public_classification(self, ip):
        assert _is_private_ipv6(ip) is True

    @pytest.mark.parametrize("ip", ["::ffff:8.8.8.8", "2606:4700:4700::1111"])
    def test_ipv6_public_classification(self, ip):
        assert _is_private_ipv6(ip) is False

    def test_dns_spoofing_rejected_and_trusted_query_response_accepted(self, tmp_path):
        pytest.importorskip("dpkt")
        pcap = tmp_path / "dns.pcap"
        # 1. Forged unsolicited response from untrusted IP 203.0.113.5
        forged_untrusted = _eth_ipv4_udp(
            "203.0.113.5",
            "192.168.1.100",
            53,
            40001,
            _build_dns_response(0x1111, "evil.example", "1.2.3.4"),
        )
        # 2. Unmatched response even from trusted resolver (no preceding query)
        forged_unmatched = _eth_ipv4_udp(
            "127.0.0.1",
            "192.168.1.100",
            53,
            40002,
            _build_dns_response(0x2222, "spoof.example", "5.6.7.8"),
        )
        # 3. Legitimate query + response from trusted resolver 127.0.0.1
        legit_q = _eth_ipv4_udp(
            "192.168.1.100",
            "127.0.0.1",
            40003,
            53,
            _build_dns_query(0x3333, "good.example"),
        )
        legit_r = _eth_ipv4_udp(
            "127.0.0.1",
            "192.168.1.100",
            53,
            40003,
            _build_dns_response(0x3333, "good.example", "93.184.216.34"),
        )

        pcap.write_bytes(
            _pcap_global_header()
            + _pcap_record(forged_untrusted)
            + _pcap_record(forged_unmatched)
            + _pcap_record(legit_q)
            + _pcap_record(legit_r)
        )

        result = parse_pcap(pcap, trusted_dns_ips=frozenset({"127.0.0.1"}))
        assert result.untrusted_dns_responses_ignored == 2
        assert "1.2.3.4" not in result.ip_to_hostname
        assert "5.6.7.8" not in result.ip_to_hostname
        assert result.ip_to_hostname.get("93.184.216.34") == "good.example"
        assert result.dns_queries.get("good.example") == ["93.184.216.34"]

    def test_empty_trusted_dns_allowlist_fails_closed(self, tmp_path):
        pytest.importorskip("dpkt")
        pcap = tmp_path / "empty-allowlist.pcap"
        legit_q = _eth_ipv4_udp(
            "192.168.1.100",
            "127.0.0.1",
            40003,
            53,
            _build_dns_query(0x3333, "good.example"),
        )
        legit_r = _eth_ipv4_udp(
            "127.0.0.1",
            "192.168.1.100",
            53,
            40003,
            _build_dns_response(0x3333, "good.example", "93.184.216.34"),
        )
        pcap.write_bytes(_pcap_global_header() + _pcap_record(legit_q) + _pcap_record(legit_r))
        result = parse_pcap(pcap, trusted_dns_ips=frozenset())
        assert result.untrusted_dns_responses_ignored == 1
        assert result.ip_to_hostname == {}

    def test_pending_queries_fifo_eviction_preserves_recent_attribution(self, tmp_path):
        pytest.importorskip("dpkt")
        pcap = tmp_path / "fifo.pcap"
        records = b""
        for idx in range(3):
            records += _pcap_record(
                _eth_ipv4_udp(
                    "192.168.1.100",
                    "127.0.0.1",
                    41000 + idx,
                    53,
                    _build_dns_query(0x1000 + idx, f"dummy{idx}.example"),
                )
            )
        records += _pcap_record(
            _eth_ipv4_udp(
                "192.168.1.100",
                "127.0.0.1",
                42000,
                53,
                _build_dns_query(0x4444, "recent.example"),
            )
        )
        records += _pcap_record(
            _eth_ipv4_udp(
                "127.0.0.1",
                "192.168.1.100",
                53,
                42000,
                _build_dns_response(0x4444, "recent.example", "93.184.216.34"),
            )
        )
        pcap.write_bytes(_pcap_global_header() + records)
        result = parse_pcap(pcap, trusted_dns_ips=frozenset({"127.0.0.1"}), max_entries=2)
        assert result.ip_to_hostname.get("93.184.216.34") == "recent.example"
        assert result.untrusted_dns_responses_ignored == 0

    def test_pcap_bounds_truncate_and_warn(self, tmp_path, capsys):
        pcap = tmp_path / "many.pcap"
        pkts = b"".join(_pcap_record(_eth_ipv4_tcp(f"8.8.{i}.1")) for i in range(1, 10))
        pcap.write_bytes(_pcap_global_header() + pkts)

        # max_packets bound (dpkt path)
        res_pkts = parse_pcap(pcap, max_packets=3)
        assert res_pkts.truncated is True
        assert "packet limit" in res_pkts.truncation_reason
        assert res_pkts.packets_processed == 3

        # max_entries bound (dpkt path)
        res_entries = parse_pcap(pcap, max_entries=2)
        assert res_entries.truncated is True
        assert "unique IP" in res_entries.truncation_reason
        assert len(res_entries.dest_ips) == 2

        # max_pcap_bytes bound (_parse_basic path)
        res_bytes = _parse_basic(pcap, max_pcap_bytes=120)
        assert res_bytes.truncated is True
        assert "byte limit" in res_bytes.truncation_reason

        res_pkts.untrusted_dns_responses_ignored = 2
        print_audit_summary(res_pkts, pcap)
        out = capsys.readouterr().out
        assert "WARNING: Audit analysis truncated" in out
        assert "Ignored 2 untrusted/unmatched DNS response" in out

    def test_detached_audit_retains_default_pcap_and_cleans_helpers(self, tmp_path, monkeypatch):
        from bui.core.net import pasta_exec

        cfg = SandboxConfig(command=["true"])
        cfg.network.network_mode = "audit"
        cfg.network.bind_resolv_conf = False

        audit_tmp = tmp_path / "bui-audit-fake"
        audit_tmp.mkdir()
        captured: dict = {}

        def _fake_detached(cmd, **kwargs):
            captured["cmd"] = cmd
            captured.update(kwargs)
            return 0

        monkeypatch.setattr(pasta_exec.tempfile, "mkdtemp", lambda prefix="": str(audit_tmp))
        monkeypatch.setattr(
            pasta_exec,
            "validate_filtering_requirements",
            lambda _f: ("/sbin/iptables", "/sbin/ip6tables", False),
        )
        monkeypatch.setattr(pasta_exec, "generate_pasta_args", lambda *_a, **_k: ["pasta"])
        monkeypatch.setattr(pasta_exec, "_run_detached", _fake_detached)

        rc = pasta_exec.execute_with_audit(
            cfg, None, lambda *_: ["bwrap", "--", "true"], detach=True, quiet=True, log_path=tmp_path / "launch.log"
        )
        assert rc == 0
        cleanup = captured.get("cleanup_paths", ())
        assert str(audit_tmp) not in cleanup
        assert str(audit_tmp / "audit-wrapper.sh") in cleanup
        assert str(audit_tmp / "audit.pcap") not in cleanup
        details = "\n".join(captured.get("log_details", ()))
        assert "retained on exit" in details
        assert str(audit_tmp / "audit.pcap") in details

    def test_detached_audit_with_explicit_pcap_cleans_tmp_dir(self, tmp_path, monkeypatch):
        from bui.core.net import pasta_exec

        from unittest.mock import PropertyMock

        explicit_pcap = tmp_path / "custom.pcap"
        cfg = SandboxConfig(command=["true"])
        cfg.network.network_mode = "audit"
        cfg.network.bind_resolv_conf = False
        nf = cfg.network_filter
        nf.audit.pcap_path = explicit_pcap

        audit_tmp = tmp_path / "bui-audit-explicit"
        audit_tmp.mkdir()
        captured: dict = {}

        def _fake_detached(cmd, **kwargs):
            captured.update(kwargs)
            return 0

        monkeypatch.setattr(pasta_exec.tempfile, "mkdtemp", lambda prefix="": str(audit_tmp))
        monkeypatch.setattr(
            pasta_exec,
            "validate_filtering_requirements",
            lambda _f: ("/sbin/iptables", "/sbin/ip6tables", False),
        )
        monkeypatch.setattr(pasta_exec, "generate_pasta_args", lambda *_a, **_k: ["pasta"])
        monkeypatch.setattr(pasta_exec, "_run_detached", _fake_detached)

        with patch.object(SandboxConfig, "network_filter", new_callable=PropertyMock, return_value=nf):
            rc = pasta_exec.execute_with_audit(
                cfg, None, lambda *_: ["bwrap", "--", "true"], detach=True, quiet=True
            )
        assert rc == 0
        assert str(audit_tmp) in captured.get("cleanup_paths", ())

    def test_clean_temp_files_skips_retained_audit_captures(self, tmp_path, capsys):
        from bui.core.fileutils import clean_temp_files

        fake_tmp = tmp_path / "tmp"
        fake_tmp.mkdir()
        retained = fake_tmp / "bui-audit-keep"
        retained.mkdir(mode=0o700)
        (retained / "audit.pcap").write_bytes(b"pcap")
        stale = fake_tmp / "bui-audit-empty"
        stale.mkdir(mode=0o700)

        clean_temp_files(tmp_dir=fake_tmp, running_dir=tmp_path / "run")
        out = capsys.readouterr().out
        assert retained.exists()
        assert (retained / "audit.pcap").exists()
        assert "retained audit capture" in out
        assert not stale.exists()

    def test_detached_audit_without_log_prints_notice_to_stderr(self, tmp_path, monkeypatch, capsys):
        from bui.core.net import pasta_exec

        cfg = SandboxConfig(command=["true"])
        cfg.network.network_mode = "audit"
        cfg.network.bind_resolv_conf = False
        audit_tmp = tmp_path / "bui-audit-nolog"
        audit_tmp.mkdir()

        monkeypatch.setattr(pasta_exec.tempfile, "mkdtemp", lambda prefix="": str(audit_tmp))
        monkeypatch.setattr(
            pasta_exec,
            "validate_filtering_requirements",
            lambda _f: ("/sbin/iptables", "/sbin/ip6tables", False),
        )
        monkeypatch.setattr(pasta_exec, "generate_pasta_args", lambda *_a, **_k: ["pasta"])
        monkeypatch.setattr(pasta_exec, "_run_detached", lambda *_a, **_k: 0)

        rc = pasta_exec.execute_with_audit(
            cfg, None, lambda *_: ["bwrap", "--", "true"], detach=True, quiet=False, log_path=None, max_pcap_bytes=4096
        )
        assert rc == 0
        err = capsys.readouterr().err
        assert str(audit_tmp / "audit.pcap") in err
        assert "4.0 KB" in err
        assert "without an automatic exit summary" in err

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1" or not shutil.which("pasta"),
        reason="requires BUI_TEST_NETWORK=1 and pasta",
    )
    def test_live_pasta_audit_enforces_recording_byte_cap_and_private_modes(self, tmp_path):
        import stat
        from bui.core.net.pasta_exec import _make_audit_pasta_preexec

        cap_dir = tmp_path / "bui-audit-cap"
        cap_dir.mkdir(mode=0o700)
        pcap = cap_dir / "audit.pcap"
        cap_bytes = 2048
        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert py_bin

        proc = subprocess.Popen(
            [
                "pasta",
                "--config-net", "--foreground", "--quiet", "--no-splice",
                "-a", "192.0.2.2", "-n", "24", "-g", "192.0.2.1",
                "--pcap", str(pcap),
                "-t", "none", "-u", "none", "-T", "none", "-U", "none",
                "--",
                py_bin, "-c",
                "import socket, time\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                "for _ in range(40):\n"
                "    s.sendto(b'x' * 500, ('192.0.2.1', 9999))\n"
                "    time.sleep(0.01)\n",
            ],
            preexec_fn=_make_audit_pasta_preexec(cap_bytes),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        max_seen = 0
        while proc.poll() is None:
            if pcap.exists():
                max_seen = max(max_seen, pcap.stat().st_size)
            time.sleep(0.02)
        assert proc.returncode == 0
        assert pcap.exists()
        assert max_seen <= cap_bytes
        assert pcap.stat().st_size <= cap_bytes
        assert stat.S_IMODE(cap_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(pcap.stat().st_mode) == 0o600

        res = parse_pcap(pcap, max_pcap_bytes=cap_bytes)
        assert res.truncated is True
        assert "partial capture" in res.truncation_reason

    def test_max_pcap_bytes_persists_validates_and_backs_network_filter(self, tmp_path):
        """Regression (#219): max_pcap_bytes persists in profile JSON, validates strictly, and stays synced on network_filter."""
        from bui.core.profiles import Profile, ProfileValidationError, validate_config

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.network_mode = "audit"
        cfg.network.share_net = True
        cfg.network_filter.audit.max_pcap_bytes = 2048
        # Fresh property access must retain the mutated value
        assert cfg.network.max_pcap_bytes == 2048
        assert cfg.network_filter.audit.max_pcap_bytes == 2048

        profile_path = tmp_path / "audit-cap.json"
        Profile(profile_path).save(cfg)
        reloaded, _ = Profile(profile_path).load(["/bin/true"])
        assert reloaded.network.max_pcap_bytes == 2048
        assert reloaded.network_filter.audit.max_pcap_bytes == 2048

        # Invalid values fail validation strictly
        for bad in (0, -1, True, False, "128"):
            bad_cfg = SandboxConfig(command=["/bin/true"])
            bad_cfg.network.max_pcap_bytes = bad  # type: ignore[assignment]
            with pytest.raises(ProfileValidationError, match="max_pcap_bytes"):
                validate_config(bad_cfg)

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1"
        or not shutil.which("pasta")
        or not shutil.which("bwrap"),
        reason="requires BUI_TEST_NETWORK=1, pasta, and bwrap",
    )
    @pytest.mark.parametrize("compact_header", [False, True])
    def test_live_shell_launch_carries_profile_max_pcap_bytes(
        self, tmp_path, monkeypatch, capsys, compact_header
    ):
        """Regression (#219): normal shell launch announces, enforces, and analyzes saved profile max_pcap_bytes."""
        import json as _json
        from bui.core import launch
        from bui.core.compartments import create_compartment
        from bui.core.profiles import Profile

        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir(mode=0o700)
        comp_root = tmp_path / "compartments"
        cap_bytes = 256

        from bui.core.model import BoundDirectory

        profile_path = profiles_dir / "audit-small.json"
        cfg = SandboxConfig(command=["/usr/bin/true"])
        for sys_dir in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
            if Path(sys_dir).exists():
                cfg.bound_dirs.append(BoundDirectory(path=Path(sys_dir), readonly=True))
        cfg.network.share_net = True
        cfg.network.network_mode = "audit"
        cfg.network.bind_resolv_conf = False
        cfg.network.max_pcap_bytes = cap_bytes
        Profile(profile_path).save(cfg)
        raw = _json.loads(profile_path.read_text(encoding="utf-8"))
        assert raw["_network_group"]["_values"]["max_pcap_bytes"] == cap_bytes

        create_compartment(
            "audit-e2e",
            policy="audit-small",
            compact_header=compact_header,
            base_dir=comp_root,
        )

        # Redirect temp audit captures into tmp_path so we can inspect the retained pcap cleanly
        monkeypatch.setattr(launch, "BUI_PROFILES_DIR", profiles_dir)
        monkeypatch.setattr("bui.core.profiles.BUI_PROFILES_DIR", profiles_dir)
        orig_mkdtemp = tempfile.mkdtemp
        created_dirs: list[Path] = []

        def _tracked_mkdtemp(prefix="", suffix="", dir=None):
            d = orig_mkdtemp(prefix=prefix, suffix=suffix, dir=str(tmp_path) if prefix == "bui-audit-" else dir)
            if prefix == "bui-audit-":
                created_dirs.append(Path(d))
            return d

        monkeypatch.setattr("bui.core.net.pasta_exec.tempfile.mkdtemp", _tracked_mkdtemp)
        from bui.core.net import pasta_args as _pasta_args

        orig_gen = _pasta_args.generate_pasta_args

        def _dummy_route_pasta_args(*args, **kwargs):
            return [*orig_gen(*args, **kwargs), "-a", "192.0.2.2", "-n", "24", "-g", "192.0.2.1"]

        monkeypatch.setattr("bui.core.net.pasta_exec.generate_pasta_args", _dummy_route_pasta_args)

        py_cmd = [
            "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3"),
            "-c",
            "import socket, time\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            "for _ in range(15):\n"
            "    try: s.sendto(b'x' * 300, ('192.0.2.1', 9999))\n"
            "    except OSError: pass\n"
            "    time.sleep(0.01)\n",
        ]
        with pytest.raises(SystemExit) as exc:
            launch.run_compartment_command(
                "audit-e2e",
                py_cmd,
                bind_cwd=False,
                use_pty=False,
                quiet=False,
                no_secrets=True,
                base_dir=comp_root,
            )
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "256 B" in out
        assert "100.0 MB" not in out
        assert created_dirs, "expected audit capture directory to be created"
        pcap = created_dirs[0] / "audit.pcap"
        assert pcap.exists()
        assert pcap.stat().st_size <= cap_bytes


# =============================================================================
# #220: Narrow default GPU mounts
# =============================================================================


class TestScopedGpuMounts:
    def test_find_gpu_paths_excludes_card_nodes_and_broad_sysfs(self, tmp_path):
        fake_render = Path("/dev/dri/renderD128")
        fake_card = Path("/dev/dri/card1")

        def _fake_glob(self, pattern):
            if str(self) == "/dev/dri":
                if pattern == "renderD*":
                    return [fake_render]
                if pattern == "card*":
                    return [fake_card]
            return []

        def _fake_stat(p):
            if str(p) == "/dev/dri/renderD128":
                return SimpleNamespace(st_mode=0o020660, st_rdev=os.makedev(226, 128))
            if str(p) == "/dev/dri/card1":
                return SimpleNamespace(st_mode=0o020660, st_rdev=os.makedev(226, 1))
            raise FileNotFoundError(p)

        existing = {
            "/sys/dev/char/226:128",
            "/sys/dev/char/226:1",
            "/sys/class/drm/renderD128",
            "/sys/class/drm/renderD128/device",
            "/sys/class/drm/card1",
            "/sys/class/drm/card1/device",
            "/sys/devices/pci0000:00/0000:00:02.0",
        }
        resolved = {
            "/sys/devices": Path("/sys/devices"),
            "/sys/class/drm/renderD128/device": Path("/sys/devices/pci0000:00/0000:00:02.0"),
            "/sys/class/drm/renderD128": Path("/sys/devices/pci0000:00/0000:00:02.0/drm/renderD128"),
            "/sys/class/drm/card1/device": Path("/sys/devices/pci0000:00/0000:00:02.0"),
            "/sys/class/drm/card1": Path("/sys/devices/pci0000:00/0000:00:02.0/drm/card1"),
        }

        with (
            patch.object(Path, "is_dir", autospec=True, side_effect=lambda self: str(self) == "/dev/dri"),
            patch.object(Path, "glob", autospec=True, side_effect=_fake_glob),
            patch.object(Path, "exists", autospec=True, side_effect=lambda self: str(self) in existing),
            patch.object(
                Path, "resolve", autospec=True, side_effect=lambda self: resolved.get(str(self), self)
            ),
            patch("bui.core.detection.os.stat", side_effect=_fake_stat),
        ):
            devs, sys_ro = find_gpu_paths()
            assert devs == ["/dev/dri/renderD128"]
            assert "/dev/dri" not in devs
            assert "/dev/dri/card1" not in devs
            assert "/sys/dev/char/226:128" in sys_ro
            assert "/sys/class/drm/renderD128" in sys_ro
            assert "/sys/devices/pci0000:00/0000:00:02.0" in sys_ro
            assert "/sys/bus/pci" not in sys_ro
            assert "/sys/dev/char" not in sys_ro
            assert "/sys/class/drm" not in sys_ro

            devs_with_cards, _ = find_gpu_paths(include_card_nodes=True)
            assert devs_with_cards == ["/dev/dri/renderD128", "/dev/dri/card1"]

            cfg = SandboxConfig(command=["app"])
            cfg.desktop.allow_gpu = True
            with (
                patch(
                    "bui.core.model.serializers.os.path.islink",
                    side_effect=lambda p: p in ("/sys/dev/char/226:128", "/sys/class/drm/renderD128"),
                ),
                patch(
                    "bui.core.model.serializers.os.readlink",
                    return_value="../../devices/pci0000:00/0000:00:02.0/drm/renderD128",
                ),
            ):
                args = BubblewrapSerializer(cfg).serialize()
            triples = list(zip(args, args[1:], args[2:]))
            assert ("--dev-bind", "/dev/dri/renderD128", "/dev/dri/renderD128") in triples
            assert (
                "--symlink",
                "../../devices/pci0000:00/0000:00:02.0/drm/renderD128",
                "/sys/dev/char/226:128",
            ) in triples
            assert (
                "--symlink",
                "../../devices/pci0000:00/0000:00:02.0/drm/renderD128",
                "/sys/class/drm/renderD128",
            ) in triples
            assert (
                "--ro-bind",
                "/sys/devices/pci0000:00/0000:00:02.0",
                "/sys/devices/pci0000:00/0000:00:02.0",
            ) in triples
            assert ("--dev-bind", "/dev/dri", "/dev/dri") not in triples
            assert ("--ro-bind", "/sys/bus/pci", "/sys/bus/pci") not in triples

    @pytest.mark.skipif(
        not _can_run_real_bwrap(),
        reason="requires live unprivileged bwrap user namespaces",
    )
    def test_live_bwrap_gpu_sysfs_symlinks_resolve(self):
        devs, _sys_ro = find_gpu_paths()
        if not devs:
            pytest.skip("no host GPU render node (/dev/dri/renderD*) available")
        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert py_bin
        st = os.stat(devs[0])
        maj, min_ = os.major(st.st_rdev), os.minor(st.st_rdev)

        cfg = SandboxConfig(command=[py_bin, "-c", (
            "import os, pathlib\n"
            "dri = sorted(p.name for p in pathlib.Path('/dev/dri').iterdir())\n"
            "assert dri and all(n.startswith('renderD') for n in dri), dri\n"
            "assert not pathlib.Path('/sys/bus/pci').exists()\n"
            f"dev = os.path.realpath('/sys/dev/char/{maj}:{min_}/device')\n"
            "assert dev.startswith('/sys/devices/'), dev\n"
            "uevent = pathlib.Path(dev) / 'uevent'\n"
            "assert uevent.is_file() and uevent.read_text()\n"
            "vendor = pathlib.Path(dev) / 'vendor'\n"
            "if vendor.exists():\n"
            "    assert vendor.read_text().strip()\n"
            "print('OK')\n"
        )])
        cfg.desktop.allow_gpu = True
        sys_binds: list[str] = []
        for p in ("/usr", "/lib", "/lib64", "/bin", "/sbin"):
            if os.path.islink(p):
                sys_binds.extend(["--symlink", os.readlink(p), p])
            elif os.path.isdir(p):
                sys_binds.extend(["--ro-bind", p, p])
        cmd = BubblewrapSerializer(cfg).serialize()
        cmd = [cmd[0], *sys_binds, *cmd[1:]]
        res = subprocess.run(cmd, capture_output=True, text=True)
        assert res.returncode == 0, res.stderr
        assert res.stdout.strip() == "OK"


# =============================================================================
# #225: Distinguish static pasta -t forwards in `bui net unexpose` & `ports`
# =============================================================================


class TestStaticPastaUnexpose:
    def _make_inst(self, tmp_path: Path, iid: str = "inst-1", comp: str = "web", sock: str | None = "ok") -> RunningInstance:
        return RunningInstance(
            instance_id=iid,
            root_pid=os.getpid(),
            compartment=comp,
            command=["true"],
            network_mode="filtered",
            net_control_socket=str(tmp_path / f"{iid}.sock") if sock else None,
        )

    def test_unexpose_static_only_warns_and_exits_nonzero(self, tmp_path, capsys):
        comp_root = tmp_path / "compartments"
        comp = create_compartment("web", policy="ai-cli", color="blue", base_dir=comp_root)
        from bui.core.compartments.storage import save_compartment

        comp.network.expose_ports = ["9090"]
        save_compartment(comp, base_dir=comp_root)

        inst = self._make_inst(tmp_path)
        mock_ctrl = MagicMock()
        mock_ctrl.status.return_value = {"ports": {"static_expose_ports": [9090]}}

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "unexpose_instance_port", side_effect=PortForwardError("not found")),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
        ):
            with pytest.raises(SystemExit) as exc:
                net_cli.handle_net_command(
                    ["unexpose", "web", "9090", "--persist"],
                    running_dir=tmp_path,
                    base_dir=comp_root,
                )
        assert exc.value.code == 2
        captured = capsys.readouterr()
        assert "removed from compartment" in captured.out
        assert "static pasta forward" in captured.err
        assert "stop/restart" in captured.err
        assert load_compartment("web", base_dir=comp_root).network.expose_ports == []

    def test_unexpose_mixed_dynamic_and_static_exits_nonzero(self, tmp_path, capsys):
        inst = self._make_inst(tmp_path)
        mock_ctrl = MagicMock()
        mock_ctrl.status.return_value = {"ports": {"static_expose_ports": ["127.0.0.1:9090:9090"]}}

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "unexpose_instance_port", return_value=[{"sandbox_port": 9090}]),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
        ):
            with pytest.raises(SystemExit) as exc:
                net_cli.handle_net_command(
                    ["unexpose", "web", "9090"],
                    running_dir=tmp_path,
                    base_dir=tmp_path / "comp",
                )
        assert exc.value.code == 2
        captured = capsys.readouterr()
        assert "stopped 1 live forward(s)" in captured.out
        assert "still open as a launch-time static pasta forward" in captured.err

    def test_unexpose_unreachable_controller_exits_nonzero(self, tmp_path, capsys):
        inst = self._make_inst(tmp_path)
        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "unexpose_instance_port", side_effect=PortForwardNotFoundError("not found")),
            patch.object(
                net_cli,
                "connect_instance_net_control",
                side_effect=NetControlError("socket refused"),
            ),
        ):
            with pytest.raises(SystemExit) as exc:
                net_cli.handle_net_command(
                    ["unexpose", "web", "9090"],
                    running_dir=tmp_path,
                    base_dir=tmp_path / "comp",
                )
        assert exc.value.code == 2
        assert "Could not verify" in capsys.readouterr().err

    def test_unexpose_full_mode_without_control_socket_exits_zero(self, tmp_path, capsys):
        comp_root = tmp_path / "compartments"
        comp = create_compartment("hostnet", policy="ai-cli", color="blue", base_dir=comp_root)
        from bui.core.compartments.storage import save_compartment

        comp.network.expose_ports = ["9090"]
        save_compartment(comp, base_dir=comp_root)

        inst = RunningInstance(
            instance_id="full-1",
            root_pid=os.getpid(),
            compartment="hostnet",
            command=["true"],
            network_mode="full",
            net_control_socket=None,
        )
        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "unexpose_instance_port", side_effect=PortForwardNotFoundError("not found")),
        ):
            net_cli.handle_net_command(
                ["unexpose", "hostnet", "9090", "--persist"],
                running_dir=tmp_path,
                base_dir=comp_root,
            )
        captured = capsys.readouterr()
        assert "removed from compartment" in captured.out
        assert captured.err == ""
        assert load_compartment("hostnet", base_dir=comp_root).network.expose_ports == []

    def test_ports_table_lists_orphan_static_forwards(self, tmp_path, capsys):
        inst = self._make_inst(tmp_path)
        mock_ctrl = MagicMock()
        mock_ctrl.status.return_value = {"ports": {"static_expose_ports": [9090]}}

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "inspect_instance", return_value=SimpleNamespace(pids=[])),
            patch.object(net_cli, "inspect_instance_ports", return_value=[]),
            patch.object(net_cli, "list_instance_forwards", return_value=[]),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
        ):
            net_cli.handle_net_command(["ports", "web"], running_dir=tmp_path, base_dir=tmp_path)

        out = capsys.readouterr().out
        assert "sandbox:9090" in out
        assert "static, restart to remove" in out

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1" or not shutil.which("pasta"),
        reason="requires BUI_TEST_NETWORK=1 and pasta",
    )
    def test_live_pasta_static_forward_stays_open_until_restart(self, tmp_path, capsys):
        port = _free_tcp_port()
        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert py_bin
        comp_root = tmp_path / "compartments"
        comp = create_compartment("livestatic", policy="ai-cli", color="blue", base_dir=comp_root)
        from bui.core.compartments.storage import save_compartment

        comp.network.expose_ports = [f"127.0.0.1:{port}:{port}"]
        save_compartment(comp, base_dir=comp_root)

        srv_code = (
            "import socket\n"
            f"s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
            f"s.bind(('127.0.0.1', {port})); s.listen(5)\n"
            "while True:\n"
            "    c, _ = s.accept(); c.sendall(b'ok'); c.close()\n"
        )
        proc = subprocess.Popen(
            [
                "pasta",
                "--config-net",
                "--foreground",
                "--quiet",
                "--map-host-loopback", "none",
                "--host-lo-to-ns-lo",
                "-t", f"127.0.0.1/{port}",
                "-u", "none",
                "-T", "none",
                "-U", "none",
                "--",
                py_bin, "-c", srv_code,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 5.0
            connected = False
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.3) as c:
                        if c.recv(2) == b"ok":
                            connected = True
                            break
                except OSError:
                    time.sleep(0.05)
            assert connected, f"pasta static forward on port {port} did not come up"

            inst = self._make_inst(tmp_path, iid="live-1", comp="livestatic")
            mock_ctrl = MagicMock()
            mock_ctrl.status.return_value = {
                "ports": {"static_expose_ports": [f"127.0.0.1:{port}:{port}"]}
            }
            with (
                patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
                patch.object(net_cli, "unexpose_instance_port", side_effect=PortForwardError("not found")),
                patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
            ):
                with pytest.raises(SystemExit) as exc:
                    net_cli.handle_net_command(
                        ["unexpose", "livestatic", str(port), "--persist"],
                        running_dir=tmp_path,
                        base_dir=comp_root,
                    )
            assert exc.value.code == 2
            assert load_compartment("livestatic", base_dir=comp_root).network.expose_ports == []

            # Still listening until pasta restarts
            with socket.create_connection(("127.0.0.1", port), timeout=0.5) as c:
                assert c.recv(2) == b"ok"

            # With missing controller + listening row, `bui net ports` must say unknown (NOT 'not exposed')
            from bui.core.runtime.ports import ListeningPort

            inst_no_ctrl = self._make_inst(tmp_path, iid="live-noctrl", comp="livestatic", sock=None)
            lp = ListeningPort(
                proto="tcp",
                address="127.0.0.1",
                port=port,
                inode=1,
                instance_id=inst_no_ctrl.instance_id,
                network_mode="filtered",
                pid=123,
                ns_pid=1,
                process_name="srv",
                cmdline="srv",
            )
            with (
                patch.object(net_cli, "get_running_instances_for", return_value=[inst_no_ctrl]),
                patch.object(net_cli, "inspect_instance", return_value=SimpleNamespace(pids=[123])),
                patch.object(net_cli, "inspect_instance_ports", return_value=[lp]),
                patch.object(net_cli, "list_instance_forwards", return_value=[]),
            ):
                net_cli.handle_net_command(["ports", "livestatic"], running_dir=tmp_path, base_dir=comp_root)
            cap_nc = capsys.readouterr()
            assert "not exposed" not in cap_nc.out
            assert "unknown (static unavailable)" in cap_nc.out
            assert "unavailable" in cap_nc.err
            with socket.create_connection(("127.0.0.1", port), timeout=0.5) as c:
                assert c.recv(2) == b"ok"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)

        # After pasta stops (restart without removed persisted port), host port is closed
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=0.3)

    def test_ports_displays_both_live_and_static_mappings_and_reports_unavailable_state(self, tmp_path, capsys):
        import json as _json

        inst = self._make_inst(tmp_path)
        mock_ctrl = MagicMock()
        mock_ctrl.status.return_value = {"ports": {"static_expose_ports": ["127.0.0.1:9010:9000"]}}
        live_fwds = [{"host_addr": "127.0.0.1", "host_port": 9020, "host_label": "127.0.0.1:9020", "sandbox_port": 9000}]

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "inspect_instance", return_value=SimpleNamespace(pids=[])),
            patch.object(net_cli, "inspect_instance_ports", return_value=[]),
            patch.object(net_cli, "list_instance_forwards", return_value=live_fwds),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
        ):
            net_cli.handle_net_command(["ports", "web"], running_dir=tmp_path, base_dir=tmp_path)
        out = capsys.readouterr().out
        assert "9010" in out
        assert "9020" in out
        assert "(live)" in out
        assert "(static" in out

        # Unavailable controller with no other rows must warn and report in JSON
        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "inspect_instance", return_value=SimpleNamespace(pids=[])),
            patch.object(net_cli, "inspect_instance_ports", return_value=[]),
            patch.object(net_cli, "list_instance_forwards", return_value=[]),
            patch.object(net_cli, "connect_instance_net_control", side_effect=NetControlError("refused")),
        ):
            net_cli.handle_net_command(["ports", "web"], running_dir=tmp_path, base_dir=tmp_path)
        captured = capsys.readouterr()
        assert "No listening ports or active forwards" not in captured.out
        assert "unavailable" in captured.err

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "inspect_instance", return_value=SimpleNamespace(pids=[])),
            patch.object(net_cli, "inspect_instance_ports", return_value=[]),
            patch.object(net_cli, "list_instance_forwards", return_value=[]),
            patch.object(net_cli, "connect_instance_net_control", side_effect=NetControlError("refused")),
        ):
            net_cli.handle_net_command(["ports", "web", "--json"], running_dir=tmp_path, base_dir=tmp_path)
        data = _json.loads(capsys.readouterr().out)
        assert data[0]["static_state"] == "unavailable"
        assert "refused" in data[0]["static_error"]

        # Listening row + unavailable controller must print unknown (NOT 'not exposed')
        from bui.core.runtime.ports import ListeningPort

        lp = ListeningPort(
            proto="tcp",
            address="127.0.0.1",
            port=9000,
            inode=1,
            instance_id=inst.instance_id,
            network_mode="filtered",
            pid=123,
            ns_pid=1,
            process_name="srv",
            cmdline="srv",
        )
        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "inspect_instance", return_value=SimpleNamespace(pids=[123])),
            patch.object(net_cli, "inspect_instance_ports", return_value=[lp]),
            patch.object(net_cli, "list_instance_forwards", return_value=[]),
            patch.object(net_cli, "connect_instance_net_control", side_effect=NetControlError("refused")),
        ):
            net_cli.handle_net_command(["ports", "web"], running_dir=tmp_path, base_dir=tmp_path)
        cap_lp = capsys.readouterr()
        assert "not exposed" not in cap_lp.out
        assert "unknown (static unavailable)" in cap_lp.out
        assert "unavailable" in cap_lp.err

    def test_unexpose_multi_instance_preserves_second_forwarder_timeout(self, tmp_path, capsys):
        inst1 = self._make_inst(tmp_path, iid="inst-1")
        inst2 = self._make_inst(tmp_path, iid="inst-2")
        mock_ctrl = MagicMock()
        mock_ctrl.status.return_value = {"ports": {"static_expose_ports": []}}

        def _fake_unexpose(inst, **_kw):
            if inst.instance_id == "inst-1":
                return [{"sandbox_port": 9090}]
            raise PortForwardError("timed out contacting forwarder")

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst1, inst2]),
            patch.object(net_cli, "unexpose_instance_port", side_effect=_fake_unexpose),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
        ):
            with pytest.raises(SystemExit) as exc:
                net_cli.handle_net_command(["unexpose", "web", "9090"], running_dir=tmp_path, base_dir=tmp_path)
        assert exc.value.code == 2
        captured = capsys.readouterr()
        assert "stopped 1 live forward(s)" in captured.out
        assert "inst-2" in captured.err
        assert "timed out" in captured.err

    def test_unexpose_transport_timeout_does_not_fallback_to_host_port(self, tmp_path, capsys):
        """Regression (#225): a transport error on sandbox_port must not fall back to host_port and claim success."""
        inst = self._make_inst(tmp_path, iid="inst-timeout")
        mock_ctrl = MagicMock()
        mock_ctrl.status.return_value = {"ports": {"static_expose_ports": []}}
        calls: list[dict] = []

        def _fake_unexpose(_inst, **kw):
            calls.append(dict(kw))
            if kw.get("sandbox_port") is not None:
                raise PortForwardError("timed out contacting forwarder")
            # Simulate P->P listener that would succeed on host_port fallback while Q->P stays open
            return [{"host_port": kw.get("host_port"), "sandbox_port": kw.get("host_port")}]

        with (
            patch.object(net_cli, "get_running_instances_for", return_value=[inst]),
            patch.object(net_cli, "unexpose_instance_port", side_effect=_fake_unexpose),
            patch.object(net_cli, "connect_instance_net_control", return_value=mock_ctrl),
        ):
            with pytest.raises(SystemExit) as exc:
                net_cli.handle_net_command(["unexpose", "web", "8080"], running_dir=tmp_path, base_dir=tmp_path)
        assert exc.value.code == 2
        assert len(calls) == 1
        assert calls[0].get("sandbox_port") == 8080
        assert calls[0].get("host_port") is None
        captured = capsys.readouterr()
        assert "stopped " not in captured.out
        assert "Could not check or stop live port forwarder" in captured.err
        assert "timed out" in captured.err

    def test_execute_with_pasta_excludes_skipped_busy_port_from_control_state(self, tmp_path, monkeypatch):
        import json as _json
        from bui.core.net import pasta_exec

        busy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        busy_sock.bind(("127.0.0.1", 0))
        busy_sock.listen(1)
        busy_port = int(busy_sock.getsockname()[1])
        free_port = _free_tcp_port()
        try:
            cfg = SandboxConfig(command=["true"])
            cfg.network.share_net = True
            cfg.network.network_mode = "filter"
            cfg.network.bind_resolv_conf = False
            cfg.network.expose_ports = [f"127.0.0.1:{busy_port}:{busy_port}", f"127.0.0.1:{free_port}:{free_port}"]

            net_tmp = tmp_path / "bui-net-busy"
            net_tmp.mkdir()
            ctrl_sock = tmp_path / "net.sock"
            monkeypatch.setattr(pasta_exec.tempfile, "mkdtemp", lambda prefix="": str(net_tmp))
            monkeypatch.setattr(pasta_exec, "pasta_supports_scoped_auto", lambda: False)
            monkeypatch.setattr(
                pasta_exec,
                "validate_filtering_requirements",
                lambda _f: ("/sbin/iptables", "/sbin/ip6tables", False),
            )
            captured_state: dict = {}

            def _capture_run(*_a, **_k):
                state_file = net_tmp / "net_state.json"
                if state_file.exists():
                    captured_state.update(_json.loads(state_file.read_text(encoding="utf-8")))
                return 0

            monkeypatch.setattr(pasta_exec, "_run_without_pty", _capture_run)
            monkeypatch.setattr(pasta_exec, "_run_with_pty", _capture_run)

            pasta_exec.execute_with_pasta(
                cfg,
                None,
                lambda *_: ["bwrap", "--", "true"],
                quiet=True,
                net_control_socket=ctrl_sock,
            )
            assert captured_state.get("expose_ports") == [f"127.0.0.1:{free_port}:{free_port}"]
        finally:
            busy_sock.close()


# =============================================================================
# #226: Narrow default xdg-dbus-proxy DBus.Properties rule
# =============================================================================


class TestDBusPropertiesScoped:
    def test_default_dbus_call_excludes_properties_set_and_wildcard(self):
        assert "org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.Get" in DEFAULT_DBUS_CALL
        assert "org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.GetAll" in DEFAULT_DBUS_CALL
        assert not any("DBus.Properties.*" in rule for rule in DEFAULT_DBUS_CALL)
        assert not any("DBus.Properties.Set" in rule for rule in DEFAULT_DBUS_CALL)

        args = build_dbus_proxy_args("unix:path=/run/user/1000/bus", "/tmp/p/bus", proxy_bin="/bin/true")
        assert "--call=org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.Get" in args
        assert "--call=org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.GetAll" in args
        assert not any("DBus.Properties.*" in a or "DBus.Properties.Set" in a for a in args)


# =============================================================================
# Follow-up regressions (#219 Audit + --no-allow-loopback, #225 stale Inspector save)
# =============================================================================


class TestAlpha2ReopenRegressionsBatch2:
    def test_audit_mode_preserved_with_allow_loopback_false(self, tmp_path):
        """Regression (#219): --no-allow-loopback must not overwrite Audit mode with filter mode or drop baseline."""
        from bui.core.compartments import apply_compartment_to_config, create_compartment
        from bui.core.compartments.model import NetworkOverrides
        from bui.core.net.pasta_exec import _build_audit_baseline_filter

        cfg = SandboxConfig(command=["/usr/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "audit"
        cfg.network.ip_mode = "off"

        comp = create_compartment(
            "audit-nolo",
            policy="audit-pol",
            network=NetworkOverrides(allow_loopback=False),
            base_dir=tmp_path,
        )
        apply_compartment_to_config(cfg, comp, base_dir=tmp_path)
        assert cfg.network.network_mode == "audit"
        assert cfg.network.allow_loopback is False

        baseline = _build_audit_baseline_filter(allow_loopback=cfg.network.allow_loopback)
        assert "127.0.0.0/8" in baseline.ip_filter.cidrs
        assert "::1/128" in baseline.ip_filter.cidrs
        assert "10.0.0.0/8" in baseline.ip_filter.cidrs
        assert "169.254.0.0/16" in baseline.ip_filter.cidrs
        assert "fc00::/7" in baseline.ip_filter.cidrs

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1"
        or not shutil.which("pasta")
        or not shutil.which("bwrap"),
        reason="requires BUI_TEST_NETWORK=1, pasta, and bwrap",
    )
    def test_live_audit_with_no_allow_loopback_still_records_and_summarizes(
        self, tmp_path, monkeypatch, capsys
    ):
        """Regression (#219): live launch on Audit profile + allow_loopback=False captures pcap and prints summary."""
        from bui.core import launch
        from bui.core.compartments import create_compartment
        from bui.core.compartments.model import NetworkOverrides
        from bui.core.model import BoundDirectory
        from bui.core.profiles import Profile

        profiles_dir = tmp_path / "policies"
        profiles_dir.mkdir(mode=0o700)
        comp_root = tmp_path / "compartments"

        cfg = SandboxConfig(command=["/usr/bin/true"])
        for sys_dir in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
            if Path(sys_dir).exists():
                cfg.bound_dirs.append(BoundDirectory(path=Path(sys_dir), readonly=True))
        cfg.network.share_net = True
        cfg.network.network_mode = "audit"
        cfg.network.ip_mode = "off"
        cfg.network.bind_resolv_conf = False
        Profile(profiles_dir / "audit-base.json").save(cfg)

        create_compartment(
            "audit-nolo-live",
            policy="audit-base",
            network=NetworkOverrides(allow_loopback=False),
            base_dir=comp_root,
        )

        monkeypatch.setattr(launch, "BUI_PROFILES_DIR", profiles_dir)
        monkeypatch.setattr("bui.core.profiles.BUI_PROFILES_DIR", profiles_dir)
        orig_mkdtemp = tempfile.mkdtemp
        created_dirs: list[Path] = []

        def _tracked_mkdtemp(prefix="", suffix="", dir=None):
            d = orig_mkdtemp(prefix=prefix, suffix=suffix, dir=str(tmp_path) if prefix == "bui-audit-" else dir)
            if prefix == "bui-audit-":
                created_dirs.append(Path(d))
            return d

        monkeypatch.setattr("bui.core.net.pasta_exec.tempfile.mkdtemp", _tracked_mkdtemp)

        with pytest.raises(SystemExit) as exc:
            launch.run_compartment_command(
                "audit-nolo-live",
                ["/usr/bin/true"],
                bind_cwd=False,
                use_pty=False,
                quiet=False,
                no_secrets=True,
                base_dir=comp_root,
            )
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "Network auditing enabled" in out
        assert "NETWORK AUDIT RESULTS" in out
        assert created_dirs and (created_dirs[0] / "audit.pcap").exists()

    @pytest.mark.asyncio
    async def test_inspector_policy_save_does_not_revert_cli_unexpose(self, tmp_path):
        """Regression (#225): unrelated Inspector description save must not restore a port removed via CLI."""
        from textual.widgets import Input
        from bui.cli.net import _unpersist_expose_port
        from bui.core.compartments import create_compartment, load_compartment
        from bui.core.compartments.model import NetworkOverrides
        from bui.manager.app import CompartmentManagerApp

        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        profiles_dir.mkdir(mode=0o700)
        create_compartment(
            "web",
            policy="untrusted",
            network=NetworkOverrides(expose_ports=[8080]),
            description="initial",
            base_dir=comp_root,
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await pilot.click("#--content-tab-tab-policy")
            await pilot.pause()

            # Remove persisted port 8080 via CLI helper while Inspector is open
            assert _unpersist_expose_port("web", 8080, base_dir=comp_root) is True
            assert load_compartment("web", base_dir=comp_root).network.expose_ports == []

            # Edit only description and click Save in Inspector
            app.screen.query_one("#insp-description", Input).value = "updated desc"
            await pilot.click("#btn-save-policy")
            await pilot.pause()

        final = load_compartment("web", base_dir=comp_root)
        assert final.description == "updated desc"
        assert final.network.expose_ports == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("initial_override", [None, True, False])
    async def test_inspector_audit_loopback_checkbox_and_description_save(
        self, tmp_path, initial_override
    ):
        """Regression (#219): Audit loopback checkbox reflects baseline and description-only save preserves explicit overrides."""
        from textual.widgets import Checkbox, Input
        from bui.core.compartments import apply_compartment_to_config, create_compartment, load_compartment
        from bui.core.compartments.model import NetworkOverrides
        from bui.core.net.iptables import is_loopback_cidr
        from bui.core.net.pasta_exec import _build_audit_baseline_filter
        from bui.core.profiles import Profile
        from bui.manager.app import CompartmentManagerApp

        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        profiles_dir.mkdir(mode=0o700)

        cfg = SandboxConfig(command=["/usr/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "audit"
        cfg.network.ip_mode = "off"
        Profile(profiles_dir / "audit-base.json").save(cfg)

        create_compartment(
            "aud",
            policy="audit-base",
            network=NetworkOverrides(allow_loopback=initial_override),
            description="before",
            base_dir=comp_root,
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        expected_checked = initial_override is True
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await pilot.click("#--content-tab-tab-policy")
            await pilot.pause()

            cb = app.screen.query_one("#insp-allow-loopback", Checkbox)
            assert cb.value is expected_checked

            app.screen.query_one("#insp-description", Input).value = "after"
            await pilot.click("#btn-save-policy")
            await pilot.pause()

        saved = load_compartment("aud", base_dir=comp_root)
        assert saved.description == "after"
        assert saved.network.allow_loopback is initial_override

        applied_cfg = SandboxConfig(command=["/usr/bin/true"])
        applied_cfg.network.share_net = True
        applied_cfg.network.network_mode = "audit"
        applied_cfg.network.ip_mode = "off"
        apply_compartment_to_config(applied_cfg, saved, base_dir=comp_root)
        baseline = _build_audit_baseline_filter(allow_loopback=applied_cfg.network.allow_loopback)
        blocks_lo = any(is_loopback_cidr(c) for c in baseline.ip_filter.cidrs)
        assert blocks_lo is (not expected_checked)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "concurrent_mode",
        ["uncheck_in_second_inspector", "explicit_false_on_disk"],
    )
    async def test_two_inspectors_description_save_does_not_reenable_audit_loopback(
        self, tmp_path, concurrent_mode
    ):
        """Regression (#219): description-only save in stale Inspector A preserves B's loopback disable."""
        from textual.widgets import Checkbox, Input
        from bui.core.compartments import (
            apply_compartment_to_config,
            create_compartment,
            load_compartment,
            update_compartment,
        )
        from bui.core.compartments.model import NetworkOverrides
        from bui.core.net.iptables import is_loopback_cidr
        from bui.core.net.pasta_exec import _build_audit_baseline_filter
        from bui.core.profiles import Profile
        from bui.manager.app import CompartmentManagerApp

        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        profiles_dir.mkdir(mode=0o700)

        cfg = SandboxConfig(command=["/usr/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "audit"
        cfg.network.ip_mode = "off"
        Profile(profiles_dir / "audit-base.json").save(cfg)

        create_compartment(
            "aud",
            policy="audit-base",
            network=NetworkOverrides(allow_loopback=True),
            description="before",
            base_dir=comp_root,
        )

        app_a = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app_a.run_test(size=(120, 38)) as pilot_a:
            await pilot_a.pause()
            await pilot_a.press("i")
            await pilot_a.pause()
            await pilot_a.click("#--content-tab-tab-policy")
            await pilot_a.pause()

            cb_a = app_a.screen.query_one("#insp-allow-loopback", Checkbox)
            assert cb_a.value is True

            if concurrent_mode == "uncheck_in_second_inspector":
                app_b = CompartmentManagerApp(
                    base_dir=comp_root,
                    running_dir=tmp_path / "running",
                    proc_root=tmp_path / "proc",
                    profiles_dir=profiles_dir,
                    refresh_interval=0,
                )
                async with app_b.run_test(size=(120, 38)) as pilot_b:
                    await pilot_b.pause()
                    await pilot_b.press("i")
                    await pilot_b.pause()
                    await pilot_b.click("#--content-tab-tab-policy")
                    await pilot_b.pause()

                    cb_b = app_b.screen.query_one("#insp-allow-loopback", Checkbox)
                    assert cb_b.value is True
                    await pilot_b.click("#insp-allow-loopback")
                    await pilot_b.pause()
                    assert cb_b.value is False
                    await pilot_b.click("#btn-save-policy")
                    await pilot_b.pause()

                expected_override = None
                assert load_compartment("aud", base_dir=comp_root).network.allow_loopback is None
            else:
                def _set_false(fresh):
                    fresh.network.allow_loopback = False

                update_compartment("aud", _set_false, base_dir=comp_root)
                expected_override = False
                assert load_compartment("aud", base_dir=comp_root).network.allow_loopback is False

            # Inspector A modifies ONLY description and saves without touching loopback
            app_a.screen.query_one("#insp-description", Input).value = "after"
            await pilot_a.click("#btn-save-policy")
            await pilot_a.pause()

            assert cb_a.value is False

        saved = load_compartment("aud", base_dir=comp_root)
        assert saved.description == "after"
        assert saved.network.allow_loopback is expected_override

        applied_cfg = SandboxConfig(command=["/usr/bin/true"])
        applied_cfg.network.share_net = True
        applied_cfg.network.network_mode = "audit"
        applied_cfg.network.ip_mode = "off"
        apply_compartment_to_config(applied_cfg, saved, base_dir=comp_root)
        baseline = _build_audit_baseline_filter(allow_loopback=applied_cfg.network.allow_loopback)
        assert any(is_loopback_cidr(c) and "." in c for c in baseline.ip_filter.cidrs)
        assert any(is_loopback_cidr(c) and ":" in c for c in baseline.ip_filter.cidrs)

    @pytest.mark.asyncio
    async def test_inspector_storage_mounts_do_not_revert_cli_unexpose_or_stale_replace(self, tmp_path):
        """Regression (#225): Add/Remove Mount preserve CLI port removals and reject stale saves after delete+recreate."""
        from textual.widgets import Input
        from bui.cli.net import _unpersist_expose_port
        from bui.core.compartments import (
            CompartmentError,
            create_compartment,
            destroy_compartment,
            load_compartment,
            save_compartment,
        )
        from bui.core.compartments.model import NetworkOverrides
        from bui.core.model.bound_directory import BoundDirectory
        from bui.manager.app import CompartmentManagerApp

        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        profiles_dir.mkdir(mode=0o700)
        mount_a = tmp_path / "mount-a"
        mount_b = tmp_path / "mount-b"
        mount_a.mkdir()
        mount_b.mkdir()

        create_compartment(
            "web",
            policy="untrusted",
            bound_dirs=[BoundDirectory(path=mount_a, readonly=True)],
            network=NetworkOverrides(expose_ports=[8080]),
            description="orig",
            base_dir=comp_root,
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await pilot.click("#--content-tab-tab-storage")
            await pilot.pause()

            # Remove persisted port 8080 via CLI while Storage tab is open
            assert _unpersist_expose_port("web", 8080, base_dir=comp_root) is True
            assert load_compartment("web", base_dir=comp_root).network.expose_ports == []

            # Add Mount must keep expose_ports == []
            await pilot.click("#btn-add-mount")
            await pilot.pause()
            app.screen.query_one("#mount-path-input", Input).value = str(mount_b)
            await pilot.click("#mount-ok-btn")
            await pilot.pause()
            after_add = load_compartment("web", base_dir=comp_root)
            assert after_add.network.expose_ports == []
            assert len(after_add.bound_dirs) == 2

            # Remove Mount must keep expose_ports == []
            await pilot.click("#btn-remove-mount")
            await pilot.pause()
            after_rm = load_compartment("web", base_dir=comp_root)
            assert after_rm.network.expose_ports == []
            assert len(after_rm.bound_dirs) == 1

            # Delete & recreate same name while Inspector still holds stale media_id
            stale_comp = load_compartment("web", base_dir=comp_root)
            destroy_compartment("web", base_dir=comp_root, bin_dir=tmp_path / "bin")
            replacement = create_compartment(
                "web",
                policy="untrusted",
                description="replacement",
                network=NetworkOverrides(expose_ports=[9090]),
                base_dir=comp_root,
            )
            assert replacement.media_id != stale_comp.media_id

            # Direct save_compartment with stale identity must fail closed
            with pytest.raises(CompartmentError, match="identity changed"):
                save_compartment(stale_comp, base_dir=comp_root)

            # Stale Inspector Remove Mount must refuse to overwrite replacement
            await pilot.click("#btn-remove-mount")
            await pilot.pause()
            # Stale Inspector Policy save must refuse to overwrite replacement
            await pilot.click("#--content-tab-tab-policy")
            await pilot.pause()
            app.screen.query_one("#insp-description", Input).value = "stale-write"
            await pilot.click("#btn-save-policy")
            await pilot.pause()

        on_disk = load_compartment("web", base_dir=comp_root)
        assert on_disk.media_id == replacement.media_id
        assert on_disk.description == "replacement"
        assert on_disk.network.expose_ports == [9090]
