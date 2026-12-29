"""Regression tests for Batch 6 security fixes (#200, #199, #201, #198)."""

from __future__ import annotations

import errno
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
from pathlib import Path

import pytest

from bui.core.bwrap import BubblewrapSerializer
from bui.core.host_path import discover_host_path_binds
from bui.core.model import BoundDirectory, SandboxConfig
from bui.core.net.dns_proxy_script import DnsProxy
from bui.core.process_runner import prepare_seccomp_fd
from bui.core.runtime.inspector import (
    InstanceSnapshot,
    ProcessInfo,
    is_dns_proxy_proc,
    is_infra_proc,
    is_pasta_proc,
    read_instance_net_bytes,
    read_process_info,
)
from bui.core.runtime.ports import inspect_instance_ports
from bui.core.runtime.registry import RunningInstance
from bui.core.seccomp_filter import (
    AF_NETLINK,
    BLOCKED_NETLINK_PROTOCOLS,
    build_seccomp_filter,
    check_seccomp,
    generate_seccomp_filter,
)


def _encode_v4(ip: str, port: int) -> str:
    word = struct.unpack("=I", socket.inet_pton(socket.AF_INET, ip))[0]
    return f"{word:08X}:{port:04X}"


def _proc_net_line(idx: int, local: str, remote: str, state: str, inode: int) -> str:
    return (
        f"  {idx}: {local} {remote} {state} 00000000:00000000 "
        f"00:00000000 00000000  1000        0 {inode} 1 0000000000000000 100 0 0 10 0\n"
    )


def _make_dns_query(qname: str, *, txid: int = 0x1234, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.rstrip(".").split(".")) + b"\x00"
    question = labels + struct.pack("!HH", qtype, 1)
    return header + question


def _make_dns_a_response(query: bytes, ip: str, *, ttl: int = 60) -> bytes:
    txid = query[:2]
    question = query[12:]
    header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(ip)
    return header + question + answer


class TestInfraProcessSpoofing:
    """#200 (M-13): kernel NSpid depth & netns prevent comm/cmdline spoofing."""

    def test_inner_sandbox_process_cannot_spoof_pasta_dns_proxy_or_infra(self, tmp_path):
        proc_root = tmp_path / "proc"
        (proc_root / "self" / "ns").mkdir(parents=True)
        os.symlink("net:[1000]", proc_root / "self" / "ns" / "net")

        # Real host-PID-ns pasta & dns_proxy vs inner sandbox spoofers
        spoof_dns = ProcessInfo(
            pid=202,
            ppid=200,
            name="python3",
            state="S",
            cmdline="python3 /tmp/bui-net-fake/dns_proxy_script.py --config /tmp/c.json",
            ns_pid=5,
            in_inner_pidns=True,
        )
        spoof_pasta = ProcessInfo(
            pid=203,
            ppid=200,
            name="pasta",
            state="S",
            cmdline="pasta --config-net",
            ns_pid=6,
            in_inner_pidns=True,
        )
        spoof_bwrap = ProcessInfo(
            pid=204,
            ppid=200,
            name="bwrap",
            state="S",
            cmdline="bwrap -- control_server.py",
            ns_pid=7,
            in_inner_pidns=True,
        )
        for sp in (spoof_dns, spoof_pasta, spoof_bwrap):
            assert is_pasta_proc(sp, proc_root=proc_root, host_netns="net:[1000]") is False
            assert is_dns_proxy_proc(sp) is False
            assert is_infra_proc(sp, proc_root=proc_root, host_netns="net:[1000]") is False

        # Host-PID-ns spoofer in an isolated netns (e.g. if --unshare-pid were off) cannot impersonate pasta
        pdir_iso = proc_root / "205"
        (pdir_iso / "ns").mkdir(parents=True)
        os.symlink("net:[2000]", pdir_iso / "ns" / "net")
        iso_pasta_spoof = ProcessInfo(pid=205, ppid=1, name="pasta", state="S", cmdline="pasta", ns_pid=205)
        assert is_pasta_proc(iso_pasta_spoof, proc_root=proc_root, host_netns="net:[1000]") is False

        # Spoofed inner dns_proxy & pasta processes CANNOT hide their listening backdoor ports!
        header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        tcp_content = (
            header
            + _proc_net_line(0, _encode_v4("0.0.0.0", 4444), _encode_v4("0.0.0.0", 0), "0A", 9101)
            + _proc_net_line(1, _encode_v4("0.0.0.0", 5555), _encode_v4("0.0.0.0", 0), "0A", 9102)
        )
        for pid, inode in ((202, 9101), (203, 9102)):
            pdir = proc_root / str(pid)
            (pdir / "ns").mkdir(parents=True)
            os.symlink("net:[2000]", pdir / "ns" / "net")
            (pdir / "fd").mkdir(parents=True)
            os.symlink(f"socket:[{inode}]", pdir / "fd" / "3")
            (pdir / "net").mkdir(parents=True)
            (pdir / "net" / "tcp").write_text(tcp_content)
            (pdir / "net" / "tcp6").write_text(header)
            (pdir / "net" / "udp").write_text(header)
            (pdir / "net" / "udp6").write_text(header)
            (pdir / "net" / "dev").write_text(
                "Inter-| Receive\n face |bytes\n"
                "  lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
                " eth0: 1234 0 0 0 0 0 0 0 5678 0 0 0 0 0 0 0\n"
            )

        inst = RunningInstance(instance_id="sp1", compartment="dev", command=["sh"], root_pid=202, network_mode="filter")
        snap = InstanceSnapshot(
            instance=inst,
            status="running",
            processes=[spoof_dns, spoof_pasta],
            process_tree=[spoof_dns, spoof_pasta],
            memory_bytes=0,
        )
        ports = inspect_instance_ports(snap, proc_root=proc_root)
        assert sorted(p.port for p in ports) == [4444, 5555]
        # Traffic stats still read cleanly even when the only inner process spoofs name="pasta"
        assert read_instance_net_bytes(inst, [spoof_pasta], proc_root=proc_root) == (1234, 5678)

    def test_read_process_info_sets_in_inner_pidns_from_nspid_depth(self, tmp_path):
        proc_root = tmp_path / "proc"
        (proc_root / "500").mkdir(parents=True)
        (proc_root / "500" / "status").write_text("Name:\tpasta\nState:\tS\nPPid:\t1\nNSpid:\t500\n")
        (proc_root / "500" / "cmdline").write_bytes(b"pasta\x00")
        (proc_root / "501").mkdir(parents=True)
        (proc_root / "501" / "status").write_text("Name:\tpasta\nState:\tS\nPPid:\t500\nNSpid:\t501\t2\n")
        (proc_root / "501" / "cmdline").write_bytes(b"pasta\x00")

        host_p = read_process_info(500, proc_root=proc_root)
        inner_p = read_process_info(501, proc_root=proc_root)
        assert host_p is not None and host_p.in_inner_pidns is False
        assert inner_p is not None and inner_p.in_inner_pidns is True


class TestHostPathHardening:
    """#199 (M-14, Option 1A): dynamic XDG blocks, sensitive subdirs, and bui shim skipping."""

    def test_blocks_sensitive_cloud_dirs_relocated_xdg_and_skips_bui_shims(self, tmp_path, monkeypatch):
        home = tmp_path / "home"
        home.mkdir()

        # Relocated XDG dirs under home (outside ~/.config / ~/.local/state)
        xdg_cfg = home / "custom_xdg_cfg"
        xdg_state = home / "custom_xdg_state"
        xdg_data = home / "custom_xdg_data"
        xdg_rt = home / "custom_xdg_rt"
        for d in (xdg_cfg / "bin", xdg_state / "bin", xdg_data / "applications", xdg_rt / "bin"):
            d.mkdir(parents=True)
        monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_cfg))
        monkeypatch.setenv("XDG_STATE_HOME", str(xdg_state))
        monkeypatch.setenv("XDG_DATA_HOME", str(xdg_data))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(xdg_rt))

        # Sensitive home subdirs that must never be bound via $PATH
        gcloud_bin = home / ".gcloud" / "bin"
        azure_bin = home / ".azure" / "bin"
        opencode_bin = home / ".opencode" / "bin"
        for d in (gcloud_bin, azure_bin, opencode_bin):
            d.mkdir(parents=True)

        # Safe ~/.local/bin containing both a real tool venv symlink AND a bui-managed shim
        local_bin = home / ".local" / "bin"
        local_bin.mkdir(parents=True)
        uv_tool_venv = xdg_data / "uv" / "tools" / "demo-cli"
        (uv_tool_venv / "bin").mkdir(parents=True)
        (uv_tool_venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
        tool_bin = uv_tool_venv / "bin" / "demo-cli"
        tool_bin.write_text("#!/bin/sh\necho ok\n")
        tool_bin.chmod(0o755)
        (local_bin / "demo-cli").symlink_to(tool_bin)

        # A bui shim pointing to a separate host venv that must NOT be pulled in
        secret_venv = tmp_path / "bui_only_venv"
        (secret_venv / "bin").mkdir(parents=True)
        (secret_venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
        secret_interp = secret_venv / "bin" / "python"
        secret_interp.write_text("#!/bin/sh\n")
        secret_interp.chmod(0o755)
        shim = local_bin / "my-shim"
        shim.write_text(
            f"#!{secret_interp}\n"
            "# bui-managed-shim: compartment=work target=/usr/bin/tool bind_cwd=true\n"
            "exec bui-launch work -- /usr/bin/tool \"$@\"\n"
        )
        shim.chmod(0o755)

        raw_path = os.pathsep.join(
            str(p)
            for p in (
                gcloud_bin,
                azure_bin,
                opencode_bin,
                xdg_cfg / "bin",
                xdg_state / "bin",
                xdg_data,
                xdg_data / "applications",
                xdg_rt / "bin",
                local_bin,
            )
        )
        ro_binds, path_entries = discover_host_path_binds(raw_path, home_dir=home)

        assert str(local_bin) in path_entries
        assert local_bin in ro_binds
        assert uv_tool_venv in ro_binds
        # None of the blocked dirs or shim targets should be bound
        for forbidden in (
            gcloud_bin,
            azure_bin,
            opencode_bin,
            xdg_cfg / "bin",
            xdg_state / "bin",
            xdg_data,
            xdg_data / "applications",
            xdg_rt / "bin",
            secret_venv,
        ):
            assert forbidden not in ro_binds
            assert str(forbidden) not in path_entries


class TestDnsLanSuffixAndTcp53:
    """#201 (M-15, Option 2B): LAN suffix blocking, TCP/53 support, and no QTYPE blocking."""

    def test_blocks_lan_recon_suffixes_unless_explicitly_whitelisted(self):
        proxy_off = DnsProxy(upstream_dns="127.0.0.1", mode="off")
        for blocked in (
            "nas.local",
            "1.1.168.192.in-addr.arpa",
            "1.0.0.0.0.0.0.0.ip6.arpa",
            "router.home.arpa",
        ):
            assert proxy_off.should_block(blocked) is True
        assert proxy_off.should_block("api.github.com") is False

        # Explicit whitelist entry overrides default LAN suffix block
        proxy_wl = DnsProxy(upstream_dns="127.0.0.1", mode="whitelist", hosts=["dev.local", "example.com"])
        assert proxy_wl.should_block("dev.local") is False
        assert proxy_wl.should_block("other.local") is True
        assert proxy_wl.should_block("example.com") is False

    def test_tcp_53_proxy_forwards_validates_allows_ips_and_keeps_txt_working(self):
        # Start a local mock upstream TCP DNS server answering both A and TXT queries
        upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        upstream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        upstream.bind(("127.0.0.1", 0))
        upstream.listen(8)
        up_port = upstream.getsockname()[1]
        stop_ev = threading.Event()

        def _upstream_loop() -> None:
            upstream.settimeout(0.2)
            while not stop_ev.is_set():
                try:
                    c, _ = upstream.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with c:
                    hdr = c.recv(2)
                    if len(hdr) < 2:
                        continue
                    qlen = struct.unpack("!H", hdr)[0]
                    q = c.recv(qlen)
                    resp = _make_dns_a_response(q, "93.184.216.34", ttl=120)
                    c.sendall(struct.pack("!H", len(resp)) + resp)

        t = threading.Thread(target=_upstream_loop, daemon=True)
        t.start()

        allowed_calls: list[list[str]] = []

        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            upstream_port=up_port,
            mode="whitelist",
            hosts=["example.com"],
            iptables_path="/sbin/iptables",
        )
        proxy._run_ipt = lambda is_v6, args, **_kw: (allowed_calls.append(args) or True)  # type: ignore[method-assign]

        try:
            # 1. Allowed A query over TCP/53 returns answer and populates BUI_DNS_ALLOW
            c1, s1 = socket.socketpair()
            try:
                proxy._tcp_inflight_sem.acquire()
                q_a = _make_dns_query("example.com", txid=0x2222, qtype=1)
                c1.sendall(struct.pack("!H", len(q_a)) + q_a)
                proxy.handle_tcp_client(s1)
                rlen = struct.unpack("!H", c1.recv(2))[0]
                resp = c1.recv(rlen)
                assert resp[:2] == b"\x22\x22"
                assert any("93.184.216.34/32" in call for call in allowed_calls)
            finally:
                c1.close()

            # 2. TXT query to allowed domain is NOT blocked (no QTYPE restriction)
            c2, s2 = socket.socketpair()
            try:
                proxy._tcp_inflight_sem.acquire()
                q_txt = _make_dns_query("example.com", txid=0x3333, qtype=16)
                c2.sendall(struct.pack("!H", len(q_txt)) + q_txt)
                proxy.handle_tcp_client(s2)
                rlen = struct.unpack("!H", c2.recv(2))[0]
                resp_txt = c2.recv(rlen)
                assert resp_txt[:2] == b"\x33\x33"
                assert (struct.unpack("!H", resp_txt[2:4])[0] & 0x000F) == 0  # NOERROR
            finally:
                c2.close()

            # 3. Blocked LAN suffix over TCP/53 returns NXDOMAIN without touching upstream
            c3, s3 = socket.socketpair()
            try:
                proxy._tcp_inflight_sem.acquire()
                q_lan = _make_dns_query("1.1.168.192.in-addr.arpa", txid=0x4444, qtype=12)
                c3.sendall(struct.pack("!H", len(q_lan)) + q_lan)
                proxy.handle_tcp_client(s3)
                rlen = struct.unpack("!H", c3.recv(2))[0]
                resp_lan = c3.recv(rlen)
                assert resp_lan[:2] == b"\x44\x44"
                assert (struct.unpack("!H", resp_lan[2:4])[0] & 0x000F) == 3  # NXDOMAIN
            finally:
                c3.close()
        finally:
            stop_ev.set()
            upstream.close()
            t.join(timeout=2)


def _can_run_real_bwrap() -> bool:
    bwrap = shutil.which("bwrap")
    py = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
    if not (bwrap and py):
        return False
    try:
        res = subprocess.run(
            [bwrap, "--unshare-user", "--ro-bind", "/", "/", "--", "/bin/true"],
            capture_output=True,
            timeout=10,
        )
        return res.returncode == 0
    except OSError:
        return False


class TestNetlinkSeccompAndUsernsSummary:
    """#198 (M-12, Option 3A): block NETLINK_NETFILTER/XFRM via seccomp and document userns trade-off."""

    def test_seccomp_pfc_blocks_netlink_netfilter_and_xfrm_with_32bit_mask(self):
        if not check_seccomp():
            pytest.skip("libseccomp not available")

        f = build_seccomp_filter()
        assert f is not None
        with tempfile.TemporaryFile("w+") as tf:
            f.export_pfc(tf)
            tf.seek(0)
            pfc = tf.read()

        assert f"$a0.lo32 == {AF_NETLINK}" in pfc
        assert "$a2.hi32 > 0" in pfc
        assert "$a2.lo32 > 15" in pfc
        for _name, proto in BLOCKED_NETLINK_PROTOCOLS:
            if proto < 15:
                assert f"$a2.lo32 == {proto}" in pfc

    def test_isolation_summary_documents_nested_userns_tradeoff(self):
        cfg = SandboxConfig(command=["true"])
        cfg.namespace.disable_userns = False
        summary = cfg.namespace.to_summary() or ""
        assert "ALLOWED" in summary
        assert "NETLINK_NETFILTER" in summary

    @pytest.mark.skipif(
        not _can_run_real_bwrap() or not check_seccomp(),
        reason="requires live unprivileged bwrap user namespaces and libseccomp",
    )
    def test_live_bwrap_blocks_netlink_netfilter_even_with_nested_userns_enabled(self, tmp_path):
        """Prove under real bwrap with disable_userns=False: NETLINK_NETFILTER (and bit-32 bypass) -> EPERM,
        while NETLINK_ROUTE still succeeds for Chromium/Electron."""
        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert py_bin

        bpf = generate_seccomp_filter()
        assert bpf is not None
        bpf_path = tmp_path / "seccomp.bpf"
        bpf_path.write_bytes(bpf)

        probe = (
            "import ctypes, errno, os, socket\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "AF_NETLINK = 16\n"
            "NETLINK_ROUTE = 0\n"
            "NETLINK_XFRM = 6\n"
            "NETLINK_NETFILTER = 12\n"
            "# 1. NETLINK_ROUTE must still work for Chromium/Electron\n"
            "s = socket.socket(AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)\n"
            "s.close()\n"
            "# 2. NETLINK_NETFILTER & NETLINK_XFRM (including bit-32 truncation attempts) must fail EPERM\n"
            "for proto in (NETLINK_NETFILTER, NETLINK_XFRM):\n"
            "    for dom, p in ((AF_NETLINK, proto), (AF_NETLINK | (1 << 32), proto | (1 << 32))):\n"
            "        fd = libc.syscall(41, ctypes.c_uint64(dom), ctypes.c_uint64(socket.SOCK_RAW), ctypes.c_uint64(p))\n"
            "        err = ctypes.get_errno()\n"
            "        assert fd == -1 and err == errno.EPERM, f'Expected EPERM for ({dom:#x},{p:#x}), got fd={fd} err={err}'\n"
            "print('NETLINK_SECCOMP_OK')\n"
        )

        sys_binds = [
            BoundDirectory(path=Path(p), readonly=True)
            for p in ("/usr", "/bin", "/lib", "/lib64", "/sbin", "/etc")
            if Path(p).exists()
        ]
        cfg = SandboxConfig(command=[py_bin, "-c", probe], bound_dirs=sys_binds)
        cfg.namespace.disable_userns = False
        cfg.namespace.unshare_cgroup = False
        cfg.network.share_net = False
        cfg.process.new_session = False

        argv = BubblewrapSerializer(cfg).serialize()
        argv, sfd = prepare_seccomp_fd(argv, {"/seccomp.bpf": str(bpf_path)})
        assert sfd is not None
        try:
            res = subprocess.run(argv, capture_output=True, text=True, pass_fds=(sfd,), timeout=20)
        finally:
            os.close(sfd)
        assert res.returncode == 0, f"bwrap netlink probe failed:\n{res.stdout}\n{res.stderr}"
        assert "NETLINK_SECCOMP_OK" in res.stdout
