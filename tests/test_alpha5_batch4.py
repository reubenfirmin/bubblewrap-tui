"""Regression tests for Alpha 5 Batch 4 security hardening (#316, #314, #317).

Note: #319 (M-02 nested-userns seccomp hardening) is covered by dedicated unit
and live bwrap tests in ``tests/test_seccomp_filter.py::TestNestedUsernsSeccompHardening319``.
"""

from __future__ import annotations

import errno
import os
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from bui.core.model import (
    BoundDirectory,
    FilterMode,
    IPFilter,
    NetworkFilter,
    NetworkMode,
    PortForwarding,
    SandboxConfig,
)


# ---------------------------------------------------------------------------
# #316 (M-04, M-05, M-07, L-02): Firewall, VPN routes, Audit & IPC hardening
# ---------------------------------------------------------------------------


class TestTicket316FirewallVpnAuditAndIpc:
    """Verify #316 fixes across iptables, control_server, net/utils, audit, forwarder & profiles."""

    def test_m04_allow_loopback_false_blocks_entire_loopback_range_even_when_single_ip_blacklisted(self):
        from bui.core.net.control_server import _FirewallExecutor
        from bui.core.net.iptables import generate_init_script

        nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            ip_filter=IPFilter(mode=FilterMode.BLACKLIST, cidrs=["127.0.0.1/32", "10.0.0.0/8"]),
            allow_loopback=False,
        )
        script = generate_init_script(nf, "/sbin/iptables", "/sbin/ip6tables", False)
        assert "-d 127.0.0.0/8 -j DROP" in script
        assert "-d ::1/128 -j DROP" in script

        # Live firewall engine must also emit -d 127.0.0.0/8 -j DROP when only 127.0.0.1/32 is listed
        fw = _FirewallExecutor(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            is_multicall=False,
            dry_run=True,
        )
        rules_v4 = fw.build_family_rules(
            False,
            ip_mode="blacklist",
            effective_ip_cidrs=["127.0.0.1/32"],
            dns_mode="off",
            dns_proxy_active=False,
            dns_aliases=[],
            host_ports=[],
            allow_loopback=False,
        )
        assert ["-A", "OUTPUT", "-d", "127.0.0.0/8", "-j", "DROP"] in rules_v4

        # Full 127.0.0.0/8 already present should NOT emit a duplicate rule
        rules_v4_covered = fw.build_family_rules(
            False,
            ip_mode="blacklist",
            effective_ip_cidrs=["127.0.0.0/8"],
            dns_mode="off",
            dns_proxy_active=False,
            dns_aliases=[],
            host_ports=[],
            allow_loopback=False,
        )
        assert rules_v4_covered.count(["-A", "OUTPUT", "-d", "127.0.0.0/8", "-j", "DROP"]) == 1

    def test_m05_discover_host_and_lan_table_all_lo_aliases_and_p2p_peers(self):
        import json

        from bui.core.net.utils import (
            _parse_ip_addr_json,
            _parse_ip_route_json,
            discover_host_and_lan_cidrs_with_status,
        )

        # Non-loopback lo alias + P2P remote peer address
        addr_payload = [
            {
                "ifname": "lo",
                "addr_info": [
                    {"family": "inet", "local": "127.0.0.1", "prefixlen": 8},
                    {"family": "inet", "local": "198.51.100.10", "prefixlen": 32},
                ],
            },
            {
                "ifname": "wg0",
                "addr_info": [
                    {
                        "family": "inet",
                        "local": "100.64.0.2",
                        "address": "100.64.0.1",
                        "prefixlen": 32,
                    }
                ],
            },
        ]
        v4_addrs, _v6_addrs = _parse_ip_addr_json(json.dumps(addr_payload))
        v4_addr_strs = {str(n) for n in v4_addrs}
        assert "198.51.100.10/32" in v4_addr_strs
        assert "100.64.0.2/32" in v4_addr_strs
        assert "100.64.0.1/32" in v4_addr_strs
        assert "127.0.0.1/32" not in v4_addr_strs

        # Local AnyIP route (non-loopback) + policy table VPN route
        route_payload = [
            {"dst": "192.0.2.0/24", "dev": "lo", "type": "local", "scope": "host"},
            {"dst": "127.0.0.0/8", "dev": "lo", "type": "local", "scope": "host"},
            {"dst": "100.100.0.0/16", "dev": "tailscale0", "scope": "link", "table": "52"},
        ]
        v4_routes, _v6_routes = _parse_ip_route_json(json.dumps(route_payload), ipv6=False)
        v4_route_strs = {str(n) for n in v4_routes}
        assert "192.0.2.0/24" in v4_route_strs
        assert "100.100.0.0/16" in v4_route_strs
        assert "127.0.0.0/8" not in v4_route_strs

        seen_cmds: list[list[str]] = []

        class _FakePopen:
            def __init__(self, cmd, **_kw):
                seen_cmds.append(list(cmd))
                self.returncode = 0

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def communicate(self, timeout=None):
                return "[]", ""

        with (
            patch("bui.core.net.utils.shutil.which", return_value="/sbin/ip"),
            patch("bui.core.net.utils.subprocess.Popen", side_effect=_FakePopen),
        ):
            discover_host_and_lan_cidrs_with_status()

        route_cmds = [c for c in seen_cmds if "route" in c]
        assert any("table" in c and "all" in c and "-4" in c for c in route_cmds)
        assert any("table" in c and "all" in c and "-6" in c for c in route_cmds)

    def test_m07_audit_strips_port_forwards_and_validates_dns_response_and_reverse_dns(self, tmp_path):
        from bui.core.net import audit, pasta_exec

        # 1. execute_with_audit passes empty PortForwarding() to generate_pasta_args
        cfg = SandboxConfig(command=["true"])
        cfg.network.network_mode = "audit"
        cfg.network.bind_resolv_conf = False
        cfg.network.expose_ports = ["8080:8080"]
        cfg.network.host_ports = [5432]

        seen_nf: list[NetworkFilter] = []

        def capture_pasta_args(nf, *args, **kwargs):
            seen_nf.append(nf)
            return ["pasta"]

        with (
            patch.object(pasta_exec, "validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch.object(pasta_exec, "generate_pasta_args", side_effect=capture_pasta_args),
            patch.object(pasta_exec, "_run_detached", return_value=0),
        ):
            rc = pasta_exec.execute_with_audit(cfg, None, lambda c, _fm: list(c.command), detach=True, quiet=True)
        assert rc == 0
        assert len(seen_nf) == 1
        assert seen_nf[0].port_forwarding.expose_ports == []
        assert seen_nf[0].port_forwarding.host_ports == []
        # Original config must stay untouched
        assert cfg.network.expose_ports == ["8080:8080"]

        # 2. _parse_dns_response rejects rcode != 0, spoofed unrelated answer name, and bad rdata len
        A_TYPE = 1
        CNAME_TYPE = 5
        AAAA_TYPE = 28

        class _FakeDpktDns:
            DNS_A = A_TYPE
            DNS_CNAME = CNAME_TYPE
            DNS_AAAA = AAAA_TYPE

            def __init__(self, rcode, qname, answers):
                self.qr = 1
                self.rcode = rcode
                self.qd = [SimpleNamespace(name=qname)]
                self.an = answers

        fake_dpkt_mod = SimpleNamespace(
            dpkt=SimpleNamespace(Error=Exception),
            dns=SimpleNamespace(DNS_R=1, DNS_A=A_TYPE, DNS_CNAME=CNAME_TYPE, DNS_AAAA=AAAA_TYPE),
        )

        # rcode != 0 -> ignored
        res_nx = audit.AuditResult()
        dns_nx = _FakeDpktDns(3, "example.com", [SimpleNamespace(type=A_TYPE, name="example.com", rdata=socket.inet_aton("93.184.216.34"))])
        fake_dpkt_mod.dns.DNS = lambda _p: dns_nx
        with patch.dict(sys.modules, {"dpkt": fake_dpkt_mod}):
            audit._parse_dns_response(b"x", res_nx)
        assert res_nx.dns_queries == {}

        # Spoofed answer name + malformed rdata length -> ignored; valid CNAME chain -> accepted
        res_mixed = audit.AuditResult()
        dns_mixed = _FakeDpktDns(
            0,
            "api.example.com",
            [
                SimpleNamespace(type=A_TYPE, name="evil.spoof.test", rdata=socket.inet_aton("1.2.3.4")),
                SimpleNamespace(type=A_TYPE, name="api.example.com", rdata=b"\x01\x02"),  # truncated
                SimpleNamespace(type=AAAA_TYPE, name="api.example.com", rdata=b"\x00" * 8),  # truncated
                SimpleNamespace(type=CNAME_TYPE, name="api.example.com", cname="edge.example.net"),
                SimpleNamespace(type=A_TYPE, name="edge.example.net", rdata=socket.inet_aton("198.51.100.7")),
            ],
        )
        fake_dpkt_mod.dns.DNS = lambda _p: dns_mixed
        with patch.dict(sys.modules, {"dpkt": fake_dpkt_mod}):
            audit._parse_dns_response(b"x", res_mixed)
        assert res_mixed.dns_queries == {"api.example.com": ["198.51.100.7"]}

        # 3. _reverse_dns_lookup does not block when socket.gethostbyaddr stalls
        def slow_lookup(_ip):
            time.sleep(5.0)
            return ("slow.example", [], [_ip])

        start = time.monotonic()
        with patch("bui.core.net.audit.socket.gethostbyaddr", side_effect=slow_lookup):
            res_ptr = audit._reverse_dns_lookup("198.51.100.99", timeout=0.05)
        elapsed = time.monotonic() - start
        assert res_ptr is None
        assert elapsed < 1.0

    def test_l02_wait_flags_local_netns_forwarder_and_load_time_validation(self, tmp_path):
        from bui.core.compartments.model import CompartmentValidationError, NetworkOverrides
        from bui.core.net import control_server, dns_proxy_script
        from bui.core.net.port_forwarder import HostPortForwarderServer
        from bui.core.profiles import ProfileValidationError, validate_config

        # -w 5 on iptables helpers
        fw = control_server._FirewallExecutor(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            is_multicall=True,
            dry_run=True,
        )
        ipt_argv = fw.ipt_cmd(False, ["-L"])
        assert ipt_argv is not None and "-w" in ipt_argv
        restore_argv = fw.ipt_restore_cmd(False)
        assert restore_argv is not None and "-w" in restore_argv

        seen_ipt: list[list[str]] = []
        proxy_state = dns_proxy_script.DnsProxy(
            upstream_dns="1.1.1.1",
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
        )
        with patch("bui.core.net.dns_proxy_script.subprocess.run", side_effect=lambda cmd, **_kw: seen_ipt.append(list(cmd)) or SimpleNamespace(returncode=0)):
            proxy_state._run_ipt(False, ["-L"])
        assert seen_ipt and "-w" in seen_ipt[0]

        # _is_local_netns_address rejects multicast, unspecified, ipv4-mapped, broadcast
        for bad in ("0.0.0.0", "::", "224.0.0.1", "ff02::1", "::ffff:127.0.0.1", "255.255.255.255"):
            assert control_server._is_local_netns_address(bad) is False
        assert control_server._is_local_netns_address("127.0.0.1") is True
        assert control_server._is_local_netns_address("::1") is True

        # HostPortForwarderServer._remove_forward rejects bool/non-int without raising
        import asyncio

        srv = HostPortForwarderServer(control_socket=tmp_path / "fwd.sock", net_socket=tmp_path / "net.sock")
        resp_bad = asyncio.run(srv._remove_forward({"host_port": True}))
        assert resp_bad["ok"] is False
        resp_bad2 = asyncio.run(srv._remove_forward({"host_port": "not-an-int"}))
        assert resp_bad2["ok"] is False

        # validate_config rejects invalid network modes, cidrs, ports, and chdir
        for mutator in (
            lambda c: setattr(c.network, "network_mode", "bogus"),
            lambda c: setattr(c.network, "hostname_mode", "bogus"),
            lambda c: setattr(c.network, "ip_mode", "bogus"),
            lambda c: setattr(c.network, "ip_cidrs", ["not-a-cidr"]),
            lambda c: setattr(c.network, "host_ports", [0]),
            lambda c: setattr(c.network, "host_ports", [70000]),
            lambda c: setattr(c.network, "host_ports", [True]),
            lambda c: setattr(c.network, "expose_ports", ["bad:spec:extra:foo"]),
            lambda c: setattr(c.process, "chdir", "relative/path"),
            lambda c: setattr(c.process, "chdir", "/tmp\n"),
        ):
            cfg = SandboxConfig(command=["/bin/true"])
            mutator(cfg)
            with pytest.raises(ProfileValidationError):
                validate_config(cfg)

        # NetworkOverrides.from_dict rejects bad host_ports, extra_hosts, extra_cidrs
        for bad_dict in (
            {"host_ports": [0]},
            {"host_ports": [True]},
            {"extra_hosts": [".leading-dot.example"]},
            {"deny_hosts": ["bad host\n"]},
            {"extra_cidrs": ["not-a-cidr"]},
        ):
            with pytest.raises(CompartmentValidationError):
                NetworkOverrides.from_dict(bad_dict)


# ---------------------------------------------------------------------------
# #314 (M-09, M-10, M-11, M-12, M-19): Uninstall, first-run, PID/FD & cleanup
# ---------------------------------------------------------------------------


class TestTicket314UninstallLifecyclePidFdAndCleanup:
    """Verify #314 lifecycle, uninstall ordering, PID reuse, /tmp TOCTOU, and FD fixes."""

    def test_m09_uninstall_teardown_order_keep_data_lock_fallback_registry_and_runtime_dir_lstat(
        self, tmp_path, monkeypatch
    ):
        from bui.core.desktop.media_policy import (
            get_wireplumber_policy_paths,
            render_wireplumber_conf,
            render_wireplumber_lua_script,
        )
        from bui.core.detection import RuntimeDirError, get_runtime_dir
        from bui.core.install_lifecycle import HostPaths, run_uninstall
        from bui.core.runtime.registry import RegistryStateError, _candidate_running_dirs

        # 1. get_runtime_dir rejects symlink XDG_RUNTIME_DIR
        real_rt = tmp_path / "real-rt"
        real_rt.mkdir(mode=0o700)
        os.chmod(real_rt, 0o700)
        sym_rt = tmp_path / "sym-rt"
        sym_rt.symlink_to(real_rt)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(sym_rt))
        with pytest.raises(RuntimeDirError, match="symlink"):
            get_runtime_dir()

        # 2. _candidate_running_dirs(strict=True) rejects symlink/insecure fallback state registry dirs
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(real_rt))
        state_home = tmp_path / "xdg-state"
        bui_state = state_home / "bui"
        bui_state.mkdir(parents=True, mode=0o700)
        rt_sub = bui_state / "runtime"
        rt_sub.mkdir(mode=0o700)
        bad_running = rt_sub / "running"
        bad_running.mkdir(mode=0o755)
        os.chmod(bad_running, 0o755)
        monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
        with pytest.raises(RegistryStateError, match="insecure permissions"):
            _candidate_running_dirs(strict=True)

        bad_running.rmdir()
        bad_running.symlink_to(real_rt)
        with pytest.raises(RegistryStateError, match="symlink"):
            _candidate_running_dirs(strict=True)

        # 3. Full uninstall restarts WirePlumber & removes runtime_dir BEFORE deleting state_dir/.locks
        home = tmp_path / "home"
        rt_parent = tmp_path / "rt-parent"
        rt_parent.mkdir(mode=0o700)
        paths = HostPaths.resolve(home_dir=home, runtime_dir=rt_parent, tmp_dir=tmp_path / "t")
        paths.state_dir.mkdir(parents=True, mode=0o700)
        paths.compartments_dir.mkdir(parents=True, mode=0o700)
        assert paths.runtime_bui_dir is not None
        paths.runtime_bui_dir.mkdir(parents=True, mode=0o700)
        wp_conf, wp_lua = get_wireplumber_policy_paths(
            config_home=paths.xdg_config_home, data_home=paths.xdg_data_home
        )
        wp_conf.parent.mkdir(parents=True, exist_ok=True)
        wp_lua.parent.mkdir(parents=True, exist_ok=True)
        wp_conf.write_text(render_wireplumber_conf(), encoding="utf-8")
        wp_lua.write_text(render_wireplumber_lua_script(), encoding="utf-8")

        events: list[str] = []

        def fake_runner(cmd, **_kw):
            if "wireplumber" in cmd:
                # At WirePlumber restart time, state_dir/.locks must STILL exist (exclusive lock held!)
                assert (paths.compartments_dir / ".locks" / ".inventory.lock").exists()
                events.append("wp-restart")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch("bui.core.install_lifecycle.shutil.which", return_value="/usr/bin/systemctl"):
            rc = run_uninstall(
                paths=paths,
                keep_data=False,
                assume_yes=True,
                uninstall_package=False,
                output_fn=lambda _s: None,
                run_cmd_fn=fake_runner,
            )
        assert rc == 0
        assert events == ["wp-restart"]
        assert not paths.state_dir.exists()
        assert not paths.runtime_bui_dir.exists()

        # 4. --keep-data also coordinates via inventory lock and leaves no temp .locks behind if absent
        home2 = tmp_path / "home2"
        paths2 = HostPaths.resolve(home_dir=home2, tmp_dir=tmp_path / "t2")
        paths2.config_dir.mkdir(parents=True, mode=0o700)
        (paths2.config_dir / "marker").write_text("x", encoding="utf-8")
        rc2 = run_uninstall(
            paths=paths2,
            keep_data=True,
            assume_yes=True,
            uninstall_package=False,
            output_fn=lambda _s: None,
        )
        assert rc2 == 0
        assert not paths2.config_dir.exists()
        assert not paths2.state_dir.exists()

    def test_m10_desktop_entry_hardening_and_sentinel_0600_no_symlink(self, tmp_path):
        from bui.core.desktop.entries import (
            ensure_manager_desktop_entry,
            install_manager_desktop_entry,
        )

        apps_dir = tmp_path / "apps"
        apps_dir.mkdir(mode=0o755)

        # Reject newline/control characters and empty exec_cmd
        for bad_exec in ("", "   ", "bui\nExec=evil", "bui\x00"):
            with pytest.raises(ValueError):
                install_manager_desktop_entry(applications_dir=apps_dir, exec_cmd=bad_exec)

        # Refuse to overwrite symlinked bui.desktop
        victim = tmp_path / "victim.txt"
        victim.write_text("precious", encoding="utf-8")
        (apps_dir / "bui.desktop").symlink_to(victim)
        with pytest.raises(OSError, match="symlink"):
            install_manager_desktop_entry(applications_dir=apps_dir)
        assert victim.read_text(encoding="utf-8") == "precious"
        (apps_dir / "bui.desktop").unlink()

        # ensure_manager_desktop_entry refuses dangling symlink at .desktop-installed
        fake_home = tmp_path / "home"
        (fake_home / "Desktop").mkdir(parents=True)
        state_dir = tmp_path / "state"
        state_dir.mkdir(mode=0o700)
        dangling_target = tmp_path / "should-not-be-created"
        (state_dir / ".desktop-installed").symlink_to(dangling_target)
        res = ensure_manager_desktop_entry(
            home_dir=fake_home,
            applications_dir=apps_dir,
            state_dir=state_dir,
        )
        assert res is None
        assert not dangling_target.exists()
        assert not (apps_dir / "bui.desktop").exists()

        # Clean install writes private 0o600 sentinel in 0o700 state_dir
        (state_dir / ".desktop-installed").unlink()
        created = ensure_manager_desktop_entry(
            home_dir=fake_home,
            applications_dir=apps_dir,
            state_dir=state_dir,
        )
        assert created == apps_dir / "bui.desktop"
        sentinel = state_dir / ".desktop-installed"
        assert stat.S_IMODE(os.lstat(sentinel).st_mode) == 0o600

    def test_m11_pid_reuse_fail_closed_resume_verified_and_kill_fork_reenumeration(self, tmp_path):
        from bui.core.runtime.inspector import get_instance_pids
        from bui.core.runtime.lifecycle import RuntimeControlError, kill_instance, resume_instance
        from bui.core.runtime.registry import RunningInstance, is_instance_alive

        # 1. Fail closed on real /proc when cgroup_path is None and both starttimes are None
        unverified = RunningInstance(
            instance_id="unv1",
            compartment="demo",
            command=["sh"],
            root_pid=os.getpid(),
            root_pid_starttime=None,
            child_pid_starttime=None,
            cgroup_path=None,
        )
        assert is_instance_alive(unverified) is False
        assert get_instance_pids(unverified) == []

        # 2. resume_instance fallback calls signal_verified_pid (never bare os.kill on real /proc)
        inst = RunningInstance(
            instance_id="res1",
            compartment="demo",
            command=["sh"],
            root_pid=4242,
            root_pid_starttime=12345,
        )
        verified_calls: list[tuple[int, int, int]] = []

        def fake_verified(pid, st, sig, **_kw):
            verified_calls.append((pid, st, sig))
            return True

        with (
            patch("bui.core.runtime.lifecycle._resolve_instance_cgroup", return_value=None),
            patch("bui.core.runtime.lifecycle.get_instance_pids", return_value=[4242]),
            patch("bui.core.runtime.lifecycle.read_pid_starttime", return_value=12345),
            patch("bui.core.runtime.lifecycle.signal_verified_pid", side_effect=fake_verified),
            patch("bui.core.runtime.lifecycle.os.kill", side_effect=AssertionError("must not call bare os.kill")),
        ):
            method = resume_instance(inst, running_dir=tmp_path / "r")
        assert method == "sigcont"
        assert verified_calls == [(4242, 12345, signal.SIGCONT)]

        # 3. kill_instance post-SIGKILL loop re-enumerates get_instance_pids and SIGKILLs forked child
        rdir = tmp_path / "run"
        rdir.mkdir(mode=0o700)
        killed_sigs: list[tuple[int, int]] = []
        sigkill_started = False
        alive_set = {5001, 5002}

        def evolving_pids(_inst, **_kw):
            # Newly forked child 5002 appears right as SIGKILL begins on 5001
            if sigkill_started:
                return [5001, 5002]
            return [5001]

        def fake_sig(pid, _st, sig, **_kw):
            nonlocal sigkill_started
            killed_sigs.append((pid, sig))
            if sig == signal.SIGKILL:
                sigkill_started = True
                alive_set.discard(pid)
            return True

        with (
            patch("bui.core.runtime.lifecycle._resolve_instance_cgroup", return_value=None),
            patch("bui.core.runtime.lifecycle.get_instance_pids", side_effect=evolving_pids),
            patch("bui.core.runtime.lifecycle.read_pid_starttime", return_value=777),
            patch("bui.core.runtime.lifecycle._is_tracked_pid_alive", side_effect=lambda p, _s, **_kw: p in alive_set),
            patch("bui.core.runtime.lifecycle.signal_verified_pid", side_effect=fake_sig),
        ):
            kill_instance(inst, running_dir=rdir, timeout=0.05)

        assert (5002, signal.SIGKILL) in killed_sigs

    def test_m12_safe_rmtree_uid_inode_pinning_and_cleanup_proof_and_grace_window(self, tmp_path):
        from bui.core.primitives.fs_tree import safe_rmtree
        from bui.core.runtime.cleanup import plan_temp_cleanup

        # 1. safe_rmtree refuses wrong expected_uid or mismatched expected_dev_ino (even on 0o000 dir!)
        d = tmp_path / "pinned"
        d.mkdir(mode=0o700)
        (d / "keep.txt").write_text("stay", encoding="utf-8")
        st = os.lstat(d)
        os.chmod(d, 0o000)
        try:
            with pytest.raises(PermissionError):
                safe_rmtree(d, expected_uid=os.getuid() + 1)
            with pytest.raises(PermissionError):
                safe_rmtree(d, expected_uid=os.getuid(), expected_dev_ino=(st.st_dev, st.st_ino + 1))
            # Original 0o000 dir and contents must remain intact
            assert stat.S_IMODE(os.lstat(d).st_mode) == 0o000
        finally:
            os.chmod(d, 0o700)
        assert (d / "keep.txt").read_text(encoding="utf-8") == "stay"

        # Matching uid + dev_ino succeeds
        safe_rmtree(d, expected_uid=os.getuid(), expected_dev_ino=(st.st_dev, st.st_ino))
        assert not d.exists()

        # 2. plan_temp_cleanup enforces 0o700, positive bui proof, non-symlink audit.pcap, and grace window
        fake_tmp = tmp_path / "tmp"
        fake_tmp.mkdir()
        rdir = tmp_path / "running"
        rdir.mkdir(mode=0o700)
        old_ts = time.time() - 120.0

        # (a) 0o755 dir -> ignored
        bad_mode = fake_tmp / "bui-net-badmode"
        bad_mode.mkdir(mode=0o755)
        os.chmod(bad_mode, 0o755)
        (bad_mode / "wrapper.sh").write_text("#!/bin/sh\n")
        os.utime(bad_mode, (old_ts, old_ts))

        # (b) empty 0o700 dir (no proof) -> ignored
        empty_dir = fake_tmp / "bui-net-empty"
        empty_dir.mkdir(mode=0o700)
        os.chmod(empty_dir, 0o700)
        os.utime(empty_dir, (old_ts, old_ts))

        # (c) 0o700 dir with unrecognized file -> ignored
        foreign_file_dir = fake_tmp / "bui-net-foreign"
        foreign_file_dir.mkdir(mode=0o700)
        os.chmod(foreign_file_dir, 0o700)
        (foreign_file_dir / "wrapper.sh").write_text("#!/bin/sh\n")
        (foreign_file_dir / "user_notes.txt").write_text("keep")
        os.utime(foreign_file_dir, (old_ts, old_ts))

        # (d) bui-audit-* with symlinked audit.pcap -> untrusted (not removed, not trusted)
        sym_audit = fake_tmp / "bui-audit-sympcap"
        sym_audit.mkdir(mode=0o700)
        os.chmod(sym_audit, 0o700)
        outside = tmp_path / "outside.pcap"
        outside.write_bytes(b"secret")
        (sym_audit / "audit.pcap").symlink_to(outside)
        os.utime(sym_audit, (old_ts, old_ts))

        # (e) brand-new valid 0o700 dir within grace window -> retained as in-use/starting
        fresh_dir = fake_tmp / "bui-net-fresh"
        fresh_dir.mkdir(mode=0o700)
        os.chmod(fresh_dir, 0o700)
        (fresh_dir / "wrapper.sh").write_text("#!/bin/sh\n")

        # (f) aged valid 0o700 dir with proof -> selected for removal with pinned identity
        stale_dir = fake_tmp / "bui-net-stale"
        stale_dir.mkdir(mode=0o700)
        os.chmod(stale_dir, 0o700)
        (stale_dir / "wrapper.sh").write_text("#!/bin/sh\n")
        os.utime(stale_dir, (old_ts, old_ts))

        plan = plan_temp_cleanup(tmp_dir=fake_tmp, running_dir=rdir, min_age_seconds=15.0)
        assert plan.to_remove == (stale_dir,)
        assert stale_dir in plan.to_remove_identities
        assert fresh_dir in plan.active_retained
        for skipped in (bad_mode, empty_dir, foreign_file_dir, sym_audit):
            assert skipped not in plan.to_remove

    def test_m19_execute_direct_fd_handoff_detached_closes_pass_fds_before_on_spawn_and_reaps_child(
        self, tmp_path
    ):
        from bui.core.command_execution import _execute_direct
        from bui.core.net import pasta_exec
        from bui.core.process_runner import _run_detached

        # 1. _execute_direct closes info_r_fd on spawn failure (127) and does NOT double-close pass FDs on error
        from bui.core.runtime import scope as _scope

        cfg = SandboxConfig(command=["/nonexistent_bui_binary_xyz"])
        opened_info_r: list[int] = []
        real_prepare_info = _scope.prepare_info_fd

        def track_prepare_info(cmd):
            new_cmd, r_fd, w_fd = real_prepare_info(cmd)
            if r_fd is not None:
                opened_info_r.append(r_fd)
            return new_cmd, r_fd, w_fd

        with patch("bui.core.runtime.scope.prepare_info_fd", side_effect=track_prepare_info):
            rc = _execute_direct(
                cfg,
                None,
                lambda c, _fm: ["/nonexistent/bwrap", "--", *c.command],
                None,
                [],
                use_pty=False,
                quiet=True,
                use_info_fd=True,
            )
        assert rc == 127
        assert len(opened_info_r) == 1
        with pytest.raises(OSError):
            os.fstat(opened_info_r[0])

        # Verify no double-close when _run_without_pty raises after closing pass_fds
        seccomp_file = tmp_path / "seccomp.bpf"
        seccomp_file.write_bytes(b"bpf")
        close_counts: dict[int, int] = {}
        real_close = os.close

        def counting_close(fd: int) -> None:
            close_counts[fd] = close_counts.get(fd, 0) + 1
            real_close(fd)

        def fail_on_spawn(_pid: int) -> None:
            raise RuntimeError("boom in on_spawn")

        with (
            patch("os.close", side_effect=counting_close),
            pytest.raises(RuntimeError, match="boom in on_spawn"),
        ):
            _execute_direct(
                SandboxConfig(command=["/bin/true"]),
                {"/seccomp.bpf": str(seccomp_file)},
                lambda c, _fm: ["/bin/true"],
                None,
                [],
                use_pty=False,
                quiet=True,
                on_spawn=fail_on_spawn,
            )
        assert all(cnt == 1 for cnt in close_counts.values()), f"Double-close detected: {close_counts}"

        # 2. _run_detached closes child_pass_fds BEFORE calling on_spawn (so read_info_fd gets EOF immediately)
        r_fd, w_fd = os.pipe()
        os.set_inheritable(w_fd, True)
        seen_eof = []

        def check_eof(_pid: int) -> None:
            # Child exits quickly and parent MUST already have closed w_fd!
            import select

            ready, _, _ = select.select([r_fd], [], [], 2.0)
            assert ready, "parent still held w_fd open during on_spawn!"
            data = os.read(r_fd, 64)
            seen_eof.append(data)

        try:
            rc_det = _run_detached(
                [sys.executable, "-c", f"import os; os.write({w_fd}, b'ok')"],
                child_pass_fds=(w_fd,),
                on_spawn=check_eof,
            )
            assert rc_det == 0
            assert seen_eof == [b"ok"]
        finally:
            os.close(r_fd)

        # 3. _run_detached reaps live child before cleaning up when detach_holder fails with cleanup_paths
        marker_tmp = tmp_path / "bui-net-cleanup-race"
        marker_tmp.mkdir(mode=0o700)
        child_pids: list[int] = []
        with patch("bui.core.runtime.detach_launcher.spawn_detach_holder", return_value=None):
            rc_fail = _run_detached(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                cleanup_paths=(str(marker_tmp),),
                on_spawn=child_pids.append,
            )
        assert rc_fail == 1
        assert not marker_tmp.exists()
        assert len(child_pids) == 1
        # Child must have been reaped (dead)
        deadline = time.monotonic() + 2.0
        still_alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(child_pids[0], 0)
                time.sleep(0.05)
            except ProcessLookupError:
                still_alive = False
                break
        assert not still_alive, f"Detached child {child_pids[0]} was left alive after holder failure!"

        # 4. Foreground execute_with_audit reaps descendants + SIGKILL on KeyboardInterrupt
        audit_cfg = SandboxConfig(command=["true"])
        audit_cfg.network.network_mode = "audit"
        audit_cfg.network.bind_resolv_conf = False
        fake_proc = MagicMock()
        fake_proc.pid = 77777
        fake_proc.wait.side_effect = [KeyboardInterrupt(), subprocess.TimeoutExpired(["pasta"], 2.0), 0]
        signaled_desc: list[tuple[list[tuple[int, int]], int]] = []

        with (
            patch("bui.core.net.utils.discover_host_and_lan_cidrs_with_status", return_value=([], [])),
            patch.object(pasta_exec, "validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch.object(pasta_exec, "generate_pasta_args", return_value=["pasta"]),
            patch("bui.core.net.pasta_exec.subprocess.Popen", return_value=fake_proc),
            patch("bui.core.process_runner._snapshot_descendants", return_value=[(77778, 1234)]),
            patch("bui.core.process_runner._signal_tracked_descendants", side_effect=lambda t, s: signaled_desc.append((list(t), s))),
        ):
            rc_int = pasta_exec.execute_with_audit(
                audit_cfg,
                None,
                lambda c, _fm: list(c.command),
                quiet=True,
                on_spawn=lambda _p: None,
            )
        assert rc_int == 130
        fake_proc.terminate.assert_called_once()
        fake_proc.kill.assert_called_once()
        assert any(sig == signal.SIGTERM for _, sig in signaled_desc)
        assert any(sig == signal.SIGKILL for _, sig in signaled_desc)


# ---------------------------------------------------------------------------
# #317 (M-13, M-15, M-16, M-17, M-18, M-20): Paths, flags, dir_usage & DoS
# ---------------------------------------------------------------------------


class TestTicket317PathsLaunchFlagsDirUsageAndDos:
    """Verify #317 hardening across fileutils, suggestions, host_path, shims, profiles, CLI & storage."""

    def test_m13_dir_usage_nofollow_bounded_and_compartment_suggestions_capped(self, tmp_path):
        from bui.core.compartments import create_compartment
        from bui.core.fileutils import dir_usage
        from bui.manager.launch_suggest import collect_compartment_suggestions

        # 1. dir_usage refuses symlink root, never traverses outside symlink dirs, and honors max_entries
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "huge.bin").write_bytes(b"X" * 10_000)

        tree = tmp_path / "tree"
        tree.mkdir()
        (tree / "a.txt").write_bytes(b"hello")
        (tree / "escape").symlink_to(outside)

        sym_root = tmp_path / "sym-root"
        sym_root.symlink_to(tree)
        assert dir_usage(sym_root) == (0, 0)

        total_bytes, count = dir_usage(tree)
        assert total_bytes == 5  # Must NOT include outside/huge.bin!
        assert count == 2  # a.txt + symlink entry

        # Entry budget cap
        many = tmp_path / "many"
        many.mkdir()
        for i in range(25):
            (many / f"f{i}").write_bytes(b"1234")
        capped_bytes, capped_count = dir_usage(many, max_entries=10)
        assert capped_count == 10
        assert capped_bytes == 40

        # 2. collect_compartment_suggestions caps home bin entries & uses dir_fd + O_NOFOLLOW
        comp_root = tmp_path / "comps"
        comp = create_compartment("capbox", policy="untrusted", base_dir=comp_root)
        bin_dir = comp.get_home_dir(comp_root) / ".local" / "bin"
        bin_dir.mkdir(parents=True)
        for i in range(20):
            p = bin_dir / f"tool{i:02d}"
            p.write_text("#!/bin/sh\n")
            os.chmod(p, 0o755)
        items = collect_compartment_suggestions(comp, base_dir=comp_root, max_home_entries=5)
        home_items = [s for s in items if s.source == "home"]
        assert len(home_items) == 5

    def test_m15_shebang_symlink_blocked_shim_fifo_safe_and_exec_bind_hardening(self, tmp_path, monkeypatch):
        from bui.core.desktop.shims import SHIM_MARKER_PREFIX, is_bui_shim
        from bui.core.executable_bind import is_path_covered, resolve_command_executable
        from bui.core.host_path import _discover_host_path_details

        # 1. Symlink shebang interpreter pointing into ~/.ssh must NOT be bound
        fake_home = tmp_path / "home"
        ssh_dir = fake_home / ".ssh"
        ssh_dir.mkdir(parents=True)
        ssh_key = ssh_dir / "id_ed25519"
        ssh_key.write_text("SECRET_SSH_KEY")
        os.chmod(ssh_key, 0o755)

        safe_dir = tmp_path / "safe"
        safe_dir.mkdir()
        interp_link = safe_dir / "python-alias"
        interp_link.symlink_to(ssh_key)

        bin_dir = fake_home / "mytools"
        bin_dir.mkdir()
        script = bin_dir / "wrapped-tool"
        script.write_text(f"#!{interp_link}\nprint('hi')\n")
        os.chmod(script, 0o755)

        ro_binds, path_entries, _masked = _discover_host_path_details(
            host_path_env=f"{bin_dir}/../mytools/",
            home_dir=fake_home,
        )
        assert path_entries == [str(bin_dir)]
        assert all(ssh_dir not in b.parents and b != ssh_dir and b != ssh_key for b in ro_binds)

        # 2. is_bui_shim returns False immediately on FIFO without blocking
        fifo = tmp_path / "trap.fifo"
        os.mkfifo(fifo)
        start = time.monotonic()
        assert is_bui_shim(fifo) is False
        assert (time.monotonic() - start) < 1.0

        # 3. resolve_command_executable skips bui shims and falls back to real binary
        shim_dir = tmp_path / "shims"
        real_dir = tmp_path / "real-bin"
        shim_dir.mkdir()
        real_dir.mkdir()
        shim_file = shim_dir / "mytool"
        shim_file.write_text(f"#!/bin/sh\n{SHIM_MARKER_PREFIX} compartment=other target=/bin/true\n")
        os.chmod(shim_file, 0o755)
        real_file = real_dir / "mytool"
        real_file.write_text("#!/bin/sh\necho real\n")
        os.chmod(real_file, 0o755)

        monkeypatch.setenv("PATH", f"{shim_dir}{os.pathsep}{real_dir}")
        assert resolve_command_executable(["mytool"]) == real_file.resolve()
        # Direct shim path or PATH containing only shim -> None
        assert resolve_command_executable([str(shim_file)]) is None
        monkeypatch.setenv("PATH", str(shim_dir))
        assert resolve_command_executable(["mytool"]) is None

        # 4. is_path_covered requires readonly=True, empty_tmpfs=False, and matching dest
        target = Path("/opt/tool/bin/tool")
        assert is_path_covered(target, [BoundDirectory(path=Path("/opt/tool"), readonly=False)]) is False
        assert is_path_covered(target, [BoundDirectory(path=Path("/opt/tool"), readonly=True, empty_tmpfs=True)]) is False
        assert is_path_covered(target, [BoundDirectory(path=Path("/opt/tool"), dest=Path("/other"), readonly=True)]) is False
        assert is_path_covered(target, [BoundDirectory(path=Path("/opt/tool"), readonly=True)]) is True

    def test_m16_materialize_builtin_profile_0600_and_dangling_symlink_refusal(self, tmp_path):
        from bui.core.default_profiles import materialize_builtin_profile

        pol_dir = tmp_path / "policies"
        pol_dir.mkdir(mode=0o700)
        dangling_target = tmp_path / "victim.json"
        (pol_dir / "untrusted.json").symlink_to(dangling_target)

        with pytest.raises(PermissionError, match="symlink"):
            materialize_builtin_profile("untrusted", profiles_dir=pol_dir)
        assert not dangling_target.exists()

        # Clean materialization creates 0o700 dir + 0o600 file
        fresh_dir = tmp_path / "fresh-policies"
        out = materialize_builtin_profile("browser", profiles_dir=fresh_dir)
        assert out == fresh_dir / "browser.json"
        assert stat.S_IMODE(os.lstat(fresh_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.lstat(out).st_mode) == 0o600

    def test_m17_validate_config_rejects_unstripped_and_newline_values(self):
        from bui.core.profiles import ProfileValidationError, validate_config

        bad_mutations = (
            lambda c: setattr(c.user, "username", "sandbox\n"),
            lambda c: setattr(c.user, "username", "   "),
            lambda c: setattr(c.user, "username", " sandbox"),
            lambda c: setattr(c.hostname, "custom_hostname", "box\n"),
            lambda c: setattr(c.hostname, "custom_hostname", "   "),
            lambda c: setattr(c.vfs, "tmpfs_size", "100M\n"),
            lambda c: setattr(c.process, "tasks_max", "512 "),
            lambda c: setattr(c.process, "memory_max", "2G\n"),
            lambda c: setattr(c.process, "cpu_quota", "50%\t"),
            lambda c: setattr(c.network, "dns_server", "1.1.1.1\n"),
            lambda c: setattr(c.network, "ip_cidrs", ["10.0.0.0/8 "]),
        )
        for mutate in bad_mutations:
            cfg = SandboxConfig(command=["/bin/true"])
            mutate(cfg)
            with pytest.raises(ProfileValidationError):
                validate_config(cfg)

        # Valid clean values (including case-insensitive memory_max/tasks_max) still pass
        ok = SandboxConfig(command=["/bin/true"])
        ok.user.username = "sandbox"
        ok.hostname.custom_hostname = "MyHost-1"
        ok.vfs.tmpfs_size = "100M"
        ok.process.tasks_max = "INFINITY"
        ok.process.memory_max = "2g"
        ok.process.cpu_quota = "150%"
        validate_config(ok)

    def test_m18_bui_launch_stops_flag_parsing_at_command_and_rejects_dual_compartment(self):
        from bui.cli.launch_cli import parse_launch_args

        # Inner command flags after command name MUST NOT be consumed as sandbox flags
        args, cmd, comp = parse_launch_args(
            ["--compartment", "work", "python3", "--bind-rw", "/etc", "--policy", "ai-cli", "--bind-cwd"]
        )
        assert comp == "work"
        assert args.bind_rw == []
        assert args.profile is None
        assert args.bind_cwd is None
        assert cmd == ["python3", "--bind-rw", "/etc", "--policy", "ai-cli", "--bind-cwd"]

        # Without compartment, first positional stops flag scanning immediately
        args2, cmd2, comp2 = parse_launch_args(["echo", "--bind-env", "FOO=bar", "--detach"])
        assert comp2 is None
        assert args2.bind_env == []
        assert args2.detach is False
        assert cmd2 == ["echo", "--bind-env", "FOO=bar", "--detach"]

        # Simultaneous positional compartment AND --compartment rejected (even when equal)
        for bad_argv in (
            ["work", "--compartment", "work", "--", "sh"],
            ["work", "--compartment", "other", "--", "sh"],
        ):
            with pytest.raises(SystemExit):
                parse_launch_args(bad_argv)

    def test_m20_proc_caps_kmp_overlap_and_clone_0000_entries_and_keyboard_interrupt(self, tmp_path):
        from bui.cli.runtime import _unseen_suffix_after_overlap
        from bui.core.compartments import CompartmentError, clone_compartment, create_compartment
        from bui.core.runtime.inspector import ProcessInfo, read_process_info
        from bui.core.runtime.ports import _collect_process_socket_inodes

        # 1. /proc/<pid>/cmdline read is capped at 16 KiB
        fake_proc = tmp_path / "proc"
        pdir = fake_proc / "1234"
        pdir.mkdir(parents=True)
        (pdir / "status").write_text("Name:\tflood\nState:\tS (sleeping)\nPPid:\t1\nNSpid:\t1234\n")
        (pdir / "cmdline").write_bytes(b"a" * 65536)
        (pdir / "stat").write_text("1234 (flood) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100\n")
        info = read_process_info(1234, proc_root=fake_proc)
        assert info is not None
        assert len(info.cmdline) == 16384

        # 2. _collect_process_socket_inodes enforces max_fds_per_proc cap
        fd_dir = pdir / "fd"
        fd_dir.mkdir()
        for i in range(30):
            (fd_dir / str(i)).symlink_to(f"socket:[{10000 + i}]")
        proc_info = ProcessInfo(pid=1234, ppid=1, name="app", state="S", cmdline="app", in_inner_pidns=True, pidns_depth=2)
        inode_map, _dns = _collect_process_socket_inodes(
            [proc_info],
            proc_root=fake_proc,
            inner_pids={1234},
            max_fds_per_proc=10,
        )
        assert len(inode_map) == 10

        # 3. O(N) KMP _unseen_suffix_after_overlap correctness & speed on worst-case 64 KiB input
        assert _unseen_suffix_after_overlap("hello world", "world! next") == "! next"
        assert _unseen_suffix_after_overlap("abc", "abc") == ""
        assert _unseen_suffix_after_overlap("aaaa", "aaab") == "b"
        assert _unseen_suffix_after_overlap("xyz", "abc") == "abc"
        big_a = "a" * 65536
        t0 = time.monotonic()
        assert _unseen_suffix_after_overlap(big_a, big_a[:-1] + "b") == "b"
        assert (time.monotonic() - t0) < 0.5

        # 4. clone_compartment handles 0o000 owner-owned files/dirs, preserves modes, converts OSError, cleans on KeyboardInterrupt
        base = tmp_path / "compartments"
        rdir = tmp_path / "running"
        rdir.mkdir(mode=0o700)
        src = create_compartment("locked-src", policy="untrusted", base_dir=base)
        src_home = src.get_home_dir(base)
        locked_dir = src_home / "locked_dir"
        locked_dir.mkdir(mode=0o700)
        locked_file = locked_dir / "secret_000.txt"
        locked_file.write_text("hidden-payload", encoding="utf-8")
        os.chmod(locked_file, 0o000)
        os.chmod(locked_dir, 0o000)

        try:
            cloned = clone_compartment(
                "locked-src", "locked-dst", copy_home=True, base_dir=base, running_dir=rdir
            )
            dst_dir = cloned.get_home_dir(base) / "locked_dir"
            # Source and destination directories both preserve 0o000 mode!
            assert stat.S_IMODE(os.lstat(locked_dir).st_mode) == 0o000
            assert stat.S_IMODE(os.lstat(dst_dir).st_mode) == 0o000
            os.chmod(dst_dir, 0o700)
            dst_file = dst_dir / "secret_000.txt"
            assert stat.S_IMODE(os.lstat(dst_file).st_mode) == 0o000
            os.chmod(dst_file, 0o600)
            assert dst_file.read_text(encoding="utf-8") == "hidden-payload"
        finally:
            os.chmod(locked_dir, 0o700)
            os.chmod(locked_file, 0o600)

        # OSError during copy raises CompartmentError (not raw OSError) and removes staging dir
        with (
            patch("bui.core.compartments.storage._safe_copy_tree_fd", side_effect=PermissionError("denied")),
            pytest.raises(CompartmentError, match="Failed to copy home directory"),
        ):
            clone_compartment("locked-src", "fail-err", copy_home=True, base_dir=base, running_dir=rdir)
        assert not list(base.glob(".clone-*"))

        # KeyboardInterrupt during copy cleans up staging dir via except BaseException
        with (
            patch("bui.core.compartments.storage._safe_copy_tree_fd", side_effect=KeyboardInterrupt()),
            pytest.raises(KeyboardInterrupt),
        ):
            clone_compartment("locked-src", "fail-int", copy_home=True, base_dir=base, running_dir=rdir)
        assert not list(base.glob(".clone-*"))
