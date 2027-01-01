"""Tests for live pasta network controller, reloadable DNS proxy, and `bui net` CLI (T12)."""

from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from bui import cli
from bui.core.model.network_filter import FilterMode, HostnameFilter, IPFilter, NetworkFilter, NetworkMode
from bui.core.net.control import NetControlClient, NetControlError
from bui.core.net.control_server import LiveNetController, serve_control_socket
from bui.core.net.dns_forward import DNSForwarding
from bui.core.net.dns_proxy import build_dns_proxy_config
from bui.core.net.dns_proxy_script import DnsProxy
import shutil
from bui.core.model.network_filter import AuditConfig
from bui.core.net.dns_forward import read_dns_forwarding
from bui.core.net.filtering import (
    build_pasta_bootstrap_cmd,
    create_launch_plan,
    validate_filtering_requirements,
)
from bui.core.runtime import RunningInstance, register_running_instance
from bui.core.net.pasta_args import generate_pasta_args


class TestLiveNetController:
    """Unit tests for LiveNetController command handling and validation."""

    def test_cut_and_restore_are_idempotent(self):
        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dry_run=True,
        )

        st1 = ctrl.handle_request({"cmd": "network.cut"})
        assert st1["ok"] is True
        assert st1["cut"] is True
        assert ["/sbin/iptables", "-w", "5", "-A", "BUI_KILLSWITCH", "-j", "DROP"] in ctrl.applied_commands
        assert ["/sbin/ip6tables", "-w", "5", "-A", "BUI_KILLSWITCH", "-j", "DROP"] in ctrl.applied_commands

        # Second cut is a no-op
        count_before = len(ctrl.applied_commands)
        ctrl.handle_request({"cmd": "network.cut"})
        assert len(ctrl.applied_commands) == count_before

        # Restore flushes ONLY BUI_KILLSWITCH — never deletes OUTPUT -j DROP (#170)
        st2 = ctrl.handle_request({"cmd": "network.restore"})
        assert st2["cut"] is False
        assert ["/sbin/iptables", "-w", "5", "-F", "BUI_KILLSWITCH"] in ctrl.applied_commands
        assert ["/sbin/ip6tables", "-w", "5", "-F", "BUI_KILLSWITCH"] in ctrl.applied_commands
        assert ["/sbin/iptables", "-w", "5", "-D", "OUTPUT", "-j", "DROP"] not in ctrl.applied_commands

    def test_firewall_reload_validates_cidrs_and_preserves_cut_atomically(self):
        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_aliases=["169.254.53.53"],
            dry_run=True,
        )
        ctrl.handle_request({"cmd": "network.cut"})
        ctrl.applied_commands.clear()
        ctrl.applied_restore_rules.clear()

        # Invalid CIDR rejected cleanly
        bad = ctrl.handle_request({
            "cmd": "firewall.reload",
            "ip_mode": "blacklist",
            "ip_cidrs": ["not-a-cidr; rm -rf /"],
        })
        assert bad["ok"] is False

        ok = ctrl.handle_request({
            "cmd": "firewall.reload",
            "ip_mode": "blacklist",
            "ip_cidrs": ["10.0.0.0/8", "fc00::/7"],
        })
        assert ok["ok"] is True
        assert ok["firewall"]["ip_mode"] == "blacklist"
        # Atomic iptables-restore / ip6tables-restore payloads include BUI_KILLSWITCH DROP
        assert len(ctrl.applied_restore_rules) == 2
        v4_ruleset = ctrl.applied_restore_rules[0][1]
        v6_ruleset = ctrl.applied_restore_rules[1][1]
        assert "-A BUI_KILLSWITCH -j DROP" in v4_ruleset
        assert "-A OUTPUT -j BUI_KILLSWITCH" in v4_ruleset
        assert "-A OUTPUT -d 10.0.0.0/8 -j DROP" in v4_ruleset
        assert "-A OUTPUT -p udp --dport 53 -m mark ! --mark 0x53 -j DROP" in v4_ruleset
        assert "-A OUTPUT -p tcp --dport 853 -j DROP" in v4_ruleset
        assert "-A BUI_KILLSWITCH -j DROP" in v6_ruleset
        assert "-A OUTPUT -d fc00::/7 -j DROP" in v6_ruleset

    def test_firewall_reload_respects_loopback_blacklist_while_allowing_dns_proxy(self, tmp_path):
        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=tmp_path / "dns_rules.json",
            dns_aliases=["169.254.53.53"],
            dry_run=True,
        )
        ok = ctrl.handle_request({
            "cmd": "firewall.reload",
            "ip_mode": "blacklist",
            "ip_cidrs": ["127.0.0.0/8", "::1/128"],
        })
        assert ok["ok"] is True
        v4_lines = ctrl.applied_restore_rules[0][1].splitlines()
        # Direct DNS alias access must require SO_MARK 0x53 when DNS proxy is active
        assert "-A OUTPUT -d 169.254.53.53 -p udp --dport 53 -m mark --mark 0x53 -j ACCEPT" in v4_lines
        dns_lo_idx = v4_lines.index("-A OUTPUT -o lo -p udp --dport 53 -j ACCEPT")
        ext_dns_drop_idx = v4_lines.index("-A OUTPUT -p udp --dport 53 -m mark ! --mark 0x53 -j DROP")
        drop_lo_idx = v4_lines.index("-A OUTPUT -d 127.0.0.0/8 -j DROP")
        assert dns_lo_idx < ext_dns_drop_idx < drop_lo_idx
        assert "-A OUTPUT -o lo -j ACCEPT" not in v4_lines

        # Status returns cached line count without JSON-parsing every entry;
        # status(include_log=True) fetches both in a single request
        log_file = tmp_path / "fast.jsonl"
        log_file.write_text('{"ts": 1.0, "hostname": "a.com", "action": "allow"}\n{"ts": 2.0, "hostname": "b.com", "action": "block"}\n')
        ctrl2 = LiveNetController(dns_log_file=log_file, dry_run=True)
        with patch.object(ctrl2, "_read_dns_log", side_effect=AssertionError("status must not JSON-parse log")):
            st_only = ctrl2.handle_request({"cmd": "status"})
            assert st_only["log_count"] == 2
        st_full = ctrl2.handle_request({"cmd": "status", "include_log": True, "limit": 10})
        assert st_full["log_count"] == 2
        assert len(st_full["entries"]) == 2

    def test_dns_allow_block_and_sighup_signal(self, tmp_path):
        rules_file = tmp_path / "dns_rules.json"
        pid_file = tmp_path / "dns.pid"
        pid_file.write_text("4242")

        ctrl = LiveNetController(
            dns_rules_file=rules_file,
            dns_pid_file=pid_file,
            initial_state={"dns_mode": "off", "dns_hosts": []},
            dry_run=True,
        )

        with patch("bui.core.net.control_server.os.kill") as mock_kill:
            # Blocking from 'off' switches to 'blacklist'
            st = ctrl.handle_request({"cmd": "dns.block", "host": "Evil.COM."})
            assert st["ok"] is True
            assert st["dns"]["mode"] == "blacklist"
            assert st["dns"]["hosts"] == ["evil.com"]
            mock_kill.assert_called_with(4242, signal.SIGHUP)

            # Allowing removes from blacklist
            st2 = ctrl.handle_request({"cmd": "dns.allow", "host": "evil.com"})
            assert st2["dns"]["hosts"] == []

            # Whitelist mode adds/removes cleanly AND blocks subdomains via deny_hosts (#167)
            ctrl.handle_request({"cmd": "dns.reload", "mode": "whitelist", "hosts": ["api.openai.com", "github.com"]})
            st3 = ctrl.handle_request({"cmd": "dns.allow", "host": "pypi.org"})
            assert st3["dns"]["hosts"] == ["api.openai.com", "github.com", "pypi.org"]
            st4 = ctrl.handle_request({"cmd": "dns.block", "host": "pypi.org"})
            assert st4["dns"]["hosts"] == ["api.openai.com", "github.com"]
            st5 = ctrl.handle_request({"cmd": "dns.block", "host": "gist.github.com"})
            assert st5["dns"]["deny_hosts"] == ["gist.github.com"]

            saved = json.loads(rules_file.read_text())
            assert saved["mode"] == "whitelist"
            assert saved["hosts"] == ["api.openai.com", "github.com"]
            assert saved["deny_hosts"] == ["gist.github.com"]


class TestReloadableDnsProxyScript:
    """Verify dns_proxy_script.DnsProxy supports off mode, live SIGHUP reload, and JSONL logging."""

    def test_dns_proxy_reloads_rules_and_logs_queries(self, tmp_path):
        rules_file = tmp_path / "rules.json"
        log_file = tmp_path / "queries.jsonl"
        rules_file.write_text(json.dumps({"mode": "off", "hosts": []}))

        hf = HostnameFilter(mode=FilterMode.OFF, hosts=[])
        cfg = build_dns_proxy_config(
            hf,
            upstream_dns="1.1.1.1",
            rules_file=str(rules_file),
            log_file=str(log_file),
        )
        proxy = DnsProxy.from_config_dict(cfg)

        assert proxy.should_block("api.openai.com") is False
        proxy.log_query("api.openai.com", False)

        # Live reload into blacklist mode
        rules_file.write_text(json.dumps({"mode": "blacklist", "hosts": ["evil.example"]}))
        proxy.reload_rules()
        assert proxy.mode == "blacklist"
        assert proxy.should_block("evil.example") is True
        assert proxy.should_block("sub.evil.example") is True
        assert proxy.should_block("good.example") is False
        proxy.log_query("evil.example", True)

        lines = [json.loads(line) for line in log_file.read_text().splitlines() if line.strip()]
        assert len(lines) == 2
        assert lines[0]["hostname"] == "api.openai.com"
        assert lines[0]["action"] == "allow"
        assert lines[1]["hostname"] == "evil.example"
        assert lines[1]["action"] == "block"

    def test_dns_proxy_safe_path_escaping_and_log_rotation(self, tmp_path):
        log_file = tmp_path / "rotate.jsonl"
        hf = HostnameFilter(mode=FilterMode.OFF, hosts=[])
        cfg = build_dns_proxy_config(
            hf,
            upstream_dns="1.1.1.1",
            rules_file='/tmp/bad\nname"test.json',
            log_file=str(log_file),
        )
        # Round-trip through JSON just like wrapper startup does
        proxy = DnsProxy.from_config_dict(json.loads(json.dumps(cfg)))
        assert proxy.rules_file == '/tmp/bad\nname"test.json'

        proxy.max_log_bytes = 400
        for i in range(40):
            proxy.log_query(f"host-{i}.example.com", False)
        assert log_file.stat().st_size <= 500
        entries = [json.loads(line) for line in log_file.read_text().splitlines() if line.strip()]
        assert entries[-1]["hostname"] == "host-39.example.com"
        assert len(entries) < 40


class TestUnixControlSocketAndSecurity:
    """Verify real Unix socket server, 0600 permissions, bwrap isolation, and CLI."""

    def test_unix_socket_client_and_bui_net_cli(self, tmp_path, capsys):
        rdir = tmp_path / "running"
        rdir.mkdir()
        sock_path = rdir / "inst1.net.sock"
        log_file = tmp_path / "dns_log.jsonl"
        log_file.write_text(
            json.dumps({"ts": 100.0, "hostname": "api.anthropic.com", "action": "allow", "mode": "off"}) + "\n"
        )
        rules_file = tmp_path / "dns_rules.json"

        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=rules_file,
            dns_log_file=log_file,
            dry_run=True,
        )

        # Spawn a dummy child to watch, then stop server when done
        stopper = subprocess.Popen(["/bin/sleep", "30"])
        server_thread = threading.Thread(
            target=serve_control_socket,
            args=(sock_path, ctrl),
            kwargs={"watch_pid": stopper.pid},
            daemon=True,
        )
        server_thread.start()

        try:
            deadline = time.monotonic() + 3.0
            while not sock_path.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert sock_path.exists()
            assert stat.S_IMODE(sock_path.stat().st_mode) == 0o600

            client = NetControlClient(sock_path)
            assert client.status()["cut"] is False
            assert client.cut_network()["cut"] is True
            assert client.restore_network()["cut"] is False
            assert client.block_host("tracker.bad")["dns"]["hosts"] == ["tracker.bad"]
            assert client.allow_host("tracker.bad")["dns"]["hosts"] == []
            st_combined, entries_combined = client.status_with_log(limit=10)
            assert st_combined["ok"] is True
            assert len(entries_combined) == 1
            assert entries_combined[0]["hostname"] == "api.anthropic.com"

            entries = client.get_dns_log()
            assert len(entries) == 1
            assert entries[0]["hostname"] == "api.anthropic.com"

            # Exercise `bui net ...` CLI against the real socket
            from bui.core.runtime.registry import read_pid_starttime

            register_running_instance(
                RunningInstance(
                    instance_id="inst1",
                    compartment="agents",
                    command=["pi"],
                    root_pid=os.getpid(),
                    root_pid_starttime=read_pid_starttime(os.getpid()),
                    network_mode="filter",
                    net_control_socket=str(sock_path),
                ),
                running_dir=rdir,
            )

            cli.handle_net_command(["status", "agents"], running_dir=rdir)
            assert "network=active" in capsys.readouterr().out

            cli.handle_net_command(["cut", "agents"], running_dir=rdir)
            assert "Cut network" in capsys.readouterr().out
            assert client.status()["cut"] is True

            cli.handle_net_command(["restore", "agents"], running_dir=rdir)
            assert "Restored network" in capsys.readouterr().out

            cli.handle_net_command(["block-host", "agents", "ads.example"], running_dir=rdir)
            assert "Blocked 'ads.example'" in capsys.readouterr().out

            cli.handle_net_command(["log", "agents", "--json"], running_dir=rdir)
            logged = json.loads(capsys.readouterr().out)
            assert logged[0]["hostname"] == "api.anthropic.com"
        finally:
            stopper.terminate()
            stopper.wait(timeout=3)
            server_thread.join(timeout=3)

        # Socket cleaned up automatically when watched PID exits
        assert not sock_path.exists()

    def test_launch_plan_keeps_control_socket_outside_bwrap_sandbox(self, tmp_path):
        work_tmp = tmp_path / "bui-net-test"
        work_tmp.mkdir(mode=0o700)
        ctrl_sock = tmp_path / "running" / "abc123.net.sock"

        nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            ip_filter=IPFilter(mode=FilterMode.BLACKLIST, cidrs=["127.0.0.0/8"]),
            hostname_filter=HostnameFilter(mode=FilterMode.OFF, hosts=[]),
        )
        dns_fwd = DNSForwarding(servers=(("169.254.53.53", "192.168.1.1"),))
        bwrap_cmd = ["bwrap", "--unshare-user", "--disable-userns", "--ro-bind", "/usr", "/usr", "--", "bash"]

        plan_path = create_launch_plan(
            nf,
            bwrap_cmd,
            "/sbin/iptables",
            "/sbin/ip6tables",
            False,
            tmp_path=work_tmp,
            dns_forwarding=dns_fwd,
            control_socket_path=ctrl_sock,
        )
        assert list(work_tmp.glob("*.sh")) == []
        raw_plan = plan_path.read_text(encoding="utf-8")
        plan = json.loads(raw_plan)

        # Control server plan references control_server.py and socket, never auth_token
        ctrl = plan["control_server"]
        assert ctrl is not None
        assert ctrl["script_path"].endswith("control_server.py")
        assert str(ctrl_sock) in ctrl["args"]
        net_state_raw = (work_tmp / "net_state.json").read_text(encoding="utf-8")
        net_state = json.loads(net_state_raw)
        assert "auth_token" not in net_state
        token_path = Path(net_state["auth_token_file"])
        token_val = token_path.read_text(encoding="utf-8").strip()
        assert token_val
        assert token_val not in raw_plan
        assert token_val not in net_state_raw

        # Regression test: even when hostname_filter is OFF, live DNS proxy needs loopback port 53
        # accepted BEFORE 127.0.0.0/8 is dropped!
        v4_lines = [" ".join(r) for r in plan["firewall"]["v4_rules"]]
        lo_dns_pos = v4_lines.index("-A OUTPUT -o lo -p udp --dport 53 -j ACCEPT")
        lo_drop_pos = v4_lines.index("-A OUTPUT -d 127.0.0.0/8 -j DROP")
        assert lo_dns_pos < lo_drop_pos

        # Final exec_argv MUST NOT mount tmp_dir, control socket, or rules inside bwrap!
        exec_argv = plan["exec_argv"]
        assert exec_argv[0] == "bwrap"
        exec_joined = " ".join(exec_argv)
        assert f"--bind {work_tmp}" not in exec_joined
        assert str(ctrl_sock) not in exec_joined
        assert str(ctrl_sock.parent) not in exec_joined
        assert "dns_rules.json" not in exec_joined
        assert "dns_log.jsonl" not in exec_joined
        assert "dns_proxy.pid" not in exec_joined
        assert "net_state.json" not in exec_joined
        # Only read-only resolv.conf is mounted inside bwrap
        assert f"--ro-bind {work_tmp / 'resolv.conf'} /etc/resolv.conf" in exec_joined
        # Direct DNS alias access restricted to SO_MARK 0x53 (unforgeable without CAP_NET_ADMIN)
        assert "-A OUTPUT -d 169.254.53.53 -p udp --dport 53 -m mark --mark 0x53 -j ACCEPT" in v4_lines

    def test_double_dash_preserves_net_as_command(self):
        with patch.object(sys, "argv", ["bui", "--", "net"]):
            parsed = cli.parse_args()
            assert parsed.command == ["net"]

    def test_dns_proxy_marked_upstream_allowed_and_pure_ip_no_alias_does_not_drop_53(self, tmp_path):
        from bui.core.net.iptables import generate_iptables_rules

        # 1. Hostname whitelist with DNS proxy and NO dns_forwarding aliases must accept
        # SO_MARK 0x53 upstream queries BEFORE final DROP so proxy reaches direct resolvers.
        nf_wl = NetworkFilter(
            mode=NetworkMode.FILTER,
            hostname_filter=HostnameFilter(mode=FilterMode.WHITELIST, hosts=["example.com"]),
        )
        v4, v6 = generate_iptables_rules(nf_wl, dns_forwarding=None)
        mark_accept = "iptables -A OUTPUT -p udp --dport 53 -m mark --mark 0x53 -j ACCEPT"
        ext_drop = "iptables -A OUTPUT -p udp --dport 53 -m mark ! --mark 0x53 -j DROP"
        final_drop = "iptables -A OUTPUT -j DROP"
        assert mark_accept in v4
        assert v4.index(mark_accept) < v4.index(ext_drop) < v4.index(final_drop)
        assert "ip6tables -A OUTPUT -p udp --dport 53 -m mark --mark 0x53 -j ACCEPT" in v6

        # 2. Pure IP blacklist with NO DNS proxy and NO DNS forwarding aliases must not
        # silently drop unmarked port 53 traffic.
        nf_ip = NetworkFilter(
            mode=NetworkMode.FILTER,
            ip_filter=IPFilter(mode=FilterMode.BLACKLIST, cidrs=["10.0.0.0/8"]),
            hostname_filter=HostnameFilter(mode=FilterMode.OFF, hosts=[]),
        )
        v4_ip, _ = generate_iptables_rules(nf_ip, dns_forwarding=None)
        assert ext_drop not in v4_ip

    def test_dns_proxy_sighup_handler_is_async_signal_safe(self, tmp_path):
        rules_file = tmp_path / "rules.json"
        rules_file.write_text(json.dumps({"mode": "off", "hosts": []}))
        hf = HostnameFilter(mode=FilterMode.OFF, hosts=[])
        cfg = build_dns_proxy_config(hf, upstream_dns="1.1.1.1", rules_file=str(rules_file))
        proxy = DnsProxy.from_config_dict(cfg)
        assert proxy._reload_event.is_set() is False
        proxy._handle_sighup(signal.SIGHUP, None)
        assert proxy._reload_event.is_set() is True

    def test_firewall_reload_rolls_back_state_on_error_and_surfaces_dynamic_host_lan(self):
        """Regression (#196, #195): failed reload rolls back controller state; UI surfaces dynamic host/LAN CIDRs."""
        from types import SimpleNamespace
        from bui.core.net.iptables import generate_iptables_rules
        from bui.manager.tabs.network_models import format_network_summary

        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            initial_state={
                "ip_mode": "blacklist",
                "ip_cidrs": ["10.0.0.0/8", "2601:db8:1::/64"],
                "dynamic_host_lan_cidrs": ["2601:db8:1::/64"],
            },
            dry_run=True,
        )
        status = ctrl.status_dict()
        assert status["firewall"]["dynamic_host_lan_cidrs"] == ["2601:db8:1::/64"]

        snap = SimpleNamespace(
            instance=SimpleNamespace(net_control_socket="sock"),
            status="running",
            net_rx_bytes=None,
            net_tx_bytes=None,
            net_rx_rate=None,
            net_tx_rate=None,
        )
        summary, _ = format_network_summary(
            compartment=None,
            snapshots=[snap],
            net_statuses=[(snap, status)],
            listening_count=0,
            exposed_count=0,
        )
        assert "auto host/LAN: 2601:db8:1::/64" in str(summary)

        with patch.object(ctrl, "_apply_firewall", side_effect=OSError("boom")):
            resp = ctrl.handle_request({"cmd": "firewall.reload", "ip_mode": "off", "ip_cidrs": []})
        assert resp["ok"] is False
        assert ctrl.ip_mode == "blacklist"
        assert ctrl.ip_cidrs == ["10.0.0.0/8", "2601:db8:1::/64"]

        bad_nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            ip_filter=IPFilter(mode=FilterMode.BLACKLIST, cidrs=["not-a-cidr"]),
        )
        with pytest.raises(ValueError, match="Invalid IP/CIDR"):
            generate_iptables_rules(bad_nf)

    def test_non_dry_run_dns_ack_failures_and_dual_stack_restore_guards(self, tmp_path):
        """Regression (#193, #196, #195): strict ack wait, rollback, restore check, and dyn CIDR preservation."""
        import subprocess
        from unittest.mock import patch

        from bui.core.net.control import NetControlClient
        from bui.core.net.control_server import LiveNetController

        rules_file = tmp_path / "dns_rules.json"
        pid_file = tmp_path / "dns.pid"
        ack_file = tmp_path / "dns_rules.json.ack"
        pid_file.write_text("4242:12345")

        # 1. Missing PID file must fail closed (ok=False) and roll back in-memory state
        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=rules_file,
            dns_pid_file=tmp_path / "missing.pid",
            initial_state={"dns_mode": "whitelist", "dns_hosts": ["example.com"]},
            dry_run=False,
            dns_ack_timeout=0.05,
        )
        resp = ctrl.handle_request({"cmd": "dns.block", "host": "example.com"})
        assert resp["ok"] is False
        assert ctrl.dns_hosts == ["example.com"]

        # 1b. Bare PID or mismatched starttime must fail closed and NEVER call os.kill (#191)
        pid_file_bare = tmp_path / "dns_bare.pid"
        pid_file_bare.write_text("4242")
        ctrl_bare = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=rules_file,
            dns_pid_file=pid_file_bare,
            initial_state={"dns_mode": "whitelist", "dns_hosts": ["example.com"]},
            dry_run=False,
            dns_ack_timeout=0.05,
        )
        with patch("bui.core.net.control_server.os.kill") as mock_kill_bare:
            bare_resp = ctrl_bare.handle_request({"cmd": "dns.allow", "host": "github.com"})
            assert bare_resp["ok"] is False
            ctrl_bare._rollback_dns_rules_best_effort()
            ctrl_bare._signal_dns_proxy(signal.SIGTERM, best_effort=True)
            mock_kill_bare.assert_not_called()

        with (
            patch("bui.core.net.control_server._read_pid_starttime", return_value=99999),
            patch("bui.core.net.control_server.os.kill") as mock_kill_mismatch,
        ):
            ctrl_mm = LiveNetController(
                iptables_path="/sbin/iptables",
                ip6tables_path="/sbin/ip6tables",
                dns_rules_file=rules_file,
                dns_pid_file=pid_file,
                initial_state={"dns_mode": "whitelist", "dns_hosts": ["example.com"]},
                dry_run=False,
                dns_ack_timeout=0.05,
            )
            mm_resp = ctrl_mm.handle_request({"cmd": "dns.allow", "host": "github.com"})
            assert mm_resp["ok"] is False
            assert "identity mismatch" in mm_resp["error"]
            ctrl_mm._rollback_dns_rules_best_effort()
            ctrl_mm._signal_dns_proxy(signal.SIGTERM, best_effort=True)
            mock_kill_mismatch.assert_not_called()

        # 2. Matching ack returns ok=True; timeout/stale ack returns ok=False and rolls back
        ctrl2 = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=rules_file,
            dns_pid_file=pid_file,
            initial_state={"dns_mode": "whitelist", "dns_hosts": ["example.com"]},
            dry_run=False,
            dns_ack_timeout=0.1,
        )

        def _ack_matching(_pid, _sig):
            data = json.loads(rules_file.read_text(encoding="utf-8"))
            ack_file.write_text(str(data["generation"]), encoding="utf-8")

        with (
            patch("bui.core.net.control_server._read_pid_starttime", return_value=12345),
            patch("bui.core.net.control_server.os.kill", side_effect=_ack_matching),
        ):
            ok_resp = ctrl2.handle_request({"cmd": "dns.allow", "host": "github.com"})
        assert ok_resp["ok"] is True
        assert ok_resp["dns"]["hosts"] == ["example.com", "github.com"]

        with (
            patch("bui.core.net.control_server._read_pid_starttime", return_value=12345),
            patch("bui.core.net.control_server.os.kill"),
        ):
            stale_resp = ctrl2.handle_request({"cmd": "dns.allow", "host": "pypi.org"})
        assert stale_resp["ok"] is False
        assert "timed out" in stale_resp["error"]
        assert "pypi.org" not in ctrl2.dns_hosts

        # 3. network.restore must NOT clear cut=False when iptables flush fails
        ctrl3 = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            initial_state={"cut": True},
            dry_run=False,
        )
        with patch(
            "bui.core.net.control_server.subprocess.run",
            side_effect=subprocess.CalledProcessError(1, ["iptables"]),
        ):
            r_resp = ctrl3.handle_request({"cmd": "network.restore"})
        assert r_resp["ok"] is False
        assert r_resp["cut"] is True
        assert ctrl3.cut is True

        # 4. dynamic_host_lan_cidrs preserved inside rebuilt rules on private blacklist reload (#195)
        ctrl4 = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            initial_state={
                "ip_mode": "blacklist",
                "ip_cidrs": ["10.0.0.0/8"],
                "dynamic_host_lan_cidrs": ["2601:db8:1::/64"],
            },
            dry_run=True,
        )
        v6_rules = ctrl4._build_family_rules(True)
        assert ["-A", "OUTPUT", "-d", "2601:db8:1::/64", "-j", "DROP"] in v6_rules

        # 5. Dual-stack reload failure on IPv6 restores prior IPv4 ruleset and old policy
        ctrl5 = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            initial_state={"ip_mode": "blacklist", "ip_cidrs": ["10.0.0.0/8"]},
            dry_run=False,
        )
        calls: list[tuple[bool, bool]] = []

        def _fake_apply_family(ipv6: bool, *, keep_cut: bool):
            calls.append((ipv6, keep_cut))
            if ipv6 and len(calls) == 2:
                raise OSError("ip6tables failed")

        with (
            patch.object(ctrl5, "_apply_family_rules", side_effect=_fake_apply_family),
            patch(
                "bui.core.net.control_server.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, "", ""),
            ),
        ):
            fw_resp = ctrl5.handle_request({"cmd": "firewall.reload", "ip_mode": "off", "ip_cidrs": []})
        assert fw_resp["ok"] is False
        assert ctrl5.ip_mode == "blacklist"
        assert ctrl5.ip_cidrs == ["10.0.0.0/8"]
        assert any(fam is False and keep for fam, keep in calls[2:])

        # 6. NetControlClient.reload_dns forwards deny_hosts
        sent_payloads: list[dict] = []
        client = NetControlClient(tmp_path / "dummy.sock")
        with patch.object(client, "request", side_effect=lambda p: (sent_payloads.append(p) or {"ok": True})):
            client.reload_dns("whitelist", ["example.com"], deny_hosts=["bad.example.com"])
        assert sent_payloads == [{
            "cmd": "dns.reload",
            "mode": "whitelist",
            "hosts": ["example.com"],
            "deny_hosts": ["bad.example.com"],
        }]

    def test_multi_instance_cli_continues_and_empty_payload_cgroup_ignored(self, tmp_path, capsys):
        """Regression (#192): CLI reports every target & exits non-zero on partial; empty payload cgroup ignored."""
        from bui.cli.net import _cmd_cut_or_restore
        from bui.core.net.control import NetControlError
        from bui.core.runtime.inspector import _resolve_freeze_cgroup
        from bui.core.runtime.registry import RunningInstance

        cg = tmp_path / "bui-dev.scope"
        payload = cg / "payload"
        payload.mkdir(parents=True)
        (payload / "cgroup.freeze").write_text("0\n")
        (payload / "cgroup.procs").write_text("")
        # Empty payload cgroup must NOT be selected as the freeze target
        assert _resolve_freeze_cgroup(cg) == cg
        (payload / "cgroup.procs").write_text("12345\n")
        assert _resolve_freeze_cgroup(cg) == payload

        i1 = RunningInstance(instance_id="a1", compartment="dev", command=["sh"], root_pid=101, net_control_socket="s1")
        i2 = RunningInstance(instance_id="a2", compartment="dev", command=["sh"], root_pid=102, net_control_socket=None)
        i3 = RunningInstance(instance_id="a3", compartment="dev", command=["sh"], root_pid=103, net_control_socket="s3")

        class _FakeClient:
            def __init__(self, fail: bool):
                self._fail = fail

            def cut_network(self):
                if self._fail:
                    raise NetControlError("unreachable")
                return {"ok": True, "cut": True}

        with (
            patch(
                "bui.cli.net.connect_instance_net_control",
                side_effect=lambda inst: _FakeClient(inst.instance_id == "a1"),
            ),
            pytest.raises(SystemExit) as exc,
        ):
            _cmd_cut_or_restore([i1, i2, i3], cut=True)
        assert exc.value.code == 1
        captured = capsys.readouterr()
        assert "Cut network for dev (a3)" in captured.out
        assert "a1" in captured.err and "unreachable" in captured.err
        assert "a2" in captured.err and "no live network controller" in captured.err

    def test_per_family_cut_partial_recovery_and_verified_dns_rollback(self, tmp_path):
        """Regression (#196, #193): per-family cut/restore tracking, rule-file rollback, ack-gated release."""
        import subprocess
        from unittest.mock import patch

        from bui.core.net.control_server import LiveNetController

        # 1. Sequence A: IPv6 cut fails after IPv4 succeeds -> partial_cut=True; restore flushes IPv4
        cmds_a: list[list[str]] = []
        chain_drop_a = {False: False, True: False}

        def _ipt_seq_a(cmd, **_kw):
            cmds_a.append(list(cmd))
            is_v6 = cmd[0] == "/sbin/ip6tables"
            if "-C" in cmd and "DROP" in cmd:
                return subprocess.CompletedProcess(cmd, 0 if chain_drop_a[is_v6] else 1, stdout="", stderr="")
            if is_v6 and "-A" in cmd and "DROP" in cmd:
                raise subprocess.CalledProcessError(1, cmd)
            if "-A" in cmd and "DROP" in cmd:
                chain_drop_a[is_v6] = True
            elif "-F" in cmd and "BUI_KILLSWITCH" in cmd:
                chain_drop_a[is_v6] = False
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        ctrl_a = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dry_run=False,
        )
        with patch("bui.core.net.control_server.subprocess.run", side_effect=_ipt_seq_a):
            r_cut = ctrl_a.handle_request({"cmd": "network.cut"})
            assert r_cut["ok"] is False
            assert r_cut["cut"] is False
            assert r_cut["partial_cut"] is True
            assert r_cut["cut_families"] == {"ipv4": "cut", "ipv6": "unknown"}

            # Guard installation must NOT flush before appending
            assert ["/sbin/iptables", "-F", "BUI_KILLSWITCH"] not in cmds_a

            # Reloading unchanged firewall policy MUST keep IPv4 DROP intact (not render open from aggregate cut)
            restore_payloads: list[tuple[bool, str]] = []
            orig_run_restore = ctrl_a._run_ipt_restore

            def _capture_restore(ipv6: bool, ruleset: str) -> bool:
                restore_payloads.append((ipv6, ruleset))
                chain_drop_a[ipv6] = "-A BUI_KILLSWITCH -j DROP" in ruleset
                return orig_run_restore(ipv6, ruleset)

            with patch.object(ctrl_a, "_run_ipt_restore", side_effect=_capture_restore):
                r_reload = ctrl_a.handle_request({"cmd": "firewall.reload", "ip_mode": "off", "ip_cidrs": []})
            assert r_reload["ok"] is True
            v4_ruleset = next(rs for v6, rs in restore_payloads if not v6)
            assert "-A BUI_KILLSWITCH -j DROP" in v4_ruleset
            assert chain_drop_a[False] is True

            # Retrying cut verifies both chains hold DROP (never skips based on stale cache)
            chain_drop_a[False] = False  # Simulate out-of-band removal
            with patch("bui.core.net.control_server.subprocess.run", side_effect=lambda cmd, **_kw: (
                subprocess.CompletedProcess(cmd, 0 if chain_drop_a[cmd[0] == "/sbin/ip6tables"] else 1, "", "")
                if "-C" in cmd
                else (
                    chain_drop_a.__setitem__(cmd[0] == "/sbin/ip6tables", True)
                    or subprocess.CompletedProcess(cmd, 0, "", "")
                    if ("-A" in cmd and "DROP" in cmd)
                    else subprocess.CompletedProcess(cmd, 0, "", "")
                )
            )):
                r_retry = ctrl_a.handle_request({"cmd": "network.cut"})
            assert r_retry["ok"] is True
            assert r_retry["cut"] is True
            assert chain_drop_a == {False: True, True: True}

            cmds_a.clear()
            r_res = ctrl_a.handle_request({"cmd": "network.restore"})
            assert r_res["ok"] is True
            assert r_res["cut"] is False
            assert r_res["partial_cut"] is False
            assert ["/sbin/iptables", "-w", "5", "-F", "BUI_KILLSWITCH"] in cmds_a

        # 2. Sequence B: IPv6 restore fails AND IPv4 guard reinstall fails -> retry cut repairs IPv4
        phase = {"mode": "init"}
        chain_drop_b = {False: False, True: False}

        def _ipt_seq_b(cmd, **_kw):
            is_v6 = cmd[0] == "/sbin/ip6tables"
            if "-C" in cmd and "DROP" in cmd:
                return subprocess.CompletedProcess(cmd, 0 if chain_drop_b[is_v6] else 1, stdout="", stderr="")
            if phase["mode"] == "restore_fail":
                if is_v6 and "-F" in cmd:
                    raise subprocess.CalledProcessError(1, cmd)
                if not is_v6 and "-A" in cmd and "DROP" in cmd:
                    raise subprocess.CalledProcessError(1, cmd)
            if "-A" in cmd and "DROP" in cmd:
                chain_drop_b[is_v6] = True
            elif "-F" in cmd and "BUI_KILLSWITCH" in cmd:
                chain_drop_b[is_v6] = False
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        ctrl_b = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dry_run=False,
        )
        with patch("bui.core.net.control_server.subprocess.run", side_effect=_ipt_seq_b):
            assert ctrl_b.handle_request({"cmd": "network.cut"})["ok"] is True
            phase["mode"] = "restore_fail"
            r_fail = ctrl_b.handle_request({"cmd": "network.restore"})
            assert r_fail["ok"] is False
            assert r_fail["cut"] is False
            assert r_fail["partial_cut"] is True
            assert r_fail["cut_families"] == {"ipv4": "unknown", "ipv6": "cut"}

            # Retrying cut repairs IPv4 and only then reports cut=True
            phase["mode"] = "repair"
            r_fix = ctrl_b.handle_request({"cmd": "network.cut"})
            assert r_fix["ok"] is True
            assert r_fix["cut"] is True
            assert r_fix["cut_families"] == {"ipv4": "cut", "ipv6": "cut"}
            assert chain_drop_b == {False: True, True: True}

        # 3. Missing proxy PID during dns.block rolls back rule file AND marks policy unresolved
        rules_file = tmp_path / "dns_rules.json"
        ctrl_c = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=rules_file,
            dns_pid_file=tmp_path / "missing.pid",
            initial_state={"dns_mode": "whitelist", "dns_hosts": ["allowed.example"]},
            dry_run=False,
            dns_ack_timeout=0.05,
        )
        with patch("bui.core.net.control_server.subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", "")):
            r_blk = ctrl_c.handle_request({"cmd": "dns.block", "host": "allowed.example"})
        assert r_blk["ok"] is False
        assert ctrl_c.dns_hosts == ["allowed.example"]
        on_disk = json.loads(rules_file.read_text(encoding="utf-8"))
        assert on_disk["hosts"] == ["allowed.example"]
        assert ctrl_c.status_dict()["policy_unresolved"] is True
        assert ctrl_c.status_dict()["guard_reason"] == "policy_unresolved"
        assert ctrl_c.handle_request({"cmd": "dns.allow", "host": "other.example"})["ok"] is False

        # 4. DNS mode-change timeout keeps guard active; restore fails until proxy ack reconciles
        pid_file = tmp_path / "dns.pid"
        pid_file.write_text("4242:12345")
        ack_file = Path(f"{rules_file}.ack")
        ack_file.unlink(missing_ok=True)
        ctrl_d = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=rules_file,
            dns_pid_file=pid_file,
            initial_state={"dns_mode": "blacklist", "dns_hosts": []},
            dry_run=False,
            dns_ack_timeout=0.05,
        )
        with (
            patch("bui.core.net.control_server._read_pid_starttime", return_value=12345),
            patch("bui.core.net.control_server.os.kill"),
            patch("bui.core.net.control_server.subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", "")),
        ):
            r_mode = ctrl_d.handle_request({"cmd": "dns.reload", "mode": "whitelist", "hosts": ["a.com"]})
            assert r_mode["ok"] is False
            st_unres = ctrl_d.status_dict()
            assert st_unres["policy_unresolved"] is True
            assert st_unres["guard_reason"] == "policy_unresolved"
            assert ctrl_d.is_any_family_cut() is True
            # Restore without proxy acknowledgement MUST refuse and remain cut
            r_res_denied = ctrl_d.handle_request({"cmd": "network.restore"})
            assert r_res_denied["ok"] is False
            assert ctrl_d.is_any_family_cut() is True

        def _ack_latest(_pid, _sig):
            gen = json.loads(rules_file.read_text(encoding="utf-8"))["generation"]
            ack_file.write_text(str(gen), encoding="utf-8")

        with (
            patch("bui.core.net.control_server._read_pid_starttime", return_value=12345),
            patch("bui.core.net.control_server.os.kill", side_effect=_ack_latest),
            patch("bui.core.net.control_server.subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", "")),
        ):
            r_res_ok = ctrl_d.handle_request({"cmd": "network.restore"})
        assert r_res_ok["ok"] is True
        assert r_res_ok["policy_unresolved"] is False
        assert r_res_ok["cut"] is False
        assert ctrl_d.is_any_family_cut() is False

    def test_same_mode_dns_edit_unacked_rollback_marks_unresolved_and_cli_partial_status(self, tmp_path, capsys):
        """Regression (#193, #192): unacked same-mode rollback blocks edits; CLI prints PARTIAL CUT."""
        from bui.cli.net import _cmd_status

        rules_file = tmp_path / "same_mode.json"
        pid_file = tmp_path / "same_mode.pid"
        pid_file.write_text("4242:12345")
        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["orig.example"],
            rules_file=str(rules_file),
        )
        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=rules_file,
            dns_pid_file=pid_file,
            initial_state={"dns_mode": "whitelist", "dns_hosts": ["orig.example"]},
            dry_run=False,
            dns_ack_timeout=0.05,
        )
        kill_calls = {"n": 0}

        def _fail_rollback(_pid, _sig):
            kill_calls["n"] += 1
            if kill_calls["n"] == 1:
                # Apply succeeds inside proxy, but ack is withheld
                with patch.object(proxy, "_write_ack_atomic"):
                    proxy.reload_rules()
                return
            raise OSError("rollback signal failed")

        with (
            patch("bui.core.net.control_server._read_pid_starttime", return_value=12345),
            patch("bui.core.net.control_server.os.kill", side_effect=_fail_rollback),
            patch("bui.core.net.control_server.subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", "")),
        ):
            resp = ctrl.handle_request({"cmd": "dns.allow", "host": "new.example"})
        assert resp["ok"] is False
        st = ctrl.status_dict()
        assert st["policy_unresolved"] is True
        assert st["guard_reason"] == "policy_unresolved"
        assert ctrl.is_any_family_cut() is True
        assert ctrl.handle_request({"cmd": "dns.block", "host": "orig.example"})["ok"] is False

        # CLI status must NOT print network=active on partial cut or policy_unresolved
        inst = RunningInstance(instance_id="pc1", compartment="dev", command=["sh"], root_pid=101, net_control_socket="s")
        partial_st = {
            "ok": True,
            "cut": False,
            "partial_cut": True,
            "cut_families": {"ipv4": "cut", "ipv6": "unknown"},
            "policy_unresolved": True,
            "firewall": {"ip_mode": "off", "ip_cidrs": []},
            "dns": {"mode": "off", "hosts": []},
            "log_count": 0,
        }

        class _PartialClient:
            def status(self):
                return partial_st

        with patch("bui.cli.net.connect_instance_net_control", return_value=_PartialClient()):
            _cmd_status([inst], as_json=False)
        out = capsys.readouterr().out
        assert "network=active" not in out
        assert "PARTIAL CUT" in out
        assert "POLICY UNRESOLVED" in out

    def test_transient_guard_release_failure_clears_unresolved_after_verified_rollback(self):
        """Regression (#196): single IPv6 flush failure on final release that rolls back cleanly clears unresolved."""
        v6_flush_calls = {"n": 0}
        chain_drop = {False: False, True: False}

        def _ipt(cmd, **_kw):
            is_v6 = cmd[0] == "/sbin/ip6tables"
            if "-C" in cmd and "DROP" in cmd:
                return subprocess.CompletedProcess(cmd, 0 if chain_drop[is_v6] else 1, "", "")
            if "-A" in cmd and "DROP" in cmd:
                chain_drop[is_v6] = True
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if "-F" in cmd and "BUI_KILLSWITCH" in cmd:
                if is_v6:
                    v6_flush_calls["n"] += 1
                    if v6_flush_calls["n"] == 1:
                        raise subprocess.CalledProcessError(1, cmd)
                chain_drop[is_v6] = False
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            initial_state={"ip_mode": "off", "ip_cidrs": []},
            dry_run=False,
        )
        with (
            patch("bui.core.net.control_server.subprocess.run", side_effect=_ipt),
            patch.object(ctrl, "_run_ipt_restore", return_value=True),
        ):
            first = ctrl.handle_request({"cmd": "firewall.reload", "ip_mode": "blacklist", "ip_cidrs": ["10.0.0.0/8"]})
            assert first["ok"] is False
            st = ctrl.status_dict()
            assert st["cut"] is False
            assert st["cut_families"] == {"ipv4": "open", "ipv6": "open"}
            assert st["policy_unresolved"] is False
            assert st["guard_reason"] == "none"

            # Subsequent edit must succeed immediately without requiring manual reconciliation
            second = ctrl.handle_request({"cmd": "firewall.reload", "ip_mode": "blacklist", "ip_cidrs": ["10.0.0.0/8"]})
            assert second["ok"] is True
            assert second["policy_unresolved"] is False

    def test_dns_reload_invalid_host_or_deny_host_keeps_live_policy_intact(self, tmp_path):
        """Regression (#266): malformed hosts or deny_hosts in dns.reload must not partially mutate state."""
        rules_file = tmp_path / "dns_rules.json"
        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=rules_file,
            initial_state={
                "dns_mode": "whitelist",
                "dns_hosts": ["allowed.example"],
                "dns_deny_hosts": ["blocked.example"],
            },
            dry_run=True,
        )

        # Invalid host inside hosts list must leave mode, hosts, and deny_hosts unchanged
        resp_bad_hosts = ctrl.handle_request({
            "cmd": "dns.reload",
            "mode": "blacklist",
            "hosts": ["valid.example", "bad host!"],
            "deny_hosts": [],
        })
        assert resp_bad_hosts["ok"] is False
        assert ctrl.dns_mode == "whitelist"
        assert ctrl.dns_hosts == ["allowed.example"]
        assert ctrl.dns_deny_hosts == ["blocked.example"]
        assert not rules_file.exists()

        # Invalid host inside deny_hosts must ALSO leave mode and hosts unchanged
        resp_bad_deny = ctrl.handle_request({
            "cmd": "dns.reload",
            "mode": "blacklist",
            "hosts": ["new.example"],
            "deny_hosts": ["also bad!"],
        })
        assert resp_bad_deny["ok"] is False
        assert ctrl.dns_mode == "whitelist"
        assert ctrl.dns_hosts == ["allowed.example"]
        assert ctrl.dns_deny_hosts == ["blocked.example"]
        assert not rules_file.exists()

    def test_dns_reload_rejects_non_string_entries_and_leaves_rules_byte_identical(self, tmp_path):
        """Regression (#266, #269): non-string hosts/deny_hosts/cidrs rejected; live state only mutates on commit."""
        rules_file = tmp_path / "dns_rules.json"
        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=rules_file,
            initial_state={
                "ip_mode": "blacklist",
                "ip_cidrs": ["10.0.0.0/8"],
                "dns_mode": "whitelist",
                "dns_hosts": ["allowed.example"],
                "dns_deny_hosts": ["blocked.example"],
            },
            dry_run=True,
        )
        # Seed an existing rules file on disk so we can assert byte-for-byte preservation
        ok_seed = ctrl.handle_request({
            "cmd": "dns.reload",
            "mode": "whitelist",
            "hosts": ["allowed.example"],
            "deny_hosts": ["blocked.example"],
        })
        assert ok_seed["ok"] is True
        before_status = ctrl.status_dict()
        before_bytes = rules_file.read_bytes()

        malformed_requests = [
            {"cmd": "dns.reload", "mode": "whitelist", "hosts": [None, True, 42], "deny_hosts": []},
            {"cmd": "dns.reload", "mode": "whitelist", "hosts": ["ok.example"], "deny_hosts": [None]},
            {"cmd": "dns.reload", "mode": None, "hosts": ["ok.example"], "deny_hosts": []},
            {"cmd": "dns.allow", "host": None},
            {"cmd": "dns.block", "host": 42},
            {"cmd": "firewall.reload", "ip_mode": "blacklist", "ip_cidrs": [None, 42]},
        ]
        for req in malformed_requests:
            resp = ctrl.handle_request(req)
            assert resp["ok"] is False, f"Expected failure for {req!r}"
            assert ctrl.status_dict() == before_status
            assert rules_file.read_bytes() == before_bytes

        # Live controller fields must stay at previous committed values while transaction is in flight
        mid_tx_hosts: list[list[str]] = []
        orig_write = ctrl._write_dns_rules_and_reload

        def _spy_write():
            mid_tx_hosts.append(list(ctrl.dns_hosts))
            raise RuntimeError("simulated ack timeout")

        with patch.object(ctrl, "_write_dns_rules_and_reload", side_effect=_spy_write):
            failed = ctrl.handle_request({"cmd": "dns.allow", "host": "new.example"})
        assert failed["ok"] is False
        assert mid_tx_hosts == [["allowed.example"]]  # never speculatively mutated!
        assert ctrl.status_dict() == before_status
        _ = orig_write

    @pytest.mark.parametrize("ip_mode", ["off", "blacklist", "whitelist"])
    @pytest.mark.parametrize("dns_mode", ["off", "blacklist", "whitelist"])
    @pytest.mark.parametrize("allow_loopback", [None, True, False])
    @pytest.mark.parametrize("with_aliases", [False, True])
    def test_dual_stack_rule_order_parity_with_iptables_py(
        self, tmp_path, ip_mode, dns_mode, allow_loopback, with_aliases
    ):
        """Regression (#269): LiveNetController dual-stack rules match iptables.py across modes/aliases/loopback."""
        from bui.core.model.network_filter import FilterMode, NetworkFilter
        from bui.core.net.dns_forward import DNSForwarding
        from bui.core.net.iptables import generate_iptables_rules

        mode_map = {
            "off": FilterMode.OFF,
            "blacklist": FilterMode.BLACKLIST,
            "whitelist": FilterMode.WHITELIST,
        }
        cidrs = (
            ["10.0.0.0/8", "127.0.0.0/8", "fc00::/7", "::1/128"]
            if ip_mode == "blacklist"
            else (["1.1.1.1/32", "2606:4700::/32"] if ip_mode == "whitelist" else [])
        )
        nf = NetworkFilter()
        nf.ip_filter.mode = mode_map[ip_mode]
        nf.ip_filter.cidrs = list(cidrs)
        nf.hostname_filter.mode = mode_map[dns_mode]
        nf.hostname_filter.hosts = ["example.com"] if dns_mode != "off" else []
        nf.port_forwarding.host_ports = [8080]
        nf.allow_loopback = allow_loopback

        dns_fwd = (
            DNSForwarding(servers=[("169.254.1.1", "127.0.0.53"), ("fd00::1", "::1")])
            if with_aliases
            else None
        )
        v4_static, v6_static = generate_iptables_rules(nf, dns_fwd, force_dns_proxy=True)

        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=tmp_path / "rules.json",
            dns_aliases=["169.254.1.1", "fd00::1"] if with_aliases else [],
            initial_state={
                "ip_mode": ip_mode,
                "ip_cidrs": cidrs,
                "dns_mode": dns_mode,
                "dns_hosts": ["example.com"] if dns_mode != "off" else [],
                "host_ports": [8080],
                "allow_loopback": allow_loopback,
            },
            dry_run=True,
        )

        v4_live = ctrl._build_family_rules(ipv6=False)
        v6_live = ctrl._build_family_rules(ipv6=True)
        assert [r.split()[1:] for r in v4_static] == v4_live
        assert [r.split()[1:] for r in v6_static] == v6_live


# ---------------------------------------------------------------------------
# Live block-host whitelist coverage and control-server proxy ack (#257)
# ---------------------------------------------------------------------------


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


class TestLiveControlServerBlockHostWhitelist:
    """#257: Live pasta control socket block_host removes covered wildcards & acks proxy reload."""

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1"
        or not shutil.which("pasta")
        or not shutil.which("bwrap"),
        reason="Set BUI_TEST_NETWORK=1 with pasta and bwrap to run live #257 test",
    )
    def test_live_pasta_block_host_removes_wildcard_and_subdomains_with_proxy_ack(
        self, untrusted_config, tmp_path
    ):
        host_resolv = tmp_path / "host-resolv.conf"
        host_resolv.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
        dns = read_dns_forwarding(host_resolv)

        untrusted_config.overlays = []
        untrusted_config.network.ip_mode = "blacklist"
        untrusted_config.network.ip_cidrs = ["10.0.0.0/8"]
        untrusted_config.network.hostname_mode = "whitelist"
        untrusted_config.network.hostname_hosts = [
            "*.example.com",
            "api.example.com",
            "allowed.example.org",
        ]
        untrusted_config.command = ["python3", "-c", "import time; print('READY', flush=True); time.sleep(30)"]

        nf = untrusted_config.network_filter
        iptables, ip6tables, multicall = validate_filtering_requirements(nf)
        work_dir = tmp_path / "work257"
        work_dir.mkdir(mode=0o700)
        ctrl_sock = tmp_path / "ctrl257.sock"
        plan_path = create_launch_plan(
            nf,
            untrusted_config.build_command(),
            iptables,
            ip6tables,
            multicall,
            work_dir,
            dns_forwarding=dns,
            control_socket_path=ctrl_sock,
        )
        cmd = generate_pasta_args(nf, dns_forwarding=dns) + ["--", *build_pasta_bootstrap_cmd(plan_path)]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 15.0
            while not ctrl_sock.exists() and time.monotonic() < deadline:
                assert proc.poll() is None, proc.stderr.read() if proc.stderr else ""
                time.sleep(0.05)
            assert ctrl_sock.exists()
            assert proc.stdout is not None
            assert "READY" in proc.stdout.readline()

            client = NetControlClient(ctrl_sock, timeout=3.0)
            resp = client.block_host("Example.COM.")
            assert resp["ok"] is True
            assert resp["dns"]["hosts"] == ["allowed.example.org"]
            assert resp["dns"]["deny_hosts"] == []

            rules_path = work_dir / "dns_rules.json"
            ack_path = work_dir / "dns_rules.json.ack"
            rules = json.loads(rules_path.read_text(encoding="utf-8"))
            assert rules["hosts"] == ["allowed.example.org"]
            assert ack_path.exists()
            assert ack_path.read_text(encoding="utf-8").strip() == str(rules["generation"])
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3.0)


class TestNoFirewallTransactionRollback:
    """Regression (#266, #269): single _PolicyTransaction handles rollback for both mode-change and same-mode reloads without firewall binaries."""

    @pytest.mark.parametrize(
        "new_mode,new_hosts",
        [
            ("whitelist", ["new.test"]),  # mode-change route (update_firewall=True, no active families)
            ("blacklist", ["new.test"]),  # same-mode route (update_firewall=False)
        ],
    )
    def test_failed_reload_without_firewall_restores_rules_file_and_marks_unresolved(
        self, tmp_path, new_mode, new_hosts
    ):
        from bui.core.net.control_server import LiveNetController

        rules_file = tmp_path / "dns_rules.json"
        missing_pid = tmp_path / "dns_proxy.pid"  # missing PID -> reload & rollback ack both fail
        initial_rules = {
            "generation": 1,
            "mode": "blacklist",
            "ip_mode": "off",
            "hosts": ["old.test"],
            "deny_hosts": [],
            "blocked_cidrs": [],
            "allowed_cidrs": [],
        }
        rules_file.write_text(json.dumps(initial_rules), encoding="utf-8")

        ctrl = LiveNetController(
            iptables_path=None,
            ip6tables_path=None,
            dns_rules_file=rules_file,
            dns_pid_file=missing_pid,
            dry_run=False,
            initial_state={
                "ip_mode": "off",
                "dns_mode": "blacklist",
                "dns_hosts": ["old.test"],
                "dns_deny_hosts": [],
            },
        )
        resp = ctrl.handle_request({
            "cmd": "dns.reload",
            "mode": new_mode,
            "hosts": new_hosts,
            "deny_hosts": [],
        })
        assert resp["ok"] is False

        # Status and on-disk rules file MUST agree on the old policy AND policy_unresolved must be True
        status = ctrl.status_dict()
        assert status["dns"]["mode"] == "blacklist"
        assert status["dns"]["hosts"] == ["old.test"]
        assert status["policy_unresolved"] is True
        assert status["cut"] is True

        disk_rules = json.loads(rules_file.read_text(encoding="utf-8"))
        assert disk_rules["mode"] == "blacklist"
        assert disk_rules["hosts"] == ["old.test"]


class TestControlServerPeerVerification308:
    """Regression (#308 / H-04): control_server.py enforces fail-closed SO_PEERCRED verification."""

    def test_verify_control_peer_unit_cases(self, monkeypatch):
        import struct
        from bui.core.net import control_server

        class FakeConn:
            def __init__(self, pid: int, uid: int, gid: int = 0):
                self._creds = struct.pack("3i", pid, uid, gid)

            def getsockopt(self, level, optname, buflen):
                return self._creds

        my_uid = os.getuid()
        my_pid = os.getpid()

        # Legitimate same-process host peer passes
        assert control_server._verify_control_peer(FakeConn(my_pid, my_uid)) is True

        # Wrong UID fails closed
        assert control_server._verify_control_peer(FakeConn(my_pid, my_uid + 1)) is False

        # Missing SO_PEERCRED fails closed
        monkeypatch.setattr(control_server.socket, "SO_PEERCRED", None, raising=False)
        assert control_server._verify_control_peer(FakeConn(my_pid, my_uid)) is False
        monkeypatch.undo()

        # pid == 0 is rejected in host PID ns, allowed only inside unprivileged userns (pasta)
        with patch.object(control_server, "_in_unprivileged_userns", return_value=False):
            assert control_server._verify_control_peer(FakeConn(0, my_uid)) is False
        with patch.object(control_server, "_in_unprivileged_userns", return_value=True):
            assert control_server._verify_control_peer(FakeConn(0, my_uid)) is True

        # Mismatched user namespace (inner bwrap --unshare-user) fails closed
        orig_readlink = os.readlink

        def _fake_readlink(p):
            if str(p).startswith(f"/proc/{my_pid}/ns/user"):
                return "user:[9999999999]"
            return orig_readlink(p)

        with patch.object(control_server.os, "readlink", side_effect=_fake_readlink):
            assert control_server._verify_control_peer(FakeConn(my_pid, my_uid)) is False

        # Mismatched root mount identity fails closed
        with patch.object(
            control_server,
            "_read_root_mount_identity",
            side_effect=lambda who: ("0:1", "/", "ext4", "/dev/root") if who == "self" else ("0:99", "/newroot", "tmpfs", "tmpfs"),
        ):
            assert control_server._verify_control_peer(FakeConn(my_pid, my_uid)) is False

        # bwrap ancestor fails closed
        with patch.object(control_server, "_has_bwrap_ancestor", return_value=True):
            assert control_server._verify_control_peer(FakeConn(my_pid, my_uid)) is False

        # Foreign bui-*.scope cgroup fails closed
        with patch.object(
            control_server,
            "_read_bui_cgroup_scopes",
            side_effect=lambda who: set() if who == "self" else {"bui-other-1234.scope"},
        ):
            assert control_server._verify_control_peer(FakeConn(my_pid, my_uid)) is False

    def test_serve_control_socket_drops_untrusted_peer(self, tmp_path):
        import socket
        import threading
        from bui.core.net import control_server
        from bui.core.net.control_server import LiveNetController, serve_control_socket

        sock_path = tmp_path / "net.sock"
        ctrl = LiveNetController(dry_run=True)

        t = threading.Thread(
            target=serve_control_socket,
            kwargs={"socket_path": sock_path, "controller": ctrl},
            daemon=True,
        )
        with patch.object(control_server, "_verify_control_peer", return_value=False):
            t.start()
            for _ in range(50):
                if sock_path.exists():
                    break
                time.sleep(0.02)
            assert sock_path.exists()

            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.settimeout(2.0)
            reply = b""
            try:
                c.connect(str(sock_path))
                c.sendall(b'{"cmd": "network.cut"}\n')
                reply = c.recv(4096)
            except (ConnectionResetError, BrokenPipeError):
                reply = b""
            finally:
                c.close()
            assert reply == b""
            assert ctrl.cut is False


class TestDaemonPtySigintIsolation307:
    """Regression (#307 / H-07): foreground PTY Ctrl-C (SIGINT) must not kill control_server or dns_proxy."""

    def test_foreground_pty_ctrl_c_keeps_control_server_and_dns_proxy_alive(self, tmp_path):
        import fcntl
        import pty
        import select
        import shlex
        import termios
        from bui.core.net.control import NetControlClient
        from bui.core.net.dns_proxy import DNS_PROXY_SCRIPT_PATH

        from bui.core.net.port_forwarder import get_net_control_token_path

        ctrl_script = Path("src/bui/core/net/control_server.py").resolve()
        sock_path = tmp_path / "live.net.sock"
        ctrl_tok = "test-pty-sigint-token-343"
        tok_path = get_net_control_token_path(sock_path)
        tok_path.parent.mkdir(parents=True, exist_ok=True)
        tok_path.write_text(ctrl_tok + "\n", encoding="utf-8")
        os.chmod(tok_path, 0o600)
        ctrl_init_path = tmp_path / "ctrl_init.json"
        ctrl_init_path.write_text(json.dumps({"auth_token_file": str(tok_path)}), encoding="utf-8")
        os.chmod(ctrl_init_path, 0o600)
        dns_cfg_path = tmp_path / "dns_config.json"
        dns_ready_path = tmp_path / "dns.ready"
        dns_pid_path = tmp_path / "dns.pid"
        ctrl_pid_path = tmp_path / "ctrl.pid"
        stop_flag = tmp_path / "stop"

        dns_cfg_path.write_text(
            json.dumps({
                "upstream_dns": "127.0.0.1",
                "upstream_port": 53,
                "mode": "off",
                "hosts": [],
                "deny_hosts": [],
                "bind_host": "127.0.0.1",
                "bind_port": 0,
            }),
            encoding="utf-8",
        )

        child_script = tmp_path / "sigint_child.py"
        child_script.write_text(
            "import pathlib, signal, sys, time\n"
            "def _on_int(*_a):\n"
            "    print('CAUGHT_SIGINT', flush=True)\n"
            "signal.signal(signal.SIGINT, _on_int)\n"
            "print('CHILD_READY', flush=True)\n"
            f"stop = pathlib.Path({str(stop_flag)!r})\n"
            "deadline = time.monotonic() + 10.0\n"
            "while not stop.exists() and time.monotonic() < deadline:\n"
            "    time.sleep(0.05)\n",
            encoding="utf-8",
        )

        wrapper = tmp_path / "pty_wrap.sh"
        wrapper.write_text(
            "#!/bin/sh\n"
            "set -e\n"
            f"{shlex.quote(sys.executable)} -I {shlex.quote(str(DNS_PROXY_SCRIPT_PATH))} "
            f"--config {shlex.quote(str(dns_cfg_path))} --ready-file {shlex.quote(str(dns_ready_path))} "
            "--daemon </dev/null >/dev/null &\n"
            "DNS_PID=$!\n"
            "DNS_STAT=$(cat /proc/$DNS_PID/stat 2>/dev/null || true)\n"
            "DNS_REST=${DNS_STAT##*) }\n"
            "set -- $DNS_REST\n"
            "shift 19\n"
            f'printf "%s:%s\\n" "$DNS_PID" "$1" > {shlex.quote(str(dns_pid_path))}\n'
            f"while [ ! -f {shlex.quote(str(dns_ready_path))} ]; do sleep 0.01; done\n"
            f"{shlex.quote(sys.executable)} -I {shlex.quote(str(ctrl_script))} "
            f"--socket {shlex.quote(str(sock_path))} --watch-pid $$ "
            f"--init-state {shlex.quote(str(ctrl_init_path))} "
            f"--dns-pid-file {shlex.quote(str(dns_pid_path))} --dry-run --daemon </dev/null >/dev/null 2>&1 &\n"
            f'echo "$!" > {shlex.quote(str(ctrl_pid_path))}\n'
            f"exec {shlex.quote(sys.executable)} {shlex.quote(str(child_script))}\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o700)

        master_fd, slave_fd = pty.openpty()

        def _attach_pty() -> None:
            os.setsid()
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

        proc = subprocess.Popen(
            ["/bin/sh", str(wrapper)],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            preexec_fn=_attach_pty,
            close_fds=True,
        )
        os.close(slave_fd)

        def _read_until(marker: bytes, timeout: float = 5.0) -> bytes:
            buf = b""
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                r, _, _ = select.select([master_fd], [], [], 0.05)
                if r:
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    if marker in buf:
                        return buf
            return buf

        try:
            out = _read_until(b"CHILD_READY", timeout=5.0)
            assert b"CHILD_READY" in out, f"child did not start: {out!r}"

            deadline = time.monotonic() + 5.0
            while not sock_path.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert sock_path.exists(), "control_server socket never appeared"

            dns_pid = int(dns_pid_path.read_text(encoding="utf-8").strip().split(":")[0])
            ctrl_pid = int(ctrl_pid_path.read_text(encoding="utf-8").strip())

            # Wait briefly for daemons to finish setsid()
            deadline = time.monotonic() + 3.0
            child_sid = os.getsid(proc.pid)
            while time.monotonic() < deadline:
                if os.getsid(ctrl_pid) != child_sid and os.getsid(dns_pid) != child_sid:
                    break
                time.sleep(0.02)
            assert os.getsid(ctrl_pid) != child_sid
            assert os.getsid(dns_pid) != child_sid

            # Deliver real Ctrl-C (\x03) over the controlling PTY
            os.write(master_fd, b"\x03")
            out2 = _read_until(b"CAUGHT_SIGINT", timeout=5.0)
            assert b"CAUGHT_SIGINT" in out2, f"child did not receive SIGINT: {out2!r}"

            # Give any stray signal time to take effect, then verify both daemons survived!
            time.sleep(0.2)
            os.kill(ctrl_pid, 0)
            os.kill(dns_pid, 0)

            # Live kill switch still responds after Ctrl-C
            client = NetControlClient(sock_path, timeout=2.0)
            cut_resp = client.cut_network()
            assert cut_resp["ok"] is True
            assert cut_resp["cut"] is True

            # Let child exit and verify control_server cleans up both itself and dns_proxy
            stop_flag.write_text("done", encoding="utf-8")
            assert proc.wait(timeout=5.0) == 0

            deadline = time.monotonic() + 5.0
            while sock_path.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert not sock_path.exists()
        finally:
            stop_flag.write_text("done", encoding="utf-8")
            try:
                os.close(master_fd)
            except OSError:
                pass
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3.0)
            for pid_file in (ctrl_pid_path, dns_pid_path):
                if pid_file.exists():
                    try:
                        pid = int(pid_file.read_text(encoding="utf-8").strip().split(":")[0])
                        os.kill(pid, signal.SIGTERM)
                    except (OSError, ValueError):
                        pass


class TestBatch5ControlHardening357_365_367_370:
    """#357, #365, #367, #370: DNS suppression, socket length, token isolation, Slowloris resilience, and CLI note."""

    def test_controller_suppresses_upstream_dns_and_blocks_dns_reload_bypass_357(self):
        # 1. ip_mode=whitelist + dns_mode=blacklist suppresses upstream DNS
        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=Path("/tmp/unused-rules-357.json"),
            dns_aliases=["169.254.53.53"],
            initial_state={
                "ip_mode": "whitelist",
                "ip_cidrs": ["198.51.100.1/32"],
                "dns_mode": "blacklist",
                "dns_hosts": ["bad.example"],
            },
            dry_run=True,
        )
        v4 = ctrl._build_family_rules(ipv6=False)
        assert not any("169.254.53.53" in r and "ACCEPT" in r for r in v4)
        assert not any("--mark" in r and "0x53" in r and "ACCEPT" in r for r in v4)
        assert ["-A", "OUTPUT", "-j", "BUI_DNS_DENY"] in v4

        # 2. ip_mode=blacklist + 0.0.0.0/0 suppresses upstream DNS
        ctrl_bl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=Path("/tmp/unused-rules-357b.json"),
            dns_aliases=["169.254.53.53"],
            initial_state={
                "ip_mode": "blacklist",
                "ip_cidrs": ["0.0.0.0/0", "::/0"],
                "dns_mode": "off",
            },
            dry_run=True,
        )
        v4_bl = ctrl_bl._build_family_rules(ipv6=False)
        assert not any("169.254.53.53" in r and "ACCEPT" in r for r in v4_bl)
        assert not any("--mark" in r and "0x53" in r and "ACCEPT" in r for r in v4_bl)

        # 3. _handle_dns_reload() cannot re-enable recursive DNS under ip_mode=whitelist
        resp = ctrl.handle_request({"cmd": "dns.reload", "mode": "off", "hosts": []})
        assert resp["ok"] is True
        v4_after = ctrl._build_family_rules(ipv6=False)
        assert not any("169.254.53.53" in r and "ACCEPT" in r for r in v4_after)
        assert not any("--mark" in r and "0x53" in r and "ACCEPT" in r for r in v4_after)

    def test_oversized_control_socket_path_rejected_and_ready_file_planned_365(self, tmp_path):
        work_tmp = tmp_path / "work"
        work_tmp.mkdir(mode=0o700)
        long_sock = tmp_path / ("a" * 110 + ".sock")
        assert len(os.fsencode(str(long_sock))) > 104

        nf = NetworkFilter(mode=NetworkMode.FILTER)
        with pytest.raises(ValueError, match="104-byte"):
            create_launch_plan(
                nf,
                ["bwrap", "--", "/bin/true"],
                "/sbin/iptables",
                "/sbin/ip6tables",
                False,
                tmp_path=work_tmp,
                control_socket_path=long_sock,
            )

        ctrl = LiveNetController(dry_run=True)
        with pytest.raises(ValueError, match="104-byte"):
            serve_control_socket(long_sock, ctrl)

        short_sock = tmp_path / "ok.sock"
        plan_path = create_launch_plan(
            nf,
            ["bwrap", "--", "/bin/true"],
            "/sbin/iptables",
            "/sbin/ip6tables",
            False,
            tmp_path=work_tmp,
            control_socket_path=short_sock,
        )
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        ctrl_plan = plan["control_server"]
        assert ctrl_plan["ready_path"].endswith("control_server.ready")
        assert "--ready-file" in ctrl_plan["args"]
        net_state = json.loads((work_tmp / "net_state.json").read_text(encoding="utf-8"))
        assert "auth_token" not in net_state
        assert Path(net_state["auth_token_file"]).is_file()

    def test_control_server_unlinks_net_state_and_rejects_bad_token_file_367(self, tmp_path, monkeypatch):
        from bui.core.net import control_server as cs
        from bui.core.net.port_forwarder import get_net_control_token_path

        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
        # 1. Symlinked auth_token_file -> rejected
        sock = tmp_path / "c367.sock"
        real_tok = get_net_control_token_path(sock)
        real_tok.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        real_tok.write_text("secret123\n", encoding="utf-8")
        real_tok.chmod(0o600)
        sym_tok = tmp_path / "sym.token"
        sym_tok.symlink_to(real_tok)
        with pytest.raises(OSError):
            cs._load_auth_token_file(sym_tok)

        # 2. Permissive 0644 auth_token_file -> rejected
        bad_mode_tok = tmp_path / "badmode.token"
        bad_mode_tok.write_text("secret123\n", encoding="utf-8")
        bad_mode_tok.chmod(0o644)
        with pytest.raises(ValueError, match="permissive mode"):
            cs._load_auth_token_file(bad_mode_tok)

        # 3. Valid token file + net_state.json -> main() unlinks net_state.json and writes ready_file
        ready = tmp_path / "c367.ready"
        state_file = tmp_path / "net_state.json"
        state_file.write_text(
            json.dumps({"ip_mode": "off", "dns_mode": "off", "auth_token_file": str(real_tok)}),
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            [
                sys.executable,
                "-I",
                str(Path(cs.__file__).resolve()),
                "--socket",
                str(sock),
                "--init-state",
                str(state_file),
                "--token-file",
                str(real_tok),
                "--ready-file",
                str(ready),
                "--dry-run",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 5.0
            while not ready.exists() and time.monotonic() < deadline:
                assert proc.poll() is None, proc.stderr.read() if proc.stderr else ""
                time.sleep(0.02)
            assert ready.is_file()
            assert not state_file.exists(), "net_state.json must be unlinked immediately on startup"
            client = NetControlClient(sock, timeout=2.0)
            assert client.status()["ok"] is True
        finally:
            proc.terminate()
            proc.wait(timeout=5.0)

    def test_slowloris_peer_cannot_starve_network_cut_367(self, tmp_path, monkeypatch):
        import socket as sock_mod
        from bui.core.net.port_forwarder import get_net_control_token_path

        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
        sock_path = tmp_path / "slow367.sock"
        tok_path = get_net_control_token_path(sock_path)
        tok_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tok_path.write_text("tok367\n", encoding="utf-8")
        tok_path.chmod(0o600)
        ready_path = tmp_path / "slow367.ready"
        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dry_run=True,
        )
        stop_event = threading.Event()
        srv_thread = threading.Thread(
            target=serve_control_socket,
            kwargs={
                "socket_path": sock_path,
                "controller": ctrl,
                "auth_token": "tok367",
                "ready_file": ready_path,
                "max_request_workers": 2,
                "max_pending_requests": 4,
                "request_read_timeout": 0.45,
                "stop_event": stop_event,
            },
            daemon=True,
        )
        srv_thread.start()
        deadline = time.monotonic() + 3.0
        while not ready_path.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert ready_path.exists()

        # 1. Saturate max_pending_requests (4) > max_request_workers (2) with slow peers
        #    that trickle continuously past 1.5s (so a buggy sliding per-recv timeout would
        #    stay alive past 1.0s and FAIL this test, #367).
        slow_sockets: list[sock_mod.socket] = []
        burst_sockets: list[sock_mod.socket] = []
        trickle_stop = threading.Event()
        try:
            accept_t0 = time.monotonic()
            for _ in range(4):
                s = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
                s.connect(str(sock_path))
                s.sendall(b"{")
                slow_sockets.append(s)

            # Synchronize: kernel AF_UNIX listen backlog is FIFO, so a completed status probe
            # proves all 4 slow peers ahead of it have already been accept()ed.
            client = NetControlClient(sock_path, timeout=2.0)
            probe = client.status()
            assert probe["ok"] is True

            # Trickle continuously every 60ms for up to 2.0s until server closes them
            def _trickle() -> None:
                end_at = time.monotonic() + 2.0
                while time.monotonic() < end_at and not trickle_stop.wait(0.06):
                    for s in slow_sockets:
                        try:
                            s.sendall(b" ")
                        except OSError:
                            pass

            trickle_thread = threading.Thread(target=_trickle, daemon=True)
            trickle_thread.start()

            # Even with all 4 pending slots occupied (> 2 workers), an authenticated
            # network.cut MUST complete immediately (<0.3s)!
            t0 = time.monotonic()
            res = client.cut_network()
            elapsed = time.monotonic() - t0
            assert res["ok"] is True and res["cut"] is True
            assert elapsed < 0.3, f"network.cut starved by slowloris peers ({elapsed:.2f}s)"

            # Every slowloris peer MUST be closed by its absolute accept-time deadline
            # (~0.45s) despite continuous trickling past 1.5s!
            for s in slow_sockets:
                s.settimeout(1.2)
                try:
                    data = s.recv(1024)
                    assert data == b""
                except (ConnectionResetError, BrokenPipeError):
                    pass
            total_close = time.monotonic() - accept_t0
            assert total_close < 1.0, (
                f"Continuously trickling slow peers exceeded absolute accept-time deadline ({total_close:.2f}s)"
            )
            trickle_stop.set()
            trickle_thread.join(timeout=1.0)

            # 2. Accept-burst self-eviction test: queue an authenticated control command
            #    immediately followed by >= max_pending (6) slow peers in the same burst;
            #    the authenticated request MUST NOT be evicted (#367).
            cut_sock = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
            try:
                cut_sock.settimeout(2.0)
                cut_sock.connect(str(sock_path))
                cut_sock.sendall(
                    (json.dumps({"cmd": "network.restore", "auth_token": "tok367"}) + "\n").encode("utf-8")
                )
                for _ in range(6):
                    bs = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
                    bs.connect(str(sock_path))
                    bs.sendall(b"{")
                    burst_sockets.append(bs)
                burst_reply = json.loads(cut_sock.recv(4096).decode("utf-8"))
                assert burst_reply["ok"] is True and burst_reply["cut"] is False
            finally:
                cut_sock.close()

            # 3. Incremental valid authenticated request arriving BEFORE deadline succeeds cleanly
            inc = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
            try:
                inc.settimeout(1.5)
                inc.connect(str(sock_path))
                payload = (json.dumps({"cmd": "status", "auth_token": "tok367"}) + "\n").encode("utf-8")
                mid = len(payload) // 2
                inc.sendall(payload[:mid])
                time.sleep(0.05)
                inc.sendall(payload[mid:])
                reply = json.loads(inc.recv(4096).decode("utf-8"))
                assert reply["ok"] is True and reply["cut"] is False
            finally:
                inc.close()
        finally:
            trickle_stop.set()
            for s in (*slow_sockets, *burst_sockets):
                try:
                    s.close()
                except OSError:
                    pass
            stop_event.set()
            srv_thread.join(timeout=2.0)
            assert not srv_thread.is_alive()

    def test_cli_block_host_blacklist_emits_doh_and_hardcoded_ip_note_370(self, capsys):
        from bui.cli.net import _cmd_dns_host_rule

        inst = RunningInstance(
            instance_id="bl1",
            compartment="work",
            command=["bash"],
            root_pid=1234,
            network_mode="filter",
            net_control_socket="/tmp/fake.sock",
        )
        fake_client = type(
            "_C",
            (),
            {"block_host": lambda self, h: {"ok": True, "dns": {"mode": "blacklist", "hosts": [h]}}},
        )()
        with patch("bui.cli.net.connect_instance_net_control", return_value=fake_client):
            _cmd_dns_host_rule([inst], "evil.example", allow=False)
        captured = capsys.readouterr()
        assert "Blocked 'evil.example'" in captured.out
        assert "BUI_DNS_DENY" in captured.err
        assert "DNS-over-HTTPS (:443)" in captured.err
        assert "hardcoded IPs" in captured.err
