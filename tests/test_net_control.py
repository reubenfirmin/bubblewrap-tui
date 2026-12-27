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
from bui.core.net.filtering import create_wrapper_script
from bui.core.runtime import RunningInstance, register_running_instance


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
        assert ["/sbin/iptables", "-A", "BUI_KILLSWITCH", "-j", "DROP"] in ctrl.applied_commands
        assert ["/sbin/ip6tables", "-A", "BUI_KILLSWITCH", "-j", "DROP"] in ctrl.applied_commands

        # Second cut is a no-op
        count_before = len(ctrl.applied_commands)
        ctrl.handle_request({"cmd": "network.cut"})
        assert len(ctrl.applied_commands) == count_before

        # Restore flushes ONLY BUI_KILLSWITCH — never deletes OUTPUT -j DROP (#170)
        st2 = ctrl.handle_request({"cmd": "network.restore"})
        assert st2["cut"] is False
        assert ["/sbin/iptables", "-F", "BUI_KILLSWITCH"] in ctrl.applied_commands
        assert ["/sbin/ip6tables", "-F", "BUI_KILLSWITCH"] in ctrl.applied_commands
        assert ["/sbin/iptables", "-D", "OUTPUT", "-j", "DROP"] not in ctrl.applied_commands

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
            register_running_instance(
                RunningInstance(
                    instance_id="inst1",
                    compartment="agents",
                    command=["pi"],
                    root_pid=os.getpid(),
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

    def test_wrapper_script_keeps_control_socket_outside_bwrap_sandbox(self, tmp_path):
        work_tmp = tmp_path / "bui-net-test"
        work_tmp.mkdir()
        ctrl_sock = tmp_path / "running" / "abc123.net.sock"

        nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            ip_filter=IPFilter(mode=FilterMode.BLACKLIST, cidrs=["127.0.0.0/8"]),
            hostname_filter=HostnameFilter(mode=FilterMode.OFF, hosts=[]),
        )
        dns_fwd = DNSForwarding(servers=(("169.254.53.53", "192.168.1.1"),))
        bwrap_cmd = ["bwrap", "--unshare-user", "--disable-userns", "--ro-bind", "/usr", "/usr", "--", "bash"]

        wrapper = create_wrapper_script(
            nf,
            bwrap_cmd,
            "/sbin/iptables",
            "/sbin/ip6tables",
            False,
            tmp_path=work_tmp,
            dns_forwarding=dns_fwd,
            control_socket_path=ctrl_sock,
        )
        content = wrapper.read_text()

        # Wrapper starts control_server.py with --watch-pid $$ BEFORE exec bwrap
        assert "control_server.py" in content
        assert "--watch-pid $$" in content
        assert str(ctrl_sock) in content

        # Regression test: even when hostname_filter is OFF, live DNS proxy needs loopback port 53
        # accepted BEFORE 127.0.0.0/8 is dropped!
        lo_dns_pos = content.index("-A OUTPUT -o lo -p udp --dport 53 -j ACCEPT")
        lo_drop_pos = content.index("-A OUTPUT -d 127.0.0.0/8 -j DROP")
        assert lo_dns_pos < lo_drop_pos

        # Extract the final `exec bwrap ...` line — sandbox MUST NOT mount tmp_dir, control socket, or rules!
        exec_line = [line for line in content.splitlines() if line.startswith("exec bwrap")][0]
        assert f"--bind {work_tmp}" not in exec_line
        assert str(ctrl_sock) not in exec_line
        assert str(ctrl_sock.parent) not in exec_line
        assert "dns_rules.json" not in exec_line
        assert "dns_log.jsonl" not in exec_line
        assert "dns_proxy.pid" not in exec_line
        assert "net_state.json" not in exec_line
        # Only read-only resolv.conf is mounted inside bwrap
        assert f"--ro-bind {work_tmp / 'resolv.conf'} /etc/resolv.conf" in exec_line
        # Direct DNS alias access restricted to SO_MARK 0x53 (unforgeable without CAP_NET_ADMIN)
        assert "-d 169.254.53.53 -p udp --dport 53 -m mark --mark 0x53 -j ACCEPT" in content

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
