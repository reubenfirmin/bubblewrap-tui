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
            assert ["/sbin/iptables", "-F", "BUI_KILLSWITCH"] in cmds_a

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
