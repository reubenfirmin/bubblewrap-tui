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
from bui.core.net.dns_proxy import generate_dns_proxy_script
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
        assert ["/sbin/iptables", "-I", "OUTPUT", "1", "-j", "DROP"] in ctrl.applied_commands
        assert ["/sbin/ip6tables", "-I", "OUTPUT", "1", "-j", "DROP"] in ctrl.applied_commands

        # Second cut is a no-op
        count_before = len(ctrl.applied_commands)
        ctrl.handle_request({"cmd": "network.cut"})
        assert len(ctrl.applied_commands) == count_before

        st2 = ctrl.handle_request({"cmd": "network.restore"})
        assert st2["cut"] is False
        assert ["/sbin/iptables", "-D", "OUTPUT", "-j", "DROP"] in ctrl.applied_commands
        assert ["/sbin/ip6tables", "-D", "OUTPUT", "-j", "DROP"] in ctrl.applied_commands

    def test_firewall_reload_validates_cidrs_and_preserves_cut(self):
        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_aliases=["169.254.53.53"],
            dry_run=True,
        )
        ctrl.handle_request({"cmd": "network.cut"})
        ctrl.applied_commands.clear()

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
        assert ["/sbin/iptables", "-A", "OUTPUT", "-d", "10.0.0.0/8", "-j", "DROP"] in ctrl.applied_commands
        assert ["/sbin/ip6tables", "-A", "OUTPUT", "-d", "fc00::/7", "-j", "DROP"] in ctrl.applied_commands
        # Kill switch re-inserted on top after flush
        assert ctrl.applied_commands[-1] == ["/sbin/ip6tables", "-I", "OUTPUT", "1", "-j", "DROP"]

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

            # Whitelist mode adds/removes cleanly
            ctrl.handle_request({"cmd": "dns.reload", "mode": "whitelist", "hosts": ["api.openai.com"]})
            st3 = ctrl.handle_request({"cmd": "dns.allow", "host": "github.com"})
            assert st3["dns"]["hosts"] == ["api.openai.com", "github.com"]
            st4 = ctrl.handle_request({"cmd": "dns.block", "host": "github.com"})
            assert st4["dns"]["hosts"] == ["api.openai.com"]

            saved = json.loads(rules_file.read_text())
            assert saved == {"mode": "whitelist", "hosts": ["api.openai.com"]}


class TestReloadableDnsProxyScript:
    """Verify generated dns_proxy_script.py supports off mode, live SIGHUP reload, and JSONL logging."""

    def test_dns_proxy_reloads_rules_and_logs_queries(self, tmp_path):
        rules_file = tmp_path / "rules.json"
        log_file = tmp_path / "queries.jsonl"
        rules_file.write_text(json.dumps({"mode": "off", "hosts": []}))

        hf = HostnameFilter(mode=FilterMode.OFF, hosts=[])
        code = generate_dns_proxy_script(
            hf,
            upstream_dns="1.1.1.1",
            rules_file=str(rules_file),
            log_file=str(log_file),
        )
        ns: dict = {}
        exec(compile(code, "<dns_proxy>", "exec"), ns)

        assert ns["should_block"]("api.openai.com") is False
        ns["log_query"]("api.openai.com", False)

        # Live reload into blacklist mode
        rules_file.write_text(json.dumps({"mode": "blacklist", "hosts": ["evil.example"]}))
        ns["reload_rules"]()
        assert ns["MODE"] == "blacklist"
        assert ns["should_block"]("evil.example") is True
        assert ns["should_block"]("sub.evil.example") is True
        assert ns["should_block"]("good.example") is False
        ns["log_query"]("evil.example", True)

        lines = [json.loads(line) for line in log_file.read_text().splitlines() if line.strip()]
        assert len(lines) == 2
        assert lines[0]["hostname"] == "api.openai.com"
        assert lines[0]["action"] == "allow"
        assert lines[1]["hostname"] == "evil.example"
        assert lines[1]["action"] == "block"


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

        # Extract the final `exec bwrap ...` line — sandbox MUST NOT mount control socket or rules dir!
        exec_line = [line for line in content.splitlines() if line.startswith("exec bwrap")][0]
        assert str(ctrl_sock) not in exec_line
        assert str(ctrl_sock.parent) not in exec_line
        assert "dns_rules.json" not in exec_line
        assert "dns_log.jsonl" not in exec_line
        assert "net_state.json" not in exec_line
        # Only read-only resolv.conf is mounted inside bwrap
        assert f"--ro-bind {work_tmp / 'resolv.conf'} /etc/resolv.conf" in exec_line

    def test_double_dash_preserves_net_as_command(self):
        with patch.object(sys, "argv", ["bui", "--", "net"]):
            parsed = cli.parse_args()
            assert parsed.command == ["net"]
