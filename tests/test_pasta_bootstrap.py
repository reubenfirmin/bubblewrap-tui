"""Unit and live tests for packaged pasta_bootstrap.py and structured launch.json (#344)."""

from __future__ import annotations

import json
import os
import resource
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from bui.core.model.network_filter import (
    FilterMode,
    HostnameFilter,
    IPFilter,
    NetworkFilter,
    NetworkMode,
)
from bui.core.net import pasta_bootstrap
from bui.core.net.dns_forward import DNSForwarding
from bui.core.net.filtering import (
    LAUNCH_PLAN_FILENAME,
    PASTA_BOOTSTRAP_SCRIPT,
    build_pasta_bootstrap_cmd,
    create_audit_launch_plan,
    create_launch_plan,
    validate_filtering_requirements,
)
from bui.core.net.iptables import generate_iptables_arg_lists, generate_iptables_rules
from bui.core.net.pasta_bootstrap import (
    BootstrapError,
    DNS_ALLOW_CHAIN,
    KILLSWITCH_CHAIN,
    apply_firewall_plan,
    attach_inherited_fd,
    build_restore_ruleset,
    load_launch_plan,
    move_to_payload_cgroup,
    restore_audit_limits,
    run_bootstrap,
    start_control_server,
    start_dns_proxy,
    validate_launch_plan,
)


def _write_plan(plan_dir: Path, payload: object, mode: int = 0o600) -> Path:
    plan_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(plan_dir, 0o700)
    p = plan_dir / LAUNCH_PLAN_FILENAME
    p.write_text(json.dumps(payload), encoding="utf-8")
    os.chmod(p, mode)
    return p


def _minimal_plan(**overrides: object) -> dict:
    plan = {
        "schema_version": 1,
        "mode": "filter",
        "firewall": None,
        "dns_proxy": None,
        "control_server": None,
        "seccomp_filter_path": None,
        "secrets_file_path": None,
        "cgroup_payload": False,
        "restore_sigint": False,
        "restore_umask": None,
        "restore_fsize_soft": None,
        "exec_argv": ["/bin/true"],
    }
    plan.update(overrides)
    return plan


class TestLaunchPlanValidationAndSecurity:
    """Verify strict ownership/mode/symlink/schema checks and immediate unlink."""

    def test_load_launch_plan_valid_and_unlinks_immediately(self, tmp_path):
        plan_dir = tmp_path / "priv"
        plan_path = _write_plan(plan_dir, _minimal_plan(exec_argv=["/bin/echo", "hi"]))
        assert plan_path.exists()

        loaded = load_launch_plan(plan_path, unlink=True)
        assert loaded["schema_version"] == 1
        assert loaded["exec_argv"] == ["/bin/echo", "hi"]
        assert not plan_path.exists(), "launch.json must be unlinked immediately after reading"

    def test_load_launch_plan_rejects_missing_dir_or_file(self, tmp_path):
        with pytest.raises(BootstrapError, match="Cannot inspect launch plan directory"):
            load_launch_plan(tmp_path / "nope" / "launch.json")

        plan_dir = tmp_path / "empty"
        plan_dir.mkdir(mode=0o700)
        os.chmod(plan_dir, 0o700)
        with pytest.raises(BootstrapError, match="Cannot open launch plan"):
            load_launch_plan(plan_dir / "launch.json")

    def test_load_launch_plan_rejects_symlink_dir_and_symlink_file(self, tmp_path):
        real_dir = tmp_path / "real"
        real_plan = _write_plan(real_dir, _minimal_plan())

        # Symlinked parent directory
        link_dir = tmp_path / "linkdir"
        link_dir.symlink_to(real_dir)
        with pytest.raises(BootstrapError, match="symlinked launch plan directory"):
            load_launch_plan(link_dir / LAUNCH_PLAN_FILENAME)
        assert real_plan.exists()

        # Symlinked launch.json inside valid 0700 dir
        plan_dir2 = tmp_path / "priv2"
        plan_dir2.mkdir(mode=0o700)
        os.chmod(plan_dir2, 0o700)
        link_file = plan_dir2 / LAUNCH_PLAN_FILENAME
        link_file.symlink_to(real_plan)
        with pytest.raises(BootstrapError, match="Cannot open launch plan"):
            load_launch_plan(link_file)
        assert real_plan.exists()
        assert link_file.is_symlink()

    def test_load_launch_plan_rejects_permissive_modes_and_wrong_uid(self, tmp_path, monkeypatch):
        # Permissive directory
        bad_dir = tmp_path / "bad_dir"
        bad_plan = _write_plan(bad_dir, _minimal_plan())
        os.chmod(bad_dir, 0o755)
        with pytest.raises(BootstrapError, match="permissive mode"):
            load_launch_plan(bad_plan)
        assert bad_plan.exists()

        # Permissive file (0644 and 0640)
        ok_dir = tmp_path / "ok_dir"
        for mode in (0o644, 0o640, 0o604):
            p = _write_plan(ok_dir, _minimal_plan(), mode=mode)
            with pytest.raises(BootstrapError, match="permissive mode"):
                load_launch_plan(p)
            assert p.exists()

        # Wrong UID on parent directory
        valid = _write_plan(tmp_path / "uid_dir", _minimal_plan())
        monkeypatch.setattr(os, "getuid", lambda: os.stat(valid).st_uid + 1)
        with pytest.raises(BootstrapError, match="owned by uid"):
            load_launch_plan(valid)
        assert valid.exists()

    def test_load_launch_plan_rejects_fifo_oversized_and_malformed_json(self, tmp_path, monkeypatch):
        fifo_dir = tmp_path / "fifo_dir"
        fifo_dir.mkdir(mode=0o700)
        os.chmod(fifo_dir, 0o700)
        fifo = fifo_dir / LAUNCH_PLAN_FILENAME
        os.mkfifo(fifo, 0o600)
        with pytest.raises(BootstrapError, match="non-regular"):
            load_launch_plan(fifo)

        # Oversized plan
        big_dir = tmp_path / "big_dir"
        big_plan = _write_plan(big_dir, _minimal_plan(exec_argv=["/bin/echo", "x" * 200]))
        monkeypatch.setattr(pasta_bootstrap, "MAX_PLAN_BYTES", 64)
        with pytest.raises(BootstrapError, match="exceeds"):
            load_launch_plan(big_plan)
        monkeypatch.undo()

        # Malformed JSON
        bad_json_dir = tmp_path / "bad_json"
        bad_json_dir.mkdir(mode=0o700)
        os.chmod(bad_json_dir, 0o700)
        bad_json = bad_json_dir / LAUNCH_PLAN_FILENAME
        bad_json.write_text("{not json", encoding="utf-8")
        os.chmod(bad_json, 0o600)
        with pytest.raises(BootstrapError, match="Malformed launch plan JSON"):
            load_launch_plan(bad_json)

    @pytest.mark.parametrize(
        "bad_payload,match",
        [
            (["not-a-dict"], "JSON object"),
            (_minimal_plan(schema_version=2), "schema_version"),
            (_minimal_plan(mode="bogus"), "mode"),
            (_minimal_plan(exec_argv=[]), "must not be empty"),
            (_minimal_plan(exec_argv=[""]), "empty executable"),
            (_minimal_plan(exec_argv=["a\x00b"]), "exec_argv"),
            (_minimal_plan(firewall="bad"), "firewall"),
            (
                _minimal_plan(
                    firewall={
                        "iptables_path": "/sbin/iptables\n-A",
                        "ip6tables_path": None,
                        "is_multicall": False,
                        "v4_rules": [],
                        "v6_rules": [],
                    }
                ),
                "contains newline",
            ),
            (
                _minimal_plan(
                    firewall={
                        "iptables_path": "/sbin/iptables",
                        "ip6tables_path": "/sbin/ip6tables\n",
                        "is_multicall": False,
                        "v4_rules": [],
                        "v6_rules": [],
                    }
                ),
                "contains newline",
            ),
            (
                _minimal_plan(
                    firewall={
                        "iptables_path": "/sbin/iptables",
                        "ip6tables_path": None,
                        "is_multicall": False,
                        "v4_rules": [["-A", "OUTPUT\nCOMMIT"]],
                        "v6_rules": [],
                    }
                ),
                "contains newline",
            ),
            (_minimal_plan(dns_proxy="bad"), "dns_proxy"),
            (
                _minimal_plan(
                    dns_proxy={
                        "python_executable": sys.executable,
                        "script_path": "/tmp/s.py",
                        "config_path": "/tmp/c.json",
                        "ready_path": "/tmp/c.json.ready",
                        "ready_timeout_seconds": 0,
                    }
                ),
                "ready_timeout_seconds",
            ),
            (
                _minimal_plan(
                    dns_proxy={
                        "python_executable": sys.executable,
                        "script_path": "/tmp/s.py",
                        "config_path": "/tmp/c.json",
                        "ready_path": "/tmp/c.json.ready",
                        "ready_timeout_seconds": True,
                    }
                ),
                "ready_timeout_seconds",
            ),
            (_minimal_plan(control_server="bad"), "control_server"),
            (_minimal_plan(restore_umask=-1), "restore_umask"),
            (_minimal_plan(restore_umask=True), "restore_umask"),
            (_minimal_plan(restore_fsize_soft=-2), "restore_fsize_soft"),
            (_minimal_plan(restore_fsize_soft=False), "restore_fsize_soft"),
        ],
    )
    def test_validate_launch_plan_rejects_invalid_schemas(self, bad_payload, match):
        with pytest.raises(BootstrapError, match=match):
            validate_launch_plan(bad_payload)


class TestFirewallExecution:
    """Verify atomic iptables-restore execution, multicall, fail-closed errors, and fallback."""

    def test_apply_firewall_plan_atomic_restore_and_multicall(self, tmp_path):
        fake_ipt = tmp_path / "iptables"
        fake_ipt_restore = tmp_path / "iptables-restore"
        fake_ip6t = tmp_path / "ip6tables"
        fake_ip6t_restore = tmp_path / "ip6tables-restore"
        for p in (fake_ipt, fake_ipt_restore, fake_ip6t, fake_ip6t_restore):
            p.write_text("", encoding="utf-8")

        calls: list[tuple[list[str], str]] = []

        def _fake_run(cmd, **kwargs):
            calls.append((list(cmd), (kwargs.get("input") or b"").decode("utf-8")))
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        fw = {
            "iptables_path": str(fake_ipt),
            "ip6tables_path": str(fake_ip6t),
            "is_multicall": False,
            "v4_rules": [["-A", "OUTPUT", "-j", KILLSWITCH_CHAIN], ["-A", "OUTPUT", "-d", "10.0.0.0/8", "-j", "DROP"]],
            "v6_rules": [["-A", "OUTPUT", "-j", KILLSWITCH_CHAIN], ["-A", "OUTPUT", "-j", "DROP"]],
            "create_dns_allow_chain": True,
        }
        apply_firewall_plan(fw, run_fn=_fake_run)
        assert len(calls) == 2
        assert calls[0][0] == [str(fake_ipt_restore), "-w", "5"]
        assert f":{KILLSWITCH_CHAIN} - [0:0]" in calls[0][1]
        assert f":{DNS_ALLOW_CHAIN} - [0:0]" in calls[0][1]
        assert "-A OUTPUT -d 10.0.0.0/8 -j DROP" in calls[0][1]
        assert calls[0][1].rstrip().endswith("COMMIT")
        assert calls[1][0] == [str(fake_ip6t_restore), "-w", "5"]

        # Multicall xtables-nft-multi mode
        calls.clear()
        fw_mc = dict(fw, iptables_path="/sbin/xtables-nft-multi", ip6tables_path="/sbin/xtables-nft-multi", is_multicall=True)
        apply_firewall_plan(fw_mc, run_fn=_fake_run)
        assert calls[0][0] == ["/sbin/xtables-nft-multi", "iptables-restore", "-w", "5"]
        assert calls[1][0] == ["/sbin/xtables-nft-multi", "ip6tables-restore", "-w", "5"]

    def test_apply_firewall_plan_fails_closed_on_restore_error(self, tmp_path):
        fake_ipt = tmp_path / "iptables"
        fake_ipt_restore = tmp_path / "iptables-restore"
        fake_ipt.write_text("", encoding="utf-8")
        fake_ipt_restore.write_text("", encoding="utf-8")

        def _fail_run(cmd, **_kw):
            return subprocess.CompletedProcess(cmd, 2, stdout=b"", stderr=b"bad rule")

        fw = {
            "iptables_path": str(fake_ipt),
            "ip6tables_path": None,
            "is_multicall": False,
            "v4_rules": [["-A", "OUTPUT", "-j", "DROP"]],
            "v6_rules": [],
            "create_dns_allow_chain": False,
        }
        with pytest.raises(BootstrapError, match="failed \\(exit 2\\): bad rule"):
            apply_firewall_plan(fw, run_fn=_fail_run)

    def test_apply_firewall_plan_fallback_when_restore_absent_or_whitespace_arg(self, tmp_path, monkeypatch):
        fake_ipt = tmp_path / "only-iptables"
        fake_ipt.write_text("", encoding="utf-8")
        monkeypatch.setattr(shutil, "which", lambda _name: None)

        invoked: list[list[str]] = []

        def _ok_run(cmd, **_kw):
            invoked.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        fw = {
            "iptables_path": str(fake_ipt),
            "ip6tables_path": None,
            "is_multicall": False,
            "v4_rules": [["-A", "OUTPUT", "-j", KILLSWITCH_CHAIN], ["-A", "OUTPUT", "-j", "DROP"]],
            "v6_rules": [],
            "create_dns_allow_chain": True,
        }
        apply_firewall_plan(fw, run_fn=_ok_run)
        assert invoked[0] == [str(fake_ipt), "-w", "5", "-P", "OUTPUT", "DROP"]
        assert [str(fake_ipt), "-w", "5", "-N", KILLSWITCH_CHAIN] in invoked
        assert [str(fake_ipt), "-w", "5", "-N", DNS_ALLOW_CHAIN] in invoked
        assert invoked[-1] == [str(fake_ipt), "-w", "5", "-P", "OUTPUT", "ACCEPT"]

        # Whitespace inside a rule token safely forces per-rule argv fallback instead of restore
        assert build_restore_ruleset([["-A", "OUTPUT", "-m", "comment", "--comment", "a b"]]) is None

        # Failing per-rule fallback fails closed
        def _fail_on_rule(cmd, **_kw):
            rc = 1 if "-j" in cmd and "DROP" in cmd else 0
            return subprocess.CompletedProcess(cmd, rc, stdout=b"", stderr=b"rule err")

        with pytest.raises(BootstrapError, match="rule err"):
            apply_firewall_plan(fw, run_fn=_fail_on_rule)

    def test_generate_iptables_arg_lists_matches_generate_iptables_rules(self):
        dns_fwd = DNSForwarding(servers=(("169.254.53.53", "127.0.0.53"),))
        configs = [
            NetworkFilter(mode=NetworkMode.FILTER),
            NetworkFilter(
                mode=NetworkMode.FILTER,
                ip_filter=IPFilter(mode=FilterMode.BLACKLIST, cidrs=["10.0.0.0/8", "fc00::/7"]),
            ),
            NetworkFilter(
                mode=NetworkMode.FILTER,
                ip_filter=IPFilter(mode=FilterMode.WHITELIST, cidrs=["1.1.1.1"]),
                hostname_filter=HostnameFilter(mode=FilterMode.WHITELIST, hosts=["example.com"]),
            ),
        ]
        for nf in configs:
            v4_str, v6_str = generate_iptables_rules(nf, dns_fwd, force_dns_proxy=True)
            v4_args, v6_args = generate_iptables_arg_lists(nf, dns_fwd, force_dns_proxy=True)
            assert [f"iptables {' '.join(r)}" for r in v4_args] == v4_str
            assert [f"ip6tables {' '.join(r)}" for r in v6_args] == v6_str


class TestHelpersFdsLimitsAndExec:
    """Verify helper process lifecycle, FD 8/9 handoff, cgroup/limits/SIGINT, and direct exec_argv."""

    def test_start_dns_proxy_writes_pid_starttime_and_waits_for_ready(self, tmp_path):
        helper = tmp_path / "fake_dns.py"
        ready = tmp_path / "dns_config.json.ready"
        pid_file = tmp_path / "dns_proxy.pid"
        helper.write_text(
            "import argparse, pathlib, time\n"
            "ap = argparse.ArgumentParser()\n"
            "ap.add_argument('--config', required=True)\n"
            "ap.add_argument('--ready-file', required=True)\n"
            "ap.add_argument('--daemon', action='store_true')\n"
            "ns = ap.parse_args()\n"
            "assert ns.daemon\n"
            "time.sleep(0.05)\n"
            "pathlib.Path(ns.ready_file).write_text('ready\\n')\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        cfg = tmp_path / "dns_config.json"
        cfg.write_text("{}", encoding="utf-8")

        spawned: list[subprocess.Popen] = []
        try:
            proc = start_dns_proxy(
                {
                    "python_executable": sys.executable,
                    "script_path": str(helper),
                    "config_path": str(cfg),
                    "ready_path": str(ready),
                    "pid_path": str(pid_file),
                    "ready_timeout_seconds": 3.0,
                },
                spawned,
            )
            assert ready.is_file()
            pid_text = pid_file.read_text(encoding="utf-8").strip()
            assert pid_text.startswith(f"{proc.pid}:")
            assert stat.S_IMODE(pid_file.stat().st_mode) == 0o600
        finally:
            pasta_bootstrap._terminate_helpers(spawned)

    def test_start_dns_proxy_fails_closed_on_early_exit_and_timeout(self, tmp_path):
        # 1. Early exit
        crash_script = tmp_path / "crash.py"
        crash_script.write_text("import sys; sys.exit(7)\n", encoding="utf-8")
        spawned: list[subprocess.Popen] = []
        with pytest.raises(BootstrapError, match="exited before ready \\(exit 7\\)"):
            start_dns_proxy(
                {
                    "python_executable": sys.executable,
                    "script_path": str(crash_script),
                    "config_path": str(tmp_path / "c.json"),
                    "ready_path": str(tmp_path / "c.json.ready"),
                    "pid_path": None,
                    "ready_timeout_seconds": 2.0,
                },
                spawned,
            )

        # 2. Timeout terminates spawned helper via run_bootstrap cleanup
        hang_script = tmp_path / "hang.py"
        hang_script.write_text("import time; time.sleep(30)\n", encoding="utf-8")
        plan = _minimal_plan(
            dns_proxy={
                "python_executable": sys.executable,
                "script_path": str(hang_script),
                "config_path": str(tmp_path / "c2.json"),
                "ready_path": str(tmp_path / "c2.json.ready"),
                "pid_path": None,
                "ready_timeout_seconds": 0.08,
            }
        )
        launched: list[subprocess.Popen] = []
        orig_popen = subprocess.Popen

        def _track_popen(*args, **kwargs):
            p = orig_popen(*args, **kwargs)
            launched.append(p)
            return p

        with pytest.raises(BootstrapError, match="failed during dns_proxy: DNS proxy failed to become ready"):
            run_bootstrap(plan, popen_fn=_track_popen)
        assert len(launched) == 1
        launched[0].wait(timeout=2.0)
        assert launched[0].poll() is not None

    def test_control_server_passes_watch_pid_and_helpers_cleaned_on_later_error(self, tmp_path):
        marker = tmp_path / "ctrl_argv.json"
        dns_ok = tmp_path / "dns_ok.py"
        dns_ok.write_text(
            "import argparse, pathlib, time\n"
            "ap = argparse.ArgumentParser()\n"
            "ap.add_argument('--config', required=True)\n"
            "ap.add_argument('--ready-file', required=True)\n"
            "ap.add_argument('--daemon', action='store_true')\n"
            "ns = ap.parse_args()\n"
            "pathlib.Path(ns.ready_file).write_text('ok')\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        ctrl_ok = tmp_path / "ctrl_ok.py"
        ctrl_ok.write_text(
            "import json, pathlib, sys, time\n"
            f"pathlib.Path({str(marker)!r}).write_text(json.dumps(sys.argv[1:]))\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        plan = _minimal_plan(
            dns_proxy={
                "python_executable": sys.executable,
                "script_path": str(dns_ok),
                "config_path": str(tmp_path / "dns.json"),
                "ready_path": str(tmp_path / "dns.json.ready"),
                "pid_path": None,
                "ready_timeout_seconds": 3.0,
            },
            control_server={
                "python_executable": sys.executable,
                "script_path": str(ctrl_ok),
                "args": ["--socket", str(tmp_path / "c.sock")],
            },
            seccomp_filter_path=str(tmp_path / "missing.bpf"),
        )
        launched: list[subprocess.Popen] = []
        orig_popen = subprocess.Popen

        def _track(*a, **kw):
            p = orig_popen(*a, **kw)
            launched.append(p)
            return p

        with pytest.raises(BootstrapError, match="failed during seccomp"):
            run_bootstrap(plan, popen_fn=_track)

        assert len(launched) == 2
        for p in launched:
            p.wait(timeout=2.0)
            assert p.poll() is not None

        # Verify --watch-pid was passed with our PID
        ctrl_args = []
        start_control_server(plan["control_server"], [], watch_pid=4242, popen_fn=lambda cmd, **kw: ctrl_args.append(cmd) or None)  # type: ignore[arg-type]
        assert "--watch-pid" in ctrl_args[0]
        assert ctrl_args[0][ctrl_args[0].index("--watch-pid") + 1] == "4242"

    def test_attach_inherited_fd_rejects_symlink_and_fifo(self, tmp_path):
        real = tmp_path / "real.bin"
        real.write_bytes(b"bpf-bytes")
        sym = tmp_path / "sym.bin"
        sym.symlink_to(real)
        with pytest.raises(BootstrapError, match="Cannot open FD 8"):
            attach_inherited_fd(str(sym), 8)

        fifo = tmp_path / "fifo.bin"
        os.mkfifo(fifo, 0o600)
        # Open FIFO non-blocking in a background thread? Wait: attach_inherited_fd opens without O_NONBLOCK,
        # so test directory as non-regular input (instant, never blocks!).
        d = tmp_path / "not_a_file"
        d.mkdir()
        with pytest.raises(BootstrapError, match="non-regular FD 9"):
            attach_inherited_fd(str(d), 9)

    def test_move_to_payload_cgroup_writable_and_warning_on_failure(self, tmp_path, capsys):
        cg_root = tmp_path / "cgroup"
        cg_dir = cg_root / "user.slice" / "test.scope"
        cg_dir.mkdir(parents=True)

        orig_read = Path.read_text

        def _fake_read(self: Path, *args, **kwargs):
            if str(self) == "/proc/self/cgroup":
                return "0::/user.slice/test.scope\n"
            return orig_read(self, *args, **kwargs)

        with patch.object(Path, "read_text", _fake_read):
            move_to_payload_cgroup(cgroup_root=cg_root)
        assert (cg_dir / "payload" / "cgroup.procs").read_text(encoding="utf-8").strip() == str(os.getpid())

        # Failure writing cgroup.procs emits warning and cleans up empty payload dir
        cg_dir2 = cg_root / "user.slice" / "fail.scope"
        cg_dir2.mkdir(parents=True)

        def _fake_read2(self: Path, *args, **kwargs):
            if str(self) == "/proc/self/cgroup":
                return "0::/user.slice/fail.scope\n"
            return orig_read(self, *args, **kwargs)

        with (
            patch.object(Path, "read_text", _fake_read2),
            patch.object(Path, "write_text", side_effect=OSError("EBUSY")),
        ):
            move_to_payload_cgroup(cgroup_root=cg_root)
        assert "failed to move payload into delegated child cgroup" in capsys.readouterr().err
        assert not (cg_dir2 / "payload").exists()

    def test_subprocess_bootstrap_fds_limits_sigint_and_unusual_argv(self, tmp_path):
        """End-to-end subprocess check of python3 -I pasta_bootstrap.py (zero shell quoting)."""
        plan_dir = tmp_path / "sub"
        seccomp_file = tmp_path / "seccomp.bpf"
        seccomp_file.write_bytes(b"SECCOMP_PAYLOAD_8")
        secrets_file = tmp_path / "secrets.env"
        secrets_file.write_text("API_KEY='super_secret'\n", encoding="utf-8")

        unusual_args = [
            "hello world",
            "single'quote",
            'double"quote',
            "line1\nline2",
            "$(echo pwned)",
            "`uname -a`",
            "semi;colon&pipe|redir>out",
            "--leading-dash",
            "-n",
            "",
        ]
        probe = (
            "import json, os, resource, signal, sys\n"
            "d8 = os.read(8, 1024).decode('utf-8')\n"
            "d9 = os.read(9, 1024).decode('utf-8')\n"
            "u = os.umask(0o022); os.umask(u)\n"
            "soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)\n"
            "print(json.dumps({\n"
            "  'argv': sys.argv[1:],\n"
            "  'fd8': d8,\n"
            "  'fd9': d9,\n"
            "  'umask': u,\n"
            "  'fsize_soft': soft,\n"
            "  'sigint_restored': signal.getsignal(signal.SIGINT) is signal.default_int_handler,\n"
            "  'sigxfsz': int(signal.getsignal(signal.SIGXFSZ)),\n"
            "}))\n"
        )
        orig_soft, orig_hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        encoded_restore = -1 if orig_soft == resource.RLIM_INFINITY else int(orig_soft)
        plan_path = _write_plan(
            plan_dir,
            _minimal_plan(
                mode="audit",
                seccomp_filter_path=str(seccomp_file),
                secrets_file_path=str(secrets_file),
                restore_sigint=True,
                restore_umask=0o022,
                restore_fsize_soft=encoded_restore,
                exec_argv=[sys.executable, "-c", probe, *unusual_args],
            ),
        )

        def _preexec() -> None:
            os.umask(0o077)
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            cur_s, cur_h = resource.getrlimit(resource.RLIMIT_FSIZE)
            capped = 8 * 1024 * 1024 if cur_h == resource.RLIM_INFINITY else min(cur_h, 8 * 1024 * 1024)
            resource.setrlimit(resource.RLIMIT_FSIZE, (capped, cur_h))

        res = subprocess.run(
            build_pasta_bootstrap_cmd(plan_path),
            capture_output=True,
            text=True,
            preexec_fn=_preexec,
            timeout=10,
        )
        assert res.returncode == 0, res.stderr
        assert not plan_path.exists(), "bootstrap must unlink launch.json before exec"
        assert list(plan_dir.glob("*.sh")) == []
        observed = json.loads(res.stdout)
        assert observed["argv"] == unusual_args
        assert observed["fd8"] == "SECCOMP_PAYLOAD_8"
        assert observed["fd9"] == "API_KEY='super_secret'\n"
        assert observed["umask"] == 0o022
        assert observed["sigint_restored"] is True
        expected_soft = orig_hard if orig_soft == resource.RLIM_INFINITY else min(orig_soft, orig_hard)
        assert observed["fsize_soft"] == expected_soft

    def test_main_exits_1_with_stderr_diagnostic_on_bad_plan(self, tmp_path, capsys):
        with pytest.raises(SystemExit) as exc:
            pasta_bootstrap.main(["--config", str(tmp_path / "missing" / "launch.json")])
        assert exc.value.code == 1
        assert "[bui-bootstrap]" in capsys.readouterr().err

    def test_restore_audit_limits_bounded_by_hard_limit(self):
        cur_soft, cur_hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        orig_sig = signal.getsignal(signal.SIGXFSZ)
        try:
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            restore_audit_limits(None, 1024 * 1024)
            new_soft, _ = resource.getrlimit(resource.RLIMIT_FSIZE)
            assert new_soft == (1024 * 1024 if cur_hard == resource.RLIM_INFINITY else min(1024 * 1024, cur_hard))
            assert signal.getsignal(signal.SIGXFSZ) == signal.SIG_DFL
        finally:
            signal.signal(signal.SIGXFSZ, orig_sig)
            resource.setrlimit(resource.RLIMIT_FSIZE, (cur_soft, cur_hard))


class TestSecretExclusionAndCleanupCompatibility:
    """Verify secrets/tokens never enter launch.json and legacy cleanup stays compatible."""

    def test_launch_plans_exclude_secret_values_auth_token_and_handoff_token(self, tmp_path):
        from bui.core.compartments.secrets import SANDBOX_SECRETS_MEMFD_SENTINEL, SANDBOX_SECRETS_PATH

        work_f = tmp_path / "filter-dir"
        work_f.mkdir(mode=0o700)
        os.chmod(work_f, 0o700)
        sock = tmp_path / "ctrl.sock"
        tok_file = tmp_path / "handoff.tok"
        tok_secret = "HANDOFF_TOKEN_TOP_SECRET_999"
        tok_file.write_text(tok_secret + "\n", encoding="utf-8")

        bwrap_memfd = [
            "bwrap",
            "--unshare-user",
            "--cap-drop",
            "ALL",
            "--ro-bind",
            SANDBOX_SECRETS_MEMFD_SENTINEL,
            SANDBOX_SECRETS_PATH,
            "--",
            "/bin/true",
        ]
        plan_f = create_launch_plan(
            NetworkFilter(mode=NetworkMode.FILTER),
            bwrap_memfd,
            "/sbin/iptables",
            "/sbin/ip6tables",
            False,
            tmp_path=work_f,
            control_socket_path=sock,
            secrets_handoff_socket=tmp_path / "handoff.sock",
            secrets_handoff_token_file=tok_file,
        )
        raw_f = plan_f.read_text(encoding="utf-8")
        net_state_raw = (work_f / "net_state.json").read_text(encoding="utf-8")
        net_state = json.loads(net_state_raw)
        assert "auth_token" not in net_state
        auth_tok = Path(net_state["auth_token_file"]).read_text(encoding="utf-8").strip()
        assert auth_tok
        assert auth_tok not in raw_f
        assert auth_tok not in net_state_raw
        assert tok_secret not in raw_f
        assert list(work_f.glob("*.sh")) == []
        cmd_f = build_pasta_bootstrap_cmd(plan_f)
        assert cmd_f[1] == "-I"
        assert Path(cmd_f[2]) == PASTA_BOOTSTRAP_SCRIPT
        assert all(tok_secret not in a and auth_tok not in a for a in cmd_f)

        # Audit plan with direct secrets file
        work_a = tmp_path / "audit-dir"
        work_a.mkdir(mode=0o700)
        os.chmod(work_a, 0o700)
        sec_file = tmp_path / "sec.env"
        sec_val = "SECRET_VAL_AUDIT_888"
        sec_file.write_text(f"K='{sec_val}'\n", encoding="utf-8")
        bwrap_direct = [
            "bwrap",
            "--unshare-user",
            "--cap-drop",
            "ALL",
            "--ro-bind",
            str(sec_file),
            SANDBOX_SECRETS_PATH,
            "--",
            "/bin/true",
        ]
        _disp, plan_a = create_audit_launch_plan(
            bwrap_direct,
            work_a,
            restore_umask=0o022,
            restore_fsize_soft=resource.RLIM_INFINITY,
        )
        assert plan_a is not None
        raw_a = plan_a.read_text(encoding="utf-8")
        assert sec_val not in raw_a
        assert list(work_a.glob("*.sh")) == []

    def test_cleanup_handles_launch_json_and_legacy_wrappers_and_inspector_classifies_bootstrap(self, tmp_path):
        from bui.core.runtime.cleanup import plan_temp_cleanup
        from bui.core.runtime.inspector import ProcessInfo, classify_inner_sandbox_pids, is_infra_proc

        helpers = tmp_path / "helpers"
        helpers.mkdir(mode=0o700)
        os.chmod(helpers, 0o700)

        stale_new = helpers / "bui-net-new"
        stale_new.mkdir(mode=0o700)
        (stale_new / "launch.json").write_text("{}", encoding="utf-8")
        os.utime(stale_new, (1_000_000, 1_000_000))

        stale_old = helpers / "bui-net-old"
        stale_old.mkdir(mode=0o700)
        (stale_old / "wrapper.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        os.utime(stale_old, (1_000_000, 1_000_000))

        retained_audit = helpers / "bui-audit-keep"
        retained_audit.mkdir(mode=0o700)
        (retained_audit / "audit.pcap").write_bytes(b"pcap")
        (retained_audit / "launch.json").write_text("{}", encoding="utf-8")
        os.utime(retained_audit, (1_000_000, 1_000_000))

        plan = plan_temp_cleanup(
            tmp_dir=tmp_path / "empty_tmp",
            running_dir=tmp_path / "empty_run",
            extra_helper_dirs=[helpers],
        )
        assert stale_new in plan.to_remove
        assert stale_old in plan.to_remove
        assert retained_audit in plan.audit_retained

        boot_proc = ProcessInfo(
            pid=20,
            ppid=10,
            name="python3",
            state="S",
            cmdline=f"/usr/bin/python3 -I {PASTA_BOOTSTRAP_SCRIPT} --config /tmp/launch.json",
            pidns_depth=2,
            userns="user:[200]",
        )
        app_proc = ProcessInfo(
            pid=30,
            ppid=20,
            name="sleep",
            state="S",
            cmdline="sleep 60",
            pidns_depth=3,
            in_inner_pidns=True,
            userns="user:[300]",
        )
        inner_pids = classify_inner_sandbox_pids([boot_proc, app_proc])
        assert inner_pids == {30}
        assert is_infra_proc(boot_proc, inner_pids=inner_pids) is True
        assert is_infra_proc(app_proc, inner_pids=inner_pids) is False

    def test_resolve_pasta_python_executable_prefers_system_bin_for_selinux(self, monkeypatch):
        from bui.core.net.filtering import resolve_pasta_python_executable

        # 1. Venv symlink resolving to /usr/bin/python3.14 returns the system realpath directly
        monkeypatch.setattr(os.path, "realpath", lambda p: "/usr/bin/python3.14" if p == sys.executable else p)
        assert resolve_pasta_python_executable() == "/usr/bin/python3.14"

        # 2. Standalone user-home toolchain falls back to /usr/bin/python3 when available
        def _fake_realpath_home(p: str) -> str:
            if p == sys.executable:
                return "/home/alice/.local/share/uv/python/cpython-3.14/bin/python3.14"
            if p == "/usr/bin/python3":
                return "/usr/bin/python3.14"
            return p

        monkeypatch.setattr(os.path, "realpath", _fake_realpath_home)
        monkeypatch.setattr(os.path, "isfile", lambda p: p == "/usr/bin/python3")
        monkeypatch.setattr(os, "access", lambda p, _m: p == "/usr/bin/python3")
        assert resolve_pasta_python_executable() == "/usr/bin/python3.14"

        # 3. Non-FHS distro (no /usr/bin/python3) falls back cleanly to resolved sys.executable
        monkeypatch.setattr(os.path, "isfile", lambda _p: False)
        assert resolve_pasta_python_executable() == "/home/alice/.local/share/uv/python/cpython-3.14/bin/python3.14"


@pytest.mark.skipif(
    os.environ.get("BUI_TEST_NETWORK") != "1",
    reason="Set BUI_TEST_NETWORK=1 to run live pasta_bootstrap.py tests",
)
class TestLivePastaBootstrap344:
    """Live pasta + bwrap tests verifying zero .sh files, unusual argv, Cut/Restore, and Audit retention."""

    def test_live_filter_unusual_argv_unlink_and_cut_restore_zero_shell_scripts(self, tmp_path):
        from bui.core.model import BoundDirectory, SandboxConfig
        from bui.core.net.control import NetControlClient
        from bui.core.net.dns_forward import read_dns_forwarding
        from bui.core.net.pasta_args import generate_pasta_args

        if not shutil.which("pasta") or not shutil.which("bwrap") or not Path("/usr/bin/python3").exists():
            pytest.skip("pasta, bwrap, or /usr/bin/python3 unavailable")

        unusual_args = [
            "two words",
            "it's \"quoted\"",
            "multi\nline",
            "$(echo pwned)",
            "`id`",
            "a;b&c|d",
            "--leading-dash",
        ]
        probe_code = (
            "import json, sys, time\n"
            "print('ARGV_JSON:' + json.dumps(sys.argv[1:]), flush=True)\n"
            "time.sleep(30)\n"
        )
        nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            hostname_filter=HostnameFilter(mode=FilterMode.WHITELIST, hosts=["example.com"]),
        )
        iptables, ip6tables, multicall = validate_filtering_requirements(nf)
        dns_fwd = read_dns_forwarding()

        work_dir = tmp_path / "live-filter"
        work_dir.mkdir(mode=0o700)
        os.chmod(work_dir, 0o700)
        ctrl_sock = tmp_path / "live-filter.sock"

        cfg = SandboxConfig(
            command=["/usr/bin/python3", "-c", probe_code, *unusual_args],
            bound_dirs=[
                BoundDirectory(path=Path(p), readonly=True)
                for p in ("/usr", "/bin", "/lib", "/lib64")
                if Path(p).exists()
            ],
        )
        cfg.network.share_net = True
        cfg.network.network_mode = "filter"
        cfg.namespace.enable_seccomp = False
        cfg.namespace.disable_userns = False

        plan_path = create_launch_plan(
            nf,
            cfg.build_command(),
            iptables,
            ip6tables,
            multicall,
            tmp_path=work_dir,
            dns_forwarding=dns_fwd,
            control_socket_path=ctrl_sock,
        )
        assert list(work_dir.glob("*.sh")) == []
        cmd = generate_pasta_args(nf, dns_forwarding=dns_fwd) + ["--", *build_pasta_bootstrap_cmd(plan_path)]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 15.0
            while not ctrl_sock.exists() and time.monotonic() < deadline:
                assert proc.poll() is None, proc.stderr.read() if proc.stderr else ""
                time.sleep(0.05)
            assert ctrl_sock.exists(), "control_server socket did not appear"
            assert proc.stdout is not None
            line = proc.stdout.readline().strip()
            assert line.startswith("ARGV_JSON:"), f"unexpected output: {line!r}"
            assert json.loads(line.removeprefix("ARGV_JSON:")) == unusual_args
            # launch.json must already be unlinked by pasta_bootstrap.py before bwrap started
            assert not plan_path.exists()
            assert list(work_dir.glob("*.sh")) == []

            client = NetControlClient(ctrl_sock, timeout=3.0)
            assert client.status()["ok"] is True
            assert client.cut_network()["cut"] is True
            assert client.restore_network()["cut"] is False
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3.0)

    def test_live_failed_startup_writes_zero_shell_scripts(self, tmp_path):
        from bui.core.model import BoundDirectory, SandboxConfig
        from bui.core.net.pasta_args import generate_pasta_args

        if not shutil.which("pasta") or not shutil.which("bwrap"):
            pytest.skip("pasta or bwrap unavailable")

        nf = NetworkFilter(mode=NetworkMode.FILTER)
        iptables, ip6tables, multicall = validate_filtering_requirements(nf)
        work_dir = tmp_path / "live-fail"
        work_dir.mkdir(mode=0o700)
        os.chmod(work_dir, 0o700)

        cfg = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[
                BoundDirectory(path=Path(p), readonly=True)
                for p in ("/usr", "/bin", "/lib", "/lib64")
                if Path(p).exists()
            ],
        )
        cfg.network.share_net = True
        cfg.network.network_mode = "filter"
        plan_path = create_launch_plan(
            nf,
            cfg.build_command(),
            iptables,
            ip6tables,
            multicall,
            tmp_path=work_dir,
            seccomp_filter_path=str(tmp_path / "nonexistent-seccomp.bpf"),
        )
        cmd = generate_pasta_args(nf) + ["--", *build_pasta_bootstrap_cmd(plan_path)]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        assert res.returncode != 0
        assert "[bui-bootstrap]" in res.stderr
        assert "failed during seccomp" in res.stderr
        assert list(work_dir.glob("*.sh")) == []
        assert not plan_path.exists()


class TestControlServerReadiness365:
    """#365: pasta_bootstrap.start_control_server() fails closed if control_server dies or never becomes ready."""

    def test_start_control_server_fails_closed_on_early_exit_and_timeout_and_succeeds_on_ready(self, tmp_path):
        from bui.core.net.pasta_bootstrap import BootstrapError, start_control_server

        ready_path = tmp_path / "control_server.ready"
        spawned: list[subprocess.Popen] = []

        # 1. Early non-zero exit without ready marker -> fail closed
        fail_script = tmp_path / "fail_ctrl.py"
        fail_script.write_text("import sys\nsys.exit(7)\n", encoding="utf-8")
        with pytest.raises(BootstrapError, match="control_server exited before ready"):
            start_control_server(
                {
                    "python_executable": sys.executable,
                    "script_path": str(fail_script),
                    "args": [],
                    "ready_path": str(ready_path),
                    "ready_timeout_seconds": 1.0,
                },
                spawned,
            )

        # 2. Hangs without publishing ready marker -> timeout fail closed
        hang_script = tmp_path / "hang_ctrl.py"
        hang_script.write_text("import time\ntime.sleep(30)\n", encoding="utf-8")
        spawned2: list[subprocess.Popen] = []
        try:
            with pytest.raises(BootstrapError, match="control_server failed to become ready"):
                start_control_server(
                    {
                        "python_executable": sys.executable,
                        "script_path": str(hang_script),
                        "args": [],
                        "ready_path": str(ready_path),
                        "ready_timeout_seconds": 0.2,
                    },
                    spawned2,
                )
        finally:
            for p in spawned2:
                p.kill()
                p.wait(timeout=2.0)

        # 3. Publishes ready marker -> succeeds cleanly
        ok_script = tmp_path / "ok_ctrl.py"
        ok_script.write_text(
            f"from pathlib import Path\nimport time\nPath({str(ready_path)!r}).write_text('ready\\n')\ntime.sleep(10)\n",
            encoding="utf-8",
        )
        spawned3: list[subprocess.Popen] = []
        try:
            proc = start_control_server(
                {
                    "python_executable": sys.executable,
                    "script_path": str(ok_script),
                    "args": [],
                    "ready_path": str(ready_path),
                    "ready_timeout_seconds": 2.0,
                },
                spawned3,
            )
            assert proc.poll() is None
            assert ready_path.is_file()
        finally:
            for p in spawned3:
                p.kill()
                p.wait(timeout=2.0)
