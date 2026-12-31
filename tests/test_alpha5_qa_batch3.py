"""Regression tests for Alpha 5 QA + Code-Review Batch 3 (#308, #311, #314/#338, #316/#343)."""

from __future__ import annotations

import fcntl
import json
import os
import socket
import stat
import struct
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from bui.core.model import BoundDirectory, SandboxConfig


# ---------------------------------------------------------------------------
# #308: Relocate Filter & Audit wrapper scripts out of /tmp into private runtime helpers
# ---------------------------------------------------------------------------


class TestBatch3PrivateHelperRelocation308:
    """Verify Filter and Audit wrappers live under $XDG_RUNTIME_DIR/bui/helpers (or state fallback), never /tmp."""

    def test_create_private_helper_dir_uses_runtime_dir_and_falls_back_to_state_never_tmp(
        self, tmp_path, monkeypatch
    ):
        from bui.core.net.secrets_handoff import create_private_helper_dir

        rt = tmp_path / "rt"
        rt.mkdir(mode=0o700)
        state = tmp_path / "state"
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))
        monkeypatch.setenv("XDG_STATE_HOME", str(state))

        d1 = create_private_helper_dir("bui-net-")
        assert d1.is_relative_to(rt / "bui" / "helpers")
        assert stat.S_IMODE(os.lstat(d1).st_mode) == 0o700
        assert not d1.is_relative_to(Path("/tmp")) or str(tmp_path).startswith("/tmp")

        # Fallback to $XDG_STATE_HOME/bui/runtime/helpers when XDG_RUNTIME_DIR is unavailable
        monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
        with patch("bui.core.detection.get_runtime_dir", side_effect=OSError("no runtime dir")):
            d2 = create_private_helper_dir("bui-audit-")
        assert d2.is_relative_to(state / "bui" / "runtime" / "helpers")
        assert stat.S_IMODE(os.lstat(d2).st_mode) == 0o700

    def test_filter_and_audit_place_wrappers_in_private_helpers_and_clean_on_failure_and_retain_pcap(
        self, tmp_path, monkeypatch
    ):
        from bui.core.net import pasta_exec

        rt = tmp_path / "rt"
        rt.mkdir(mode=0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))
        helpers_root = rt / "bui" / "helpers"

        # 1. Filter mode writes launch.json (zero .sh scripts) under helpers/ and cleans up on failed launch
        cfg_f = SandboxConfig(command=["/bin/true"])
        cfg_f.network.network_mode = "filter"
        cfg_f.network.bind_resolv_conf = False
        seen_filter_plan: list[Path] = []

        def _fail_filter_run(cmd, **_kwargs):
            for tok in cmd:
                if tok.endswith("launch.json"):
                    p = Path(tok)
                    seen_filter_plan.append(p)
                    assert p.is_relative_to(helpers_root)
                    assert p.exists()
                    assert list(p.parent.glob("*.sh")) == []
            raise OSError("simulated pasta spawn failure")

        with (
            patch.object(pasta_exec, "validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch.object(pasta_exec, "generate_pasta_args", return_value=["pasta"]),
            patch.object(pasta_exec, "_run_without_pty", side_effect=_fail_filter_run),
        ):
            with pytest.raises(OSError, match="simulated pasta spawn failure"):
                pasta_exec.execute_with_pasta(
                    cfg_f, None, lambda *_: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"], use_pty=False, quiet=True
                )
        assert len(seen_filter_plan) == 1
        assert not seen_filter_plan[0].parent.exists()

        # 2. Audit mode writes launch.json (zero .sh scripts) under helpers/, removes helpers, and retains audit.pcap
        cfg_a = SandboxConfig(command=["/bin/true"])
        cfg_a.network.network_mode = "audit"
        cfg_a.network.bind_resolv_conf = False
        seen_audit_dir: list[Path] = []

        def _fake_audit_run(cmd, **_kwargs):
            for tok in cmd:
                if tok.endswith("launch.json"):
                    p = Path(tok)
                    seen_audit_dir.append(p.parent)
                    assert p.is_relative_to(helpers_root)
                    assert p.exists()
                    assert list(p.parent.glob("*.sh")) == []
                    # Simulate pasta creating default audit.pcap in helper dir
                    (p.parent / "audit.pcap").write_bytes(b"")
            return subprocess.CompletedProcess(cmd, 0)

        with (
            patch.object(pasta_exec, "validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch.object(pasta_exec, "generate_pasta_args", return_value=["pasta"]),
            patch.object(pasta_exec.subprocess, "run", side_effect=_fake_audit_run),
            patch("bui.core.net.audit.parse_pcap", return_value=SimpleNamespace()),
            patch("bui.core.net.audit.print_audit_summary", return_value=None),
        ):
            rc = pasta_exec.execute_with_audit(
                cfg_a, None, lambda *_: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"], quiet=True
            )
        assert rc == 0
        assert len(seen_audit_dir) == 1
        audit_dir = seen_audit_dir[0]
        assert not (audit_dir / "launch.json").exists()
        assert list(audit_dir.glob("*.sh")) == []
        assert (audit_dir / "audit.pcap").exists()


# ---------------------------------------------------------------------------
# #314 + #338: Unified cleanup planners, ephemeral lock, secrets recovery, FD/CLI
# ---------------------------------------------------------------------------


class TestBatch3CleanupCoordinationAndLifecycle314_338:
    """Verify #314 planner parity + ephemeral lock and #338 recovery/allowlist/FD/CLI fixes."""

    def test_shared_fixture_plan_temp_cleanup_and_plan_uninstall_agree_completely(self, tmp_path):
        from bui.core.install_lifecycle import HostPaths, plan_uninstall
        from bui.core.runtime.cleanup import plan_temp_cleanup

        home = tmp_path / "home"
        rt = tmp_path / "rt"
        tmp = tmp_path / "tmp"
        for d in (home, rt, tmp):
            d.mkdir(mode=0o700)

        paths = HostPaths.resolve(home_dir=home, runtime_dir=rt, tmp_dir=tmp)
        rdir = rt / "bui" / "running"
        rdir.mkdir(parents=True, mode=0o700)

        # 1. Fresh starting bui-vfiles-* (age < 15s) -> must NOT be selected by ANY planner
        fresh_vfiles = tmp / "bui-vfiles-starting1"
        fresh_vfiles.mkdir(mode=0o700)
        (fresh_vfiles / "seccomp.bpf").write_bytes(b"bpf")

        # 2. Stale bui-net-* with live DNS reload artifacts (#338) -> MUST be selected by ALL planners
        stale_dns_net = tmp / "bui-net-reloaded1"
        stale_dns_net.mkdir(mode=0o700)
        (stale_dns_net / "wrapper.sh").write_text("#!/bin/sh\n")
        (stale_dns_net / "dns_rules.json.ack").write_text("2\n")
        (stale_dns_net / ".dns-rules-abc123").write_text("{}")
        (stale_dns_net / "dns_rules.json.ack.tmp.42").write_text("2\n")
        (stale_dns_net / "dns_config.json.ready.tmp.42").write_text("ready\n")
        os.utime(stale_dns_net, (1_000_000, 1_000_000))

        # 3. Unrelated bui-net-notes -> must NOT be selected by ANY planner
        unrelated = tmp / "bui-net-notes"
        unrelated.mkdir(mode=0o700)
        (unrelated / "notes.txt").write_text("mine")
        os.utime(unrelated, (1_000_000, 1_000_000))

        # 4. Retained audit capture -> preserved by ALL planners
        retained_audit = tmp / "bui-audit-keep1"
        retained_audit.mkdir(mode=0o700)
        (retained_audit / "audit.pcap").write_bytes(b"pcap")
        os.utime(retained_audit, (1_000_000, 1_000_000))

        # 5. Retained audit capture inside private runtime/helpers -> also preserved & stops blind runtime_dir rmtree
        rt_helpers = rt / "bui" / "helpers"
        rt_helpers.mkdir(parents=True, mode=0o700)
        retained_rt_audit = rt_helpers / "bui-audit-keep2"
        retained_rt_audit.mkdir(mode=0o700)
        (retained_rt_audit / "audit.pcap").write_bytes(b"pcap2")
        os.utime(retained_rt_audit, (1_000_000, 1_000_000))

        # 6. Symlink -> never selected
        sym = tmp / "bui-vfiles-sym1"
        sym.symlink_to(unrelated)

        clean_plan = plan_temp_cleanup(tmp_dir=tmp, running_dir=rdir, extra_helper_dirs=[rt_helpers])
        uninst_full = plan_uninstall(paths=paths, keep_data=False, running_dir=rdir)
        uninst_keep = plan_uninstall(paths=paths, keep_data=True, running_dir=rdir)

        for label, to_rm, audits in (
            ("plan_temp_cleanup", set(clean_plan.to_remove), set(clean_plan.audit_retained)),
            ("plan_uninstall(full)", set(uninst_full.tmp_dirs), set(uninst_full.preserved_audit_dirs)),
            ("plan_uninstall(keep_data)", set(uninst_keep.tmp_dirs), set(uninst_keep.preserved_audit_dirs)),
        ):
            assert stale_dns_net in to_rm, f"{label} missed DNS-reloaded stale dir"
            assert fresh_vfiles not in to_rm, f"{label} wrongly selected fresh starting vfiles dir"
            assert unrelated not in to_rm, f"{label} wrongly selected unrelated dir"
            assert sym not in to_rm, f"{label} wrongly selected symlink"
            assert retained_audit in audits, f"{label} missed retained /tmp audit capture"
            assert retained_rt_audit in audits, f"{label} missed retained runtime/helpers audit capture"

        # Because runtime/bui/helpers holds a retained audit capture, uninstall must NOT blindly delete runtime_dir
        assert uninst_full.runtime_dir is None
        assert uninst_keep.runtime_dir is None

    def test_execute_ephemeral_config_holds_inventory_lock_before_vfiles_setup(self, tmp_path):
        from bui.core.compartments.storage import resolve_base_dir
        from bui.core.launch import execute_ephemeral_config

        cfg = SandboxConfig(command=["/bin/true"])
        lock_path = resolve_base_dir(None) / ".locks" / ".inventory.lock"
        lock_was_held_during_vfiles = {"held": False}

        class _FakeVFiles:
            def get_file_map(self):
                return {}

            def cleanup(self):
                pass

        def _check_lock_during_vfiles(_cfg):
            assert lock_path.exists()
            with open(lock_path, "a+") as probe:
                try:
                    fcntl.flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fcntl.flock(probe.fileno(), fcntl.LOCK_UN)
                except BlockingIOError:
                    lock_was_held_during_vfiles["held"] = True
            return _FakeVFiles()

        rc = execute_ephemeral_config(
            cfg,
            execute_fn=lambda *_a, **_k: 0,
            validate_net_fn=lambda _c: True,
            setup_vfiles_fn=_check_lock_during_vfiles,
        )
        assert rc == 0
        assert lock_was_held_during_vfiles["held"] is True

        # Lock is released after execute_ephemeral_config returns
        with open(lock_path, "a+") as probe:
            fcntl.flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(probe.fileno(), fcntl.LOCK_UN)

    def test_secrets_migration_retry_clears_unresolved_keys_and_unwedges_destroy(self, tmp_path):
        from bui.core.compartments import (
            CompartmentError,
            SecretsRecoveryState,
            create_compartment,
            load_compartment,
            update_compartment,
        )
        from bui.core.compartments.secrets import migrate_compartment_secrets

        comp_root = tmp_path / "comps"
        comp = create_compartment("migbox", policy="untrusted", base_dir=comp_root)
        # Seed keyring-backed compartment with an unresolved key + normal key
        store = {(comp.media_id, "GOOD"): "v1", (comp.media_id, "GHOST"): "v2"}

        def _seed(c):
            c.secrets_backend = "keyring"
            c.secret_keys = ["GOOD"]
            c.pending_keyring_unresolved_keys = ["GHOST"]

        update_compartment("migbox", _seed, base_dir=comp_root)

        ready_status = SimpleNamespace(ready=True, reason="ok")
        fail_purge = {"armed": True}

        def _fake_purge(media_id, keys):
            if fail_purge["armed"]:
                fail_purge["armed"] = False
                raise CompartmentError("keyring locked mid-purge")
            for k in keys:
                store.pop((media_id, k), None)

        with (
            patch("bui.core.compartments.secrets.journal.detect_keyring_status", return_value=ready_status),
            patch("bui.core.compartments.secrets.journal._load_keyring_secrets", return_value={"GOOD": "v1"}),
            patch("bui.core.compartments.secrets.journal.purge_compartment_keyring_secrets", side_effect=_fake_purge),
        ):
            with pytest.raises(CompartmentError, match="locked mid-purge"):
                migrate_compartment_secrets("migbox", "plaintext", base_dir=comp_root)

            # Retry same-backend migration to plaintext must purge BOTH GOOD and GHOST and clear unresolved_keys
            keys = migrate_compartment_secrets("migbox", "plaintext", base_dir=comp_root)
            assert keys == ["GOOD"]

        final_comp = load_compartment("migbox", base_dir=comp_root)
        assert final_comp.secrets_backend == "plaintext"
        assert final_comp.pending_keyring_purge is False
        assert final_comp.pending_keyring_purge_keys == []
        assert final_comp.pending_keyring_unresolved_keys == []
        assert SecretsRecoveryState.needs_destroy_purge(final_comp) is False
        assert store == {}

    def test_run_detached_fails_closed_when_holder_fails_in_log_only_mode(self, tmp_path):
        from bui.core import process_runner

        fake_proc = MagicMock()
        fake_proc.pid = 424242
        fake_proc.poll.return_value = None
        fake_proc.wait.return_value = 0

        with (
            patch.object(process_runner.subprocess, "Popen", return_value=fake_proc),
            patch("bui.core.runtime.detach_launcher.spawn_detach_holder", return_value=None),
        ):
            rc = process_runner._run_detached(
                ["/bin/true"],
                None,
                log_path=tmp_path / "launch.log",
            )
        assert rc == 1
        fake_proc.terminate.assert_called_once()

    def test_dbus_proxy_fd_cleanup_wayland_max_msg_and_bui_launch_short_cluster(self, tmp_path):
        from bui.cli.launch_cli import parse_launch_args
        from bui.core.desktop.dbus_proxy import DBusProxyError, DBusProxySession
        from bui.core.desktop.wayland_security import WaylandSecurityContextError, _wl_pack_msg

        # 1. Wayland wire header 16-bit max bound raises WaylandSecurityContextError (not struct.error)
        with pytest.raises(WaylandSecurityContextError, match="exceeds"):
            _wl_pack_msg(1, 0, b"a" * (65536 - 8))

        # 2. bui-launch -dc work ls --bind-rw /etc parses clustered short flag cleanly without smuggling
        args, cmd, comp = parse_launch_args(["-dc", "work", "ls", "--bind-rw", "/etc"])
        assert args.detach is True
        assert comp == "work"
        assert cmd == ["ls", "--bind-rw", "/etc"]

        # 3. DBusProxySession.start() closes both socketpair FDs on Popen exception and reports stderr on early exit (#379)
        import socket as _socket

        pair_fds: list[int] = []
        real_socketpair = _socket.socketpair

        def _track_socketpair(*args, **kwargs):
            s1, s2 = real_socketpair(*args, **kwargs)
            pair_fds.extend([s1.fileno(), s2.fileno()])
            return s1, s2

        with (
            patch("bui.core.desktop.dbus_proxy.get_upstream_dbus_address", return_value=("unix:path=/tmp/fake-bus", "/run/user/1000/bus")),
            patch("bui.core.desktop.dbus_proxy._verify_upstream_dbus_ready", return_value=None),
            patch("bui.core.desktop.dbus_proxy.shutil.which", return_value="/usr/bin/xdg-dbus-proxy"),
            patch("bui.core.desktop.dbus_proxy.socket.socketpair", side_effect=_track_socketpair),
            patch("bui.core.desktop.dbus_proxy.shutil.rmtree", return_value=None),
            patch("bui.core.desktop.dbus_proxy.subprocess.Popen", side_effect=OSError("boom")),
            pytest.raises(OSError, match="boom"),
        ):
            DBusProxySession.start()
        assert len(pair_fds) == 2
        for leaked_fd in pair_fds:
            with pytest.raises(OSError):
                os.fstat(leaked_fd)

        def _fake_failing_popen(_cmd, **kwargs):
            stderr_f = kwargs.get("stderr")
            if stderr_f is not None:
                stderr_f.write(b"proxy died")
                stderr_f.flush()
            fake_proc = MagicMock()
            fake_proc.poll.return_value = 1
            fake_proc.wait.return_value = 1
            return fake_proc

        with (
            patch("bui.core.desktop.dbus_proxy.get_upstream_dbus_address", return_value=("unix:path=/tmp/fake-bus", "/run/user/1000/bus")),
            patch("bui.core.desktop.dbus_proxy._verify_upstream_dbus_ready", return_value=None),
            patch("bui.core.desktop.dbus_proxy.shutil.which", return_value="/usr/bin/xdg-dbus-proxy"),
            patch("bui.core.desktop.dbus_proxy.subprocess.Popen", side_effect=_fake_failing_popen),
            pytest.raises(DBusProxyError, match="proxy died"),
        ):
            DBusProxySession.start()


# ---------------------------------------------------------------------------
# #316 + #343: Firewall -w 5, control auth token, secrets dest guard, Audit, Validation
# ---------------------------------------------------------------------------


class TestBatch3FirewallControlAuthAuditAndValidation316_343:
    """Verify #316 -w 5/A14 and #343 peer auth, secrets dest, audit IPv6/DNS, strict validation."""

    @pytest.mark.parametrize(
        "is_v6,ip_cidr,is_multicall,expected_prefix",
        [
            (False, "203.0.113.10/32", False, ["/sbin/iptables", "-w", "5", "-C"]),
            (True, "2001:db8::10/128", False, ["/sbin/ip6tables", "-w", "5", "-C"]),
            (False, "203.0.113.10/32", True, ["/sbin/xtables-nft-multi", "iptables", "-w", "5", "-C"]),
            (True, "2001:db8::10/128", True, ["/sbin/xtables-nft-multi", "ip6tables", "-w", "5", "-C"]),
        ],
    )
    def test_dns_proxy_rule_exists_passes_w5_for_v4_v6_and_multicall(
        self, is_v6, ip_cidr, is_multicall, expected_prefix
    ):
        from bui.core.net.dns_proxy_script import DnsProxy

        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            iptables_path="/sbin/xtables-nft-multi" if is_multicall else "/sbin/iptables",
            ip6tables_path="/sbin/xtables-nft-multi" if is_multicall else "/sbin/ip6tables",
            is_multicall=is_multicall,
        )
        seen_cmds: list[tuple[list[str], float | None]] = []

        def _fake_run(cmd, **kwargs):
            seen_cmds.append((list(cmd), kwargs.get("timeout")))
            return subprocess.CompletedProcess(cmd, 0)

        with patch("bui.core.net.dns_proxy_script.subprocess.run", side_effect=_fake_run):
            assert proxy._rule_exists(is_v6, ip_cidr, timeout=1.25) is True

        assert len(seen_cmds) == 1
        cmd, timeout = seen_cmds[0]
        assert cmd[: len(expected_prefix)] == expected_prefix
        assert timeout == 1.25

    def test_control_server_auth_token_and_fail_closed_proc_checks(self, tmp_path):
        from bui.core.net import control_server, port_forwarder
        from bui.core.net.control import NetControlClient, NetControlError

        # 1. Fail-closed when /proc/self/ns/user or /proc/self/mountinfo is unreadable
        fake_sock = MagicMock()
        fake_sock.getsockopt.return_value = struct.pack("3i", os.getpid(), os.getuid(), os.getgid())
        with patch.object(control_server.os, "readlink", side_effect=OSError("proc hidden")):
            assert control_server._verify_control_peer(fake_sock) is False
        with patch.object(control_server, "_read_root_mount_identity", return_value=None):
            assert control_server._verify_control_peer(fake_sock) is False
        with patch.object(port_forwarder.os, "readlink", side_effect=OSError("proc hidden")):
            assert port_forwarder._verify_control_peer(fake_sock) is False
        with patch.object(port_forwarder, "_read_root_mount_identity", return_value=None):
            assert port_forwarder._verify_control_peer(fake_sock) is False

        # 2. Live serve_control_socket with per-instance auth_token rejects wrong/missing token
        #    and accepts NetControlClient + port_forwarder._query_net_cut_active using token file
        sock_path = tmp_path / "inst99.net.sock"
        token_path = port_forwarder.get_net_control_token_path(sock_path)
        token_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        secret_tok = "a" * 64
        token_path.write_text(secret_tok + "\n", encoding="utf-8")
        os.chmod(token_path, 0o600)

        ctrl = control_server.LiveNetController(
            iptables_path="/sbin/iptables",
            dry_run=True,
            initial_state={"cut": False, "ip_mode": "off", "ip_cidrs": [], "dns_mode": "off"},
        )
        t = threading.Thread(
            target=control_server.serve_control_socket,
            args=(sock_path, ctrl),
            kwargs={"auth_token": secret_tok, "auth_token_file": token_path},
            daemon=True,
        )
        t.start()
        deadline = time.monotonic() + 3.0
        while not sock_path.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert sock_path.exists()

        try:
            # Raw unauthenticated socket (simulating sibling sandbox in another PID ns) is rejected
            raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            raw.settimeout(2.0)
            raw.connect(str(sock_path))
            raw.sendall(b'{"cmd": "status"}\n')
            reply = json.loads(raw.recv(4096).decode("utf-8").strip())
            raw.close()
            assert reply["ok"] is False
            assert "Unauthorized" in reply["error"]

            # Wrong token is rejected
            bad = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            bad.settimeout(2.0)
            bad.connect(str(sock_path))
            bad.sendall(b'{"cmd": "status", "auth_token": "wrong"}\n')
            bad_reply = json.loads(bad.recv(4096).decode("utf-8").strip())
            bad.close()
            assert bad_reply["ok"] is False

            # Legitimate NetControlClient + port_forwarder._query_net_cut_active succeed
            client = NetControlClient(sock_path)
            st = client.status()
            assert st["ok"] is True
            assert port_forwarder._query_net_cut_active(sock_path) is False
        finally:
            # Trigger clean stop by removing token check isn't needed; stop via daemon thread exit
            pass

    def test_control_server_main_requires_nonempty_auth_token_before_opening_socket_343(
        self, tmp_path, capsys
    ):
        """#343: control_server.main() must fail closed before calling serve_control_socket."""
        from bui.core.net import control_server

        csock = tmp_path / "ctl.net.sock"
        missing_init = tmp_path / "does-not-exist.json"
        no_tok_init = tmp_path / "no-tok.json"
        no_tok_init.write_text(json.dumps({"dns_aliases": []}), encoding="utf-8")
        empty_tok_init = tmp_path / "empty-tok.json"
        empty_tok_init.write_text(json.dumps({"auth_token": "   "}), encoding="utf-8")

        bad_argvs = [
            ["--socket", str(csock)],
            ["--socket", str(csock), "--init-state", str(missing_init)],
            ["--socket", str(csock), "--init-state", str(no_tok_init)],
            ["--socket", str(csock), "--init-state", str(empty_tok_init)],
        ]
        for argv in bad_argvs:
            with (
                patch.object(control_server, "serve_control_socket") as mock_serve,
                pytest.raises(SystemExit) as exc,
            ):
                control_server.main(argv)
            assert exc.value.code == 2
            mock_serve.assert_not_called()
            assert not csock.exists()

        # Documented test-only opt-in allows tokenless mode explicitly
        with patch.object(control_server, "serve_control_socket") as mock_serve_test:
            control_server.main([
                "--socket", str(csock),
                "--allow-unauthenticated-for-tests",
                "--dry-run",
            ])
            mock_serve_test.assert_called_once()
            assert mock_serve_test.call_args.kwargs["auth_token"] is None

        # Valid non-empty token file succeeds and passes exact auth_token (#367)
        good_tok = tmp_path / "good.net.token"
        good_tok.write_text("tok-valid-64\n", encoding="utf-8")
        os.chmod(good_tok, 0o600)
        good_init = tmp_path / "good.json"
        good_init.write_text(json.dumps({"auth_token_file": str(good_tok)}), encoding="utf-8")
        with patch.object(control_server, "serve_control_socket") as mock_serve_ok:
            control_server.main([
                "--socket", str(csock),
                "--init-state", str(good_init),
                "--dry-run",
            ])
            mock_serve_ok.assert_called_once()
            assert mock_serve_ok.call_args.kwargs["auth_token"] == "tok-valid-64"

    @pytest.mark.parametrize("location", ["runtime", "state_fallback", "legacy_tmp"])
    @pytest.mark.parametrize("keep_data", [False, True])
    def test_run_uninstall_preserves_audit_capture_across_all_three_locations_314(
        self, tmp_path, location, keep_data
    ):
        """#314: execution-level run_uninstall must preserve audit.pcap in runtime, state fallback, and legacy /tmp."""
        from bui.core.install_lifecycle import HostPaths, plan_uninstall, run_uninstall

        fake_home = tmp_path / "home"
        fake_home.mkdir()
        tmp_root = tmp_path / "tmp"
        tmp_root.mkdir(mode=0o700)
        paths = HostPaths.resolve(
            home_dir=fake_home,
            config_home=tmp_path / "config",
            state_home=tmp_path / "state",
            data_home=tmp_path / "data",
            cache_home=tmp_path / "cache",
            runtime_dir=tmp_path / "runtime",
            tmp_dir=tmp_root,
        )
        assert paths.runtime_bui_dir is not None
        for d in (
            paths.config_dir,
            paths.state_dir,
            paths.compartments_dir,
            paths.cache_dir,
            paths.runtime_bui_dir,
        ):
            d.mkdir(parents=True, exist_ok=True, mode=0o700)
        (paths.state_dir / ".setup-done").write_text("ok\n", encoding="utf-8")

        if location == "runtime":
            cap_dir = paths.runtime_bui_dir / "helpers" / "bui-audit-rt"
        elif location == "state_fallback":
            cap_dir = paths.state_dir / "runtime" / "helpers" / "bui-audit-st"
        else:
            cap_dir = tmp_root / "bui-audit-legacy"
        cap_dir.mkdir(parents=True, mode=0o700)
        pcap = cap_dir / "audit.pcap"
        pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)

        # Also add a removable sibling in the same helpers dir to ensure cleanup still cleans non-captures
        sibling_stale = cap_dir.parent / "bui-net-stale"
        sibling_stale.mkdir(mode=0o700)
        (sibling_stale / "resolv.conf").write_text("nameserver 1.1.1.1\n", encoding="utf-8")
        os.utime(sibling_stale, (1_000_000, 1_000_000))

        plan = plan_uninstall(
            paths=paths,
            keep_data=keep_data,
            running_dir=paths.runtime_bui_dir / "running",
        )
        assert cap_dir in plan.preserved_audit_dirs

        rc = run_uninstall(
            paths=paths,
            keep_data=keep_data,
            assume_yes=True,
            uninstall_package=False,
            running_dir=paths.runtime_bui_dir / "running",
            output_fn=lambda _msg: None,
        )
        assert rc == 0
        assert pcap.is_file(), f"audit.pcap deleted under location={location}, keep_data={keep_data}"
        assert not (paths.state_dir / ".setup-done").exists()
        if location == "state_fallback" and not keep_data:
            assert not sibling_stale.exists()

    def test_secrets_dest_blocked_and_trailing_secrets_rewrite_only(self, tmp_path):
        from bui.core.compartments.secrets import SANDBOX_SECRETS_MEMFD_SENTINEL, SANDBOX_SECRETS_PATH
        from bui.core.net.filtering import prepare_pasta_bwrap_fds
        from bui.core.process_runner import prepare_secrets_fd
        from bui.core.profiles import ProfileValidationError, check_protected_bind_path, validate_config

        assert check_protected_bind_path(tmp_path / "f", Path(SANDBOX_SECRETS_PATH)) is not None

        cfg_ro = SandboxConfig(command=["/bin/true"])
        cfg_ro.bound_dirs = [BoundDirectory(path=tmp_path, dest=Path(SANDBOX_SECRETS_PATH), readonly=True)]
        with pytest.raises(ProfileValidationError, match="secrets delivery"):
            validate_config(cfg_ro)

        cfg_tmpfs_root = SandboxConfig(command=["/bin/true"])
        cfg_tmpfs_root.bound_dirs = [BoundDirectory(path=Path("/"), empty_tmpfs=True)]
        with pytest.raises(ProfileValidationError, match="empty tmpfs"):
            validate_config(cfg_tmpfs_root)

        cfg_tmpfs_sec = SandboxConfig(command=["/bin/true"])
        cfg_tmpfs_sec.bound_dirs = [
            BoundDirectory(path=tmp_path, dest=Path(SANDBOX_SECRETS_PATH), empty_tmpfs=True)
        ]
        with pytest.raises(ProfileValidationError, match="empty tmpfs"):
            validate_config(cfg_tmpfs_sec)

        # Even if an earlier bind to SANDBOX_SECRETS_PATH somehow appeared, trailing rewrite picks the real sentinel
        decoy = tmp_path / "decoy.env"
        decoy.write_text("DECOY=1\n")
        cmd = [
            "bwrap",
            "--ro-bind", str(decoy), SANDBOX_SECRETS_PATH,
            "--ro-bind", SANDBOX_SECRETS_MEMFD_SENTINEL, SANDBOX_SECRETS_PATH,
            "--", "/bin/true",
        ]
        wrapped = prepare_pasta_bwrap_fds(
            cmd, None, secrets_handoff_socket=tmp_path / "s.sock"
        )
        assert wrapped.use_memfd_handoff is True
        assert SANDBOX_SECRETS_MEMFD_SENTINEL not in wrapped.bwrap_cmd

        new_cmd, fd = prepare_secrets_fd(cmd, secrets_payload="REAL=1\n")
        assert fd is not None
        try:
            assert SANDBOX_SECRETS_MEMFD_SENTINEL not in new_cmd
        finally:
            os.close(fd)

    def test_audit_ipv6_ndp_does_not_poison_guest_mac_and_reverse_dns_uses_daemon_thread(self, tmp_path):
        import dpkt
        from bui.core.net.audit import _reverse_dns_lookup, parse_pcap

        guest_mac = b"\x02\x00\x00\x00\x00\x01"
        gw_mac = b"\x02\x00\x00\x00\x00\xfe"
        guest_ip6 = socket.inet_pton(socket.AF_INET6, "2001:db8:1::10")
        peer_ip6 = socket.inet_pton(socket.AF_INET6, "2606:4700:4700::1111")
        gw_ll = socket.inet_pton(socket.AF_INET6, "fe80::1")

        pcap = tmp_path / "ndp_then_tcp.pcap"
        with open(pcap, "wb") as fh:
            writer = dpkt.pcap.Writer(fh)
            # Frame 1: pasta gateway sends ICMPv6 from fe80::1 -> guest global unicast
            icmp6 = dpkt.icmp6.ICMP6(type=134, code=0, data=b"\x00" * 8)
            ip6_ndp = dpkt.ip6.IP6(src=gw_ll, dst=guest_ip6, nxt=dpkt.ip.IP_PROTO_ICMP6, data=icmp6)
            ip6_ndp.plen = len(bytes(icmp6))
            writer.writepkt(bytes(dpkt.ethernet.Ethernet(src=gw_mac, dst=guest_mac, type=dpkt.ethernet.ETH_TYPE_IP6, data=ip6_ndp)))

            # Frame 2: guest initiates outbound TCP SYN to external peer
            tcp_syn = dpkt.tcp.TCP(sport=50000, dport=443, flags=dpkt.tcp.TH_SYN)
            ip6_syn = dpkt.ip6.IP6(src=guest_ip6, dst=peer_ip6, nxt=dpkt.ip.IP_PROTO_TCP, data=tcp_syn)
            ip6_syn.plen = len(bytes(tcp_syn))
            writer.writepkt(bytes(dpkt.ethernet.Ethernet(src=guest_mac, dst=gw_mac, type=dpkt.ethernet.ETH_TYPE_IP6, data=ip6_syn)))

            # Frame 3: external peer replies SYN-ACK
            tcp_sa = dpkt.tcp.TCP(sport=443, dport=50000, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK)
            ip6_sa = dpkt.ip6.IP6(src=peer_ip6, dst=guest_ip6, nxt=dpkt.ip.IP_PROTO_TCP, data=tcp_sa)
            ip6_sa.plen = len(bytes(tcp_sa))
            writer.writepkt(bytes(dpkt.ethernet.Ethernet(src=gw_mac, dst=guest_mac, type=dpkt.ethernet.ETH_TYPE_IP6, data=ip6_sa)))

        res = parse_pcap(pcap)
        assert "2606:4700:4700::1111" in res.dest_ips
        assert "2001:db8:1::10" not in res.dest_ips

        # Reverse DNS lookup returns None cleanly on stall without creating ThreadPoolExecutor
        gate = threading.Event()

        def _stalled_lookup(_ip):
            gate.wait(5.0)
            raise socket.herror("timed out")

        with patch("bui.core.net.audit.socket.gethostbyaddr", side_effect=_stalled_lookup):
            t0 = time.monotonic()
            assert _reverse_dns_lookup("203.0.113.1", timeout=0.05) is None
            assert (time.monotonic() - t0) < 0.5
        gate.set()

    def test_strict_whitespace_and_control_char_rejection_on_network_lists(self):
        from bui.core.compartments.model import CompartmentValidationError, NetworkOverrides
        from bui.core.profiles import ProfileValidationError, validate_config

        for bad_dict in (
            {"extra_cidrs": [" 10.0.0.0/8"]},
            {"extra_cidrs": ["10.0.0.0/8\n"]},
            {"extra_hosts": ["example.com\n"]},
            {"deny_hosts": [" evil.com"]},
        ):
            with pytest.raises(CompartmentValidationError):
                NetworkOverrides.from_dict(bad_dict)

        for field, bad_val in (
            ("hostname_hosts", ["example.com\n"]),
            ("hostname_hosts", [" example.com"]),
            ("hostname_deny_hosts", ["evil.com\t"]),
        ):
            cfg = SandboxConfig(command=["/bin/true"])
            setattr(cfg.network, field, bad_val)
            with pytest.raises(ProfileValidationError):
                validate_config(cfg)

    def test_a14_filter_and_audit_expected_access_matrix(self):
        """A14: Verify Filter vs Audit rules across loopback, host ports, private/VPN CIDRs, public traffic, & forwarding."""
        from bui.core.net.iptables import generate_iptables_rules
        from bui.core.net.pasta_args import generate_pasta_args
        from bui.core.net.pasta_exec import _build_audit_baseline_filter
        from bui.core.profiles import resolve_policy

        ai_cfg = resolve_policy("ai-cli", command=["/bin/true"], initialize=False).config
        nf = ai_cfg.network_filter
        nf.ip_filter.cidrs.extend(["100.64.0.0/10", "fd7a:115c:a1e0::/48"])
        nf.port_forwarding.host_ports = [5432]
        nf.port_forwarding.expose_ports = ["127.0.0.1:18080:8080"]

        # Filter mode: IPv4 + IPv6 rules allow sandbox loopback, deny private/LAN/VPN ranges,
        # permit public traffic by default (hostname filter initially off), and forward host_ports + expose_ports.
        v4_list, v6_list = generate_iptables_rules(nf)
        v4_filter = "\n".join(v4_list)
        v6_filter = "\n".join(v6_list)
        assert "-o lo -j ACCEPT" in v4_filter
        assert "-d 10.0.0.0/8 -j DROP" in v4_filter
        assert "-d 100.64.0.0/10 -j DROP" in v4_filter
        assert "-d fd7a:115c:a1e0::/48 -j DROP" in v6_filter
        assert "OUTPUT -j DROP" not in v4_filter  # public Internet allowed under blacklist/off
        pasta_filter_args = generate_pasta_args(nf, auto_expose=True)
        assert "-T" in pasta_filter_args and "5432" in pasta_filter_args
        assert "-t" in pasta_filter_args and any("18080" in a for a in pasta_filter_args)

        # Audit mode: baseline drops host/LAN/loopback-host escapes while stripping ALL port forwards
        audit_fw = _build_audit_baseline_filter(dns_server=None, allow_loopback=False, quiet=True)
        assert audit_fw.port_forwarding.host_ports == []
        assert audit_fw.port_forwarding.expose_ports == []
        pasta_audit_args = generate_pasta_args(audit_fw, auto_expose=True)
        assert "-T" in pasta_audit_args and "none" in pasta_audit_args
        assert "-t" in pasta_audit_args and "none" in pasta_audit_args


# ---------------------------------------------------------------------------
# #311 (A13): Per-instance DNS outcomes, delayed refresh, & controlled resolver check
# ---------------------------------------------------------------------------


class TestBatch3PerInstanceDnsAndControlledResolver311:
    """Verify #311 / A13 per-instance DNS outcomes through Inspector and controlled DNS revocation."""

    def test_apply_dns_rule_two_instance_mixed_outcome_returns_ok_false_and_preserves_details(
        self, tmp_path
    ):
        from bui.core.compartments import create_compartment, load_compartment
        from bui.core.net import NetControlError
        from bui.core.runtime import InstanceSnapshot, RunningInstance
        from bui.manager.services import ManagerContext, apply_dns_rule

        comp_root = tmp_path / "comps"
        comp = create_compartment("dnsbox", policy="ai-cli", base_dir=comp_root)
        ctx = ManagerContext(base_dir=comp_root, running_dir=tmp_path / "running")

        s1 = InstanceSnapshot(
            instance=RunningInstance(
                instance_id="inst-ok",
                compartment="dnsbox",
                command=["bash"],
                root_pid=1001,
                net_control_socket="/tmp/inst-ok.net.sock",
            ),
            status="running",
            processes=[],
            process_tree=[],
            memory_bytes=0,
        )
        s2 = InstanceSnapshot(
            instance=RunningInstance(
                instance_id="inst-timeout",
                compartment="dnsbox",
                command=["bash"],
                root_pid=1002,
                net_control_socket="/tmp/inst-timeout.net.sock",
            ),
            status="running",
            processes=[],
            process_tree=[],
            memory_bytes=0,
        )

        c_ok = MagicMock()
        c_ok.allow_host.return_value = {"dns": {"mode": "whitelist", "hosts": ["api.example.com"], "deny_hosts": []}}
        c_fail = MagicMock()
        c_fail.allow_host.side_effect = NetControlError("controller timed out")

        res = apply_dns_rule(
            comp,
            [s1, s2],
            "api.example.com",
            "allow",
            persist=True,
            ctx=ctx,
            connect_fn=lambda inst: c_ok if inst.instance_id == "inst-ok" else c_fail,
        )

        assert res.ok is False
        assert res.persisted is False
        assert res.live_changed is True
        assert load_compartment("dnsbox", base_dir=comp_root).network.extra_hosts == []
        by_id = {o.instance_id: o for o in res.instance_outcomes}
        assert by_id["inst-ok"].status == "confirmed"
        assert by_id["inst-timeout"].status == "failed"
        assert "controller timed out" in by_id["inst-timeout"].detail
        assert "inst-ok" in res.status_message
        assert "inst-timeout" in res.status_message
        assert "controller timed out" in res.status_message

    @pytest.mark.asyncio
    async def test_inspector_preserves_mixed_dns_outcome_across_delayed_live_refresh(self, tmp_path):
        from textual.widgets import Static
        from bui.core.compartments import create_compartment
        from bui.core.net import NetControlError
        from bui.core.runtime import InstanceSnapshot, RunningInstance
        from bui.manager.app import CompartmentManagerApp
        from bui.manager.inspector import CompartmentInspectorScreen
        from bui.core.desktop.pipewire_media import MediaPolicyStatus
        from bui.manager.media_ui import MediaSnapshot
        from bui.manager.tabs.network import NetworkTab
        from bui.manager.tabs.network_models import NetworkPollData

        comp_root = tmp_path / "comps"
        rdir = tmp_path / "running"
        rdir.mkdir(mode=0o700)
        create_compartment("dnsui", policy="ai-cli", base_dir=comp_root)

        s1 = InstanceSnapshot(
            instance=RunningInstance(
                instance_id="i-good",
                compartment="dnsui",
                command=["bash"],
                root_pid=os.getpid(),
                net_control_socket="/tmp/i-good.net.sock",
            ),
            status="running",
            processes=[],
            process_tree=[],
            memory_bytes=0,
        )
        s2 = InstanceSnapshot(
            instance=RunningInstance(
                instance_id="i-bad",
                compartment="dnsui",
                command=["bash"],
                root_pid=os.getpid(),
                net_control_socket="/tmp/i-bad.net.sock",
            ),
            status="running",
            processes=[],
            process_tree=[],
            memory_bytes=0,
        )

        c_ok = MagicMock()
        c_ok.allow_host.return_value = {"dns": {"mode": "whitelist", "hosts": ["ok.example"], "deny_hosts": []}}
        c_fail = MagicMock()
        c_fail.allow_host.side_effect = NetControlError("socket timeout")

        empty_media = MediaSnapshot(
            MediaPolicyStatus(
                pipewire_available=False,
                pw_container_available=False,
                pw_metadata_available=False,
                wireplumber_version=None,
                wireplumber_hooks_available=False,
                policy_files_installed=False,
                policy_active=False,
                policy_version=None,
            ),
            None,
        )
        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=rdir,
            profiles_dir=tmp_path / "policies",
        )
        with (
            patch("bui.manager.inspector.poll_network_data", return_value=NetworkPollData()),
            patch("bui.manager.inspector.read_media_snapshot", return_value=empty_media),
            patch("bui.manager.tabs.network.connect_instance_net_control", side_effect=lambda inst: c_ok if inst.instance_id == "i-good" else c_fail),
        ):
            async with app.run_test(size=(120, 40)) as pilot:
                screen = CompartmentInspectorScreen("dnsui")
                app.push_screen(screen)
                await pilot.pause()

                net_tab = screen.query_one(NetworkTab)
                net_tab.render_state(screen._compartment, [s1, s2], prefetched=NetworkPollData())
                dns_panel = net_tab.query_one("#dns-log-panel")
                dns_panel.selected_hostname = lambda: "ok.example"  # type: ignore[method-assign]

                net_tab.apply_dns_action("allow")
                await pilot.pause()

                status_before = str(screen.query_one("#inspector-status", Static).render())
                summary_before = str(net_tab.query_one("#net-summary", Static).render())
                assert "i-good" in status_before and "i-bad" in status_before and "socket timeout" in status_before
                assert "i-bad" in summary_before and "socket timeout" in summary_before

                # Delayed background poll arrives with stale data: MUST NOT erase partial-failure diagnostics
                screen._apply_live_poll(
                    [s1, s2],
                    NetworkPollData(net_statuses=[(s1, {"dns": {"mode": "whitelist", "hosts": ["ok.example"]}})]),
                    empty_media,
                )
                await pilot.pause()

                status_after = str(screen.query_one("#inspector-status", Static).render())
                summary_after = str(net_tab.query_one("#net-summary", Static).render())
                assert "i-bad" in status_after and "socket timeout" in status_after
                assert "i-bad" in summary_after and "socket timeout" in summary_after

    def test_controlled_resolver_keeps_prior_policy_on_rejected_update_and_changes_on_confirmed_revocation(
        self, tmp_path
    ):
        from bui.core.net.control_server import LiveNetController
        from bui.core.net.dns_proxy_script import DnsProxy

        def _build_a_query(qname: str, txid: int = 0x1234) -> bytes:
            header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
            q = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.split(".")) + b"\x00"
            return header + q + struct.pack("!HH", 1, 1)

        def _build_a_response(query: bytes, ip: str) -> bytes:
            txid = query[:2]
            question = query[12:]
            header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
            answer = struct.pack("!HHHLH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(ip)
            return header + question + answer

        rules_file = tmp_path / "dns_rules.json"
        rules_file.write_text(json.dumps({"mode": "whitelist", "hosts": ["allowed.example"], "deny_hosts": []}))

        # Controlled upstream resolver answering allowed.example -> 203.0.113.55
        up_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up_sock.bind(("127.0.0.1", 0))
        up_port = up_sock.getsockname()[1]
        stop_up = threading.Event()

        def _upstream_loop():
            up_sock.settimeout(0.1)
            while not stop_up.is_set():
                try:
                    data, addr = up_sock.recvfrom(4096)
                except TimeoutError:
                    continue
                except OSError:
                    break
                up_sock.sendto(_build_a_response(data, "203.0.113.55"), addr)

        up_thread = threading.Thread(target=_upstream_loop, daemon=True)
        up_thread.start()

        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            upstream_port=up_port,
            mode="whitelist",
            hosts=["allowed.example"],
            deny_hosts=[],
            rules_file=str(rules_file),
            iptables_path="",
            ip6tables_path="",
            blocked_cidrs=[],
            bind_host="127.0.0.1",
            bind_port=0,
        )
        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            dns_rules_file=rules_file,
            dry_run=True,
            initial_state={
                "cut": False,
                "ip_mode": "off",
                "ip_cidrs": [],
                "dns_mode": "whitelist",
                "dns_hosts": ["allowed.example"],
                "dns_deny_hosts": [],
            },
        )

        class _FakeClientSock:
            def __init__(self):
                self.replies: list[bytes] = []

            def sendto(self, data, _addr):
                self.replies.append(data)

        try:
            # 1. Explicit valid rule active -> allowed.example resolves (rcode 0, ancount 1)
            s1 = _FakeClientSock()
            proxy.handle_packet(s1, _build_a_query("allowed.example", 0x1111), ("127.0.0.1", 50001))
            assert len(s1.replies) == 1
            assert (struct.unpack("!H", s1.replies[0][2:4])[0] & 0x0F) == 0
            assert struct.unpack("!H", s1.replies[0][6:8])[0] == 1

            # 2. Rejected update (malformed leading-dot host) fails and leaves prior policy active
            rej = ctrl.handle_request({"cmd": "dns.block", "host": ".allowed.example"})
            assert rej["ok"] is False
            proxy.reload_rules()
            s2 = _FakeClientSock()
            proxy.handle_packet(s2, _build_a_query("allowed.example", 0x2222), ("127.0.0.1", 50002))
            assert (struct.unpack("!H", s2.replies[0][2:4])[0] & 0x0F) == 0
            assert struct.unpack("!H", s2.replies[0][6:8])[0] == 1

            # 3. Confirmed revocation removes allowed.example -> observed answer flips to REFUSED/NXDOMAIN (ancount 0)
            rev = ctrl.handle_request({"cmd": "dns.block", "host": "allowed.example"})
            assert rev["ok"] is True
            proxy.reload_rules()
            s3 = _FakeClientSock()
            proxy.handle_packet(s3, _build_a_query("allowed.example", 0x3333), ("127.0.0.1", 50003))
            assert (struct.unpack("!H", s3.replies[0][2:4])[0] & 0x0F) != 0
            assert struct.unpack("!H", s3.replies[0][6:8])[0] == 0
        finally:
            stop_up.set()
            up_sock.close()
            up_thread.join(timeout=1.0)
