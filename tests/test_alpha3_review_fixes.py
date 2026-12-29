"""Regression and live tests closing all 16 Alpha3 working-tree review findings.

Covers:
- #251: Deep branching tree copy/clone/reset/destroy under reduced RLIMIT_NOFILE=128
- #247: Symlinked-ancestor parent-repo & worktree/submodule git protection (unit + live bwrap)
- #248: Post-overlay user binds & remapped dests rejected on mediated runtime dirs
- #243: Non-canonical persistent overlay paths rejected (/alpha//beta, /alpha/, //alpha) while / allowed
- #236: Keyring outage blocks destroy; interrupted keyring->plaintext migration completes purge on retry
- #232: Zero FD leak in secrets_handoff on repeated spawn failures & readiness exception cleanup
- #259: Post-open membership recheck in pause/kill fallbacks & verified PipeWire handoff only
- #231: Concurrent status during unexpose sees incomplete=True; PortForwardClient surfaces failed rebind
- #258: Negative DNS responses (non-zero RCODE) still validate CNAMEs & answer limits
- #254: Pre-existing permissive custom audit PCAP hardened to 0600 before recording (fg + detached) & fail-closed
- #256: Strict local X11 DISPLAY parsing never binds wholesale /tmp/.X11-unix
- #238: Trust directory per-entry filtering excludes .key & private/ in unit + live bwrap
- #234: Dashboard unknown (?) state on installed policy with missing/mismatched metadata & recovery
- #235: Narrow 40x22 picker rendered screen keeps visible rows & unclipped full identity/policy
- #257: Live pasta control_server + dns_proxy_script block-host whitelist test
- #249: Parameterized stubbed DesktopEntryInfo.icon LF/CR/NUL rejection test
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from bui.core.command_execution import _DesktopSessions
from bui.core.compartments import (
    Compartment,
    CompartmentError,
    clone_compartment,
    create_compartment,
    destroy_compartment,
    load_compartment,
    migrate_compartment_secrets,
    reset_compartment,
    set_compartment_secret,
)
from bui.core.compartments.secrets import KeyringStatus
from bui.core.desktop.entries import DesktopEntryError, DesktopEntryInfo, add_desktop_entry
from bui.core.detection import detect_display_server, inspect_ssl_cert_paths
from bui.core.git_protect import apply_git_protection
from bui.core.model import BoundDirectory, OverlayConfig, SandboxConfig
from bui.core.model.network_filter import AuditConfig, NetworkFilter, NetworkMode
from bui.core.model.serializers import desktop_to_args
from bui.core.net import pasta_exec, secrets_handoff
from bui.core.net.control import NetControlClient
from bui.core.net.dns_forward import read_dns_forwarding
from bui.core.net.dns_proxy_script import DnsProxy, _parse_response_answers
from bui.core.net.filtering import create_wrapper_script, validate_filtering_requirements
from bui.core.net.pasta_args import generate_pasta_args
from bui.core.net.port_forwarder import HostPortForwarderServer, PortForwardClient
from bui.core.profiles import ProfileValidationError, validate_config
from bui.core.runtime.detach_holder import spawn_detach_holder
from bui.core.runtime.lifecycle import kill_instance, pause_instance
from bui.core.runtime.registry import RunningInstance


def _encode_qname(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode("ascii")
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def _make_query(name: str, txid: int = 0x3333) -> bytes:
    return struct.pack("!6H", txid, 0x0100, 1, 0, 0, 0) + _encode_qname(name) + struct.pack("!HH", 1, 1)


def _make_cname_rr(owner: str, target: str) -> bytes:
    rdata = _encode_qname(target)
    return _encode_qname(owner) + struct.pack("!HHIH", 5, 1, 60, len(rdata)) + rdata


# =============================================================================
# #251: Deep branching tree copy/clone/reset/destroy under reduced RLIMIT_NOFILE
# =============================================================================


class TestDeepTreeReducedNofile:
    """#251: Reopening parents while unwinding deep branching trees stays strictly under RLIMIT_NOFILE."""

    def test_branching_deep_tree_clone_reset_destroy_under_nofile_128(self, tmp_path):
        script = f"""
import os, resource
from pathlib import Path
from bui.core.compartments import clone_compartment, create_compartment, destroy_compartment, reset_compartment

base = Path({str(tmp_path / 'comps')!r})
create_compartment("deep-src", policy="untrusted", base_dir=base)
home = base / "deep-src" / "home"

# Build a 300-level deep tree (>3x RLIMIT_NOFILE=96 and >12x FD cache cap)
# with trailing sibling files sorting AFTER 'd' at multiple depths (forcing
# parent revisit and checkpoint reopen during unwind).
cur_fd = os.open(str(home), os.O_RDONLY | os.O_DIRECTORY)
try:
    depth = 300
    for i in range(depth):
        os.mkdir("d", 0o700, dir_fd=cur_fd)
        if i in (depth - 2, depth // 2, 10):
            # 'z_after.txt' sorts AFTER 'd', forcing copy/rmtree to revisit this parent
            fd = os.open("z_after.txt", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=cur_fd)
            os.write(fd, b"branch-leaf")
            os.close(fd)
        nxt = os.open("d", os.O_RDONLY | os.O_DIRECTORY, dir_fd=cur_fd)
        os.close(cur_fd)
        cur_fd = nxt
    fd = os.open("leaf.txt", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=cur_fd)
    os.write(fd, b"deepest")
    os.close(fd)
finally:
    os.close(cur_fd)

# Drop soft RLIMIT_NOFILE to 96 — far below tree depth 300!
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (min(96, hard), hard))

clone_compartment("deep-src", "deep-dst", copy_home=True, base_dir=base)
reset_compartment("deep-dst", base_dir=base)
destroy_compartment("deep-dst", base_dir=base)
destroy_compartment("deep-src", base_dir=base)
assert not (base / "deep-src").exists()
assert not (base / "deep-dst").exists()
"""
        res = subprocess.run([sys.executable, "-c", script], text=True, capture_output=True, timeout=120)
        assert res.returncode == 0, res.stdout + res.stderr


# =============================================================================
# #247: Symlinked-ancestor parent repo & worktree git protection
# =============================================================================


class TestGitProtectionSymlinkedAncestor:
    """#247: Writable mounts addressed through symlinked ancestors still receive enclosing repo guards."""

    def test_symlinked_ancestor_and_worktree_subdir_receive_ro_guards(self, tmp_path):
        # 1. Enclosing repo with core.hooksPath inside dir/sub/hooks, mounted as link/sub
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        hooks_dir = repo / "dir" / "sub" / "hooks"
        hooks_dir.mkdir(parents=True)
        (hooks_dir / "pre-commit").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        (repo / ".git" / "config").write_text("[core]\n\thooksPath = dir/sub/hooks\n", encoding="utf-8")

        link = tmp_path / "link"
        link.symlink_to(repo / "dir")
        mount_via_link = link / "sub"

        cfg = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[BoundDirectory(path=mount_via_link, dest=Path("/work/sub"), readonly=False)],
        )
        apply_git_protection(cfg)
        ro_dests = {bd.dest or bd.path for bd in cfg.bound_dirs if bd.readonly}
        assert Path("/work/sub/hooks") in ro_dests

        # 2. Linked worktree with hooks inside subdir reached via symlinked ancestor
        wt_common = tmp_path / "main_git"
        (wt_common / "worktrees" / "wt1").mkdir(parents=True)
        wt_root = tmp_path / "wt1_root"
        wt_sub = wt_root / "pkg" / "app"
        wt_hooks = wt_sub / "myhooks"
        wt_hooks.mkdir(parents=True)
        (wt_hooks / "post-checkout").write_text("#!/bin/sh\n", encoding="utf-8")
        (wt_root / ".git").write_text(f"gitdir: {wt_common / 'worktrees' / 'wt1'}\n", encoding="utf-8")
        (wt_common / "worktrees" / "wt1" / "commondir").write_text("../..\n", encoding="utf-8")
        (wt_common / "config").write_text("[core]\n\thooksPath = pkg/app/myhooks\n", encoding="utf-8")

        wt_link = tmp_path / "wt_link"
        wt_link.symlink_to(wt_root / "pkg")
        cfg_wt = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[BoundDirectory(path=wt_link / "app", dest=Path("/wt/app"), readonly=False)],
        )
        apply_git_protection(cfg_wt)
        wt_ro_dests = {bd.dest or bd.path for bd in cfg_wt.bound_dirs if bd.readonly}
        assert Path("/wt/app/myhooks") in wt_ro_dests

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1" or not shutil.which("bwrap"),
        reason="Set BUI_TEST_NETWORK=1 with bwrap to run live #247 symlinked-ancestor test",
    )
    def test_live_bwrap_blocks_hook_tampering_through_symlinked_ancestor(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        hooks_dir = repo / "dir" / "sub" / "hooks"
        hooks_dir.mkdir(parents=True)
        (hooks_dir / "pre-commit").write_text("#!/bin/sh\necho safe\n", encoding="utf-8")
        (repo / ".git" / "config").write_text("[core]\n\thooksPath = dir/sub/hooks\n", encoding="utf-8")

        link = tmp_path / "link"
        link.symlink_to(repo / "dir")

        script = (
            "from pathlib import Path\n"
            "try:\n"
            "    Path('/work/sub/hooks/pre-commit').write_text('pwned')\n"
            "    raise SystemExit(2)\n"
            "except OSError:\n"
            "    pass\n"
            "Path('/work/sub/normal.txt').write_text('ok')\n"
        )
        cfg = SandboxConfig(
            command=["/usr/bin/python3", "-c", script],
            bound_dirs=[
                *[BoundDirectory(path=Path(p), readonly=True) for p in ("/usr", "/bin", "/lib", "/lib64", "/sbin") if Path(p).exists()],
                BoundDirectory(path=link / "sub", dest=Path("/work/sub"), readonly=False),
            ],
        )
        cfg.network.share_net = False
        cfg.namespace.unshare_net = True
        cfg.namespace.unshare_user = True
        cfg.process.bind_cwd = False
        apply_git_protection(cfg)
        res = subprocess.run(cfg.build_command(), text=True, capture_output=True, timeout=20)
        assert res.returncode == 0, res.stdout + res.stderr
        assert (hooks_dir / "pre-commit").read_text(encoding="utf-8") == "#!/bin/sh\necho safe\n"
        assert (repo / "dir" / "sub" / "normal.txt").read_text(encoding="utf-8") == "ok"


# =============================================================================
# #248 & #243: Post-overlay mediated runtime-dir validation & canonical overlays
# =============================================================================


class TestMountValidationAndCanonicalOverlays:
    """#248 & #243: Reject post-overlay /run binds with mediation and non-canonical overlay paths."""

    def test_post_overlay_and_remapped_runtime_dir_binds_rejected_with_mediation(self, tmp_path):
        # BoundDirectory.from_dict() with layer_after_overlays=True MUST still be rejected on /run
        bd_post = BoundDirectory.from_dict({
            "path": "/run",
            "readonly": True,
            "layer_after_overlays": True,
        })
        assert bd_post.internal_system is False
        cfg = SandboxConfig(command=["/bin/true"], bound_dirs=[bd_post])
        cfg.desktop.allow_dbus = True
        cfg.desktop.dbus_raw = False
        with pytest.raises(ProfileValidationError, match="mediated desktop"):
            validate_config(cfg)

        # Remapped destination targeting /run/user/<uid> also rejected even with layer_after_overlays=True
        src_dir = tmp_path / "host_rt"
        src_dir.mkdir()
        bd_remap = BoundDirectory.from_dict({
            "path": str(src_dir),
            "dest": f"/run/user/{os.getuid()}",
            "readonly": True,
            "layer_after_overlays": True,
        })
        cfg2 = SandboxConfig(command=["/bin/true"], bound_dirs=[bd_remap])
        cfg2.desktop.allow_dbus = True
        cfg2.desktop.dbus_raw = False
        with pytest.raises(ProfileValidationError, match="mediated desktop"):
            validate_config(cfg2)

        # Even if saved JSON tries to sneak internal_system=True, from_dict ignores it
        bd_sneaky = BoundDirectory.from_dict({
            "path": "/run",
            "readonly": True,
            "layer_after_overlays": True,
            "internal_system": True,
        })
        assert bd_sneaky.internal_system is False

    @pytest.mark.parametrize("bad_dest", ["/alpha//beta", "/alpha/", "//alpha", "///alpha/beta/"])
    def test_non_canonical_overlay_dest_rejected(self, bad_dest):
        cfg = SandboxConfig(
            command=["/bin/true"],
            overlays=[OverlayConfig(source="", dest=bad_dest, mode="persistent")],
        )
        with pytest.raises(ProfileValidationError, match="non-canonical"):
            validate_config(cfg)

    def test_root_and_canonical_overlay_dest_accepted(self):
        cfg = SandboxConfig(
            command=["/bin/true"],
            overlays=[
                OverlayConfig(source="", dest="/", mode="persistent"),
                OverlayConfig(source="", dest="/alpha/beta", mode="persistent"),
            ],
        )
        validate_config(cfg)


# =============================================================================
# #236: Keyring outage destroy block & interrupted reverse migration retry
# =============================================================================


class TestKeyringOutageAndInterruptedMigration:
    """#236: Preserve compartment & pending purge during provider outages and reverse-migration failures."""

    def test_destroy_blocked_during_provider_outage_and_purges_after_recovery(self, tmp_path):
        base = tmp_path / "comps"
        comp = create_compartment("vault", policy="untrusted", base_dir=base)
        store: dict[tuple[str, str], str] = {}

        def _fake_store(mid, _cname, key, val):
            store[(mid, key)] = val

        def _fake_lookup(mid, key):
            return store.get((mid, key))

        def _fake_purge(mid, keys):
            for k in list(store):
                if k[0] == mid:
                    store.pop(k, None)

        ready_kr = KeyringStatus(available=True, locked=False, ready=True, tool_path="/usr/bin/secret-tool", reason="ready")
        outage_kr = KeyringStatus(available=False, locked=False, ready=False, tool_path="/usr/bin/secret-tool", reason="service unavailable")

        with (
            patch("bui.core.compartments.secrets.detect_keyring_status", return_value=ready_kr),
            patch("bui.core.compartments.secrets._keyring_store", side_effect=_fake_store),
            patch("bui.core.compartments.secrets._keyring_lookup", side_effect=_fake_lookup),
        ):
            migrate_compartment_secrets("vault", "keyring", base_dir=base)
            set_compartment_secret("vault", "API_KEY", "secret-123", base_dir=base)
        assert (comp.media_id, "API_KEY") in store

        # Outage (ready=False, locked=False) must BLOCK destroy and keep comp_dir & media_id intact
        with patch("bui.core.compartments.secrets.detect_keyring_status", return_value=outage_kr):
            with pytest.raises(CompartmentError, match="Cannot purge keyring secrets"):
                destroy_compartment("vault", base_dir=base)
        assert (base / "vault").exists()
        assert load_compartment("vault", base_dir=base).media_id == comp.media_id
        assert (comp.media_id, "API_KEY") in store

        # After recovery, destroy purges keyring records and deletes comp_dir
        with (
            patch("bui.core.compartments.secrets.detect_keyring_status", return_value=ready_kr),
            patch("bui.core.compartments.secrets.purge_compartment_keyring_secrets", side_effect=_fake_purge),
        ):
            destroy_compartment("vault", base_dir=base)
        assert not (base / "vault").exists()
        assert store == {}

    def test_interrupted_reverse_migration_completes_purge_on_retry_and_blocks_outage_destroy(self, tmp_path):
        base = tmp_path / "comps"
        comp = create_compartment("rev", policy="untrusted", base_dir=base)
        store: dict[tuple[str, str], str] = {}

        def _fake_store(mid, _cname, key, val):
            store[(mid, key)] = val

        def _fake_lookup(mid, key):
            return store.get((mid, key))

        def _fake_purge(mid, keys):
            for k in keys:
                store.pop((mid, k), None)

        ready_kr = KeyringStatus(available=True, locked=False, ready=True, tool_path="/usr/bin/secret-tool", reason="ready")
        outage_kr = KeyringStatus(available=False, locked=False, ready=False, tool_path="/usr/bin/secret-tool", reason="daemon down")

        with (
            patch("bui.core.compartments.secrets.detect_keyring_status", return_value=ready_kr),
            patch("bui.core.compartments.secrets._keyring_store", side_effect=_fake_store),
            patch("bui.core.compartments.secrets._keyring_lookup", side_effect=_fake_lookup),
        ):
            migrate_compartment_secrets("rev", "keyring", base_dir=base)
            set_compartment_secret("rev", "TOKEN", "tok-999", base_dir=base)

        # Force purge failure after plaintext commit
        with (
            patch("bui.core.compartments.secrets.detect_keyring_status", return_value=ready_kr),
            patch("bui.core.compartments.secrets._keyring_lookup", side_effect=_fake_lookup),
            patch(
                "bui.core.compartments.secrets.purge_compartment_keyring_secrets",
                side_effect=CompartmentError("transient purge failure"),
            ),
        ):
            with pytest.raises(CompartmentError, match="transient purge failure"):
                migrate_compartment_secrets("rev", "plaintext", base_dir=base)

        reloaded = load_compartment("rev", base_dir=base)
        assert reloaded.secrets_backend == "plaintext"
        assert reloaded.pending_keyring_purge is True
        assert "TOKEN" in reloaded.pending_keyring_purge_keys
        assert (comp.media_id, "TOKEN") in store

        # Destroy during outage must STILL be blocked while pending_keyring_purge is True
        with patch("bui.core.compartments.secrets.detect_keyring_status", return_value=outage_kr):
            with pytest.raises(CompartmentError, match="Cannot purge keyring secrets"):
                destroy_compartment("rev", base_dir=base)

        # Retrying migrate_compartment_secrets(..., "plaintext") completes the pending purge!
        with (
            patch("bui.core.compartments.secrets.detect_keyring_status", return_value=ready_kr),
            patch("bui.core.compartments.secrets.purge_compartment_keyring_secrets", side_effect=_fake_purge),
        ):
            migrate_compartment_secrets("rev", "plaintext", base_dir=base)

        cleaned = load_compartment("rev", base_dir=base)
        assert cleaned.pending_keyring_purge is False
        assert cleaned.pending_keyring_purge_keys == []
        assert store == {}


# =============================================================================
# #232: Zero readiness-pipe FD leak on repeated handoff spawn & readiness errors
# =============================================================================


class TestSecretsHandoffNoFdLeak:
    """#232: Close both readiness pipe ends and reap spawned helper on every error path."""

    def test_repeated_spawn_failures_leak_zero_fds_in_filter_and_audit(self, tmp_path):
        from bui.core.runtime_bindings import RuntimeBindings

        def _fd_count() -> int:
            return len(os.listdir("/proc/self/fd"))

        base_fds = _fd_count()
        for i in range(4):
            memfd = os.memfd_create("bui-test-sec", os.MFD_CLOEXEC)
            try:
                with patch("bui.core.net.secrets_handoff.subprocess.Popen", side_effect=OSError("spawn fail")):
                    with pytest.raises(OSError, match="spawn fail"):
                        secrets_handoff.spawn_secrets_handoff_server(tmp_path / f"s{i}.sock", memfd)
            finally:
                os.close(memfd)
        assert _fd_count() == base_fds

        # Readiness exception AFTER spawn must terminate & reap helper and close both pipe ends
        memfd2 = os.memfd_create("bui-test-sec2", os.MFD_CLOEXEC)
        spawned: list[subprocess.Popen] = []
        real_popen = subprocess.Popen

        def _capture_popen(*args, **kwargs):
            p = real_popen(*args, **kwargs)
            spawned.append(p)
            return p

        try:
            with (
                patch("bui.core.net.secrets_handoff.subprocess.Popen", side_effect=_capture_popen),
                patch("bui.core.net.secrets_handoff.select.select", side_effect=OSError("select interrupted")),
            ):
                with pytest.raises(OSError, match="select interrupted"):
                    secrets_handoff.spawn_secrets_handoff_server(tmp_path / "sel.sock", memfd2)
        finally:
            os.close(memfd2)
        assert spawned and spawned[0].poll() is not None
        assert _fd_count() == base_fds


# =============================================================================
# #259: Post-open membership recheck & verified PipeWire handoff only
# =============================================================================


class TestPostOpenMembershipAndPipeWireHandoff:
    """#259: Recheck instance membership before signaling & refuse unverified bare helper PIDs."""

    def test_pause_and_kill_do_not_signal_when_membership_vanishes_before_signal(self, tmp_path):
        proc_root = tmp_path / "proc"
        (proc_root / "4321").mkdir(parents=True)
        (proc_root / "4321" / "status").write_text("Name:\tapp\nState:\tS\nPPid:\t1\nNSpid:\t4321\t1\n")
        (proc_root / "4321" / "cmdline").write_bytes(b"app\x00")
        stat_fields = ["S"] + ["0"] * 18 + ["5555"] + ["0"] * 5
        (proc_root / "4321" / "stat").write_text("4321 (app) " + " ".join(stat_fields) + "\n")

        inst = RunningInstance(instance_id="m259", compartment="dev", command=["app"], root_pid=4321)
        signaled: list[tuple[int, int]] = []

        # Membership returns [4321] on initial enumeration, then [] when re-checked!
        calls = {"n": 0}

        def _vanishing_members(*_args, **_kwargs):
            calls["n"] += 1
            return [4321] if calls["n"] == 1 else []

        with (
            patch("bui.core.runtime.lifecycle.get_instance_pids", side_effect=_vanishing_members),
            patch("bui.core.runtime.lifecycle.os.kill", side_effect=lambda p, s: signaled.append((p, s))),
        ):
            with pytest.raises(Exception):
                pause_instance(inst, proc_root=proc_root, cgroup_root=tmp_path / "no-cg")
        assert [sig for _, sig in signaled if sig != 0] == []

        # Same check for kill_instance
        calls["n"] = 0
        signaled.clear()
        with (
            patch("bui.core.runtime.lifecycle.get_instance_pids", side_effect=_vanishing_members),
            patch("bui.core.runtime.lifecycle.os.kill", side_effect=lambda p, s: signaled.append((p, s))),
        ):
            kill_instance(inst, running_dir=tmp_path / "r", proc_root=proc_root, cgroup_root=tmp_path / "no-cg", timeout=0.05)
        assert [sig for _, sig in signaled if sig != 0] == []

    def test_pipewire_handoff_and_detach_holder_refuse_missing_starttime(self):
        fake_pw = SimpleNamespace(detach_handover=lambda: 98765, pid_starttime=None)
        sessions = _DesktopSessions(pipewire_session=fake_pw)  # type: ignore[arg-type]
        assert sessions.handover_terminate_pids() == ()

        # spawn_detach_holder must NOT backfill starttime for a bare integer PID
        assert spawn_detach_holder(os.getpid(), terminate_pids=(os.getpid(),)) is None


# =============================================================================
# #231: Concurrent status during unexpose & PortForwardClient failed-rebind reporting
# =============================================================================


class TestPortForwarderUnexposeWindowAndClientRebind:
    """#231: Concurrent status during unexpose sees incomplete=True; client surfaces failed rebind."""

    def test_concurrent_status_during_unexpose_and_client_failed_rebind(self, tmp_path):
        async def _run():
            ctl_sock = tmp_path / "fwd231.sock"
            net_sock = tmp_path / "net231.sock"
            net_sock.write_text("")
            srv = HostPortForwarderServer(
                control_socket=ctl_sock,
                net_socket=net_sock,
                exit_when_empty=False,
                shutdown_timeout=0.4,
            )
            serve_task = asyncio.create_task(srv.serve())
            for _ in range(50):
                if ctl_sock.exists():
                    break
                await asyncio.sleep(0.01)

            async def _req(payload: dict) -> dict:
                r, w = await asyncio.open_unix_connection(str(ctl_sock))
                w.write((json.dumps(payload) + "\n").encode())
                await w.drain()
                raw = await r.readline()
                w.close()
                return json.loads(raw.decode())

            async def _expose_free_port(sandbox_port: int) -> int:
                last_resp: dict = {}
                for _ in range(5):
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                        probe.bind(("127.0.0.1", 0))
                        cand = probe.getsockname()[1]
                    last_resp = await _req({"cmd": "expose", "sandbox_port": sandbox_port, "host_port": cand})
                    if last_resp.get("ok") is True:
                        return cand
                raise AssertionError(f"Failed to expose port for {sandbox_port}: {last_resp}")

            try:
                await _expose_free_port(9001)
                entry = next(iter(srv._forwards.values()))

                # 1. Delay cancellation cleanup during _remove_forward() -> concurrent status MUST see incomplete=True
                async def _delayed_cancel():
                    try:
                        await asyncio.sleep(10)
                    except asyncio.CancelledError:
                        await asyncio.sleep(0.12)

                t = asyncio.create_task(_delayed_cancel())
                entry.active_tasks.add(t)
                t.add_done_callback(entry.active_tasks.discard)

                unex_task = asyncio.create_task(_req({"cmd": "unexpose", "sandbox_port": 9001}))
                await asyncio.sleep(0.03)
                mid_status = await _req({"cmd": "status"})
                assert mid_status["incomplete"] is True, f"Missed in-flight unexpose drain: {mid_status}"
                unex_resp = await unex_task
                assert unex_resp["ok"] is True
                assert unex_resp["incomplete"] is False
                assert (await _req({"cmd": "status"}))["incomplete"] is False

                # 2. Client-level failed-rebind check: occupy port while paused, then resume via PortForwardClient
                port2 = await _expose_free_port(9002)
                loop = asyncio.get_running_loop()
                client = PortForwardClient(ctl_sock, timeout=2.0)
                pause_res = await loop.run_in_executor(None, client.pause_forwards)
                assert pause_res["incomplete"] is False

                # Squat on port2 so resume fails to rebind
                squatter = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                squatter.bind(("127.0.0.1", port2))
                squatter.listen(1)
                try:
                    resume_res = await loop.run_in_executor(None, client.resume_forwards)
                    assert resume_res["incomplete"] is True
                    assert client.last_incomplete is True
                    assert any(f.get("rebind_error") for f in resume_res["forwards"])
                finally:
                    squatter.close()
            finally:
                srv._stop_event.set()
                await serve_task

        asyncio.run(_run())


# =============================================================================
# #258: Negative DNS responses (non-zero RCODE) still validate CNAME & limits
# =============================================================================


class TestDnsNegativeResponseValidation:
    """#258: Validate answer sections on non-zero RCODE responses without granting IPs."""

    def test_negative_response_with_lan_cname_or_excessive_answers_blocked_while_clean_nxdomain_kept(self):
        q = _make_query("attacker.example")
        # Negative NXDOMAIN carrying a CNAME to printer.local
        cname_rr = _make_cname_rr("attacker.example", "printer.local")
        nx_with_cname = (
            struct.pack("!6H", 0x3333, 0x8183, 1, 1, 0, 0)
            + _encode_qname("attacker.example")
            + struct.pack("!HH", 1, 1)
            + cname_rr
        )
        v4, v6, hit_denied, _, _ = _parse_response_answers(nx_with_cname, expected_qname="attacker.example")
        assert hit_denied is True
        assert v4 == [] and v6 == []

        proxy = DnsProxy(upstream_dns="127.0.0.1", mode="blacklist", hosts=["bad.example"])
        with patch.object(proxy, "forward", return_value=nx_with_cname):
            out = proxy._process_query(q)
        # Returned NXDOMAIN must have 0 answers (original CNAME stripped!)
        assert (out[3] & 0x0F) == 3
        assert struct.unpack("!H", out[6:8])[0] == 0

        # Negative response with >64 answers -> hit_denied=True
        nx_65 = (
            struct.pack("!6H", 0x3333, 0x8183, 1, 65, 0, 0)
            + _encode_qname("attacker.example")
            + struct.pack("!HH", 1, 1)
            + (cname_rr * 65)
        )
        assert _parse_response_answers(nx_65, expected_qname="attacker.example")[2] is True

        # Clean NXDOMAIN with 0 answers -> preserved untouched
        clean_nx = (
            struct.pack("!6H", 0x3333, 0x8183, 1, 0, 0, 0)
            + _encode_qname("attacker.example")
            + struct.pack("!HH", 1, 1)
        )
        assert _parse_response_answers(clean_nx, expected_qname="attacker.example") == ([], [], False, {}, {})
        with patch.object(proxy, "forward", return_value=clean_nx):
            assert proxy._process_query(q) == clean_nx


# =============================================================================
# #254: Pre-recording 0600 enforcement on custom audit captures (fg + detached)
# =============================================================================


class TestCustomAuditPcapPreRecordingMode:
    """#254: Pre-existing permissive custom PCAP hardened to 0600 before recording in fg & detached modes."""

    @pytest.mark.parametrize("detach", [False, True])
    def test_preexisting_0644_custom_pcap_hardened_before_pasta_runs(self, tmp_path, detach):
        pcap_file = tmp_path / "existing.pcap"
        pcap_file.write_bytes(b"")
        os.chmod(pcap_file, 0o644)

        cfg = SimpleNamespace(
            network=SimpleNamespace(bind_resolv_conf=False),
            network_filter=NetworkFilter(mode=NetworkMode.AUDIT, audit=AuditConfig(pcap_path=pcap_file)),
            runtime_bindings=None,
        )
        mode_seen_at_launch: list[int] = []

        def _fake_runner(*_args, **_kwargs):
            mode_seen_at_launch.append(stat.S_IMODE(pcap_file.stat().st_mode))
            return 0

        def _fake_subproc_run(cmd, *_args, **_kwargs):
            if cmd and "--pcap" in cmd:
                mode_seen_at_launch.append(stat.S_IMODE(pcap_file.stat().st_mode))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with (
            patch("bui.core.net.utils.discover_host_and_lan_cidrs_with_status", return_value=([], [])),
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch("bui.core.net.pasta_exec.read_dns_forwarding", return_value=None),
            patch("bui.core.net.pasta_exec.pasta_supports_scoped_auto", return_value=True),
            patch("bui.core.net.pasta_exec._run_pasta_detached", side_effect=_fake_runner),
            patch("bui.core.net.pasta_exec.subprocess.run", side_effect=_fake_subproc_run),
            patch("bui.core.net.audit.parse_pcap", return_value=MagicMock()),
            patch("bui.core.net.audit.print_audit_summary"),
        ):
            rc = pasta_exec.execute_with_audit(
                cfg,
                None,
                lambda _c, _f: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"],
                detach=detach,
                quiet=True,
            )
        assert rc == 0
        assert mode_seen_at_launch == [0o600]
        assert stat.S_IMODE(pcap_file.stat().st_mode) == 0o600

    def test_fchmod_failure_on_permissive_custom_pcap_fails_closed(self, tmp_path):
        pcap_file = tmp_path / "perm.pcap"
        pcap_file.write_bytes(b"")
        os.chmod(pcap_file, 0o644)

        cfg = SimpleNamespace(
            network=SimpleNamespace(bind_resolv_conf=False),
            network_filter=NetworkFilter(mode=NetworkMode.AUDIT, audit=AuditConfig(pcap_path=pcap_file)),
            runtime_bindings=None,
        )
        with patch("bui.core.net.pasta_exec.os.fchmod", side_effect=PermissionError("EPERM")):
            with pytest.raises(ValueError, match="Cannot restrict existing audit capture path"):
                pasta_exec.execute_with_audit(
                    cfg,
                    None,
                    lambda _c, _f: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"],
                    detach=True,
                    quiet=True,
                )


# =============================================================================
# #256: Strict local X11 DISPLAY parsing never binds wholesale /tmp/.X11-unix
# =============================================================================


class TestStrictX11DisplayParsing:
    """#256: Bind only specific local X11 socket; never fall back to /tmp/.X11-unix directory."""

    def test_local_and_remote_display_forms_never_bind_x11_directory(self, tmp_path, monkeypatch):
        from bui.core.model.sections import DesktopConfig

        rt_dir = tmp_path / "rt"
        rt_dir.mkdir(mode=0o700)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))
        monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
        monkeypatch.delenv("XAUTHORITY", raising=False)

        existing_sockets = {"/tmp/.X11-unix", "/tmp/.X11-unix/X2"}
        orig_exists = Path.exists

        def _fake_exists(self: Path) -> bool:
            if str(self).startswith("/tmp/.X11-unix"):
                return str(self) in existing_sockets
            if str(self).endswith(".Xauthority"):
                return False
            return orig_exists(self)

        with patch.object(Path, "exists", _fake_exists):
            for local_disp in (":2.0", "unix:2.0", "unix/:2"):
                monkeypatch.setenv("DISPLAY", local_disp)
                info = detect_display_server()
                assert info.paths == ["/tmp/.X11-unix/X2"]
                cfg = DesktopConfig(allow_display=True, allow_dbus=False, prefer_wayland=False)
                args = desktop_to_args(cfg)
                assert "/tmp/.X11-unix/X2" in args
                assert "/tmp/.X11-unix" not in args

            for remote_or_bad in ("localhost:10.0", "127.0.0.1:0.0", "host.example:2.0", ":99.0", "not-a-display"):
                monkeypatch.setenv("DISPLAY", remote_or_bad)
                info = detect_display_server()
                assert info.paths == []
                assert info.type is None
                cfg = DesktopConfig(allow_display=True, allow_dbus=False, prefer_wayland=False)
                args = desktop_to_args(cfg)
                assert "/tmp/.X11-unix" not in args


# =============================================================================
# #238: Trust directory per-entry filtering excludes .key & private/ (unit + live)
# =============================================================================


class TestTrustDirPerEntryFiltering:
    """#238: Trust directories containing .key or private/ never wholesale-bind private files."""

    def test_dirty_trust_dir_binds_only_public_certs_and_hash_links(self, tmp_path):
        certs_dir = tmp_path / "etc/ssl/certs"
        certs_dir.mkdir(parents=True)
        (certs_dir / "ca-bundle.crt").write_text("PUBLIC_CA\n", encoding="utf-8")
        (certs_dir / "12345678.0").symlink_to("ca-bundle.crt")
        (certs_dir / "placeholder.key").write_text("SECRET_KEY\n", encoding="utf-8")
        (certs_dir / "private").mkdir()
        (certs_dir / "private/hidden.pem").write_text("SECRET_PRIV\n", encoding="utf-8")
        (tmp_path / "etc/ssl/openssl.cnf").write_text("[ req ]\n", encoding="utf-8")

        paths, diags = inspect_ssl_cert_paths(root=tmp_path)
        assert "/etc/ssl/certs" not in paths
        assert "/etc/ssl/certs/ca-bundle.crt" in paths
        assert "/etc/ssl/certs/12345678.0" in paths
        assert "/etc/ssl/certs/placeholder.key" not in paths
        assert "/etc/ssl/certs/private" not in paths
        assert not any("private" in p or p.endswith(".key") for p in paths)
        assert any("unapproved" in d.lower() or "private" in d.lower() for d in diags)

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1" or not shutil.which("bwrap"),
        reason="Set BUI_TEST_NETWORK=1 with bwrap to run live #238 trust-dir test",
    )
    def test_live_bwrap_dirty_trust_dir_hides_key_and_private_while_preserving_hash_link(self, tmp_path):
        certs_dir = tmp_path / "etc/ssl/certs"
        certs_dir.mkdir(parents=True)
        (certs_dir / "ca-bundle.crt").write_text("PUBLIC_CA\n", encoding="utf-8")
        (certs_dir / "12345678.0").symlink_to("ca-bundle.crt")
        (certs_dir / "placeholder.key").write_text("SECRET_KEY\n", encoding="utf-8")
        (certs_dir / "private").mkdir()
        (certs_dir / "private/hidden.pem").write_text("SECRET_PRIV\n", encoding="utf-8")
        (tmp_path / "etc/ssl/openssl.cnf").write_text("[ req ]\n", encoding="utf-8")

        guest_paths, _ = inspect_ssl_cert_paths(root=tmp_path)
        cmd = ["bwrap", "--unshare-user", "--unshare-net", "--cap-drop", "ALL"]
        for sys_dir in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
            if Path(sys_dir).exists():
                cmd.extend(["--ro-bind", sys_dir, sys_dir])
        for gp in guest_paths:
            cmd.extend(["--ro-bind", str(tmp_path / gp.lstrip("/")), gp])
        script = (
            "from pathlib import Path\n"
            "assert Path('/etc/ssl/certs/ca-bundle.crt').read_text() == 'PUBLIC_CA\\n'\n"
            "assert Path('/etc/ssl/certs/12345678.0').read_text() == 'PUBLIC_CA\\n'\n"
            "assert not Path('/etc/ssl/certs/placeholder.key').exists()\n"
            "assert not Path('/etc/ssl/certs/private').exists()\n"
        )
        cmd.extend(["--", "/usr/bin/python3", "-c", script])
        res = subprocess.run(cmd, text=True, capture_output=True, timeout=20)
        assert res.returncode == 0, res.stdout + res.stderr


# =============================================================================
# #234: Dashboard unknown (?) state on installed policy with empty/mismatched metadata
# =============================================================================


class TestDashboardMediaUnknownOnInconsistentMetadata:
    """#234: Actual status calculation renders '?' on empty/mismatched metadata and recovers to all-off."""

    def test_dashboard_shows_question_mark_on_empty_and_mismatched_metadata_then_recovers(self, tmp_path):
        from bui.core.desktop.pipewire_media import (
            BUI_MEDIA_POLICY_VERSION,
            MediaPermissions,
            MediaState,
            check_media_policy_status,
        )
        from bui.manager.media_ui import format_media_cell, read_media_snapshot

        cfg_home = tmp_path / "cfg"
        data_home = tmp_path / "data"
        conf = cfg_home / "wireplumber/wireplumber.conf.d/50-bui-media.conf"
        lua = data_home / "wireplumber/scripts/client/bui-media-access.lua"
        conf.parent.mkdir(parents=True)
        lua.parent.mkdir(parents=True)
        conf.write_text("# conf", encoding="utf-8")
        lua.write_text("-- lua", encoding="utf-8")

        real_check = check_media_policy_status

        def _run_case(returned_state: MediaState):
            with (
                patch("bui.core.desktop.pipewire_media.detect_pipewire_socket", return_value=tmp_path / "pipewire-0"),
                patch("bui.core.desktop.pipewire_media.find_pw_container", return_value="/usr/bin/pw-container"),
                patch("bui.core.desktop.pipewire_media.find_pw_metadata", return_value="/usr/bin/pw-metadata"),
                patch("bui.core.desktop.pipewire_media.detect_wireplumber_version", return_value=(0, 5, 15)),
                patch("bui.core.desktop.pipewire_media.check_wireplumber_access_scripts", return_value=True),
                patch("bui.core.desktop.pipewire_media.read_media_state", return_value=returned_state),
                patch("bui.manager.media_ui.check_media_policy_status", side_effect=lambda: real_check(config_home=cfg_home, data_home=data_home)),
            ):
                snap = read_media_snapshot()
            cell = format_media_cell(
                MediaPermissions(),
                MediaPermissions(),
                ready=snap.status.ready,
                unknown=snap.error is not None,
            )
            return snap, cell.plain

        # 1. Empty metadata (missing policy_version) -> unknown (?) and not ready
        snap_empty, cell_empty = _run_case(MediaState(policy_version=None))
        assert snap_empty.status.ready is False
        assert snap_empty.error is not None
        assert cell_empty == "?"

        # 2. Mismatched version -> unknown (?) and not ready
        snap_bad, cell_bad = _run_case(MediaState(policy_version="999"))
        assert snap_bad.status.ready is False
        assert snap_bad.error is not None
        assert cell_bad == "?"

        # 3. Valid all-off metadata -> ready, no error, S C M
        snap_ok, cell_ok = _run_case(MediaState(policy_version=BUI_MEDIA_POLICY_VERSION))
        assert snap_ok.status.ready is True
        assert snap_ok.error is None
        assert "S" in cell_ok and "C" in cell_ok and "M" in cell_ok and "?" not in cell_ok


# =============================================================================
# #235: Narrow 40x22 picker rendered screen visibility & selection
# =============================================================================


class TestNarrowPickerRenderedScreen:
    """#235: At 40x22, #picker-list has visible rows and rendered screen shows unclipped identity/policy."""

    def test_rendered_screen_at_40x22_shows_visible_rows_and_full_identity_after_nav_filter_resize(self):
        from textual.widgets import OptionList, Static

        from bui.manager.picker import CompartmentPickerApp

        c1 = Compartment(
            name="engineering-europe-services-prod-0123456789abcdef0123456789abcd",
            policy="ai-cli-strict-long-policy-name",
            color="blue",
            description="",
        )
        c2 = Compartment(
            name="engineering-europe-services-test-0123456789abcdef0123456789ef99",
            policy="ai-cli-strict-long-policy-name",
            color="blue",
            description="",
        )

        def _rendered_text(app: CompartmentPickerApp) -> str:
            # Inspect actual composed screen strips (what the user sees, after layout clipping)
            lines = []
            for y in range(app.size.height):
                strip = app.screen.render_line(y)
                lines.append(strip.text)
            return "\n".join(lines)

        async def _run():
            app = CompartmentPickerApp(compartments=[c1, c2], running_names={c2.name})
            async with app.run_test(size=(40, 22)) as pilot:
                await pilot.pause()
                opt_list = app.query_one("#picker-list", OptionList)
                desc = app.query_one("#picker-desc", Static)
                # List MUST have visible inner height (never 28x0!)
                assert opt_list.content_size.height >= 2, f"list collapsed: {opt_list.content_size}"
                assert desc.content_size.height >= 3, f"desc too short: {desc.content_size}"

                # Navigate down to second compartment & verify rendered widget rows show full identity & policy
                await pilot.press("down")
                await pilot.pause()
                vis_opt = "\n".join(
                    opt_list.render_line(row).text for row in range(opt_list.content_size.height)
                )
                vis_desc = "".join(
                    desc.render_line(row).text.strip() for row in range(desc.content_size.height)
                )
                assert c2.name in vis_desc, f"Full name clipped on 40x22 screen: {vis_desc!r}"
                assert c2.policy in vis_desc, f"Full policy clipped on 40x22 screen: {vis_desc!r}"
                assert "ef99" in vis_opt, f"Suffix missing in rendered option list: {vis_opt!r}"

                # Filter & resize check
                await pilot.press("t", "e", "s", "t")
                await pilot.pause()
                await pilot.resize_terminal(44, 22)
                await pilot.pause()
                assert opt_list.content_size.height >= 2

                # Enter selects the exact visible target
                await pilot.press("enter")
                await pilot.pause()
            return app.return_value

        assert asyncio.run(_run()) == c2.name


# =============================================================================
# #249: Parameterized stubbed DesktopEntryInfo.icon injection regression
# =============================================================================


class TestDesktopEntryStubbedIconInjection:
    """#249: Stubbed DesktopEntryInfo.icon with LF/CR/NUL is refused with no generated files."""

    @pytest.mark.parametrize("bad_icon", ["app\nExec=evil", "app\rName=fake", "app\x00icon"])
    def test_add_desktop_entry_rejects_control_chars_in_stubbed_icon(self, tmp_path, bad_icon):
        base_dir = tmp_path / "compartments"
        apps_dir = tmp_path / "applications"
        icons_dir = tmp_path / "icons"
        create_compartment("desk", policy="browser", base_dir=base_dir)
        src_desktop = tmp_path / "valid.desktop"
        src_desktop.write_text("[Desktop Entry]\nName=Valid\nExec=/usr/bin/true\n", encoding="utf-8")

        stub_info = DesktopEntryInfo(
            desktop_id="valid.desktop",
            path=src_desktop,
            name="Valid",
            exec_line="/usr/bin/true",
            icon=bad_icon,
        )
        with patch("bui.core.desktop.entries.find_host_desktop_entry", return_value=stub_info):
            with pytest.raises(DesktopEntryError):
                add_desktop_entry(
                    "desk",
                    "valid.desktop",
                    base_dir=base_dir,
                    applications_dir=apps_dir,
                    icons_dir=icons_dir,
                )
        assert not apps_dir.exists() or list(apps_dir.iterdir()) == []
        assert not icons_dir.exists() or list(icons_dir.iterdir()) == []


# =============================================================================
# #257: Live pasta control_server + dns_proxy_script block-host whitelist test
# =============================================================================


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
        work_dir.mkdir()
        ctrl_sock = tmp_path / "ctrl257.sock"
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
        cmd = generate_pasta_args(nf, dns_forwarding=dns) + ["--", "/bin/sh", str(wrapper)]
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


# =============================================================================
# Follow-up review regressions (#259, #248, #247, #238, #236, #231)
# =============================================================================


class TestDescendantMembershipBeforeFirstStarttime:
    """#259: Reject PIDs that leave the descendant tree before their first starttime read."""

    def test_run_without_pty_does_not_signal_pid_recycled_before_first_starttime(self):
        from bui.core.process_runner import _run_without_pty

        fake_proc = MagicMock()
        fake_proc.pid = 4000
        fake_proc.wait.side_effect = [KeyboardInterrupt(), 0]

        enum_calls = {"n": 0}

        def _enum_once(root_pid: int) -> list[int]:
            assert root_pid == 4000
            enum_calls["n"] += 1
            # PID 7777 is only a descendant on the very first enumeration; recycled before re-check!
            return [7777] if enum_calls["n"] == 1 else []

        sent: list[tuple[int, int, int]] = []

        with (
            patch("bui.core.process_runner.subprocess.Popen", return_value=fake_proc),
            patch("bui.core.process_runner._get_descendants", side_effect=_enum_once),
            patch("bui.core.runtime.registry.read_pid_starttime", return_value=9999),
            patch(
                "bui.core.runtime.lifecycle.signal_verified_pid",
                side_effect=lambda p, st, s, **_kw: sent.append((p, st, s)) or True,
            ),
        ):
            rc = _run_without_pty(["/bin/true"])

        assert rc == 130
        assert enum_calls["n"] >= 2
        assert sent == [], f"Recycled PID must never be signaled: {sent}"

    def test_grace_period_new_child_verified_and_signaled_while_recycled_child_skipped(self):
        from bui.core.process_runner import _run_without_pty

        fake_proc = MagicMock()
        fake_proc.pid = 4100
        # 1st wait (main loop) raises KeyboardInterrupt -> _reap_proc();
        # 2nd wait (grace timeout) raises TimeoutExpired -> refresh descendants -> SIGKILL;
        # 3rd wait returns 0.
        fake_proc.wait.side_effect = [
            KeyboardInterrupt(),
            subprocess.TimeoutExpired(cmd=["app"], timeout=2),
            0,
        ]

        # 1st _snapshot_descendants (TERM): initial=[], no candidates
        # 2nd _snapshot_descendants (KILL): initial=[8888, 8889], confirmed=[8888] (8889 vanished!)
        enums = iter([[], [8888, 8889], [8888]])
        sent: list[tuple[int, int, int]] = []

        with (
            patch("bui.core.process_runner.subprocess.Popen", return_value=fake_proc),
            patch("bui.core.process_runner._get_descendants", side_effect=lambda _p: next(enums)),
            patch("bui.core.runtime.registry.read_pid_starttime", side_effect=lambda p: 1000 + p),
            patch(
                "bui.core.runtime.lifecycle.signal_verified_pid",
                side_effect=lambda p, st, s, **_kw: sent.append((p, st, s)) or True,
            ),
        ):
            rc = _run_without_pty(["/bin/true"])

        assert rc == 130
        assert sent == [(8888, 9888, signal.SIGKILL)]


class TestCanonicalBindDestMountOrder:
    """#248: Non-canonical bind destinations rejected by validate_config & normalized in bwrap ordering."""

    @pytest.mark.parametrize("bad_dest", ["//home/sandbox/ro", "/home/sandbox/../ro"])
    @pytest.mark.parametrize("empty_tmpfs", [False, True])
    def test_validate_config_rejects_noncanonical_bind_dest(self, tmp_path, bad_dest, empty_tmpfs):
        src = tmp_path / "src"
        src.mkdir()
        cfg = SandboxConfig(
            command=["/bin/true"],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[
                BoundDirectory(
                    path=src,
                    dest=Path(bad_dest),
                    readonly=True,
                    empty_tmpfs=empty_tmpfs,
                )
            ],
        )
        with pytest.raises(ProfileValidationError, match="dest"):
            validate_config(cfg)

    @pytest.mark.parametrize("bad_dest", ["//home/sandbox/ro", "/home/sandbox//ro", "/home/sandbox/ro/"])
    def test_from_dict_rejects_noncanonical_bind_dest(self, tmp_path, bad_dest):
        with pytest.raises(ValueError, match="non-canonical dest"):
            BoundDirectory.from_dict({"path": str(tmp_path), "dest": bad_dest, "readonly": True})

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1" or not shutil.which("bwrap"),
        reason="Set BUI_TEST_NETWORK=1 with bwrap to run live #248 double-slash mount order test",
    )
    def test_live_bwrap_double_slash_ro_and_empty_tmpfs_survive_overlay(self, tmp_path):
        ro_src = tmp_path / "ro_src"
        ro_src.mkdir()
        (ro_src / "marker.txt").write_text("VISIBLE_RO\n", encoding="utf-8")

        script = (
            "from pathlib import Path\n"
            "assert Path('/home/sandbox/ro/marker.txt').read_text() == 'VISIBLE_RO\\n'\n"
            "try:\n"
            "    Path('/home/sandbox/ro/escape.txt').write_text('x')\n"
            "    raise SystemExit(2)\n"
            "except OSError:\n"
            "    pass\n"
            "assert list(Path('/home/sandbox/secret').iterdir()) == []\n"
            "try:\n"
            "    Path('/home/sandbox/secret/nope.txt').write_text('x')\n"
            "    raise SystemExit(3)\n"
            "except OSError:\n"
            "    pass\n"
            "Path('/home/sandbox/ok.txt').write_text('ok')\n"
        )
        cfg = SandboxConfig(
            command=["/usr/bin/python3", "-c", script],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[
                BoundDirectory(path=ro_src, dest=Path("//home/sandbox/ro"), readonly=True),
                BoundDirectory(
                    path=Path("/home/sandbox/secret"),
                    dest=Path("//home/sandbox/secret"),
                    readonly=True,
                    empty_tmpfs=True,
                ),
            ],
        )
        for sys_dir in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
            if Path(sys_dir).exists():
                cfg.bound_dirs.append(BoundDirectory(path=Path(sys_dir), readonly=True))
        cfg.network.share_net = False
        cfg.desktop.allow_dbus = False
        cfg.desktop.allow_display = False
        cfg.desktop.allow_audio = False

        res = subprocess.run(cfg.build_command(), text=True, capture_output=True, timeout=20)
        assert res.returncode == 0, res.stdout + res.stderr


class TestNestedRepoOuterHookProtection:
    """#247: Outer enclosing repo hooksPath still protects nested submodule/repo writable mounts."""

    @pytest.mark.parametrize("via_symlink", [False, True])
    def test_nested_submodule_keeps_outer_repo_hook_guard(self, tmp_path, via_symlink):
        parent = tmp_path / "parent"
        (parent / ".git" / "modules" / "pkg").mkdir(parents=True)
        (parent / ".git" / "config").write_text(
            "[core]\n\thooksPath = pkg/src/hooks\n", encoding="utf-8"
        )
        (parent / ".git" / "modules" / "pkg" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (parent / ".git" / "modules" / "pkg" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")

        pkg_src = parent / "pkg" / "src"
        hooks = pkg_src / "hooks"
        hooks.mkdir(parents=True)
        (hooks / "pre-commit").write_text("#!/bin/sh\necho safe\n", encoding="utf-8")
        (parent / "pkg" / ".git").write_text("gitdir: ../.git/modules/pkg\n", encoding="utf-8")

        if via_symlink:
            link = tmp_path / "pkg_link"
            link.symlink_to(parent / "pkg")
            mount_path = link / "src"
        else:
            mount_path = pkg_src

        cfg = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[BoundDirectory(path=mount_path, dest=Path("/work"), readonly=False)],
        )
        apply_git_protection(cfg)
        ro_dests = {bd.dest or bd.path for bd in cfg.bound_dirs if bd.readonly}
        assert Path("/work/hooks") in ro_dests

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1" or not shutil.which("bwrap"),
        reason="Set BUI_TEST_NETWORK=1 with bwrap to run live #247 nested-repo test",
    )
    def test_live_bwrap_nested_submodule_preserves_outer_repo_hook_guard(self, tmp_path):
        parent = tmp_path / "parent"
        (parent / ".git" / "modules" / "pkg").mkdir(parents=True)
        (parent / ".git" / "config").write_text(
            "[core]\n\thooksPath = pkg/src/hooks\n", encoding="utf-8"
        )
        (parent / ".git" / "modules" / "pkg" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (parent / ".git" / "modules" / "pkg" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")

        pkg_src = parent / "pkg" / "src"
        hooks = pkg_src / "hooks"
        hooks.mkdir(parents=True)
        (hooks / "pre-commit").write_text("#!/bin/sh\necho safe\n", encoding="utf-8")
        (parent / "pkg" / ".git").write_text("gitdir: ../.git/modules/pkg\n", encoding="utf-8")

        link = tmp_path / "pkg_link"
        link.symlink_to(parent / "pkg")

        script = (
            "from pathlib import Path\n"
            "try:\n"
            "    Path('/work/hooks/pre-commit').write_text('pwned')\n"
            "    raise SystemExit(2)\n"
            "except OSError:\n"
            "    pass\n"
            "Path('/work/normal.txt').write_text('workspace-write-ok')\n"
        )
        cfg = SandboxConfig(
            command=["/usr/bin/python3", "-c", script],
            bound_dirs=[BoundDirectory(path=link / "src", dest=Path("/work"), readonly=False)],
        )
        for sys_dir in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
            if Path(sys_dir).exists():
                cfg.bound_dirs.append(BoundDirectory(path=Path(sys_dir), readonly=True))
        cfg.network.share_net = False
        cfg.desktop.allow_dbus = False
        cfg.desktop.allow_display = False
        cfg.desktop.allow_audio = False
        apply_git_protection(cfg)

        res = subprocess.run(cfg.build_command(), text=True, capture_output=True, timeout=20)
        assert res.returncode == 0, res.stdout + res.stderr
        assert (hooks / "pre-commit").read_text(encoding="utf-8") == "#!/bin/sh\necho safe\n"
        assert (pkg_src / "normal.txt").read_text(encoding="utf-8") == "workspace-write-ok"


class TestStrictTrustMaterialAndPemKeyScanning:
    """#238: Exclude PEM private keys and unrelated files in BOTH whole-dir and per-entry modes."""

    @pytest.mark.parametrize("with_key_sibling", [False, True])
    def test_excludes_pem_private_key_and_unrelated_files(self, tmp_path, with_key_sibling):
        certs_dir = tmp_path / "etc/ssl/certs"
        certs_dir.mkdir(parents=True)
        (certs_dir / "ca-bundle.crt").write_text(
            "-----BEGIN CERTIFICATE-----\nPUBLIC_CA\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )
        (certs_dir / "12345678.0").symlink_to("ca-bundle.crt")
        (certs_dir / "host-notes.txt").write_text("UNRELATED_HOST_NOTE\n", encoding="utf-8")
        (certs_dir / "client.pem").write_text(
            "-----BEGIN PRIVATE KEY-----\nDUMMY_KEY_MARKER\n-----END PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        if with_key_sibling:
            (certs_dir / "extra.key").write_text("KEY_SIBLING\n", encoding="utf-8")

        paths, diags = inspect_ssl_cert_paths(root=tmp_path)
        assert "/etc/ssl/certs" not in paths
        assert "/etc/ssl/certs/ca-bundle.crt" in paths
        assert "/etc/ssl/certs/12345678.0" in paths
        assert "/etc/ssl/certs/host-notes.txt" not in paths
        assert "/etc/ssl/certs/client.pem" not in paths
        assert "/etc/ssl/certs/extra.key" not in paths
        assert diags

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1" or not shutil.which("bwrap"),
        reason="Set BUI_TEST_NETWORK=1 with bwrap to run live #238 PEM/unrelated trust test",
    )
    @pytest.mark.parametrize("with_key_sibling", [False, True])
    def test_live_bwrap_excludes_pem_private_key_and_unrelated_files(self, tmp_path, with_key_sibling):
        certs_dir = tmp_path / "etc/ssl/certs"
        certs_dir.mkdir(parents=True)
        (certs_dir / "ca-bundle.crt").write_text(
            "-----BEGIN CERTIFICATE-----\nPUBLIC_CA\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )
        (certs_dir / "12345678.0").symlink_to("ca-bundle.crt")
        (certs_dir / "host-notes.txt").write_text("UNRELATED_HOST_NOTE\n", encoding="utf-8")
        (certs_dir / "client.pem").write_text(
            "-----BEGIN PRIVATE KEY-----\nDUMMY_KEY_MARKER\n-----END PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        if with_key_sibling:
            (certs_dir / "extra.key").write_text("KEY_SIBLING\n", encoding="utf-8")

        guest_paths, _ = inspect_ssl_cert_paths(root=tmp_path)
        cmd = ["bwrap", "--unshare-user", "--unshare-net", "--cap-drop", "ALL"]
        for sys_dir in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
            if Path(sys_dir).exists():
                cmd.extend(["--ro-bind", sys_dir, sys_dir])
        for gp in guest_paths:
            cmd.extend(["--ro-bind", str(tmp_path / gp.lstrip("/")), gp])
        script = (
            "from pathlib import Path\n"
            "assert 'PUBLIC_CA' in Path('/etc/ssl/certs/ca-bundle.crt').read_text()\n"
            "assert 'PUBLIC_CA' in Path('/etc/ssl/certs/12345678.0').read_text()\n"
            "assert not Path('/etc/ssl/certs/host-notes.txt').exists()\n"
            "assert not Path('/etc/ssl/certs/client.pem').exists()\n"
            "assert not Path('/etc/ssl/certs/extra.key').exists()\n"
        )
        cmd.extend(["--", "/usr/bin/python3", "-c", script])
        res = subprocess.run(cmd, text=True, capture_output=True, timeout=20)
        assert res.returncode == 0, res.stdout + res.stderr


class TestInterruptedMigrationReversalPreservesRetainedKey:
    """#236: Reversing an interrupted keyring->plaintext migration preserves KEEP and drops DROP."""

    def test_reverse_migration_with_retained_and_removed_key_preserves_keep(self, tmp_path, monkeypatch):
        from bui.core.compartments import (
            get_secrets_path,
            load_compartment_secrets,
            remove_compartment_secret,
        )

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")

        # Provider-level fake matching real secret-tool semantics:
        # `clear` without bui.key deletes ALL entries for media_id;
        # `clear` with bui.key deletes ONLY (media_id, key).
        store: dict[tuple[str, str], bytes] = {}
        fail_next_bulk_clear = {"active": False}
        fail_clear_key: dict[str, str | None] = {"key": None}

        def _search_json(argv: list[str]) -> str:
            attrs: dict[str, str] = {}
            if "a{ss}" in argv:
                pos = argv.index("a{ss}")
                count = int(argv[pos + 1])
                toks = argv[pos + 2 : pos + 2 + 2 * count]
                for i in range(0, len(toks), 2):
                    attrs[toks[i]] = toks[i + 1]
            mid_q = attrs.get("bui.media_id", "")
            key_q = attrs.get("bui.key")
            matched = [
                f"/org/freedesktop/secrets/collection/login/{i}"
                for i, (m, k) in enumerate(sorted(store))
                if m == mid_q and (key_q is None or k == key_q)
            ]
            return json.dumps({"type": "aoao", "data": [matched, []]})

        def _fake_run(argv, *, input=None, text=False, **_kwargs):
            exe = Path(argv[0]).name
            if exe in ("busctl", "gdbus", "dbus-send"):
                if "SearchItems" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=_search_json(argv), stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="b false\n", stderr="")
            cmd = argv[1]
            attrs: dict[str, str] = {}
            idx = 2
            while idx < len(argv):
                if argv[idx].startswith("--"):
                    idx += 1
                    continue
                if idx + 1 < len(argv):
                    attrs[argv[idx]] = argv[idx + 1]
                    idx += 2
                else:
                    break
            mid = attrs.get("bui.media_id", "")
            key = attrs.get("bui.key", "")
            if cmd == "store":
                raw = input.encode("utf-8") if isinstance(input, str) else (input or b"")
                store[(mid, key)] = raw
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            if cmd == "lookup":
                if (mid, key) in store:
                    return subprocess.CompletedProcess(argv, 0, stdout=store[(mid, key)], stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            if cmd == "clear":
                if key:
                    if fail_clear_key["key"] == key:
                        return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"simulated clear error")
                    store.pop((mid, key), None)
                    return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
                if fail_next_bulk_clear["active"]:
                    fail_next_bulk_clear["active"] = False
                    return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"simulated bulk purge error")
                for k_pair in [kp for kp in store if kp[0] == mid]:
                    store.pop(k_pair, None)
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            raise AssertionError(f"Unexpected argv: {argv}")

        base = tmp_path / "comps"
        comp = create_compartment("reversal", policy="untrusted", base_dir=base)
        with (
            patch("bui.core.compartments.secrets.shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("bui.core.compartments.secrets.subprocess.run", side_effect=_fake_run),
        ):
            migrate_compartment_secrets("reversal", "keyring", base_dir=base)
            set_compartment_secret("reversal", "KEEP", "keep-val-123", base_dir=base)
            set_compartment_secret("reversal", "DROP", "drop-val-456", base_dir=base)
            assert (comp.media_id, "KEEP") in store
            assert (comp.media_id, "DROP") in store

            # 1. Interrupt keyring -> plaintext at purge (bulk clear fails AND fallback per-key clear fails)
            fail_next_bulk_clear["active"] = True
            fail_clear_key["key"] = "DROP"
            with pytest.raises(CompartmentError):
                migrate_compartment_secrets("reversal", "plaintext", base_dir=base)
            fail_clear_key["key"] = None

            mid_comp = load_compartment("reversal", base_dir=base)
            assert mid_comp.secrets_backend == "plaintext"
            assert mid_comp.pending_keyring_purge is True
            assert get_secrets_path("reversal", base_dir=base).exists()

            # 2. Remove DROP from plaintext; KEEP remains readable
            remove_compartment_secret("reversal", "DROP", base_dir=base)
            assert load_compartment_secrets("reversal", base_dir=base) == {"KEEP": "keep-val-123"}

            # 3. If clearing stale DROP fails during reversal, plaintext & pending state stay intact
            fail_clear_key["key"] = "DROP"
            with pytest.raises(CompartmentError):
                migrate_compartment_secrets("reversal", "keyring", base_dir=base)
            fail_clear_key["key"] = None
            assert get_secrets_path("reversal", base_dir=base).exists()
            assert load_compartment("reversal", base_dir=base).pending_keyring_purge is True
            assert load_compartment_secrets("reversal", base_dir=base) == {"KEEP": "keep-val-123"}

            # 4. Retry reversal to keyring -> KEEP preserved, DROP deleted, plaintext removed!
            keys = migrate_compartment_secrets("reversal", "keyring", base_dir=base)
            assert keys == ["KEEP"]
            final_comp = load_compartment("reversal", base_dir=base)
            assert final_comp.secrets_backend == "keyring"
            assert final_comp.pending_keyring_purge is False
            assert final_comp.pending_keyring_purge_keys == []
            assert not get_secrets_path("reversal", base_dir=base).exists()
            assert store == {(comp.media_id, "KEEP"): b"keep-val-123"}
            assert load_compartment_secrets("reversal", base_dir=base) == {"KEEP": "keep-val-123"}


class TestPauseResumePersistentDrainAndCliPartialUnexpose:
    """#231: Timed-out pause drain stays incomplete across resume; CLI/lifecycle surface partial outcomes."""

    def test_timed_out_pause_drain_remains_incomplete_across_successful_resume(self, tmp_path):
        async def _run():
            ctl_sock = tmp_path / "fwd231_drain.sock"
            net_sock = tmp_path / "net231_drain.sock"
            net_sock.write_text("")
            srv = HostPortForwarderServer(
                control_socket=ctl_sock,
                net_socket=net_sock,
                exit_when_empty=False,
                shutdown_timeout=0.06,
            )
            serve_task = asyncio.create_task(srv.serve())
            for _ in range(50):
                if ctl_sock.exists():
                    break
                await asyncio.sleep(0.01)

            async def _req(payload: dict) -> dict:
                r, w = await asyncio.open_unix_connection(str(ctl_sock))
                w.write((json.dumps(payload) + "\n").encode())
                await w.drain()
                raw = await r.readline()
                w.close()
                return json.loads(raw.decode())

            release_old = asyncio.Event()
            try:
                for _ in range(5):
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                        probe.bind(("127.0.0.1", 0))
                        cand = probe.getsockname()[1]
                    resp = await _req({"cmd": "expose", "sandbox_port": 9101, "host_port": cand})
                    if resp.get("ok"):
                        break
                assert resp["ok"] is True
                entry = next(iter(srv._forwards.values()))

                async def _stubborn_relay():
                    try:
                        await asyncio.sleep(10)
                    except asyncio.CancelledError:
                        await release_old.wait()

                t = asyncio.create_task(_stubborn_relay())
                entry.active_tasks.add(t)
                t.add_done_callback(entry.active_tasks.discard)

                pause_resp = await _req({"cmd": "pause"})
                assert pause_resp["ok"] is True
                assert pause_resp["incomplete"] is True

                # Resume succeeds in rebinding the listener while the old draining task is still alive
                resume_resp = await _req({"cmd": "resume"})
                assert resume_resp["ok"] is True
                assert resume_resp["suspended"] is False
                assert resume_resp["incomplete"] is True, (
                    f"Resume cleared incomplete while old task was still draining: {resume_resp}"
                )
                assert (await _req({"cmd": "status"}))["incomplete"] is True

                # Once the old draining task finally finishes, status clears incomplete to False
                release_old.set()
                await asyncio.wait_for(t, timeout=1.0)
                await asyncio.sleep(0.02)
                assert (await _req({"cmd": "status"}))["incomplete"] is False
            finally:
                release_old.set()
                srv._stop_event.set()
                await serve_task

        asyncio.run(_run())

    def test_cli_unexpose_and_lifecycle_surface_incomplete_forwarder_outcomes(self, tmp_path, capsys):
        import argparse
        from bui.cli.net import _cmd_unexpose
        from bui.core.runtime.lifecycle import _suspend_forwarder_best_effort

        inst = RunningInstance(
            instance_id="p231",
            compartment="dev",
            command=["app"],
            root_pid=12345,
            network_mode="full",
        )
        args = argparse.Namespace(port=9001, persist=False)
        incomplete_removed = [
            {
                "sandbox_port": 9001,
                "host_port": 9001,
                "incomplete": True,
                "drain_error": "Timed out draining active connections",
            }
        ]
        with patch("bui.cli.net.unexpose_instance_port", return_value=incomplete_removed):
            with pytest.raises(SystemExit) as exc_info:
                _cmd_unexpose([inst], args, running_dir=tmp_path, base_dir=tmp_path)
        assert exc_info.value.code == 2
        captured = capsys.readouterr()
        assert "stopped 1 live forward" in captured.out
        assert "Timed out draining active connections" in captured.err

        # Lifecycle helper surfaces partial resume outcome instead of silently discarding it
        partial_resp = {
            "ok": True,
            "incomplete": True,
            "forwards": [{"host_label": "127.0.0.1:9001", "rebind_error": "Address already in use"}],
        }
        with patch("bui.core.net.port_forwarder.suspend_instance_forwarder", return_value=partial_resp):
            got = _suspend_forwarder_best_effort("p231", paused=False, running_dir=tmp_path)
        assert got == partial_resp
        err = capsys.readouterr().err
        assert "completed partially" in err and "Address already in use" in err


# =============================================================================
# Final 3 verification regressions (#238 includes + DER, #236 commit fail, #231 pause recovery + unreachable sock)
# =============================================================================


class TestOpensslIncludeAndBinaryDerKeyRejection:
    """#238: .include cannot re-admit private keys/unrelated files; DER private keys are rejected."""

    def test_openssl_include_rejects_pem_private_key_and_unrelated_text_while_keeping_crypto_policy(self, tmp_path):
        certs_dir = tmp_path / "etc/ssl/certs"
        certs_dir.mkdir(parents=True)
        (certs_dir / "ca-bundle.crt").write_text(
            "-----BEGIN CERTIFICATE-----\nPUBLIC_CA\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )
        (certs_dir / "12345678.0").symlink_to("ca-bundle.crt")
        (certs_dir / "host-notes.txt").write_text("UNRELATED_HOST_NOTE\n", encoding="utf-8")
        (certs_dir / "client.pem").write_text(
            "-----BEGIN PRIVATE KEY-----\nDUMMY_KEY_MARKER\n-----END PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        cp_dir = tmp_path / "etc/crypto-policies/back-ends"
        cp_dir.mkdir(parents=True)
        (cp_dir / "opensslcnf.config").write_text("MinProtocol = TLSv1.2\n", encoding="utf-8")

        (tmp_path / "etc/ssl/openssl.cnf").write_text(
            ".include /etc/ssl/certs/client.pem\n"
            ".include /etc/ssl/certs/host-notes.txt\n"
            ".include /etc/crypto-policies/back-ends/opensslcnf.config\n",
            encoding="utf-8",
        )

        paths, diags = inspect_ssl_cert_paths(root=tmp_path)
        assert "/etc/ssl/certs/ca-bundle.crt" in paths
        assert "/etc/ssl/certs/12345678.0" in paths
        assert "/etc/ssl/openssl.cnf" in paths
        assert "/etc/crypto-policies/back-ends/opensslcnf.config" in paths
        assert "/etc/ssl/certs/client.pem" not in paths
        assert "/etc/ssl/certs/host-notes.txt" not in paths
        assert diags

    @pytest.mark.skipif(not shutil.which("openssl"), reason="openssl binary required for DER test")
    @pytest.mark.parametrize("with_key_sibling", [False, True])
    def test_binary_der_private_key_rejected_while_public_der_cert_and_ca_bundle_allowed(self, tmp_path, with_key_sibling):
        certs_dir = tmp_path / "etc/ssl/certs"
        certs_dir.mkdir(parents=True)
        (certs_dir / "ca-bundle.crt").write_text(
            "-----BEGIN CERTIFICATE-----\nPUBLIC_CA\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )
        (certs_dir / "12345678.0").symlink_to("ca-bundle.crt")

        # Generate a disposable binary DER private key AND a valid binary DER public cert
        der_key = certs_dir / "secret.der"
        pem_key = tmp_path / "tmp.key"
        der_cert = certs_dir / "public-ca.der"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(pem_key)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(pem_key), "-outform", "DER", "-out", str(der_key)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "openssl", "req", "-x509", "-key", str(pem_key), "-days", "1",
                "-subj", "/CN=TestCA", "-outform", "DER", "-out", str(der_cert),
            ],
            check=True,
            capture_output=True,
        )
        if with_key_sibling:
            (certs_dir / "extra.key").write_text("SIBLING\n", encoding="utf-8")

        paths, diags = inspect_ssl_cert_paths(root=tmp_path)
        assert "/etc/ssl/certs" not in paths
        assert "/etc/ssl/certs/ca-bundle.crt" in paths
        assert "/etc/ssl/certs/12345678.0" in paths
        assert "/etc/ssl/certs/public-ca.der" in paths
        assert "/etc/ssl/certs/secret.der" not in paths
        assert "/etc/ssl/certs/extra.key" not in paths
        assert diags

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1"
        or not shutil.which("bwrap")
        or not shutil.which("openssl"),
        reason="Set BUI_TEST_NETWORK=1 with bwrap and openssl to run live #238 include+DER test",
    )
    def test_live_bwrap_blocks_include_bypass_and_der_private_key(self, tmp_path):
        certs_dir = tmp_path / "etc/ssl/certs"
        certs_dir.mkdir(parents=True)
        (certs_dir / "ca-bundle.crt").write_text(
            "-----BEGIN CERTIFICATE-----\nPUBLIC_CA\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )
        (certs_dir / "12345678.0").symlink_to("ca-bundle.crt")
        (certs_dir / "host-notes.txt").write_text("UNRELATED\n", encoding="utf-8")
        (certs_dir / "client.pem").write_text(
            "-----BEGIN PRIVATE KEY-----\nDUMMY_KEY\n-----END PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        pem_key = tmp_path / "tmp.key"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(pem_key)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", str(pem_key), "-outform", "DER", "-out", str(certs_dir / "secret.der")],
            check=True,
            capture_output=True,
        )
        cp_dir = tmp_path / "etc/crypto-policies/back-ends"
        cp_dir.mkdir(parents=True)
        (cp_dir / "opensslcnf.config").write_text("MinProtocol = TLSv1.2\n", encoding="utf-8")
        (tmp_path / "etc/ssl/openssl.cnf").write_text(
            ".include /etc/ssl/certs/client.pem\n"
            ".include /etc/ssl/certs/host-notes.txt\n"
            ".include /etc/ssl/certs/secret.der\n"
            ".include /etc/crypto-policies/back-ends/opensslcnf.config\n",
            encoding="utf-8",
        )

        guest_paths, _ = inspect_ssl_cert_paths(root=tmp_path)
        cmd = ["bwrap", "--unshare-user", "--unshare-net", "--cap-drop", "ALL"]
        for sys_dir in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
            if Path(sys_dir).exists():
                cmd.extend(["--ro-bind", sys_dir, sys_dir])
        for gp in guest_paths:
            cmd.extend(["--ro-bind", str(tmp_path / gp.lstrip("/")), gp])
        script = (
            "from pathlib import Path\n"
            "assert 'PUBLIC_CA' in Path('/etc/ssl/certs/ca-bundle.crt').read_text()\n"
            "assert 'PUBLIC_CA' in Path('/etc/ssl/certs/12345678.0').read_text()\n"
            "assert 'MinProtocol' in Path('/etc/crypto-policies/back-ends/opensslcnf.config').read_text()\n"
            "for blocked in ('/etc/ssl/certs/client.pem', '/etc/ssl/certs/host-notes.txt', '/etc/ssl/certs/secret.der'):\n"
            "    assert not Path(blocked).exists(), f'leaked {blocked}'\n"
        )
        cmd.extend(["--", "/usr/bin/python3", "-c", script])
        res = subprocess.run(cmd, text=True, capture_output=True, timeout=20)
        assert res.returncode == 0, res.stdout + res.stderr


class TestKeyringCommitFailureRecovery:
    """#236: Failed metadata commit during plaintext->keyring migration leaves no orphan provider records."""

    @pytest.mark.parametrize("recovery_path", ["destroy", "drop_and_retry"])
    def test_failed_metadata_commit_reconciles_provider_on_destroy_and_retry(
        self, tmp_path, monkeypatch, recovery_path
    ):
        from bui.core.compartments import (
            get_secrets_path,
            load_compartment_secrets,
            remove_compartment_secret,
        )
        from bui.core.compartments import secrets as secrets_mod

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")

        store: dict[tuple[str, str], bytes] = {}
        fail_clear = {"active": False}

        def _search_json(argv: list[str]) -> str:
            attrs: dict[str, str] = {}
            if "a{ss}" in argv:
                pos = argv.index("a{ss}")
                count = int(argv[pos + 1])
                toks = argv[pos + 2 : pos + 2 + 2 * count]
                for i in range(0, len(toks), 2):
                    attrs[toks[i]] = toks[i + 1]
            mid_q = attrs.get("bui.media_id", "")
            key_q = attrs.get("bui.key")
            matched = [
                f"/org/freedesktop/secrets/collection/login/{i}"
                for i, (m, k) in enumerate(sorted(store))
                if m == mid_q and (key_q is None or k == key_q)
            ]
            return json.dumps({"type": "aoao", "data": [matched, []]})

        def _fake_run(argv, *, input=None, text=False, **_kwargs):
            exe = Path(argv[0]).name
            if exe in ("busctl", "gdbus", "dbus-send"):
                if "SearchItems" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=_search_json(argv), stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="b false\n", stderr="")
            cmd = argv[1]
            attrs: dict[str, str] = {}
            idx = 2
            while idx < len(argv):
                if argv[idx].startswith("--"):
                    idx += 1
                    continue
                if idx + 1 < len(argv):
                    attrs[argv[idx]] = argv[idx + 1]
                    idx += 2
                else:
                    break
            mid = attrs.get("bui.media_id", "")
            key = attrs.get("bui.key", "")
            if cmd == "store":
                raw = input.encode("utf-8") if isinstance(input, str) else (input or b"")
                store[(mid, key)] = raw
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            if cmd == "lookup":
                if (mid, key) in store:
                    return subprocess.CompletedProcess(argv, 0, stdout=store[(mid, key)], stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            if cmd == "clear":
                if fail_clear["active"]:
                    return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"simulated rollback clear outage")
                if key:
                    store.pop((mid, key), None)
                else:
                    for kp in [p for p in store if p[0] == mid]:
                        store.pop(kp, None)
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            raise AssertionError(f"Unexpected argv: {argv}")

        base = tmp_path / "comps"
        comp = create_compartment("commitfail", policy="untrusted", base_dir=base)
        set_compartment_secret("commitfail", "KEEP", "keep-v1", base_dir=base)
        set_compartment_secret("commitfail", "DROP", "drop-v1", base_dir=base)

        real_persist = secrets_mod._persist_compartment_meta

        def _fail_on_keyring_commit(c, *, base_dir=None):
            if c.secrets_backend == "keyring":
                # Also simulate inability to clear during rollback (e.g. crash/outage right after store)
                # so both provider records remain present and must be reconciled from durable metadata!
                fail_clear["active"] = True
                raise CompartmentError("simulated metadata commit failure")
            return real_persist(c, base_dir=base_dir)

        with (
            patch("bui.core.compartments.secrets.shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("bui.core.compartments.secrets.subprocess.run", side_effect=_fake_run),
        ):
            with patch("bui.core.compartments.secrets._persist_compartment_meta", side_effect=_fail_on_keyring_commit):
                with pytest.raises(CompartmentError, match="simulated metadata commit failure"):
                    migrate_compartment_secrets("commitfail", "keyring", base_dir=base)

            fail_clear["active"] = False
            reloaded = load_compartment("commitfail", base_dir=base)
            assert reloaded.secrets_backend == "plaintext"
            assert reloaded.pending_keyring_purge is True
            assert sorted(reloaded.pending_keyring_purge_keys) == ["DROP", "KEEP"]
            assert get_secrets_path("commitfail", base_dir=base).exists()
            assert store == {
                (comp.media_id, "KEEP"): b"keep-v1",
                (comp.media_id, "DROP"): b"drop-v1",
            }

            if recovery_path == "destroy":
                destroy_compartment("commitfail", base_dir=base)
                assert not (base / "commitfail").exists()
                assert store == {}, f"Destroy leaked provider records: {store}"
            else:
                remove_compartment_secret("commitfail", "DROP", base_dir=base)
                keys = migrate_compartment_secrets("commitfail", "keyring", base_dir=base)
                assert keys == ["KEEP"]
                assert store == {(comp.media_id, "KEEP"): b"keep-v1"}
                assert load_compartment_secrets("commitfail", base_dir=base) == {"KEEP": "keep-v1"}
                assert not get_secrets_path("commitfail", base_dir=base).exists()
                final = load_compartment("commitfail", base_dir=base)
                assert final.pending_keyring_purge is False
                assert final.pending_keyring_purge_keys == []


class TestPausedDrainRecoveryAndUnreachableForwarder:
    """#231: Status clears incomplete after delayed drain finishes while paused; unreachable socket warns."""

    def test_status_clears_incomplete_while_staying_paused_after_delayed_relay_exits(self, tmp_path):
        async def _run():
            ctl_sock = tmp_path / "fwd231_stay_paused.sock"
            net_sock = tmp_path / "net231_stay_paused.sock"
            net_sock.write_text("")
            srv = HostPortForwarderServer(
                control_socket=ctl_sock,
                net_socket=net_sock,
                exit_when_empty=False,
                shutdown_timeout=0.06,
            )
            serve_task = asyncio.create_task(srv.serve())
            for _ in range(50):
                if ctl_sock.exists():
                    break
                await asyncio.sleep(0.01)

            async def _req(payload: dict) -> dict:
                r, w = await asyncio.open_unix_connection(str(ctl_sock))
                w.write((json.dumps(payload) + "\n").encode())
                await w.drain()
                raw = await r.readline()
                w.close()
                return json.loads(raw.decode())

            release_old = asyncio.Event()
            try:
                for _ in range(5):
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                        probe.bind(("127.0.0.1", 0))
                        cand = probe.getsockname()[1]
                    resp = await _req({"cmd": "expose", "sandbox_port": 9102, "host_port": cand})
                    if resp.get("ok"):
                        break
                assert resp["ok"] is True
                entry = next(iter(srv._forwards.values()))

                async def _delayed_relay():
                    try:
                        await asyncio.sleep(10)
                    except asyncio.CancelledError:
                        await release_old.wait()

                t = asyncio.create_task(_delayed_relay())
                entry.active_tasks.add(t)
                t.add_done_callback(entry.active_tasks.discard)

                pause_resp = await _req({"cmd": "pause"})
                assert pause_resp["ok"] is True
                assert pause_resp["suspended"] is True
                assert pause_resp["incomplete"] is True

                # Release the delayed relay WITHOUT resuming — status must clear incomplete=False while still paused!
                release_old.set()
                await asyncio.wait_for(t, timeout=1.0)
                await asyncio.sleep(0.02)

                st1 = await _req({"cmd": "status"})
                st2 = await _req({"cmd": "status"})
                for st in (st1, st2):
                    assert st["paused"] is True
                    assert st["forwards"][0]["active_connections"] == 0
                    assert st["incomplete"] is False, f"Stale incomplete while paused: {st}"
            finally:
                release_old.set()
                srv._stop_event.set()
                await serve_task

        asyncio.run(_run())

    def test_unreachable_forwarder_socket_raises_and_warns_in_lifecycle(self, tmp_path, capsys):
        from bui.core.net.port_forwarder import (
            PortForwardError,
            get_port_forward_socket_path,
            suspend_instance_forwarder,
        )
        from bui.core.runtime.lifecycle import _suspend_forwarder_best_effort

        # Absent socket -> None, no warning
        assert suspend_instance_forwarder("absent231", paused=True, running_dir=tmp_path) is None
        assert _suspend_forwarder_best_effort("absent231", paused=True, running_dir=tmp_path) is None
        assert capsys.readouterr().err == ""

        # Existing Unix socket with NO listener -> real client raises PortForwardError, lifecycle warns!
        dead_sock_path = get_port_forward_socket_path("dead231", running_dir=tmp_path)
        dead_sock_path.parent.mkdir(parents=True, exist_ok=True)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.bind(str(dead_sock_path))
        finally:
            s.close()
        assert dead_sock_path.exists()

        with pytest.raises(PortForwardError):
            suspend_instance_forwarder("dead231", paused=True, running_dir=tmp_path)

        got = _suspend_forwarder_best_effort("dead231", paused=True, running_dir=tmp_path)
        assert got is None
        err = capsys.readouterr().err
        assert "Failed to pause live port forwarder" in err and "dead231" in err


# =============================================================================
# Final 2 verification regressions (#238 binary cacerts stores, #236 store timeout)
# =============================================================================


class TestBinaryCacertsStoreOmission:
    """#238: Unverified binary stores named cacerts / cacerts.bin are never admitted."""

    @pytest.mark.skipif(not shutil.which("openssl"), reason="openssl required to generate synthetic DER key")
    @pytest.mark.parametrize("store_name", ["cacerts", "cacerts.bin"])
    @pytest.mark.parametrize("with_sibling_note", [False, True])
    def test_unverified_binary_cacerts_and_cacerts_bin_excluded_in_both_mount_paths(
        self, tmp_path, store_name, with_sibling_note
    ):
        certs_dir = tmp_path / "etc/ssl/certs"
        java_dir = certs_dir / "java"
        java_dir.mkdir(parents=True)
        (certs_dir / "ca-bundle.crt").write_text(
            "-----BEGIN CERTIFICATE-----\nPUBLIC_CA\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )
        (certs_dir / "12345678.0").symlink_to("ca-bundle.crt")

        # Generate a disposable EC DER private key and store it as cacerts / cacerts.bin
        pem_key = tmp_path / "ec.key"
        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(pem_key)],
            check=True,
            capture_output=True,
        )
        der_key_bytes = subprocess.check_output(
            ["openssl", "pkey", "-in", str(pem_key), "-outform", "DER"],
        )
        (java_dir / store_name).write_bytes(der_key_bytes)
        if with_sibling_note:
            (certs_dir / "notes.txt").write_text("SIBLING_NOTE\n", encoding="utf-8")

        paths, diags = inspect_ssl_cert_paths(root=tmp_path)
        assert "/etc/ssl/certs" not in paths
        assert "/etc/ssl/certs/java" not in paths
        assert f"/etc/ssl/certs/java/{store_name}" not in paths
        assert "/etc/ssl/certs/notes.txt" not in paths
        assert "/etc/ssl/certs/ca-bundle.crt" in paths
        assert "/etc/ssl/certs/12345678.0" in paths
        assert diags

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1"
        or not shutil.which("bwrap")
        or not shutil.which("openssl"),
        reason="Set BUI_TEST_NETWORK=1 with bwrap and openssl to run live #238 binary cacerts test",
    )
    @pytest.mark.parametrize("store_name", ["cacerts", "cacerts.bin"])
    def test_live_bwrap_omits_binary_cacerts_private_key_store(self, tmp_path, store_name):
        certs_dir = tmp_path / "etc/ssl/certs"
        java_dir = certs_dir / "java"
        java_dir.mkdir(parents=True)
        (certs_dir / "ca-bundle.crt").write_text(
            "-----BEGIN CERTIFICATE-----\nPUBLIC_CA\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )
        (certs_dir / "12345678.0").symlink_to("ca-bundle.crt")
        pem_key = tmp_path / "ec.key"
        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(pem_key)],
            check=True,
            capture_output=True,
        )
        der_key_bytes = subprocess.check_output(
            ["openssl", "pkey", "-in", str(pem_key), "-outform", "DER"],
        )
        (java_dir / store_name).write_bytes(der_key_bytes)

        guest_paths, _ = inspect_ssl_cert_paths(root=tmp_path)
        cmd = ["bwrap", "--unshare-user", "--unshare-net", "--cap-drop", "ALL"]
        for sys_dir in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
            if Path(sys_dir).exists():
                cmd.extend(["--ro-bind", sys_dir, sys_dir])
        for gp in guest_paths:
            cmd.extend(["--ro-bind", str(tmp_path / gp.lstrip("/")), gp])
        script = (
            "from pathlib import Path\n"
            "assert 'PUBLIC_CA' in Path('/etc/ssl/certs/ca-bundle.crt').read_text()\n"
            "assert 'PUBLIC_CA' in Path('/etc/ssl/certs/12345678.0').read_text()\n"
            f"assert not Path('/etc/ssl/certs/java/{store_name}').exists()\n"
        )
        cmd.extend(["--", "/usr/bin/python3", "-c", script])
        res = subprocess.run(cmd, text=True, capture_output=True, timeout=20)
        assert res.returncode == 0, res.stdout + res.stderr


class TestKeyringStoreTimeoutRollbackAndRecovery:
    """#236: Uncertain store (saved before TimeoutExpired) is rolled back or kept pending for destroy & retry."""

    @pytest.mark.parametrize("rollback_clear_fails", [False, True])
    @pytest.mark.parametrize("recovery_path", ["destroy", "drop_and_retry"])
    def test_store_saves_then_times_out_never_leaks_drop_on_destroy_or_edited_retry(
        self, tmp_path, monkeypatch, rollback_clear_fails, recovery_path
    ):
        from bui.core.compartments import (
            get_secrets_path,
            load_compartment_secrets,
            remove_compartment_secret,
        )

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")

        store: dict[tuple[str, str], bytes] = {}
        timeout_once = {"active": True}
        block_clear = {"active": False}

        def _search_json(argv: list[str]) -> str:
            attrs: dict[str, str] = {}
            if "a{ss}" in argv:
                pos = argv.index("a{ss}")
                count = int(argv[pos + 1])
                toks = argv[pos + 2 : pos + 2 + 2 * count]
                for i in range(0, len(toks), 2):
                    attrs[toks[i]] = toks[i + 1]
            mid_q = attrs.get("bui.media_id", "")
            key_q = attrs.get("bui.key")
            matched = [
                f"/org/freedesktop/secrets/collection/login/{i}"
                for i, (m, k) in enumerate(sorted(store))
                if m == mid_q and (key_q is None or k == key_q)
            ]
            return json.dumps({"type": "aoao", "data": [matched, []]})

        def _fake_run(argv, *, input=None, text=False, **_kwargs):
            exe = Path(argv[0]).name
            if exe in ("busctl", "gdbus", "dbus-send"):
                if "SearchItems" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=_search_json(argv), stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="b false\n", stderr="")
            cmd = argv[1]
            attrs: dict[str, str] = {}
            idx = 2
            while idx < len(argv):
                if argv[idx].startswith("--"):
                    idx += 1
                    continue
                if idx + 1 < len(argv):
                    attrs[argv[idx]] = argv[idx + 1]
                    idx += 2
                else:
                    break
            mid = attrs.get("bui.media_id", "")
            key = attrs.get("bui.key", "")
            if cmd == "store":
                raw = input.encode("utf-8") if isinstance(input, str) else (input or b"")
                store[(mid, key)] = raw
                if key == "DROP" and timeout_once["active"]:
                    timeout_once["active"] = False
                    if rollback_clear_fails:
                        block_clear["active"] = True
                    raise subprocess.TimeoutExpired(argv, timeout=10.0)
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            if cmd == "lookup":
                if (mid, key) in store:
                    return subprocess.CompletedProcess(argv, 0, stdout=store[(mid, key)], stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            if cmd == "clear":
                if block_clear["active"]:
                    return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"simulated rollback outage")
                if key:
                    store.pop((mid, key), None)
                else:
                    for kp in [p for p in store if p[0] == mid]:
                        store.pop(kp, None)
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            raise AssertionError(f"Unexpected argv: {argv}")

        base = tmp_path / "comps"
        comp = create_compartment("timeout236", policy="untrusted", base_dir=base)
        set_compartment_secret("timeout236", "DROP", "drop-val", base_dir=base)
        set_compartment_secret("timeout236", "KEEP", "keep-val", base_dir=base)

        with (
            patch("bui.core.compartments.secrets.shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("bui.core.compartments.secrets.subprocess.run", side_effect=_fake_run),
        ):
            with pytest.raises(CompartmentError):
                migrate_compartment_secrets("timeout236", "keyring", base_dir=base)

            block_clear["active"] = False
            reloaded = load_compartment("timeout236", base_dir=base)
            assert reloaded.secrets_backend == "plaintext"
            assert get_secrets_path("timeout236", base_dir=base).exists()
            if rollback_clear_fails:
                # Rollback couldn't clear DROP -> DROP MUST remain tracked as pending!
                assert reloaded.pending_keyring_purge is True
                assert "DROP" in reloaded.pending_keyring_purge_keys
                assert (comp.media_id, "DROP") in store
            else:
                # Rollback cleared DROP and verified absence -> provider is already clean!
                assert store == {}
                assert reloaded.pending_keyring_purge is False

            if recovery_path == "destroy":
                destroy_compartment("timeout236", base_dir=base)
                assert not (base / "timeout236").exists()
                assert store == {}, f"Destroy leaked provider records: {store}"
            else:
                remove_compartment_secret("timeout236", "DROP", base_dir=base)
                keys = migrate_compartment_secrets("timeout236", "keyring", base_dir=base)
                assert keys == ["KEEP"]
                assert store == {(comp.media_id, "KEEP"): b"keep-val"}
                assert load_compartment_secrets("timeout236", base_dir=base) == {"KEEP": "keep-val"}
                assert not get_secrets_path("timeout236", base_dir=base).exists()
                final = load_compartment("timeout236", base_dir=base)
                assert final.pending_keyring_purge is False
                assert final.pending_keyring_purge_keys == []


# =============================================================================
# Final #236 lifecycle regressions (libsecret no-match exit 1 + ordinary edit failures)
# =============================================================================


class TestKeyringClearNoMatchAndEmptyLifecycle:
    """#236: Real libsecret `clear` exit 1 + empty stderr on 0 matches must not break empty keyring lifecycles."""

    def test_empty_keyring_create_clone_destroy_roundtrip_and_orphan_purge(self, tmp_path, monkeypatch):
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")

        store: dict[tuple[str, str], bytes] = {}
        state = {"locked": False, "unavailable": False}

        def _libsecret_run(argv, *, input=None, text=False, **_kwargs):
            exe = Path(argv[0]).name
            if exe in ("busctl", "gdbus", "dbus-send"):
                if state["unavailable"]:
                    return subprocess.CompletedProcess(
                        argv, 1, stdout="", stderr="org.freedesktop.DBus.Error.ServiceUnknown"
                    )
                if "SearchItems" in argv:
                    attrs_q: dict[str, str] = {}
                    if "a{ss}" in argv:
                        pos = argv.index("a{ss}")
                        cnt = int(argv[pos + 1])
                        toks = argv[pos + 2 : pos + 2 + 2 * cnt]
                        for i in range(0, len(toks), 2):
                            attrs_q[toks[i]] = toks[i + 1]
                    mid_q = attrs_q.get("bui.media_id", "")
                    key_q = attrs_q.get("bui.key")
                    matched = [
                        f"/org/freedesktop/secrets/collection/login/{i}"
                        for i, (m, k) in enumerate(sorted(store))
                        if m == mid_q and (key_q is None or k == key_q)
                    ]
                    out_arr = [[], matched] if state["locked"] else [matched, []]
                    return subprocess.CompletedProcess(
                        argv, 0, stdout=json.dumps({"type": "aoao", "data": out_arr}), stderr=""
                    )
                return subprocess.CompletedProcess(
                    argv, 0, stdout="b true\n" if state["locked"] else "b false\n", stderr=""
                )
            cmd = argv[1]
            attrs: dict[str, str] = {}
            idx = 2
            while idx < len(argv):
                if argv[idx].startswith("--"):
                    idx += 1
                    continue
                if idx + 1 < len(argv):
                    attrs[argv[idx]] = argv[idx + 1]
                    idx += 2
                else:
                    break
            mid = attrs.get("bui.media_id", "")
            key = attrs.get("bui.key", "")
            if cmd == "store":
                raw = input.encode("utf-8") if isinstance(input, str) else (input or b"")
                store[(mid, key)] = raw
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            if cmd == "lookup":
                if (mid, key) in store:
                    return subprocess.CompletedProcess(argv, 0, stdout=store[(mid, key)], stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            if cmd == "clear":
                # Match real libsecret 0.21.8.2: exit 0 when >=1 item removed, exit 1 + empty stderr when 0 match!
                if key:
                    if (mid, key) in store:
                        store.pop((mid, key))
                        return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
                    return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
                matching = [kp for kp in store if kp[0] == mid]
                if matching:
                    for kp in matching:
                        store.pop(kp)
                    return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            raise AssertionError(f"Unexpected argv: {argv}")

        base = tmp_path / "comps"
        with (
            patch("bui.core.compartments.secrets.shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("bui.core.compartments.secrets.subprocess.run", side_effect=_libsecret_run),
        ):
            # 1. Create empty keyring compartment, clone it, destroy both
            create_compartment("empty-kr", policy="untrusted", secrets_backend="keyring", base_dir=base)
            clone_compartment("empty-kr", "empty-kr-clone", copy_home=False, base_dir=base)
            destroy_compartment("empty-kr-clone", base_dir=base)
            destroy_compartment("empty-kr", base_dir=base)
            assert not (base / "empty-kr").exists()
            assert not (base / "empty-kr-clone").exists()

            # 2. Empty plaintext -> keyring -> plaintext round-trip leaves pending_keyring_purge=False
            create_compartment("empty-rt", policy="untrusted", base_dir=base)
            assert migrate_compartment_secrets("empty-rt", "keyring", base_dir=base) == []
            assert migrate_compartment_secrets("empty-rt", "plaintext", base_dir=base) == []
            reloaded = load_compartment("empty-rt", base_dir=base)
            assert reloaded.secrets_backend == "plaintext"
            assert reloaded.pending_keyring_purge is False

            # 3. Orphan record in provider for empty keyring compartment is STILL purged on destroy
            orphan_comp = create_compartment("orphan-kr", policy="untrusted", secrets_backend="keyring", base_dir=base)
            store[(orphan_comp.media_id, "STALE_ORPHAN")] = b"secret"
            destroy_compartment("orphan-kr", base_dir=base)
            assert not (base / "orphan-kr").exists()
            assert store == {}

            # 4. Locked or unavailable provider STILL fails closed (never mistaken for no-match)
            create_compartment("locked-kr", policy="untrusted", secrets_backend="keyring", base_dir=base)
            state["locked"] = True
            with pytest.raises(CompartmentError):
                destroy_compartment("locked-kr", base_dir=base)
            assert (base / "locked-kr").exists()
            state["locked"] = False
            state["unavailable"] = True
            with pytest.raises(CompartmentError):
                destroy_compartment("locked-kr", base_dir=base)
            assert (base / "locked-kr").exists()


class TestKeyringOrdinaryEditFailureRecovery:
    """#236: Ordinary keyring add/rotate/remove edits recover cleanly from timeouts & metadata failures."""

    def test_add_rotate_and_remove_keyring_failure_recovery(self, tmp_path, monkeypatch):
        from bui.core.compartments import (
            list_compartment_secret_keys,
            load_compartment_secrets,
            remove_compartment_secret,
        )
        from bui.core.compartments import secrets as secrets_mod

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")

        store: dict[tuple[str, str], bytes] = {}
        inject: dict[str, object] = {
            "store_timeout_key": None,
            "clear_timeout_key": None,
            "fail_clear_key": None,
        }

        def _search_json(argv: list[str]) -> str:
            attrs: dict[str, str] = {}
            if "a{ss}" in argv:
                pos = argv.index("a{ss}")
                count = int(argv[pos + 1])
                toks = argv[pos + 2 : pos + 2 + 2 * count]
                for i in range(0, len(toks), 2):
                    attrs[toks[i]] = toks[i + 1]
            mid_q = attrs.get("bui.media_id", "")
            key_q = attrs.get("bui.key")
            matched = [
                f"/org/freedesktop/secrets/collection/login/{i}"
                for i, (m, k) in enumerate(sorted(store))
                if m == mid_q and (key_q is None or k == key_q)
            ]
            return json.dumps({"type": "aoao", "data": [matched, []]})

        def _fake_run(argv, *, input=None, text=False, **_kwargs):
            exe = Path(argv[0]).name
            if exe in ("busctl", "gdbus", "dbus-send"):
                if "SearchItems" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=_search_json(argv), stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="b false\n", stderr="")
            cmd = argv[1]
            attrs: dict[str, str] = {}
            idx = 2
            while idx < len(argv):
                if argv[idx].startswith("--"):
                    idx += 1
                    continue
                if idx + 1 < len(argv):
                    attrs[argv[idx]] = argv[idx + 1]
                    idx += 2
                else:
                    break
            mid = attrs.get("bui.media_id", "")
            key = attrs.get("bui.key", "")
            if cmd == "store":
                raw = input.encode("utf-8") if isinstance(input, str) else (input or b"")
                store[(mid, key)] = raw
                if inject["store_timeout_key"] == key:
                    inject["store_timeout_key"] = None
                    raise subprocess.TimeoutExpired(argv, timeout=10.0)
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            if cmd == "lookup":
                if (mid, key) in store:
                    return subprocess.CompletedProcess(argv, 0, stdout=store[(mid, key)], stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            if cmd == "clear":
                if inject["clear_timeout_key"] == key:
                    inject["clear_timeout_key"] = None
                    raise subprocess.TimeoutExpired(argv, timeout=10.0)
                if inject["fail_clear_key"] == key:
                    return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"simulated clear error")
                if key:
                    if (mid, key) in store:
                        store.pop((mid, key))
                        return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
                    return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
                matching = [kp for kp in store if kp[0] == mid]
                if matching:
                    for kp in matching:
                        store.pop(kp)
                    return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            raise AssertionError(f"Unexpected argv: {argv}")

        base = tmp_path / "comps"
        comp = create_compartment("edit236", policy="untrusted", secrets_backend="keyring", base_dir=base)
        with (
            patch("bui.core.compartments.secrets.shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("bui.core.compartments.secrets.subprocess.run", side_effect=_fake_run),
        ):
            set_compartment_secret("edit236", "KEEP", "keep-v1", base_dir=base)

            # 1a. Add OTHER: provider saves OTHER then raises TimeoutExpired -> rollback clears OTHER!
            inject["store_timeout_key"] = "OTHER"
            with pytest.raises(CompartmentError):
                set_compartment_secret("edit236", "OTHER", "other-v1", base_dir=base)
            assert list_compartment_secret_keys("edit236", base_dir=base) == ["KEEP"]
            assert store == {(comp.media_id, "KEEP"): b"keep-v1"}

            # 1b. Add OTHER: save-then-timeout AND rollback clear also fails -> OTHER stays pending,
            #     hidden from launch, and remove_compartment_secret reconciles it returning True!
            inject["store_timeout_key"] = "OTHER"
            inject["fail_clear_key"] = "OTHER"
            with pytest.raises(CompartmentError):
                set_compartment_secret("edit236", "OTHER", "other-v1", base_dir=base)
            inject["fail_clear_key"] = None
            assert load_compartment_secrets("edit236", base_dir=base) == {"KEEP": "keep-v1"}
            assert "OTHER" in load_compartment("edit236", base_dir=base).pending_keyring_purge_keys
            assert remove_compartment_secret("edit236", "OTHER", base_dir=base) is True
            assert store == {(comp.media_id, "KEEP"): b"keep-v1"}
            assert load_compartment("edit236", base_dir=base).pending_keyring_purge is False

            # 1c. Add OTHER: metadata write fails after readback -> rollback clears OTHER!
            real_persist = secrets_mod._persist_compartment_meta

            def _fail_commit_with_other(c, *, base_dir=None):
                if "OTHER" in c.secret_keys:
                    raise CompartmentError("simulated meta commit failure")
                return real_persist(c, base_dir=base_dir)

            with patch("bui.core.compartments.secrets._persist_compartment_meta", side_effect=_fail_commit_with_other):
                with pytest.raises(CompartmentError, match="simulated meta commit failure"):
                    set_compartment_secret("edit236", "OTHER", "other-v1", base_dir=base)
            assert list_compartment_secret_keys("edit236", base_dir=base) == ["KEEP"]
            assert store == {(comp.media_id, "KEEP"): b"keep-v1"}

            # 2. Rotate existing OTHER: save-then-timeout -> rollback restores old value!
            set_compartment_secret("edit236", "OTHER", "old-val", base_dir=base)
            inject["store_timeout_key"] = "OTHER"
            with pytest.raises(CompartmentError):
                set_compartment_secret("edit236", "OTHER", "new-val", base_dir=base)
            assert load_compartment_secrets("edit236", base_dir=base) == {
                "KEEP": "keep-v1",
                "OTHER": "old-val",
            }
            assert store[(comp.media_id, "OTHER")] == b"old-val"

            # 3. Remove existing OTHER: clear times out -> hidden from launch, tracked pending,
            #    and retry remove_compartment_secret deletes it and returns True!
            inject["clear_timeout_key"] = "OTHER"
            with pytest.raises(CompartmentError):
                remove_compartment_secret("edit236", "OTHER", base_dir=base)
            assert load_compartment_secrets("edit236", base_dir=base) == {"KEEP": "keep-v1"}
            assert (comp.media_id, "OTHER") in store
            reloaded = load_compartment("edit236", base_dir=base)
            assert reloaded.pending_keyring_purge is True
            assert "OTHER" in reloaded.pending_keyring_purge_keys

            assert remove_compartment_secret("edit236", "OTHER", base_dir=base) is True
            assert store == {(comp.media_id, "KEEP"): b"keep-v1"}
            final = load_compartment("edit236", base_dir=base)
            assert final.pending_keyring_purge is False
            assert final.pending_keyring_purge_keys == []


# =============================================================================
# Final #236 recheck regressions (locked collections via SearchItems + unresolved rotations + pending DROP)
# =============================================================================


class TestDbusSearchItemsAndLockedCollectionPurge:
    """#236: Verify both unlocked & locked Secret Service collections before/after destroy & purge."""

    def test_search_items_parsers_for_busctl_gdbus_and_dbus_send(self):
        from bui.core.compartments.secrets import (
            _parse_busctl_search_items,
            _parse_dbus_send_search_items,
            _parse_gdbus_search_items,
        )

        # busctl JSON & text
        assert _parse_busctl_search_items('{"type":"aoao","data":[["/a"],["/b"]]}') == (["/a"], ["/b"])
        assert _parse_busctl_search_items('ao 1 "/a" ao 0') == (["/a"], [])
        assert _parse_busctl_search_items("ao 0 ao 0") == ([], [])
        assert _parse_busctl_search_items("b false\n") is None

        # gdbus GVariant
        assert _parse_gdbus_search_items("(['/a'], ['/b'])") == (["/a"], ["/b"])
        assert _parse_gdbus_search_items("(@ao [], [objectpath '/b'])") == ([], ["/b"])
        assert _parse_gdbus_search_items("(@ao [], @ao [])") == ([], [])
        assert _parse_gdbus_search_items("garbage") is None

        # dbus-send --print-reply
        ds_out = (
            'method return time=1\n'
            '   array [\n'
            '      object path "/org/freedesktop/secrets/collection/login/1"\n'
            '   ]\n'
            '   array [\n'
            '      object path "/org/freedesktop/secrets/collection/other/2"\n'
            '   ]\n'
        )
        assert _parse_dbus_send_search_items(ds_out) == (
            ["/org/freedesktop/secrets/collection/login/1"],
            ["/org/freedesktop/secrets/collection/other/2"],
        )
        assert _parse_dbus_send_search_items("   array []\n   array []\n") == ([], [])
        assert _parse_dbus_send_search_items("   array []\n") is None

    @pytest.mark.parametrize("scenario", ["one_unlocked_one_locked", "only_locked_orphan", "search_error"])
    def test_destroy_preserves_compartment_when_locked_item_or_search_error_and_succeeds_after_unlock(
        self, tmp_path, monkeypatch, scenario
    ):
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")

        unlocked_store: dict[tuple[str, str], bytes] = {}
        locked_store: dict[tuple[str, str], bytes] = {}
        fail_search = {"active": scenario == "search_error"}

        def _fake_dbus_and_secret_tool(argv, *, input=None, text=False, **_kwargs):
            exe = Path(argv[0]).name
            if exe in ("busctl", "gdbus", "dbus-send"):
                if "SearchItems" in argv:
                    if fail_search["active"]:
                        return subprocess.CompletedProcess(
                            argv, 1, stdout="", stderr="org.freedesktop.DBus.Error.Failed"
                        )
                    attrs_q: dict[str, str] = {}
                    pos = argv.index("a{ss}")
                    cnt = int(argv[pos + 1])
                    toks = argv[pos + 2 : pos + 2 + 2 * cnt]
                    for i in range(0, len(toks), 2):
                        attrs_q[toks[i]] = toks[i + 1]
                    mid_q = attrs_q.get("bui.media_id", "")
                    key_q = attrs_q.get("bui.key")
                    u_paths = [
                        f"/org/freedesktop/secrets/collection/login/{i}"
                        for i, (m, k) in enumerate(sorted(unlocked_store))
                        if m == mid_q and (key_q is None or k == key_q)
                    ]
                    l_paths = [
                        f"/org/freedesktop/secrets/collection/other/{i}"
                        for i, (m, k) in enumerate(sorted(locked_store))
                        if m == mid_q and (key_q is None or k == key_q)
                    ]
                    return subprocess.CompletedProcess(
                        argv, 0, stdout=json.dumps({"type": "aoao", "data": [u_paths, l_paths]}), stderr=""
                    )
                # Default collection is ALWAYS unlocked in this test!
                return subprocess.CompletedProcess(argv, 0, stdout="b false\n", stderr="")

            cmd = argv[1]
            attrs: dict[str, str] = {}
            idx = 2
            while idx < len(argv):
                if argv[idx].startswith("--"):
                    idx += 1
                    continue
                if idx + 1 < len(argv):
                    attrs[argv[idx]] = argv[idx + 1]
                    idx += 2
                else:
                    break
            mid = attrs.get("bui.media_id", "")
            key = attrs.get("bui.key", "")
            if cmd == "store":
                raw = input.encode("utf-8") if isinstance(input, str) else (input or b"")
                unlocked_store[(mid, key)] = raw
                return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
            if cmd == "lookup":
                if (mid, key) in unlocked_store:
                    return subprocess.CompletedProcess(argv, 0, stdout=unlocked_store[(mid, key)], stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            if cmd == "clear":
                # Real libsecret clear deletes only unlocked items (exit 0 if >=1 deleted, exit 1 + empty stderr if 0)
                if key:
                    if (mid, key) in unlocked_store:
                        unlocked_store.pop((mid, key))
                        return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
                    return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
                matching = [kp for kp in unlocked_store if kp[0] == mid]
                if matching:
                    for kp in matching:
                        unlocked_store.pop(kp)
                    return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"")
            raise AssertionError(f"Unexpected argv: {argv}")

        base = tmp_path / "comps"
        with (
            patch("bui.core.compartments.secrets.shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("bui.core.compartments.secrets.subprocess.run", side_effect=_fake_dbus_and_secret_tool),
        ):
            comp = create_compartment("locked236", policy="untrusted", secrets_backend="keyring", base_dir=base)
            if scenario == "one_unlocked_one_locked":
                set_compartment_secret("locked236", "UNLOCKED_K", "v1", base_dir=base)
                set_compartment_secret("locked236", "LOCKED_K", "v2", base_dir=base)
                # Move LOCKED_K into the secondary locked collection
                locked_store[(comp.media_id, "LOCKED_K")] = unlocked_store.pop((comp.media_id, "LOCKED_K"))
            elif scenario == "only_locked_orphan":
                # Empty secret_keys, but a locked orphan record exists in another collection
                locked_store[(comp.media_id, "ORPHAN")] = b"secret"
            else:
                unlocked_store[(comp.media_id, "ORPHAN")] = b"secret"

            # Destroy MUST fail closed and preserve BOTH comp_dir and all records!
            with pytest.raises(CompartmentError):
                destroy_compartment("locked236", base_dir=base)
            assert (base / "locked236").exists()
            if scenario == "one_unlocked_one_locked":
                assert (comp.media_id, "UNLOCKED_K") in unlocked_store
                assert (comp.media_id, "LOCKED_K") in locked_store
            elif scenario == "only_locked_orphan":
                assert (comp.media_id, "ORPHAN") in locked_store

            # Unlock secondary collection (or restore SearchItems) -> retry destroy succeeds & empties both stores!
            fail_search["active"] = False
            unlocked_store.update(locked_store)
            locked_store.clear()
            destroy_compartment("locked236", base_dir=base)
            assert not (base / "locked236").exists()
            assert unlocked_store == {}
            assert locked_store == {}


class TestUnresolvedRotationAndPendingDropEditSafety:
    """#236: Unconfirmed rotation rollback fails closed at launch; prior pending DROP blocks unrelated edits."""

    def test_failed_rotation_with_locked_rollback_blocks_launch_until_explicitly_resolved(
        self, tmp_path, monkeypatch
    ):
        from bui.cli.secrets import handle_secret_command
        from bui.core.compartments import prepare_launch_secrets_payload
        from test_alpha3_batch3 import _FakeSecretTool

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")
        ft = _FakeSecretTool()
        orig_run = ft.run
        arm_timeout_and_lock = {"active": False}

        def _wrapped_run(argv, *, input=None, text=False, **kwargs):
            if Path(argv[0]).name == "secret-tool" and len(argv) > 1 and argv[1] == "store":
                res = orig_run(argv, input=input, text=text, **kwargs)
                if arm_timeout_and_lock["active"]:
                    arm_timeout_and_lock["active"] = False
                    # Save succeeded in backend, then timed out AND provider locked during rollback!
                    ft.locked = True
                    raise subprocess.TimeoutExpired(argv, timeout=10.0)
                return res
            return orig_run(argv, input=input, text=text, **kwargs)

        base = tmp_path / "comps"
        with (
            patch("bui.core.compartments.secrets.shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("bui.core.compartments.secrets._has_session_bus", return_value=True),
            patch("bui.core.compartments.secrets.subprocess.run", side_effect=_wrapped_run),
        ):
            create_compartment("rot236", policy="untrusted", secrets_backend="keyring", base_dir=base)
            set_compartment_secret("rot236", "KEEP", "old-val", base_dir=base)

            # Rotate KEEP -> new-val via CLI (--stdin), save succeeds then times out and locks during rollback
            arm_timeout_and_lock["active"] = True
            import io
            with patch("sys.stdin", io.StringIO("new-val\n")):
                with pytest.raises(SystemExit) as exc_info:
                    handle_secret_command(["set", "rot236", "KEEP", "--stdin"], base_dir=base)
            assert exc_info.value.code == 1

            # Unlock provider and reload: launch MUST fail closed (never silently deliver new-val!)
            ft.locked = False
            reloaded = load_compartment("rot236", base_dir=base)
            assert "KEEP" in reloaded.pending_keyring_unresolved_keys
            with pytest.raises(CompartmentError, match="unresolved failed rotation"):
                prepare_launch_secrets_payload("rot236", base_dir=base)

            # Explicitly re-setting KEEP resolves it and allows launch with the confirmed value
            set_compartment_secret("rot236", "KEEP", "old-val", base_dir=base)
            assert load_compartment("rot236", base_dir=base).pending_keyring_unresolved_keys == []
            payload, keys = prepare_launch_secrets_payload("rot236", base_dir=base)
            assert keys == ["KEEP"]
            assert payload is not None and "KEEP=old-val" in payload

    def test_readonly_compartment_dir_aborts_rotation_before_provider_write(
        self, tmp_path, monkeypatch
    ):
        from bui.cli.secrets import handle_secret_command
        from bui.core.compartments import prepare_launch_secrets_payload
        from test_alpha3_batch3 import _FakeSecretTool

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")
        ft = _FakeSecretTool()
        base = tmp_path / "comps"
        with (
            patch("bui.core.compartments.secrets.shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("bui.core.compartments.secrets._has_session_bus", return_value=True),
            patch("bui.core.compartments.secrets.subprocess.run", side_effect=ft.run),
        ):
            comp = create_compartment("rodir236", policy="untrusted", secrets_backend="keyring", base_dir=base)
            set_compartment_secret("rodir236", "KEEP", "old-val", base_dir=base)
            comp_dir = comp.get_dir(base)

            # Make compartment directory 0500 (read-only) while .locks stays writable
            os.chmod(comp_dir, 0o500)
            try:
                import io
                with patch("sys.stdin", io.StringIO("new-val\n")):
                    with pytest.raises(SystemExit) as exc_info:
                        handle_secret_command(["set", "rodir236", "KEEP", "--stdin"], base_dir=base)
                assert exc_info.value.code == 1
            finally:
                os.chmod(comp_dir, 0o700)

            # Provider MUST be completely untouched (still old-val!) and launch delivers old-val
            assert ft.store[(comp.media_id, "KEEP")] == b"old-val"
            for req_keys in (None, ["KEEP"]):
                payload, keys = prepare_launch_secrets_payload("rodir236", keys=req_keys, base_dir=base)
                assert keys == ["KEEP"]
                assert payload is not None and "KEEP=old-val" in payload

    def test_failed_final_metadata_persist_after_uncertain_rotation_keeps_launch_blocked(
        self, tmp_path, monkeypatch
    ):
        from bui.cli.secrets import handle_secret_command
        from bui.core.compartments import prepare_launch_secrets_payload
        from bui.core.compartments import secrets as secrets_mod
        from test_alpha3_batch3 import _FakeSecretTool

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")
        ft = _FakeSecretTool()
        orig_run = ft.run
        arm_timeout_and_lock = {"active": False}

        def _wrapped_run(argv, *, input=None, text=False, **kwargs):
            if Path(argv[0]).name == "secret-tool" and len(argv) > 1 and argv[1] == "store":
                res = orig_run(argv, input=input, text=text, **kwargs)
                if arm_timeout_and_lock["active"]:
                    arm_timeout_and_lock["active"] = False
                    ft.locked = True
                    raise subprocess.TimeoutExpired(argv, timeout=10.0)
                return res
            return orig_run(argv, input=input, text=text, **kwargs)

        base = tmp_path / "comps"
        with (
            patch("bui.core.compartments.secrets.shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("bui.core.compartments.secrets._has_session_bus", return_value=True),
            patch("bui.core.compartments.secrets.subprocess.run", side_effect=_wrapped_run),
        ):
            comp = create_compartment("finalfail236", policy="untrusted", secrets_backend="keyring", base_dir=base)
            set_compartment_secret("finalfail236", "KEEP", "old-val", base_dir=base)

            # Allow pre-write persist (call #1), then fail EVERY subsequent persist (final commit/rollback)!
            real_persist = secrets_mod._persist_compartment_meta
            persist_calls = {"n": 0}

            def _fail_after_prewrite(c, *, base_dir=None):
                persist_calls["n"] += 1
                if persist_calls["n"] > 1:
                    raise PermissionError("simulated read-only compartment dir on final persist")
                return real_persist(c, base_dir=base_dir)

            arm_timeout_and_lock["active"] = True
            import io
            with patch("bui.core.compartments.secrets._persist_compartment_meta", side_effect=_fail_after_prewrite):
                with patch("sys.stdin", io.StringIO("new-val\n")):
                    with pytest.raises(SystemExit) as exc_info:
                        handle_secret_command(["set", "finalfail236", "KEEP", "--stdin"], base_dir=base)
            assert exc_info.value.code == 1

            # Unlock provider and reload: durable pre-write marker MUST keep both launch selections blocked!
            ft.locked = False
            reloaded = load_compartment("finalfail236", base_dir=base)
            assert "KEEP" in reloaded.pending_keyring_unresolved_keys
            for req_keys in (None, ["KEEP"]):
                with pytest.raises(CompartmentError, match="unresolved failed rotation"):
                    prepare_launch_secrets_payload("finalfail236", keys=req_keys, base_dir=base)

            # Explicit reset clears unresolved marker and restores verified launch
            set_compartment_secret("finalfail236", "KEEP", "old-val", base_dir=base)
            assert load_compartment("finalfail236", base_dir=base).pending_keyring_unresolved_keys == []
            payload, keys = prepare_launch_secrets_payload("finalfail236", base_dir=base)
            assert keys == ["KEEP"]
            assert payload is not None and "KEEP=old-val" in payload

    def test_pending_drop_blocks_unrelated_edit_until_cleared_and_recovers_on_retry(
        self, tmp_path, monkeypatch
    ):
        from bui.cli.secrets import handle_secret_command
        from bui.core.compartments import prepare_launch_secrets_payload, remove_compartment_secret
        from test_alpha3_batch3 import _FakeSecretTool

        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bui-bus")
        ft = _FakeSecretTool()
        orig_run = ft.run
        timeout_clear_drop = {"active": False}

        def _wrapped_run(argv, *, input=None, text=False, **kwargs):
            if (
                timeout_clear_drop["active"]
                and Path(argv[0]).name == "secret-tool"
                and len(argv) > 1
                and argv[1] == "clear"
                and "DROP" in argv
            ):
                raise subprocess.TimeoutExpired(argv, timeout=10.0)
            return orig_run(argv, input=input, text=text, **kwargs)

        base = tmp_path / "comps"
        with (
            patch("bui.core.compartments.secrets.shutil.which", side_effect=lambda b: f"/usr/bin/{b}" if b in ("secret-tool", "busctl") else None),
            patch("bui.core.compartments.secrets._has_session_bus", return_value=True),
            patch("bui.core.compartments.secrets.subprocess.run", side_effect=_wrapped_run),
        ):
            comp = create_compartment("pend236", policy="untrusted", secrets_backend="keyring", base_dir=base)
            set_compartment_secret("pend236", "KEEP", "v1", base_dir=base)
            set_compartment_secret("pend236", "DROP", "drop-val", base_dir=base)

            # 1. Fail removal of DROP via timeout -> DROP hidden from launch, tracked pending
            timeout_clear_drop["active"] = True
            with pytest.raises(CompartmentError):
                remove_compartment_secret("pend236", "DROP", base_dir=base)
            payload, keys = prepare_launch_secrets_payload("pend236", base_dir=base)
            assert keys == ["KEEP"]
            assert payload is not None and "KEEP=v1" in payload and "DROP" not in payload

            # 2. While clear DROP still times out, rotating KEEP MUST fail BEFORE mutating/committing KEEP!
            import io
            with patch("sys.stdin", io.StringIO("v2\n")):
                with pytest.raises(SystemExit) as exc_info:
                    handle_secret_command(["set", "pend236", "KEEP", "--stdin"], base_dir=base)
            assert exc_info.value.code == 1
            payload_after_fail, keys_after_fail = prepare_launch_secrets_payload("pend236", base_dir=base)
            assert keys_after_fail == ["KEEP"]
            assert payload_after_fail is not None and "KEEP=v1" in payload_after_fail
            assert (comp.media_id, "DROP") in ft.store

            # 3. After clear DROP recovers, repeating the edit reconciles DROP AND commits KEEP=v2 cleanly!
            timeout_clear_drop["active"] = False
            with patch("sys.stdin", io.StringIO("v2\n")):
                handle_secret_command(["set", "pend236", "KEEP", "--stdin"], base_dir=base)
            assert (comp.media_id, "DROP") not in ft.store
            assert load_compartment("pend236", base_dir=base).pending_keyring_purge is False
            payload_final, keys_final = prepare_launch_secrets_payload("pend236", base_dir=base)
            assert keys_final == ["KEEP"]
            assert payload_final is not None and "KEEP=v2" in payload_final
