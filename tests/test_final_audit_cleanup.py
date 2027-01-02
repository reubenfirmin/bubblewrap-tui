"""Regression tests for final audit cleanup items (#199, #201, #204, #207, #208)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from bui import cli
from bui.cli.runtime import _create_shell_parser
from bui.core import launch
from bui.core.command_execution import _build_detach_metadata, _DesktopSessions, execute_sandbox
from bui.core.compartments import (
    SANDBOX_SECRETS_PATH,
    create_compartment,
    set_compartment_secret,
    write_scoped_secrets_file,
)
from bui.core.desktop.shims import SHIM_MARKER_PREFIX
from bui.core.host_path import apply_host_path_binds
from bui.core.model import BoundDirectory, SandboxConfig
from bui.core.model.network_filter import NetworkFilter
from bui.core.net.filtering import create_launch_plan, uses_dns_proxy
from bui.core.net.pasta_exec import execute_with_pasta
from bui.core.process_runner import _run_detached, prepare_secrets_fd
from bui.core.profiles import ProfileValidationError, validate_config
from bui.core.runtime_bindings import RuntimeBindings

REPO_ROOT = Path(__file__).resolve().parent.parent


def _bwrap_userns_available() -> bool:
    if not shutil.which("bwrap"):
        return False
    res = subprocess.run(
        ["bwrap", "--ro-bind", "/", "/", "--unshare-user", "--", "/bin/true"],
        capture_output=True,
    )
    return res.returncode == 0


def _system_ro_binds() -> list[BoundDirectory]:
    return [
        BoundDirectory(path=Path(p), readonly=True)
        for p in ("/usr", "/bin", "/lib", "/lib64", "/sbin")
        if Path(p).exists()
    ]


# ---------------------------------------------------------------------------
# #199: Mask bui-managed shims inside bound host $PATH directories
# ---------------------------------------------------------------------------


class TestShimMaskingInHostPath:
    """Verify bui-managed shims in host PATH dirs are masked with /dev/null (#199)."""

    def test_apply_host_path_binds_masks_bui_shims_with_dev_null(self, tmp_path, monkeypatch):
        home = tmp_path / "home"
        bin_dir = home / ".local" / "bin"
        bin_dir.mkdir(parents=True)

        shim = bin_dir / "claude"
        shim.write_text(
            "#!/bin/sh\n"
            f"{SHIM_MARKER_PREFIX} other-comp\n"
            'exec bui-launch other-comp --bind-env API_KEY=secret123 --bind /secret/proj -- /usr/bin/claude "$@"\n',
            encoding="utf-8",
        )
        shim.chmod(0o755)

        normal_tool = bin_dir / "mytool"
        normal_tool.write_text("#!/bin/sh\necho normal-tool\n", encoding="utf-8")
        normal_tool.chmod(0o755)

        monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
        monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.process.bind_host_path = True
        apply_host_path_binds(cfg)

        cmd = cfg.build_command()
        triples = list(zip(cmd, cmd[1:], cmd[2:]))
        dir_bind = ("--ro-bind", str(bin_dir), str(bin_dir))
        shim_mask = ("--ro-bind", "/dev/null", str(shim))
        assert dir_bind in triples
        assert shim_mask in triples
        # Mask must layer AFTER the directory bind so /dev/null shadows the shim
        assert triples.index(shim_mask) > triples.index(dir_bind)
        assert ("--ro-bind", "/dev/null", str(normal_tool)) not in triples

    @pytest.mark.skipif(not _bwrap_userns_available(), reason="bwrap userns unavailable in this environment")
    def test_live_bwrap_cannot_read_masked_bui_shim(self, tmp_path, monkeypatch):
        home = tmp_path / "home"
        bin_dir = home / ".local" / "bin"
        bin_dir.mkdir(parents=True)

        shim = bin_dir / "secret-shim"
        shim.write_text(
            f"#!/bin/sh\n{SHIM_MARKER_PREFIX} priv\nexec bui-launch priv --bind-env LEAK=should_not_read -- /bin/true\n",
            encoding="utf-8",
        )
        shim.chmod(0o755)

        normal = bin_dir / "hello-tool"
        normal.write_text("#!/bin/sh\necho hello-ok\n", encoding="utf-8")
        normal.chmod(0o755)

        monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
        monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")

        cfg = SandboxConfig(
            command=[
                "/bin/sh",
                "-c",
                f'printf "SHIM=[%s]\\nTOOL=[%s]\\n" "$(cat {shim})" "$(cat {normal})"',
            ],
            bound_dirs=_system_ro_binds(),
        )
        cfg.namespace.unshare_cgroup = False
        cfg.process.new_session = False
        cfg.process.bind_host_path = True
        apply_host_path_binds(cfg)

        cmd = cfg.build_command()
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=True)
        assert "SHIM=[]" in res.stdout
        assert "should_not_read" not in res.stdout
        assert "hello-ok" in res.stdout


# ---------------------------------------------------------------------------
# #201: Opt-in non-host upstream DNS resolver (network.dns_server)
# ---------------------------------------------------------------------------


class TestOptInDnsServer:
    """Verify opt-in network.dns_server bypasses host split-horizon DNS (#201)."""

    def test_validate_config_accepts_ipv4_and_ipv6_dns_server(self):
        for ip in ("1.1.1.1", "9.9.9.9", "2606:4700:4700::1111", ""):
            cfg = SandboxConfig(command=["/bin/true"])
            cfg.network.dns_server = ip
            validate_config(cfg)

    @pytest.mark.parametrize("bad_ip", ["not-an-ip", "dns.google", "1.1.1.1;id", "999.1.1.1"])
    def test_validate_config_rejects_invalid_dns_server(self, bad_ip):
        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.dns_server = bad_ip
        with pytest.raises(ProfileValidationError, match="dns_server"):
            validate_config(cfg)

    def test_dns_server_wires_proxy_and_skips_host_resolv_conf(self, tmp_path):
        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.network_mode = "filter"
        cfg.network.dns_server = "1.1.1.1"
        nf = cfg.network_filter
        assert nf.dns_server == "1.1.1.1"
        assert uses_dns_proxy(nf) is True
        assert any("1.1.1.1" in line for line in nf.get_filtering_summary())

        plan_path = create_launch_plan(
            nf,
            ["bwrap", "--ro-bind", "/", "/", "--", "/bin/true"],
            "/sbin/iptables",
            None,
            False,
            tmp_path=tmp_path,
        )
        assert plan_path.exists()
        assert list(tmp_path.glob("*.sh")) == []
        resolv_text = (tmp_path / "resolv.conf").read_text(encoding="utf-8")
        assert resolv_text.strip() == "nameserver 127.0.0.1"
        dns_cfg = json.loads((tmp_path / "dns_config.json").read_text(encoding="utf-8"))
        assert dns_cfg["upstream_dns"] == "1.1.1.1"

    def test_execute_with_pasta_skips_host_dns_forwarding_when_dns_server_set(self, tmp_path):
        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.network_mode = "filter"
        cfg.network.dns_server = "1.1.1.1"

        with (
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", None, False)),
            patch("bui.core.net.pasta_exec.read_dns_forwarding", side_effect=AssertionError("must not read host DNS")),
            patch("bui.core.net.utils.discover_host_and_lan_cidrs_with_status", return_value=([], [])),
            patch("bui.core.net.pasta_exec._run_without_pty", return_value=0),
        ):
            rc = execute_with_pasta(
                cfg,
                None,
                lambda c, fm: ["bwrap", "--ro-bind", "/", "/", "--", "/bin/true"],
                use_pty=False,
                quiet=True,
            )
        assert rc == 0


# ---------------------------------------------------------------------------
# #204: Continuous bounded detached launch.log + unenforced limits warnings
# ---------------------------------------------------------------------------


class TestBoundedDetachedLogAndLimitsWarning:
    """Verify detached stdout/stderr stays bounded in real time and limits warn (#204)."""

    def test_detached_launch_log_stays_bounded_while_running_and_after_exit(self, tmp_path, monkeypatch):
        log_path = tmp_path / "launch.log"
        done_marker = tmp_path / "done"
        cap = 4096
        monkeypatch.setattr("bui.core.process_runner.MAX_LAUNCH_LOG_BYTES", cap)

        # Spam ~120 KiB of output in chunks while staying alive briefly so the
        # relay must rotate continuously during runtime.
        spam_script = (
            "import sys, time\n"
            "chunk = ('A' * 500 + '\\n')\n"
            "for _ in range(240):\n"
            "    sys.stdout.write(chunk)\n"
            "    sys.stdout.flush()\n"
            "time.sleep(0.15)\n"
            f"open({str(done_marker)!r}, 'w').write('ok')\n"
        )
        rc = _run_detached(
            [sys.executable, "-c", spam_script],
            log_path=log_path,
            log_header="test-bounded",
            crash_check_seconds=0.05,
        )
        assert rc == 0

        # Wait for child to finish and sample log size continuously
        deadline = time.monotonic() + 5.0
        max_observed = 0
        while time.monotonic() < deadline:
            if log_path.exists():
                max_observed = max(max_observed, log_path.stat().st_size)
            if done_marker.exists():
                break
            time.sleep(0.02)

        assert done_marker.exists(), "Detached child did not finish in time"
        # Give detach_holder a brief beat to finish draining EOF
        time.sleep(0.15)
        final_size = log_path.stat().st_size
        max_observed = max(max_observed, final_size)
        assert max_observed <= cap, f"launch.log exceeded cap {cap}: observed {max_observed} bytes"
        final_text = log_path.read_text(encoding="utf-8", errors="replace")
        # Initial header was rotated away while recent payload + exit line remain
        assert "test-bounded" not in final_text
        assert "AAAAA" in final_text
        assert "Detached sandbox" in final_text

    def test_unenforced_limits_warn_unconditionally_on_stderr_and_in_detach_log(self, tmp_path, capsys):
        cfg = SandboxConfig(command=["/bin/true"])
        cfg.process.memory_max = "512M"
        cfg.process.pids_max = 128

        # Detached metadata records unenforced-limits warning into launch.log details
        meta = _build_detach_metadata(
            cfg,
            _DesktopSessions(),
            None,
            instance_id="inst-1",
            sandbox_name="comp-1",
            effective_net_mode="off",
            scope_unit=None,
            log_path=tmp_path / "launch.log",
            resource_limits={"MemoryMax": "512M", "TasksMax": "128"},
        )
        assert any("NOT enforced" in line and "MemoryMax=512M" in line for line in meta.log_details)

        # Even with quiet=True, execute_sandbox prints the warning to stderr when no systemd scope
        with (
            patch("bui.core.runtime.has_systemd_user_session", return_value=False),
            patch("bui.core.command_execution._execute_direct", return_value=0),
        ):
            rc = execute_sandbox(
                cfg,
                None,
                lambda c, fm: ["bwrap", "--", "/bin/true"],
                "comp-1",
                [],
                use_pty=False,
                quiet=True,
            )
        assert rc == 0
        err = capsys.readouterr().err
        assert "NOT enforced" in err
        assert "MemoryMax=512M" in err


# ---------------------------------------------------------------------------
# #208: Fail-closed secrets unlink + --no-secrets / --secret KEY scoping
# ---------------------------------------------------------------------------


class TestFailClosedSecretsAndCliScoping:
    """Verify fail-closed secrets removal and per-launch secret scoping (#208)."""

    def test_secrets_wrapper_fails_closed_if_unlink_fails(self, tmp_path):
        locked_dir = tmp_path / "ro-dir"
        locked_dir.mkdir()
        sec_file = locked_dir / "bui-secrets.env"
        sec_file.write_text("API_KEY='super_secret'\n", encoding="utf-8")
        sec_file.chmod(0o600)

        cfg = SandboxConfig(command=["/bin/echo", "SHOULD_NOT_RUN"])
        cmd = cfg.build_command(runtime_bindings=RuntimeBindings(secrets_file=str(sec_file)))
        sep = cmd.index("--")
        sh_script = cmd[sep + 3]
        assert "|| true" not in sh_script
        assert f'rm -f "{SANDBOX_SECRETS_PATH}"' in sh_script

        # Replace sandbox path with our read-only directory file so rm -f fails with EACCES
        patched_script = sh_script.replace(SANDBOX_SECRETS_PATH, str(sec_file))
        locked_dir.chmod(0o500)
        try:
            res = subprocess.run(
                ["/bin/sh", "-c", patched_script, "bui-secrets", "/bin/echo", "SHOULD_NOT_RUN"],
                capture_output=True,
                text=True,
            )
        finally:
            locked_dir.chmod(0o700)

        assert res.returncode == 1
        assert "SHOULD_NOT_RUN" not in res.stdout
        assert "bui: failed to remove secrets file" in res.stderr

    @pytest.mark.skipif(not _bwrap_userns_available(), reason="bwrap userns unavailable in this environment")
    def test_live_bwrap_sources_and_unlinks_secrets_file(self, tmp_path):
        create_compartment("sec-live", base_dir=tmp_path)
        spath = set_compartment_secret("sec-live", "API_TOKEN", "live_secret_42", base_dir=tmp_path)

        cfg = SandboxConfig(
            command=[
                "/bin/sh",
                "-c",
                f'printf "VAL=%s;EXISTS=%s" "$API_TOKEN" "$(test -e {SANDBOX_SECRETS_PATH} && echo yes || echo no)"',
            ],
            bound_dirs=_system_ro_binds(),
        )
        cfg.namespace.unshare_cgroup = False
        cfg.process.new_session = False

        cmd = cfg.build_command(runtime_bindings=RuntimeBindings(secrets_file=str(spath)))
        cmd, sfd = prepare_secrets_fd(cmd)
        assert sfd is not None
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, pass_fds=(sfd,), timeout=15)
        finally:
            os.close(sfd)

        assert res.returncode == 0, res.stderr
        assert res.stdout == "VAL=live_secret_42;EXISTS=no"

    def test_no_secrets_and_scoped_secret_flags_and_cleanup(self, tmp_path, untrusted_config, monkeypatch):
        create_compartment("work-ai", policy="ai-cli", base_dir=tmp_path)
        set_compartment_secret("work-ai", "GH_TOKEN", "ghp_only_this", base_dir=tmp_path)
        set_compartment_secret("work-ai", "ANTHROPIC_API_KEY", "sk-ant-hidden", base_dir=tmp_path)
        proj = tmp_path / "proj"
        proj.mkdir()
        monkeypatch.chdir(proj)

        # 1. --no-secrets injects zero secrets
        with (
            patch("bui.core.launch.load_profile", return_value=untrusted_config),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.execute_sandbox") as mock_exec,
        ):
            launch.run_compartment_command("work-ai", ["/bin/true"], base_dir=tmp_path, no_secrets=True)
        assert mock_exec.call_args.kwargs["secrets_payload"] is None
        assert mock_exec.call_args.kwargs["secret_keys"] is None

        # 2. --secret GH_TOKEN delivers ONLY GH_TOKEN in-memory with zero disk copy (#236)
        def fake_exec(*args, **kwargs):
            payload = kwargs["secrets_payload"]
            assert "GH_TOKEN=" in payload
            assert "ghp_only_this" in payload
            assert "ANTHROPIC_API_KEY" not in payload
            assert "sk-ant-hidden" not in payload
            assert kwargs["secret_keys"] == ["GH_TOKEN"]
            assert "secrets_file" not in kwargs

        with (
            patch("bui.core.launch.load_profile", return_value=untrusted_config),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.execute_sandbox", side_effect=fake_exec),
        ):
            launch.run_compartment_command(
                "work-ai", ["/bin/true"], base_dir=tmp_path, secret_names=["GH_TOKEN"]
            )
        assert not list((tmp_path / "work-ai").glob("bui-scoped-secrets-*"))

        # 3. execute_sandbox unlinks bui-scoped-secrets-* on exit
        scoped_file, scoped_keys = write_scoped_secrets_file("work-ai", ["GH_TOKEN"], base_dir=tmp_path)
        assert scoped_file.exists() and scoped_keys == ["GH_TOKEN"]
        with (
            patch("bui.core.runtime.has_systemd_user_session", return_value=False),
            patch("bui.core.command_execution._execute_direct", return_value=0),
        ):
            rc = execute_sandbox(
                SandboxConfig(command=["/bin/true"]),
                None,
                lambda c, fm: ["bwrap", "--", "/bin/true"],
                "work-ai",
                [],
                use_pty=False,
                quiet=True,
                secrets_file=str(scoped_file),
                secret_keys=scoped_keys,
            )
        assert rc == 0
        assert not scoped_file.exists()

        # 4. Missing secret key raises CompartmentError (no SystemExit in core, #273)
        from bui.core.compartments import CompartmentError
        from bui.core.launch import LaunchError

        with (
            patch("bui.core.launch.load_profile", return_value=untrusted_config),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            pytest.raises(CompartmentError),
        ):
            launch.run_compartment_command(
                "work-ai", ["/bin/true"], base_dir=tmp_path, secret_names=["NONEXISTENT"]
            )

        # 5. Combining --no-secrets and --secret raises LaunchError (no SystemExit in core, #273)
        with (
            patch("bui.core.launch.load_profile", return_value=untrusted_config),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            pytest.raises(LaunchError, match="--no-secrets"),
        ):
            launch.run_compartment_command(
                "work-ai",
                ["/bin/true"],
                base_dir=tmp_path,
                no_secrets=True,
                secret_names=["GH_TOKEN"],
            )

    def test_cli_launch_and_shell_parsers_support_secret_scoping_flags(self, monkeypatch):
        args, cmd, comp = launch.parse_launch_args(
            ["work-ai", "--secret", "A", "--secret", "B", "--", "env"]
        )
        assert comp == "work-ai" and cmd == ["env"]
        assert args.secret == ["A", "B"] and args.no_secrets is False

        shell_args = _create_shell_parser().parse_args(["work-ai", "--no-secrets"])
        assert shell_args.no_secrets is True and shell_args.secret == []

        monkeypatch.setattr(sys, "argv", ["bui", "-c", "work-ai", "--secret", "GH_TOKEN", "--", "env"])
        parsed = cli.parse_args()
        assert parsed.compartment_name == "work-ai"
        assert parsed.secret_names == ["GH_TOKEN"]
        assert parsed.no_secrets is False

    def test_scoped_secret_copy_cleaned_on_setup_failure_cancel_and_holder_failure(
        self, tmp_path, untrusted_config, monkeypatch
    ):
        """Regression (#208 / A2-07): temp scoped copy never outlives failed or cancelled launches."""
        import time

        from bui.core.compartments.secrets import get_secrets_path
        from bui.core.process_runner import _run_detached

        create_compartment("sec-own", policy="ai-cli", base_dir=tmp_path)
        set_compartment_secret("sec-own", "GH_TOKEN", "ghp_synthetic_123", base_dir=tmp_path)
        primary = get_secrets_path("sec-own", base_dir=tmp_path)
        primary_before = primary.read_text(encoding="utf-8")
        proj = tmp_path / "proj"
        proj.mkdir()
        monkeypatch.chdir(proj)

        def _scoped_files() -> list[Path]:
            return list((tmp_path / "sec-own").glob("bui-scoped-secrets-*"))

        untrusted_config.network.share_net = False
        untrusted_config.network.network_mode = "off"
        untrusted_config.network.ip_mode = "off"

        # 1. Early desktop setup failure via run_compartment_command -> execute_sandbox
        with (
            patch("bui.core.launch.load_profile", return_value=untrusted_config),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch(
                "bui.core.command_execution._start_desktop_sessions",
                side_effect=RuntimeError("forced desktop setup failure"),
            ),
            pytest.raises(RuntimeError, match="forced desktop setup failure"),
        ):
            launch.run_compartment_command(
                "sec-own", ["/bin/true"], base_dir=tmp_path, secret_names=["GH_TOKEN"]
            )
        assert _scoped_files() == []
        assert primary.read_text(encoding="utf-8") == primary_before

        # 2. Cancellation (KeyboardInterrupt) during desktop setup and during execution
        for target in (
            "bui.core.command_execution._start_desktop_sessions",
            "bui.core.command_execution._execute_direct",
        ):
            with (
                patch("bui.core.launch.load_profile", return_value=untrusted_config),
                patch("bui.core.launch.validate_network_filter", return_value=True),
                patch("bui.core.runtime.has_systemd_user_session", return_value=False),
                patch(target, side_effect=KeyboardInterrupt()),
                pytest.raises(KeyboardInterrupt),
            ):
                launch.run_compartment_command(
                    "sec-own", ["/bin/true"], base_dir=tmp_path, secret_names=["GH_TOKEN"]
                )
            assert _scoped_files() == []
            assert primary.read_text(encoding="utf-8") == primary_before

        # 3. Detached holder failure via _run_detached directly
        scoped_direct, _ = write_scoped_secrets_file("sec-own", ["GH_TOKEN"], base_dir=tmp_path)
        assert scoped_direct.exists()
        handed_off = []
        with patch("bui.core.runtime.detach_launcher.spawn_detach_holder", return_value=None):
            rc = _run_detached(
                ["/bin/true"],
                cleanup_paths=(str(scoped_direct),),
                on_cleanup_handoff=lambda: handed_off.append(True),
            )
        assert rc == 1
        assert handed_off == []
        assert not scoped_direct.exists()
        assert primary.read_text(encoding="utf-8") == primary_before

        # 4. Detached holder failure via execute_sandbox(detach=True)
        scoped_det, scoped_keys = write_scoped_secrets_file("sec-own", ["GH_TOKEN"], base_dir=tmp_path)
        assert scoped_det.exists()
        with (
            patch("bui.core.runtime.has_systemd_user_session", return_value=False),
            patch("bui.core.runtime.register_running_instance"),
            patch("bui.core.runtime.unregister_running_instance"),
            patch("bui.core.runtime.detach_launcher.spawn_detach_holder", return_value=None),
        ):
            rc_det = execute_sandbox(
                SandboxConfig(command=["/bin/true"]),
                None,
                lambda c, fm: ["/bin/true"],
                "sec-own",
                [],
                detach=True,
                use_pty=False,
                quiet=True,
                secrets_file=str(scoped_det),
                secret_keys=scoped_keys,
            )
        assert rc_det == 1
        assert not scoped_det.exists()
        assert primary.read_text(encoding="utf-8") == primary_before

        # 5. Normal detached exit with real detach_holder handoff
        scoped_ok, scoped_keys = write_scoped_secrets_file("sec-own", ["GH_TOKEN"], base_dir=tmp_path)
        assert scoped_ok.exists()
        with (
            patch("bui.core.runtime.has_systemd_user_session", return_value=False),
            patch("bui.core.runtime.register_running_instance"),
            patch("bui.core.runtime.unregister_running_instance"),
        ):
            rc_ok = execute_sandbox(
                SandboxConfig(command=[sys.executable, "-c", "import time; time.sleep(0.1)"]),
                None,
                lambda c, fm: [sys.executable, "-c", "import time; time.sleep(0.1)"],
                "sec-own",
                [],
                detach=True,
                use_pty=False,
                quiet=True,
                secrets_file=str(scoped_ok),
                secret_keys=scoped_keys,
            )
        assert rc_ok == 0
        deadline = time.monotonic() + 5.0
        while scoped_ok.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not scoped_ok.exists()
        assert primary.read_text(encoding="utf-8") == primary_before


# ---------------------------------------------------------------------------
# #207: Release workflow isolation/attestation, live CI job, and v2.0.0 pins
# ---------------------------------------------------------------------------


class TestReleaseHardeningAndPinnedDocs:
    """Verify CI/release supply-chain hardening and v2.0.0 install pins (#207)."""

    def test_release_workflow_splits_build_and_release_with_attestation_and_no_force_push(self):
        rel_text = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        assert "\n  live-sandbox:\n" in rel_text
        assert "\n  live-wireplumber:\n" in rel_text
        assert "\n  build:\n" in rel_text
        assert "\n  release:\n" in rel_text
        assert "needs: [test, live-sandbox, live-wireplumber]" in rel_text
        assert "actions/upload-artifact@" in rel_text
        assert "actions/download-artifact@" in rel_text
        assert "actions/attest-build-provenance@" in rel_text
        assert "id-token: write" in rel_text
        assert "attestations: write" in rel_text
        assert "refs/heads/release" not in rel_text
        assert "--force" not in rel_text

        # Every action reference must be pinned to a full 40-char commit SHA
        uses_refs = re.findall(r"uses:\s*([^\s#]+)", rel_text)
        assert uses_refs
        for ref in uses_refs:
            assert re.search(r"@[0-9a-f]{40}$", ref), f"Action not SHA-pinned: {ref}"

    def test_test_workflow_includes_live_sandbox_job_with_sha_pinned_actions(self):
        test_text = (REPO_ROOT / ".github" / "workflows" / "test.yml").read_text(encoding="utf-8")
        rel_text = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        assert "\n  live-sandbox:\n" in test_text
        assert "bubblewrap" in test_text and "passt" in test_text
        assert 'BUI_TEST_NETWORK: "1"' in test_text
        assert 'BUI_TEST_HOST_DNS: "0"' in test_text
        assert 'BUI_FAIL_ON_UNEXPECTED_SKIP: "1"' in test_text
        assert 'BUI_TEST_NETWORK: "1"' in rel_text
        assert 'BUI_TEST_HOST_DNS: "0"' in rel_text
        assert 'BUI_FAIL_ON_UNEXPECTED_SKIP: "1"' in rel_text
        assert "dbus" in test_text and "xdg-dbus-proxy" in test_text
        assert "dbus" in rel_text and "xdg-dbus-proxy" in rel_text
        assert "scripts/run_live_tests.py" in test_text
        assert "scripts/run_live_tests.py" in rel_text
        assert "scripts/check_proxy_coverage.py" in test_text
        assert "scripts/check_proxy_coverage.py" in rel_text
        assert "cba357068dc586e7540971eb40bb56c5e62c4de1" in test_text
        assert "cba357068dc586e7540971eb40bb56c5e62c4de1" in rel_text
        runner_text = (REPO_ROOT / "scripts" / "run_live_tests.py").read_text(encoding="utf-8")
        for expected_file in (
            "tests/test_security_invariants.py",
            "tests/test_executable_binding.py",
            "tests/test_audit.py",
            "tests/test_seccomp_filter.py",
            "tests/test_desktop.py",
            "tests/test_port_forwarder.py",
            "tests/test_dns_proxy_lifecycle.py",
            "tests/test_dbus_proxy_lifecycle.py",
            "tests/test_port_forwarder_lifecycle.py",
            "tests/test_process_runner_lifecycle.py",
        ):
            assert expected_file in runner_text
        check_res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "run_live_tests.py"), "--check-only"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        assert check_res.returncode == 0, check_res.stdout + check_res.stderr
        assert '"2.*"' in test_text
        uses_refs = re.findall(r"uses:\s*([^\s#]+)", test_text)
        assert uses_refs
        for ref in uses_refs:
            assert re.search(r"@[0-9a-f]{40}$", ref), f"Action not SHA-pinned: {ref}"

    @pytest.mark.parametrize(
        "deselected_nodeid",
        [
            "tests/test_executable_binding.py::test_executable_runs_without_implicit_sibling_access[symlink-cwd]",
            "tests/test_audit.py::TestAuditHardening::test_live_shell_launch_carries_profile_max_pcap_bytes[True]",
            "tests/test_process_runner_lifecycle.py::TestProcessRunnerAndDetachHolder::test_run_detached_crash_snippet_and_cleanup_on_errors",
            "tests/test_process_runner_lifecycle.py::TestProcessRunnerAndDetachHolder::test_detach_holder_log_relay_signals_quarantine_and_main",
        ],
    )
    def test_run_live_tests_rejects_deselected_parameterized_variant(self, deselected_nodeid):
        """Regression (#229): --check-only fails if any required live or helper variant is deselected."""
        env = dict(os.environ)
        env["PYTEST_ADDOPTS"] = f"--deselect={deselected_nodeid}"
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "run_live_tests.py"), "--check-only"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
        )
        assert res.returncode != 0, f"Expected failure when deselecting {deselected_nodeid}"
        assert deselected_nodeid in res.stderr

    def test_run_live_tests_exec_rejects_deselected_helper_cleanup(self):
        """Regression (#229): invoking run_live_tests.py directly fails before pytest runs if helper cleanup is deselected."""
        nodeid = (
            "tests/test_process_runner_lifecycle.py::TestProcessRunnerAndDetachHolder"
            "::test_run_detached_crash_snippet_and_cleanup_on_errors"
        )
        env = dict(os.environ)
        env["PYTEST_ADDOPTS"] = f"--deselect={nodeid}"
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "run_live_tests.py")],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
        )
        assert res.returncode != 0
        assert f"Missing required live test node ID: {nodeid}" in res.stderr

    def test_readme_matches_active_distribution_channel_and_documents_secret_scoping(self):
        """Regression (#207, #290): README documents the active source/local install channel and secret scoping."""
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        # Active alpha channel installs from source / local checkout rather than an unpublished PyPI 2.0.0 wheel
        assert "uv tool install git+https://github.com/reubenfirmin/bubblewrap-tui.git" in readme
        assert "uv sync --locked" in readme
        assert "uv run bui --help" in readme
        assert "uv tool install bubblewrap-tui==2.0.0" not in readme
        assert "uv tool install --force bubblewrap-tui==2.0.0" not in readme
        assert "gh attestation verify" in readme
        assert "--no-secrets" in readme and "--secret" in readme
        # All local media assets referenced by README exist in the repo
        for asset in ("assets/dashboard.gif", "assets/create-compartment.gif", "assets/policy.gif"):
            assert asset in readme
            assert (REPO_ROOT / asset).is_file()

    def test_scoped_secrets_cleaned_on_base_exception_and_unready_holder(self, tmp_path):
        """#208: KeyboardInterrupt during creation and crash/timeout of detach_holder clean scoped copy."""
        from bui.core.compartments.secrets import (
            get_secrets_path,
            set_compartment_secret,
            write_scoped_secrets_file,
        )
        from bui.core.compartments.storage import create_compartment, get_compartment_dir
        from bui.core.process_runner import _run_detached
        from bui.core.runtime.detach_holder import spawn_detach_holder

        create_compartment("sec-b3", base_dir=tmp_path)
        set_compartment_secret("sec-b3", "GH_TOKEN", "tok-secret-123", base_dir=tmp_path)
        primary = get_secrets_path("sec-b3", base_dir=tmp_path)
        primary_before = primary.read_text(encoding="utf-8")
        comp_dir = get_compartment_dir("sec-b3", tmp_path)

        def _scoped_files():
            return sorted(comp_dir.glob("bui-scoped-secrets-*.env"))

        # 1a. KeyboardInterrupt during write_file_atomic
        def _interrupt_during_write(path, content, mode):
            Path(path).write_text(content, encoding="utf-8")
            raise KeyboardInterrupt()

        with (
            patch(
                "bui.core.compartments.secrets.delivery.write_file_atomic",
                side_effect=_interrupt_during_write,
            ),
            pytest.raises(KeyboardInterrupt),
        ):
            write_scoped_secrets_file("sec-b3", ["GH_TOKEN"], base_dir=tmp_path)
        assert _scoped_files() == []
        assert primary.read_text(encoding="utf-8") == primary_before

        # 2. Holder exits immediately with status 1 before writing readiness
        scoped_crash, _ = write_scoped_secrets_file("sec-b3", ["GH_TOKEN"], base_dir=tmp_path)
        real_popen = subprocess.Popen

        def _crashing_holder(cmd, *args, **kwargs):
            return real_popen(
                [sys.executable, "-c", "raise SystemExit(1)"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                pass_fds=kwargs.get("pass_fds", ()),
            )

        handed_off = []
        with patch("bui.core.runtime.detach_holder.subprocess.Popen", side_effect=_crashing_holder):
            holder = spawn_detach_holder(
                os.getpid(),
                cleanup_paths=(str(scoped_crash),),
                ready_timeout=0.5,
            )
        assert holder is None
        scoped_crash.unlink(missing_ok=True)

        scoped_crash2, _ = write_scoped_secrets_file("sec-b3", ["GH_TOKEN"], base_dir=tmp_path)
        with patch("bui.core.runtime.detach_holder.subprocess.Popen", side_effect=_crashing_holder):
            rc = _run_detached(
                ["/bin/true"],
                cleanup_paths=(str(scoped_crash2),),
                on_cleanup_handoff=lambda: handed_off.append(True),
            )
        assert rc == 1
        assert handed_off == []
        assert not scoped_crash2.exists()
        assert primary.read_text(encoding="utf-8") == primary_before

        # 3. Holder stalls without signaling readiness -> terminated/reaped and cleaned up
        scoped_stall, _ = write_scoped_secrets_file("sec-b3", ["GH_TOKEN"], base_dir=tmp_path)
        stall_procs: list[subprocess.Popen] = []

        def _stalling_holder(cmd, *args, **kwargs):
            p = real_popen(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                pass_fds=kwargs.get("pass_fds", ()),
            )
            stall_procs.append(p)
            return p

        with patch("bui.core.runtime.detach_holder.subprocess.Popen", side_effect=_stalling_holder):
            holder = spawn_detach_holder(
                os.getpid(),
                cleanup_paths=(str(scoped_stall),),
                ready_timeout=0.2,
            )
        assert holder is None
        assert len(stall_procs) == 1
        assert stall_procs[0].poll() is not None
        scoped_stall.unlink(missing_ok=True)
        assert primary.read_text(encoding="utf-8") == primary_before

    def test_fail_on_unexpected_skip_guard(self, tmp_path):
        """#207: BUI_FAIL_ON_UNEXPECTED_SKIP=1 fails on unexpected skips, allows host DNS skip."""
        import shutil

        shutil.copy(REPO_ROOT / "tests" / "conftest.py", tmp_path / "conftest.py")
        unexpected_test = tmp_path / "test_unexpected.py"
        unexpected_test.write_text(
            "import pytest\n"
            "def test_skip_missing():\n"
            "    pytest.skip('missing prereq')\n",
            encoding="utf-8",
        )
        allowed_test = tmp_path / "test_allowed.py"
        allowed_test.write_text(
            "import pytest\n"
            "def test_untrusted_with_host_dns_and_https():\n"
            "    pytest.skip('Set BUI_TEST_HOST_DNS=1 to also test the host resolver and public HTTPS')\n",
            encoding="utf-8",
        )

        base_env = dict(os.environ)
        base_env.pop("BUI_FAIL_ON_UNEXPECTED_SKIP", None)
        base_env["BUI_TEST_HOST_DNS"] = "0"

        # Without strict flag: skip passes
        res_default = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", str(unexpected_test)],
            cwd=str(tmp_path),
            env=base_env,
            capture_output=True,
            text=True,
        )
        assert res_default.returncode == 0

        strict_env = dict(base_env, BUI_FAIL_ON_UNEXPECTED_SKIP="1")

        # With strict flag: unexpected skip fails
        res_unexpected = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", str(unexpected_test)],
            cwd=str(tmp_path),
            env=strict_env,
            capture_output=True,
            text=True,
        )
        assert res_unexpected.returncode == 1
        assert "unexpected skips" in res_unexpected.stdout

        # With strict flag + BUI_TEST_HOST_DNS=0: intentional host DNS skip passes
        res_allowed = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", str(allowed_test)],
            cwd=str(tmp_path),
            env=strict_env,
            capture_output=True,
            text=True,
        )
        assert res_allowed.returncode == 0
