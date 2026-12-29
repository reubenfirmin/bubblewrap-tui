"""Regression tests for 2.0.0-alpha3 Batch 1 (#232, #233, #235)."""

from __future__ import annotations

import io
import os
import stat
import sys
import tempfile
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from textual.widgets import OptionList, Static

from bui.cli.runtime import follow_log_stream, handle_logs_command
from bui.core.compartments import create_compartment
from bui.core.model import SandboxConfig
from bui.core.net.pasta_exec import execute_with_audit, execute_with_pasta
from bui.core.runtime.detach_holder import _BoundedLogRelay, clear_safe_log
from bui.manager.picker import CompartmentPickerApp


# ---------------------------------------------------------------------------
# #232: Detached launch wrapper & transient helper cleanup on failure
# ---------------------------------------------------------------------------


class TestDetachedWrapperCleanup:
    """Verify Filter and Audit detached failures clean up helpers & secrets while preserving PCAPs (#232)."""

    @pytest.mark.parametrize("failure_mode", ["popen_oserror", "on_spawn_error", "holder_none"])
    def test_detached_filter_cleans_wrapper_and_scoped_secret(self, tmp_path, monkeypatch, failure_mode):
        marker = "BUI_SYNTH_MARKER_FILTER_9876"
        scoped_secret = tmp_path / "bui-scoped-secrets-123-abcdef.env"
        scoped_secret.write_text(f"{marker}=1\n", encoding="utf-8")
        unrelated = tmp_path / "keep-me.txt"
        unrelated.write_text("safe", encoding="utf-8")

        created_dirs: list[Path] = []
        orig_mkdtemp = tempfile.mkdtemp

        def _track_mkdtemp(prefix="", suffix="", dir=None):
            d = orig_mkdtemp(prefix=prefix, suffix=suffix, dir=str(tmp_path) if prefix == "bui-net-" else dir)
            if prefix == "bui-net-":
                created_dirs.append(Path(d))
            return d

        observed_modes: list[int] = []

        def _capture_mode(cmd, *args, **kwargs):
            for part in cmd:
                if str(part).endswith("wrapper.sh") and Path(part).exists():
                    observed_modes.append(stat.S_IMODE(Path(part).stat().st_mode))
            if failure_mode == "popen_oserror":
                raise OSError("simulated spawn failure")
            mock_proc = MagicMock(pid=999999)
            mock_proc.poll.return_value = 0
            mock_proc.wait.return_value = 0
            return mock_proc

        def _on_spawn(_pid: int) -> None:
            if failure_mode == "on_spawn_error":
                raise RuntimeError("simulated registration failure")

        cfg = SandboxConfig(command=["/usr/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "filter"
        cfg.network.ip_mode = "blacklist"
        cfg.network.ip_cidrs = ["10.0.0.0/8"]
        cfg.network.bind_resolv_conf = False
        cfg.environment.custom_env_vars = {"SYNTH": marker}

        monkeypatch.setattr(tempfile, "mkdtemp", _track_mkdtemp)
        with (
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch("bui.core.net.utils.discover_host_and_lan_cidrs_with_status", return_value=([], [])),
            patch("bui.core.net.pasta_exec.pasta_supports_scoped_auto", return_value=True),
            patch("bui.core.net.pasta_exec._check_port_availability", return_value=set()),
            patch("bui.core.process_runner.subprocess.Popen", side_effect=_capture_mode),
            patch("bui.core.runtime.detach_holder.spawn_detach_holder", return_value=None if failure_mode == "holder_none" else MagicMock()),
        ):
            if failure_mode == "on_spawn_error":
                with pytest.raises(RuntimeError, match="simulated registration failure"):
                    execute_with_pasta(
                        cfg,
                        None,
                        lambda c, fm: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/usr/bin/true"],
                        "flt",
                        detach=True,
                        quiet=True,
                        cleanup_paths=(str(scoped_secret),),
                        on_spawn=_on_spawn,
                    )
            else:
                execute_with_pasta(
                    cfg,
                    None,
                    lambda c, fm: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/usr/bin/true"],
                    "flt",
                    detach=True,
                    quiet=True,
                    cleanup_paths=(str(scoped_secret),),
                    on_spawn=_on_spawn,
                )

        assert observed_modes == [0o700]
        assert created_dirs and all(not d.exists() for d in created_dirs)
        assert not scoped_secret.exists()
        assert unrelated.read_text(encoding="utf-8") == "safe"

    @pytest.mark.parametrize("external_pcap", [False, True])
    @pytest.mark.parametrize("failure_mode", ["popen_oserror", "on_spawn_error", "holder_none"])
    def test_detached_audit_cleans_helpers_and_preserves_pcap(
        self, tmp_path, monkeypatch, external_pcap, failure_mode
    ):
        marker = "BUI_SYNTH_MARKER_AUDIT_5432"
        scoped_secret = tmp_path / "bui-scoped-secrets-456-fedcba.env"
        scoped_secret.write_text(f"{marker}=1\n", encoding="utf-8")
        unrelated = tmp_path / "unrelated.txt"
        unrelated.write_text("intact", encoding="utf-8")
        ext_pcap = tmp_path / "capture.pcap"
        if external_pcap:
            ext_pcap.write_bytes(b"pcap-header")

        created_dirs: list[Path] = []
        orig_mkdtemp = tempfile.mkdtemp

        def _track_mkdtemp(prefix="", suffix="", dir=None):
            d = orig_mkdtemp(prefix=prefix, suffix=suffix, dir=str(tmp_path) if prefix == "bui-audit-" else dir)
            if prefix == "bui-audit-":
                created_dirs.append(Path(d))
            return d

        observed_modes: list[int] = []

        def _capture_mode(cmd, *args, **kwargs):
            for part in cmd:
                if str(part).endswith("audit-wrapper.sh") and Path(part).exists():
                    observed_modes.append(stat.S_IMODE(Path(part).stat().st_mode))
            if not external_pcap and created_dirs:
                (created_dirs[0] / "audit.pcap").write_bytes(b"pcap-in-tmp")
            if failure_mode == "popen_oserror":
                raise OSError("simulated audit spawn failure")
            mock_proc = MagicMock(pid=999998)
            mock_proc.poll.return_value = 0
            mock_proc.wait.return_value = 0
            return mock_proc

        def _on_spawn(_pid: int) -> None:
            if failure_mode == "on_spawn_error":
                raise RuntimeError("simulated audit reg failure")

        cfg = SandboxConfig(command=["/usr/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "audit"
        cfg.network.ip_mode = "off"
        cfg.network.bind_resolv_conf = False
        cfg.environment.custom_env_vars = {"SYNTH": marker}
        nf = cfg.network_filter
        if external_pcap:
            nf.audit.pcap_path = ext_pcap

        monkeypatch.setattr(tempfile, "mkdtemp", _track_mkdtemp)
        from unittest.mock import PropertyMock
        with (
            patch.object(SandboxConfig, "network_filter", new_callable=PropertyMock, return_value=nf),
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch("bui.core.net.utils.discover_host_and_lan_cidrs_with_status", return_value=([], [])),
            patch("bui.core.process_runner.subprocess.Popen", side_effect=_capture_mode),
            patch("bui.core.runtime.detach_holder.spawn_detach_holder", return_value=None if failure_mode == "holder_none" else MagicMock()),
        ):
            if failure_mode == "on_spawn_error":
                with pytest.raises(RuntimeError, match="simulated audit reg failure"):
                    execute_with_audit(
                        cfg,
                        None,
                        lambda c, fm: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/usr/bin/true"],
                        "aud",
                        detach=True,
                        quiet=True,
                        cleanup_paths=(str(scoped_secret),),
                        on_spawn=_on_spawn,
                    )
            else:
                execute_with_audit(
                    cfg,
                    None,
                    lambda c, fm: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/usr/bin/true"],
                    "aud",
                    detach=True,
                    quiet=True,
                    cleanup_paths=(str(scoped_secret),),
                    on_spawn=_on_spawn,
                )

        assert observed_modes == [0o700]
        assert not scoped_secret.exists()
        assert unrelated.read_text(encoding="utf-8") == "intact"
        if external_pcap:
            assert ext_pcap.read_bytes() == b"pcap-header"
            assert created_dirs and not created_dirs[0].exists()
        else:
            assert created_dirs and created_dirs[0].exists()
            assert (created_dirs[0] / "audit.pcap").read_bytes() == b"pcap-in-tmp"
            assert not (created_dirs[0] / "audit-wrapper.sh").exists()
            assert not (created_dirs[0] / "dns_config.json").exists()


# ---------------------------------------------------------------------------
# #233: Descriptor-safe bui logs clear, tail, and follow
# ---------------------------------------------------------------------------


class TestSafeLogOperations:
    """Verify descriptor-based dir_fd + O_NOFOLLOW + S_ISREG checks in bui logs (#233)."""

    def test_logs_read_clear_and_follow_across_rotation(self, tmp_path, capsys):
        comp = create_compartment("logcomp", policy="untrusted", base_dir=tmp_path)
        log_path = comp.get_log_path(tmp_path)
        relay = _BoundedLogRelay(log_path, max_bytes=120)
        try:
            relay.write(b"line1\nline2\nline3\n")
            handle_logs_command(["logcomp", "-n", "2"], base_dir=tmp_path)
            assert capsys.readouterr().out == "line2\nline3\n"

            handle_logs_command(["logcomp", "-n", "0"], base_dir=tmp_path)
            assert capsys.readouterr().out == "line1\nline2\nline3\n"

            # Clear coordinates with the writer lock and preserves private 0600 mode.
            handle_logs_command(["logcomp", "--clear"], base_dir=tmp_path)
            assert log_path.read_bytes() == b""
            assert stat.S_IMODE(log_path.stat().st_mode) == 0o600

            # Follow streams new lines across atomic rotation.
            out = io.StringIO()
            t = threading.Thread(
                target=follow_log_stream,
                args=(log_path, out),
                kwargs={"poll_interval": 0.02, "max_idle_polls": 20},
                daemon=True,
            )
            t.start()
            import time
            time.sleep(0.05)
            relay.write(b"A" * 80 + b"\n")
            relay.write(b"B" * 80 + b"\n")
            t.join(timeout=2.0)
            captured = out.getvalue()
            assert "BBBBBBBB" in captured
        finally:
            relay.close()

    def test_logs_refuses_symlinks_and_fifos_without_touching_target(self, tmp_path):
        comp = create_compartment("symcomp", policy="untrusted", base_dir=tmp_path)
        log_path = comp.get_log_path(tmp_path)
        log_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

        secret_target = tmp_path / "host-secret.txt"
        secret_target.write_text("do-not-read-or-truncate", encoding="utf-8")

        # Symlink target refused on read, clear, and follow
        log_path.symlink_to(secret_target)
        for args in (
            ["symcomp", "--clear"],
            ["symcomp", "-n", "10"],
            ["symcomp", "-n", "0"],
            ["symcomp", "-f"],
        ):
            with pytest.raises(SystemExit) as exc:
                handle_logs_command(args, base_dir=tmp_path)
            assert exc.value.code == 1
        assert secret_target.read_text(encoding="utf-8") == "do-not-read-or-truncate"

        # FIFO refused without blocking on clear, read, or follow
        log_path.unlink()
        os.mkfifo(log_path, 0o600)
        for args in (
            ["symcomp", "--clear"],
            ["symcomp", "-n", "10"],
            ["symcomp", "-f"],
        ):
            with pytest.raises(SystemExit) as exc:
                handle_logs_command(args, base_dir=tmp_path)
            assert exc.value.code == 1

        # Mid-follow symlink swap refuses cleanly without leaking target contents
        log_path.unlink()
        log_path.write_text("ok\n", encoding="utf-8")
        out = io.StringIO()
        errors: list[BaseException] = []

        def _run_follow() -> None:
            try:
                follow_log_stream(log_path, out, poll_interval=0.02, max_idle_polls=40)
            except BaseException as exc:
                errors.append(exc)

        t = threading.Thread(target=_run_follow, daemon=True)
        t.start()
        import time
        time.sleep(0.05)
        log_path.unlink()
        log_path.symlink_to(secret_target)
        t.join(timeout=2.0)
        assert errors and isinstance(errors[0], OSError)
        assert "do-not-read-or-truncate" not in out.getvalue()
        assert secret_target.read_text(encoding="utf-8") == "do-not-read-or-truncate"


# ---------------------------------------------------------------------------
# #235: Full compartment identity & suffix preservation in bui shell picker
# ---------------------------------------------------------------------------


class TestShellPickerIdentity:
    """Verify full name/policy & distinguishing suffixes remain visible in CompartmentPickerApp (#235)."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("size", [(120, 30), (64, 22)])
    async def test_picker_distinguishes_long_prefix_names_and_matches_enter(self, tmp_path, size):
        comp_prod = create_compartment(
            "engineering-europe-services-prod",
            policy="ai-cli",
            color="blue",
            description="",
            base_dir=tmp_path,
        )
        comp_test = create_compartment(
            "engineering-europe-services-test",
            policy="ai-cli",
            color="blue",
            description="",
            base_dir=tmp_path,
        )

        app = CompartmentPickerApp(compartments=[comp_prod, comp_test], running_names=set())
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            opt_list = app.query_one("#picker-list", OptionList)
            row0 = opt_list.get_option_at_index(0).prompt.plain
            row1 = opt_list.get_option_at_index(1).prompt.plain
            assert row0 != row1
            assert "prod" in row0
            assert "test" in row1

            desc0 = str(app.query_one("#picker-desc", Static).render())
            assert "engineering-europe-services-prod" in desc0
            assert "[ai-cli]" in desc0

            # Navigate down and confirm detail panel updates to full -test identity
            await pilot.press("down")
            await pilot.pause()
            desc1 = str(app.query_one("#picker-desc", Static).render())
            assert "engineering-europe-services-test" in desc1
            assert "[ai-cli]" in desc1

            # Filter to -prod and confirm Enter returns the displayed target
            await pilot.press("p", "r", "o", "d")
            await pilot.pause()
            desc_f = str(app.query_one("#picker-desc", Static).render())
            assert "engineering-europe-services-prod" in desc_f
            await pilot.press("enter")
            await pilot.pause()
        assert app.return_value == "engineering-europe-services-prod"
