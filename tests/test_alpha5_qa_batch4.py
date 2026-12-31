"""Alpha 5 QA Batch 4 regression tests (#324, #325, #341).

Covers:
- #324: LaunchCommandModal permissions preview at 100x36 (no 60-col/4-row clip,
  visible & vertically scrollable for long paths and multiple keys, ConfirmActionModal
  scroll container for multi-instance restart previews).
- #341: Inspector Restart Now error/partial-failure handling & live re-sampling,
  lock-free read-only preview_compartment_permissions(), and residual TUI/registry
  terminal-escape + Rich markup sanitization.
- #325: Per-launch --policy override never silently widens an explicit-secret
  compartment (interactive & non-interactive, upgraded & customized policies,
  explicit file paths, unreadable base policy fail-closed, preview parity).
"""

from __future__ import annotations

import fcntl
import json
import os
import threading
from pathlib import Path
from unittest.mock import patch

import pytest
from rich.text import Text
from textual.containers import VerticalScroll
from textual.widgets import Checkbox, DataTable, Label, Static

from bui.core.compartments import (
    Compartment,
    create_compartment,
    set_compartment_secret,
)
from bui.core.default_profiles import (
    _sync_single_profile,
    build_starter_profiles,
    ensure_profiles_initialized,
)
from bui.core.launch import (
    preview_compartment_permissions,
    run_compartment_command,
)
from bui.core.model import BoundDirectory, SandboxConfig
from bui.core.runtime import RunningInstance, register_running_instance
from bui.manager.app import CompartmentManagerApp
from bui.manager.inspector import CompartmentInspectorScreen
from bui.manager.inspector_modals import PolicyEditorModal
from bui.manager.modals import ConfirmActionModal, LaunchCommandModal
from bui.tui.app import BubblewrapTUI
from helpers.procfs import write_fake_proc as _write_fake_proc


def _visible_preview_text(scroll: VerticalScroll, preview: Static) -> str:
    """Return ONLY the rendered text rows currently visible inside ``scroll``'s viewport."""
    start = int(scroll.scroll_y)
    viewport_h = scroll.scrollable_content_region.height
    total_h = preview.virtual_size.height
    lines: list[str] = []
    for y in range(start, min(total_h, start + viewport_h)):
        lines.append(preview.render_line(y).text.rstrip())
    return "\n".join(lines)


def _seed_running_instance(
    tmp_path: Path,
    *,
    comp_root: Path,
    running_dir: Path,
    proc_root: Path,
    name: str,
    policy: str = "ai-cli",
    command: list[str] | None = None,
    detached: bool = True,
    instance_id: str = "inst0001",
    pid: int = 45001,
    no_secrets: bool = False,
    secret_names: list[str] | None = None,
    has_custom_overrides: bool = False,
    custom_override_reasons: list[str] | None = None,
) -> RunningInstance:
    if not (comp_root / name / "compartment.json").exists():
        create_compartment(name, policy=policy, base_dir=comp_root)
    cmd = command or ["/usr/bin/app"]
    _write_fake_proc(proc_root, pid=pid, ppid=1, name="app", cmdline=cmd)
    cg_dir = tmp_path / f"bui-{name}-{instance_id}.scope"
    cg_dir.mkdir(exist_ok=True)
    (cg_dir / "cgroup.procs").write_text(f"{pid}\n", encoding="utf-8")
    (cg_dir / "memory.current").write_text(str(8 * 1024 * 1024), encoding="utf-8")
    (cg_dir / "cpu.stat").write_text("usage_usec 50000\n", encoding="utf-8")
    (cg_dir / "cgroup.freeze").write_text("0\n", encoding="utf-8")
    inst = RunningInstance(
        instance_id=instance_id,
        compartment=name,
        command=cmd,
        root_pid=pid,
        cgroup_path=str(cg_dir),
        detached=detached,
        network_mode="filter",
        no_secrets=no_secrets,
        secret_names=list(secret_names or []),
        has_custom_overrides=has_custom_overrides,
        custom_override_reasons=list(custom_override_reasons or []),
    )
    register_running_instance(inst, running_dir=running_dir)
    return inst


# ---------------------------------------------------------------------------
# #324: Reachable, non-clipped permissions preview at 100x36
# ---------------------------------------------------------------------------


class TestPermissionsPreviewVisibilityAndScrolling324:
    @pytest.mark.asyncio
    async def test_launch_modal_100x36_displays_writable_paths_and_keys_without_clipping(
        self, tmp_path, monkeypatch
    ):
        """Reproduces QA's 100x36 persistent ai-gui-electron + Bind CWD + 2 keys case."""
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        project_cwd = tmp_path / "workspace-alpha5-electron-project"
        project_cwd.mkdir()
        monkeypatch.chdir(project_cwd)

        create_compartment("electron-qa", policy="ai-gui-electron", base_dir=comp_root)
        set_compartment_secret("electron-qa", "SYNTH_ALPHA_KEY", "VAL_NEVER_SHOWN_1", base_dir=comp_root)
        set_compartment_secret("electron-qa", "SYNTH_BETA_KEY", "VAL_NEVER_SHOWN_2", base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            host_desktop_dirs=[],
            refresh_interval=0,
        )
        async with app.run_test(size=(100, 36)) as pilot:
            await pilot.pause()
            await pilot.press("l")
            await pilot.pause(0.1)
            assert isinstance(app.screen, LaunchCommandModal)

            # Check Bind CWD just like the QA repro
            app.screen.query_one("#launch-bind-cwd", Checkbox).value = True
            await pilot.pause(0.1)

            modal_box = app.screen.query_one("#launch-command-modal")
            scroll = app.screen.query_one("#launch-permissions-scroll", VerticalScroll)
            preview = app.screen.query_one("#launch-permissions-preview", Static)

            # Modal must get its intended wider layout (not crushed by .manager-modal to 68)
            assert modal_box.region.width >= 80
            assert scroll.scrollable_content_region.height >= 5

            # Collect what is actually visible on screen (plus scrolling if wrapped past viewport)
            visible_chunks = [_visible_preview_text(scroll, preview)]
            if scroll.max_scroll_y > 0:
                scroll.scroll_end(animate=False)
                await pilot.pause(0.05)
                visible_chunks.append(_visible_preview_text(scroll, preview))
            reachable = "\n".join(visible_chunks)
            reachable_unwrapped = "".join(line.strip() for line in reachable.splitlines())

            assert str(project_cwd) in reachable_unwrapped
            assert "SYNTH_ALPHA_KEY" in reachable
            assert "SYNTH_BETA_KEY" in reachable
            assert "VAL_NEVER_SHOWN_1" not in reachable
            assert "VAL_NEVER_SHOWN_2" not in reachable

    @pytest.mark.asyncio
    async def test_launch_modal_100x36_scrolls_to_reveal_long_paths_and_many_keys(
        self, tmp_path, monkeypatch
    ):
        """With very long writable paths and many keys, VerticalScroll scrolls to reveal every grant."""
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)

        deep_mount = (
            tmp_path
            / "organization-monorepo-checkout"
            / "services-platform-backend"
            / "component-with-very-long-directory-name-for-scroll-test"
        )
        deep_mount.mkdir(parents=True)
        cwd_mount = (
            tmp_path
            / "active-working-directory-with-another-very-long-name"
            / "subproject-frontend-app"
        )
        cwd_mount.mkdir(parents=True)
        monkeypatch.chdir(cwd_mount)

        create_compartment(
            "long-preview",
            policy="ai-gui-electron",
            bound_dirs=[BoundDirectory(path=deep_mount, readonly=False)],
            base_dir=comp_root,
        )
        keys = [f"SYNTH_LONG_SERVICE_CREDENTIAL_KEY_{i:02d}" for i in range(1, 9)]
        for idx, k in enumerate(keys):
            set_compartment_secret("long-preview", k, f"SECRET_RAW_VALUE_{idx}", base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            host_desktop_dirs=[],
            refresh_interval=0,
        )
        async with app.run_test(size=(100, 36)) as pilot:
            await pilot.pause()
            await pilot.press("l")
            await pilot.pause(0.1)
            assert isinstance(app.screen, LaunchCommandModal)

            app.screen.query_one("#launch-bind-cwd", Checkbox).value = True
            await pilot.pause(0.1)

            scroll = app.screen.query_one("#launch-permissions-scroll", VerticalScroll)
            preview = app.screen.query_one("#launch-permissions-preview", Static)

            # Content overflows viewport, so vertical scrolling MUST be available
            assert scroll.max_scroll_y > 0

            # Sweep viewport from top to bottom via real scroll positions
            seen_lines: list[str] = []
            max_y = int(scroll.max_scroll_y)
            step = max(1, scroll.scrollable_content_region.height - 1)
            for pos in list(range(0, max_y, step)) + [max_y]:
                scroll.scroll_to(y=pos, animate=False)
                await pilot.pause(0.02)
                seen_lines.append(_visible_preview_text(scroll, preview))

            # Join without hard wraps breaking long tokens when checking reachability
            combined_raw = "\n".join(seen_lines)
            combined_joined = "".join(line.strip() for line in combined_raw.splitlines())

            assert "component-with-very-long-directory-name-for-scroll-test" in combined_joined
            assert "subproject-frontend-app" in combined_joined
            for k in keys:
                assert k in combined_raw or k in combined_joined
            for idx in range(len(keys)):
                assert f"SECRET_RAW_VALUE_{idx}" not in combined_raw

    @pytest.mark.asyncio
    async def test_confirm_action_modal_wraps_message_in_vertical_scroll(self, tmp_path):
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        create_compartment("confirm-scroll", policy="ai-cli", base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        long_msg = "\n".join(f"Line {i:02d}: Managed secrets: SYNTH_KEY_{i:02d}" for i in range(1, 35))
        async with app.run_test(size=(100, 36)) as pilot:
            await pilot.pause()
            app.push_screen(ConfirmActionModal("Restart preview", long_msg))
            await pilot.pause(0.1)
            scroll = app.screen.query_one("#confirm-message-scroll", VerticalScroll)
            msg = app.screen.query_one("#confirm-message", Static)
            assert scroll.max_scroll_y > 0
            scroll.scroll_end(animate=False)
            await pilot.pause(0.05)
            assert "SYNTH_KEY_34" in _visible_preview_text(scroll, msg)


# ---------------------------------------------------------------------------
# #341: Inspector Restart Now error/race handling, lock-free preview, sanitization
# ---------------------------------------------------------------------------


class TestInspectorRestartAndLockFreePreviewAndSanitization341:
    @pytest.mark.asyncio
    async def test_inspector_restart_surfaces_spawn_failure_trusted_uri_and_keeps_banner(
        self, tmp_path
    ):
        comp_root = tmp_path / "compartments"
        running_dir = tmp_path / "running"
        proc_root = tmp_path / "proc"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)

        _seed_running_instance(
            tmp_path,
            comp_root=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            name="fail-relaunch",
            policy="ai-cli",
            command=["/usr/bin/app-fail"],
            instance_id="ffff1111",
            pid=45101,
        )
        # Keep an interactive shell running too so snapshots remain non-empty and
        # _restart_required must stay True across the failed detached relaunch.
        _seed_running_instance(
            tmp_path,
            comp_root=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            name="fail-relaunch",
            policy="ai-cli",
            command=["/bin/bash"],
            detached=False,
            instance_id="shll1112",
            pid=45102,
        )
        log_uri = (comp_root / "fail-relaunch" / "launch.log").resolve().as_uri()
        spoof_uri = "file:///etc/passwd"

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(110, 36)) as pilot:
            await pilot.pause()
            insp = CompartmentInspectorScreen("fail-relaunch")
            app.push_screen(insp)
            await pilot.pause()
            insp._restart_required = True
            insp._update_restart_banner()
            await pilot.pause()

            with patch("bui.core.runtime.lifecycle.os.kill"), patch.object(
                app,
                "_spawn_launcher",
                return_value=(
                    False,
                    f"Launch failed (See log: {spoof_uri}) (See log: {log_uri})",
                    log_uri,
                ),
            ):
                await pilot.click("#btn-restart-compartment")
                await pilot.pause()
                await pilot.click("#confirm-ok-btn")
                await pilot.pause()

                assert insp._restart_required is True
                status_bar = insp.query_one("#inspector-status", Static)
                assert status_bar.has_class("status-error")
                rendered = status_bar.render()
                assert "restart failed" in rendered.plain.lower()
                links = [
                    getattr(s.style, "link", None)
                    for s in rendered.spans
                    if getattr(s.style, "link", None)
                ]
                assert links == [log_uri]

    @pytest.mark.asyncio
    async def test_inspector_restart_sole_instance_failure_survives_empty_live_poll_and_sampler_error_aborts_341(
        self, tmp_path
    ):
        """#341 QA recheck: failed relaunch with NO second shell preserves banner across empty poll;
        pre-restart sampler exception aborts cleanly without killing or launching."""
        from textual.containers import Horizontal

        comp_root = tmp_path / "compartments"
        running_dir = tmp_path / "running"
        proc_root = tmp_path / "proc"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)

        # Case 1: Sole detached instance (no second interactive shell) fails to relaunch
        _seed_running_instance(
            tmp_path,
            comp_root=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            name="sole-fail",
            policy="ai-cli",
            command=["/usr/bin/app-sole"],
            instance_id="sole1111",
            pid=45301,
        )
        log_uri = (comp_root / "sole-fail" / "launch.log").resolve().as_uri()
        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(110, 36)) as pilot:
            await pilot.pause()
            insp = CompartmentInspectorScreen("sole-fail")
            app.push_screen(insp)
            await pilot.pause()
            insp._restart_required = True
            insp._update_restart_banner()
            await pilot.pause()

            with patch("bui.core.runtime.lifecycle.os.kill"), patch.object(
                app,
                "_spawn_launcher",
                return_value=(False, f"Launch failed (See log: {log_uri})", log_uri),
            ):
                await pilot.click("#btn-restart-compartment")
                await pilot.pause()
                await pilot.click("#confirm-ok-btn")
                # Let the background live poll run and deliver empty snapshots=[]
                await pilot.pause(0.25)

                assert insp._snapshots == []
                assert insp._restart_required is True
                banner = insp.query_one("#restart-banner", Horizontal)
                assert not banner.has_class("hidden")
                assert "Restart failed" in str(insp.query_one("#restart-banner-text", Static).render())
                status_bar = insp.query_one("#inspector-status", Static)
                assert status_bar.has_class("status-error")
                assert "restart failed" in status_bar.render().plain.lower()

        # Case 2: Sampler exception right before restart MUST abort without kill or spawn
        _seed_running_instance(
            tmp_path,
            comp_root=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            name="sampler-err",
            policy="ai-cli",
            command=["/usr/bin/app-samp"],
            instance_id="samp2222",
            pid=45302,
        )
        app2 = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app2.run_test(size=(110, 36)) as pilot:
            await pilot.pause()
            insp2 = CompartmentInspectorScreen("sampler-err")
            app2.push_screen(insp2)
            await pilot.pause()
            insp2._restart_required = True
            insp2._update_restart_banner()
            await pilot.pause()

            await pilot.click("#btn-restart-compartment")
            await pilot.pause()
            assert isinstance(app2.screen, ConfirmActionModal)

            with (
                patch.object(
                    app2._sampler,
                    "sample_compartment_snapshots",
                    side_effect=OSError("procfs unavailable"),
                ),
                patch("bui.manager.inspector.kill_instance") as mock_kill,
                patch.object(app2, "_spawn_launcher") as mock_spawn,
            ):
                await pilot.click("#confirm-ok-btn")
                await pilot.pause()

                mock_kill.assert_not_called()
                mock_spawn.assert_not_called()
                status_bar2 = insp2.query_one("#inspector-status", Static)
                assert status_bar2.has_class("status-error")
                assert "restart aborted" in status_bar2.render().plain.lower()
                assert "procfs unavailable" in status_bar2.render().plain
                assert insp2._restart_required is True

    @pytest.mark.asyncio
    async def test_inspector_restart_skips_exited_instance_and_rechecks_overrides(
        self, tmp_path
    ):
        comp_root = tmp_path / "compartments"
        running_dir = tmp_path / "running"
        proc_root = tmp_path / "proc"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)

        _seed_running_instance(
            tmp_path,
            comp_root=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            name="race-comp",
            policy="ai-cli",
            command=["/usr/bin/stay-alive"],
            instance_id="live1111",
            pid=45201,
        )
        _seed_running_instance(
            tmp_path,
            comp_root=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            name="race-comp",
            policy="ai-cli",
            command=["/usr/bin/already-exited"],
            instance_id="gone2222",
            pid=45202,
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(110, 36)) as pilot:
            await pilot.pause()
            insp = CompartmentInspectorScreen("race-comp")
            app.push_screen(insp)
            await pilot.pause()
            insp._restart_required = True
            insp._update_restart_banner()
            await pilot.pause()

            with patch("bui.core.runtime.lifecycle.os.kill"), patch.object(
                app, "_spawn_launcher", return_value=(True, "Launched", None)
            ) as mock_spawn:
                await pilot.click("#btn-restart-compartment")
                await pilot.pause()
                assert isinstance(app.screen, ConfirmActionModal)

                # Simulate gone2222 exiting while the confirmation modal is open
                (running_dir / "gone2222.json").unlink()
                (proc_root / "45202" / "stat").unlink()

                await pilot.click("#confirm-ok-btn")
                await pilot.pause()

                assert mock_spawn.call_count == 1
                assert mock_spawn.call_args.args[1] == ["/usr/bin/stay-alive"]

    def test_preview_compartment_permissions_is_lock_free_and_read_only(self, tmp_path):
        """Must not block on an exclusive compartment_lock, create .locks/, or rewrite legacy JSON."""
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)

        # 1. Fresh compartment without .locks/ and without media_id (legacy metadata)
        comp_dir = comp_root / "legacy-ro"
        comp_dir.mkdir(parents=True)
        (comp_dir / "home").mkdir()
        raw_meta = {
            "name": "legacy-ro",
            "policy": "ai-cli",
            "color": "blue",
            "disposable": False,
        }
        meta_path = comp_dir / "compartment.json"
        meta_path.write_text(json.dumps(raw_meta), encoding="utf-8")
        sec_file = comp_dir / "secrets.env"
        sec_file.write_text("SYNTH_RO_KEY=never_printed_val\n", encoding="utf-8")
        os.chmod(sec_file, 0o600)

        assert not (comp_root / ".locks").exists()
        preview = preview_compartment_permissions(
            "legacy-ro",
            base_dir=comp_root,
            profiles_dir=profiles_dir,
            bind_cwd=False,
        )
        assert preview.selected_secret_keys == ("SYNTH_RO_KEY",)
        assert "never_printed_val" not in preview.format_text()
        assert not (comp_root / ".locks").exists()
        assert "media_id" not in json.loads(meta_path.read_text(encoding="utf-8"))

        # 2. Hold a real OS-level exclusive flock (simulating another process)
        locks_dir = comp_root / ".locks"
        locks_dir.mkdir(mode=0o700)
        lock_file = locks_dir / "legacy-ro.lock"
        fd = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            result: dict[str, object] = {}

            def _run_preview() -> None:
                result["preview"] = preview_compartment_permissions(
                    "legacy-ro",
                    base_dir=comp_root,
                    profiles_dir=profiles_dir,
                    bind_cwd=False,
                )

            t = threading.Thread(target=_run_preview, daemon=True)
            t.start()
            t.join(timeout=2.0)
            assert not t.is_alive(), "preview_compartment_permissions blocked on exclusive flock!"
            assert result["preview"].selected_secret_keys == ("SYNTH_RO_KEY",)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    @pytest.mark.asyncio
    async def test_residual_tui_manager_and_registry_sanitization(self, tmp_path):
        osc52 = "\x1b]52;c;cHduZWQ=\x1b\\"
        csi = "\x1b[31m"

        # 1. RunningInstance.from_dict rejects control-char-tainted custom_override_reasons
        loaded = RunningInstance.from_dict(
            {
                "instance_id": "san12345",
                "compartment": "san-comp",
                "command": ["/bin/true"],
                "root_pid": 9999,
                "has_custom_overrides": True,
                "custom_override_reasons": [f"--policy{osc52}", f"--bind{csi}", "--bind-rw"],
            }
        )
        assert loaded.custom_override_reasons == ["--bind-rw"]

        # 2. BubblewrapTUI header title and status bar sanitize escapes & keep literal markup
        cfg = SandboxConfig(command=[f"/bin/echo{osc52}[bold red]hi[/]"])
        tui_app = BubblewrapTUI(config=cfg, edit_only=False)
        async with tui_app.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            hdr = tui_app.query_one("#header-title", Label).render()
            assert "\x1b" not in hdr.plain
            assert "cHduZWQ=" not in hdr.plain
            assert "[bold red]hi[/]" in hdr.plain

            tui_app._set_status(f"Error: bad {osc52}{csi}[red]tag[/]")
            await pilot.pause()
            st = tui_app.query_one("#status-bar", Static).render()
            assert "\x1b" not in st.plain
            assert "cHduZWQ=" not in st.plain
            assert "[red]tag[/]" in st.plain

        # 3. Manager table policy cell & PolicyEditorModal title sanitize escapes/markup
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        create_compartment("pol-san", policy="untrusted", base_dir=comp_root)
        # Craft a policy filename/reference containing Rich markup brackets
        tricky_policy = profiles_dir / "custom[bold]pol.json"
        tricky_policy.write_text(
            (profiles_dir / "untrusted.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        meta_path = comp_root / "pol-san" / "compartment.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["policy"] = f"custom{osc52}[bold]pol"
        meta_path.write_text(json.dumps(meta), encoding="utf-8")

        mgr = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with mgr.run_test(size=(110, 36)) as pilot:
            await pilot.pause()
            tbl = mgr.query_one("#compartments-table", DataTable)
            row = tbl.get_row_at(0)
            assert isinstance(row[1], Text)
            assert isinstance(row[2], Text)
            assert "\x1b" not in row[2].plain
            assert "cHduZWQ=" not in row[2].plain
            assert "[bold]pol" in row[2].plain

            mgr.push_screen(PolicyEditorModal(tricky_policy))
            await pilot.pause()
            title_lbl = mgr.screen.query_one(".modal-title", Label)
            assert "[bold]pol" in str(title_lbl.render())


# ---------------------------------------------------------------------------
# #325: Per-launch --policy override never silently widens explicit secrets
# ---------------------------------------------------------------------------


class TestPerLaunchPolicyOverrideSecretGuard325:
    def _run_stubbed(
        self,
        comp_name: str,
        *,
        comp_root: Path,
        profiles_dir: Path,
        profile_override: str | None = None,
        secret_names: list[str] | None = None,
        no_secrets: bool = False,
        use_pty: bool = False,
        quiet: bool = False,
    ) -> dict[str, object]:
        captured: dict[str, object] = {}

        def _fake_exec(cfg, file_map, build_fn, sandbox_name, overlay_dirs, **kw):
            captured["config"] = cfg
            captured["secret_keys"] = tuple(kw.get("secret_keys") or ())
            captured["secrets_payload"] = kw.get("secrets_payload")
            return 0

        with (
            patch("bui.core.launch.BUI_PROFILES_DIR", profiles_dir),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.apply_host_path_binds", return_value=[]),
            patch("bui.core.launch.execute_sandbox", side_effect=_fake_exec),
        ):
            rc = run_compartment_command(
                comp_name,
                ["/bin/true"],
                profile_override=profile_override,
                base_dir=comp_root,
                bind_cwd=False,
                use_pty=use_pty,
                quiet=quiet,
                no_secrets=no_secrets,
                secret_names=secret_names,
            )
        assert rc == 0
        return captured

    @pytest.mark.parametrize("use_pty", [False, True], ids=["noninteractive", "interactive"])
    def test_persistent_untrusted_with_ai_cli_override_withholds_secrets_by_default(
        self, tmp_path, capsys, use_pty
    ):
        """QA repro: persistent untrusted + 2 keys + --policy ai-cli must deliver 0 keys unless --secret."""
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        ensure_profiles_initialized(profiles_dir)

        create_compartment("untrusted-box", policy="untrusted", base_dir=comp_root)
        set_compartment_secret("untrusted-box", "SYNTH_ONE", "TOP_SECRET_ALPHA", base_dir=comp_root)
        set_compartment_secret("untrusted-box", "SYNTH_TWO", "TOP_SECRET_BETA", base_dir=comp_root)

        # Default launch under untrusted -> 0 keys
        cap_base = self._run_stubbed(
            "untrusted-box",
            comp_root=comp_root,
            profiles_dir=profiles_dir,
            use_pty=use_pty,
        )
        assert cap_base["secret_keys"] == ()
        assert cap_base["secrets_payload"] is None

        # One-time --policy ai-cli override -> STILL 0 keys, no keyring unlock!
        with patch("bui.core.launch.prepare_launch_secrets_payload") as mock_prep:
            cap_override = self._run_stubbed(
                "untrusted-box",
                comp_root=comp_root,
                profiles_dir=profiles_dir,
                profile_override="ai-cli",
                use_pty=use_pty,
            )
            mock_prep.assert_not_called()

        assert cap_override["secret_keys"] == ()
        assert cap_override["secrets_payload"] is None
        assert cap_override["config"].environment.secrets_delivery == "explicit"

        io = capsys.readouterr()
        assert "does not widen explicit secret delivery" in io.err
        assert "TOP_SECRET_ALPHA" not in io.err and "TOP_SECRET_ALPHA" not in io.out
        assert "TOP_SECRET_BETA" not in io.err and "TOP_SECRET_BETA" not in io.out

        # Preview matches execution 100%
        prev = preview_compartment_permissions(
            "untrusted-box",
            base_dir=comp_root,
            profiles_dir=profiles_dir,
            profile_override="ai-cli",
            bind_cwd=False,
        )
        assert prev.selected_secret_keys == ()
        assert "does not widen explicit secret delivery" in prev.secret_selection_note
        assert "TOP_SECRET_ALPHA" not in prev.format_text()

        # Explicit --secret SYNTH_ONE delivers ONLY SYNTH_ONE
        cap_sel = self._run_stubbed(
            "untrusted-box",
            comp_root=comp_root,
            profiles_dir=profiles_dir,
            profile_override="ai-cli",
            secret_names=["SYNTH_ONE"],
            use_pty=use_pty,
        )
        assert cap_sel["secret_keys"] == ("SYNTH_ONE",)
        assert "SYNTH_ONE=" in str(cap_sel["secrets_payload"])
        assert "SYNTH_TWO=" not in str(cap_sel["secrets_payload"])

        prev_sel = preview_compartment_permissions(
            "untrusted-box",
            base_dir=comp_root,
            profiles_dir=profiles_dir,
            profile_override="ai-cli",
            bind_cwd=False,
            secret_names=["SYNTH_ONE"],
        )
        assert prev_sel.selected_secret_keys == ("SYNTH_ONE",)

    def test_customized_and_upgraded_explicit_policies_block_override_widening(
        self, tmp_path, capsys
    ):
        """Covers customized explicit ai-cli after upgrade sync AND upgraded alpha3 untrusted + explicit file override."""
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        defaults_dir = profiles_dir / ".defaults"
        defaults_dir.mkdir(parents=True)

        starters = build_starter_profiles()
        # 1. User customized ai-cli to explicit; simulate alpha3 -> alpha5 upgrade sync
        old_ai_baseline = json.loads(json.dumps(starters["ai-cli"]))
        old_ai_baseline["_process_group"]["_values"]["tasks_max"] = "256"
        custom_ai = json.loads(json.dumps(old_ai_baseline))
        custom_ai["_environment_group"]["_values"]["secrets_delivery"] = "explicit"

        (profiles_dir / "ai-cli.json").write_text(json.dumps(custom_ai), encoding="utf-8")
        (defaults_dir / "ai-cli.json").write_text(json.dumps(old_ai_baseline), encoding="utf-8")
        assert _sync_single_profile(
            profiles_dir / "ai-cli.json",
            defaults_dir / "ai-cli.json",
            starters["ai-cli"],
        ) is True

        # 2. Untouched alpha3 untrusted (previously "all") awaiting upgrade sync
        old_untrusted = json.loads(json.dumps(starters["untrusted"]))
        old_untrusted["_environment_group"]["_values"]["secrets_delivery"] = "all"
        (profiles_dir / "untrusted.json").write_text(json.dumps(old_untrusted), encoding="utf-8")
        (defaults_dir / "untrusted.json").write_text(json.dumps(old_untrusted), encoding="utf-8")
        (defaults_dir / ".stamp").write_text("v1:stale-alpha3", encoding="utf-8")

        # External explicit policy file with secrets_delivery="all"
        ext_policy = tmp_path / "wider-override.json"
        ext_policy.write_text(json.dumps(starters["browser"]), encoding="utf-8")

        create_compartment("custom-ai-comp", policy="ai-cli", base_dir=comp_root)
        set_compartment_secret("custom-ai-comp", "SYNTH_K1", "SECRET_CUSTOM_1", base_dir=comp_root)
        set_compartment_secret("custom-ai-comp", "SYNTH_K2", "SECRET_CUSTOM_2", base_dir=comp_root)

        # Launching customized explicit ai-cli with --policy browser -> 0 keys
        cap1 = self._run_stubbed(
            "custom-ai-comp",
            comp_root=comp_root,
            profiles_dir=profiles_dir,
            profile_override="browser",
        )
        assert cap1["secret_keys"] == ()
        assert cap1["secrets_payload"] is None

        # Launching untouched upgraded untrusted with explicit file --policy /tmp/wider-override.json ->
        # initialize_base=True syncs untrusted.json to "explicit" and withholds all keys!
        create_compartment("upgraded-untrusted", policy="untrusted", base_dir=comp_root)
        set_compartment_secret("upgraded-untrusted", "SYNTH_U1", "SECRET_UPG_1", base_dir=comp_root)
        set_compartment_secret("upgraded-untrusted", "SYNTH_U2", "SECRET_UPG_2", base_dir=comp_root)

        cap2 = self._run_stubbed(
            "upgraded-untrusted",
            comp_root=comp_root,
            profiles_dir=profiles_dir,
            profile_override=str(ext_policy),
        )
        assert cap2["secret_keys"] == ()
        assert cap2["secrets_payload"] is None

        # Missing/removed base policy fails closed to explicit when overridden
        create_compartment("missing-base", policy="deleted-custom", base_dir=comp_root)
        set_compartment_secret("missing-base", "SYNTH_M1", "SECRET_MISS_1", base_dir=comp_root)
        cap3 = self._run_stubbed(
            "missing-base",
            comp_root=comp_root,
            profiles_dir=profiles_dir,
            profile_override="ai-cli",
        )
        assert cap3["secret_keys"] == ()
        assert cap3["secrets_payload"] is None

        io = capsys.readouterr()
        for val in ("SECRET_CUSTOM_1", "SECRET_CUSTOM_2", "SECRET_UPG_1", "SECRET_UPG_2", "SECRET_MISS_1"):
            assert val not in io.out and val not in io.err

    def test_all_to_all_override_keeps_automatic_delivery_and_narrowing_stays_explicit(
        self, tmp_path
    ):
        """Positive control: persistent ai-cli (all) -> browser (all) is not widening; -> untrusted narrows."""
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        ensure_profiles_initialized(profiles_dir)

        create_compartment("persist-ai", policy="ai-cli", base_dir=comp_root)
        set_compartment_secret("persist-ai", "SYNTH_P1", "VAL_P1", base_dir=comp_root)
        set_compartment_secret("persist-ai", "SYNTH_P2", "VAL_P2", base_dir=comp_root)

        # all -> all: delivers both keys
        cap_same = self._run_stubbed(
            "persist-ai",
            comp_root=comp_root,
            profiles_dir=profiles_dir,
            profile_override="browser",
            quiet=True,
        )
        assert set(cap_same["secret_keys"]) == {"SYNTH_P1", "SYNTH_P2"}

        # all -> explicit (narrowing): delivers 0 keys
        cap_narrow = self._run_stubbed(
            "persist-ai",
            comp_root=comp_root,
            profiles_dir=profiles_dir,
            profile_override="untrusted",
            quiet=True,
        )
        assert cap_narrow["secret_keys"] == ()
        assert cap_narrow["secrets_payload"] is None
