"""Regression tests for Alpha 5 Batch 3 (#306, #310, #324, #325).

Covers:
- #306 (H-10, M-14): Terminal escape (OSC 52 / CSI / C1), Rich markup, and spoofable OSC 8 link hardening.
- #310 (H-11): Preserving --no-secrets / --secret scoping, blocking non-reproducible CLI overrides,
  and failing closed on RuntimeControlError during Inspector Restart Now.
- #324 (A19): Pre-launch and pre-restart effective permissions preview matching execution without secret values.
- #325 (A20): Managed secret defaults (persistent vs disposable), upgrade preservation, and widening consent.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest
from rich.text import Text
from textual.widgets import Checkbox, DataTable, Input, OptionList, Select, Static

from bui.cli.desktop import handle_desktop_command, handle_shim_command
from bui.core.commandoutput import print_notice_box
from bui.core.compartments import (
    Compartment,
    create_compartment,
    load_compartment,
    set_compartment_secret,
)
from bui.core.default_profiles import (
    _sync_single_profile,
    build_starter_profiles,
    describe_secret_delivery_default,
    detect_legacy_starter_security_regressions,
    ensure_profiles_initialized,
)
from bui.core.desktop import DesktopEntryInfo
from bui.core.fileutils import sanitize_terminal_text
from bui.core.git_protect import GitProtectionSnapshot, quarantine_new_git_entries
from bui.core.launch import (
    preview_compartment_permissions,
    run_compartment_command,
)
from bui.core.model.bound_directory import BoundDirectory
from bui.core.profiles import Profile
from bui.core.runtime import (
    InstanceSnapshot,
    RunningInstance,
    RuntimeControlError,
    register_running_instance,
)
from bui.manager.app import CompartmentManagerApp
from bui.manager.inspector import CompartmentInspectorScreen
from bui.manager.inspector_modals import AddMountModal, PolicyEditorModal, SandboxAppPickerModal
from bui.manager.modals import ConfirmActionModal, LaunchCommandModal, NewCompartmentModal
from bui.manager.models import format_status_text
from bui.manager.path_suggest import PathSuggestion, format_path_suggestion
from bui.manager.tabs.network_models import format_network_summary
from helpers.procfs import write_fake_proc as _write_fake_proc


def _seed_running_instance(
    tmp_path: Path,
    *,
    comp_root: Path,
    running_dir: Path,
    proc_root: Path,
    name: str,
    policy: str = "ai-cli",
    disposable: bool = False,
    command: list[str] | None = None,
    detached: bool = True,
    instance_id: str = "inst0001",
    pid: int = 44001,
    no_secrets: bool = False,
    secret_names: list[str] | None = None,
    has_custom_overrides: bool = False,
    custom_override_reasons: list[str] | None = None,
) -> RunningInstance:
    if not (comp_root / name / "compartment.json").exists():
        create_compartment(name, policy=policy, disposable=disposable, base_dir=comp_root)
    cmd = command or ["/opt/app/bin"]
    _write_fake_proc(proc_root, pid=pid, ppid=1, name="app", cmdline=cmd)
    cg_dir = tmp_path / f"bui-{name}-{instance_id}.scope"
    cg_dir.mkdir(exist_ok=True)
    (cg_dir / "cgroup.procs").write_text(f"{pid}\n")
    (cg_dir / "memory.current").write_text(str(16 * 1024 * 1024))
    (cg_dir / "cpu.stat").write_text("usage_usec 100000\n")
    (cg_dir / "cgroup.freeze").write_text("0\n")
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
# #306 (H-10, M-14): Terminal escape, Rich markup & spoofable OSC 8 hardening
# ---------------------------------------------------------------------------


class TestTerminalEscapeAndOsc8Hardening306:
    def test_sanitize_terminal_text_strips_st_osc52_csi_and_c1_escapes(self):
        payload = (
            "ok"
            "\x1b]52;c;cHduZWQ=\x1b\\"
            "\x1b]52;c;YmFk\x07"
            "\x1b[2J\x1b[H"
            "\x9d52;c;c1bad\x9c"
            "\x9b31m"
            "end"
            "\x1b]52;c;unterminated"
        )
        cleaned = sanitize_terminal_text(payload)
        assert "\x1b" not in cleaned
        assert "\x9d" not in cleaned
        assert "\x9b" not in cleaned
        assert "cHduZWQ=" not in cleaned
        assert "c1bad" not in cleaned
        assert "unterminated" not in cleaned
        assert cleaned == "okend"

    @pytest.mark.asyncio
    async def test_launch_modal_strips_osc52_csi_and_markup_from_home_bin_filenames(self, tmp_path):
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        comp = create_compartment("esc-comp", policy="ai-cli", base_dir=comp_root)
        evil_bin_dir = comp.get_home_dir(comp_root) / ".local" / "bin"
        evil_bin_dir.mkdir(parents=True)
        evil_name = "tool\x1b]52;c;cHduZWQ=\x1b\\\x1b[31m[bold red]pwn"
        evil_bin = evil_bin_dir / evil_name
        evil_bin.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        evil_bin.chmod(0o755)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            host_desktop_dirs=[],
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            await pilot.press("l")
            await pilot.pause(0.15)
            assert isinstance(app.screen, LaunchCommandModal)
            opt_list = app.screen.query_one("#launch-suggestions", OptionList)
            assert opt_list.option_count >= 1
            prompt = opt_list.get_option_at_index(0).prompt
            assert isinstance(prompt, Text)
            plain = prompt.plain
            assert "\x1b" not in plain
            assert "cHduZWQ=" not in plain
            assert "[bold red]" in plain  # preserved literally, never parsed as Rich markup

    def test_path_suggest_network_summary_quarantine_notice_and_cli_desktop_sanitize(
        self, tmp_path, capsys
    ):
        osc52 = "\x1b]52;c;cHduZWQ=\x1b\\"
        csi = "\x1b[2J"

        # 1. PathSuggestion formatting
        sug = PathSuggestion(
            display_path=f"/tmp/{osc52}[bold]dir[/]/",
            resolved_path=Path("/tmp/x"),
            name="x",
            is_dir=True,
        )
        rendered_sug = format_path_suggestion(sug)
        assert isinstance(rendered_sug, Text)
        assert "\x1b" not in rendered_sug.plain
        assert "[bold]dir[/]" in rendered_sug.plain

        # 2. format_network_summary (inactive & paused branches return Text, never raw str)
        comp = Compartment(name="net-esc", policy="untrusted")
        comp.network.extra_hosts = [f"evil.com{osc52}[red]x[/]"]
        inactive_renderable, _ = format_network_summary(
            compartment=comp,
            snapshots=[],
            net_statuses=[],
            listening_count=0,
            exposed_count=0,
        )
        assert isinstance(inactive_renderable, Text)
        assert "\x1b" not in inactive_renderable.plain
        assert "[red]x[/]" in inactive_renderable.plain

        # 3. Quarantine hook notes & notice box strip escapes
        ws = tmp_path / "ws"
        evil_git = ws / f"sub{osc52}" / ".git"
        (evil_git / "hooks").mkdir(parents=True)
        (evil_git / "hooks" / f"pre-commit{csi}").write_text("#!/bin/sh\n", encoding="utf-8")
        snap = GitProtectionSnapshot(rw_roots=(ws,), known_git_entries=frozenset())
        quarantined = quarantine_new_git_entries(snap)
        assert len(quarantined) == 1
        assert all("\x1b" not in n for n in quarantined[0][2])

        print_notice_box(f"Notice {osc52}", f"line with {csi} and --bind-cwd")
        err = capsys.readouterr().err
        assert "cHduZWQ=" not in err
        assert "\x1b[2J" not in err

        # 4. cli/desktop.py list-host sanitizes .desktop display names
        host_apps = tmp_path / "apps"
        host_apps.mkdir()
        (host_apps / "evil.desktop").write_text(
            f"[Desktop Entry]\nType=Application\nName=Calc{osc52}{csi}\nExec=/usr/bin/true\n",
            encoding="utf-8",
        )
        handle_desktop_command(["list-host"], search_dirs=[host_apps])
        out = capsys.readouterr().out
        assert "evil" in out
        assert "Calc" in out
        assert "\x1b" not in out
        assert "cHduZWQ=" not in out

    @pytest.mark.asyncio
    async def test_inspector_storage_and_app_picker_strip_escapes_and_markup(self, tmp_path):
        osc52 = "\x1b]52;c;cHduZWQ=\x1b\\"
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        host_apps = tmp_path / "host-apps"
        host_apps.mkdir()
        (host_apps / "bad.desktop").write_text(
            f"[Desktop Entry]\nType=Application\nName=App{osc52}[bold]X[/]\nComment=Desc{osc52}\nExec=/usr/bin/true\n",
            encoding="utf-8",
        )
        evil_mount = tmp_path / f"proj{osc52}[red]m"
        evil_mount.mkdir()
        create_compartment(
            "ui-esc",
            policy="untrusted",
            bound_dirs=[BoundDirectory(path=evil_mount, readonly=True)],
            base_dir=comp_root,
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            host_desktop_dirs=[host_apps],
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            app.push_screen(CompartmentInspectorScreen("ui-esc"))
            await pilot.pause()
            table = app.screen.query_one("#mounts-table", DataTable)
            row_vals = table.get_row_at(0)
            assert isinstance(row_vals[1], Text)
            assert "\x1b" not in row_vals[1].plain
            assert "[red]m" in row_vals[1].plain

            # SandboxAppPickerModal strips ESC from .desktop fields
            app.push_screen(SandboxAppPickerModal("ui-esc", search_dirs=[host_apps]))
            await pilot.pause()
            apps_tbl = app.screen.query_one("#host-apps-table", DataTable)
            app_row = apps_tbl.get_row_at(0)
            assert isinstance(app_row[0], Text)
            assert "\x1b" not in app_row[0].plain
            assert "[bold]X[/]" in app_row[0].plain
            assert "\x1b" not in app_row[2].plain

    def test_format_status_text_never_linkifies_spoofed_see_log_uri(self, tmp_path):
        real_uri = (tmp_path / "comp" / "launch.log").resolve().as_uri()
        spoof = f"Launch failed: (See log: file:///etc/passwd)\n(See log: {real_uri})"

        # Without trusted_log_uri: ZERO links created anywhere
        no_trust = format_status_text(spoof)
        assert not any(getattr(s.style, "link", None) for s in no_trust.spans)

        # With trusted_log_uri: ONLY exact real_uri gets linked; spoofed URI stays plain text
        with_trust = format_status_text(spoof, trusted_log_uri=real_uri)
        links = [getattr(s.style, "link", None) for s in with_trust.spans if getattr(s.style, "link", None)]
        assert links == [real_uri]


# ---------------------------------------------------------------------------
# #310 (H-11): Inspector Restart Now secret scoping & override/kill safety
# ---------------------------------------------------------------------------


class TestInspectorRestartSecretScoping310:
    def test_running_instance_roundtrips_secret_scope_and_rejects_key_values(self):
        inst = RunningInstance(
            instance_id="ab12cd34",
            compartment="work",
            command=["/usr/bin/app"],
            root_pid=1234,
            detached=True,
            no_secrets=False,
            secret_names=["API_KEY"],
            has_custom_overrides=True,
            custom_override_reasons=["--policy", "--bind-rw"],
        )
        data = inst.to_dict()
        # Simulate tampered JSON trying to inject a KEY=VALUE secret into secret_names
        data["secret_names"] = ["API_KEY", "BAD=LEAKED_VALUE", "OK_KEY"]
        loaded = RunningInstance.from_dict(data)
        assert loaded.no_secrets is False
        assert loaded.secret_names == ["API_KEY", "OK_KEY"]
        assert loaded.has_custom_overrides is True
        assert loaded.custom_override_reasons == ["--policy", "--bind-rw"]

    def test_run_compartment_command_forwards_launch_scope_to_execute_sandbox(self, tmp_path):
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        create_compartment("scope-test", policy="ai-cli", base_dir=comp_root)
        set_compartment_secret("scope-test", "SYNTH_ONE", "val-1", base_dir=comp_root)
        set_compartment_secret("scope-test", "SYNTH_TWO", "val-2", base_dir=comp_root)
        extra_dir = tmp_path / "extra"
        extra_dir.mkdir()

        with patch("bui.core.launch.BUI_PROFILES_DIR", profiles_dir), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox", return_value=0) as mock_exec:
            run_compartment_command(
                "scope-test",
                ["/bin/true"],
                detach=True,
                bind_cwd=False,
                no_secrets=True,
                base_dir=comp_root,
                quiet=True,
            )
            assert mock_exec.call_args.kwargs.get("no_secrets") is True
            assert not mock_exec.call_args.kwargs.get("has_custom_overrides")

            run_compartment_command(
                "scope-test",
                ["/bin/true"],
                detach=True,
                bind_cwd=False,
                secret_names=["SYNTH_ONE"],
                bind_rw_paths=[extra_dir],
                base_dir=comp_root,
                quiet=True,
            )
            assert mock_exec.call_args.kwargs.get("requested_secret_names") == ["SYNTH_ONE"]
            assert mock_exec.call_args.kwargs.get("has_custom_overrides") is True
            assert "--bind-rw" in mock_exec.call_args.kwargs.get("custom_override_reasons", [])

    @pytest.mark.asyncio
    async def test_inspector_restart_preserves_no_secrets_and_specific_secret_names(self, tmp_path):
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
            name="scoped-ai",
            policy="ai-cli",
            command=["/usr/bin/app-a"],
            instance_id="aaaa1111",
            pid=44101,
            no_secrets=True,
        )
        _seed_running_instance(
            tmp_path,
            comp_root=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            name="scoped-ai",
            policy="ai-cli",
            command=["/usr/bin/app-b"],
            instance_id="bbbb2222",
            pid=44102,
            secret_names=["SYNTH_ONLY"],
        )
        set_compartment_secret("scoped-ai", "SYNTH_ONLY", "secret-val-never-shown-1", base_dir=comp_root)
        set_compartment_secret("scoped-ai", "SYNTH_OTHER", "secret-val-never-shown-2", base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            insp = CompartmentInspectorScreen("scoped-ai")
            app.push_screen(insp)
            await pilot.pause()
            insp._restart_required = True
            insp._update_restart_banner()
            await pilot.pause()

            with patch("bui.core.runtime.lifecycle.os.kill"), \
                 patch.object(app, "_spawn_launcher") as mock_spawn:
                await pilot.click("#btn-restart-compartment")
                await pilot.pause()
                assert isinstance(app.screen, ConfirmActionModal)
                msg = str(app.screen.query_one("#confirm-message", Static).render())
                assert "none (--no-secrets)" in msg
                assert "SYNTH_ONLY" in msg
                assert "secret-val-never-shown-1" not in msg
                assert "secret-val-never-shown-2" not in msg

                await pilot.click("#confirm-ok-btn")
                await pilot.pause()
                assert mock_spawn.call_count == 2
                calls_by_cmd = {tuple(c.args[1]): c.kwargs for c in mock_spawn.call_args_list}
                assert calls_by_cmd[("/usr/bin/app-a",)] == {"detach": True, "no_secrets": True}
                assert calls_by_cmd[("/usr/bin/app-b",)] == {
                    "detach": True,
                    "secret_names": ["SYNTH_ONLY"],
                }

    @pytest.mark.asyncio
    async def test_inspector_restart_refuses_custom_overrides_and_aborts_on_kill_error(self, tmp_path):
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
            name="overridden",
            policy="ai-cli",
            instance_id="cccc3333",
            pid=44201,
            has_custom_overrides=True,
            custom_override_reasons=["--policy", "--bind-rw"],
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            insp = CompartmentInspectorScreen("overridden")
            app.push_screen(insp)
            await pilot.pause()
            insp._restart_required = True
            insp._update_restart_banner()
            await pilot.pause()

            with patch("bui.manager.inspector.kill_instance") as mock_kill, \
                 patch.object(app, "_spawn_launcher") as mock_spawn:
                await pilot.click("#btn-restart-compartment")
                await pilot.pause()
                mock_kill.assert_not_called()
                mock_spawn.assert_not_called()
                status_text = str(insp.query_one("#inspector-status", Static).render())
                assert "--policy" in status_text
                assert "--bind-rw" in status_text

        # Now verify RuntimeControlError during kill_instance aborts BEFORE relaunch
        _seed_running_instance(
            tmp_path,
            comp_root=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            name="kill-fail",
            policy="ai-cli",
            instance_id="dddd4444",
            pid=44202,
        )
        app2 = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app2.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            insp2 = CompartmentInspectorScreen("kill-fail")
            app2.push_screen(insp2)
            await pilot.pause()
            insp2._restart_required = True
            insp2._update_restart_banner()
            await pilot.pause()

            with patch(
                "bui.manager.inspector.kill_instance",
                side_effect=RuntimeControlError("EPERM stopping pid"),
            ), patch.object(app2, "_spawn_launcher") as mock_spawn2:
                await pilot.click("#btn-restart-compartment")
                await pilot.pause()
                await pilot.click("#confirm-ok-btn")
                await pilot.pause()
                mock_spawn2.assert_not_called()
                status_text = str(insp2.query_one("#inspector-status", Static).render())
                assert "relaunch aborted" in status_text


# ---------------------------------------------------------------------------
# #324 (A19): Effective permissions preview before launch & Inspector restart
# ---------------------------------------------------------------------------


class TestEffectivePermissionsPreview324:
    def test_preview_matches_execution_across_persistent_disposable_mounts_and_secrets(
        self, tmp_path
    ):
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        rw_proj = tmp_path / "rw-proj"
        rw_proj.mkdir()

        # Persistent ai-cli with synthetic keys
        create_compartment(
            "perm-persist",
            policy="ai-cli",
            bound_dirs=[BoundDirectory(path=rw_proj, readonly=False)],
            base_dir=comp_root,
        )
        set_compartment_secret("perm-persist", "SYNTH_A", "SECRET_VAL_ALPHA_999", base_dir=comp_root)
        set_compartment_secret("perm-persist", "SYNTH_B", "SECRET_VAL_BETA_888", base_dir=comp_root)

        # Disposable ai-cli with explicit RW mount + synthetic keys
        create_compartment(
            "perm-disp",
            policy="ai-cli",
            disposable=True,
            bound_dirs=[BoundDirectory(path=rw_proj, readonly=False)],
            base_dir=comp_root,
        )
        set_compartment_secret("perm-disp", "SYNTH_A", "SECRET_VAL_ALPHA_999", base_dir=comp_root)
        set_compartment_secret("perm-disp", "SYNTH_B", "SECRET_VAL_BETA_888", base_dir=comp_root)

        cases = [
            ("perm-persist", False, None, ("SYNTH_A", "SYNTH_B")),
            ("perm-persist", True, None, ()),
            ("perm-persist", False, ["SYNTH_A"], ("SYNTH_A",)),
            ("perm-disp", False, None, ()),
            ("perm-disp", False, ["SYNTH_B"], ("SYNTH_B",)),
        ]
        for comp_name, no_sec, sec_names, expected_keys in cases:
            preview = preview_compartment_permissions(
                comp_name,
                ["/bin/true"],
                base_dir=comp_root,
                profiles_dir=profiles_dir,
                bind_cwd=False,
                no_secrets=no_sec,
                secret_names=sec_names,
            )
            rendered = preview.format_text(compact=False)
            assert "SECRET_VAL_ALPHA_999" not in rendered
            assert "SECRET_VAL_BETA_888" not in rendered
            assert str(rw_proj) in preview.writable_paths
            assert preview.selected_secret_keys == expected_keys
            if not expected_keys:
                assert "none" in rendered.lower()

            # Compare preview directly against what reaches execute_sandbox()
            captured: dict[str, object] = {}

            def _fake_exec(cfg, file_map, build_fn, sandbox_name, overlay_dirs, **kw):
                captured["cfg"] = cfg
                captured["secret_keys"] = tuple(kw.get("secret_keys") or ())
                return 0

            with patch("bui.core.launch.BUI_PROFILES_DIR", profiles_dir), \
                 patch("bui.core.launch.validate_network_filter", return_value=True), \
                 patch("bui.core.launch.execute_sandbox", side_effect=_fake_exec):
                run_compartment_command(
                    comp_name,
                    ["/bin/true"],
                    base_dir=comp_root,
                    bind_cwd=False,
                    no_secrets=no_sec,
                    secret_names=sec_names,
                    quiet=True,
                )

            assert captured["secret_keys"] == preview.selected_secret_keys
            actual_rw = {
                str(bd.path)
                for bd in captured["cfg"].bound_dirs
                if not bd.readonly and not bd.device and not bd.empty_tmpfs
            }
            assert set(preview.writable_paths) == actual_rw

    @pytest.mark.asyncio
    async def test_launch_modal_updates_effective_permissions_live_without_values(self, tmp_path):
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        create_compartment("live-prev", policy="ai-cli", base_dir=comp_root)
        set_compartment_secret("live-prev", "API_ONE", "TOP_SECRET_VALUE_1", base_dir=comp_root)
        set_compartment_secret("live-prev", "API_TWO", "TOP_SECRET_VALUE_2", base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            host_desktop_dirs=[],
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            await pilot.press("l")
            await pilot.pause(0.1)
            assert isinstance(app.screen, LaunchCommandModal)

            preview = lambda: str(app.screen.query_one("#launch-permissions-preview", Static).render())
            p0 = preview()
            assert "API_ONE" in p0 and "API_TWO" in p0
            assert "TOP_SECRET_VALUE_1" not in p0
            assert "Writable host paths: none" in p0

            # Toggle --no-secrets -> explicitly shows none (--no-secrets)
            app.screen.query_one("#launch-no-secrets", Checkbox).value = True
            await pilot.pause()
            assert "none (--no-secrets)" in preview()

            # Uncheck --no-secrets and select only API_ONE + Bind CWD
            app.screen.query_one("#launch-no-secrets", Checkbox).value = False
            app.screen.query_one("#launch-secrets-input", Input).value = "API_ONE"
            app.screen.query_one("#launch-bind-cwd", Checkbox).value = True
            await pilot.pause()
            p2 = preview()
            assert "API_ONE" in p2 and "API_TWO" not in p2
            assert os.getcwd() in p2

    @pytest.mark.asyncio
    async def test_restart_preview_surfaces_unavailable_interactive_shells(self, tmp_path):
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
            name="mixed-run",
            policy="browser",
            command=["/usr/bin/firefox"],
            detached=True,
            instance_id="det11111",
            pid=44301,
        )
        _seed_running_instance(
            tmp_path,
            comp_root=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            name="mixed-run",
            policy="browser",
            command=["/bin/bash"],
            detached=False,
            instance_id="sh222222",
            pid=44302,
        )

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=running_dir,
            proc_root=proc_root,
            cgroup_root=tmp_path,
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            insp = CompartmentInspectorScreen("mixed-run")
            app.push_screen(insp)
            await pilot.pause()
            insp._restart_required = True
            insp._update_restart_banner()
            await pilot.pause()

            await pilot.click("#btn-restart-compartment")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmActionModal)
            msg = str(app.screen.query_one("#confirm-message", Static).render())
            assert "1 interactive shell(s) will NOT be restarted remotely" in msg
            assert "wayland-sec" in msg
            assert "Managed secrets:" in msg


# ---------------------------------------------------------------------------
# #325 (A20): Managed secret defaults, upgrade preservation & widening consent
# ---------------------------------------------------------------------------


class TestManagedSecretDefaultsAndUpgrade325:
    @pytest.mark.parametrize("starter", ["untrusted", "ai-cli", "ai-gui-electron", "browser"])
    def test_persistent_and_disposable_secret_defaults_across_all_starters(
        self, tmp_path, capsys, starter
    ):
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)

        for disposable in (False, True):
            cname = f"{starter}-{'disp' if disposable else 'pers'}"
            create_compartment(cname, policy=starter, disposable=disposable, base_dir=comp_root)
            set_compartment_secret(cname, "SYNTH_KEY", "SYNTH_SECRET_VALUE_DO_NOT_PRINT", base_dir=comp_root)

            delivered_default: list[str] = []
            delivered_explicit: list[str] = []
            delivered_none: list[str] = []

            def _capture(target):
                def _fn(*_a, **kw):
                    target.extend(kw.get("secret_keys") or [])
                    return 0
                return _fn

            with patch("bui.core.launch.BUI_PROFILES_DIR", profiles_dir), \
                 patch("bui.core.launch.validate_network_filter", return_value=True):
                with patch("bui.core.launch.execute_sandbox", side_effect=_capture(delivered_default)):
                    run_compartment_command(cname, ["/bin/true"], base_dir=comp_root, bind_cwd=False)
                with patch("bui.core.launch.execute_sandbox", side_effect=_capture(delivered_explicit)):
                    run_compartment_command(
                        cname, ["/bin/true"], base_dir=comp_root, bind_cwd=False, secret_names=["SYNTH_KEY"]
                    )
                with patch("bui.core.launch.execute_sandbox", side_effect=_capture(delivered_none)):
                    run_compartment_command(
                        cname, ["/bin/true"], base_dir=comp_root, bind_cwd=False, no_secrets=True
                    )

            captured_io = capsys.readouterr()
            assert "SYNTH_SECRET_VALUE_DO_NOT_PRINT" not in captured_io.out
            assert "SYNTH_SECRET_VALUE_DO_NOT_PRINT" not in captured_io.err

            expected_default = [] if (starter == "untrusted" or disposable) else ["SYNTH_KEY"]
            assert delivered_default == expected_default
            assert delivered_explicit == ["SYNTH_KEY"]
            assert delivered_none == []

    def test_upgrade_sync_never_widens_explicit_policy_and_flags_legacy_untrusted(self, tmp_path):
        profiles_dir = tmp_path / "profiles"
        defaults_dir = profiles_dir / ".defaults"
        defaults_dir.mkdir(parents=True)

        starters = build_starter_profiles()
        # User customized ai-cli to explicit secret delivery
        baseline = json.loads(json.dumps(starters["ai-cli"]))
        user_custom = json.loads(json.dumps(starters["ai-cli"]))
        user_custom["_environment_group"]["_values"]["secrets_delivery"] = "explicit"

        profile_path = profiles_dir / "ai-cli.json"
        baseline_path = defaults_dir / "ai-cli.json"
        profile_path.write_text(json.dumps(user_custom), encoding="utf-8")
        baseline_path.write_text(json.dumps(baseline), encoding="utf-8")

        # Simulate upgrade shipping a changed default on ai-cli
        updated_defaults = json.loads(json.dumps(starters["ai-cli"]))
        updated_defaults["_environment_group"]["_values"]["secrets_delivery"] = "all"
        updated_defaults["_process_group"]["_values"]["tasks_max"] = "768"
        assert _sync_single_profile(profile_path, baseline_path, updated_defaults) is True

        merged = json.loads(profile_path.read_text(encoding="utf-8"))
        assert merged["_environment_group"]["_values"]["secrets_delivery"] == "explicit"
        assert merged["_process_group"]["_values"]["tasks_max"] == "768"

        # Legacy untrusted without baseline and secrets_delivery == "all" triggers warning
        legacy_dir = tmp_path / "legacy"
        legacy_dir.mkdir()
        legacy_untrusted = legacy_dir / "untrusted.json"
        cfg, _ = Profile(profile_path).load(["/bin/true"])
        cfg.environment.secrets_delivery = "all"
        warnings = detect_legacy_starter_security_regressions(legacy_untrusted, cfg)
        assert any("secrets_delivery" in w for w in warnings)

        # describe_secret_delivery_default reflects persistent vs disposable clearly
        assert describe_secret_delivery_default("ai-cli", disposable=False, profiles_dir=profiles_dir)[0] == "explicit"
        assert describe_secret_delivery_default("ai-cli", disposable=True)[0] == "explicit"
        assert describe_secret_delivery_default("untrusted", disposable=False)[0] == "explicit"

    @pytest.mark.asyncio
    async def test_new_compartment_hint_and_policy_widening_require_explicit_consent(self, tmp_path):
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        create_compartment("guarded", policy="untrusted", base_dir=comp_root)
        create_compartment("disp-ai", policy="ai-cli", disposable=True, base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()

            # 1. NewCompartmentModal shows live managed secret default hint
            app.push_screen(
                NewCompartmentModal(["untrusted", "ai-cli"], profiles_dir=profiles_dir)
            )
            await pilot.pause()
            hint = lambda: str(app.screen.query_one("#new-comp-secrets-hint", Static).render())
            assert "Explicit only" in hint()
            app.screen.query_one("#new-comp-policy", Select).value = "ai-cli"
            await pilot.pause()
            assert "All stored compartment keys" in hint()
            app.screen.query_one("#new-comp-disposable", Checkbox).value = True
            await pilot.pause()
            assert "Explicit only" in hint()
            await pilot.click("#new-comp-cancel-btn")
            await pilot.pause()

            # 2. PolicyTab switching untrusted -> ai-cli requires explicit consent
            app.push_screen(CompartmentInspectorScreen("guarded"))
            await pilot.pause()
            await pilot.click("#--content-tab-tab-policy")
            await pilot.pause()
            app.screen.query_one("#insp-policy-select", Select).value = "ai-cli"
            await pilot.pause()
            await pilot.click("#btn-save-policy")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmActionModal)
            assert "Expand managed secret delivery" in str(
                app.screen.query_one("#confirm-title", Static).render()
            )
            # Cancel keeps original policy untouched
            await pilot.click("#confirm-cancel-btn")
            await pilot.pause()
            assert load_compartment("guarded", base_dir=comp_root).policy == "untrusted"

            # Confirm applies policy change
            await pilot.click("#btn-save-policy")
            await pilot.pause()
            await pilot.click("#confirm-ok-btn")
            await pilot.pause()
            assert load_compartment("guarded", base_dir=comp_root).policy == "ai-cli"

            # 3. PolicyEditorModal widening untrusted secrets_delivery explicit -> all requires consent
            untrusted_path = profiles_dir / "untrusted.json"
            app.push_screen(PolicyEditorModal(untrusted_path))
            await pilot.pause()
            modal = app.screen
            assert isinstance(modal, PolicyEditorModal)
            modal._config.environment.secrets_delivery = "all"
            modal.editor.sync_from_config()
            await pilot.pause()
            await pilot.click("#policy-editor-save-btn")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmActionModal)
            await pilot.click("#confirm-cancel-btn")
            await pilot.pause()
            reloaded, _ = Profile(untrusted_path).load(["/bin/true"])
            assert reloaded.environment.secrets_delivery == "explicit"
