"""Unit and Textual pilot tests for LaunchCommandModal autosuggest and .desktop discovery (T25)."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest
from textual.widgets import Checkbox, Input, OptionList

from bui.core.compartments import create_compartment
from bui.core.desktop import add_desktop_entry, add_shim
from bui.manager.app import CompartmentManagerApp
from bui.manager.launch_suggest import (
    LaunchSuggestion,
    clean_desktop_exec,
    collect_compartment_suggestions,
    collect_host_suggestions,
    filter_launch_suggestions,
)
from bui.manager.modals import LaunchCommandModal


def _write_desktop(directory: Path, stem: str, name: str, exec_line: str, *, comment: str = "", terminal: bool = False) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    p = directory / f"{stem}.desktop"
    p.write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        f"Name={name}\n"
        f"Exec={exec_line}\n"
        f"Comment={comment}\n"
        f"Terminal={'true' if terminal else 'false'}\n"
    )
    return p


def _make_exec(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n")
    os.chmod(path, 0o755)
    return path


class TestLaunchSuggestionHelpers:
    def test_clean_desktop_exec_strips_field_codes(self):
        assert clean_desktop_exec("/usr/bin/firefox %u") == "/usr/bin/firefox"
        assert clean_desktop_exec('env FOO=1 "/opt/My App/app" --new-window %U %i') == "env FOO=1 '/opt/My App/app' --new-window"

    def test_collect_and_rank_compartment_home_desktop_and_path_suggestions(self, tmp_path):
        comp_root = tmp_path / "compartments"
        apps_dir = tmp_path / "user-apps"
        bin_dir = tmp_path / "user-bin"
        icons_dir = tmp_path / "icons"
        host_apps = tmp_path / "host-apps"
        fake_path_dir = tmp_path / "path-bin"

        comp = create_compartment("work", policy="ai-cli", base_dir=comp_root)

        # Host .desktop apps
        ff = _write_desktop(host_apps, "firefox", "Firefox", "/usr/bin/firefox %u", comment="Web Browser")
        _write_desktop(host_apps, "htop", "Htop", "/usr/bin/htop", comment="Process Viewer", terminal=True)

        # Register Firefox as a managed desktop entry + a managed shim in 'work'
        add_desktop_entry(
            "work",
            str(ff),
            base_dir=comp_root,
            applications_dir=apps_dir,
            icons_dir=icons_dir,
        )
        host_tool = _make_exec(fake_path_dir / "ripgrep")
        add_shim("work", str(host_tool), shim_name="rg-work", base_dir=comp_root, bin_dir=bin_dir)

        # Executable installed inside compartment persistent $HOME
        _make_exec(comp.get_home_dir(comp_root) / ".local" / "bin" / "claude")

        # Another binary on host $PATH (plus bui which should be skipped)
        _make_exec(fake_path_dir / "python3")
        _make_exec(fake_path_dir / "bui")

        local_items = collect_compartment_suggestions(
            comp,
            base_dir=comp_root,
            applications_dir=apps_dir,
            bin_dir=bin_dir,
        )
        host_items = collect_host_suggestions(
            host_desktop_dirs=[host_apps],
            path_env=str(fake_path_dir),
        )
        all_items = [*local_items, *host_items]

        # Empty query shows compartment apps, home bins, and desktop apps (not raw $PATH)
        initial = filter_launch_suggestions(all_items, "")
        assert all(i.source != "path" for i in initial)
        assert initial[0].source == "compartment"
        assert any(i.label == "claude" and i.command == "/home/sandbox/.local/bin/claude" for i in initial)
        assert not any(i.label == "bui" for i in host_items)

        # Fuzzy / comment search finds desktop apps and strips %u
        ff_matches = filter_launch_suggestions(all_items, "ffx")
        assert ff_matches[0].label == "Firefox"
        assert ff_matches[0].command == "/usr/bin/firefox"
        assert ff_matches[0].terminal is False

        # Terminal=true desktop entry preserves terminal=True
        htop_matches = filter_launch_suggestions(all_items, "htop")
        assert htop_matches[0].command == "/usr/bin/htop"
        assert htop_matches[0].terminal is True

        # $PATH binary shows up when queried
        py_matches = filter_launch_suggestions(all_items, "pyth")
        assert py_matches[0].label == "python3"
        assert py_matches[0].source == "path"

    def test_compartment_home_suggestions_skip_escaping_symlinks_and_icon_traversal(self, tmp_path):
        """Regression (#164): symlinked .local/bin outside home is skipped; icon traversal rejected."""
        from bui.core.desktop.icons import resolve_icon_file

        comp_root = tmp_path / "compartments"
        comp = create_compartment("untrusted-box", policy="ai-cli", base_dir=comp_root)
        outside_dir = tmp_path / "host-secret-bin"
        _make_exec(outside_dir / "host-secret-tool")

        home_local = comp.get_home_dir(comp_root) / ".local"
        home_local.mkdir(parents=True)
        (home_local / "bin").symlink_to(outside_dir)

        items = collect_compartment_suggestions(comp, base_dir=comp_root)
        assert not any(i.label == "host-secret-tool" for i in items)

        # Relative icon traversal rejected
        assert resolve_icon_file("../../../../etc/passwd") is None
        assert resolve_icon_file("subdir/evil") is None


class TestLaunchCommandModalUI:
    @pytest.mark.asyncio
    async def test_desktop_app_tab_complete_and_launch_from_dashboard(self, tmp_path):
        comp_root = tmp_path / "compartments"
        host_apps = tmp_path / "host-apps"
        _write_desktop(host_apps, "firefox", "Firefox", "/usr/bin/firefox --new-instance %u", comment="Web Browser")
        _write_desktop(host_apps, "nvtop", "NVTop Monitor", "/usr/bin/nvtop", comment="GPU Monitor", terminal=True)

        create_compartment("browsing", policy="browser", base_dir=comp_root)
        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            applications_dir=tmp_path / "user-apps",
            bin_dir=tmp_path / "user-bin",
            host_desktop_dirs=[host_apps],
            refresh_interval=0,
        )

        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            with patch.object(app, "_spawn_launcher") as mock_spawn:
                await pilot.press("l")
                await pilot.pause(0.15)
                assert isinstance(app.screen, LaunchCommandModal)

                # Type app display name substring and Tab-complete into command input
                cmd_input = app.screen.query_one("#launch-cmd-input", Input)
                cmd_input.value = "Firef"
                await pilot.pause()
                assert app.screen.query_one("#launch-suggestions", OptionList).option_count >= 1

                await pilot.press("tab")
                await pilot.pause()
                assert cmd_input.value == "/usr/bin/firefox --new-instance"
                assert app.screen.query_one("#launch-detach", Checkbox).value is True

                await pilot.click("#launch-ok-btn")
                await pilot.pause()
                mock_spawn.assert_called_once_with(
                    "browsing",
                    ["/usr/bin/firefox", "--new-instance"],
                    detach=True,
                    bind_cwd=False,
                )

            # Selecting a Terminal=true .desktop app automatically unchecks Detach
            with patch.object(app, "_spawn_launcher") as mock_spawn:
                await pilot.press("l")
                await pilot.pause(0.15)
                cmd_input = app.screen.query_one("#launch-cmd-input", Input)
                cmd_input.value = "NVTop"
                await pilot.pause()
                await pilot.press("tab")
                await pilot.pause()
                assert cmd_input.value == "/usr/bin/nvtop"
                assert app.screen.query_one("#launch-detach", Checkbox).value is False

                await pilot.press("enter")
                await pilot.pause()
                mock_spawn.assert_called_once_with(
                    "browsing",
                    ["/usr/bin/nvtop"],
                    detach=False,
                    bind_cwd=False,
                )


class TestPerLauncherScopePreservation348:
    """#348 (F-02): Preserve per-launcher secret/mount/env restrictions end-to-end."""

    @pytest.mark.asyncio
    async def test_two_entries_same_binary_distinct_scopes_not_deduplicated_and_e2e_secret_keys(
        self, tmp_path
    ):
        import json
        from textual.widgets import Static
        from bui.core import launch
        from bui.core.compartments import set_compartment_secret
        from bui.core.desktop import list_managed_desktop_entries, list_shims
        from bui.core.runtime import InstanceSnapshot, RunningInstance
        from bui.manager.inspector import CompartmentInspectorScreen
        from bui.manager.models import spawn_compartment_launcher

        comp_root = tmp_path / "compartments"
        apps_dir = tmp_path / "user-apps"
        bin_dir = tmp_path / "user-bin"
        icons_dir = tmp_path / "icons"
        host_apps = tmp_path / "host-apps"
        profiles_dir = tmp_path / "policies"
        extra_dir = tmp_path / "extra-ro"
        extra_dir.mkdir()

        # Persistent ai-cli compartment delivers "all" secrets unless restricted by launcher
        comp = create_compartment("work", policy="ai-cli", base_dir=comp_root)
        set_compartment_secret("work", "DEMO_A", "secret-alpha", base_dir=comp_root)
        set_compartment_secret("work", "DEMO_B", "secret-beta", base_dir=comp_root)

        tool_bin = _make_exec(tmp_path / "shared-tool")
        app_nosec = _write_desktop(
            host_apps, "tool-nosec", "Tool NoSec", f"{tool_bin} --run %u", comment="No secrets"
        )
        app_demoa = _write_desktop(
            host_apps, "tool-demoa", "Tool DemoA", f"{tool_bin} --run %u", comment="Only DEMO_A"
        )

        # Two .desktop entries + two shims targeting the exact same binary with distinct scopes
        e1 = add_desktop_entry(
            "work",
            str(app_nosec),
            extra_binds=[extra_dir],
            no_secrets=True,
            base_dir=comp_root,
            applications_dir=apps_dir,
            icons_dir=icons_dir,
        )
        e2 = add_desktop_entry(
            "work",
            str(app_demoa),
            secret_names=["DEMO_A"],
            base_dir=comp_root,
            applications_dir=apps_dir,
            icons_dir=icons_dir,
        )
        s1 = add_shim(
            "work",
            str(tool_bin),
            shim_name="tool-shim-nosec",
            bind_cwd=False,
            extra_binds=[extra_dir],
            extra_env=["CUSTOM_MODE=isolated"],
            no_secrets=True,
            base_dir=comp_root,
            bin_dir=bin_dir,
        )
        s2 = add_shim(
            "work",
            str(tool_bin),
            shim_name="tool-shim-demoa",
            bind_cwd=False,
            secret_names=["DEMO_A"],
            base_dir=comp_root,
            bin_dir=bin_dir,
        )

        # 1. Structured metadata persisted & verified without shell evaluation
        listed_apps = {e.entry_id: e for e in list_managed_desktop_entries(compartment="work", applications_dir=apps_dir)}
        assert listed_apps[e1.entry_id].scope.verified is True
        assert listed_apps[e1.entry_id].scope.no_secrets is True
        assert listed_apps[e1.entry_id].scope.extra_binds == (str(extra_dir),)
        assert listed_apps[e2.entry_id].scope.verified is True
        assert listed_apps[e2.entry_id].scope.no_secrets is False
        assert listed_apps[e2.entry_id].scope.secret_names == ("DEMO_A",)

        listed_shims = {s.name: s for s in list_shims(compartment="work", bin_dir=bin_dir)}
        assert listed_shims[s1.name].scope.verified is True
        assert listed_shims[s1.name].scope.no_secrets is True
        assert listed_shims[s1.name].scope.extra_env == ("CUSTOM_MODE=isolated",)
        assert listed_shims[s2.name].scope.verified is True
        assert listed_shims[s2.name].scope.secret_names == ("DEMO_A",)

        # 2. LaunchSuggestion must keep all 4 distinct-scope launchers (no collapse by command)
        local_items = collect_compartment_suggestions(
            comp, base_dir=comp_root, applications_dir=apps_dir, bin_dir=bin_dir
        )
        labels = [i.label for i in local_items]
        assert "Tool NoSec" in labels
        assert "Tool DemoA" in labels
        assert "tool-shim-nosec" in labels
        assert "tool-shim-demoa" in labels

        filtered = filter_launch_suggestions(local_items, "tool")
        filtered_labels = {i.label for i in filtered}
        assert {"Tool NoSec", "Tool DemoA", "tool-shim-nosec", "tool-shim-demoa"} <= filtered_labels

        # 3. Manager LaunchCommandModal propagates exact scope through UI, preview, and dispatch
        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            applications_dir=apps_dir,
            bin_dir=bin_dir,
            host_desktop_dirs=[],
            refresh_interval=0,
        )

        dispatched: list[tuple[tuple, dict]] = []
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            with patch.object(
                app, "_spawn_launcher", side_effect=lambda *a, **kw: dispatched.append((a, kw))
            ):
                # 3a. Select Tool NoSec via Tab -> preview shows --no-secrets & extra bind -> launch
                await pilot.press("l")
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert isinstance(app.screen, LaunchCommandModal)
                cmd_input = app.screen.query_one("#launch-cmd-input", Input)
                cmd_input.value = "Tool NoSec"
                await pilot.pause()
                await pilot.press("tab")
                await pilot.pause()
                assert app.screen.query_one("#launch-no-secrets", Checkbox).value is True
                assert app.screen.query_one("#launch-secrets-input", Input).value == ""
                preview_text = str(app.screen.query_one("#launch-permissions-preview", Static).render())
                assert "--no-secrets" in preview_text
                assert str(extra_dir) in preview_text
                await pilot.click("#launch-ok-btn")
                await pilot.pause()

                # 3b. Select Tool DemoA via direct Enter (label match without Tab) -> DEMO_A only
                await pilot.press("l")
                await app.workers.wait_for_complete()
                await pilot.pause()
                cmd_input = app.screen.query_one("#launch-cmd-input", Input)
                cmd_input.value = "Tool DemoA"
                await pilot.pause()
                await pilot.press("down")
                await pilot.press("up")
                await pilot.pause()
                preview_demoa = str(app.screen.query_one("#launch-permissions-preview", Static).render())
                assert "DEMO_A" in preview_demoa
                assert "DEMO_B" not in preview_demoa
                await pilot.press("enter")
                await pilot.pause()

                # 3c. Select shim with extra_env + no_secrets (foreground detach=False)
                await pilot.press("l")
                await app.workers.wait_for_complete()
                await pilot.pause()
                cmd_input = app.screen.query_one("#launch-cmd-input", Input)
                cmd_input.value = "tool-shim-nosec"
                await pilot.pause()
                await pilot.press("tab")
                await pilot.pause()
                assert app.screen.query_one("#launch-detach", Checkbox).value is False
                assert app.screen.query_one("#launch-no-secrets", Checkbox).value is True
                await pilot.click("#launch-ok-btn")
                await pilot.pause()

        assert len(dispatched) == 3
        # Entry 1: --no-secrets + extra_binds, detached
        assert dispatched[0][1]["no_secrets"] is True
        assert dispatched[0][1]["detach"] is True
        assert dispatched[0][1]["extra_binds"] == [str(extra_dir)]
        assert "secret_names" not in dispatched[0][1]
        # Entry 2: --secret DEMO_A only, detached
        assert dispatched[1][1]["secret_names"] == ["DEMO_A"]
        assert dispatched[1][1]["detach"] is True
        assert "no_secrets" not in dispatched[1][1]
        # Shim 1: --no-secrets + extra_binds + extra_env, foreground
        assert dispatched[2][1]["no_secrets"] is True
        assert dispatched[2][1]["detach"] is False
        assert dispatched[2][1]["extra_binds"] == [str(extra_dir)]
        assert dispatched[2][1]["extra_env"] == ["CUSTOM_MODE=isolated"]

        # 4. Verify exact child env keys across direct, Manager foreground, Manager detached, and restart
        def _run_launch_and_capture(argv: list[str]) -> tuple[list[str], str | None, dict[str, str]]:
            args, cmd, cname = launch.parse_launch_args(argv)
            captured: dict = {}

            def _fake_exec(cfg, file_map, build_fn, sname, ovs, **kw):
                captured["cfg"] = cfg
                captured["kw"] = kw
                return 0

            with (
                patch("bui.core.launch.BUI_PROFILES_DIR", profiles_dir),
                patch("bui.core.launch.validate_network_filter", return_value=True),
                patch("bui.core.launch.execute_sandbox", side_effect=_fake_exec),
            ):
                launch.run_compartment_command(
                    cname,
                    cmd,
                    base_dir=comp_root,
                    bind_paths=[Path(p) for p in args.bind],
                    bind_cwd=args.bind_cwd,
                    bind_env=args.bind_env,
                    detach=args.detach,
                    no_secrets=args.no_secrets,
                    secret_names=args.secret or None,
                    quiet=True,
                )
            return (
                list(captured["kw"].get("secret_keys") or ()),
                captured["kw"].get("secrets_payload"),
                dict(captured["cfg"].environment.custom_env_vars),
            )

        # Capture argv produced by spawn_compartment_launcher across foreground & detached
        for detach_mode in (False, True):
            captured_cmds: list[list[str]] = []

            def _fake_run(cmd, **_kw):
                captured_cmds.append(list(cmd))
                return type("R", (), {"returncode": 0, "stderr": "", "stdout": ""})()

            with patch("bui.manager.models.subprocess.run", side_effect=_fake_run):
                spawn_compartment_launcher(
                    "work", [str(tool_bin), "--run"], detach=detach_mode, no_secrets=True,
                    extra_binds=[extra_dir], extra_env=["CUSTOM_MODE=isolated"],
                )
                spawn_compartment_launcher(
                    "work", [str(tool_bin), "--run"], detach=detach_mode, secret_names=["DEMO_A"],
                )
            # Strip launcher prefix up to compartment name "work"
            argv_nosec = captured_cmds[0][captured_cmds[0].index("work") :]
            argv_demoa = captured_cmds[1][captured_cmds[1].index("work") :]

            keys_nosec, payload_nosec, env_nosec = _run_launch_and_capture(argv_nosec)
            assert keys_nosec == []
            assert payload_nosec is None
            assert env_nosec.get("CUSTOM_MODE") == "isolated"

            keys_demoa, payload_demoa, _ = _run_launch_and_capture(argv_demoa)
            assert keys_demoa == ["DEMO_A"]
            assert payload_demoa is not None
            assert "DEMO_A=secret-alpha" in payload_demoa
            assert "DEMO_B" not in payload_demoa

        # Direct run (same args as desktop Exec= line) matches identically
        direct_keys_nosec, direct_payload_nosec, _ = _run_launch_and_capture(
            ["work", "--detach", "--no-secrets", "--", str(tool_bin), "--run"]
        )
        assert direct_keys_nosec == [] and direct_payload_nosec is None
        direct_keys_demoa, direct_payload_demoa, _ = _run_launch_and_capture(
            ["work", "--detach", "--secret", "DEMO_A", "--", str(tool_bin), "--run"]
        )
        assert direct_keys_demoa == ["DEMO_A"] and "DEMO_B" not in (direct_payload_demoa or "")

        # Restart propagation: detached RunningInstance preserves exact no_secrets / secret_names
        inst_nosec = RunningInstance(
            instance_id="r-nosec", compartment="work", command=[str(tool_bin), "--run"],
            root_pid=9991, detached=True, no_secrets=True,
        )
        inst_demoa = RunningInstance(
            instance_id="r-demoa", compartment="work", command=[str(tool_bin), "--run"],
            root_pid=9992, detached=True, secret_names=["DEMO_A"],
        )
        relaunch_calls: list[tuple[list[str], dict]] = []
        app_restart = CompartmentManagerApp(
            base_dir=comp_root, running_dir=tmp_path / "running", proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir, refresh_interval=0,
        )
        async with app_restart.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            snaps = [
                InstanceSnapshot(
                    instance=inst_nosec, status="running", processes=[], process_tree=[], memory_bytes=0
                ),
                InstanceSnapshot(
                    instance=inst_demoa, status="running", processes=[], process_tree=[], memory_bytes=0
                ),
            ]
            with (
                patch.object(app_restart._sampler, "sample_compartment_snapshots", return_value=snaps),
                patch("bui.manager.inspector.kill_instance"),
                patch.object(
                    app_restart,
                    "_spawn_launcher",
                    side_effect=lambda _c, cmd, **kw: (relaunch_calls.append((cmd, kw)), (True, "ok", None))[1],
                ),
            ):
                screen = CompartmentInspectorScreen("work")
                app_restart.push_screen(screen)
                await pilot.pause()
                screen._snapshots = snaps
                preview_msg = screen._build_restart_preview_message(snaps)
                assert "--no-secrets" in preview_msg
                assert "DEMO_A" in preview_msg
                assert "DEMO_B" not in preview_msg
                screen._execute_restart(snaps)
                await pilot.pause()

        assert len(relaunch_calls) == 2
        relaunch_kwargs = [kw for _cmd, kw in relaunch_calls]
        assert {"detach": True, "no_secrets": True} in relaunch_kwargs
        assert {"detach": True, "secret_names": ["DEMO_A"]} in relaunch_kwargs

    @pytest.mark.asyncio
    async def test_unverified_managed_entry_fails_closed_in_manager_launch_modal(self, tmp_path):
        """Missing or tampered X-Bui-Scope / shim meta fails closed (withholds keys until explicit grant)."""
        from bui.core.compartments import set_compartment_secret
        from bui.core.desktop.shims import SHIM_MARKER_PREFIX

        comp_root = tmp_path / "compartments"
        apps_dir = tmp_path / "user-apps"
        bin_dir = tmp_path / "user-bin"
        apps_dir.mkdir()
        bin_dir.mkdir()

        create_compartment("work", policy="ai-cli", base_dir=comp_root)
        set_compartment_secret("work", "DEMO_A", "secret-alpha", base_dir=comp_root)

        # Managed .desktop missing X-Bui-Scope
        (apps_dir / "bui-work-legacy.desktop").write_text(
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Name=Legacy App [work]\n"
            "Exec=bui-launch work --detach -- /usr/bin/true\n"
            "X-Bui-Compartment=work\n",
            encoding="utf-8",
        )
        # Managed shim with tampered/malformed JSON scope
        bad_shim = bin_dir / "tampered-shim"
        bad_shim.write_text(
            f"#!/bin/sh\n{SHIM_MARKER_PREFIX} compartment=work target=/usr/bin/true bind_cwd=true\n"
            "# bui-managed-shim-meta: {not-valid-json}\n"
            "exec bui-launch work -- /usr/bin/true \"$@\"\n",
            encoding="utf-8",
        )
        bad_shim.chmod(0o755)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "policies",
            applications_dir=apps_dir,
            bin_dir=bin_dir,
            host_desktop_dirs=[],
            refresh_interval=0,
        )
        dispatched: list[dict] = []
        async with app.run_test(size=(120, 38)) as pilot:
            await pilot.pause()
            with patch.object(
                app, "_spawn_launcher", side_effect=lambda *a, **kw: dispatched.append(kw)
            ):
                await pilot.press("l")
                await app.workers.wait_for_complete()
                await pilot.pause()
                cmd_input = app.screen.query_one("#launch-cmd-input", Input)
                cmd_input.value = "Legacy App"
                await pilot.pause()
                await pilot.press("tab")
                await pilot.pause()
                # Failed closed: No secrets auto-checked
                assert app.screen.query_one("#launch-no-secrets", Checkbox).value is True

                # Unchecking No secrets without explicit --secret key is refused
                app.screen.query_one("#launch-no-secrets", Checkbox).value = False
                await pilot.pause()
                await pilot.click("#launch-ok-btn")
                await pilot.pause()
                assert dispatched == []
                assert isinstance(app.screen, LaunchCommandModal)

                # Explicit grant of DEMO_A succeeds
                app.screen.query_one("#launch-secrets-input", Input).value = "DEMO_A"
                await pilot.pause()
                await pilot.click("#launch-ok-btn")
                await pilot.pause()
                assert len(dispatched) == 1
                assert dispatched[0]["secret_names"] == ["DEMO_A"]

                # Tampered shim also fails closed with no_secrets=True when launched directly
                await pilot.press("l")
                await app.workers.wait_for_complete()
                await pilot.pause()
                cmd_input = app.screen.query_one("#launch-cmd-input", Input)
                cmd_input.value = "tampered-shim"
                await pilot.pause()
                await pilot.press("tab")
                await pilot.pause()
                assert app.screen.query_one("#launch-no-secrets", Checkbox).value is True
                await pilot.click("#launch-ok-btn")
                await pilot.pause()
                assert len(dispatched) == 2
                assert dispatched[1]["no_secrets"] is True
