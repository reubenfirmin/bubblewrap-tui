"""Unit tests for transparent first-run setup prompt and clean ``bui --uninstall`` (#261)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from bui.core.compartments import create_compartment
from bui.core.compartments.secrets import KeyringStatus
from bui.core.desktop.entries import install_manager_desktop_entry
from bui.core.desktop.media_policy import (
    get_wireplumber_policy_paths,
    render_wireplumber_conf,
    render_wireplumber_lua_script,
)
from bui.core.desktop.shims import add_shim
from bui.core.install_lifecycle import (
    HostPaths,
    UninstallError,
    detect_install_method,
    is_first_run_setup_needed,
    maybe_run_first_run_setup,
    plan_first_run_setup,
    plan_uninstall,
    run_uninstall,
)
from bui.core.runtime import RunningInstance, register_running_instance


def _make_paths(tmp_path: Path) -> HostPaths:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    rt = tmp_path / "runtime"
    rt.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = tmp_path / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    return HostPaths.resolve(home_dir=home, runtime_dir=rt, tmp_dir=tmp)


class TestFirstRunSetupPrompt:
    """Verify transparent first-run summary, Y/n confirmation, and zero writes on decline."""

    def test_decline_writes_zero_files_and_shows_uninstall_hint(self, tmp_path):
        paths = _make_paths(tmp_path)
        (paths.home_dir / "Desktop").mkdir()
        assert is_first_run_setup_needed(paths) is True

        lines: list[str] = []
        ok = maybe_run_first_run_setup(
            paths=paths,
            is_tty_fn=lambda: True,
            input_fn=lambda _p: "n",
            output_fn=lines.append,
        )
        assert ok is False
        rendered = "\n".join(lines)
        assert "bui --uninstall" in rendered
        assert str(paths.policies_dir) in rendered
        assert str(paths.applications_dir / "bui.desktop") in rendered
        assert "untrusted.json" in rendered
        assert "Setup cancelled" in rendered
        # Zero files written on decline
        assert not paths.policies_dir.exists()
        assert not paths.state_dir.exists()
        assert not (paths.applications_dir / "bui.desktop").exists()

    def test_accept_creates_minimal_files_and_does_not_reprompt(self, tmp_path):
        paths = _make_paths(tmp_path)
        (paths.home_dir / "Desktop").mkdir()
        plan = plan_first_run_setup(paths)
        assert len(plan.starter_policy_files) == 4
        assert plan.desktop_entry == paths.applications_dir / "bui.desktop"

        lines: list[str] = []
        ok = maybe_run_first_run_setup(
            paths=paths,
            is_tty_fn=lambda: True,
            input_fn=lambda _p: "",  # default [Y/n] accepts
            output_fn=lines.append,
        )
        assert ok is True
        assert paths.policies_dir.is_dir()
        for pf in plan.starter_policy_files:
            assert pf.is_file()
        assert (paths.applications_dir / "bui.desktop").is_file()
        assert (paths.state_dir / ".setup-done").is_file()
        assert is_first_run_setup_needed(paths) is False

        # Second invocation does not prompt
        called = {"prompt": False}
        ok2 = maybe_run_first_run_setup(
            paths=paths,
            is_tty_fn=lambda: True,
            input_fn=lambda _p: called.__setitem__("prompt", True) or "y",
            output_fn=lambda _m: None,
        )
        assert ok2 is True
        assert called["prompt"] is False

    def test_non_tty_skips_prompt_without_blocking(self, tmp_path):
        paths = _make_paths(tmp_path)
        ok = maybe_run_first_run_setup(
            paths=paths,
            is_tty_fn=lambda: False,
            input_fn=lambda _p: (_ for _ in ()).throw(AssertionError("must not prompt non-TTY")),
            output_fn=lambda _m: None,
        )
        assert ok is True


class TestUninstall:
    """Verify bui --uninstall preview, --dry-run, --keep-data, symlink safety, and keyring purge."""

    def _populate_bui_footprint(self, paths: HostPaths) -> dict[str, Path]:
        # 1. Starter policies & desktop launcher
        (paths.home_dir / "Desktop").mkdir(exist_ok=True)
        maybe_run_first_run_setup(paths=paths, assume_yes=True, output_fn=lambda _m: None)
        install_manager_desktop_entry(applications_dir=paths.applications_dir)

        # 2. Compartment + unrelated host files in ~/.local/bin and ~/.local/share/applications
        comp = create_compartment("work", base_dir=paths.compartments_dir)
        (comp.get_home_dir(paths.compartments_dir) / "data.txt").write_text("important")

        paths.bin_dir.mkdir(parents=True, exist_ok=True)
        unrelated_bin = paths.bin_dir / "my-other-tool"
        unrelated_bin.write_text("#!/bin/sh\necho keep\n")
        unrelated_bin.chmod(0o755)
        add_shim("work", "/bin/echo", shim_name="work-echo", base_dir=paths.compartments_dir, bin_dir=paths.bin_dir)

        unrelated_desktop = paths.applications_dir / "firefox.desktop"
        unrelated_desktop.write_text("[Desktop Entry]\nName=Firefox\nExec=firefox\n")

        managed_desktop = paths.applications_dir / "bui-work-app.desktop"
        managed_desktop.write_text(
            "[Desktop Entry]\nType=Application\nName=App [work]\nX-Bui-Compartment=work\nExec=bui-launch work app\n"
        )
        paths.icons_dir.mkdir(parents=True, exist_ok=True)
        (paths.icons_dir / "bui-work-app.svg").write_text("<svg/>")

        # 3. WirePlumber policy files
        wp_conf, wp_lua = get_wireplumber_policy_paths(
            config_home=paths.xdg_config_home, data_home=paths.xdg_data_home
        )
        wp_conf.parent.mkdir(parents=True, exist_ok=True)
        wp_lua.parent.mkdir(parents=True, exist_ok=True)
        wp_conf.write_text(render_wireplumber_conf())
        wp_lua.write_text(render_wireplumber_lua_script())

        # 4. Cache, runtime, verified stale /tmp/bui-*, unrelated bui-net-notes, and retained audit capture
        paths.cache_dir.mkdir(parents=True, exist_ok=True)
        (paths.cache_dir / "update-check.json").write_text("{}")
        assert paths.runtime_bui_dir is not None
        paths.runtime_bui_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        stale_tmp = paths.tmp_dir / "bui-net-stale1"
        stale_tmp.mkdir(mode=0o700)
        (stale_tmp / "dns_config.json").write_text("{}")
        unrelated_tmp = paths.tmp_dir / "bui-net-notes"
        unrelated_tmp.mkdir(mode=0o700)
        (unrelated_tmp / "notes.txt").write_text("personal notes")
        audit_tmp = paths.tmp_dir / "bui-audit-retained1"
        audit_tmp.mkdir(mode=0o700)
        (audit_tmp / "audit.pcap").write_bytes(b"pcap")

        return {
            "unrelated_bin": unrelated_bin,
            "unrelated_desktop": unrelated_desktop,
            "managed_shim": paths.bin_dir / "work-echo",
            "managed_desktop": managed_desktop,
            "wp_conf": wp_conf,
            "wp_lua": wp_lua,
            "stale_tmp": stale_tmp,
            "unrelated_tmp": unrelated_tmp,
            "audit_tmp": audit_tmp,
        }

    def test_dry_run_and_decline_remove_nothing(self, tmp_path):
        paths = _make_paths(tmp_path)
        items = self._populate_bui_footprint(paths)

        out_dry: list[str] = []
        rc_dry = run_uninstall(paths=paths, dry_run=True, output_fn=out_dry.append)
        assert rc_dry == 0
        text = "\n".join(out_dry)
        assert "Dry run" in text
        assert str(items["managed_shim"]) in text
        assert str(items["wp_conf"]) in text
        assert "Preserved retained audit captures" in text
        assert items["managed_shim"].exists()
        assert paths.config_dir.exists()

        # Default [y/N] declines on empty input
        out_no: list[str] = []
        rc_no = run_uninstall(
            paths=paths,
            input_fn=lambda _p: "",
            output_fn=out_no.append,
        )
        assert rc_no == 0
        assert "Uninstall cancelled" in "\n".join(out_no)
        assert items["managed_shim"].exists()
        assert paths.state_dir.exists()

    def test_full_uninstall_removes_bui_artifacts_and_preserves_unrelated_and_audit(self, tmp_path):
        paths = _make_paths(tmp_path)
        items = self._populate_bui_footprint(paths)

        ran_cmds: list[list[str]] = []

        def _fake_run(cmd, **_kw):
            ran_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        out: list[str] = []
        rc = run_uninstall(
            paths=paths,
            assume_yes=True,
            executable="/home/u/.local/share/uv/tools/bubblewrap-tui/bin/python",
            output_fn=out.append,
            run_cmd_fn=_fake_run,
        )
        assert rc == 0
        assert not (paths.applications_dir / "bui.desktop").exists()
        assert not items["managed_desktop"].exists()
        assert not paths.icons_dir.exists()
        assert not items["managed_shim"].exists()
        assert not items["wp_conf"].exists()
        assert not items["wp_lua"].exists()
        assert not paths.config_dir.exists()
        assert not paths.cache_dir.exists()
        assert not paths.state_dir.exists()
        assert not paths.runtime_bui_dir.exists()
        assert not items["stale_tmp"].exists()

        # Unrelated user files, ambiguous /tmp/bui-net-notes, and retained audit captures are untouched
        assert items["unrelated_bin"].exists()
        assert items["unrelated_desktop"].exists()
        assert items["unrelated_tmp"].exists()
        assert (items["unrelated_tmp"] / "notes.txt").read_text() == "personal notes"
        assert items["audit_tmp"].exists()
        assert (items["audit_tmp"] / "audit.pcap").exists()

    def test_keep_data_preserves_compartment_homes(self, tmp_path):
        paths = _make_paths(tmp_path)
        self._populate_bui_footprint(paths)

        rc = run_uninstall(
            paths=paths,
            keep_data=True,
            assume_yes=True,
            uninstall_package=False,
            output_fn=lambda _m: None,
            run_cmd_fn=lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""),
        )
        assert rc == 0
        assert not paths.config_dir.exists()
        assert not (paths.state_dir / ".setup-done").exists()
        assert (paths.compartments_dir / "work" / "home" / "data.txt").read_text() == "important"

    def test_refuses_symlinks_running_instances_and_locked_keyring(self, tmp_path):
        paths = _make_paths(tmp_path)
        victim_dir = tmp_path / "victim"
        victim_dir.mkdir()
        (victim_dir / "keep.txt").write_text("do not delete")

        # Symlinked ~/.config/bui must NEVER be followed or deleted
        paths.config_dir.parent.mkdir(parents=True, exist_ok=True)
        paths.config_dir.symlink_to(victim_dir)
        plan = plan_uninstall(paths=paths)
        assert plan.config_dir is None
        assert paths.config_dir in plan.skipped_untrusted
        rc = run_uninstall(paths=paths, assume_yes=True, uninstall_package=False, output_fn=lambda _m: None)
        assert rc == 0
        assert (victim_dir / "keep.txt").exists()

        # Live running sandbox blocks uninstall fail-closed
        assert paths.runtime_bui_dir is not None
        from bui.core.fileutils import ensure_private_dir

        ensure_private_dir(paths.runtime_bui_dir)
        rdir = ensure_private_dir(paths.runtime_bui_dir / "running")
        register_running_instance(
            RunningInstance(instance_id="live1", compartment="work", command=["bash"], root_pid=os.getpid()),
            running_dir=rdir,
        )
        with pytest.raises(UninstallError, match="still running"):
            plan_uninstall(paths=paths)

        # Locked keyring blocks uninstalling keyring compartment data fail-closed
        for f in rdir.glob("*.json"):
            f.unlink()
        create_compartment("vault", base_dir=paths.compartments_dir, secrets_backend="keyring")
        locked_kr = KeyringStatus(available=True, ready=False, locked=True, tool_path="/usr/bin/secret-tool", reason="locked")
        with patch("bui.core.install_lifecycle.detect_keyring_status", return_value=locked_kr):
            with pytest.raises(UninstallError, match="Cannot purge keyring secrets"):
                run_uninstall(paths=paths, assume_yes=True, uninstall_package=False, output_fn=lambda _m: None)
        assert (paths.compartments_dir / "vault").is_dir()

        # Non-interactive stdin without --yes fails closed before removing anything
        with patch("bui.core.install_lifecycle._is_interactive_tty", return_value=False):
            with pytest.raises(UninstallError, match="non-interactively"):
                run_uninstall(paths=paths, assume_yes=False, uninstall_package=False, output_fn=lambda _m: None)
        assert (paths.compartments_dir / "vault").is_dir()

    def test_cli_uninstall_flag_and_install_method_detection(self, tmp_path):
        kind_uv, _cmd, hint_uv = detect_install_method("/home/u/.local/share/uv/tools/bubblewrap-tui/bin/python")
        assert kind_uv == "uv-tool"
        assert "uv tool uninstall bubblewrap-tui" in hint_uv

        # Symlinked uv tool venv python pointing at uv's managed CPython must still classify as uv-tool (#261)
        real_py = tmp_path / "uv" / "python" / "cpython-3.14" / "bin" / "python3.14"
        real_py.parent.mkdir(parents=True)
        real_py.write_text("#!/bin/sh\n")
        tool_py = tmp_path / "uv" / "tools" / "bubblewrap-tui" / "bin" / "python"
        tool_py.parent.mkdir(parents=True)
        tool_py.symlink_to(real_py)
        kind_sym, _cmd_sym, hint_sym = detect_install_method(tool_py)
        assert kind_sym == "uv-tool"
        assert "uv tool uninstall bubblewrap-tui" in hint_sym

        kind_pipx, cmd_pipx, hint_pipx = detect_install_method("/home/u/.local/share/pipx/venvs/bubblewrap-tui/bin/python")
        assert kind_pipx == "pipx"
        assert cmd_pipx is None
        assert "pipx uninstall bubblewrap-tui" in hint_pipx

        from bui.cli import parse_args

        with patch("sys.argv", ["bui", "--uninstall", "--dry-run", "--keep-data"]), \
             patch("bui.cli.run_uninstall", return_value=0) as mock_uninst:
            with pytest.raises(SystemExit) as exc:
                parse_args()
            assert exc.value.code == 0
            mock_uninst.assert_called_once_with(keep_data=True, dry_run=True, assume_yes=False)

    def test_first_run_plan_matches_exact_disposable_home_writes_and_child_yes_ignored(self, tmp_path):
        """Regression (#261): planned first-run files match actual writes 1:1; child `-- --yes` does not auto-accept."""
        paths = _make_paths(tmp_path)
        (paths.home_dir / "Desktop").mkdir()

        plan = plan_first_run_setup(paths)
        assert plan.desktop_sentinel == paths.state_dir / ".desktop-installed"
        assert plan.defaults_stamp == paths.policies_dir / ".defaults" / ".stamp"
        assert len(plan.defaults_files) == len(plan.starter_policy_files)

        rendered_lines: list[str] = []
        ok = maybe_run_first_run_setup(
            paths=paths,
            is_tty_fn=lambda: True,
            input_fn=lambda _p: "y",
            output_fn=rendered_lines.append,
        )
        assert ok is True
        rendered = "\n".join(rendered_lines)
        for planned_file in plan.planned_files:
            assert str(planned_file) in rendered

        actual_files = {
            p for p in paths.home_dir.rglob("*") if p.is_file() or p.is_symlink()
        }
        assert actual_files == set(plan.planned_files)

        # CLI must parse setup flags only BEFORE `--` so `bui -- example --yes` never sets assume_yes=True
        from bui import cli

        captured_yes: list[bool] = []

        def _fake_setup(*, assume_yes: bool = False):
            captured_yes.append(assume_yes)
            return False  # decline cleanly

        with (
            patch("sys.argv", ["bui", "--", "example", "--yes"]),
            patch.object(cli, "maybe_run_first_run_setup", _fake_setup),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()
        assert exc.value.code == 0
        assert captured_yes == [False]

    def test_uninstall_checks_state_fallback_registry_readonly_and_refuses_incomplete_compartments(self, tmp_path):
        """Regression (#261): strict read-only scan covers state fallback, keeps dry-run write-free, rejects corrupt state."""
        import json

        paths = _make_paths(tmp_path)
        # 1. Live instance in state fallback ($XDG_STATE_HOME/bui/runtime/running) must block uninstall
        from bui.core.fileutils import ensure_private_dir

        ensure_private_dir(paths.state_dir)
        ensure_private_dir(paths.state_dir / "runtime")
        fallback_rdir = ensure_private_dir(paths.state_dir / "runtime" / "running")
        register_running_instance(
            RunningInstance(instance_id="fb1", compartment="work", command=["bash"], root_pid=os.getpid()),
            running_dir=fallback_rdir,
        )
        with pytest.raises(UninstallError, match="still running"):
            plan_uninstall(paths=paths)

        # 2. Stale record in registry must NOT be pruned during --dry-run (preview is strictly read-only)
        (fallback_rdir / "fb1.json").unlink()
        stale_rec = fallback_rdir / "stale1.json"
        register_running_instance(
            RunningInstance(instance_id="stale1", compartment="old", command=["bash"], root_pid=99999999),
            running_dir=fallback_rdir,
        )
        assert stale_rec.is_file()

        # Legacy compartment missing media_id must NOT be migrated or locked during preview/dry-run
        legacy_comp_dir = paths.compartments_dir / "legacy"
        legacy_comp_dir.mkdir(parents=True, mode=0o700)
        legacy_meta = legacy_comp_dir / "compartment.json"
        legacy_raw = json.dumps({"name": "legacy", "policy": "untrusted"})
        legacy_meta.write_text(legacy_raw, encoding="utf-8")

        rc = run_uninstall(paths=paths, dry_run=True, output_fn=lambda _m: None)
        assert rc == 0
        assert stale_rec.is_file()  # NOT pruned!
        assert legacy_meta.read_text(encoding="utf-8") == legacy_raw  # NOT migrated!
        assert not (paths.compartments_dir / ".locks").exists()  # NO lock dir created!
        assert not paths.cache_dir.exists()  # NO update_check.json written!

        # 3. Incomplete compartment (missing compartment.json) must fail closed unless --keep-data
        broken_dir = paths.compartments_dir / "broken"
        broken_dir.mkdir(mode=0o700)
        with pytest.raises(UninstallError, match="Incomplete compartment 'broken'"):
            plan_uninstall(paths=paths)
        plan_keep = plan_uninstall(paths=paths, keep_data=True)
        assert plan_keep.state_dir is None

        # 4. Update check must skip --uninstall so preview/refusal never writes cache
        from bui.core.update_check import should_skip_update_check

        assert should_skip_update_check(["--uninstall", "--dry-run"], env={}) is True

    def test_uninstall_aborts_if_compartment_created_after_preview(self, tmp_path):
        """Regression (#261): uninstall refuses deletion if compartments change between preview and confirmation."""
        paths = _make_paths(tmp_path)
        create_compartment("work", base_dir=paths.compartments_dir)

        def _confirm_and_create_second(_prompt: str) -> str:
            create_compartment("sneaky", base_dir=paths.compartments_dir)
            return "y"

        with pytest.raises(UninstallError, match="changed after preview"):
            run_uninstall(
                paths=paths,
                input_fn=_confirm_and_create_second,
                output_fn=lambda _m: None,
                uninstall_package=False,
            )

        # Neither the previewed compartment nor the newly created compartment was deleted
        assert (paths.compartments_dir / "work" / "compartment.json").is_file()
        assert (paths.compartments_dir / "sneaky" / "compartment.json").is_file()

    def test_completion_and_help_leave_empty_home_untouched_for_first_run_setup(self, tmp_path, monkeypatch):
        """Regression (#261): completion and --help write zero files so next real launch still prompts."""
        import bui.cli as cli
        from bui.cli.completion import complete_words
        from bui.core.install_lifecycle import is_first_run_setup_needed

        paths = _make_paths(tmp_path)
        monkeypatch.setenv("HOME", str(paths.home_dir))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(paths.xdg_config_home))
        monkeypatch.setenv("XDG_STATE_HOME", str(paths.state_dir.parent))
        monkeypatch.setenv("XDG_DATA_HOME", str(paths.xdg_data_home))
        monkeypatch.setenv("XDG_CACHE_HOME", str(paths.cache_dir.parent))

        # 1. Policy completion on an empty home returns built-ins without writing any files
        candidates = complete_words(
            ["bui", "--policy", ""],
            2,
            base_dir=paths.compartments_dir,
            running_dir=paths.runtime_bui_dir / "running" if paths.runtime_bui_dir else None,
            profiles_dir=paths.policies_dir,
        )
        assert "untrusted" in candidates
        assert "browser" in candidates
        assert not paths.policies_dir.exists()
        assert not paths.state_dir.exists()

        # 2. `bui --help` with stubbed release lookup writes zero cache/config files
        fetch_calls = 0

        def _stub_fetch():
            nonlocal fetch_calls
            fetch_calls += 1
            return "v9.9.9"

        with (
            patch("sys.argv", ["bui", "--help"]),
            patch("bui.core.update_check._fetch_latest_release_tag", side_effect=_stub_fetch),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()
        assert exc.value.code == 0
        assert fetch_calls == 0
        assert not paths.cache_dir.exists()
        assert not paths.policies_dir.exists()
        assert not paths.state_dir.exists()

        # 3. Next real launch still recognizes first-run setup is needed
        assert is_first_run_setup_needed(paths) is True

    def test_tmp_dir_with_only_generic_resolv_conf_is_not_removed(self, tmp_path):
        """Regression (#261): private bui-net-notes containing only resolv.conf lacks bui-specific proof."""
        paths = _make_paths(tmp_path)
        user_dir = paths.tmp_dir / "bui-net-notes"
        user_dir.mkdir(mode=0o700)
        (user_dir / "resolv.conf").write_text("nameserver 1.1.1.1\n", encoding="utf-8")

        plan = plan_uninstall(paths=paths)
        assert user_dir not in plan.tmp_dirs
        assert user_dir in plan.skipped_untrusted

        rc = run_uninstall(paths=paths, assume_yes=True, uninstall_package=False, output_fn=lambda _m: None)
        assert rc == 0
        assert (user_dir / "resolv.conf").read_text(encoding="utf-8") == "nameserver 1.1.1.1\n"

    def test_uninstall_package_preview_matches_confirmed_action_for_uv_states(self, tmp_path):
        """Regression (#286): dry-run preview and confirmed package action agree for uv present, absent, and disabled."""
        uv_exe = "/home/u/.local/share/uv/tools/bubblewrap-tui/bin/python"

        def _make_populated_home(subdir: str) -> HostPaths:
            p = _make_paths(tmp_path / subdir)
            maybe_run_first_run_setup(paths=p, assume_yes=True, output_fn=lambda _m: None)
            return p

        # 1. uv present on PATH + uninstall_package=True -> preview promises auto-run, confirmed run invokes uv once
        paths_present = _make_populated_home("uv_present")
        ran_present: list[list[str]] = []

        def _fake_runner_present(cmd, **_kw):
            ran_present.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch("bui.core.install_lifecycle.shutil.which", return_value="/usr/bin/uv"):
            dry_lines: list[str] = []
            rc_dry = run_uninstall(
                paths=paths_present,
                dry_run=True,
                executable=uv_exe,
                output_fn=dry_lines.append,
                run_cmd_fn=_fake_runner_present,
            )
            assert rc_dry == 0
            dry_text = "\n".join(dry_lines)
            assert "will run `uv tool uninstall bubblewrap-tui` after cleanup" in dry_text
            assert ran_present == []
            assert paths_present.config_dir.exists()

            confirm_lines: list[str] = []
            rc_real = run_uninstall(
                paths=paths_present,
                assume_yes=True,
                executable=uv_exe,
                output_fn=confirm_lines.append,
                run_cmd_fn=_fake_runner_present,
            )
            assert rc_real == 0
            assert ran_present == [["/usr/bin/uv", "tool", "uninstall", "bubblewrap-tui"]]

        # 2. uv absent from PATH + uninstall_package=True -> preview says manual removal required, confirmed makes 0 calls
        paths_absent = _make_populated_home("uv_absent")
        ran_absent: list[list[str]] = []

        def _fake_runner_absent(cmd, **_kw):
            ran_absent.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch("bui.core.install_lifecycle.shutil.which", return_value=None):
            kind, cmd, hint = detect_install_method(executable=uv_exe)
            assert (kind, cmd, hint) == ("uv-tool", None, "uv tool uninstall bubblewrap-tui")

            dry_lines_absent: list[str] = []
            rc_dry_absent = run_uninstall(
                paths=paths_absent,
                dry_run=True,
                executable=uv_exe,
                output_fn=dry_lines_absent.append,
                run_cmd_fn=_fake_runner_absent,
            )
            assert rc_dry_absent == 0
            dry_absent_text = "\n".join(dry_lines_absent)
            assert "will run" not in dry_absent_text
            assert "manual removal required" in dry_absent_text.lower()
            assert "uv tool uninstall bubblewrap-tui" in dry_absent_text
            assert ran_absent == []
            assert paths_absent.config_dir.exists()

            confirm_lines_absent: list[str] = []
            rc_real_absent = run_uninstall(
                paths=paths_absent,
                assume_yes=True,
                executable=uv_exe,
                output_fn=confirm_lines_absent.append,
                run_cmd_fn=_fake_runner_absent,
            )
            assert rc_real_absent == 0
            assert ran_absent == []
            assert "uv tool uninstall bubblewrap-tui" in "\n".join(confirm_lines_absent)

        # 3. package removal disabled even with uv present -> preview says disabled, confirmed makes 0 calls
        paths_disabled = _make_populated_home("pkg_disabled")
        ran_disabled: list[list[str]] = []

        def _fake_runner_disabled(cmd, **_kw):
            ran_disabled.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch("bui.core.install_lifecycle.shutil.which", return_value="/usr/bin/uv"):
            dry_lines_dis: list[str] = []
            rc_dry_dis = run_uninstall(
                paths=paths_disabled,
                dry_run=True,
                uninstall_package=False,
                executable=uv_exe,
                output_fn=dry_lines_dis.append,
                run_cmd_fn=_fake_runner_disabled,
            )
            assert rc_dry_dis == 0
            dry_dis_text = "\n".join(dry_lines_dis)
            assert "will run" not in dry_dis_text
            assert "disabled" in dry_dis_text.lower()
            assert ran_disabled == []
            assert paths_disabled.config_dir.exists()

            rc_real_dis = run_uninstall(
                paths=paths_disabled,
                assume_yes=True,
                uninstall_package=False,
                executable=uv_exe,
                output_fn=lambda _m: None,
                run_cmd_fn=_fake_runner_disabled,
            )
            assert rc_real_dis == 0
            assert ran_disabled == []
