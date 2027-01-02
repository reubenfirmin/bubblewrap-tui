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
        os.utime(stale_tmp, (1_000_000, 1_000_000))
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
        from bui.core.runtime.registry import read_pid_starttime

        register_running_instance(
            RunningInstance(
                instance_id="live1",
                compartment="work",
                command=["bash"],
                root_pid=os.getpid(),
                root_pid_starttime=read_pid_starttime(os.getpid()),
            ),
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
        from bui.core.runtime.registry import read_pid_starttime

        register_running_instance(
            RunningInstance(
                instance_id="fb1",
                compartment="work",
                command=["bash"],
                root_pid=os.getpid(),
                root_pid_starttime=read_pid_starttime(os.getpid()),
            ),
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
            assert "will run `/usr/bin/uv tool uninstall bubblewrap-tui` after cleanup" in dry_text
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

    def test_first_compartment_created_during_uninstall_is_never_deleted(self, tmp_path):
        """Regression (#261): uninstall coordinates inventory lock even when compartments/ does not exist yet."""
        import threading
        import time

        import bui.core.install_lifecycle as il

        # 1. Same-thread creation at the final live-instance check aborts without removing state tree
        paths_sync = _make_paths(tmp_path / "sync_first")
        maybe_run_first_run_setup(paths=paths_sync, assume_yes=True, output_fn=lambda _m: None)
        assert (paths_sync.state_dir / ".setup-done").is_file()
        assert not paths_sync.compartments_dir.exists()

        real_live_check = il._check_no_live_sandboxes_strict_readonly
        calls = [0]

        def _create_on_final_check(*args, **kwargs):
            calls[0] += 1
            res = real_live_check(*args, **kwargs)
            if calls[0] == 2:
                comp = create_compartment("first-comp", base_dir=paths_sync.compartments_dir)
                (comp.get_home_dir(paths_sync.compartments_dir) / "notes.txt").write_text(
                    "precious", encoding="utf-8"
                )
            return res

        with (
            patch.object(il, "_check_no_live_sandboxes_strict_readonly", side_effect=_create_on_final_check),
            patch.object(il, "safe_rmtree", side_effect=AssertionError("must not delete any tree")),
            pytest.raises(UninstallError, match="changed after preview"),
        ):
            run_uninstall(
                paths=paths_sync,
                assume_yes=True,
                uninstall_package=False,
                output_fn=lambda _m: None,
            )

        assert (paths_sync.compartments_dir / "first-comp" / "home" / "notes.txt").read_text(
            encoding="utf-8"
        ) == "precious"
        assert (paths_sync.state_dir / ".setup-done").is_file()

        # 2. First compartment created inside confirmation callback also aborts cleanly
        paths_cb = _make_paths(tmp_path / "cb_first")
        maybe_run_first_run_setup(paths=paths_cb, assume_yes=True, output_fn=lambda _m: None)
        assert not paths_cb.compartments_dir.exists()

        def _confirm_and_create_first(_prompt: str) -> str:
            create_compartment("cb-comp", base_dir=paths_cb.compartments_dir)
            return "y"

        with pytest.raises(UninstallError, match="changed after preview"):
            run_uninstall(
                paths=paths_cb,
                input_fn=_confirm_and_create_first,
                output_fn=lambda _m: None,
                uninstall_package=False,
            )
        assert (paths_cb.compartments_dir / "cb-comp" / "compartment.json").is_file()

        # 3. Concurrent thread creating the first compartment during uninstall blocks on the
        #    exclusive inventory lock through state removal, then creates its home safely after.
        paths_mt = _make_paths(tmp_path / "mt_first")
        maybe_run_first_run_setup(paths=paths_mt, assume_yes=True, output_fn=lambda _m: None)
        assert not paths_mt.compartments_dir.exists()

        mt_calls = [0]
        creator_started = threading.Event()
        creator_finished = threading.Event()
        creator_blocked_during_uninstall = [False]
        creator_error: list[BaseException] = []

        def _bg_create() -> None:
            creator_started.set()
            try:
                comp = create_compartment("concurrent-first", base_dir=paths_mt.compartments_dir)
                (comp.get_home_dir(paths_mt.compartments_dir) / "alive.txt").write_text(
                    "survived", encoding="utf-8"
                )
            except BaseException as exc:
                creator_error.append(exc)
            finally:
                creator_finished.set()

        bg_thread = threading.Thread(target=_bg_create, daemon=True)

        def _spawn_creator_on_final_check(*args, **kwargs):
            mt_calls[0] += 1
            res = real_live_check(*args, **kwargs)
            if mt_calls[0] == 2:
                bg_thread.start()
                creator_started.wait(timeout=2.0)
                time.sleep(0.08)
                creator_blocked_during_uninstall[0] = not creator_finished.is_set()
            return res

        with patch.object(
            il, "_check_no_live_sandboxes_strict_readonly", side_effect=_spawn_creator_on_final_check
        ):
            rc = run_uninstall(
                paths=paths_mt,
                assume_yes=True,
                uninstall_package=False,
                output_fn=lambda _m: None,
            )

        bg_thread.join(timeout=5.0)
        assert rc == 0
        assert creator_error == []
        assert creator_blocked_during_uninstall[0] is True
        assert creator_finished.is_set()
        assert (
            paths_mt.compartments_dir / "concurrent-first" / "home" / "alive.txt"
        ).read_text(encoding="utf-8") == "survived"

    def test_replaced_shim_and_desktop_entry_after_preview_are_not_deleted(self, tmp_path):
        """Regression (#261): uninstall revalidates managed marker and confirmed identity before unlinking."""
        paths = _make_paths(tmp_path)
        maybe_run_first_run_setup(paths=paths, assume_yes=True, output_fn=lambda _m: None)
        create_compartment("work", base_dir=paths.compartments_dir)

        paths.bin_dir.mkdir(parents=True, exist_ok=True)
        add_shim("work", "/bin/echo", shim_name="work-echo", base_dir=paths.compartments_dir, bin_dir=paths.bin_dir)
        add_shim("work", "/bin/true", shim_name="work-true", base_dir=paths.compartments_dir, bin_dir=paths.bin_dir)
        add_shim("work", "/bin/cat", shim_name="work-cat", base_dir=paths.compartments_dir, bin_dir=paths.bin_dir)

        shim_inplace = paths.bin_dir / "work-echo"
        shim_replaced = paths.bin_dir / "work-cat"
        shim_untouched = paths.bin_dir / "work-true"

        paths.applications_dir.mkdir(parents=True, exist_ok=True)
        managed_desktop = paths.applications_dir / "bui-work-app.desktop"
        managed_desktop.write_text(
            "[Desktop Entry]\nType=Application\nName=App [work]\nX-Bui-Compartment=work\nExec=bui-launch work app\n",
            encoding="utf-8",
        )

        unrelated_script = "#!/bin/sh\necho user-custom-script\n"
        atomic_script = "#!/bin/sh\necho atomically-replaced\n"
        unrelated_desktop = "[Desktop Entry]\nType=Application\nName=Custom\nExec=custom\n"

        def _mutate_during_confirm(_prompt: str) -> str:
            # 1. In-place overwrite of shim with unrelated script (same inode)
            shim_inplace.write_text(unrelated_script, encoding="utf-8")
            # 2. Atomic replace of shim with unrelated script (new inode)
            tmp_f = paths.bin_dir / ".work-cat.new"
            tmp_f.write_text(atomic_script, encoding="utf-8")
            os.replace(tmp_f, shim_replaced)
            # 3. Overwrite managed desktop file with non-bui desktop entry
            managed_desktop.write_text(unrelated_desktop, encoding="utf-8")
            return "y"

        out: list[str] = []
        rc = run_uninstall(
            paths=paths,
            input_fn=_mutate_during_confirm,
            output_fn=out.append,
            uninstall_package=False,
        )
        assert rc == 0
        # All modified/replaced files MUST be preserved untouched
        assert shim_inplace.read_text(encoding="utf-8") == unrelated_script
        assert shim_replaced.read_text(encoding="utf-8") == atomic_script
        assert managed_desktop.read_text(encoding="utf-8") == unrelated_desktop
        # Untouched managed shim and bui config were still cleanly removed
        assert not shim_untouched.exists()
        assert not paths.config_dir.exists()
        rendered = "\n".join(out)
        assert "Skipped modified or non-bui file" in rendered
        assert str(shim_inplace) in rendered

    def test_compartment_and_secret_completion_are_strictly_readonly_for_legacy_metadata(
        self, tmp_path, monkeypatch
    ):
        """Regression (#261): completing --compartment and secret keys never migrates legacy metadata or creates locks."""
        import json
        import sys

        import bui.cli as cli
        from bui.cli.completion import complete_words

        paths = _make_paths(tmp_path)
        legacy_dir = paths.compartments_dir / "legacy-box"
        legacy_dir.mkdir(parents=True, mode=0o700)
        meta_path = legacy_dir / "compartment.json"
        legacy_raw = json.dumps({"name": "legacy-box", "policy": "untrusted"}, indent=2)
        meta_path.write_text(legacy_raw, encoding="utf-8")
        secrets_file = legacy_dir / "secrets.env"
        secrets_file.write_text("API_KEY='synthetic_val'\n", encoding="utf-8")
        os.chmod(secrets_file, 0o600)

        # 1. Direct completion helper for --compartment and secret remove
        comp_cands = complete_words(
            ["bui", "--compartment", ""], 2, base_dir=paths.compartments_dir
        )
        assert comp_cands == ["legacy-box"]

        key_cands = complete_words(
            ["bui", "secret", "remove", "legacy-box", ""],
            4,
            base_dir=paths.compartments_dir,
        )
        assert key_cands == ["API_KEY"]

        # 2. End-to-end via `bui __complete 2 bui --compartment ""`
        monkeypatch.setenv("HOME", str(paths.home_dir))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(paths.xdg_config_home))
        monkeypatch.setenv("XDG_STATE_HOME", str(paths.state_dir.parent))
        monkeypatch.setenv("XDG_DATA_HOME", str(paths.xdg_data_home))
        monkeypatch.setenv("XDG_CACHE_HOME", str(paths.cache_dir.parent))
        with (
            patch.object(sys, "argv", ["bui", "__complete", "2", "bui", "--compartment", ""]),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()
        assert exc.value.code == 0

        # compartment.json is byte-for-byte unchanged (no media_id injected) and no .locks/ created
        assert meta_path.read_text(encoding="utf-8") == legacy_raw
        assert "media_id" not in meta_path.read_text(encoding="utf-8")
        assert not (paths.compartments_dir / ".locks").exists()

    def test_keep_data_refuses_overlapping_nested_and_aliased_paths_and_cleans_distinct_roots(
        self, tmp_path
    ):
        """Regression (#289): --keep-data never deletes compartment homes when roots overlap, nest, or alias."""
        marker_text = "intro-home-must-survive\n"

        def _seed_intro(paths: HostPaths) -> Path:
            maybe_run_first_run_setup(paths=paths, assume_yes=True, output_fn=lambda _m: None)
            comp = create_compartment("intro", base_dir=paths.compartments_dir)
            marker = comp.get_home_dir(paths.compartments_dir) / "marker.txt"
            marker.write_text(marker_text, encoding="utf-8")
            paths.cache_dir.mkdir(parents=True, exist_ok=True)
            (paths.cache_dir / "update_check.json").write_text("{}", encoding="utf-8")
            if paths.runtime_bui_dir is not None:
                paths.runtime_bui_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                (paths.runtime_bui_dir / "marker").write_text("rt", encoding="utf-8")
            return marker

        def _assert_preview_and_apply_refuse(paths: HostPaths, marker: Path, expected_root: str) -> None:
            with pytest.raises(UninstallError) as dry_exc:
                run_uninstall(
                    paths=paths,
                    keep_data=True,
                    dry_run=True,
                    uninstall_package=False,
                    output_fn=lambda _m: None,
                )
            with pytest.raises(UninstallError) as exec_exc:
                run_uninstall(
                    paths=paths,
                    keep_data=True,
                    assume_yes=True,
                    uninstall_package=False,
                    output_fn=lambda _m: None,
                )
            assert str(dry_exc.value) == str(exec_exc.value)
            assert expected_root in str(exec_exc.value)
            assert "compartments_dir" in str(exec_exc.value) or "state_dir" in str(exec_exc.value)
            assert marker.read_text(encoding="utf-8") == marker_text

        # 1. State shares root with config
        shared_cfg = tmp_path / "shared_cfg"
        home1 = shared_cfg / "home"
        home1.mkdir(parents=True)
        rt1 = shared_cfg / "rt"
        rt1.mkdir(mode=0o700)
        p_cfg = HostPaths.resolve(
            home_dir=home1,
            config_home=shared_cfg / "root",
            state_home=shared_cfg / "root",
            runtime_dir=rt1,
            tmp_dir=shared_cfg / "tmp",
        )
        m_cfg = _seed_intro(p_cfg)
        _assert_preview_and_apply_refuse(p_cfg, m_cfg, "config_dir")

        # 2. State shares root with cache
        shared_cache = tmp_path / "shared_cache"
        home2 = shared_cache / "home"
        home2.mkdir(parents=True)
        rt2 = shared_cache / "rt"
        rt2.mkdir(mode=0o700)
        p_cache = HostPaths.resolve(
            home_dir=home2,
            cache_home=shared_cache / "root",
            state_home=shared_cache / "root",
            runtime_dir=rt2,
            tmp_dir=shared_cache / "tmp",
        )
        m_cache = _seed_intro(p_cache)
        _assert_preview_and_apply_refuse(p_cache, m_cache, "cache_dir")

        # 3. State shares root with private runtime
        shared_rt = tmp_path / "shared_rt"
        home3 = shared_rt / "home"
        home3.mkdir(parents=True)
        shared_rt_root = shared_rt / "root"
        shared_rt_root.mkdir(mode=0o700)
        p_rt = HostPaths.resolve(
            home_dir=home3,
            state_home=shared_rt_root,
            runtime_dir=shared_rt_root,
            tmp_dir=shared_rt / "tmp",
        )
        m_rt = _seed_intro(p_rt)
        _assert_preview_and_apply_refuse(p_rt, m_rt, "runtime_dir")

        # 4a. Nested path: state lives inside config_dir
        nested1 = tmp_path / "nested_state_in_cfg"
        home4a = nested1 / "home"
        home4a.mkdir(parents=True)
        cfg_home4a = nested1 / "cfg"
        p_nested_in_cfg = HostPaths.resolve(
            home_dir=home4a,
            config_home=cfg_home4a,
            state_home=cfg_home4a / "bui" / "nested-state",
            runtime_dir=nested1 / "rt",
            tmp_dir=nested1 / "tmp",
        )
        m_nested_in_cfg = _seed_intro(p_nested_in_cfg)
        _assert_preview_and_apply_refuse(p_nested_in_cfg, m_nested_in_cfg, "config_dir")

        # 4b. Nested path: cache lives inside retained intro compartment home
        nested2 = tmp_path / "nested_cache_in_comp"
        home4b = nested2 / "home"
        home4b.mkdir(parents=True)
        state_home4b = nested2 / "state"
        p_nested_in_comp = HostPaths.resolve(
            home_dir=home4b,
            state_home=state_home4b,
            cache_home=state_home4b / "bui" / "compartments" / "intro" / "home" / ".cache",
            runtime_dir=nested2 / "rt",
            tmp_dir=nested2 / "tmp",
        )
        m_nested_in_comp = _seed_intro(p_nested_in_comp)
        _assert_preview_and_apply_refuse(p_nested_in_comp, m_nested_in_comp, "cache_dir")

        # 5. Filesystem alias: config_home is a symlink pointing to state_home
        alias_case = tmp_path / "alias_case"
        home5 = alias_case / "home"
        home5.mkdir(parents=True)
        real_state_home = alias_case / "real_state"
        real_state_home.mkdir()
        cfg_alias = alias_case / "cfg_alias"
        cfg_alias.symlink_to(real_state_home)
        p_alias = HostPaths.resolve(
            home_dir=home5,
            config_home=cfg_alias,
            state_home=real_state_home,
            runtime_dir=alias_case / "rt",
            tmp_dir=alias_case / "tmp",
        )
        m_alias = _seed_intro(p_alias)
        _assert_preview_and_apply_refuse(p_alias, m_alias, "config_dir")

        # 6. TOCTOU recheck: distinct at preview, aliased inside confirmation callback -> refused before deletion
        toctou_case = tmp_path / "toctou_case"
        p_toctou = _make_paths(toctou_case)
        m_toctou = _seed_intro(p_toctou)

        def _alias_cache_on_confirm(_prompt: str) -> str:
            import shutil as _shutil

            cache_parent = p_toctou.cache_dir.parent
            _shutil.rmtree(cache_parent)
            cache_parent.symlink_to(p_toctou.state_dir.parent)
            return "y"

        with pytest.raises(UninstallError, match="cache_dir"):
            run_uninstall(
                paths=p_toctou,
                keep_data=True,
                input_fn=_alias_cache_on_confirm,
                output_fn=lambda _m: None,
                uninstall_package=False,
            )
        assert m_toctou.read_text(encoding="utf-8") == marker_text
        assert p_toctou.config_dir.is_dir()

        # 7. Distinct roots: safe --keep-data cleans up config, cache, runtime, and markers while preserving home
        distinct_case = tmp_path / "distinct_case"
        p_distinct = _make_paths(distinct_case)
        (p_distinct.home_dir / "Desktop").mkdir()
        m_distinct = _seed_intro(p_distinct)
        assert (p_distinct.state_dir / ".setup-done").is_file()
        assert (p_distinct.state_dir / ".desktop-installed").is_file()

        rc = run_uninstall(
            paths=p_distinct,
            keep_data=True,
            assume_yes=True,
            uninstall_package=False,
            output_fn=lambda _m: None,
        )
        assert rc == 0
        assert not p_distinct.config_dir.exists()
        assert not p_distinct.cache_dir.exists()
        assert p_distinct.runtime_bui_dir is not None and not p_distinct.runtime_bui_dir.exists()
        assert not (p_distinct.state_dir / ".setup-done").exists()
        assert not (p_distinct.state_dir / ".desktop-installed").exists()
        assert m_distinct.read_text(encoding="utf-8") == marker_text


class TestBatch6UninstallHardening371:
    """#371: Positive bui markers on XDG_* dirs and pinned (st_dev, st_ino) / dir_fd unlinks."""

    def test_unrelated_xdg_bui_directories_are_refused_and_preserved(self, tmp_path):
        home = tmp_path / "home"
        home.mkdir()
        xdg_cfg = tmp_path / "custom-cfg"
        xdg_cache = tmp_path / "custom-cache"
        xdg_data = tmp_path / "custom-data"
        xdg_state = tmp_path / "custom-state"
        rt = tmp_path / "rt"
        rt.mkdir(mode=0o700)
        tmp = tmp_path / "tmp"
        tmp.mkdir()

        # Populate unrelated directories named 'bui' lacking positive bui markers
        (xdg_cfg / "bui").mkdir(parents=True)
        (xdg_cfg / "bui" / "unrelated.txt").write_text("keep-cfg")
        (xdg_cache / "bui").mkdir(parents=True)
        (xdg_cache / "bui" / "other-cache.bin").write_text("keep-cache")
        (xdg_data / "icons" / "bui").mkdir(parents=True)
        (xdg_data / "icons" / "bui" / "custom-icon.png").write_text("keep-icon")
        (xdg_state / "bui").mkdir(parents=True)
        (xdg_state / "bui" / "notes.md").write_text("keep-state")

        paths = HostPaths.resolve(
            home_dir=home,
            config_home=xdg_cfg,
            cache_home=xdg_cache,
            data_home=xdg_data,
            state_home=xdg_state,
            runtime_dir=rt,
            tmp_dir=tmp,
        )
        plan = plan_uninstall(paths=paths)
        assert plan.config_dir is None
        assert plan.cache_dir is None
        assert plan.icons_dir is None
        assert plan.state_dir is None
        assert paths.config_dir in plan.skipped_untrusted
        assert paths.cache_dir in plan.skipped_untrusted
        assert paths.icons_dir in plan.skipped_untrusted
        assert paths.state_dir in plan.skipped_untrusted

        rc = run_uninstall(paths=paths, assume_yes=True, uninstall_package=False, output_fn=lambda _m: None)
        assert rc == 0
        assert (xdg_cfg / "bui" / "unrelated.txt").read_text() == "keep-cfg"
        assert (xdg_cache / "bui" / "other-cache.bin").read_text() == "keep-cache"
        assert (xdg_data / "icons" / "bui" / "custom-icon.png").read_text() == "keep-icon"
        assert (xdg_state / "bui" / "notes.md").read_text() == "keep-state"

    def test_swapped_config_dir_inode_and_symlinked_parent_prevent_deletion(self, tmp_path):
        import shutil
        from bui.core.install_lifecycle import (
            _read_owned_regular_file_verified,
            _safe_unlink_owned_file,
        )

        # 1. Deterministic distinct-inode swap (even when replacement contains bui markers):
        #    original directory is moved aside so its inode remains allocated and cannot be reused.
        paths = _make_paths(tmp_path / "distinct_inode")
        maybe_run_first_run_setup(paths=paths, assume_yes=True, output_fn=lambda _m: None)
        plan = plan_uninstall(paths=paths)
        assert plan.config_dir == paths.config_dir
        assert paths.config_dir in plan.dir_identities
        orig_ident = plan.dir_identities[paths.config_dir]
        moved_aside = paths.config_dir.parent / "bui-moved-aside"

        def _swap_distinct_inode(_prompt: str) -> str:
            paths.config_dir.rename(moved_aside)
            paths.config_dir.mkdir(mode=0o700)
            (paths.config_dir / "policies").mkdir(mode=0o700)
            (paths.config_dir / "precious.txt").write_text("distinct-inode-swapped")
            new_st = os.lstat(paths.config_dir)
            assert (new_st.st_dev, new_st.st_ino) != orig_ident
            return "y"

        rc = run_uninstall(
            paths=paths,
            input_fn=_swap_distinct_inode,
            output_fn=lambda _m: None,
            uninstall_package=False,
        )
        assert rc == 0
        assert (paths.config_dir / "precious.txt").read_text() == "distinct-inode-swapped"
        assert moved_aside.is_dir()

        # 2. Replacement without markers (both rmtree+mkdir and in-place marker removal on same inode):
        paths_rm = _make_paths(tmp_path / "rmtree_recreate")
        maybe_run_first_run_setup(paths=paths_rm, assume_yes=True, output_fn=lambda _m: None)

        def _rmtree_and_recreate(_prompt: str) -> str:
            shutil.rmtree(paths_rm.config_dir)
            paths_rm.config_dir.mkdir(mode=0o700)
            (paths_rm.config_dir / "precious.txt").write_text("recreated-no-markers")
            return "y"

        rc_rm = run_uninstall(
            paths=paths_rm,
            input_fn=_rmtree_and_recreate,
            output_fn=lambda _m: None,
            uninstall_package=False,
        )
        assert rc_rm == 0
        assert (paths_rm.config_dir / "precious.txt").read_text() == "recreated-no-markers"

        paths_inplace = _make_paths(tmp_path / "inplace_no_markers")
        maybe_run_first_run_setup(paths=paths_inplace, assume_yes=True, output_fn=lambda _m: None)

        def _strip_markers_inplace(_prompt: str) -> str:
            for child in list(paths_inplace.config_dir.iterdir()):
                if child.is_dir():
                    shutil.rmtree(child)
                else:
                    child.unlink()
            (paths_inplace.config_dir / "precious.txt").write_text("same-inode-no-markers")
            return "y"

        rc_ip = run_uninstall(
            paths=paths_inplace,
            input_fn=_strip_markers_inplace,
            output_fn=lambda _m: None,
            uninstall_package=False,
        )
        assert rc_ip == 0
        assert (paths_inplace.config_dir / "precious.txt").read_text() == "same-inode-no-markers"

        # 3. _safe_unlink_owned_file refuses when parent dir is a symlink (O_DIRECTORY | O_NOFOLLOW)
        real_dir = tmp_path / "real_parent"
        real_dir.mkdir()
        target = real_dir / "shim"
        target.write_text("#!/bin/sh\n")
        sym_parent = tmp_path / "sym_parent"
        sym_parent.symlink_to(real_dir)

        verified = _read_owned_regular_file_verified(target, os.getuid())
        assert verified is not None
        removed, mismatched = _safe_unlink_owned_file(
            sym_parent / "shim",
            os.getuid(),
            expected_identity=verified[0],
        )
        assert removed is False and mismatched is True
        assert target.exists()

    def test_tmp_plan_identities_recorded_and_swapped_tmp_helper_skipped(self, tmp_path):
        import time

        paths = _make_paths(tmp_path / "tmp_ident")
        stale_helper = paths.tmp_dir / "bui-net-stale01"
        stale_helper.mkdir(mode=0o700)
        (stale_helper / "dns.ready").write_text("ok", encoding="utf-8")
        old_time = time.time() - 3600
        os.utime(stale_helper, (old_time, old_time))

        plan = plan_uninstall(paths=paths)
        assert stale_helper in plan.tmp_dirs
        assert stale_helper in plan.dir_identities
        orig_st = os.lstat(stale_helper)
        assert plan.dir_identities[stale_helper] == (orig_st.st_dev, orig_st.st_ino)

        moved_aside = paths.tmp_dir / "keep-old-inode"

        def _swap_helper_during_confirm(_prompt: str) -> str:
            stale_helper.rename(moved_aside)
            stale_helper.mkdir(mode=0o700)
            (stale_helper / "dns.ready").write_text("fresh-sandbox", encoding="utf-8")
            (stale_helper / "resolv.conf").write_text("nameserver 127.0.0.1\n", encoding="utf-8")
            return "y"

        out: list[str] = []
        rc = run_uninstall(
            paths=paths,
            input_fn=_swap_helper_during_confirm,
            output_fn=out.append,
            uninstall_package=False,
        )
        assert rc == 0
        assert (stale_helper / "dns.ready").read_text(encoding="utf-8") == "fresh-sandbox"
        assert str(stale_helper) in "\n".join(out)
