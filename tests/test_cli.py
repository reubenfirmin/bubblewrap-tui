"""Tests for CLI argument parsing, profile listing, cleanup, and legacy sandbox removal."""

import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from bui.cli import create_parser, parse_args
from bui.core.default_profiles import list_profiles
from bui.core.runtime.cleanup import clean_temp_files


class TestNoImplicitShellWrap:
    """Verify shell metacharacters in argv are passed verbatim without /bin/bash -c (#171)."""

    def test_metacharacters_in_args_are_not_wrapped_in_bash(self):
        with patch.object(
            sys,
            "argv",
            ["bui", "--", "/opt/google/chrome/chrome", "https://example.com/?a=1&b=2;id$(whoami)"],
        ):
            args = parse_args()
            assert args.command == [
                "/opt/google/chrome/chrome",
                "https://example.com/?a=1&b=2;id$(whoami)",
            ]

    def test_bui_launch_preserves_metacharacters_verbatim(self):
        from bui.core.launch import parse_launch_args

        _args, cmd, comp = parse_launch_args(
            ["web", "--", "/opt/google/chrome/chrome", "https://x.test/a|b;c"]
        )
        assert comp == "web"
        assert cmd == ["/opt/google/chrome/chrome", "https://x.test/a|b;c"]


class TestParseArgs:
    """Test parse_args() function."""

    def test_command_after_separator(self):
        """Command after -- is parsed correctly."""
        with patch.object(sys, "argv", ["bui", "--", "bash"]):
            args = parse_args()
            assert args.command == ["bash"]
            assert args.profile_path is None
            assert args.compartment_name is None
            assert args.bind_cwd is False
            assert args.bind_paths == []

    def test_command_with_args(self):
        """Command with arguments after --."""
        with patch.object(sys, "argv", ["bui", "--", "python", "script.py", "-v"]):
            args = parse_args()
            assert args.command == ["python", "script.py", "-v"]

    def test_profile_flag(self):
        """--profile flag is parsed."""
        with patch.object(sys, "argv", ["bui", "--profile", "test.json", "--", "bash"]):
            args = parse_args()
            assert args.command == ["bash"]
            assert args.profile_path == "test.json"

    def test_profile_flag_path(self):
        """--profile with full path."""
        with patch.object(
            sys, "argv", ["bui", "--profile", "/home/user/profiles/dev.json", "--", "bash"]
        ):
            args = parse_args()
            assert args.profile_path == "/home/user/profiles/dev.json"

    def test_compartment_flag(self):
        """--compartment flag is parsed."""
        with patch.object(sys, "argv", ["bui", "--compartment", "work-ai", "--", "bash"]):
            args = parse_args()
            assert args.compartment_name == "work-ai"
            assert args.command == ["bash"]

    def test_no_separator(self):
        """Command without -- separator."""
        with patch.object(sys, "argv", ["bui", "bash"]):
            args = parse_args()
            assert args.command == ["bash"]

    def test_metacharacters_passed_verbatim_without_shell_wrap(self):
        """Shell metacharacters after -- are preserved verbatim (#171)."""
        with patch.object(sys, "argv", ["bui", "--", "cat foo | grep bar"]):
            args = parse_args()
            assert args.command == ["cat foo | grep bar"]

    def test_bind_cwd_flag(self):
        """--bind-cwd flag is parsed."""
        with patch.object(
            sys, "argv", ["bui", "--profile", "untrusted", "--bind-cwd", "--", "bash"]
        ):
            args = parse_args()
            assert args.command == ["bash"]
            assert args.bind_cwd is True

    def test_single_bind_path(self):
        """Single --bind path is parsed and resolved."""
        with patch.object(
            sys, "argv", ["bui", "--profile", "untrusted", "--bind", "/tmp/test", "--", "bash"]
        ):
            args = parse_args()
            assert args.command == ["bash"]
            assert len(args.bind_paths) == 1
            assert args.bind_paths[0] == Path("/tmp/test")

    def test_multiple_bind_paths(self):
        """Multiple --bind paths are parsed."""
        with patch.object(
            sys,
            "argv",
            ["bui", "--profile", "untrusted", "--bind", "/tmp/a", "--bind", "/tmp/b", "--", "bash"],
        ):
            args = parse_args()
            assert len(args.bind_paths) == 2
            assert args.bind_paths[0] == Path("/tmp/a")
            assert args.bind_paths[1] == Path("/tmp/b")

    def test_bind_path_expansion(self):
        """--bind expands ~ in paths."""
        with patch.object(
            sys, "argv", ["bui", "--profile", "untrusted", "--bind", "~/.nvm", "--", "bash"]
        ):
            args = parse_args()
            assert len(args.bind_paths) == 1
            assert "~" not in str(args.bind_paths[0])
            assert args.bind_paths[0].is_absolute()

    def test_bind_with_bind_cwd(self):
        """--bind can be combined with --bind-cwd."""
        with patch.object(
            sys,
            "argv",
            ["bui", "--profile", "untrusted", "--bind", "/tmp/test", "--bind-cwd", "--", "bash"],
        ):
            args = parse_args()
            assert args.bind_cwd is True
            assert len(args.bind_paths) == 1
            assert args.bind_paths[0] == Path("/tmp/test")

    def test_help_flag_exits(self):
        """--help flag shows help and exits."""
        with patch.object(sys, "argv", ["bui", "--help"]):
            with pytest.raises(SystemExit):
                parse_args()

    def test_h_flag_exits(self):
        """-h flag shows help and exits."""
        with patch.object(sys, "argv", ["bui", "-h"]):
            with pytest.raises(SystemExit):
                parse_args()

    def test_no_args_opens_manager(self):
        """No arguments routes to Compartment Manager TUI."""
        with patch.object(sys, "argv", ["bui"]):
            args = parse_args()
            assert args.open_manager is True
            assert args.command == []

    def test_empty_command_after_separator_exits(self):
        """Empty command after -- exits cleanly."""
        with patch.object(sys, "argv", ["bui", "--"]):
            with pytest.raises(SystemExit):
                parse_args()

    def test_profile_without_path_exits(self):
        """--profile without path exits with error."""
        with patch.object(sys, "argv", ["bui", "--profile", "--", "bash"]):
            with pytest.raises(SystemExit):
                parse_args()

    def test_clean_flag_calls_clean_temp_files(self):
        """--clean invokes clean_temp_files and exits 0."""
        with patch.object(sys, "argv", ["bui", "--clean"]):
            with patch("bui.cli.clean_temp_files") as mock_clean:
                with pytest.raises(SystemExit) as exc:
                    parse_args()
                assert exc.value.code == 0
                mock_clean.assert_called_once()


class TestLegacySandboxRemoval:
    """T29: Verify legacy sandbox flags, modules, and disk state are cleanly removed."""

    @pytest.mark.parametrize(
        "argv",
        [
            ["bui", "--sandbox", "old", "--", "bash"],
            ["bui", "--install"],
            ["bui", "--list-sandboxes"],
            ["bui", "--list-overlays"],
        ],
    )
    def test_legacy_bui_flags_are_rejected(self, argv):
        with patch.object(sys, "argv", argv):
            with pytest.raises(SystemExit) as exc:
                parse_args()
            assert exc.value.code == 2

    def test_legacy_launch_sandbox_flag_is_rejected(self):
        from bui.core.launch import parse_launch_args

        with pytest.raises(SystemExit) as exc:
            parse_launch_args(["--sandbox", "old", "--", "bash"])
        assert exc.value.code == 2

    def test_help_texts_contain_no_legacy_sandbox_references(self):
        from bui.core.launch import create_parser as create_launch_parser

        bui_help = create_parser().format_help()
        launch_help = create_launch_parser().format_help()
        for forbidden in ("--sandbox", "--list-sandboxes", "--list-overlays", "Legacy Sandbox"):
            assert forbidden not in bui_help
            assert forbidden not in launch_help
        assert "ai-cli" in bui_help
        assert "browser" in bui_help

    def test_installed_bui_launch_entrypoint_and_registry_completion_agreement(self):
        """Regression (#270): package metadata points bui-launch at launch_cli:main and registry drives parser+completion."""
        import importlib.metadata
        import subprocess

        from bui.cli.completion import complete_words
        from bui.cli.registry import (
            BUI_TOP_LEVEL_FLAGS,
            CLI_SUBCOMMANDS,
            LAUNCH_FLAGS,
            SHELL_FLAGS,
            SUBCOMMAND_DISPATCH,
            TOP_LEVEL_SUBCOMMANDS,
        )
        from bui.cli.runtime import _create_shell_parser

        eps = {
            ep.name: ep.value
            for ep in importlib.metadata.entry_points(group="console_scripts")
            if ep.name in ("bui", "bui-launch")
        }
        assert eps["bui"] == "bui.cli:main"
        assert eps["bui-launch"] == "bui.cli.launch_cli:main"

        # Measuring the ACTUAL declared bui-launch entry point on --help stays lightweight (<15 bui.* modules)
        probe = (
            "import importlib, sys\n"
            "mod_name, fn_name = 'bui.cli.launch_cli:main'.split(':')\n"
            "fn = getattr(importlib.import_module(mod_name), fn_name)\n"
            "sys.argv = ['bui-launch', '--help']\n"
            "try:\n"
            "    fn()\n"
            "except SystemExit:\n"
            "    pass\n"
            "print(len([m for m in sys.modules if m == 'bui' or m.startswith('bui.')]))\n"
        )
        res = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, check=True)
        loaded_count = int(res.stdout.strip().splitlines()[-1])
        assert loaded_count <= 15, f"bui-launch --help loaded too many bui modules: {loaded_count}"

        # Shared flag & dispatch registry agreement
        assert frozenset(SUBCOMMAND_DISPATCH) == CLI_SUBCOMMANDS
        assert set(TOP_LEVEL_SUBCOMMANDS).issubset(SUBCOMMAND_DISPATCH)
        for flag in LAUNCH_FLAGS:
            assert flag in BUI_TOP_LEVEL_FLAGS
        expected_bind = {"--bind", "--bind-rw", "--bind-cwd", "--bind-env"}
        assert expected_bind.issubset(set(complete_words(["bui", "--bind"], 1)))
        # Completion works after a switch AND after an option with a value, stopping at `--` (#270)
        assert expected_bind.issubset(set(complete_words(["bui", "--quiet", "--bind"], 2)))
        assert expected_bind.issubset(set(complete_words(["bui", "--policy", "browser", "--bind"], 3)))
        assert complete_words(["bui", "--quiet", "--", "--bind"], 3) == []
        assert complete_words(["bui", "--policy", "browser", "--", "--bind"], 4) == []

        shell_parser = _create_shell_parser()
        shell_opts = {opt for action in shell_parser._actions for opt in action.option_strings}
        for flag in SHELL_FLAGS:
            assert flag in shell_opts

    def test_ad_hoc_profile_converts_unbacked_overlays_to_in_memory(self, tmp_path):
        from bui.core.launch import run_profile_command
        from bui.core.model import OverlayConfig, SandboxConfig

        cfg = SandboxConfig(command=["/bin/bash"])
        cfg.overlays = [
            OverlayConfig(source="", dest="/home/sandbox", mode="persistent", write_dir=""),
            OverlayConfig(source="/etc", dest="/etc", mode="persistent", write_dir=""),
            OverlayConfig(source="", dest="/data", mode="persistent", write_dir=str(tmp_path / "data")),
        ]
        captured: list[tuple] = []

        def fake_exec(config, file_map, build_fn, sandbox_name, overlay_dirs, **kwargs):
            captured.append((config, sandbox_name, overlay_dirs))

        with patch("bui.core.launch.load_profile", return_value=cfg), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.setup_virtual_files") as mock_vf:
            mock_vf.return_value.get_file_map.return_value = {}
            run_profile_command("untrusted", ["/bin/bash"], execute_fn=fake_exec)

        assert len(captured) == 1
        out_cfg, out_name, out_overlays = captured[0]
        assert out_name is None
        assert out_cfg.overlays[0].mode == "tmpfs"
        assert out_cfg.overlays[1].mode == "overlay"
        assert out_cfg.overlays[2].mode == "persistent"
        assert out_overlays == [tmp_path / "data"]

    def test_clean_temp_files_removes_runtime_dirs_and_leaves_legacy_state_untouched(self, tmp_path, capsys):
        import os

        fake_tmp = tmp_path / "tmp"
        fake_tmp.mkdir()
        stale_net = fake_tmp / "bui-net-abc123"
        stale_net.mkdir(mode=0o700)
        os.chmod(stale_net, 0o700)
        (stale_net / "wrapper.sh").write_text("#!/bin/sh\n")
        os.utime(stale_net, (1_000_000, 1_000_000))

        fake_home = tmp_path / "home"
        legacy_dir = fake_home / ".local" / "state" / "bui" / "sandboxes" / "old-claude"
        legacy_dir.mkdir(parents=True)

        with patch("bui.core.runtime.cleanup.tempfile.gettempdir", return_value=str(fake_tmp)), \
             patch("bui.core.paths.get_state_dir", return_value=fake_home / ".local" / "state" / "bui"):
            clean_temp_files()

        out = capsys.readouterr().out
        assert not stale_net.exists()
        assert legacy_dir.exists()  # Never auto-deletes user's legacy sandbox data
        assert "left untouched" in out


class TestListProfiles:
    """Test list_profiles() function."""

    def test_no_profiles_dir_seeds_starter_profiles(self, tmp_path, capsys):
        """Seeds out-of-the-box starter profiles once when directory does not exist yet."""
        profiles_dir = tmp_path / ".config" / "bui" / "profiles"
        assert not profiles_dir.exists()

        list_profiles(profiles_dir)

        captured = capsys.readouterr()
        assert "Policies:" in captured.out
        assert "untrusted" in captured.out
        assert "ai-cli" in captured.out
        assert "ai-gui-electron" in captured.out
        assert "browser" in captured.out

    def test_preexisting_empty_profiles_dir_lists_builtins(self, tmp_path, capsys):
        """Lists built-in starters when profiles directory pre-exists without .defaults/."""
        profiles_dir = tmp_path / ".config" / "bui" / "profiles"
        profiles_dir.mkdir(parents=True)

        list_profiles(profiles_dir)

        captured = capsys.readouterr()
        assert "Policies:" in captured.out
        assert "untrusted" in captured.out
        assert "browser" in captured.out

    def test_all_starters_deleted_shows_no_profiles(self, tmp_path, capsys):
        """Shows empty message when all starter profiles were seeded and explicitly deleted."""
        profiles_dir = tmp_path / ".config" / "bui" / "profiles"
        list_profiles(profiles_dir)  # seed once
        capsys.readouterr()
        for p in profiles_dir.glob("*.json"):
            p.unlink()

        list_profiles(profiles_dir)

        captured = capsys.readouterr()
        assert "No policies found" in captured.out

    def test_lists_profiles(self, tmp_path, capsys):
        """Lists custom and built-in profiles."""
        profiles_dir = tmp_path / ".config" / "bui" / "profiles"
        profiles_dir.mkdir(parents=True)
        (profiles_dir / "dev.json").write_text("{}")

        list_profiles(profiles_dir)

        captured = capsys.readouterr()
        assert "Policies:" in captured.out
        assert "untrusted" in captured.out
        assert "dev" in captured.out
        assert "Policy directory:" in captured.out

    def test_list_profiles_exits(self):
        """--list-policies and deprecated --list-profiles flags exit."""
        for flag in ("--list-policies", "--list-profiles"):
            with patch.object(sys, "argv", ["bui", flag]):
                with patch("bui.cli.list_profiles") as mock_list:
                    with pytest.raises(SystemExit):
                        parse_args()
                    mock_list.assert_called_once()


class TestExecuteBwrapErrorHandling:
    """Tests for execute_bwrap error handling."""

    @patch("bui.cli.setup_virtual_files")
    @patch("os.execvp")
    def test_handles_execvp_oserror(self, mock_execvp, mock_vfiles, capsys):
        """Prints error and exits on OSError from execvp."""
        from bui.cli import execute_bwrap
        from bui.core.model import SandboxConfig

        mock_vfiles.return_value.get_file_map.return_value = {}
        mock_execvp.side_effect = OSError("No such file or directory")

        config = SandboxConfig(command=["bash"])

        with pytest.raises(SystemExit) as exc_info:
            execute_bwrap(config)

        assert exc_info.value.code == 1
        captured = capsys.readouterr()
        assert "Error: Failed to execute bwrap" in captured.err

    @patch("bui.cli.setup_virtual_files")
    @patch("os.execvp")
    def test_handles_execvp_filenotfound(self, mock_execvp, mock_vfiles, capsys):
        """Prints error and exits when bwrap not found."""
        from bui.cli import execute_bwrap
        from bui.core.model import SandboxConfig

        mock_vfiles.return_value.get_file_map.return_value = {}
        mock_execvp.side_effect = FileNotFoundError("bwrap not found")

        config = SandboxConfig(command=["bash"])

        with pytest.raises(SystemExit) as exc_info:
            execute_bwrap(config)

        assert exc_info.value.code == 1
        captured = capsys.readouterr()
        assert "Error: Failed to execute bwrap" in captured.err


class TestProfileSubcommandAndCoreHelp:
    """T30: Core help layout, `bui profile` CLI, standalone Profile Editor TUI, and completions."""

    def test_core_help_lists_shell_and_profile(self):
        help_text = create_parser().format_help()
        core_section = help_text.split("Core:\n", 1)[1].split("\n\n", 1)[0]
        assert "bui shell" in core_section
        assert "bui policy" in core_section
        assert "bui --policy" in help_text
        assert "--list-policies" in help_text

    def test_profile_cli_list_show_delete_and_edit_dispatch(self, tmp_path, capsys):
        import json
        from bui.cli.profiles import handle_profile_command

        profiles_dir = tmp_path / "profiles"

        # list seeds/shows built-ins
        handle_profile_command(["list"], profiles_dir=profiles_dir)
        out = capsys.readouterr().out
        assert "browser" in out
        assert "ai-cli" in out

        # show outputs valid JSON for a profile
        handle_profile_command(["show", "browser"], profiles_dir=profiles_dir)
        shown = json.loads(capsys.readouterr().out)
        assert shown["_process_group"]["_values"]["bind_opt_apps"] is True

        # delete removes a saved profile
        custom = profiles_dir / "custom.json"
        custom.write_text(json.dumps(shown))
        handle_profile_command(["delete", "custom"], profiles_dir=profiles_dir)
        assert not custom.exists()
        assert "Deleted policy: custom" in capsys.readouterr().out

        # bare `bui profile`, `bui profile browser`, and `bui profile edit browser` dispatch to editor
        with patch("bui.cli.profiles._launch_profile_editor") as mock_edit:
            handle_profile_command([], profiles_dir=profiles_dir)
            handle_profile_command(["browser"], profiles_dir=profiles_dir)
            handle_profile_command(["edit", "ai-cli"], profiles_dir=profiles_dir)
        assert mock_edit.call_args_list[0].args == (None,)
        assert mock_edit.call_args_list[1].args == ("browser",)
        assert mock_edit.call_args_list[2].args == ("ai-cli",)

    def test_profile_cli_dispatch_via_parse_args(self):
        for subcmd in ("policy", "profile"):
            with patch.object(sys, "argv", ["bui", subcmd, "list"]), \
                 patch("bui.cli.handle_profile_command") as mock_handler:
                with pytest.raises(SystemExit) as exc:
                    parse_args()
                assert exc.value.code == 0
                mock_handler.assert_called_once_with(["list"])

        # Both --policy and deprecated --profile parse identically
        for flag in ("--policy", "--profile"):
            with patch.object(sys, "argv", ["bui", flag, "untrusted", "--", "/bin/true"]):
                parsed = parse_args()
                assert parsed.profile_path == "untrusted"
                assert parsed.command == ["/bin/true"]

    def test_profile_shell_completions(self, tmp_path):
        from bui.cli.completion import complete_words

        profiles_dir = tmp_path / "policies"
        assert "policy" in complete_words(["bui", "po"], 1, profiles_dir=profiles_dir)
        cands = complete_words(["bui", "policy", ""], 2, profiles_dir=profiles_dir)
        assert "list" in cands
        assert "edit" in cands
        assert "browser" in cands
        assert "browser" in complete_words(["bui", "policy", "edit", "br"], 3, profiles_dir=profiles_dir)
        assert "browser" in complete_words(["bui", "profile", "edit", "br"], 3, profiles_dir=profiles_dir)
        assert "ai-cli" in complete_words(["bui", "--policy", "ai"], 2, profiles_dir=profiles_dir)
        assert "ai-cli" in complete_words(["bui", "--profile", "ai"], 2, profiles_dir=profiles_dir)

    @pytest.mark.asyncio
    async def test_standalone_profile_editor_tui_mode(self, tmp_path):
        from textual.widgets import Button, Input, Label
        from bui.cli.profiles import _resolve_profile_data_and_config
        from bui.tui.app import BubblewrapTUI

        profiles_dir = tmp_path / "profiles"
        stem, _raw, cfg = _resolve_profile_data_and_config("browser", profiles_dir=profiles_dir)

        app = BubblewrapTUI(
            ["/bin/bash"],
            config=cfg,
            edit_only=True,
            profile_name=stem,
            profiles_dir=profiles_dir,
        )
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            # Header reflects edit-only profile mode
            header = str(app.query_one("#header-title", Label).render())
            assert header == "bui policy — browser"
            # Footer has Save + Close, NOT Execute
            assert len(app.query("#execute-btn")) == 0
            assert app.query_one("#footer-save-btn", Button) is not None

            # Enter does NOT execute or exit in edit_only mode
            await pilot.press("enter")
            await pilot.pause()
            assert app._execute_command is False
            assert app.is_running

            # Footer Save opens SaveProfileModal pre-filled with active profile name
            await pilot.click("#footer-save-btn")
            await pilot.pause()
            name_input = app.screen.query_one("#profile-name-input", Input)
            assert name_input.value == "browser"
            name_input.value = "my-browser"
            await pilot.click("#save-btn")
            await pilot.pause()

            assert (profiles_dir / "my-browser.json").exists()
            assert str(app.query_one("#header-title", Label).render()) == "bui policy — my-browser"


class TestManagerFlagsOnBui:
    """Verify --refresh, --version, and first-launch desktop shortcut auto-install."""

    def test_refresh_flag_parsed_and_forwarded_to_manager(self):
        with patch.object(sys, "argv", ["bui", "--refresh", "1.5"]):
            parsed = parse_args()
        assert parsed.refresh_interval == 1.5
        assert parsed.command == []

        with patch.object(sys, "argv", ["bui", "--refresh", "1.5"]), \
             patch("bui.core.install_lifecycle.is_first_run_setup_needed", return_value=False), \
             patch("bui.core.desktop.ensure_manager_desktop_entry") as mock_ensure, \
             patch("bui.cli.parse_args", return_value=parsed), \
             patch("bui.manager.app.CompartmentManagerApp") as mock_app_cls:
            from bui.cli import main
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0
        mock_ensure.assert_not_called()
        mock_app_cls.assert_called_once_with(refresh_interval=1.5)
        mock_app_cls.return_value.run.assert_called_once_with()

    def test_auto_install_desktop_on_first_launch_when_desktop_dir_exists(self, tmp_path):
        from bui.core.desktop import ensure_manager_desktop_entry

        fake_home = tmp_path / "home"
        (fake_home / "Desktop").mkdir(parents=True)
        apps_dir = tmp_path / "apps"
        state_dir = tmp_path / "state"

        # First call installs bui.desktop and writes sentinel
        created = ensure_manager_desktop_entry(
            home_dir=fake_home,
            applications_dir=apps_dir,
            state_dir=state_dir,
        )
        assert created == apps_dir / "bui.desktop"
        assert created.is_file()
        desktop_text = created.read_text(encoding="utf-8")
        exec_line = next(line for line in desktop_text.splitlines() if line.startswith("Exec="))
        assert exec_line == "Exec=bui" or exec_line.endswith("/bui")
        assert (state_dir / ".desktop-installed").is_file()

        # If user deletes bui.desktop, sentinel prevents recreating it
        created.unlink()
        second = ensure_manager_desktop_entry(
            home_dir=fake_home,
            applications_dir=apps_dir,
            state_dir=state_dir,
        )
        assert second is None
        assert not (apps_dir / "bui.desktop").exists()

    def test_auto_install_desktop_skips_when_no_desktop_dir(self, tmp_path):
        from bui.core.desktop import ensure_manager_desktop_entry

        fake_home = tmp_path / "headless_home"
        fake_home.mkdir()
        apps_dir = tmp_path / "apps"
        state_dir = tmp_path / "state"

        result = ensure_manager_desktop_entry(
            home_dir=fake_home,
            applications_dir=apps_dir,
            state_dir=state_dir,
        )
        assert result is None
        assert not (apps_dir / "bui.desktop").exists()
        assert not (state_dir / ".desktop-installed").exists()

    def test_help_and_complete_skip_desktop_autoinstall(self):
        from bui.cli import main

        for argv in (["bui", "--help"], ["bui", "__complete", "bui", ""]):
            with patch.object(sys, "argv", argv), \
                 patch("bui.core.desktop.ensure_manager_desktop_entry") as mock_ensure, \
                 patch("bui.cli.handle_complete_internal"):
                with pytest.raises(SystemExit):
                    main()
            mock_ensure.assert_not_called()

    def test_version_flag_prints_version(self, capsys):
        from bui import __version__
        with patch.object(sys, "argv", ["bui", "--version"]):
            with pytest.raises(SystemExit) as exc:
                parse_args()
            assert exc.value.code == 0
        assert __version__ in capsys.readouterr().out

    def test_top_level_completions_include_manager_flags(self):
        from bui.cli.completion import complete_words
        cands = complete_words(["bui", "--"], 1)
        assert "--refresh" in cands
        assert "--version" in cands
        assert "--install-desktop" not in cands

    def test_ephemeral_tui_launch_forwards_persistent_overlay_dirs(self, tmp_path):
        from unittest.mock import MagicMock

        from bui.cli import ParsedArgs, main
        from bui.core.model import OverlayConfig, SandboxConfig

        write_dir = tmp_path / "ov-writes"
        cfg = SandboxConfig(
            command=["/bin/true"],
            overlays=[
                OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs"),
                OverlayConfig(source="", dest="/data", mode="persistent", write_dir=str(write_dir)),
            ],
        )
        fake_app = MagicMock()
        fake_app._execute_command = True
        fake_app.config = cfg
        parsed = ParsedArgs(
            command=["/bin/true"],
            profile_path=None,
            bind_cwd=False,
            bind_paths=[],
            bind_env=[],
        )

        with patch.object(sys, "argv", ["bui", "--", "/bin/true"]), \
             patch("bui.core.desktop.ensure_manager_desktop_entry"), \
             patch("bui.cli.parse_args", return_value=parsed), \
             patch("bui.tui.app.BubblewrapTUI", return_value=fake_app), \
             patch("bui.cli.validate_network_filter", return_value=True), \
             patch("bui.cli.setup_virtual_files") as mock_vfiles, \
             patch("bui.cli.execute_sandbox", return_value=0) as mock_exec, \
             pytest.raises(SystemExit) as exc:
            mock_vfiles.return_value.get_file_map.return_value = {}
            main()

        assert exc.value.code == 0
        mock_exec.assert_called_once()
        assert mock_exec.call_args.kwargs["overlay_dirs"] == [write_dir]

    def test_cli_flag_registry_and_completion_stay_in_sync(self):
        """Regression (#270): completion flags derive from registry and include --compact-header/--verbose-header."""
        from bui.cli.completion import LAUNCH_FLAGS, SHELL_FLAGS, complete_words
        from bui.cli.registry import BUI_TOP_LEVEL_FLAGS

        for flag in ("--compact-header", "--verbose-header"):
            assert flag in LAUNCH_FLAGS
            assert flag in SHELL_FLAGS
            assert flag in BUI_TOP_LEVEL_FLAGS
            assert flag in complete_words(["bui", "--"], 1)
            assert flag in complete_words(["bui-launch", "--"], 1)
            assert flag in complete_words(["bui", "shell", "--"], 2)

    def test_cli_and_launch_cli_cold_start_import_budget(self):
        """Regression (#270): bui.cli and bui.cli.launch_cli stay lazy with zero heavy imports."""
        import subprocess

        for mod in ("bui.cli", "bui.cli.launch_cli"):
            res = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    f"import sys, {mod}; "
                    "bui_mods = [m for m in sys.modules if m == 'bui' or m.startswith('bui.')]; "
                    "heavy = [m for m in ('asyncio', 'ssl', 'rich', 'textual', 'dpkt') if m in sys.modules]; "
                    "assert len(bui_mods) <= 10, f'too many modules: {bui_mods}'; "
                    "assert not heavy, f'heavy modules loaded: {heavy}'",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            assert res.returncode == 0, f"{mod} cold-start check failed: {res.stderr}"


class TestAlpha4CliValidationDryRunAndYesRouting:
    """Regressions for #284, #285, and #287: pre-validation, --clean --dry-run, and --yes subcommands."""

    def _setup_disposable_home(self, tmp_path: Path, monkeypatch) -> dict[str, Path]:
        import tempfile

        home = tmp_path / "home"
        (home / "Desktop").mkdir(parents=True)
        cfg = home / ".config"
        state = home / ".local" / "state"
        data = home / ".local" / "share"
        cache = home / ".cache"
        runtime = tmp_path / "runtime"
        runtime.mkdir(mode=0o700)
        tmp_root = tmp_path / "tmp"
        tmp_root.mkdir()
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg))
        monkeypatch.setenv("XDG_STATE_HOME", str(state))
        monkeypatch.setenv("XDG_DATA_HOME", str(data))
        monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
        monkeypatch.setenv("TMPDIR", str(tmp_root))
        monkeypatch.setattr(tempfile, "tempdir", None)
        monkeypatch.delenv("BUI_NO_UPDATE_CHECK", raising=False)
        return {
            "home": home,
            "cfg": cfg,
            "state": state,
            "data": data,
            "cache": cache,
            "runtime": runtime,
            "tmp": tmp_root,
        }

    def test_clean_dry_run_previews_without_deletion_setup_pruning_or_update_writes(
        self, tmp_path, monkeypatch, capsys
    ):
        """Regression (#284): --clean --dry-run is strictly read-only, ignores --yes override, and matches real cleanup."""
        import os

        import bui.cli as cli
        from bui.core.fileutils import ensure_private_dir
        from bui.core.runtime.registry import RunningInstance, register_running_instance

        env_paths = self._setup_disposable_home(tmp_path, monkeypatch)
        tmp_root = env_paths["tmp"]
        ensure_private_dir(env_paths["runtime"] / "bui")
        running_dir = ensure_private_dir(env_paths["runtime"] / "bui" / "running")

        stale_net = tmp_root / "bui-net-stale1"
        from bui.core.runtime.registry import read_pid_starttime

        stale_net.mkdir(mode=0o700)
        os.chmod(stale_net, 0o700)
        (stale_net / "dns_config.json").write_text("{}", encoding="utf-8")
        os.utime(stale_net, (1_000_000, 1_000_000))

        active_net = tmp_root / "bui-net-active1"
        active_net.mkdir(mode=0o700)
        os.chmod(active_net, 0o700)
        (active_net / "dns_config.json").write_text("{}", encoding="utf-8")
        os.utime(active_net, (1_000_000, 1_000_000))

        audit_dir = tmp_root / "bui-audit-retained1"
        audit_dir.mkdir(mode=0o700)
        os.chmod(audit_dir, 0o700)
        (audit_dir / "audit.pcap").write_bytes(b"pcap")
        os.utime(audit_dir, (1_000_000, 1_000_000))

        register_running_instance(
            RunningInstance(
                instance_id="live1",
                compartment="work",
                command=["bash"],
                root_pid=os.getpid(),
                root_pid_starttime=read_pid_starttime(os.getpid()),
                net_control_socket=str(active_net / "net_control.sock"),
            ),
            running_dir=running_dir,
        )
        stale_rec = register_running_instance(
            RunningInstance(
                instance_id="dead1",
                compartment="old",
                command=["bash"],
                root_pid=99999999,
            ),
            running_dir=running_dir,
        )

        update_calls = 0

        def _stub_fetch():
            nonlocal update_calls
            update_calls += 1
            return "v99.0.0"

        for argv in (
            ["bui", "--clean", "--dry-run"],
            ["bui", "--dry-run", "--clean"],
            ["bui", "--clean", "--dry-run", "--yes"],
            ["bui", "--yes", "--clean", "--dry-run"],
        ):
            with (
                patch.object(sys, "argv", argv),
                patch("bui.core.runtime.cleanup.safe_rmtree", side_effect=AssertionError("must not delete")),
                patch("bui.core.update_check._fetch_latest_release_tag", side_effect=_stub_fetch),
                pytest.raises(SystemExit) as exc,
            ):
                cli.main()
            assert exc.value.code == 0
            out = capsys.readouterr().out
            assert f"Would remove: {stale_net}" in out
            assert f"Retained (in use): {active_net}" in out
            assert f"Retained (audit capture): {audit_dir}" in out
            assert "no files were removed" in out.lower()

        assert stale_net.is_dir()
        assert active_net.is_dir()
        assert audit_dir.is_dir()
        assert stale_rec.is_file()  # Registry was NOT pruned during preview
        assert update_calls == 0
        assert not (env_paths["cache"] / "bui").exists()
        assert not (env_paths["cfg"] / "bui").exists()
        assert not (env_paths["state"] / "bui").exists()
        assert not (env_paths["data"] / "applications" / "bui.desktop").exists()

        # Subsequent ordinary cleanup selects and removes the exact same stale candidate
        with (
            patch.object(sys, "argv", ["bui", "--clean"]),
            patch("bui.core.update_check._fetch_latest_release_tag", side_effect=_stub_fetch),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()
        assert exc.value.code == 0
        real_out = capsys.readouterr().out
        assert f"Removed: {stale_net}" in real_out
        assert f"Skipped (in use): {active_net}" in real_out
        assert f"Skipped (retained audit capture): {audit_dir}" in real_out
        assert not stale_net.exists()
        assert active_net.is_dir()
        assert audit_dir.is_dir()

        # Help text documents `--clean [--dry-run]`
        assert "--clean [--dry-run]" in create_parser().format_help()

    @pytest.mark.parametrize(
        "argv",
        [
            ["bui", "--clean", "--uninstall"],
            ["bui", "--uninstall", "--clean"],
            ["bui", "--uninstall", "--dry-run", "--clean"],
            ["bui", "--clean", "--dry-run", "--uninstall"],
            ["bui", "--yes", "--uninstall", "--dry-run", "--clean"],
        ],
    )
    def test_conflicting_clean_and_uninstall_rejected_before_either_runs(
        self, tmp_path, monkeypatch, capsys, argv
    ):
        """Regression (#284): conflicting --clean and --uninstall fail with usage error before either runs."""
        import bui.cli as cli

        env_paths = self._setup_disposable_home(tmp_path, monkeypatch)
        stale_net = env_paths["tmp"] / "bui-net-conflict1"
        stale_net.mkdir(mode=0o700)

        with (
            patch.object(sys, "argv", argv),
            patch("bui.cli.clean_temp_files", side_effect=AssertionError("clean must not run")),
            patch("bui.cli.run_uninstall", side_effect=AssertionError("uninstall must not run")),
            patch("bui.core.update_check._fetch_latest_release_tag", side_effect=AssertionError("no update check")),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()

        assert exc.value.code == 2
        assert "Conflicting actions" in capsys.readouterr().err
        assert stale_net.is_dir()
        assert not (env_paths["cfg"] / "bui").exists()
        assert not (env_paths["cache"] / "bui").exists()

    @pytest.mark.parametrize(
        "argv",
        [
            ["bui", "--dry-run"],
            ["bui", "--yes", "--dry-run"],
            ["bui", "--dry-run", "--yes"],
            ["bui", "--dry-run", "--policy", "untrusted", "--", "/bin/true"],
            ["bui", "--policy", "untrusted", "--dry-run", "--", "/bin/true"],
            ["bui", "--yes", "--dry-run", "--policy", "untrusted", "--", "/bin/true"],
            ["bui", "--dry-run", "--compartment", "sample", "--", "/bin/true"],
            ["bui", "--compartment", "sample", "--dry-run", "--", "/bin/true"],
            ["bui", "--dry-run", "--refresh", "1"],
            ["bui", "--refresh", "1", "--dry-run"],
            ["bui", "--yes", "--dry-run", "--refresh", "1"],
            ["bui", "--dry-run", "ps"],
            ["bui", "--yes", "--dry-run", "ps"],
            ["bui", "ps", "--dry-run"],
            ["bui", "--yes", "ps", "--dry-run"],
            ["bui", "-y", "ps", "--dry-run"],
            ["bui", "--yes", "ps", "--dry-run=1"],
            ["bui", "-y", "shell", "demo", "--dry-run"],
            ["bui", "--yes", "shell", "--dry-run", "--", "/bin/true"],
            ["bui", "--yes", "compartment", "list", "--dry-run"],
            ["bui", "--yes", "--dry-run", "compartment", "list"],
        ],
    )
    def test_unsupported_dry_run_rejected_with_zero_side_effects(
        self, tmp_path, monkeypatch, capsys, argv
    ):
        """Regression (#285): unsupported --dry-run fails before setup, desktop install, update check, UI, or runners."""
        import bui.cli as cli

        env_paths = self._setup_disposable_home(tmp_path, monkeypatch)

        with (
            patch.object(sys, "argv", argv),
            patch("bui.cli.run_profile_command", side_effect=AssertionError("must not run profile")),
            patch("bui.cli.run_compartment_command", side_effect=AssertionError("must not run compartment")),
            patch("bui.cli.handle_ps_command", side_effect=AssertionError("must not run ps")),
            patch("bui.cli.handle_shell_command", side_effect=AssertionError("must not run shell")),
            patch("bui.cli.handle_compartment_command", side_effect=AssertionError("must not run compartment")),
            patch("bui.manager.app.CompartmentManagerApp", side_effect=AssertionError("must not open manager")),
            patch("bui.tui.app.BubblewrapTUI", side_effect=AssertionError("must not open TUI")),
            patch("bui.core.update_check._fetch_latest_release_tag", side_effect=AssertionError("must not fetch updates")),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()

        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "--dry-run" in err
        assert not (env_paths["cfg"] / "bui").exists()
        assert not (env_paths["state"] / "bui").exists()
        assert not (env_paths["cache"] / "bui").exists()
        assert not (env_paths["data"] / "applications" / "bui.desktop").exists()

    def test_child_dry_run_after_separator_is_preserved_and_completion_aligned(self, tmp_path, monkeypatch):
        """Regression (#285): child `--dry-run` after `--` passes through; completion aligns with supported combos."""
        import bui.cli as cli
        from bui.cli.completion import complete_words

        self._setup_disposable_home(tmp_path, monkeypatch)
        monkeypatch.setenv("BUI_NO_UPDATE_CHECK", "1")

        captured: list[tuple[str, list[str]]] = []

        def _fake_profile_cmd(**kwargs):
            captured.append((kwargs["profile_path"], list(kwargs["command"])))

        with (
            patch.object(sys, "argv", ["bui", "--policy", "untrusted", "--", "program", "--dry-run"]),
            patch.object(cli, "maybe_run_first_run_setup", return_value=True),
            patch("bui.core.desktop.ensure_manager_desktop_entry"),
            patch.object(cli, "run_profile_command", side_effect=_fake_profile_cmd),
        ):
            cli.main()

        assert captured == [("untrusted", ["program", "--dry-run"])]

        # Child --dry-run after `--` on `bui shell` is also preserved
        shell_calls: list[tuple[list[str], list[str]]] = []

        with (
            patch.object(sys, "argv", ["bui", "--yes", "shell", "demo", "--", "program", "--dry-run"]),
            patch.object(cli, "maybe_run_first_run_setup", return_value=True),
            patch("bui.core.desktop.ensure_manager_desktop_entry"),
            patch.object(
                cli,
                "handle_shell_command",
                side_effect=lambda sargs, cargs: shell_calls.append((list(sargs), list(cargs))),
            ),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()
        assert exc.value.code == 0
        assert shell_calls == [(["demo"], ["program", "--dry-run"])]

        # Completion aligns with supported combinations
        assert "--dry-run" not in complete_words(["bui", "--"], 1)
        assert "--keep-data" not in complete_words(["bui", "--"], 1)
        assert "--dry-run" not in complete_words(["bui", "--policy", "browser", "--"], 3)
        assert "--dry-run" in complete_words(["bui", "--clean", "--"], 2)
        assert "--uninstall" not in complete_words(["bui", "--clean", "--"], 2)
        assert "--keep-data" not in complete_words(["bui", "--clean", "--"], 2)
        assert "--dry-run" in complete_words(["bui", "--uninstall", "--"], 2)
        assert "--keep-data" in complete_words(["bui", "--uninstall", "--"], 2)
        assert "--clean" not in complete_words(["bui", "--uninstall", "--"], 2)

    def test_global_yes_routes_subcommands_without_opening_editor_and_keeps_separator(
        self, tmp_path, monkeypatch
    ):
        """Regression (#287): leading --yes/-y preserves subcommand dispatch, exit codes, and `--` separator."""
        import bui.cli as cli
        from bui.cli.completion import complete_words

        self._setup_disposable_home(tmp_path, monkeypatch)
        monkeypatch.setenv("BUI_NO_UPDATE_CHECK", "1")

        cases = [
            (["bui", "--yes", "ps"], "handle_ps_command", ([],)),
            (["bui", "-y", "policy", "list"], "handle_profile_command", (["list"],)),
            (["bui", "--yes", "compartment", "list"], "handle_compartment_command", (["list"],)),
            (
                ["bui", "--yes", "shell", "demo", "--", "program", "--yes"],
                "handle_shell_command",
                (["demo"], ["program", "--yes"]),
            ),
        ]

        for argv, handler_attr, expected_args in cases:
            setup_yes: list[bool] = []
            handler_calls: list[tuple] = []

            def _fake_setup(*, assume_yes: bool = False):
                setup_yes.append(assume_yes)
                return True

            def _fake_handler(*hargs):
                handler_calls.append(hargs)

            with (
                patch.object(sys, "argv", argv),
                patch.object(cli, "maybe_run_first_run_setup", side_effect=_fake_setup),
                patch("bui.core.desktop.ensure_manager_desktop_entry"),
                patch.object(cli, handler_attr, side_effect=_fake_handler),
                patch("bui.tui.app.BubblewrapTUI", side_effect=AssertionError("editor must not open")),
                pytest.raises(SystemExit) as exc,
            ):
                cli.main()

            assert exc.value.code == 0
            assert setup_yes == [True], f"{argv} should pass assume_yes=True"
            assert handler_calls == [expected_args], f"{argv} dispatched {handler_calls}"
            assert cli._is_tui_invocation(argv[1:]) is False

        # Subcommand non-zero exit code is preserved
        with (
            patch.object(sys, "argv", ["bui", "--yes", "ps"]),
            patch.object(cli, "maybe_run_first_run_setup", return_value=True),
            patch("bui.core.desktop.ensure_manager_desktop_entry"),
            patch.object(cli, "handle_ps_command", side_effect=SystemExit(7)),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()
        assert exc.value.code == 7

        # Child --yes after `--` NEVER authorizes setup
        child_yes: list[bool] = []
        with (
            patch.object(sys, "argv", ["bui", "--", "example", "--yes"]),
            patch.object(
                cli,
                "maybe_run_first_run_setup",
                side_effect=lambda *, assume_yes=False: child_yes.append(assume_yes) or False,
            ),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()
        assert exc.value.code == 0
        assert child_yes == [False]

        # Setup exemptions preserved for help and completion even with leading --yes
        for exempt_argv in (
            ["bui", "--yes", "--help"],
            ["bui", "--yes", "completion", "bash"],
            ["bui", "--yes", "__complete", "1", "bui", ""],
        ):
            with (
                patch.object(sys, "argv", exempt_argv),
                patch.object(
                    cli,
                    "maybe_run_first_run_setup",
                    side_effect=AssertionError(f"setup must be skipped for {exempt_argv}"),
                ),
                patch("bui.core.desktop.ensure_manager_desktop_entry", side_effect=AssertionError("no desktop")),
                patch("bui.core.update_check._fetch_latest_release_tag", side_effect=AssertionError("no update")),
                pytest.raises(SystemExit) as exc,
            ):
                cli.main()
            assert exc.value.code == 0

        # TUI classification and completion stay aligned after leading --yes/-y
        assert cli._is_tui_invocation(["-y", "policy", "browser"]) is True
        assert cli._is_tui_invocation(["--yes"]) is True
        assert "policy" in complete_words(["bui", "--yes", "po"], 2)
        assert "add" in complete_words(["bui", "--yes", "desktop", ""], 3)
        assert "bash" in complete_words(["bui", "-y", "completion", ""], 3)

    def test_installed_complete_cli_respects_separator_and_keeps_dry_run_words(
        self, tmp_path, monkeypatch
    ):
        """Regression (#270, #285): `bui __complete` receives the full word vector including `--`."""
        import os
        import subprocess

        env_paths = self._setup_disposable_home(tmp_path, monkeypatch)
        bui_bin = Path(sys.executable).parent / "bui"
        cmd_prefix = [str(bui_bin)] if bui_bin.is_file() else [sys.executable, "-m", "bui.cli"]
        env = os.environ.copy()

        # 1. Child arguments after `--` must yield zero bui completion candidates
        for complete_args in (
            ["__complete", "3", "bui", "--", "program", "--bind"],
            ["__complete", "2", "bui", "--", ""],
            ["__complete", "4", "bui", "--policy", "browser", "--", "--bind"],
            ["__complete", "4", "bui-launch", "dev", "--", "program", "--bind"],
            ["--yes", "__complete", "3", "bui", "--", "program", "--bind"],
        ):
            res = subprocess.run(
                [*cmd_prefix, *complete_args],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert res.returncode == 0, f"{complete_args} failed: {res.stderr}"
            assert res.stdout.strip() == "", f"{complete_args} leaked candidates: {res.stdout!r}"

        # 2. Completing `--` at word 1 offers flags, and `--dry-run` in completion words is preserved
        res_flags = subprocess.run(
            [*cmd_prefix, "__complete", "1", "bui", "--"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_flags.returncode == 0, res_flags.stderr
        flag_lines = res_flags.stdout.splitlines()
        assert "--policy" in flag_lines
        assert "shell" not in flag_lines

        res_clean = subprocess.run(
            [*cmd_prefix, "__complete", "2", "bui", "--clean", "--dry-run"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_clean.returncode == 0, res_clean.stderr
        assert "--dry-run" in res_clean.stdout.splitlines()

        res_after_opt = subprocess.run(
            [*cmd_prefix, "__complete", "3", "bui", "--policy", "browser", "--bind"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_after_opt.returncode == 0, res_after_opt.stderr
        assert set(res_after_opt.stdout.splitlines()) == {
            "--bind",
            "--bind-rw",
            "--bind-cwd",
            "--bind-env",
        }

        # Completion never writes setup/desktop/cache files
        assert not (env_paths["cfg"] / "bui").exists()
        assert not (env_paths["state"] / "bui").exists()
        assert not (env_paths["cache"] / "bui").exists()
        assert not (env_paths["data"] / "applications" / "bui.desktop").exists()


class TestLaunchOptionsPreservedThroughEditorAndValidation:
    """Regressions (#293): accepted launch options survive the interactive editor and invalid combos fail pre-setup."""

    def _setup_disposable_home(self, tmp_path: Path, monkeypatch) -> dict[str, Path]:
        import tempfile

        home = tmp_path / "home"
        (home / "Desktop").mkdir(parents=True)
        cfg = home / ".config"
        state = home / ".local" / "state"
        data = home / ".local" / "share"
        cache = home / ".cache"
        runtime = tmp_path / "runtime"
        runtime.mkdir(mode=0o700)
        tmp_root = tmp_path / "tmp"
        tmp_root.mkdir()
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg))
        monkeypatch.setenv("XDG_STATE_HOME", str(state))
        monkeypatch.setenv("XDG_DATA_HOME", str(data))
        monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
        monkeypatch.setenv("TMPDIR", str(tmp_root))
        monkeypatch.setattr(tempfile, "tempdir", None)
        monkeypatch.setenv("BUI_NO_UPDATE_CHECK", "1")
        return {
            "home": home,
            "cfg": cfg,
            "state": state,
            "data": data,
            "cache": cache,
            "runtime": runtime,
            "tmp": tmp_root,
        }

    def test_named_policy_and_editor_preserve_bind_env_and_no_pty_and_retain_user_edits(
        self, tmp_path, monkeypatch
    ):
        """Regression (#293): `--policy untrusted` and editor routes preserve --bind, --bind-env, --no-pty;
        editor shows pre-populated overrides and keeps intentional user edits."""
        import asyncio
        from unittest.mock import MagicMock

        from textual.widgets import Button, Checkbox

        import bui.cli as cli
        from bui.tui.app import BubblewrapTUI
        from bui.tui.ui.widgets import BoundDirItem, EnvVarItem

        env_paths = self._setup_disposable_home(tmp_path, monkeypatch)
        profiles_dir = env_paths["cfg"] / "bui" / "profiles"
        monkeypatch.setattr("bui.core.launch.BUI_PROFILES_DIR", profiles_dir)
        temp_dir = tmp_path / "disposable-bind"
        temp_dir.mkdir()
        extra_dir = tmp_path / "editor-added"
        extra_dir.mkdir()

        def _make_vfiles():
            vf = MagicMock()
            vf.get_file_map.return_value = {}
            return vf

        # 1. Named policy route: `bui --policy untrusted --bind <dir> --bind-env FOO=bar --no-pty -- true`
        policy_exec_calls: list[tuple] = []

        def _record_policy_exec(*args, **kwargs):
            policy_exec_calls.append((args, kwargs))
            return 0

        with (
            patch.object(
                sys,
                "argv",
                [
                    "bui",
                    "--policy",
                    "untrusted",
                    "--bind",
                    str(temp_dir),
                    "--bind-env",
                    "FOO=bar",
                    "--no-pty",
                    "--",
                    "true",
                ],
            ),
            patch.object(cli, "maybe_run_first_run_setup", return_value=True),
            patch("bui.core.desktop.ensure_manager_desktop_entry"),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.setup_virtual_files", side_effect=lambda _c: _make_vfiles()),
            patch.object(cli, "execute_sandbox", side_effect=_record_policy_exec),
            pytest.raises(SystemExit) as exc_policy,
        ):
            cli.main()

        assert exc_policy.value.code == 0
        assert len(policy_exec_calls) == 1
        pol_cfg = policy_exec_calls[0][0][0]
        pol_kwargs = policy_exec_calls[0][1]
        assert any(bd.path.resolve() == temp_dir.resolve() and bd.readonly for bd in pol_cfg.bound_dirs)
        assert pol_cfg.environment.custom_env_vars.get("FOO") == "bar"
        assert pol_kwargs.get("use_pty") is False

        # 2. Editor route accepted unchanged: `bui --bind <dir> --bind-env FOO=bar --no-pty -- true`
        editor_seen: dict[str, object] = {}
        editor_exec_calls: list[tuple] = []

        def _run_editor_unchanged(app_self: BubblewrapTUI):
            async def _drive():
                async with app_self.run_test(size=(120, 40)) as pilot:
                    await pilot.pause()
                    bound_items = list(app_self.query(BoundDirItem))
                    matching_dirs = [
                        item for item in bound_items if item.bound_dir.path.resolve() == temp_dir.resolve()
                    ]
                    editor_seen["dir_count"] = len(matching_dirs)
                    editor_seen["dir_ro"] = matching_dirs[0].bound_dir.readonly if matching_dirs else None

                    env_grid = app_self.query_one("#env-grid-scroll")
                    editor_seen["env_grid_hidden"] = env_grid.has_class("hidden")
                    env_items = {item.var_name: item for item in app_self.query(EnvVarItem)}
                    editor_seen["foo_present"] = "FOO" in env_items
                    editor_seen["foo_value"] = env_items["FOO"].var_value if "FOO" in env_items else None
                    editor_seen["foo_checked"] = (
                        env_items["FOO"].query_one(".env-keep-toggle", Checkbox).value
                        if "FOO" in env_items
                        else None
                    )
                    app_self.action_execute()
                    await pilot.pause()

            asyncio.run(_drive())

        with (
            patch.object(
                sys,
                "argv",
                [
                    "bui",
                    "--bind",
                    str(temp_dir),
                    "--bind-env",
                    "FOO=bar",
                    "--no-pty",
                    "--",
                    "true",
                ],
            ),
            patch.object(cli, "maybe_run_first_run_setup", return_value=True),
            patch("bui.core.desktop.ensure_manager_desktop_entry"),
            patch.object(BubblewrapTUI, "run", _run_editor_unchanged),
            patch.object(cli, "validate_network_filter", return_value=True),
            patch.object(cli, "setup_virtual_files", side_effect=lambda _c: _make_vfiles()),
            patch.object(
                cli,
                "execute_sandbox",
                side_effect=lambda *a, **kw: editor_exec_calls.append((a, kw)) or 0,
            ),
            pytest.raises(SystemExit) as exc_editor,
        ):
            cli.main()

        assert exc_editor.value.code == 0
        assert editor_seen == {
            "dir_count": 1,
            "dir_ro": True,
            "env_grid_hidden": False,
            "foo_present": True,
            "foo_value": "bar",
            "foo_checked": True,
        }
        assert len(editor_exec_calls) == 1
        ed_cfg = editor_exec_calls[0][0][0]
        ed_kwargs = editor_exec_calls[0][1]
        assert any(bd.path.resolve() == temp_dir.resolve() and bd.readonly for bd in ed_cfg.bound_dirs)
        assert ed_cfg.environment.custom_env_vars.get("FOO") == "bar"
        assert ed_kwargs.get("use_pty") is False
        built_cmd = ed_cfg.build_command(None)
        assert "--ro-bind" in built_cmd and str(temp_dir.resolve()) in built_cmd
        assert "--setenv" in built_cmd and "FOO" in built_cmd and "bar" in built_cmd

        # 3. Editor route WITH intentional user edits: toggle temp_dir to RW, uncheck FOO, add BAR=baz
        edited_exec_calls: list[tuple] = []

        def _run_editor_with_edits(app_self: BubblewrapTUI):
            async def _drive():
                async with app_self.run_test(size=(120, 40)) as pilot:
                    await pilot.pause()
                    target_item = next(
                        item
                        for item in app_self.query(BoundDirItem)
                        if item.bound_dir.path.resolve() == temp_dir.resolve()
                    )
                    mode_btn = target_item.query_one(".mode-btn", Button)
                    mode_btn.press()
                    await pilot.pause()

                    # Add extra_dir via DirectoriesTab input
                    app_self.query_one("#path-input").value = str(extra_dir)
                    app_self.editor.directories_tab.add_path_from_input()
                    await pilot.pause()

                    # Uncheck FOO and add BAR=baz via EnvironmentTab
                    app_self.editor.environment_tab._toggle_env_var("FOO", False)
                    app_self.editor.environment_tab._handle_add_env_result([("BAR", "baz")])
                    await pilot.pause()

                    app_self.action_execute()
                    await pilot.pause()

            asyncio.run(_drive())

        with (
            patch.object(
                sys,
                "argv",
                [
                    "bui",
                    "--bind",
                    str(temp_dir),
                    "--bind-env",
                    "FOO=bar",
                    "--no-pty",
                    "--quiet",
                    "--compact-header",
                    "--",
                    "true",
                ],
            ),
            patch.object(cli, "maybe_run_first_run_setup", return_value=True),
            patch("bui.core.desktop.ensure_manager_desktop_entry"),
            patch.object(BubblewrapTUI, "run", _run_editor_with_edits),
            patch.object(cli, "validate_network_filter", return_value=True),
            patch.object(cli, "setup_virtual_files", side_effect=lambda _c: _make_vfiles()),
            patch.object(
                cli,
                "execute_sandbox",
                side_effect=lambda *a, **kw: edited_exec_calls.append((a, kw)) or 0,
            ),
            pytest.raises(SystemExit) as exc_edited,
        ):
            cli.main()

        assert exc_edited.value.code == 0
        assert len(edited_exec_calls) == 1
        final_cfg = edited_exec_calls[0][0][0]
        final_kwargs = edited_exec_calls[0][1]
        # Intentional edits survive execution (CLI overrides did NOT re-apply and clobber)
        temp_binds = [bd for bd in final_cfg.bound_dirs if bd.path.resolve() == temp_dir.resolve()]
        assert len(temp_binds) == 1 and temp_binds[0].readonly is False
        assert any(bd.path.resolve() == extra_dir.resolve() and bd.readonly for bd in final_cfg.bound_dirs)
        assert "FOO" not in final_cfg.environment.custom_env_vars
        assert final_cfg.environment.custom_env_vars.get("BAR") == "baz"
        # Process options still carried cleanly through core.launch
        assert final_kwargs.get("use_pty") is False
        assert final_kwargs.get("quiet") is True
        assert final_kwargs.get("compact_header") is True

    def test_bui_cwd_modes_across_compartment_policy_and_editor(self, tmp_path, monkeypatch):
        """Regression (#293): cover automatic, --bind-cwd, and --no-bind-cwd on `bui` routes."""
        from unittest.mock import MagicMock

        import bui.cli as cli
        from bui.tui.app import BubblewrapTUI

        env_paths = self._setup_disposable_home(tmp_path, monkeypatch)
        profiles_dir = env_paths["cfg"] / "bui" / "profiles"
        monkeypatch.setattr("bui.core.launch.BUI_PROFILES_DIR", profiles_dir)
        proj = tmp_path / "proj-cwd"
        proj.mkdir()
        monkeypatch.chdir(proj)

        # 1. Compartment route: None (auto), True (--bind-cwd), False (--no-bind-cwd)
        for extra_flags, expected_bind_cwd in (
            ([], None),
            (["--bind-cwd"], True),
            (["--no-bind-cwd"], False),
        ):
            seen_comp: list[dict] = []
            with (
                patch.object(sys, "argv", ["bui", "--compartment", "dev", *extra_flags, "--", "/bin/true"]),
                patch.object(cli, "maybe_run_first_run_setup", return_value=True),
                patch("bui.core.desktop.ensure_manager_desktop_entry"),
                patch.object(
                    cli,
                    "run_compartment_command",
                    side_effect=lambda **kw: seen_comp.append(kw) or 0,
                ),
                pytest.raises(SystemExit) as exc,
            ):
                cli.main()
            assert exc.value.code == 0
            assert seen_comp[0]["bind_cwd"] is expected_bind_cwd

        # 2. Policy route: default (unbound), --bind-cwd (bound RW), --no-bind-cwd (unbound + process.bind_cwd=False)
        for extra_flags, expect_bound, expect_flag in (
            ([], False, None),
            (["--bind-cwd"], True, True),
            (["--no-bind-cwd"], False, False),
        ):
            vf = MagicMock()
            vf.get_file_map.return_value = {}
            captured: list = []
            with (
                patch.object(sys, "argv", ["bui", "--policy", "ai-cli", *extra_flags, "--", "/bin/true"]),
                patch.object(cli, "maybe_run_first_run_setup", return_value=True),
                patch("bui.core.desktop.ensure_manager_desktop_entry"),
                patch("bui.core.launch.validate_network_filter", return_value=True),
                patch("bui.core.launch.setup_virtual_files", return_value=vf),
                patch.object(cli, "execute_sandbox", side_effect=lambda *a, **kw: captured.append(a[0]) or 0),
                pytest.raises(SystemExit) as exc,
            ):
                cli.main()
            assert exc.value.code == 0
            cfg = captured[0]
            has_proj_rw = any(bd.path.resolve() == proj.resolve() and not bd.readonly for bd in cfg.bound_dirs)
            assert has_proj_rw is expect_bound
            if expect_flag is not None:
                assert cfg.process.bind_cwd is expect_flag

        # 3. Editor route: default (unbound), --bind-cwd (pre-populated RW), --no-bind-cwd (unbound + bind_cwd=False)
        for extra_flags, expect_bound, expect_flag in (
            ([], False, None),
            (["--bind-cwd"], True, True),
            (["--no-bind-cwd"], False, False),
        ):
            vf = MagicMock()
            vf.get_file_map.return_value = {}
            captured_ed: list = []

            def _accept_immediately(app_self: BubblewrapTUI):
                app_self._execute_command = True

            with (
                patch.object(sys, "argv", ["bui", *extra_flags, "--", "/bin/true"]),
                patch.object(cli, "maybe_run_first_run_setup", return_value=True),
                patch("bui.core.desktop.ensure_manager_desktop_entry"),
                patch.object(BubblewrapTUI, "run", _accept_immediately),
                patch.object(cli, "validate_network_filter", return_value=True),
                patch.object(cli, "setup_virtual_files", return_value=vf),
                patch.object(cli, "execute_sandbox", side_effect=lambda *a, **kw: captured_ed.append(a[0]) or 0),
                pytest.raises(SystemExit) as exc,
            ):
                cli.main()
            assert exc.value.code == 0
            cfg = captured_ed[0]
            has_proj_rw = any(bd.path.resolve() == proj.resolve() and not bd.readonly for bd in cfg.bound_dirs)
            assert has_proj_rw is expect_bound
            if expect_flag is not None:
                assert cfg.process.bind_cwd is expect_flag

    @pytest.mark.parametrize(
        "argv",
        [
            ["bui", "--no-secrets", "--", "/bin/true"],
            ["bui", "--secret", "API_KEY", "--", "/bin/true"],
            ["bui", "--policy", "untrusted", "--no-secrets", "--", "/bin/true"],
            ["bui", "--policy", "untrusted", "--secret", "API_KEY", "--", "/bin/true"],
            ["bui", "--compartment", "dev", "--no-secrets", "--secret", "API_KEY", "--", "/bin/true"],
            ["bui", "--bind-cwd", "--no-bind-cwd", "--", "/bin/true"],
            ["bui", "--policy", "untrusted", "--bind-cwd", "--no-bind-cwd", "--", "/bin/true"],
            ["bui", "--compartment", "dev", "--bind-cwd", "--no-bind-cwd", "--", "/bin/true"],
            ["bui", "--compact-header", "--verbose-header", "--", "/bin/true"],
            ["bui", "--bind-env", "NOT_A_PAIR", "--", "/bin/true"],
            ["bui", "shell", "dev", "--no-secrets", "--secret", "API_KEY"],
            ["bui", "--yes", "shell", "dev", "--no-secrets", "--secret", "API_KEY"],
            ["bui", "shell", "dev", "--bind-cwd", "--no-bind-cwd"],
            ["bui", "shell", "dev", "--compact-header", "--verbose-header"],
            ["bui", "shell", "dev", "--detach"],
            ["bui", "shell", "dev", "--bind-env", "NOT_A_PAIR"],
        ],
    )
    def test_unsupported_launch_combinations_rejected_before_side_effects(
        self, tmp_path, monkeypatch, capsys, argv
    ):
        """Regression (#293): unsupported launch flag combos exit 2 before setup, desktop, update, UI, or runner."""
        import bui.cli as cli

        env_paths = self._setup_disposable_home(tmp_path, monkeypatch)
        monkeypatch.delenv("BUI_NO_UPDATE_CHECK", raising=False)

        with (
            patch.object(sys, "argv", argv),
            patch("bui.cli.run_profile_command", side_effect=AssertionError("must not run profile")),
            patch("bui.cli.run_compartment_command", side_effect=AssertionError("must not run compartment")),
            patch("bui.cli.handle_shell_command", side_effect=AssertionError("must not run shell")),
            patch("bui.tui.app.BubblewrapTUI", side_effect=AssertionError("must not open editor")),
            patch("bui.core.update_check._fetch_latest_release_tag", side_effect=AssertionError("no update check")),
            pytest.raises(SystemExit) as exc,
        ):
            cli.main()

        assert exc.value.code == 2
        assert capsys.readouterr().err.strip()
        assert not (env_paths["cfg"] / "bui").exists()
        assert not (env_paths["state"] / "bui").exists()
        assert not (env_paths["cache"] / "bui").exists()
        assert not (env_paths["data"] / "applications" / "bui.desktop").exists()


class TestFirstRunJsonOutputCleanliness:
    """Regressions (#300): first-run setup notices route to stderr for --json commands without breaking interactive setup."""

    def _fresh_env(self, tmp_path: Path) -> tuple[dict[str, str], dict[str, Path]]:
        import os

        home = tmp_path / "home"
        (home / "Desktop").mkdir(parents=True)
        cfg = home / ".config"
        state = home / ".local" / "state"
        data = home / ".local" / "share"
        cache = home / ".cache"
        runtime = tmp_path / "runtime"
        runtime.mkdir(mode=0o700)
        tmp_root = tmp_path / "tmp"
        tmp_root.mkdir()
        env = os.environ.copy()
        env.update(
            {
                "HOME": str(home),
                "XDG_CONFIG_HOME": str(cfg),
                "XDG_STATE_HOME": str(state),
                "XDG_DATA_HOME": str(data),
                "XDG_CACHE_HOME": str(cache),
                "XDG_RUNTIME_DIR": str(runtime),
                "TMPDIR": str(tmp_root),
                "BUI_NO_UPDATE_CHECK": "1",
            }
        )
        return env, {
            "home": home,
            "cfg": cfg,
            "state": state,
            "data": data,
            "cache": cache,
            "runtime": runtime,
        }

    def test_fresh_and_initialized_json_commands_emit_parseable_stdout_and_stderr_setup(
        self, tmp_path
    ):
        """Regression (#300): `bui --yes compartment list --json` and `bui --yes ps --json` keep stdout pure JSON."""
        import json
        import subprocess

        bui_bin = Path(sys.executable).parent / "bui"
        cmd_prefix = [str(bui_bin)] if bui_bin.is_file() else [sys.executable, "-m", "bui.cli"]

        # 1. Fresh home: `bui --yes compartment list --json` triggers setup on stderr; stdout parses directly as []
        env1, paths1 = self._fresh_env(tmp_path / "case1")
        res_fresh = subprocess.run(
            [*cmd_prefix, "--yes", "compartment", "list", "--json"],
            env=env1,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_fresh.returncode == 0, res_fresh.stderr
        assert json.loads(res_fresh.stdout) == []
        assert "bui first-run setup" in res_fresh.stderr
        assert (paths1["state"] / "bui" / ".setup-done").is_file()

        # Re-running after initialization also yields pure JSON [] with no repeated setup prose
        res_init = subprocess.run(
            [*cmd_prefix, "--yes", "compartment", "list", "--json"],
            env=env1,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_init.returncode == 0, res_init.stderr
        assert json.loads(res_init.stdout) == []
        assert res_init.stderr == ""

        # 2. Second JSON command on another fresh home: `bui --yes ps --json`
        env2, paths2 = self._fresh_env(tmp_path / "case2")
        res_ps = subprocess.run(
            [*cmd_prefix, "--yes", "ps", "--json"],
            env=env2,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_ps.returncode == 0, res_ps.stderr
        assert json.loads(res_ps.stdout) == []
        assert "bui first-run setup" in res_ps.stderr
        assert (paths2["state"] / "bui" / ".setup-done").is_file()

    def test_first_run_setup_interactive_decline_and_accept_preserve_stream_behavior(
        self, tmp_path, capsys, monkeypatch
    ):
        """Regression (#300): declining setup writes nothing; machine_readable routes prompt/notices to stderr,
        ordinary interactive setup continues using stdout."""
        import io

        from bui.core.install_lifecycle import HostPaths, maybe_run_first_run_setup

        # 1. Machine-readable interactive decline writes summary + prompt + cancellation to stderr, zero stdout, zero files
        home_mr = tmp_path / "mr-decline"
        home_mr.mkdir()
        paths_mr = HostPaths.resolve(home_dir=home_mr)
        monkeypatch.setattr(sys, "stdin", io.StringIO("n\n"))
        ok_decline = maybe_run_first_run_setup(
            paths=paths_mr,
            assume_yes=False,
            machine_readable=True,
            is_tty_fn=lambda: True,
        )
        captured_mr = capsys.readouterr()
        assert ok_decline is False
        assert captured_mr.out == ""
        assert "bui first-run setup" in captured_mr.err
        assert "Proceed? [Y/n] " in captured_mr.err
        assert "Setup cancelled" in captured_mr.err
        assert not paths_mr.state_dir.exists()
        assert not paths_mr.config_dir.exists()

        # 2. Machine-readable interactive accept writes summary + prompt to stderr, zero stdout, creates sentinel
        monkeypatch.setattr(sys, "stdin", io.StringIO("y\n"))
        ok_accept = maybe_run_first_run_setup(
            paths=paths_mr,
            assume_yes=False,
            machine_readable=True,
            is_tty_fn=lambda: True,
        )
        captured_mr_ok = capsys.readouterr()
        assert ok_accept is True
        assert captured_mr_ok.out == ""
        assert "bui first-run setup" in captured_mr_ok.err
        assert "Proceed? [Y/n] " in captured_mr_ok.err
        assert (paths_mr.state_dir / ".setup-done").is_file()

        # 3. Ordinary interactive setup (non-JSON) keeps summary on stdout and respects decline & accept
        home_std = tmp_path / "std-interactive"
        home_std.mkdir()
        paths_std = HostPaths.resolve(home_dir=home_std)
        ok_std_no = maybe_run_first_run_setup(
            paths=paths_std,
            assume_yes=False,
            machine_readable=False,
            is_tty_fn=lambda: True,
            input_fn=lambda _p: "n",
        )
        cap_std_no = capsys.readouterr()
        assert ok_std_no is False
        assert "bui first-run setup" in cap_std_no.out
        assert "Setup cancelled" in cap_std_no.out
        assert cap_std_no.err == ""
        assert not paths_std.state_dir.exists()

        ok_std_yes = maybe_run_first_run_setup(
            paths=paths_std,
            assume_yes=False,
            machine_readable=False,
            is_tty_fn=lambda: True,
            input_fn=lambda _p: "y",
        )
        cap_std_yes = capsys.readouterr()
        assert ok_std_yes is True
        assert "bui first-run setup" in cap_std_yes.out
        assert cap_std_yes.err == ""
        assert (paths_std.state_dir / ".setup-done").is_file()

    def test_noninteractive_read_never_writes_desktop_entry_and_keeps_next_interactive_prompt(
        self, tmp_path, capsys
    ):
        """Regression (#261): non-interactive `bui compartment list --json` on a fresh home with Desktop/
        writes zero host files and preserves first-run setup consent for the next interactive launch."""
        import json
        import subprocess

        from bui.core.install_lifecycle import (
            DESKTOP_SENTINEL_NAME,
            HostPaths,
            SETUP_SENTINEL_NAME,
            is_first_run_setup_needed,
            maybe_run_first_run_setup,
        )

        env, p = self._fresh_env(tmp_path / "consent-gap")
        (p["home"] / "Desktop").mkdir(exist_ok=True)

        bui_bin = Path(sys.executable).parent / "bui"
        cmd_prefix = [str(bui_bin)] if bui_bin.is_file() else [sys.executable, "-m", "bui.cli"]

        # 1. Non-interactive read without --yes with stdin closed
        res = subprocess.run(
            [*cmd_prefix, "compartment", "list", "--json"],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr
        assert json.loads(res.stdout) == []
        assert res.stderr == ""

        # Zero desktop or state files written; first-run setup is still needed!
        desktop_file = p["data"] / "applications" / "bui.desktop"
        desktop_sentinel = p["state"] / "bui" / DESKTOP_SENTINEL_NAME
        setup_sentinel = p["state"] / "bui" / SETUP_SENTINEL_NAME
        assert not desktop_file.exists()
        assert not desktop_sentinel.exists()
        assert not setup_sentinel.exists()

        host_paths = HostPaths.resolve(
            home_dir=p["home"],
            config_home=p["cfg"],
            state_home=p["state"],
            data_home=p["data"],
            cache_home=p["home"] / ".cache",
            runtime_dir=p["runtime"],
        )
        assert is_first_run_setup_needed(host_paths) is True

        # 2. Next interactive launch in the SAME home still shows the full setup prompt
        prompted: list[str] = []
        ok = maybe_run_first_run_setup(
            paths=host_paths,
            assume_yes=False,
            is_tty_fn=lambda: True,
            input_fn=lambda msg: (prompted.append(msg), "y")[1],
        )
        out = capsys.readouterr().out
        assert ok is True
        assert prompted == [
            "Proceed? [Y/n] ",
            "Enable daily GitHub release update checks? [Y/n] ",
        ]
        assert "bui first-run setup" in out
        assert desktop_file.is_file()
        assert desktop_sentinel.is_file()
        assert setup_sentinel.is_file()
        assert is_first_run_setup_needed(host_paths) is False


class TestTopLevelCliFlagSmuggling352:
    """#352 (F-05): Prevent trailing command flags from smuggling into top-level bui CLI."""

    def test_split_bui_argv_halts_at_first_positional_command(self):
        from bui.cli.registry import split_bui_argv

        argv = [
            "-c",
            "work",
            "mycmd",
            "--bind-rw",
            "/etc",
            "--secret",
            "KEY",
            "--policy",
            "browser",
            "-d",
        ]
        own, cmd, has_sep = split_bui_argv(argv)
        assert own == ["-c", "work"]
        assert cmd == ["mycmd", "--bind-rw", "/etc", "--secret", "KEY", "--policy", "browser", "-d"]
        assert has_sep is False

        # Even if the inner command itself contains `--`, scanning already halted at `mycmd`
        own2, cmd2, has_sep2 = split_bui_argv(
            ["-c", "work", "mycmd", "--bind-rw", "/etc", "--", "--foo"]
        )
        assert own2 == ["-c", "work"]
        assert cmd2 == ["mycmd", "--bind-rw", "/etc", "--", "--foo"]
        assert has_sep2 is False

        # Clustered short flags before command are still consumed as leading flags
        own3, cmd3, has_sep3 = split_bui_argv(["-dc", "work", "mycmd", "--policy", "browser", "-q"])
        assert own3 == ["-dc", "work"]
        assert cmd3 == ["mycmd", "--policy", "browser", "-q"]
        assert has_sep3 is False

        # Recognized leading subcommands still keep all pre-`--` arguments in own_args
        own_sub, cmd_sub, has_sep_sub = split_bui_argv(
            ["compartment", "create", "work", "--policy", "ai-cli"]
        )
        assert own_sub == ["compartment", "create", "work", "--policy", "ai-cli"]
        assert cmd_sub == []
        assert has_sep_sub is False

        own_yes_sub, cmd_yes_sub, _ = split_bui_argv(["-y", "policy", "list"])
        assert own_yes_sub == ["-y", "policy", "list"]
        assert cmd_yes_sub == []

    def test_preflight_tui_and_parse_args_ignore_trailing_command_flags(self, monkeypatch):
        from bui.cli import (
            _is_machine_readable_invocation,
            _is_tui_invocation,
            _preflight_invocation,
            parse_args,
        )

        argv = [
            "-c",
            "work",
            "mycmd",
            "--bind-rw",
            "/etc",
            "--secret",
            "KEY",
            "--policy",
            "browser",
            "-d",
            "--help",
            "--clean",
            "--json",
        ]
        skip_setup, assume_yes, skip_update = _preflight_invocation(argv)
        assert (skip_setup, assume_yes, skip_update) == (False, False, False)
        assert _is_tui_invocation(argv) is False
        assert _is_machine_readable_invocation(argv) is False

        monkeypatch.setattr(sys, "argv", ["bui", *argv])
        parsed = parse_args()
        assert parsed.compartment_name == "work"
        assert parsed.command == argv[2:]
        assert parsed.bind_rw_paths == []
        assert parsed.secret_names == []
        assert parsed.profile_path is None
        assert parsed.detach is False

        # Bare `bui mycmd --help --clean --policy browser` keeps TUI gating True and passes all flags to mycmd
        bare_argv = ["mycmd", "--help", "--clean", "--policy", "browser", "--json"]
        assert _preflight_invocation(bare_argv) == (False, False, False)
        assert _is_tui_invocation(bare_argv) is True
        assert _is_machine_readable_invocation(bare_argv) is False
        monkeypatch.setattr(sys, "argv", ["bui", *bare_argv])
        parsed_bare = parse_args()
        assert parsed_bare.command == bare_argv
        assert parsed_bare.profile_path is None

        # Clustered `-dc work` is classified as headless (non-TUI)
        assert _is_tui_invocation(["-dc", "work", "mycmd"]) is False
        assert _is_tui_invocation(["-cwork", "mycmd"]) is False


class TestCompletionAllowlistSanitizeFlagAndUiSanitization:
    """Shell completion allowlisting, --sanitize-output flag, and UI/CLI sanitization (#381)."""

    def test_completion_filters_unsafe_tokens(self, tmp_path):
        from bui.cli.completion import complete_words

        with patch(
            "bui.cli.completion._compartment_names",
            return_value=["safe-box", "evil\x1b[31m;rm", "bad space", "good_1.2"],
        ):
            cands = complete_words(["bui", "--compartment", ""], 2, base_dir=tmp_path)
        assert cands == ["safe-box", "good_1.2"]

    def test_cli_parses_sanitize_output_flag_and_ui_sanitizes_osc52(self, monkeypatch):
        from bui.cli import main, parse_args
        from bui.manager.tabs.network_models import format_network_summary

        # Top-level parse_args() preserves --sanitize-output and disables PTY (#381)
        monkeypatch.setattr(sys, "argv", ["bui", "--policy", "untrusted", "--sanitize-output", "--", "/bin/true"])
        parsed_pol = parse_args()
        assert parsed_pol.sanitize_output is True
        assert parsed_pol.use_pty is False

        monkeypatch.setattr(sys, "argv", ["bui", "-c", "work", "--sanitize-output", "--", "/bin/true"])
        parsed_comp = parse_args()
        assert parsed_comp.sanitize_output is True
        assert parsed_comp.use_pty is False

        # Conflict refusal: --clean --sanitize-output and bare --sanitize-output must not open Manager
        monkeypatch.setattr(sys, "argv", ["bui", "--clean", "--sanitize-output"])
        with pytest.raises(SystemExit) as exc_clean:
            parse_args()
        assert exc_clean.value.code == 2

        monkeypatch.setattr(sys, "argv", ["bui", "--sanitize-output"])
        with pytest.raises(SystemExit) as exc_bare:
            parse_args()
        assert exc_bare.value.code == 0

        # main() forwards sanitize_output=True + use_pty=False to both profile and compartment runners
        called_profile: dict[str, object] = {}
        called_comp: dict[str, object] = {}
        monkeypatch.setattr("bui.cli.maybe_run_first_run_setup", lambda **_kw: True)
        monkeypatch.setattr("bui.core.update_check.maybe_check_and_notify", lambda *_a, **_kw: None)
        monkeypatch.setattr(
            "bui.cli.run_profile_command",
            lambda **kw: (called_profile.update(kw), 0)[1],
        )
        monkeypatch.setattr(
            "bui.cli.run_compartment_command",
            lambda **kw: (called_comp.update(kw), 0)[1],
        )

        monkeypatch.setattr(sys, "argv", ["bui", "--policy", "untrusted", "--sanitize-output", "--", "/bin/true"])
        with pytest.raises(SystemExit) as exc_run_pol:
            main()
        assert exc_run_pol.value.code == 0
        assert called_profile.get("sanitize_output") is True
        assert called_profile.get("use_pty") is False

        monkeypatch.setattr(sys, "argv", ["bui", "-c", "work", "--sanitize-output", "--", "/bin/true"])
        with pytest.raises(SystemExit) as exc_run_comp:
            main()
        assert exc_run_comp.value.code == 0
        assert called_comp.get("sanitize_output") is True
        assert called_comp.get("use_pty") is False

        rendered, _is_cut = format_network_summary(
            compartment=None,
            snapshots=[],
            net_statuses=[],
            listening_count=0,
            exposed_count=0,
            control_errors=[("inst1", "evil\x1b]52;c;YWJj\x07 error")],
        )
        rendered_text = rendered.plain if hasattr(rendered, "plain") else str(rendered)
        assert "\x1b" not in rendered_text
        assert "YWJj" not in rendered_text
