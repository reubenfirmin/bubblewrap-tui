"""Tests for CLI argument parsing, profile listing, cleanup, and legacy sandbox removal."""

import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from bui.cli import create_parser, parse_args
from bui.core.default_profiles import list_profiles
from bui.core.fileutils import clean_temp_files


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
            ["bui", "--uninstall"],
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
        fake_tmp = tmp_path / "tmp"
        fake_tmp.mkdir()
        stale_net = fake_tmp / "bui-net-abc123"
        stale_net.mkdir()

        fake_home = tmp_path / "home"
        legacy_dir = fake_home / ".local" / "state" / "bui" / "sandboxes" / "old-claude"
        legacy_dir.mkdir(parents=True)

        with patch("bui.core.fileutils.tempfile.gettempdir", return_value=str(fake_tmp)), \
             patch("bui.core.fileutils.Path.home", return_value=fake_home):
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
             patch("bui.core.desktop.ensure_manager_desktop_entry") as mock_ensure, \
             patch("bui.cli.parse_args", return_value=parsed), \
             patch("bui.manager.app.CompartmentManagerApp") as mock_app_cls:
            from bui.cli import main
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0
        mock_ensure.assert_called_once_with()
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
        assert "Exec=bui\n" in created.read_text(encoding="utf-8")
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
             patch("bui.cli.execute_sandbox") as mock_exec:
            mock_vfiles.return_value.get_file_map.return_value = {}
            main()

        mock_exec.assert_called_once()
        assert mock_exec.call_args.kwargs["overlay_dirs"] == [write_dir]
