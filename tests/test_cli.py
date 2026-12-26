"""Tests for CLI argument parsing, profile listing, cleanup, and legacy sandbox removal."""

import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from bui.cli import create_parser, needs_shell_wrap, parse_args
from bui.core.default_profiles import list_profiles
from bui.core.fileutils import clean_temp_files


class TestNeedsShellWrap:
    """Test needs_shell_wrap() function."""

    def test_simple_command_no_wrap(self):
        """Simple command doesn't need shell wrap."""
        assert needs_shell_wrap(["python", "script.py"]) is False

    def test_command_with_args_no_wrap(self):
        """Command with arguments doesn't need shell wrap."""
        assert needs_shell_wrap(["ls", "-la", "/home"]) is False

    def test_pipe_needs_wrap(self):
        """Command with pipe needs shell wrap."""
        assert needs_shell_wrap(["cat file.txt | grep error"]) is True

    def test_and_operator_needs_wrap(self):
        """Command with && needs shell wrap."""
        assert needs_shell_wrap(["cd /tmp && ls"]) is True

    def test_or_operator_needs_wrap(self):
        """Command with || needs shell wrap."""
        assert needs_shell_wrap(["test -f file || echo missing"]) is True

    def test_semicolon_needs_wrap(self):
        """Command with semicolon needs shell wrap."""
        assert needs_shell_wrap(["echo hello; echo world"]) is True

    def test_redirect_out_needs_wrap(self):
        """Command with > redirect needs shell wrap."""
        assert needs_shell_wrap(["echo hello > file.txt"]) is True

    def test_redirect_in_needs_wrap(self):
        """Command with < redirect needs shell wrap."""
        assert needs_shell_wrap(["cat < input.txt"]) is True

    def test_command_substitution_dollar_needs_wrap(self):
        """Command with $() substitution needs shell wrap."""
        assert needs_shell_wrap(["echo $(date)"]) is True

    def test_command_substitution_backtick_needs_wrap(self):
        """Command with backtick substitution needs shell wrap."""
        assert needs_shell_wrap(["echo `date`"]) is True

    def test_shell_char_in_any_arg(self):
        """Shell char in any argument triggers wrap."""
        assert needs_shell_wrap(["bash", "-c", "cmd1 | cmd2"]) is True

    def test_quoted_string_with_shell_char(self):
        """Shell char in quoted string still triggers wrap."""
        assert needs_shell_wrap(['echo "hello | world"']) is True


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

    def test_shell_wrap_applied(self):
        """Shell metacharacters trigger shell wrap."""
        with patch.object(sys, "argv", ["bui", "--", "cat foo | grep bar"]):
            args = parse_args()
            assert args.command[0] == "/bin/bash"
            assert args.command[1] == "-c"
            assert "cat foo | grep bar" in args.command[2]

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

        def fake_exec(config, file_map, build_fn, sandbox_name, overlay_dirs, ephemeral_dir, **kwargs):
            captured.append((config, sandbox_name, overlay_dirs, ephemeral_dir))

        with patch("bui.core.launch.load_profile", return_value=cfg), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.setup_virtual_files") as mock_vf:
            mock_vf.return_value.get_file_map.return_value = {}
            run_profile_command("untrusted", ["/bin/bash"], execute_fn=fake_exec)

        assert len(captured) == 1
        out_cfg, out_name, out_overlays, out_ephem = captured[0]
        assert out_name is None
        assert out_ephem is None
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
        assert "Profiles:" in captured.out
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
        assert "Profiles:" in captured.out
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
        assert "No profiles found" in captured.out

    def test_lists_profiles(self, tmp_path, capsys):
        """Lists custom and built-in profiles."""
        profiles_dir = tmp_path / ".config" / "bui" / "profiles"
        profiles_dir.mkdir(parents=True)
        (profiles_dir / "dev.json").write_text("{}")

        list_profiles(profiles_dir)

        captured = capsys.readouterr()
        assert "Profiles:" in captured.out
        assert "untrusted" in captured.out
        assert "dev" in captured.out
        assert "Profile directory:" in captured.out

    def test_list_profiles_exits(self):
        """--list-profiles flag exits."""
        with patch.object(sys, "argv", ["bui", "--list-profiles"]):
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
