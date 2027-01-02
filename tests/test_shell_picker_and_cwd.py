"""Tests for interactive `bui shell` picker, shell tab-completion, and default compartment bind_cwd."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest
from textual.widgets import Input, OptionList

from bui import cli
from bui.cli.completion import complete_words, generate_completion_script
from bui.core import launch
from bui.core.compartments import create_compartment
from bui.core.default_profiles import ensure_profiles_initialized
from bui.core.profiles import Profile
from bui.core.runtime import RunningInstance, register_running_instance
from bui.manager.picker import CompartmentPickerApp, filter_compartments
import asyncio
from textual.widgets import OptionList, Static
from bui.core.compartments import Compartment, create_compartment
from bui.manager.picker import CompartmentPickerApp


class TestDefaultCompartmentBindCwd:
    """Verify --bind-cwd is default for compartments unless profile disables or CWD is $HOME//."""

    def test_compartment_auto_binds_project_cwd_and_sets_chdir(self, tmp_path, untrusted_config, monkeypatch):
        comp_root = tmp_path / "compartments"
        project_dir = tmp_path / "code" / "tuneconsole"
        project_dir.mkdir(parents=True)
        create_compartment("tuneconsole", policy="ai-cli", base_dir=comp_root)
        monkeypatch.chdir(project_dir)

        untrusted_config.process.bind_cwd = True
        with patch("bui.core.launch.load_profile", return_value=untrusted_config), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec:
            launch.run_compartment_command("tuneconsole", ["/bin/bash"], base_dir=comp_root)

        cfg = mock_exec.call_args[0][0]
        assert any(bd.path == project_dir and not bd.readonly for bd in cfg.bound_dirs)
        assert cfg.process.chdir == str(project_dir)

    def test_untrusted_and_disposable_compartments_disable_auto_cwd_by_default(self, tmp_path, monkeypatch):
        """Regression (#186): untrusted starter & all disposable compartments default bind_cwd=False."""
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)

        untrusted_cfg, _ = Profile(profiles_dir / "untrusted.json").load(["/usr/bin/true"])
        ai_cli_cfg, _ = Profile(profiles_dir / "ai-cli.json").load(["/usr/bin/true"])
        assert untrusted_cfg.process.bind_cwd is False
        assert ai_cli_cfg.process.bind_cwd is True

        comp_root = tmp_path / "compartments"
        project_dir = tmp_path / "code" / "project"
        project_dir.mkdir(parents=True)
        create_compartment("scratch", policy="ai-cli", disposable=True, base_dir=comp_root)
        monkeypatch.chdir(project_dir)

        # Even with ai-cli (bind_cwd=True), disposable=True disables auto-CWD
        with patch("bui.core.launch.load_profile", return_value=ai_cli_cfg), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec:
            launch.run_compartment_command("scratch", ["/usr/bin/true"], base_dir=comp_root)
        assert all(bd.path != project_dir for bd in mock_exec.call_args[0][0].bound_dirs)

        # Explicit RO --bind <cwd> on non-disposable ai-cli must NOT be overridden to RW
        ai_cli_cfg2, _ = Profile(profiles_dir / "ai-cli.json").load(["/usr/bin/true"])
        create_compartment("coder", policy="ai-cli", disposable=False, base_dir=comp_root)
        with patch("bui.core.launch.load_profile", return_value=ai_cli_cfg2), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec2:
            launch.run_compartment_command(
                "coder", ["/usr/bin/true"], bind_paths=[project_dir], base_dir=comp_root
            )
        grants = [bd for bd in mock_exec2.call_args[0][0].bound_dirs if bd.path == project_dir]
        assert len(grants) == 1 and grants[0].readonly is True

    def test_profile_bind_cwd_false_disables_auto_bind(self, tmp_path, monkeypatch):
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)

        browser_cfg, _ = Profile(profiles_dir / "browser.json").load(["/usr/bin/true"])
        assert browser_cfg.process.bind_cwd is False

        comp_root = tmp_path / "compartments"
        project_dir = tmp_path / "code" / "tuneconsole"
        project_dir.mkdir(parents=True)
        create_compartment("web", policy="browser", base_dir=comp_root)
        monkeypatch.chdir(project_dir)

        with patch("bui.core.launch.load_profile", return_value=browser_cfg), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec:
            launch.run_compartment_command("web", ["/usr/bin/true"], base_dir=comp_root)

        cfg = mock_exec.call_args[0][0]
        assert all(bd.path != project_dir for bd in cfg.bound_dirs)

    def test_unsafe_auto_cwd_blocks_sensitive_dirs_but_allows_project_subdirs(self, tmp_path, monkeypatch):
        fake_home = tmp_path / "userhome"
        (fake_home / ".ssh").mkdir(parents=True)
        (fake_home / ".config" / "app").mkdir(parents=True)
        (fake_home / ".local" / "bin").mkdir(parents=True)
        (fake_home / ".local" / "share" / "applications").mkdir(parents=True)
        (fake_home / ".local" / "state" / "bui" / "compartments").mkdir(parents=True)
        (fake_home / "bin").mkdir(parents=True)
        (fake_home / ".claude").mkdir(parents=True)
        (fake_home / ".gemini").mkdir(parents=True)
        reloc_cfg = tmp_path / "custom-xdg-config"
        reloc_cfg.mkdir(parents=True)
        reloc_rt = tmp_path / "custom-runtime"
        reloc_rt.mkdir(parents=True)
        project = fake_home / "code" / "myapp"
        project.mkdir(parents=True)
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(reloc_cfg))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(reloc_rt))

        for unsafe in (
            Path("/"),
            Path("/tmp"),
            Path("/etc"),
            Path("/etc/ssh"),
            Path("/var"),
            Path("/run"),
            fake_home,
            fake_home / ".ssh",
            fake_home / ".config",
            fake_home / ".config" / "app",
            fake_home / ".local",
            fake_home / ".local" / "bin",
            fake_home / ".local" / "share" / "applications",
            fake_home / ".local" / "state",
            fake_home / ".local" / "state" / "bui",
            fake_home / ".local" / "state" / "bui" / "compartments",
            fake_home / "bin",
            fake_home / ".claude",
            fake_home / ".gemini",
            reloc_cfg,
            reloc_rt,
        ):
            assert launch._is_unsafe_auto_cwd(unsafe) is True, f"Expected unsafe: {unsafe}"

        assert launch._is_unsafe_auto_cwd(project) is False
        assert launch._is_unsafe_auto_cwd(tmp_path / "work") is False

    def test_safety_guard_shows_banner_for_home_and_allows_explicit_override(
        self, tmp_path, untrusted_config, monkeypatch, capsys
    ):
        comp_root = tmp_path / "compartments"
        fake_home = tmp_path / "real-home"
        fake_home.mkdir()
        create_compartment("tuneconsole", policy="ai-cli", base_dir=comp_root)
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.chdir(fake_home)

        untrusted_config.process.bind_cwd = True
        with patch("bui.core.launch.load_profile", return_value=untrusted_config), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec:
            launch.run_compartment_command("tuneconsole", ["/bin/bash"], base_dir=comp_root)

        cfg = mock_exec.call_args[0][0]
        assert all(bd.path != fake_home for bd in cfg.bound_dirs)
        err = capsys.readouterr().err
        assert "CWD not auto-mounted" in err
        assert "--bind-cwd" in err

        # Explicit bind_cwd=True overrides the safety guard
        with patch("bui.core.launch.load_profile", return_value=untrusted_config), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec2:
            launch.run_compartment_command(
                "tuneconsole", ["/bin/bash"], bind_cwd=True, base_dir=comp_root
            )
        assert any(bd.path == fake_home and not bd.readonly for bd in mock_exec2.call_args[0][0].bound_dirs)

    def test_no_bind_cwd_flag_disables_auto_bind(self, tmp_path, untrusted_config, monkeypatch):
        comp_root = tmp_path / "compartments"
        project_dir = tmp_path / "proj"
        project_dir.mkdir()
        create_compartment("tuneconsole", policy="untrusted", base_dir=comp_root)
        monkeypatch.chdir(project_dir)

        with patch("bui.core.launch.load_profile", return_value=untrusted_config), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec:
            launch.run_compartment_command("tuneconsole", ["/bin/bash"], bind_cwd=False, base_dir=comp_root)

        cfg = mock_exec.call_args[0][0]
        assert all(bd.path != project_dir for bd in cfg.bound_dirs)

    def test_unsafe_auto_cwd_blocks_sensitive_dirs_but_allows_project_subdirs(self, tmp_path, monkeypatch):
        fake_home = tmp_path / "userhome"
        (fake_home / ".ssh").mkdir(parents=True)
        (fake_home / ".config" / "app").mkdir(parents=True)
        (fake_home / ".local" / "bin").mkdir(parents=True)
        (fake_home / ".local" / "share" / "applications").mkdir(parents=True)
        (fake_home / ".local" / "state" / "bui" / "compartments").mkdir(parents=True)
        (fake_home / "bin").mkdir(parents=True)
        (fake_home / ".claude").mkdir(parents=True)
        (fake_home / ".gemini").mkdir(parents=True)
        reloc_cfg = tmp_path / "custom-xdg-config"
        reloc_cfg.mkdir(parents=True)
        reloc_rt = tmp_path / "custom-runtime"
        reloc_rt.mkdir(parents=True)
        project = fake_home / "code" / "myapp"
        project.mkdir(parents=True)
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(reloc_cfg))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(reloc_rt))

        for unsafe in (
            Path("/"),
            Path("/tmp"),
            Path("/etc"),
            Path("/etc/ssh"),
            Path("/var"),
            Path("/run"),
            fake_home,
            fake_home / ".ssh",
            fake_home / ".config",
            fake_home / ".config" / "app",
            fake_home / ".local",
            fake_home / ".local" / "bin",
            fake_home / ".local" / "share" / "applications",
            fake_home / ".local" / "state",
            fake_home / ".local" / "state" / "bui",
            fake_home / ".local" / "state" / "bui" / "compartments",
            fake_home / "bin",
            fake_home / ".claude",
            fake_home / ".gemini",
            reloc_cfg,
            reloc_rt,
        ):
            assert launch._is_unsafe_auto_cwd(unsafe) is True, f"Expected unsafe: {unsafe}"

        assert launch._is_unsafe_auto_cwd(project) is False
        assert launch._is_unsafe_auto_cwd(tmp_path / "work") is False


class TestCompartmentPickerAndShellMenu:
    """Verify interactive fuzzy compartment picker with overflow scrolling and `bui shell`."""

    def test_fuzzy_autosuggest_ranking(self, tmp_path):
        comps = [
            create_compartment("alpha-dev", policy="ai-cli", base_dir=tmp_path),
            create_compartment("tuneconsole", policy="ai-cli", description="Music console", base_dir=tmp_path),
            create_compartment("work-browser", policy="browser", base_dir=tmp_path),
        ]
        assert [c.name for c in filter_compartments(comps, "tc")] == ["tuneconsole"]
        assert [c.name for c in filter_compartments(comps, "music")] == ["tuneconsole"]
        assert [c.name for c in filter_compartments(comps, "work")] == ["work-browser"]

    @pytest.mark.asyncio
    async def test_picker_app_filters_navigates_overflow_and_selects(self, tmp_path):
        comps = [
            create_compartment(f"box-{i:02d}", policy="ai-cli", base_dir=tmp_path)
            for i in range(15)
        ]
        comps.append(create_compartment("tuneconsole", policy="ai-cli", color="green", base_dir=tmp_path))

        app = CompartmentPickerApp(compartments=comps, running_names={"tuneconsole"})
        async with app.run_test(size=(80, 18)) as pilot:
            await pilot.pause()
            opt_list = app.query_one("#picker-list", OptionList)
            assert opt_list.option_count == 16

            # Type fuzzy subsequence "tc" -> autosuggests tuneconsole
            app.query_one("#picker-input", Input).value = "tc"
            await pilot.pause()
            assert opt_list.option_count == 1
            await pilot.press("enter")
            await pilot.pause()
        assert app.return_value == "tuneconsole"

        # Verify arrow navigation & escape cancellation
        app2 = CompartmentPickerApp(compartments=comps)
        async with app2.run_test(size=(80, 18)) as pilot:
            await pilot.pause()
            await pilot.press("down")
            await pilot.press("enter")
            await pilot.pause()
        assert app2.return_value == "box-01"

        app3 = CompartmentPickerApp(compartments=comps)
        async with app3.run_test(size=(80, 18)) as pilot:
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
        assert app3.return_value is None

    @pytest.mark.asyncio
    async def test_picker_aligns_columns_truncates_long_names_and_fits_hint(self, tmp_path):
        from rich.cells import cell_len
        from textual.widgets import Static

        comps = [
            create_compartment("chrome", policy="browser", description="for running browser", base_dir=tmp_path),
            create_compartment("my-project-compartment", policy="ai-cli", base_dir=tmp_path),
            create_compartment("tuneconsole", policy="ai-cli", base_dir=tmp_path),
            create_compartment("a" * 40, policy="very-long-custom-policy-name", base_dir=tmp_path),
        ]
        app = CompartmentPickerApp(compartments=comps, running_names={"tuneconsole"})
        lines = [app._format_option(c).plain for c in comps]

        policy_offsets = {line.index("[") for line in lines}
        assert len(policy_offsets) == 1, f"policy columns misaligned: {lines}"

        status_offsets = {
            line.index("● running") if "● running" in line else line.index("○ stopped")
            for line in lines
        }
        assert len(status_offsets) == 1, f"status columns misaligned: {lines}"
        assert "…" in lines[-1]
        assert "for running browser" not in lines[0]

        async with app.run_test(size=(78, 20)) as pilot:
            await pilot.pause()
            desc = app.query_one("#picker-desc", Static)
            assert "for running browser" in str(desc.render())
            await pilot.press("down")
            await pilot.pause()
            assert "No description" in str(desc.render())
            assert "for running browser" not in str(desc.render())
            hint = app.query_one("#picker-hint", Static)
            hint_text = str(hint.render())
            assert "Esc cancel" in hint_text
            assert cell_len(hint_text) <= hint.content_size.width

    def test_shell_without_compartment_uses_picker_on_tty_and_lists_on_non_tty(self, tmp_path, capsys):
        comp_root = tmp_path / "compartments"
        create_compartment("tuneconsole", policy="ai-cli", base_dir=comp_root)

        # TTY -> opens picker and launches selected compartment
        with patch("sys.stdin.isatty", return_value=True), \
             patch("sys.stdout.isatty", return_value=True), \
             patch("bui.manager.picker.pick_compartment", return_value="tuneconsole") as mock_pick, \
             patch("bui.cli.run_compartment_command") as mock_run:
            cli.handle_shell_command([], [], base_dir=comp_root)
            mock_pick.assert_called_once()
            mock_run.assert_called_once()
            assert mock_run.call_args.kwargs["compartment_name"] == "tuneconsole"
            assert mock_run.call_args.kwargs["bind_cwd"] is None

        # Non-TTY -> prints available compartments and exits 1
        with patch("sys.stdin.isatty", return_value=False), \
             patch("sys.stdout.isatty", return_value=False):
            with pytest.raises(SystemExit) as exc:
                cli.handle_shell_command([], [], base_dir=comp_root)
            assert exc.value.code == 1
            assert "tuneconsole" in capsys.readouterr().err


class TestShellCompletion:
    """Verify fast dynamic completion for `bui` and `bui-launch` across bash/zsh/fish."""

    def test_complete_words_suggests_compartments_and_running_targets(self, tmp_path):
        comp_root = tmp_path / "compartments"
        rdir = tmp_path / "running"
        rdir.mkdir()
        create_compartment("tuneconsole", base_dir=comp_root)
        create_compartment("work", base_dir=comp_root)
        from bui.core.runtime.registry import read_pid_starttime

        register_running_instance(
            RunningInstance(
                instance_id="run1",
                compartment="tuneconsole",
                command=["agy"],
                root_pid=os.getpid(),
                root_pid_starttime=read_pid_starttime(os.getpid()),
            ),
            running_dir=rdir,
        )

        # `bui shell <Tab>` and `bui shell tu<Tab>`
        assert complete_words(["bui", "shell", ""], 2, base_dir=comp_root, running_dir=rdir) == ["tuneconsole", "work"]
        assert complete_words(["bui", "shell", "tu"], 2, base_dir=comp_root, running_dir=rdir) == ["tuneconsole"]
        assert "--no-bind-cwd" in complete_words(["bui", "shell", "--"], 2, base_dir=comp_root, running_dir=rdir)

        # `bui net cut <Tab>` -> running targets only (--join removed)
        assert "--join" not in complete_words(["bui", "shell", "--"], 2, base_dir=comp_root, running_dir=rdir)
        assert complete_words(["bui", "net", "cut", ""], 3, base_dir=comp_root, running_dir=rdir) == ["tuneconsole", "run1"]

        # `bui-launch <Tab>` -> compartment names
        assert complete_words(["bui-launch", ""], 1, base_dir=comp_root, running_dir=rdir) == ["tuneconsole", "work"]
        # After `--` -> stops completing bui args
        assert complete_words(["bui-launch", "tuneconsole", "--", ""], 3, base_dir=comp_root, running_dir=rdir) == []

    @pytest.mark.parametrize("shell", ["bash", "zsh", "fish"])
    def test_generate_completion_scripts(self, shell, capsys):
        script = generate_completion_script(shell)
        assert "bui __complete" in script
        assert "bui-launch" in script
        cli.handle_completion_command([shell])
        assert "bui __complete" in capsys.readouterr().out


class TestInteractiveUserShellAndPrompt:
    """Verify `bui shell` uses the user's $SHELL and injects a compartment prompt badge."""

    def test_resolve_user_shell_prefers_executable_env_and_falls_back(self, tmp_path, monkeypatch):
        from bui.core.shell import resolve_user_shell

        fake_fish = tmp_path / "fish"
        fake_fish.write_text("#!/bin/sh\n")
        fake_fish.chmod(0o755)
        monkeypatch.setenv("SHELL", str(fake_fish))
        assert resolve_user_shell() == str(fake_fish)

        monkeypatch.setenv("SHELL", str(tmp_path / "does-not-exist"))
        fallback = resolve_user_shell()
        assert Path(fallback).name in ("bash", "sh")

    def test_build_interactive_shell_command_per_shell(self, tmp_path):
        from bui.core.shell import build_interactive_shell_command

        for name in ("fish", "bash", "zsh", "dash"):
            exe = tmp_path / name
            exe.write_text("#!/bin/sh\n")
            exe.chmod(0o755)

        fish_cmd, fish_env = build_interactive_shell_command(
            "tuneconsole", color="green", shell_path=str(tmp_path / "fish")
        )
        assert fish_cmd[0] == str(tmp_path / "fish")
        assert fish_cmd[1] == "--init-command"
        assert "set_color --bold green" in fish_cmd[2]
        assert "$BUI_COMPARTMENT" in fish_cmd[2]
        assert 'printf "[bui:%s]\\n" "$BUI_COMPARTMENT";' in fish_cmd[2]
        assert fish_env["BUI_COMPARTMENT"] == "tuneconsole"
        assert fish_env["BUI_COLOR"] == "green"
        assert fish_env["SHELL"] == str(tmp_path / "fish")

        bash_cmd, bash_env = build_interactive_shell_command(
            "tuneconsole", color="red", shell_path=str(tmp_path / "bash")
        )
        assert bash_cmd == [str(tmp_path / "bash")]
        assert "[bui:tuneconsole]" in bash_env["PS1"]
        assert "1;31m" in bash_env["PS1"]
        assert "\\w\\n\\$ " in bash_env["PS1"]

        zsh_cmd, zsh_env = build_interactive_shell_command(
            "tuneconsole", color="purple", shell_path=str(tmp_path / "zsh")
        )
        assert zsh_cmd == [str(tmp_path / "zsh")]
        assert "%F{magenta}[bui:tuneconsole]%f" in zsh_env["PROMPT"]
        assert "%~\n%# " in zsh_env["PROMPT"]

        dash_cmd, dash_env = build_interactive_shell_command(
            "tuneconsole", color="blue", shell_path=str(tmp_path / "dash")
        )
        assert dash_cmd == [str(tmp_path / "dash")]
        assert dash_env["PS1"] == "[bui:tuneconsole]\n$ "

    def test_compartment_sets_env_metadata_and_hostname(self, tmp_path, untrusted_config):
        from bui.core.compartments import apply_compartment_to_config

        comp = create_compartment("tuneconsole", policy="ai-cli", color="green", base_dir=tmp_path)
        apply_compartment_to_config(untrusted_config, comp, base_dir=tmp_path)

        assert untrusted_config.environment.custom_env_vars["BUI_COMPARTMENT"] == "tuneconsole"
        assert untrusted_config.environment.custom_env_vars["BUI_COLOR"] == "green"
        assert untrusted_config.hostname.custom_hostname == "tuneconsole"


class TestHostPathBinding:
    """Verify safe read-only host $PATH discovery and mounting."""

    def test_discovers_user_bins_and_narrow_symlink_targets_without_leaking_parent_state(self, tmp_path):
        import socket
        from bui.core.host_path import discover_host_path_binds

        home = tmp_path / "home"
        local_bin = home / ".local" / "bin"
        local_bin.mkdir(parents=True)
        (local_bin / "agy").write_text("#!/bin/sh\n")

        # Non-sensitive custom tool dir ~/.mytool holds state alongside bin/
        tool_root = home / ".mytool"
        tool_bin = tool_root / "bin"
        tool_versions = tool_root / "versions" / "1.0"
        tool_bin.mkdir(parents=True)
        tool_versions.mkdir(parents=True)
        (tool_root / "credentials.json").write_text("SECRET")
        real_bin = tool_versions / "tool-real"
        real_bin.write_text("#!/bin/sh\n")
        (tool_bin / "tool-link").symlink_to(real_bin)

        # Sensitive AI CLI subtree ~/.gemini/** must be skipped even for nested bin/ (#377)
        gemini_bin = home / ".gemini" / "antigravity-cli" / "bin"
        gemini_bin.mkdir(parents=True)

        # npm global bin -> ../lib/node_modules/<pkg>/cli.js
        npm_bin = home / ".npm-global" / "bin"
        npm_pkg = home / ".npm-global" / "lib" / "node_modules" / "pi"
        npm_bin.mkdir(parents=True)
        npm_pkg.mkdir(parents=True)
        (npm_pkg / "cli.js").write_text("#!/usr/bin/env node\n")
        (npm_bin / "pi").symlink_to(npm_pkg / "cli.js")

        # uv/pipx venv script via shebang
        venv_bin = home / ".local" / "share" / "uv" / "tools" / "demo" / "bin"
        venv_bin.mkdir(parents=True)
        (venv_bin.parent / "pyvenv.cfg").write_text("home = /usr/bin\n")
        venv_py = venv_bin / "python"
        venv_py.write_text("#!/bin/sh\n")
        (local_bin / "demo-cli").write_text(f"#!{venv_py}\nprint('hi')\n")

        # Sensitive / dangerous PATH entries that MUST be skipped
        ssh_dir = home / ".ssh"
        ssh_dir.mkdir()
        cfg_bin = home / ".config" / "bin"
        cfg_bin.mkdir(parents=True)
        claude_dir = home / ".claude"
        claude_dir.mkdir()
        mozilla_dir = home / ".mozilla"
        mozilla_dir.mkdir()
        sock_dir = home / "sockbin"
        sock_dir.mkdir()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.bind(str(sock_dir / "agent.sock"))

            path_env = os.pathsep.join([
                "",
                ".",
                "/",
                "/tmp",
                "/etc",
                str(home),
                str(home / ".local" / "share"),
                str(home / ".gemini"),
                str(gemini_bin),
                str(ssh_dir),
                str(cfg_bin),
                str(claude_dir),
                str(mozilla_dir),
                str(sock_dir),
                str(local_bin),
                str(tool_bin),
                str(npm_bin),
                "/usr/bin",
            ])
            ro_binds, path_entries = discover_host_path_binds(path_env, home_dir=home)
        finally:
            sock.close()

        # Safe bin dirs included
        assert str(local_bin) in path_entries
        assert str(tool_bin) in path_entries
        assert str(npm_bin) in path_entries

        # Dangerous dirs excluded from both binds and PATH
        for forbidden in (
            Path("/"), Path("/tmp"), Path("/etc"), home,
            home / ".local" / "share", home / ".gemini", gemini_bin,
            ssh_dir, cfg_bin, claude_dir, mozilla_dir, sock_dir, tool_root,
        ):
            assert forbidden not in ro_binds
            assert str(forbidden) not in path_entries

        # Narrow symlink/shebang targets included cleanly
        assert real_bin in ro_binds  # single file only, NOT tool_root or tool_versions
        assert tool_versions not in ro_binds
        assert (home / ".npm-global" / "lib" / "node_modules") in ro_binds
        assert venv_bin.parent in ro_binds

    def test_ai_cli_starter_profile_enables_bind_host_path_and_layers_ro_after_rw(
        self, tmp_path, monkeypatch
    ):
        from bui.core.default_profiles import build_starter_profiles
        from bui.core.host_path import apply_host_path_binds
        from bui.core.model import BoundDirectory, SandboxConfig

        starters = build_starter_profiles()
        assert starters["ai-cli"]["_process_group"]["_values"]["bind_host_path"] is True
        assert starters["untrusted"]["_process_group"]["_values"]["bind_host_path"] is False
        assert starters["browser"]["_process_group"]["_values"]["bind_host_path"] is False
        assert starters["ai-gui-electron"]["_process_group"]["_values"]["bind_host_path"] is False

        home = tmp_path / "home"
        local_bin = home / ".local" / "bin"
        local_bin.mkdir(parents=True)
        (local_bin / "agy").write_text("#!/bin/sh\n")

        # Even if $HOME was explicitly bound RW, apply_host_path_binds overlays local_bin RO AFTER it
        cfg = SandboxConfig(command=["/usr/bin/fish"])
        cfg.bound_dirs.append(BoundDirectory(path=home, readonly=False))
        added = apply_host_path_binds(cfg, host_path_env=f"{local_bin}:/usr/bin", home_dir=home)

        assert added == [str(local_bin)]
        assert cfg.bound_dirs[-1].path == local_bin
        assert cfg.bound_dirs[-1].readonly is True
        assert str(local_bin) in cfg.environment.custom_env_vars["PATH"].split(os.pathsep)

    def test_socket_scan_fails_closed_on_nested_socket_budget_exhaustion_and_unreadable_subtree_377(
        self, tmp_path, monkeypatch
    ):
        """#377: Incomplete/unreadable socket scans fail closed and never approve wide node_modules/venv binds."""
        import socket
        import bui.core.host_path as host_path_mod
        from bui.core.host_path import (
            _dir_contains_socket,
            _narrow_target_bind,
            _scan_dir_for_sockets,
        )

        home = tmp_path / "home"
        home.mkdir()

        def _make_npm_pkg(label: str) -> tuple[Path, Path]:
            nm = home / f".npm-{label}" / "lib" / "node_modules"
            cli = nm / "pkg" / "bin" / "cli.js"
            cli.parent.mkdir(parents=True)
            cli.write_text("#!/usr/bin/env node\n", encoding="utf-8")
            return nm, cli

        # 1. Clean-tree control: completely readable, within budget, no sockets -> approved
        clean_nm, clean_cli = _make_npm_pkg("clean")
        assert _scan_dir_for_sockets(clean_nm) == "clean"
        assert _dir_contains_socket(clean_nm) is False
        assert _narrow_target_bind(clean_cli, home) == clean_nm

        # 2. Nested Unix socket inside node_modules -> rejected
        import tempfile

        with tempfile.TemporaryDirectory(prefix="bui-hp-") as short_td:
            short_home = Path(short_td) / "h"
            sock_nm = short_home / "npm" / "node_modules"
            sock_cli = sock_nm / "p" / "cli.js"
            sock_sub = sock_nm / "p" / "r"
            sock_sub.mkdir(parents=True)
            sock_cli.write_text("#!/usr/bin/env node\n", encoding="utf-8")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                srv.bind(str(sock_sub / "a.sock"))
                assert _scan_dir_for_sockets(sock_nm) == "socket"
                assert _dir_contains_socket(sock_nm) is True
                assert _narrow_target_bind(sock_cli, short_home) is None
            finally:
                srv.close()

        # 3. Exhausted depth budget -> incomplete -> fail closed (never returns clean)
        deep_nm, deep_cli = _make_npm_pkg("deep")
        (deep_nm / "a" / "b" / "c" / "d").mkdir(parents=True)
        assert _scan_dir_for_sockets(deep_nm, max_depth=2) == "incomplete"
        with monkeypatch.context() as mp:
            mp.setattr(host_path_mod, "_SOCKET_SCAN_MAX_DEPTH", 2)
            assert _narrow_target_bind(deep_cli, home) is None

        # 4. Exhausted entry budget -> incomplete -> fail closed
        many_nm, many_cli = _make_npm_pkg("many")
        for i in range(12):
            (many_nm / "pkg" / f"f{i}.js").write_text("x\n", encoding="utf-8")
        assert _scan_dir_for_sockets(many_nm, max_entries=5) == "incomplete"
        with monkeypatch.context() as mp:
            mp.setattr(host_path_mod, "_SOCKET_SCAN_MAX_ENTRIES", 5)
            assert _narrow_target_bind(many_cli, home) is None

        # 5. Unreadable nested subtree inside venv -> incomplete -> fail closed
        venv_root = home / ".venvs" / "tool"
        venv_bin = venv_root / "bin"
        venv_bin.mkdir(parents=True)
        (venv_root / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
        venv_py = venv_bin / "python"
        venv_py.write_text("#!/bin/sh\n", encoding="utf-8")
        secret_sub = venv_root / "lib" / "locked"
        secret_sub.mkdir(parents=True)
        os.chmod(secret_sub, 0o000)
        try:
            if os.geteuid() != 0:
                assert _scan_dir_for_sockets(venv_root) == "incomplete"
                assert _dir_contains_socket(venv_root) is True
                assert _narrow_target_bind(venv_py, home) is None
        finally:
            os.chmod(secret_sub, 0o700)


class TestColoredCommandOutput:
    """Verify ANSI color-coded pasta/bwrap formatting and rounded banners."""

    def test_format_command_colored_categorizes_flags_and_respects_no_color(self):
        from bui.core.commandoutput import format_command_colored

        cmd = [
            "pasta", "--config-net", "--dns-forward", "169.254.53.53", "--",
            "bwrap",
            "--unshare-pid", "--hostname", "tuneconsole",
            "--ro-bind", "/usr", "/usr",
            "--bind", "/home/u/proj", "/home/u/proj",
            "--setenv", "HOME", "/home/sandbox",
            "--",
            "/usr/bin/fish", "--init-command", "echo hi",
        ]

        plain = format_command_colored(cmd, color=False)
        assert "\033[" not in plain
        assert "pasta --config-net" in plain
        assert "--bind /home/u/proj /home/u/proj" in plain

        colored = format_command_colored(cmd, color=True)
        # pasta/bwrap bold cyan, pasta flags magenta, isolation blue, RO green, RW bold yellow, env dim cyan, cmd bold
        assert "\033[1;36mpasta\033[0m" in colored
        assert "\033[35m--dns-forward 169.254.53.53\033[0m" in colored
        assert "\033[1;36mbwrap\033[0m" in colored
        assert "\033[34m--hostname tuneconsole\033[0m" in colored
        assert "\033[32m--ro-bind /usr /usr\033[0m" in colored
        assert "\033[1;33m--bind /home/u/proj /home/u/proj\033[0m" in colored
        assert "\033[2;36m--setenv HOME /home/sandbox\033[0m" in colored
        assert "\033[1m/usr/bin/fish --init-command 'echo hi'\033[0m" in colored

    def test_notice_box_and_execution_header_honor_force_and_no_color(self, monkeypatch, capsys):
        from bui.core.commandoutput import print_execution_header, print_notice_box

        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.setenv("FORCE_COLOR", "1")
        print_notice_box("CWD not auto-mounted (/home/u)", "pass --bind-cwd")
        err = capsys.readouterr().err
        assert "╭─" in err and "╰" in err
        assert "\033[1;33m" in err
        assert "\033[1;36m--bind-cwd\033[0m" in err

        print_execution_header(
            ["bwrap", "--ro-bind", "/usr", "/usr", "--bind", "/p", "/p", "--", "/usr/bin/fish"],
            sandbox_name="tuneconsole",
            overlay_dirs=["/tmp/home"],
        )
        out = capsys.readouterr().out
        assert "Legend:" in out
        assert "\033[1;33m--bind /p /p\033[0m" in out

        monkeypatch.setenv("NO_COLOR", "1")
        print_notice_box("CWD not auto-mounted (/home/u)", "pass --bind-cwd")
        err_plain = capsys.readouterr().err
        assert "\033[" not in err_plain
        assert "CWD not auto-mounted" in err_plain

    def test_compact_header_for_execution_and_audit(self, monkeypatch, capsys, tmp_path):
        from bui.core.commandoutput import print_audit_header, print_execution_header

        monkeypatch.setenv("NO_COLOR", "1")
        print_execution_header(
            ["bwrap", "--ro-bind", "/usr", "/usr", "--", "/bin/sh"],
            sandbox_name="my-project",
            compact=True,
        )
        out = capsys.readouterr().out
        assert (
            "Running in a bui compartment: [my-project]. "
            "Filesystem is sandboxed; network is offline (no network access)."
        ) in out
        assert "bwrap" not in out
        assert "pasta" not in out

        print_execution_header(
            ["bwrap", "--share-net", "--ro-bind", "/usr", "/usr", "--", "/bin/sh"],
            sandbox_name="my-project",
            compact=True,
        )
        direct_out = capsys.readouterr().out
        assert "network is DIRECT (shared host network" in direct_out
        assert "limited filesystem and network access" not in direct_out

        pcap = tmp_path / "audit.pcap"
        print_audit_header(
            ["bwrap", "--ro-bind", "/usr", "/usr", "--", "/bin/sh"],
            pcap_path=pcap,
            sandbox_name="my-project",
            max_pcap_bytes=4096,
            compact=True,
        )
        audit_out = capsys.readouterr().out
        assert (
            "Running in a bui compartment: [my-project]. "
            "Filesystem is sandboxed; network is audited (isolated namespace, traffic recorded)."
        ) in audit_out
        assert str(pcap) in audit_out
        assert "4.0 KB" in audit_out
        assert "bwrap" not in audit_out


# ---------------------------------------------------------------------------
# Shell picker identity and narrow-terminal layout regressions (#235)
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


class TestNarrowPickerLayoutAndSelection:
    """#235: Distinguish long-prefix compartments at narrow width and select highlighted target."""

    def test_narrow_picker_preserves_suffix_full_identity_and_down_enter_target(self):
        from textual.widgets import OptionList, Static

        from bui.manager.picker import CompartmentPickerApp

        c1 = Compartment(
            name="engineering-europe-services-prod-0123456789abcdef0123456789abcd",
            policy="ai-cli-strict-long-policy-name",
            color="blue",
            description="",
        )
        c2 = Compartment(
            name="engineering-europe-services-test-0123456789abcdef0123456789ef99",
            policy="ai-cli-strict-long-policy-name",
            color="blue",
            description="",
        )

        async def _run():
            app = CompartmentPickerApp(compartments=[c1, c2], running_names={c2.name})
            async with app.run_test(size=(40, 22)) as pilot:
                await pilot.pause()
                opt_list = app.query_one("#picker-list", OptionList)
                avail_w = opt_list.content_size.width
                assert avail_w > 0

                row0 = opt_list.get_option_at_index(0).prompt.plain
                row1 = opt_list.get_option_at_index(1).prompt.plain
                # Both rows must fit within content_size.width without right-clipping the suffix!
                assert len(row0) <= avail_w, f"row0 ({len(row0)} > {avail_w}): {row0!r}"
                assert len(row1) <= avail_w, f"row1 ({len(row1)} > {avail_w}): {row1!r}"
                assert row0 != row1
                assert row0.strip().endswith(("abcd", "○", "●")) and "abcd" in row0
                assert "ef99" in row1

                # Move down to second compartment and verify #picker-desc shows FULL untruncated name + policy
                await pilot.press("down")
                await pilot.pause()
                desc_widget = app.query_one("#picker-desc", Static)
                rendered_desc = str(desc_widget.render())
                assert c2.name in rendered_desc
                assert c2.policy in rendered_desc

                # Pressing Enter launches the exact displayed second compartment
                await pilot.press("enter")
                await pilot.pause()
            return app.return_value

        chosen = asyncio.run(_run())
        assert chosen == c2.name


class TestNarrowPickerRenderedScreen:
    """#235, #421: Keep the selected compartment identifiable across terminal resizes."""

    @pytest.mark.parametrize("start_size", [(40, 22), (80, 26)])
    def test_rendered_identity_after_navigation_resize_and_filter(self, start_size):
        from textual.widgets import OptionList, Static

        from bui.manager.picker import CompartmentPickerApp

        c1 = Compartment(
            name="engineering-europe-services-prod-0123456789abcdef0123456789abcd",
            policy="ai-cli-strict-long-policy-name",
            color="blue",
            description="",
        )
        c2 = Compartment(
            name="engineering-europe-services-test-0123456789abcdef0123456789ef99",
            policy="ai-cli-strict-long-policy-name",
            color="blue",
            description="",
        )

        def assert_visible_identity(app: CompartmentPickerApp, *, compact: bool):
            # Inspect the composed screen so clipping by the parent box is visible.
            strips = app.screen._compositor.render_strips(app.size)

            def visible_lines(widget):
                region = widget.content_region
                return [
                    strip.crop(region.x, region.right).text.strip()
                    for strip in strips[region.y:region.bottom]
                ]

            rows = visible_lines(app.query_one("#picker-list", OptionList))
            details = "".join(visible_lines(app.query_one("#picker-desc", Static)))
            assert "abcd" in rows[0] and "ef99" in rows[1]
            assert c2.name in details
            assert f"[{c2.policy}]" in details
            assert app.query_one("#picker-box").has_class("compact") is compact
            if not compact:
                assert "stopped" in rows[0] and "running" in rows[1]

        async def _run():
            app = CompartmentPickerApp(compartments=[c1, c2], running_names={c2.name})
            async with app.run_test(size=start_size) as pilot:
                await pilot.press("down")
                await pilot.pause()
                if start_size == (80, 26):
                    assert_visible_identity(app, compact=False)
                    await pilot.resize_terminal(40, 22)
                    await pilot.pause()

                opt_list = app.query_one("#picker-list", OptionList)
                desc = app.query_one("#picker-desc", Static)
                assert opt_list.content_size.height >= 2, f"list collapsed: {opt_list.content_size}"
                assert desc.content_size.height >= 3, f"desc too short: {desc.content_size}"
                assert_visible_identity(app, compact=True)

                await pilot.resize_terminal(80, 26)
                await pilot.pause()
                assert_visible_identity(app, compact=False)

                # Filter & resize check
                await pilot.press("t", "e", "s", "t")
                await pilot.pause()
                await pilot.resize_terminal(44, 22)
                await pilot.pause()
                assert opt_list.content_size.height >= 2
                assert opt_list.option_count == 1

                # Enter selects the exact visible target
                await pilot.press("enter")
                await pilot.pause()
            return app.return_value

        assert asyncio.run(_run()) == c2.name


class TestShellCwdModesAndValidation:
    """Regressions (#293): `bui shell` automatic/--bind-cwd/--no-bind-cwd and pre-side-effect rejection."""

    def test_bui_shell_cwd_modes_automatic_enabled_and_disabled(self, tmp_path, monkeypatch):
        """bui shell honors automatic (default), --bind-cwd, and --no-bind-cwd end-to-end."""
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        comp_root = tmp_path / "compartments"
        create_compartment("coder", policy="ai-cli", base_dir=comp_root)
        create_compartment("strict", policy="untrusted", base_dir=comp_root)

        proj = tmp_path / "workspace"
        proj.mkdir()
        monkeypatch.chdir(proj)

        def _fake_load_profile(name, cmd):
            cfg, _ = Profile(profiles_dir / f"{name}.json").load(cmd)
            return cfg

        cases = [
            (["coder"], True),  # automatic with ai-cli binds safe project CWD RW
            (["coder", "--no-bind-cwd"], False),  # explicit disable suppresses auto-bind
            (["strict"], False),  # automatic with untrusted keeps CWD unbound
            (["strict", "--bind-cwd"], True),  # explicit enable binds CWD RW
        ]
        for shell_argv, expect_bound in cases:
            captured = []
            with (
                patch("bui.core.launch.load_profile", side_effect=_fake_load_profile),
                patch("bui.core.launch.validate_network_filter", return_value=True),
                patch("bui.core.launch.execute_sandbox", side_effect=lambda *a, **kw: captured.append(a[0]) or 0),
                pytest.raises(SystemExit) as exc,
            ):
                cli.handle_shell_command(shell_argv, ["/bin/true"], base_dir=comp_root)
            assert exc.value.code == 0
            has_proj_rw = any(
                bd.path.resolve() == proj.resolve() and not bd.readonly for bd in captured[0].bound_dirs
            )
            assert has_proj_rw is expect_bound, f"Unexpected CWD state for bui shell {shell_argv}"

    @pytest.mark.parametrize(
        "argv",
        [
            ["--no-secrets", "--secret", "API_KEY"],
            ["coder", "--no-secrets", "--secret", "API_KEY"],
            ["coder", "--bind-cwd", "--no-bind-cwd"],
            ["coder", "--compact-header", "--verbose-header"],
            ["coder", "--bind-env", "BAD_SPEC"],
            ["coder", "--detach"],
        ],
    )
    def test_bui_shell_rejects_unsupported_combinations_before_picker_or_launch(
        self, tmp_path, capsys, argv
    ):
        """Regression (#293): invalid `bui shell` option combinations fail before opening picker or launching."""
        comp_root = tmp_path / "compartments"
        create_compartment("coder", policy="ai-cli", base_dir=comp_root)

        with (
            patch("bui.manager.picker.pick_compartment", side_effect=AssertionError("picker must not open")),
            patch("bui.cli.run_compartment_command", side_effect=AssertionError("launcher must not run")),
            pytest.raises(SystemExit) as exc,
        ):
            cli.handle_shell_command(argv, ["/bin/true"], base_dir=comp_root)

        assert exc.value.code == 2
        assert capsys.readouterr().err.strip()


def test_build_interactive_shell_command_validates_compartment_name():
    """shell.py must reject invalid/injected compartment names before constructing PS1/PROMPT (#385)."""
    from bui.core.compartments.model import CompartmentValidationError
    from bui.core.shell import build_interactive_shell_command

    with pytest.raises(CompartmentValidationError):
        build_interactive_shell_command("evil$(id)")
