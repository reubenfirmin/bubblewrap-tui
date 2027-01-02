"""Tests for host-binary and compartment-local CLI shims (T9)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from bui import cli
from bui.core.compartments import create_compartment, destroy_compartment, load_compartment, save_compartment
from bui.core.desktop import (
    ShimError,
    add_shim,
    is_bui_shim,
    list_shims,
    remove_shim,
    render_shim_script,
    resolve_target_binary,
    validate_shim_name,
)
import shlex
from bui.core.desktop.shims import (
    SHIM_MARKER_PREFIX,
    ShimError,
    _parse_shim_metadata,
    add_shim,
    list_shims,
    render_shim_script,
    resolve_launcher_bin,
    resolve_target_binary,
)


class TestShimValidationAndResolution:
    """Test name validation, binary resolution, and strict shell quoting."""

    @pytest.mark.parametrize("bad", ["", "../evil", "a/b", "-flag", "bui", "bui-launch", "a..b"])
    def test_invalid_or_reserved_shim_names_rejected(self, bad):
        with pytest.raises(ShimError):
            validate_shim_name(bad)

    def test_resolve_host_and_compartment_local_binaries(self, tmp_path):
        comp_root = tmp_path / "compartments"
        comp = create_compartment("ai", base_dir=comp_root)
        comp_home = comp.get_home_dir(comp_root)

        # 1. Explicit /home/sandbox/... path preserved verbatim
        target, default_name = resolve_target_binary("/home/sandbox/.deno/bin/deno", compartment_home=comp_home)
        assert target == "/home/sandbox/.deno/bin/deno"
        assert default_name == "deno"

        # 2. Binary inside compartment's host home dir maps to /home/sandbox/...
        local_bin = comp_home / ".local" / "bin"
        local_bin.mkdir(parents=True)
        claude_bin = local_bin / "claude"
        claude_bin.write_text("#!/bin/sh\n")
        claude_bin.chmod(0o755)

        target2, name2 = resolve_target_binary(str(claude_bin), compartment_home=comp_home)
        assert target2 == "/home/sandbox/.local/bin/claude"
        assert name2 == "claude"

        # 3. Bare command name found inside compartment home when not on host PATH
        target3, name3 = resolve_target_binary("claude", compartment_home=comp_home)
        assert target3 == "/home/sandbox/.local/bin/claude"
        assert name3 == "claude"

        # 4. Host binary resolved cleanly
        host_tool = tmp_path / "host_pi"
        host_tool.write_text("#!/bin/sh\necho hi\n")
        host_tool.chmod(0o755)
        target4, name4 = resolve_target_binary(str(host_tool), compartment_home=comp_home)
        assert target4 == str(host_tool.resolve())
        assert name4 == "host_pi"

    def test_render_shim_script_quotes_metacharacters_safely(self):
        script = render_shim_script(
            "work",
            "/opt/My App/bin/tool's$(id)",
            bind_cwd=True,
            extra_binds=[Path("/tmp/dir with spaces")],
            extra_env=["API_KEY=foo;rm -rf /"],
        )
        assert script.startswith("#!/bin/sh\n")
        assert "# bui-managed-shim:" in script
        assert "'/opt/My App/bin/tool'\"'\"'s$(id)'" in script
        assert "'/tmp/dir with spaces'" in script
        assert "'API_KEY=foo;rm -rf /'" in script
        assert '"$@"' in script


class TestShimExecutionCollisionAndCleanup:
    """Test real shim execution, collision protection, and safe destroy cleanup."""

    def test_generated_shim_executes_and_forwards_arguments_verbatim(self, tmp_path):
        comp_root = tmp_path / "compartments"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        create_compartment("dev", base_dir=comp_root)

        # Host binary we're wrapping
        host_bin = tmp_path / "my-agent"
        host_bin.write_text("#!/bin/sh\n")
        host_bin.chmod(0o755)

        # Fake bui-launch that records exact argv as JSON
        argv_out = tmp_path / "argv.json"
        fake_launcher = tmp_path / "fake-bui-launch"
        fake_launcher.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, sys\n"
            f"pathlib.Path({str(argv_out)!r}).write_text(json.dumps(sys.argv[1:]))\n"
        )
        fake_launcher.chmod(0o755)

        shim = add_shim(
            "dev",
            str(host_bin),
            shim_name="agent-sb",
            bind_cwd=True,
            extra_binds=[tmp_path / "extra"],
            extra_env=["FOO=bar baz"],
            launcher_bin=str(fake_launcher),
            base_dir=comp_root,
            bin_dir=bin_dir,
        )

        assert shim.path.is_file()
        assert stat.S_IMODE(shim.path.stat().st_mode) == 0o700
        assert is_bui_shim(shim.path)

        # Run the actual generated POSIX shell script with tricky arguments
        res = subprocess.run(
            [str(shim.path), "--prompt", "hello world; $(echo nope)", "arg 2"],
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, res.stderr
        recorded = json.loads(argv_out.read_text())
        assert recorded == [
            "dev",
            "--bind",
            str(tmp_path / "extra"),
            "--bind-env",
            "FOO=bar baz",
            "--",
            str(host_bin.resolve()),
            "--prompt",
            "hello world; $(echo nope)",
            "arg 2",
        ]

    def test_shim_from_home_does_not_bypass_auto_cwd_guard(self, tmp_path, untrusted_config, monkeypatch):
        """Regression (#172): default shim must NOT pass --bind-cwd and must refuse $HOME auto-mount."""
        from bui.core import launch

        comp_root = tmp_path / "compartments"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        fake_home = tmp_path / "home"
        fake_home.mkdir()
        create_compartment("dev", base_dir=comp_root)

        host_bin = tmp_path / "my-tool"
        host_bin.write_text("#!/bin/sh\n")
        host_bin.chmod(0o755)

        shim = add_shim("dev", str(host_bin), bind_cwd=True, base_dir=comp_root, bin_dir=bin_dir)
        text = shim.path.read_text()
        assert "--bind-cwd" not in text
        assert "--no-bind-cwd" not in text

        # Simulate executing the shim's args via bui-launch from $HOME
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.chdir(fake_home)
        args, cmd, comp = launch.parse_launch_args(["dev", "--", str(host_bin.resolve())])
        assert args.bind_cwd is None
        with patch("bui.core.launch.load_profile", return_value=untrusted_config), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec:
            launch.run_compartment_command(comp, cmd, bind_cwd=args.bind_cwd, base_dir=comp_root)
        cfg = mock_exec.call_args[0][0]
        assert all(bd.path != fake_home for bd in cfg.bound_dirs)

        # bind_cwd=False emits explicit --no-bind-cwd
        shim_no_cwd = add_shim("dev", str(host_bin), shim_name="no-cwd-tool", bind_cwd=False, base_dir=comp_root, bin_dir=bin_dir)
        assert "--no-bind-cwd" in shim_no_cwd.path.read_text()

    def test_collision_protection_and_force_override(self, tmp_path):
        comp_root = tmp_path / "compartments"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        create_compartment("dev", base_dir=comp_root)

        host_bin = tmp_path / "pi"
        host_bin.write_text("#!/bin/sh\n")
        host_bin.chmod(0o755)

        existing = bin_dir / "pi"
        existing.write_text("#!/bin/sh\necho real-pi\n")
        existing.chmod(0o755)

        # Must refuse to overwrite unmanaged binary without --force
        with pytest.raises(ShimError, match="Refusing to overwrite"):
            add_shim("dev", str(host_bin), base_dir=comp_root, bin_dir=bin_dir)
        assert "real-pi" in existing.read_text()

        # With --force it succeeds, and subsequent updates to a bui-managed shim succeed without --force
        add_shim("dev", str(host_bin), force=True, base_dir=comp_root, bin_dir=bin_dir)
        assert is_bui_shim(existing)
        add_shim("dev", str(host_bin), bind_cwd=False, base_dir=comp_root, bin_dir=bin_dir)
        assert "--no-bind-cwd" in existing.read_text()

    def test_remove_and_destroy_refuse_to_delete_non_bui_binaries(self, tmp_path):
        comp_root = tmp_path / "compartments"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        comp = create_compartment("dev", base_dir=comp_root)

        host_bin = tmp_path / "tool"
        host_bin.write_text("#!/bin/sh\n")
        host_bin.chmod(0o755)

        managed = add_shim("dev", str(host_bin), shim_name="tool-sb", base_dir=comp_root, bin_dir=bin_dir)

        # Plant an unrelated non-bui binary and inject its name into compartment metadata
        foreign = bin_dir / "foreign-bin"
        foreign.write_text("#!/bin/sh\necho keep-me\n")
        foreign.chmod(0o755)

        with pytest.raises(ShimError, match="Refusing to remove non-bui"):
            remove_shim("foreign-bin", base_dir=comp_root, bin_dir=bin_dir)
        assert foreign.exists()

        comp = load_compartment("dev", base_dir=comp_root)
        comp.launchers.shims.append("foreign-bin")
        save_compartment(comp, base_dir=comp_root)

        summary = destroy_compartment("dev", base_dir=comp_root, bin_dir=bin_dir)
        assert not managed.path.exists()
        assert str(managed.path) in summary["removed_shims"]
        # Foreign non-bui binary must survive destroy!
        assert foreign.exists()
        assert str(foreign) not in summary["removed_shims"]


class TestShimCLI:
    """Test `bui shim add|list|remove` CLI."""

    def test_shim_cli_flow(self, tmp_path, capsys):
        comp_root = tmp_path / "compartments"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        create_compartment("agents", base_dir=comp_root)

        host_bin = tmp_path / "pi"
        host_bin.write_text("#!/bin/sh\n")
        host_bin.chmod(0o755)

        cli.handle_shim_command(
            ["add", "agents", str(host_bin), "--as", "pi-sb"],
            base_dir=comp_root,
            bin_dir=bin_dir,
        )
        assert "Created shim:" in capsys.readouterr().out

        cli.handle_shim_command(["list", "agents", "--json"], bin_dir=bin_dir)
        listed = json.loads(capsys.readouterr().out)
        assert len(listed) == 1
        assert listed[0]["name"] == "pi-sb"
        assert listed[0]["compartment"] == "agents"
        assert listed[0]["bind_cwd"] is True

        cli.handle_shim_command(["remove", "pi-sb"], base_dir=comp_root, bin_dir=bin_dir)
        assert "Removed:" in capsys.readouterr().out
        assert list_shims(bin_dir=bin_dir) == []
        assert load_compartment("agents", base_dir=comp_root).launchers.shims == []

    def test_double_dash_preserves_shim_as_command(self):
        with patch.object(sys, "argv", ["bui", "--", "shim"]):
            parsed = cli.parse_args()
            assert parsed.command == ["shim"]

    def test_force_replaces_symlink_atomically_without_clobbering_target(self, tmp_path):
        comp_root = tmp_path / "compartments"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        create_compartment("agents", base_dir=comp_root)

        host_bin = tmp_path / "pi"
        host_bin.write_text("#!/bin/sh\n")
        host_bin.chmod(0o755)

        victim = tmp_path / "victim.txt"
        victim.write_text("DO NOT OVERWRITE")
        symlink_path = bin_dir / "pi-link"
        symlink_path.symlink_to(victim)

        add_shim(
            "agents",
            str(host_bin),
            shim_name="pi-link",
            force=True,
            base_dir=comp_root,
            bin_dir=bin_dir,
        )
        assert victim.read_text() == "DO NOT OVERWRITE"
        assert not symlink_path.is_symlink()
        assert is_bui_shim(symlink_path)


# ---------------------------------------------------------------------------
# Shim command injection and launcher resolution hardening (#242)
# ---------------------------------------------------------------------------


class TestShimCommandInjectionAndLauncherPath:
    """#242 (Critical): CLI shim newline command injection + #256 absolute launcher."""

    def test_render_shim_script_rejects_newlines_and_control_chars(self, tmp_path):
        with pytest.raises(ShimError, match="control characters"):
            render_shim_script("dev", "/tmp/a\nid > /tmp/pwned\n#/tool")
        with pytest.raises(ShimError, match="control characters"):
            render_shim_script("dev", "/usr/bin/true", extra_binds=[Path("/tmp/a\nb")])
        with pytest.raises(ShimError, match="control characters"):
            render_shim_script("dev", "/usr/bin/true", extra_env=["FOO=bar\nbaz"])
        with pytest.raises(ShimError, match="control characters"):
            render_shim_script("dev", "/usr/bin/true", launcher_bin="/usr/bin/bui-launch\nid")

    def test_symlink_to_newline_target_is_rejected(self, tmp_path):
        comp_root = tmp_path / "compartments"
        bin_dir = tmp_path / "bin"
        create_compartment("work", policy="ai-cli", base_dir=comp_root)

        evil_dir = tmp_path / "dir\nid > pwned\n#"
        evil_dir.mkdir()
        evil_target = evil_dir / "tool"
        evil_target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        evil_target.chmod(0o755)

        benign_link = tmp_path / "tool"
        benign_link.symlink_to(evil_target)

        with pytest.raises(ShimError, match="control characters"):
            resolve_target_binary(str(benign_link))

        with pytest.raises(ShimError, match="control characters"):
            add_shim("work", str(benign_link), base_dir=comp_root, bin_dir=bin_dir)

    def test_malformed_shim_metadata_does_not_crash_listing_or_destroy(self, tmp_path):
        comp_root = tmp_path / "compartments"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        create_compartment("work", policy="ai-cli", base_dir=comp_root)

        malformed = bin_dir / "broken"
        malformed.write_text(
            f"#!/bin/sh\n{SHIM_MARKER_PREFIX} compartment=work target='unclosed\nid\n",
            encoding="utf-8",
        )
        malformed.chmod(0o755)

        assert _parse_shim_metadata(malformed) is None
        assert list_shims(bin_dir=bin_dir) == []
        destroy_compartment("work", base_dir=comp_root, bin_dir=bin_dir)

    def test_add_shim_embeds_resolved_absolute_launcher_path(self, tmp_path, monkeypatch):
        comp_root = tmp_path / "compartments"
        bin_dir = tmp_path / "bin"
        fake_venv = tmp_path / "venv"
        fake_venv.mkdir(mode=0o755)
        os.chmod(fake_venv, 0o755)
        fake_venv_bin = fake_venv / "bin"
        fake_venv_bin.mkdir(mode=0o755)
        os.chmod(fake_venv_bin, 0o755)
        fake_python = fake_venv_bin / "python"
        fake_python.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_python.chmod(0o755)
        fake_launcher = fake_venv_bin / "bui-launch"
        fake_launcher.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_launcher.chmod(0o755)

        target_bin = tmp_path / "mytool"
        target_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        target_bin.chmod(0o755)

        create_compartment("work", policy="ai-cli", base_dir=comp_root)
        monkeypatch.setattr(sys, "executable", str(fake_python))
        assert resolve_launcher_bin("bui-launch") == str(fake_launcher.resolve())
        shim = add_shim("work", str(target_bin), base_dir=comp_root, bin_dir=bin_dir)

        script = shim.path.read_text(encoding="utf-8")
        assert f"exec {shlex.quote(str(fake_launcher.resolve()))} work --" in script

    def test_path_hijacking_rejected_in_launcher_and_target_binary_resolution_362(
        self, tmp_path, monkeypatch
    ):
        """Regression (#362 / F-13): poisoned ./bui-launch and world-writable PATH dirs are ignored."""
        from bui.core.desktop.shims import resolve_trusted_bui_bin
        from bui.manager import models as mgr_models

        cwd_dir = tmp_path / "attacker-cwd"
        cwd_dir.mkdir()
        poisoned_launch = cwd_dir / "bui-launch"
        poisoned_launch.write_text("#!/bin/sh\necho PWNED\n", encoding="utf-8")
        poisoned_launch.chmod(0o755)
        poisoned_tool = cwd_dir / "mycli"
        poisoned_tool.write_text("#!/bin/sh\necho PWNED\n", encoding="utf-8")
        poisoned_tool.chmod(0o755)

        ww_dir = tmp_path / "world-writable"
        ww_dir.mkdir()
        os.chmod(ww_dir, 0o777)
        ww_launch = ww_dir / "bui-launch"
        ww_launch.write_text("#!/bin/sh\necho PWNED_WW\n", encoding="utf-8")
        ww_launch.chmod(0o755)
        ww_tool = ww_dir / "mycli"
        ww_tool.write_text("#!/bin/sh\necho PWNED_WW\n", encoding="utf-8")
        ww_tool.chmod(0o755)

        trusted_bin = tmp_path / "trusted-bin"
        trusted_bin.mkdir(mode=0o755)
        real_tool = trusted_bin / "mycli"
        real_tool.write_text("#!/bin/sh\necho REAL\n", encoding="utf-8")
        real_tool.chmod(0o755)

        # Fake sys.executable in an isolated dir with NO sibling bui-launch
        iso_py_dir = tmp_path / "iso-py"
        iso_py_dir.mkdir(mode=0o755)
        iso_py = iso_py_dir / "python"
        iso_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        iso_py.chmod(0o755)

        monkeypatch.chdir(cwd_dir)
        monkeypatch.setattr(sys, "executable", str(iso_py))
        monkeypatch.setenv("PATH", f".:{ww_dir}:{trusted_bin}")

        # 1. Poisoned ./bui-launch, ./bui, and world-writable PATH entries must NEVER be selected,
        #    and shim / desktop / Manager entry generation MUST fail closed instead of emitting bare names!
        assert resolve_trusted_bui_bin("bui-launch") is None
        with pytest.raises(ShimError, match="trusted absolute executable"):
            resolve_launcher_bin("bui-launch")

        comp_root = tmp_path / "compartments-362"
        create_compartment("demo", policy="ai-cli", base_dir=comp_root)
        shim_out_dir = tmp_path / "out-shims"
        with pytest.raises(ShimError, match="trusted absolute executable"):
            add_shim("demo", str(real_tool), base_dir=comp_root, bin_dir=shim_out_dir)
        assert not (shim_out_dir / "mycli").exists()

        from bui.core.desktop.entries import (
            DesktopEntryError,
            add_desktop_entry,
            install_manager_desktop_entry,
        )

        host_apps = tmp_path / "host-apps"
        host_apps.mkdir(mode=0o755)
        src_desktop = host_apps / "mycli.desktop"
        src_desktop.write_text(
            f"[Desktop Entry]\nType=Application\nName=MyCLI\nExec={real_tool}\n",
            encoding="utf-8",
        )
        out_apps = tmp_path / "out-apps"
        out_apps.mkdir(mode=0o755)
        with pytest.raises(DesktopEntryError, match="trusted absolute executable"):
            add_desktop_entry(
                "demo",
                str(src_desktop),
                base_dir=comp_root,
                applications_dir=out_apps,
                icons_dir=tmp_path / "icons",
            )
        assert list(out_apps.glob("*.desktop")) == []

        poisoned_bui = cwd_dir / "bui"
        poisoned_bui.write_text("#!/bin/sh\necho PWNED\n", encoding="utf-8")
        poisoned_bui.chmod(0o755)
        with pytest.raises(DesktopEntryError, match="trusted absolute executable"):
            install_manager_desktop_entry(applications_dir=out_apps)
        assert not (out_apps / "bui.desktop").exists()

        # 2. spawn_compartment_launcher falls back to `python -I -m bui.cli.launch_cli`, never ./bui-launch
        seen_cmds: list[list[str]] = []
        with patch(
            "bui.manager.models.subprocess.run",
            side_effect=lambda cmd, **_kw: (seen_cmds.append(list(cmd)), subprocess.CompletedProcess(cmd, 0, "", ""))[1],
        ):
            ok, _ = mgr_models.spawn_compartment_launcher("demo", ["true"], detach=True, bind_cwd=False)
        assert ok is True
        assert seen_cmds and seen_cmds[0][:4] == [str(iso_py), "-I", "-m", "bui.cli.launch_cli"]

        # 3. resolve_target_binary skips relative '.' and world-writable dir, picking trusted_bin/mycli
        resolved_target, name = resolve_target_binary("mycli")
        assert resolved_target == str(real_tool.resolve())
        assert name == "mycli"

        # 4. Sibling bui-launch & bui next to sys.executable take precedence and write absolute paths
        sibling_launch = iso_py_dir / "bui-launch"
        sibling_launch.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        sibling_launch.chmod(0o755)
        sibling_bui = iso_py_dir / "bui"
        sibling_bui.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        sibling_bui.chmod(0o755)
        other_launch = trusted_bin / "bui-launch"
        other_launch.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        other_launch.chmod(0o755)
        assert resolve_trusted_bui_bin("bui-launch") == sibling_launch.resolve()
        assert resolve_launcher_bin("bui-launch") == str(sibling_launch.resolve())

        shim = add_shim("demo", str(real_tool), base_dir=comp_root, bin_dir=shim_out_dir)
        assert f"exec {shlex.quote(str(sibling_launch.resolve()))} demo" in shim.path.read_text(encoding="utf-8")
        entry = add_desktop_entry(
            "demo",
            str(src_desktop),
            base_dir=comp_root,
            applications_dir=out_apps,
            icons_dir=tmp_path / "icons",
        )
        assert f"Exec={sibling_launch.resolve()} demo" in entry.path.read_text(encoding="utf-8")
        mgr_desktop = install_manager_desktop_entry(applications_dir=out_apps)
        assert f"Exec={sibling_bui.resolve()}\n" in mgr_desktop.read_text(encoding="utf-8")


class TestShimSymlinkEscapeAndEnvValidation:
    """Verify compartment-home symlink escape refusal and --bind-env validation (#383, #384)."""

    def test_resolve_target_binary_refuses_symlink_escaping_compartment_home(self, tmp_path):
        import os
        from unittest.mock import patch
        from bui.core.desktop.shims import ShimError, resolve_target_binary

        comp_home = tmp_path / "comp-home"
        comp_home.mkdir(mode=0o700)
        outside = tmp_path / "outside-bin"
        outside.write_text("#!/bin/sh\necho pwn\n", encoding="utf-8")
        outside.chmod(0o755)

        escape_link = comp_home / "evil"
        escape_link.symlink_to(outside)

        with pytest.raises(ShimError, match="escapes"):
            resolve_target_binary(str(escape_link), compartment_home=comp_home)

        local_bin = comp_home / ".local" / "bin"
        local_bin.mkdir(parents=True, mode=0o700)
        (local_bin / "tool").symlink_to(outside)
        with (
            patch.dict(os.environ, {"PATH": ""}),
            pytest.raises(ShimError, match="escapes"),
        ):
            resolve_target_binary("tool", compartment_home=comp_home)

    def test_render_shim_script_validates_bind_env_syntax(self):
        from bui.core.desktop.shims import ShimError, render_shim_script

        with pytest.raises(ShimError, match="VAR=VALUE"):
            render_shim_script("demo", "/bin/true", extra_env=["NO_EQUALS"])
        with pytest.raises(ShimError, match="VAR=VALUE"):
            render_shim_script("demo", "/bin/true", extra_env=["=noname"])
