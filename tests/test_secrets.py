"""Tests for per-compartment secrets storage, zero-leak injection, CLI, and TUI."""

from __future__ import annotations

import io
import json
import os
import subprocess
from unittest.mock import patch

import pytest
from textual.widgets import Checkbox, DataTable, Input, TabbedContent

from bui import cli
from bui.cli.completion import complete_words
from bui.core import launch
from bui.core.commandoutput import print_execution_header
from bui.core.compartments import (
    SANDBOX_SECRETS_PATH,
    CompartmentValidationError,
    clone_compartment,
    create_compartment,
    destroy_compartment,
    get_secrets_path,
    list_compartment_secret_keys,
    load_compartment_secrets,
    remove_compartment_secret,
    set_compartment_secret,
    validate_secret_key,
)
from bui.core.model import SandboxConfig
from bui.core.runtime_bindings import RuntimeBindings
from bui.manager.app import CompartmentManagerApp
from bui.manager.inspector import CompartmentInspectorScreen


class TestCompartmentSecretsCore:
    """Verify 0600 storage, POSIX sh sourcing, key validation, and lifecycle isolation."""

    def test_crud_permissions_and_posix_sh_roundtrip(self, tmp_path):
        create_compartment("tuneconsole", policy="ai-cli", base_dir=tmp_path)
        tricky_value = "ghp_Abc$123'quote\"`backtick` with spaces"

        path = set_compartment_secret("tuneconsole", "GH_TOKEN", tricky_value, base_dir=tmp_path)
        assert path == get_secrets_path("tuneconsole", base_dir=tmp_path)
        assert path.stat().st_mode & 0o777 == 0o600

        set_compartment_secret("tuneconsole", "ANTHROPIC_API_KEY", "sk-ant-secret", base_dir=tmp_path)
        assert list_compartment_secret_keys("tuneconsole", base_dir=tmp_path) == [
            "ANTHROPIC_API_KEY",
            "GH_TOKEN",
        ]
        loaded = load_compartment_secrets("tuneconsole", base_dir=tmp_path)
        assert loaded == {"GH_TOKEN": tricky_value, "ANTHROPIC_API_KEY": "sk-ant-secret"}

        # Actually source the generated file with real /bin/sh to verify zero injection/mangling
        res = subprocess.run(
            [
                "/bin/sh",
                "-c",
                f'set -a; . "{path}"; set +a; printf "%s\\n%s" "$GH_TOKEN" "$ANTHROPIC_API_KEY"',
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert res.stdout == f"{tricky_value}\nsk-ant-secret"

        assert remove_compartment_secret("tuneconsole", "GH_TOKEN", base_dir=tmp_path) is True
        assert remove_compartment_secret("tuneconsole", "GH_TOKEN", base_dir=tmp_path) is False
        assert path.exists()

        # Removing final secret unlinks the file cleanly
        assert remove_compartment_secret("tuneconsole", "ANTHROPIC_API_KEY", base_dir=tmp_path) is True
        assert not path.exists()

    @pytest.mark.parametrize(
        "bad_key",
        [
            "", "123BAD", "FOO-BAR", "FOO;id", "PATH", "HOME", "LD_PRELOAD", "IFS",
            "LD_AUDIT", "PYTHONSTARTUP", "PYTHONPATH", "NODE_OPTIONS", "PERL5OPT", "RUBYOPT",
        ],
    )
    def test_rejects_invalid_and_reserved_keys(self, bad_key):
        with pytest.raises(CompartmentValidationError):
            validate_secret_key(bad_key)

    def test_one_shot_secrets_fd_and_wrapper_unsets_env_and_unlinks(self, tmp_path):
        """Regression (#169): secrets use --perms 0600 --file FD, unset ENV/BASH_ENV, and rm -f."""
        from bui.core.model.network_filter import NetworkFilter
        from bui.core.net.filtering import create_wrapper_script
        from bui.core.process_runner import prepare_secrets_fd

        create_compartment("one-shot", base_dir=tmp_path)
        spath = set_compartment_secret("one-shot", "API_TOKEN", "tok_secret_xyz", base_dir=tmp_path)

        cfg = SandboxConfig(command=["/usr/bin/true"])
        cmd = cfg.build_command(runtime_bindings=RuntimeBindings(secrets_file=str(spath)))
        sep = cmd.index("--")
        sh_script = cmd[sep + 3]
        assert "unset ENV BASH_ENV;" in sh_script
        assert f'rm -f "{SANDBOX_SECRETS_PATH}"' in sh_script

        # Direct mode: prepare_secrets_fd replaces --ro-bind with --perms 0600 --file <fd>
        upgraded, sfd = prepare_secrets_fd(list(cmd))
        assert sfd is not None
        try:
            assert "--ro-bind" not in upgraded or SANDBOX_SECRETS_PATH not in upgraded[upgraded.index("--ro-bind") : upgraded.index("--ro-bind") + 3]
            idx = upgraded.index("--file")
            assert upgraded[idx - 2 : idx + 3] == ["--perms", "0600", "--file", str(sfd), SANDBOX_SECRETS_PATH]
        finally:
            os.close(sfd)

        # Pasta mode: wrapper.sh opens FD 9 (single-digit for dash) and uses --perms 0600 --file 9
        import re

        pasta_dir = tmp_path / "pasta-sec"
        pasta_dir.mkdir()
        wrapper = create_wrapper_script(
            NetworkFilter(),
            list(cmd),
            "/sbin/iptables",
            None,
            False,
            tmp_path=pasta_dir,
        )
        wtext = wrapper.read_text()
        assert "exec 9<" in wtext
        assert "--perms 0600 --file 9 /run/bui-secrets.env" in wtext
        assert not re.search(r"\bexec\s+[1-9][0-9]+[<>]", wtext)

    def test_clone_does_not_copy_secrets_and_destroy_removes_them(self, tmp_path):
        create_compartment("src", policy="ai-cli", base_dir=tmp_path)
        set_compartment_secret("src", "GH_TOKEN", "ghp_super_secret", base_dir=tmp_path)

        clone_compartment("src", "dst", base_dir=tmp_path)
        assert list_compartment_secret_keys("dst", base_dir=tmp_path) == []
        assert not get_secrets_path("dst", base_dir=tmp_path).exists()

        destroy_compartment("src", base_dir=tmp_path)
        assert not get_secrets_path("src", base_dir=tmp_path).exists()


class TestZeroLeakBwrapInjection:
    """Verify secrets are RO-mounted and sourced without appearing in bwrap argv or banner."""

    def test_bwrap_command_and_banner_never_contain_secret_value(self, tmp_path, untrusted_config, capsys):
        secret_val = "ghp_TOP_SECRET_VALUE_987654321"
        create_compartment("tuneconsole", policy="ai-cli", base_dir=tmp_path)
        secrets_path = set_compartment_secret("tuneconsole", "GH_TOKEN", secret_val, base_dir=tmp_path)

        cfg = SandboxConfig(command=["/usr/bin/fish"])
        cmd = cfg.build_command(
            runtime_bindings=RuntimeBindings(
                secrets_file=str(secrets_path),
                secrets_keys=["GH_TOKEN"],
            )
        )

        # Secret value must NEVER appear in bwrap argv
        assert all(secret_val not in arg for arg in cmd)
        triples = list(zip(cmd, cmd[1:], cmd[2:]))
        assert ("--ro-bind", str(secrets_path), SANDBOX_SECRETS_PATH) in triples
        sep_idx = cmd.index("--")
        assert cmd[sep_idx + 1] == "/bin/sh"
        assert SANDBOX_SECRETS_PATH in cmd[sep_idx + 3]
        assert cmd[-1] == "/usr/bin/fish"

        # Banner shows key name only, never value
        print_execution_header(cmd, sandbox_name="tuneconsole", secret_keys=["GH_TOKEN"])
        out = capsys.readouterr().out
        assert "GH_TOKEN" in out
        assert secret_val not in out

    def test_run_compartment_command_wires_secrets_into_execute_sandbox(
        self, tmp_path, untrusted_config, monkeypatch
    ):
        create_compartment("tuneconsole", policy="ai-cli", base_dir=tmp_path)
        secrets_path = set_compartment_secret("tuneconsole", "GH_TOKEN", "ghp_xyz", base_dir=tmp_path)
        proj = tmp_path / "proj"
        proj.mkdir()
        monkeypatch.chdir(proj)

        with patch("bui.core.launch.load_profile", return_value=untrusted_config), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec:
            launch.run_compartment_command("tuneconsole", ["/usr/bin/fish"], base_dir=tmp_path)

        assert mock_exec.call_args.kwargs["secrets_file"] == str(secrets_path)
        assert mock_exec.call_args.kwargs["secret_keys"] == ["GH_TOKEN"]


class TestSecretCliAndCompletion:
    """Verify `bui secret` subcommands, `bui compartment show`, and tab completion."""

    def test_cli_set_list_show_remove_and_completion(self, tmp_path, monkeypatch, capsys):
        create_compartment("tuneconsole", policy="ai-cli", base_dir=tmp_path)
        monkeypatch.setenv("HOST_GH_PAT", "ghp_from_host_env")

        # --from-env
        cli.handle_secret_command(
            ["set", "tuneconsole", "GH_TOKEN", "--from-env", "HOST_GH_PAT"],
            base_dir=tmp_path,
        )
        out = capsys.readouterr().out
        assert "Saved secret 'GH_TOKEN'" in out
        assert "ghp_from_host_env" not in out

        # --stdin
        with patch("sys.stdin", io.StringIO("sk-from-stdin\n")):
            cli.handle_secret_command(
                ["set", "tuneconsole", "OPENAI_API_KEY", "--stdin"],
                base_dir=tmp_path,
            )
        capsys.readouterr()

        # list --json returns keys only
        cli.handle_secret_command(["list", "tuneconsole", "--json"], base_dir=tmp_path)
        keys = json.loads(capsys.readouterr().out)
        assert keys == ["GH_TOKEN", "OPENAI_API_KEY"]

        # compartment show displays secret key names only
        cli.handle_compartment_command(["show", "tuneconsole"], base_dir=tmp_path)
        show_out = capsys.readouterr().out
        assert "secrets:" in show_out and "GH_TOKEN" in show_out
        assert "ghp_from_host_env" not in show_out

        # Tab completion for `bui secret`
        assert "secret" in complete_words(["bui", "se"], 1, base_dir=tmp_path)
        assert complete_words(["bui", "secret", ""], 2, base_dir=tmp_path) == ["set", "list", "remove"]
        assert complete_words(["bui", "secret", "set", ""], 3, base_dir=tmp_path) == ["tuneconsole"]
        assert complete_words(["bui", "secret", "remove", "tuneconsole", "GH"], 4, base_dir=tmp_path) == ["GH_TOKEN"]

        # remove
        cli.handle_secret_command(["remove", "tuneconsole", "GH_TOKEN"], base_dir=tmp_path)
        assert list_compartment_secret_keys("tuneconsole", base_dir=tmp_path) == ["OPENAI_API_KEY"]


class TestSecretsInspectorTabUI:
    """Verify Secrets tab and SetSecretModal in CompartmentInspectorScreen."""

    @pytest.mark.asyncio
    async def test_add_import_and_remove_secrets_in_inspector_ui(self, tmp_path, monkeypatch):
        comp_root = tmp_path / "compartments"
        create_compartment("tuneconsole", policy="ai-cli", base_dir=comp_root)
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-from-env")

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=tmp_path / "profiles",
            refresh_interval=0,
        )
        async with app.run_test(size=(110, 36)) as pilot:
            await pilot.pause()
            app.push_screen(CompartmentInspectorScreen("tuneconsole"))
            await pilot.pause()

            tabs = app.screen.query_one("#inspector-tabs", TabbedContent)
            tabs.active = "tab-secrets"
            await pilot.pause()

            # 1. Add masked secret directly via SetSecretModal & test eyeball toggle
            await pilot.click("#btn-add-secret")
            await pilot.pause()
            app.screen.query_one("#secret-key-input", Input).value = "GH_TOKEN"
            val_input = app.screen.query_one("#secret-value-input", Input)
            assert val_input.password is True
            await pilot.click("#secret-reveal-btn")
            await pilot.pause(0.35)
            assert val_input.password is False
            await pilot.click("#secret-reveal-btn")
            await pilot.pause(0.35)
            assert val_input.password is True
            val_input.value = "ghp_ui_secret_123"
            await pilot.click("#secret-ok-btn")
            await pilot.pause()

            assert load_compartment_secrets("tuneconsole", base_dir=comp_root) == {
                "GH_TOKEN": "ghp_ui_secret_123"
            }
            table = app.screen.query_one("#secrets-table", DataTable)
            assert table.row_count == 1
            assert [c.plain if hasattr(c, "plain") else c for c in table.get_row("GH_TOKEN")] == ["GH_TOKEN", "••••••••"]

            # Test eyeball Reveal / Hide toggle in SecretsTab table
            await pilot.click("#btn-toggle-reveal-secret")
            await pilot.pause(0.35)
            assert [c.plain if hasattr(c, "plain") else c for c in table.get_row("GH_TOKEN")] == ["GH_TOKEN", "ghp_ui_secret_123"]
            await pilot.click("#btn-toggle-reveal-secret")
            await pilot.pause(0.35)
            assert [c.plain if hasattr(c, "plain") else c for c in table.get_row("GH_TOKEN")] == ["GH_TOKEN", "••••••••"]

            # 2. Import from host env via checkbox
            await pilot.click("#btn-add-secret")
            await pilot.pause()
            app.screen.query_one("#secret-key-input", Input).value = "ANTHROPIC_API_KEY"
            app.screen.query_one("#secret-from-env-checkbox", Checkbox).value = True
            await pilot.click("#secret-ok-btn")
            await pilot.pause()

            assert list_compartment_secret_keys("tuneconsole", base_dir=comp_root) == [
                "ANTHROPIC_API_KEY",
                "GH_TOKEN",
            ]
            assert table.row_count == 2

            # 3. Remove selected secret via confirmation modal
            await pilot.click("#btn-remove-secret")
            await pilot.pause()
            await pilot.click("#confirm-ok-btn")
            await pilot.pause()

            assert table.row_count == 1
            assert list_compartment_secret_keys("tuneconsole", base_dir=comp_root) == ["GH_TOKEN"]
