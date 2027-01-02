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
        """Regression (#169, #344): secrets use --perms 0600 --file FD, unset ENV/BASH_ENV, and rm -f."""
        import json
        from bui.core.model.network_filter import NetworkFilter
        from bui.core.net.filtering import create_launch_plan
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

        # Pasta mode: launch.json records secrets_file_path for FD 9 and uses --perms 0600 --file 9
        pasta_dir = tmp_path / "pasta-sec"
        pasta_dir.mkdir(mode=0o700)
        plan_path = create_launch_plan(
            NetworkFilter(),
            list(cmd),
            "/sbin/iptables",
            None,
            False,
            tmp_path=pasta_dir,
        )
        assert list(pasta_dir.glob("*.sh")) == []
        raw_plan = plan_path.read_text(encoding="utf-8")
        assert "tok_secret_xyz" not in raw_plan
        plan = json.loads(raw_plan)
        assert plan["secrets_file_path"] == str(spath)
        exec_argv = plan["exec_argv"]
        idx9 = exec_argv.index("--file")
        assert exec_argv[idx9 - 2 : idx9 + 3] == ["--perms", "0600", "--file", "9", SANDBOX_SECRETS_PATH]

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
        set_compartment_secret("tuneconsole", "GH_TOKEN", "ghp_xyz", base_dir=tmp_path)
        proj = tmp_path / "proj"
        proj.mkdir()
        monkeypatch.chdir(proj)
        untrusted_config.environment.secrets_delivery = "all"

        with patch("bui.core.launch.load_profile", return_value=untrusted_config), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec:
            launch.run_compartment_command("tuneconsole", ["/usr/bin/fish"], base_dir=tmp_path)

        # #236: zero-disk in-memory payload delivered via memfd instead of secrets_file
        assert "GH_TOKEN=ghp_xyz" in mock_exec.call_args.kwargs["secrets_payload"]
        assert mock_exec.call_args.kwargs["secret_keys"] == ["GH_TOKEN"]
        assert "secrets_file" not in mock_exec.call_args.kwargs


class TestSecretCliAndCompletion:
    """Verify `bui secret` subcommands, `bui compartment show`, and tab completion."""

    def test_cli_set_list_show_remove_and_completion(self, tmp_path, monkeypatch, capsys):
        create_compartment("tuneconsole", policy="ai-cli", base_dir=tmp_path)
        monkeypatch.setenv("HOST_GH_PAT", "ghp_from_host_env")

        # --from-env (first plaintext secret requires --allow-plaintext non-interactively, #384)
        cli.handle_secret_command(
            ["set", "tuneconsole", "GH_TOKEN", "--from-env", "HOST_GH_PAT", "--allow-plaintext"],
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
        assert complete_words(["bui", "secret", ""], 2, base_dir=tmp_path) == [
        "set",
        "list",
        "remove",
        "status",
        "migrate",
    ]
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
            # First plaintext secret requires explicit confirmation modal (#384)
            await pilot.click("#confirm-ok-btn")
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


class TestLockedSecretEditsAndIdentity:
    """Verify #230: concurrent secret edits serialize under lock and reject stale media_id."""

    def test_concurrent_set_and_remove_never_restore_deleted_key(self, tmp_path):
        import threading
        from bui.core.compartments.secrets import (
            _write_secrets_atomic as orig_write,
            write_scoped_secrets_file,
        )

        create_compartment("synccomp", policy="ai-cli", base_dir=tmp_path)
        set_compartment_secret("synccomp", "K1", "val1", base_dir=tmp_path)

        entered_write = threading.Event()
        release_write = threading.Event()
        remove_finished = threading.Event()
        errors: list[BaseException] = []

        def _paused_write(path, content):
            if "K2=" in content and not entered_write.is_set():
                entered_write.set()
                release_write.wait(timeout=2.0)
            return orig_write(path, content)

        def _writer_add_k2():
            try:
                set_compartment_secret("synccomp", "K2", "val2", base_dir=tmp_path)
            except BaseException as exc:
                errors.append(exc)

        def _writer_remove_k1():
            try:
                assert entered_write.wait(timeout=2.0)
                remove_compartment_secret("synccomp", "K1", base_dir=tmp_path)
            except BaseException as exc:
                errors.append(exc)
            finally:
                remove_finished.set()

        with patch(
            "bui.core.compartments.secrets.plaintext_backend._write_secrets_atomic",
            side_effect=_paused_write,
        ):
            t_add = threading.Thread(target=_writer_add_k2)
            t_rem = threading.Thread(target=_writer_remove_k1)
            t_add.start()
            t_rem.start()
            assert entered_write.wait(timeout=2.0)
            # While t_add holds the compartment lock inside _write_secrets_atomic,
            # t_rem MUST block and must NOT complete before t_add releases the lock.
            assert not remove_finished.wait(timeout=0.15)
            release_write.set()
            t_add.join(timeout=3.0)
            t_rem.join(timeout=3.0)

        assert not errors
        assert load_compartment_secrets("synccomp", base_dir=tmp_path) == {"K2": "val2"}
        # Subsequent default all-keys launch payload contains only K2, never the removed K1 (#230).
        from bui.core.compartments import prepare_launch_secrets_payload

        payload, all_keys = prepare_launch_secrets_payload("synccomp", keys=None, base_dir=tmp_path)
        assert all_keys == ["K2"]
        assert payload is not None
        assert "K2=" in payload
        assert "K1=" not in payload

        # Scoped copy also contains only K2, never the removed K1.
        scoped_path, keys = write_scoped_secrets_file("synccomp", ["K2"], base_dir=tmp_path)
        try:
            assert keys == ["K2"]
            text = scoped_path.read_text(encoding="utf-8")
            assert "K2=" in text
            assert "K1=" not in text
        finally:
            scoped_path.unlink(missing_ok=True)

        # Removing the last key deletes secrets.env cleanly.
        assert remove_compartment_secret("synccomp", "K2", base_dir=tmp_path) is True
        assert not get_secrets_path("synccomp", base_dir=tmp_path).exists()
        assert list_compartment_secret_keys("synccomp", base_dir=tmp_path) == []

    def test_nested_update_under_compartment_lock_does_not_deadlock(self, tmp_path):
        from bui.core.compartments.secrets import update_compartment_secrets
        from bui.core.compartments.storage import compartment_lock

        create_compartment("nested", policy="ai-cli", base_dir=tmp_path)
        with compartment_lock("nested", base_dir=tmp_path):
            set_compartment_secret("nested", "A", "1", base_dir=tmp_path)
            updated = update_compartment_secrets(
                "nested",
                lambda s: s.update({"B": "2"}),
                base_dir=tmp_path,
            )
            assert updated == {"A": "1", "B": "2"}
            assert remove_compartment_secret("nested", "A", base_dir=tmp_path) is True
        assert load_compartment_secrets("nested", base_dir=tmp_path) == {"B": "2"}

    def test_stale_media_id_rejected_after_destroy_and_recreate(self, tmp_path):
        from bui.core.compartments import CompartmentError, load_compartment

        old_comp = create_compartment("recreated", policy="ai-cli", base_dir=tmp_path)
        set_compartment_secret("recreated", "OLD_KEY", "old_val", base_dir=tmp_path)

        destroy_compartment("recreated", base_dir=tmp_path)
        new_comp = create_compartment("recreated", policy="untrusted", base_dir=tmp_path)
        assert new_comp.media_id != old_comp.media_id
        set_compartment_secret(
            "recreated",
            "NEW_KEY",
            "new_val",
            base_dir=tmp_path,
            expected_media_id=new_comp.media_id,
        )

        with pytest.raises(CompartmentError, match="recreated or replaced"):
            set_compartment_secret(
                "recreated",
                "STALE_KEY",
                "stale_val",
                base_dir=tmp_path,
                expected_media_id=old_comp.media_id,
            )
        with pytest.raises(CompartmentError, match="recreated or replaced"):
            remove_compartment_secret(
                "recreated",
                "NEW_KEY",
                base_dir=tmp_path,
                expected_media_id=old_comp.media_id,
            )
        assert load_compartment("recreated", base_dir=tmp_path).media_id == new_comp.media_id
        assert load_compartment_secrets("recreated", base_dir=tmp_path) == {"NEW_KEY": "new_val"}

    @pytest.mark.asyncio
    async def test_inspector_secrets_tab_rejects_stale_edit_after_recreate(self, tmp_path):
        from textual.widgets import Input, TabbedContent
        from bui.manager.app import CompartmentManagerApp

        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir(mode=0o700)
        old_comp = create_compartment("web", policy="ai-cli", base_dir=comp_root)
        set_compartment_secret("web", "K", "v1", base_dir=comp_root)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            app.screen.query_one("#inspector-tabs", TabbedContent).active = "tab-secrets"
            await pilot.pause()

            # Recreate the compartment behind the open Inspector.
            destroy_compartment("web", base_dir=comp_root)
            new_comp = create_compartment("web", policy="untrusted", base_dir=comp_root)
            assert new_comp.media_id != old_comp.media_id

            await pilot.click("#btn-add-secret")
            await pilot.pause()
            app.screen.query_one("#secret-key-input", Input).value = "STALE"
            app.screen.query_one("#secret-value-input", Input).value = "nope"
            await pilot.click("#secret-ok-btn")
            await pilot.pause()

            assert "recreated or replaced" in str(app.screen.query_one("#inspector-status").render())
            assert load_compartment_secrets("web", base_dir=comp_root) == {}

    def test_keyring_metadata_write_oserror_normalized_at_prepare_and_commit_phases(
        self, tmp_path, monkeypatch, capsys
    ):
        """Regression (#264): metadata OSError surfaces as CompartmentError (CLI exit 1) at both phases."""
        import io
        from bui.cli.secrets import handle_secret_command
        from bui.core.compartments import secrets as secrets_mod
        from bui.core.compartments.secrets import KeyringStatus, journal, keyring_backend

        store: dict[tuple[str, str], str] = {}
        create_compartment("metaerr", policy="ai-cli", secrets_backend="plaintext", base_dir=tmp_path)

        monkeypatch.setattr(
            journal,
            "detect_keyring_status",
            lambda: KeyringStatus(
                available=True,
                ready=True,
                locked=False,
                tool_path="/usr/bin/secret-tool",
                reason="fake keyring ready",
            ),
        )
        monkeypatch.setattr(
            journal,
            "_keyring_store",
            lambda media_id, _name, key, value: store.__setitem__((media_id, key), value),
        )
        lookup_fn = lambda media_id, key: store.get((media_id, key))
        monkeypatch.setattr(journal, "_keyring_lookup", lookup_fn)
        monkeypatch.setattr(keyring_backend, "_keyring_lookup", lookup_fn)
        monkeypatch.setattr(
            journal,
            "_keyring_clear",
            lambda media_id, key: store.pop((media_id, key), None),
        )

        # Switch compartment to keyring backend
        secrets_mod.migrate_compartment_secrets("metaerr", "keyring", base_dir=tmp_path)

        # 1. Commit-phase OSError from _persist_compartment_meta -> clean SystemExit(1) + rollback
        real_persist = journal._persist_compartment_meta
        calls = {"n": 0}

        def fail_on_commit(comp, *, base_dir=None):
            calls["n"] += 1
            if calls["n"] == 2:
                raise OSError("simulated commit write failure")
            return real_persist(comp, base_dir=base_dir)

        monkeypatch.setattr(journal, "_persist_compartment_meta", fail_on_commit)
        monkeypatch.setattr("sys.stdin", io.StringIO("secret123\n"))
        with pytest.raises(SystemExit) as exc_commit:
            handle_secret_command(["set", "metaerr", "API_KEY", "--stdin"], base_dir=tmp_path)
        assert exc_commit.value.code == 1
        err_commit = capsys.readouterr().err
        assert "simulated commit write failure" in err_commit
        assert store == {}

        # 2. Prepare-phase OSError from atomic_write_json inside _persist_compartment_meta -> clean SystemExit(1)
        monkeypatch.setattr(journal, "_persist_compartment_meta", real_persist)
        monkeypatch.setattr(
            journal,
            "atomic_write_json",
            lambda *_a, **_kw: (_ for _ in ()).throw(OSError("simulated prepare write failure")),
        )
        monkeypatch.setattr("sys.stdin", io.StringIO("secret123\n"))
        with pytest.raises(SystemExit) as exc_prep:
            handle_secret_command(["set", "metaerr", "API_KEY", "--stdin"], base_dir=tmp_path)
        assert exc_prep.value.code == 1
        err_prep = capsys.readouterr().err
        assert "simulated prepare write failure" in err_prep
        assert store == {}


class TestPlaintextConsentSecretsEnvAndHomeCloneWarning:
    """Plaintext consent gate, secrets.env open hardening, secret_keys validation, and clone warning (#384)."""

    def test_first_plaintext_secret_requires_consent_and_fails_closed_non_interactively(
        self, tmp_path, monkeypatch, capsys
    ):
        from bui.cli.secrets import handle_secret_command
        from bui.core.compartments import create_compartment, load_compartment_secrets

        create_compartment("plainbox", policy="ai-cli", base_dir=tmp_path)
        monkeypatch.setenv("MY_TOK", "tok-val-1")

        with (
            patch("bui.cli.secrets.sys.stdin.isatty", return_value=False),
            pytest.raises(SystemExit) as exc,
        ):
            handle_secret_command(
                ["set", "plainbox", "API_KEY", "--from-env", "MY_TOK"],
                base_dir=tmp_path,
            )
        assert exc.value.code == 1
        assert "allow-plaintext" in capsys.readouterr().err
        assert load_compartment_secrets("plainbox", base_dir=tmp_path) == {}

        handle_secret_command(
            ["set", "plainbox", "API_KEY", "--from-env", "MY_TOK", "--allow-plaintext"],
            base_dir=tmp_path,
        )
        assert load_compartment_secrets("plainbox", base_dir=tmp_path) == {"API_KEY": "tok-val-1"}

    def test_empty_0600_secrets_env_still_requires_plaintext_consent_and_symlinked_home_refused_384(
        self, tmp_path, monkeypatch, capsys
    ):
        """#384: Pre-existing empty 0600 secrets.env still triggers first-plaintext consent; symlinked <comp>/home is refused."""
        from bui.cli.secrets import handle_secret_command
        from bui.core import launch
        from bui.core.compartments import (
            CompartmentError,
            create_compartment,
            load_compartment_secrets,
            save_compartment,
        )
        from bui.core.compartments.secrets import get_secrets_path

        # 1. Pre-existing empty 0600 secrets.env MUST still require consent non-interactively
        create_compartment("emptyplain", policy="ai-cli", base_dir=tmp_path)
        sec_path = get_secrets_path("emptyplain", base_dir=tmp_path)
        sec_path.write_text("", encoding="utf-8")
        os.chmod(sec_path, 0o600)
        monkeypatch.setenv("SYNTH_KEY", "synth-empty-store-val")

        with (
            patch("bui.cli.secrets.sys.stdin.isatty", return_value=False),
            pytest.raises(SystemExit) as exc,
        ):
            handle_secret_command(
                ["set", "emptyplain", "API_KEY", "--from-env", "SYNTH_KEY"],
                base_dir=tmp_path,
            )
        assert exc.value.code == 1
        assert "allow-plaintext" in capsys.readouterr().err
        assert load_compartment_secrets("emptyplain", base_dir=tmp_path) == {}

        # Explicit --allow-plaintext opts in cleanly
        handle_secret_command(
            ["set", "emptyplain", "API_KEY", "--from-env", "SYNTH_KEY", "--allow-plaintext"],
            base_dir=tmp_path,
        )
        assert load_compartment_secrets("emptyplain", base_dir=tmp_path) == {
            "API_KEY": "synth-empty-store-val"
        }

        # 2. Replacing <compartment>/home with a dir-symlink, dangling symlink, or
        #    file-target symlink MUST be refused as CompartmentError (never unhandled FileExistsError)
        from bui.core.default_profiles import ensure_profiles_initialized

        policies_dir = tmp_path / "policies"
        ensure_profiles_initialized(policies_dir)
        policy_file = policies_dir / "untrusted.json"
        comp = create_compartment("symhome", policy=str(policy_file), base_dir=tmp_path)
        outside = tmp_path / "outside-home"
        outside.mkdir(mode=0o700)
        outside_file = tmp_path / "outside-file.txt"
        outside_file.write_text("x", encoding="utf-8")
        dangling_target = tmp_path / "does-not-exist-target"
        home_dir = comp.get_home_dir(tmp_path)
        home_dir.rmdir()

        for target in (outside, dangling_target, outside_file):
            if home_dir.is_symlink() or home_dir.exists():
                home_dir.unlink()
            home_dir.symlink_to(target)
            comp.description = "should-not-save"
            with pytest.raises(CompartmentError, match="symlink"):
                save_compartment(comp, base_dir=tmp_path)

            with pytest.raises(CompartmentError, match="symlink"):
                launch.run_compartment_command(
                    "symhome",
                    ["/bin/true"],
                    base_dir=tmp_path,
                    no_secrets=True,
                    bind_cwd=False,
                    quiet=True,
                )

    @pytest.mark.asyncio
    async def test_manager_secrets_tab_empty_store_and_stale_backend_consent_384(
        self, tmp_path, monkeypatch
    ):
        """#384: Manager SecretsTab requires plaintext consent on empty 0600 secrets.env AND
        checks live on-disk backend (preventing bypass after keyring->plaintext migration and
        bogus prompt after plaintext->keyring migration)."""
        from textual.widgets import Input, TabbedContent

        from bui.core.compartments import secrets as secrets_mod
        from bui.core.compartments.secrets import get_secrets_path
        from bui.manager.app import CompartmentManagerApp
        from bui.manager.modals import ConfirmActionModal
        from helpers.secrets import install_fake_keyring

        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir(mode=0o700)

        # Fake keyring backend for migration tests (reuses shared helper)
        install_fake_keyring(monkeypatch)

        # 1. Pre-existing empty 0600 secrets.env -> Cancel refuses, Confirm writes
        create_compartment("emptybox", policy="ai-cli", secrets_backend="plaintext", base_dir=comp_root)
        sec_path = get_secrets_path("emptybox", base_dir=comp_root)
        sec_path.write_text("", encoding="utf-8")
        os.chmod(sec_path, 0o600)

        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            app.screen.query_one("#inspector-tabs", TabbedContent).active = "tab-secrets"
            await pilot.pause()

            # 1a. Refusal (Cancel) leaves store empty
            await pilot.click("#btn-add-secret")
            await pilot.pause()
            app.screen.query_one("#secret-key-input", Input).value = "FIRST_KEY"
            app.screen.query_one("#secret-value-input", Input).value = "val-1"
            await pilot.click("#secret-ok-btn")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmActionModal)
            await pilot.click("#confirm-cancel-btn")
            await pilot.pause()
            assert load_compartment_secrets("emptybox", base_dir=comp_root) == {}

            # 1b. Explicit opt-in (Confirm) writes secret
            await pilot.click("#btn-add-secret")
            await pilot.pause()
            app.screen.query_one("#secret-key-input", Input).value = "FIRST_KEY"
            app.screen.query_one("#secret-value-input", Input).value = "val-1"
            await pilot.click("#secret-ok-btn")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmActionModal)
            await pilot.click("#confirm-ok-btn")
            await pilot.pause()
            assert load_compartment_secrets("emptybox", base_dir=comp_root) == {"FIRST_KEY": "val-1"}

            # Remove key so store is empty again, then test BOTH live-backend drift directions:
            remove_compartment_secret("emptybox", "FIRST_KEY", base_dir=comp_root)

            # 2. Cached tab shows keyring, disk migrated keyring -> plaintext with 0 keys:
            #    MUST STILL show ConfirmActionModal (no consent bypass!).
            secrets_mod.migrate_compartment_secrets("emptybox", "keyring", base_dir=comp_root)
            from bui.manager.tabs.secrets import SecretsTab

            tab = app.screen.query_one(SecretsTab)
            tab.render_secrets()
            await pilot.pause()
            assert tab._backend == "keyring"
            # Behind Inspector's back, migrate back to plaintext
            secrets_mod.migrate_compartment_secrets("emptybox", "plaintext", base_dir=comp_root)

            await pilot.click("#btn-add-secret")
            await pilot.pause()
            app.screen.query_one("#secret-key-input", Input).value = "DRIFT_KEY"
            app.screen.query_one("#secret-value-input", Input).value = "val-2"
            await pilot.click("#secret-ok-btn")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmActionModal)
            await pilot.click("#confirm-cancel-btn")
            await pilot.pause()
            assert load_compartment_secrets("emptybox", base_dir=comp_root) == {}

            # 3. Cached tab shows plaintext, disk migrated plaintext -> keyring:
            #    MUST NOT show a bogus plaintext consent modal; writes directly to keyring.
            tab.render_secrets()
            await pilot.pause()
            assert tab._backend == "plaintext"
            secrets_mod.migrate_compartment_secrets("emptybox", "keyring", base_dir=comp_root)

            await pilot.click("#btn-add-secret")
            await pilot.pause()
            app.screen.query_one("#secret-key-input", Input).value = "KR_KEY"
            app.screen.query_one("#secret-value-input", Input).value = "val-3"
            await pilot.click("#secret-ok-btn")
            await pilot.pause()
            assert not isinstance(app.screen, ConfirmActionModal)
            assert load_compartment_secrets("emptybox", base_dir=comp_root) == {"KR_KEY": "val-3"}

    def test_secrets_env_rejects_symlink_permissive_mode_and_nul(self, tmp_path):
        from bui.core.compartments import CompartmentError, create_compartment
        from bui.core.compartments.secrets import get_secrets_path, load_compartment_secrets

        create_compartment("secbox", policy="ai-cli", base_dir=tmp_path)
        sec_path = get_secrets_path("secbox", base_dir=tmp_path)

        sec_path.write_text("API_KEY='abc'\n", encoding="utf-8")
        os.chmod(sec_path, 0o644)
        with pytest.raises(CompartmentError, match="insecure permissions"):
            load_compartment_secrets("secbox", base_dir=tmp_path)

        sec_path.write_bytes(b"API_KEY='ab\x00c'\n")
        os.chmod(sec_path, 0o600)
        with pytest.raises(CompartmentError, match="NUL"):
            load_compartment_secrets("secbox", base_dir=tmp_path)

        sec_path.unlink()
        target = tmp_path / "real-secret"
        target.write_text("API_KEY='abc'\n", encoding="utf-8")
        os.chmod(target, 0o600)
        sec_path.symlink_to(target)
        with pytest.raises(CompartmentError, match="symlink"):
            load_compartment_secrets("secbox", base_dir=tmp_path)

    def test_compartment_rejects_invalid_secret_keys_and_clone_warns_on_nonempty_home(
        self, tmp_path, capsys
    ):
        from bui.cli.compartments import handle_compartment_command
        from bui.core.compartments import create_compartment
        from bui.core.compartments.model import Compartment, CompartmentValidationError

        for bad_key in ("PATH", "LD_PRELOAD", "BAD-KEY", "123BAD", "KEY\nINJECT"):
            with pytest.raises(CompartmentValidationError):
                Compartment(name="demo", policy="untrusted", secret_keys=[bad_key])

        comp = create_compartment("srcbox", policy="ai-cli", base_dir=tmp_path)
        (comp.get_home_dir(tmp_path) / "cookies.sqlite").write_text("session", encoding="utf-8")

        handle_compartment_command(["clone", "srcbox", "dstbox"], base_dir=tmp_path)
        err = capsys.readouterr().err
        assert "cookies" in err.lower() or "token" in err.lower()
