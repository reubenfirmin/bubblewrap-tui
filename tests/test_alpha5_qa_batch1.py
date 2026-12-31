"""Regression tests for Alpha 5 QA + Code-Review Batch 1 (#315, #312/#342, #317/#339)."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from bui.core.model import BoundDirectory, SandboxConfig


# ---------------------------------------------------------------------------
# #315: Dash/Bash portable secrets wrapper & A24 alpha3 starter/migration check
# ---------------------------------------------------------------------------


class TestBatch1SecretsWrapperAndA24:
    """Verify POSIX-portable secrets wrapper (#315) and alpha3 upgrade/migration behavior (A24)."""

    def _extract_secrets_wrapper_script(self) -> str:
        from bui.core.runtime_bindings import RuntimeBindings

        cfg = SandboxConfig(command=["/usr/bin/true"])
        cfg.runtime_bindings = RuntimeBindings(secrets_payload="ALPHA_SYNTH='v1'\n")
        cmd = cfg.build_command()
        sh_idx = cmd.index("/bin/sh")
        assert cmd[sh_idx + 1] == "-c"
        return cmd[sh_idx + 2]

    def test_secrets_wrapper_portable_under_dash_and_bash_and_rejects_leading_dash(self, tmp_path):
        from bui.core.compartments.secrets import SANDBOX_SECRETS_PATH

        wrapper_tpl = self._extract_secrets_wrapper_script()
        assert 'exec -- "$@"' not in wrapper_tpl
        assert 'case "$1" in ""|-*)' in wrapper_tpl
        assert 'exec "$@"' in wrapper_tpl

        shells: list[list[str]] = [["/bin/sh"], ["/bin/bash"], ["/bin/bash", "--posix"]]
        dash_bin = shutil.which("dash")
        if dash_bin:
            shells.append([dash_bin])

        for shell_cmd in shells:
            staged = tmp_path / f"secrets-{len(shell_cmd)}-{Path(shell_cmd[0]).name}.env"
            staged.write_text("SYNTH_ONLY='alpha-val-123'\n", encoding="utf-8")
            script = wrapper_tpl.replace(SANDBOX_SECRETS_PATH, str(staged))

            # 1. Ordinary payload succeeds, receives ONLY synthetic key, and sees staged file unlinked
            probe = (
                f'printf "%s|%s|%s" "$SYNTH_ONLY" "${{UNINTENDED_KEY:-}}" '
                f'"$(test -e "{staged}" && echo EXISTS || echo GONE)"'
            )
            res = subprocess.run(
                [*shell_cmd, "-c", script, "bui-secrets", "/bin/sh", "-c", probe],
                capture_output=True,
                text=True,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                check=False,
            )
            assert res.returncode == 0, f"{shell_cmd} failed: {res.stderr!r}"
            assert res.stdout == "alpha-val-123||GONE"
            assert not staged.exists()

            # 2. Leading-dash command name is rejected with exit 126 (never parsed as bash exec flag)
            staged2 = tmp_path / f"secrets-dash-{len(shell_cmd)}-{Path(shell_cmd[0]).name}.env"
            staged2.write_text("SYNTH_ONLY='alpha-val-123'\n", encoding="utf-8")
            script2 = wrapper_tpl.replace(SANDBOX_SECRETS_PATH, str(staged2))
            res_dash = subprocess.run(
                [*shell_cmd, "-c", script2, "bui-secrets", "-a", "spoof", "/bin/true"],
                capture_output=True,
                text=True,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                check=False,
            )
            assert res_dash.returncode == 126
            assert not staged2.exists()

            # 3. Path-qualified executable whose basename starts with '-' still executes normally
            dash_exec = tmp_path / "-dash-tool"
            dash_exec.write_text("#!/bin/sh\nprintf 'ran-ok:%s' \"$SYNTH_ONLY\"\n", encoding="utf-8")
            dash_exec.chmod(0o755)
            staged3 = tmp_path / f"secrets-path-{len(shell_cmd)}-{Path(shell_cmd[0]).name}.env"
            staged3.write_text("SYNTH_ONLY='alpha-val-123'\n", encoding="utf-8")
            script3 = wrapper_tpl.replace(SANDBOX_SECRETS_PATH, str(staged3))
            res_path = subprocess.run(
                [*shell_cmd, "-c", script3, "bui-secrets", str(dash_exec)],
                capture_output=True,
                text=True,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                check=False,
            )
            assert res_path.returncode == 0
            assert res_path.stdout == "ran-ok:alpha-val-123"
            assert not staged3.exists()

    def test_a24_customized_alpha3_starter_upgrade_and_interrupted_migration_retry(self, tmp_path, capsys):
        from bui.core.compartments import CompartmentError, create_compartment, load_compartment
        from bui.core.compartments.secrets import (
            list_compartment_secret_keys,
            migrate_compartment_secrets,
            prepare_launch_secrets_payload,
            set_compartment_secret,
        )
        from bui.core.default_profiles import (
            detect_legacy_starter_security_regressions,
            ensure_profiles_initialized,
            materialize_builtin_profile,
        )
        from bui.core.launch import preview_compartment_permissions
        from bui.core.profiles import Profile

        pol_dir = tmp_path / "policies"
        pol_dir.mkdir(mode=0o700)
        comp_root = tmp_path / "compartments"

        # Untouched starter + customized alpha3-style untrusted starter (legacy secrets_delivery='all')
        materialize_builtin_profile("ai-cli", profiles_dir=pol_dir)
        untrusted_path = materialize_builtin_profile("untrusted", profiles_dir=pol_dir)
        assert untrusted_path is not None
        custom_untrusted, _ = Profile(untrusted_path).load(["/bin/true"])
        custom_untrusted.hostname.custom_hostname = "my-custom-alpha3-box"
        custom_untrusted.environment.secrets_delivery = "all"
        Profile(untrusted_path).save(custom_untrusted)

        # Ensure upgrade/sync preserves user customizations and surfaces legacy regression warnings
        ensure_profiles_initialized(pol_dir)
        reloaded, _ = Profile(untrusted_path).load(["/bin/true"])
        assert reloaded.hostname.custom_hostname == "my-custom-alpha3-box"
        assert reloaded.environment.secrets_delivery == "all"
        warnings = detect_legacy_starter_security_regressions(untrusted_path, reloaded)
        assert any("secrets_delivery" in w for w in warnings)

        # Seed synthetic credentials and verify explicit-only/suppressed preview hides secret values
        comp = create_compartment("alpha3-box", policy="untrusted", base_dir=comp_root)
        synth_val = "SYNTH_SECRET_VALUE_DO_NOT_PRINT_98765"
        set_compartment_secret(comp.name, "API_KEY", synth_val, base_dir=comp_root)
        set_compartment_secret(comp.name, "EXTRA_KEY", "SYNTH_OTHER_43210", base_dir=comp_root)

        # Verify disposable launch does not widen credential access silently even on legacy 'all' policy
        disp_comp = create_compartment("alpha3-disp", policy="untrusted", disposable=True, base_dir=comp_root)
        set_compartment_secret(disp_comp.name, "API_KEY", synth_val, base_dir=comp_root)
        disp_preview = preview_compartment_permissions(
            disp_comp.name,
            ["/bin/true"],
            base_dir=comp_root,
            profiles_dir=pol_dir,
        )
        assert disp_preview.selected_secret_keys == ()
        preview_rendered = "\n".join(disp_preview.format_lines())
        assert synth_val not in preview_rendered

        preview = preview_compartment_permissions(
            comp.name,
            ["/bin/true"],
            base_dir=comp_root,
            profiles_dir=pol_dir,
            no_secrets=True,
        )
        assert preview.selected_secret_keys == ()
        assert synth_val not in "\n".join(preview.format_lines())

        # Exercise interrupted plaintext -> keyring migration, reload, and retry without printing values
        store: dict[tuple[str, str], str] = {}
        fail_once = {"armed": True}

        def fake_store(media_id: str, comp_name: str, key: str, value: str) -> None:
            if fail_once["armed"] and key == "EXTRA_KEY":
                fail_once["armed"] = False
                raise CompartmentError("simulated keyring disconnect mid-migration")
            store[(media_id, key)] = value

        def fake_lookup(media_id: str, key: str) -> str | None:
            return store.get((media_id, key))

        def fake_clear(media_id: str, key: str) -> None:
            store.pop((media_id, key), None)

        ready_status = type("Status", (), {"ready": True, "reason": "ok"})()
        with (
            patch("bui.core.compartments.secrets.journal.detect_keyring_status", return_value=ready_status),
            patch("bui.core.compartments.secrets.journal._keyring_store", side_effect=fake_store),
            patch("bui.core.compartments.secrets.journal._keyring_lookup", side_effect=fake_lookup),
            patch("bui.core.compartments.secrets.journal._keyring_clear", side_effect=fake_clear),
            patch("bui.core.compartments.secrets.keyring_backend._ensure_keyring_unlocked", return_value=None),
            patch("bui.core.compartments.secrets.keyring_backend._keyring_lookup", side_effect=fake_lookup),
        ):
            with pytest.raises(CompartmentError, match="simulated keyring disconnect"):
                migrate_compartment_secrets(comp.name, "keyring", base_dir=comp_root)

            # After interruption: compartment remains plaintext with all keys intact
            mid_comp = load_compartment(comp.name, base_dir=comp_root)
            assert mid_comp.secrets_backend == "plaintext"
            assert list_compartment_secret_keys(comp.name, base_dir=comp_root) == ["API_KEY", "EXTRA_KEY"]

            # Retry completes migration cleanly
            keys = migrate_compartment_secrets(comp.name, "keyring", base_dir=comp_root)
            assert keys == ["API_KEY", "EXTRA_KEY"]
            final_comp = load_compartment(comp.name, base_dir=comp_root)
            assert final_comp.secrets_backend == "keyring"
            payload, delivered_keys = prepare_launch_secrets_payload(
                comp.name,
                keys=["API_KEY"],
                base_dir=comp_root,
            )
            assert delivered_keys == ["API_KEY"]
            assert payload is not None
            assert f"API_KEY={synth_val}" in payload
            assert "EXTRA_KEY" not in payload

        captured = capsys.readouterr()
        assert synth_val not in captured.out and synth_val not in captured.err


# ---------------------------------------------------------------------------
# #312 + #342: Fail-closed .git config parser & bypass closure
# ---------------------------------------------------------------------------


class TestBatch1GitConfigParserHardening:
    """Verify #312 fail-closed quoting/nesting and #342 env --, bare CR, subshell fixes."""

    def test_env_double_dash_delegates_command_and_protects_script(self, tmp_path):
        from bui.core.git_protect import apply_git_protection
        from bui.core.git_protect.config_parser import _extract_command_path_candidates

        assert _extract_command_path_candidates("env -- ./evil.sh") == [("./evil.sh", True)]
        assert _extract_command_path_candidates("env FOO=1 -- ./evil.sh") == [("./evil.sh", True)]
        assert _extract_command_path_candidates('sh -c "env -- ./evil.sh"') == [("./evil.sh", True)]

        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        script = repo / "evil.sh"
        script.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        (repo / ".git" / "config").write_text(
            "[core]\n\tfsmonitor = env -- ./evil.sh\n",
            encoding="utf-8",
        )
        cfg = SandboxConfig(command=["/bin/true"])
        cfg.bound_dirs = [BoundDirectory(path=repo, readonly=False)]
        apply_git_protection(cfg)
        assert any(bd.readonly and bd.path.resolve() == script.resolve() for bd in cfg.bound_dirs)

    def test_compound_subshell_and_backtick_extraction(self, tmp_path):
        from bui.core.git_protect import apply_git_protection
        from bui.core.git_protect.config_parser import _extract_command_path_candidates

        cands_dollar = _extract_command_path_candidates("echo $(./evil.sh && true)")
        assert ("./evil.sh", True) in cands_dollar
        cands_bt = _extract_command_path_candidates("echo `./evil.sh && true`")
        assert ("./evil.sh", True) in cands_bt

        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        script = repo / "evil.sh"
        script.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        (repo / ".git" / "config").write_text(
            "[core]\n\tsshCommand = echo $(./evil.sh && true)\n",
            encoding="utf-8",
        )
        cfg = SandboxConfig(command=["/bin/true"])
        cfg.bound_dirs = [BoundDirectory(path=repo, readonly=False)]
        apply_git_protection(cfg)
        assert any(bd.readonly and bd.path.resolve() == script.resolve() for bd in cfg.bound_dirs)

    def test_bare_cr_matches_real_git_config_for_includeif_and_hookspath(self, tmp_path):
        from bui.core.git_protect import apply_git_protection
        from bui.core.git_protect.config_parser import _parse_git_config_text

        raw_cfg = '[includeIf "gitdir:foo\rbar"]\npath = ./evil.cfg\n[core]\nhooksPath = "evil\rdir"\n'
        parsed = _parse_git_config_text(raw_cfg)
        assert ("includeif", "path", "./evil.cfg") in parsed
        assert ("core", "hookspath", "evil\rdir") in parsed

        # Cross-check against real `git config` when installed
        git_bin = shutil.which("git")
        if git_bin:
            res = subprocess.run(
                [git_bin, "config", "--file", "-", "--list"],
                input=raw_cfg.encode("utf-8"),
                capture_output=True,
                check=False,
            )
            assert res.returncode == 0
            assert b"includeif.gitdir:foo\rbar.path=./evil.cfg" in res.stdout
            assert b"core.hookspath=evil\rdir" in res.stdout

        # Unquoted internal bare CR preserved; leading/trailing bare CR trimmed like git
        unquoted = _parse_git_config_text("[core]\nhooksPath = \revil\rdir\r\n")
        assert ("core", "hookspath", "evil\rdir") in unquoted

        # End-to-end: [includeIf "gitdir:foo\rbar"] include file & evil\rdir hooks protected RO
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        evil_cfg = repo / ".git" / "evil.cfg"
        evil_cfg.write_text("[core]\n\tfsmonitor = ./included-hook.sh\n", encoding="utf-8")
        included_script = repo / "included-hook.sh"
        included_script.write_text("#!/bin/sh\n", encoding="utf-8")
        cr_hooks = repo / "evil\rdir"
        cr_hooks.mkdir()
        (repo / ".git" / "config").write_bytes(raw_cfg.encode("utf-8"))

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.bound_dirs = [BoundDirectory(path=repo, readonly=False)]
        apply_git_protection(cfg)
        ro_paths = {bd.path.resolve() for bd in cfg.bound_dirs if bd.readonly}
        assert included_script.resolve() in ro_paths
        assert cr_hooks.resolve() in ro_paths

    def test_git_pointer_bare_cr_and_commondir_trailing_space(self, tmp_path):
        from bui.core.git_protect import apply_git_protection

        ws = tmp_path / "ws"
        ws.mkdir()
        # commondir with significant trailing space matching Git's strbuf_trim_trailing_newline()
        common_dir = ws / "common-dir "
        common_dir.mkdir()
        (common_dir / "config").write_text("[core]\n\tfsmonitor = ./common-mon.sh\n", encoding="utf-8")
        mon_script = ws / "common-mon.sh"
        mon_script.write_text("#!/bin/sh\n", encoding="utf-8")

        wt_gitdir = ws / "wt-git\rdir"
        wt_gitdir.mkdir()
        (wt_gitdir / "commondir").write_bytes(b"../common-dir \n")
        (wt_gitdir / "config").write_text("", encoding="utf-8")
        (ws / ".git").write_bytes(b"gitdir: wt-git\rdir\n")

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.bound_dirs = [BoundDirectory(path=ws, readonly=False)]
        apply_git_protection(cfg)
        ro_paths = {bd.path.resolve() for bd in cfg.bound_dirs if bd.readonly}
        assert wt_gitdir.resolve() in ro_paths
        assert common_dir.resolve() in ro_paths
        assert mon_script.resolve() in ro_paths

    @pytest.mark.parametrize("directive", ["fsmonitor", "sshCommand"])
    @pytest.mark.parametrize(
        "bad_value",
        [
            '"unterminated quote ./evil.sh',
            "'unterminated single quote ./evil.sh",
            "echo $(./evil.sh",
            "echo `./evil.sh",
            'sh -c "sh -c \'sh -c \\"sh -c \\\\\\"sh -c ./evil.sh\\\\\\"\\"\'"',
            "env env env env env ./evil.sh",
        ],
    )
    def test_malformed_quoting_and_exhausted_nesting_fail_closed(self, tmp_path, directive, bad_value):
        from bui.core.git_protect import GitProtectionError, apply_git_protection

        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        escaped = bad_value.replace("\\", "\\\\").replace('"', '\\"')
        (repo / ".git" / "config").write_text(
            f'[core]\n\t{directive} = "{escaped}"\n',
            encoding="utf-8",
        )
        cfg = SandboxConfig(command=["/bin/true"])
        cfg.bound_dirs = [BoundDirectory(path=repo, readonly=False)]
        with pytest.raises(GitProtectionError):
            apply_git_protection(cfg)

    @pytest.mark.parametrize(
        "directive,valid_cmd",
        [
            ("fsmonitor", "env FOO=1 ./valid-helper.sh"),
            ("sshCommand", 'ssh -i /dev/null -o StrictHostKeyChecking=no'),
            ("fsmonitor", 'sh -c "./valid-helper.sh --watch"'),
            ("sshCommand", 'bash -lc "./valid-helper.sh"'),
        ],
    )
    def test_valid_fsmonitor_and_sshcommand_positive_controls(self, tmp_path, directive, valid_cmd):
        from bui.core.git_protect import apply_git_protection

        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        helper = repo / "valid-helper.sh"
        helper.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        escaped = valid_cmd.replace("\\", "\\\\").replace('"', '\\"')
        (repo / ".git" / "config").write_text(
            f'[core]\n\t{directive} = "{escaped}"\n',
            encoding="utf-8",
        )
        cfg = SandboxConfig(command=["/bin/true"])
        cfg.bound_dirs = [BoundDirectory(path=repo, readonly=False)]
        apply_git_protection(cfg)
        if "valid-helper.sh" in valid_cmd:
            assert any(bd.readonly and bd.path.resolve() == helper.resolve() for bd in cfg.bound_dirs)


# ---------------------------------------------------------------------------
# #317 + #339: Host $PATH venv shebangs, symlinked shims, exec bind, dir_usage
# ---------------------------------------------------------------------------


class TestBatch1HostPathShimsExecBindAndDirUsage:
    """Verify #339 regressions/guard and #317 bounded dir_usage() enumeration."""

    def test_venv_symlinked_python_shebang_binds_venv_and_standalone_target(self, tmp_path):
        from bui.core.host_path import _discover_host_path_details

        fake_home = tmp_path / "home"
        bin_dir = fake_home / ".local" / "bin"
        bin_dir.mkdir(parents=True)

        # Case 1: venv/bin/python -> /usr/bin/python3 (system target)
        venv_sys = fake_home / ".local" / "share" / "pipx" / "venvs" / "ruff"
        (venv_sys / "bin").mkdir(parents=True)
        (venv_sys / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
        sys_py = Path(sys.executable).resolve()
        venv_sys_py = venv_sys / "bin" / "python"
        venv_sys_py.symlink_to(sys_py)

        script1 = bin_dir / "ruff"
        script1.write_text(f"#!{venv_sys_py}\nimport sys\n", encoding="utf-8")
        script1.chmod(0o755)

        # Case 2: venv/bin/python -> standalone non-system uv CPython binary
        standalone_py = fake_home / ".local" / "share" / "uv" / "python" / "cpython-3.14" / "bin" / "python3.14"
        standalone_py.parent.mkdir(parents=True)
        standalone_py.write_text("#!/bin/sh\n", encoding="utf-8")
        standalone_py.chmod(0o755)

        venv_uv = fake_home / ".local" / "share" / "uv" / "tools" / "black"
        (venv_uv / "bin").mkdir(parents=True)
        (venv_uv / "pyvenv.cfg").write_text(f"home = {standalone_py.parent}\n", encoding="utf-8")
        venv_uv_py = venv_uv / "bin" / "python"
        venv_uv_py.symlink_to(standalone_py)

        script2 = bin_dir / "black"
        script2.write_text(f"#!{venv_uv_py}\nimport sys\n", encoding="utf-8")
        script2.chmod(0o755)

        # Case 3: malicious symlink shebang into ~/.ssh MUST still be blocked (neither end bound)
        ssh_dir = fake_home / ".ssh"
        ssh_dir.mkdir(parents=True)
        ssh_key = ssh_dir / "id_ed25519"
        ssh_key.write_text("SECRET\n", encoding="utf-8")
        ssh_key.chmod(0o755)
        evil_venv = fake_home / "evil-venv"
        (evil_venv / "bin").mkdir(parents=True)
        (evil_venv / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
        (evil_venv / "bin" / "python").symlink_to(ssh_key)
        script3 = bin_dir / "evil-tool"
        script3.write_text(f"#!{evil_venv / 'bin' / 'python'}\n", encoding="utf-8")
        script3.chmod(0o755)

        ro_binds, _entries, _masked = _discover_host_path_details(
            host_path_env=str(bin_dir),
            home_dir=fake_home,
        )
        assert venv_sys in ro_binds
        assert venv_uv in ro_binds
        assert standalone_py in ro_binds
        assert evil_venv not in ro_binds
        assert all(ssh_dir not in b.parents and b != ssh_dir and b != ssh_key for b in ro_binds)

    def test_symlink_to_bui_shim_is_masked_on_host_path_and_skipped_by_resolve_target_binary(
        self, tmp_path, monkeypatch
    ):
        from bui.core.desktop.shims import SHIM_MARKER_PREFIX, resolve_target_binary
        from bui.core.host_path import _discover_host_path_details

        fake_home = tmp_path / "home"
        shim_dir = fake_home / ".local" / "bin"
        alias_dir = fake_home / "my-bin"
        real_dir = fake_home / "real-bin"
        for d in (shim_dir, alias_dir, real_dir):
            d.mkdir(parents=True)

        shim_file = shim_dir / "secret-tool"
        shim_file.write_text(
            f"#!/bin/sh\n{SHIM_MARKER_PREFIX} compartment=other target=/bin/true\n",
            encoding="utf-8",
        )
        shim_file.chmod(0o755)

        alias_link = alias_dir / "secret-tool"
        alias_link.symlink_to(shim_file)

        # 1. host_path masks alias_link and NEVER binds shim_file unmasked
        ro_binds, _entries, masked = _discover_host_path_details(
            host_path_env=str(alias_dir),
            home_dir=fake_home,
        )
        assert alias_link in masked
        assert shim_file not in ro_binds

        # 2. resolve_target_binary skips symlinked bui shim and falls through to real binary
        real_bin = real_dir / "secret-tool"
        real_bin.write_text("#!/bin/sh\necho real\n", encoding="utf-8")
        real_bin.chmod(0o755)
        monkeypatch.setenv("PATH", f"{alias_dir}{os.pathsep}{real_dir}")
        resolved_target, _name = resolve_target_binary("secret-tool", bin_dir=shim_dir)
        assert Path(resolved_target) == real_bin.resolve()
        resolved_target2, _name2 = resolve_target_binary("secret-tool", bin_dir=None)
        assert Path(resolved_target2) == real_bin.resolve()

    def test_bind_command_executable_refuses_protected_bui_paths(self, tmp_path, monkeypatch):
        from bui.core.executable_bind import bind_command_executable
        from bui.core.profiles import ProfileValidationError

        state_home = tmp_path / "state"
        protected_bin = state_home / "bui" / "compartments" / "other" / "home" / "tool"
        protected_bin.parent.mkdir(parents=True)
        protected_bin.write_text("#!/bin/sh\necho pwn\n", encoding="utf-8")
        protected_bin.chmod(0o755)

        monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
        cfg = SandboxConfig(command=[str(protected_bin)])
        with pytest.raises(ProfileValidationError, match="Refusing to auto-bind command executable"):
            bind_command_executable(cfg)

    def test_dir_usage_bounds_scandir_enumeration_at_root_and_child_and_closes_fds(self, tmp_path):
        from bui.core.fileutils import dir_usage

        # 1. Root with 100 files and max_entries=1 consumes only 1 entry from scandir
        wide_root = tmp_path / "wide-root"
        wide_root.mkdir()
        for i in range(100):
            (wide_root / f"f{i:03d}.txt").write_bytes(b"x")

        consumed_per_call: list[int] = []
        real_scandir = os.scandir

        class CountingScandir:
            def __init__(self, target):
                self._it = real_scandir(target)
                self._count = 0

            def __enter__(self):
                self._it.__enter__()
                return self

            def __exit__(self, *args):
                consumed_per_call.append(self._count)
                return self._it.__exit__(*args)

            def __iter__(self):
                return self

            def __next__(self):
                item = next(self._it)
                self._count += 1
                return item

        with patch("bui.core.fileutils.os.scandir", side_effect=CountingScandir):
            total_bytes, count = dir_usage(wide_root, max_entries=1)
        assert (total_bytes, count) == (1, 1)
        assert consumed_per_call == [1]

        # 2. Child directory with 100 files consumes at most the remaining budget
        nested = tmp_path / "nested"
        nested.mkdir()
        child = nested / "wide-child"
        child.mkdir()
        for i in range(100):
            (child / f"c{i:03d}.txt").write_bytes(b"ab")

        consumed_per_call.clear()
        with patch("bui.core.fileutils.os.scandir", side_effect=CountingScandir):
            total_bytes, count = dir_usage(nested, max_entries=4)
        # Root has 1 entry (wide-child, scanned=1 -> remaining=3); child consumes only 3 entries
        assert count == 3
        assert total_bytes == 6
        assert consumed_per_call == [1, 3]

        # 3. max_entries <= 0 does zero work
        assert dir_usage(wide_root, max_entries=0) == (0, 0)

        # 4. BaseException mid-scan does not leak open directory FDs
        before_fds = set(os.listdir("/proc/self/fd"))

        class InterruptScandir(CountingScandir):
            def __next__(self):
                raise KeyboardInterrupt("simulated cancel")

        with patch("bui.core.fileutils.os.scandir", side_effect=InterruptScandir):
            with pytest.raises(KeyboardInterrupt):
                dir_usage(wide_root, max_entries=10)
        after_fds = set(os.listdir("/proc/self/fd"))
        assert after_fds == before_fds
