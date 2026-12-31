"""Tests for daily update checks, CLI/TUI upgrade notices, and legacy v0.6.x migration stub."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from bui.core.update_check import (
    BUI_UPGRADE_CMD,
    CACHE_FILENAME,
    UPDATE_CHECK_INTERVAL,
    check_for_update,
    format_update_banner,
    format_update_status_line,
    is_newer_version,
    maybe_check_and_notify,
    parse_version,
    should_skip_update_check,
)


class TestVersionParsing:
    def test_parse_valid_versions(self):
        assert parse_version("0.6.7") == (0, 6, 7)
        assert parse_version("v2.0.0") == (2, 0, 0)
        assert parse_version("  v1.2.3.4 ") == (1, 2, 3, 4)

    def test_parse_rejects_invalid_and_escape_sequences(self):
        assert parse_version("") is None
        assert parse_version("main") is None
        assert parse_version("v2.0.0-beta.1") is None
        assert parse_version("v2.0.0\x1b]52;c;abc\x07") is None
        assert parse_version("2") is None

    def test_is_newer_version(self):
        assert is_newer_version("v2.0.0", "0.6.7") is True
        assert is_newer_version("0.6.8", "0.6.7") is True
        assert is_newer_version("2.0.1", "2.0") is True
        assert is_newer_version("0.6.7", "0.6.7") is False
        assert is_newer_version("v0.6.6", "0.6.7") is False
        assert is_newer_version("not-a-version", "0.6.7") is False


class TestSkipConditions:
    def test_respects_env_opt_out(self):
        assert should_skip_update_check(["ps"], env={"BUI_NO_UPDATE_CHECK": "1"}) is True
        assert should_skip_update_check(["ps"], env={"BUI_NO_UPDATE_CHECK": "true"}) is True
        assert should_skip_update_check(["ps"], env={"BUI_NO_UPDATE_CHECK": "0"}) is False

    def test_skips_machine_readable_and_completion_invocations(self):
        assert should_skip_update_check(["__complete", "1", "bui"], env={}) is True
        assert should_skip_update_check(["completion", "bash"], env={}) is True
        assert should_skip_update_check(["ps", "--json"], env={}) is True
        assert should_skip_update_check(["compartment", "list", "--json"], env={}) is True
        assert should_skip_update_check(["--quiet", "--profile", "untrusted", "--", "ls"], env={}) is True
        assert should_skip_update_check(["--version"], env={}) is True
        assert should_skip_update_check(["--help"], env={}) is True
        assert should_skip_update_check(["-h"], env={}) is True

    def test_does_not_skip_normal_commands_or_sandboxed_json_flag(self):
        assert should_skip_update_check([], env={}) is False
        assert should_skip_update_check(["ps"], env={}) is False
        assert should_skip_update_check(["shell", "work-ai"], env={}) is False
        # --json and --help after '--' belong to the sandboxed command, not bui
        assert should_skip_update_check(["--profile", "ai-cli", "--", "tool", "--json"], env={}) is False
        assert should_skip_update_check(["--profile", "ai-cli", "--", "tool", "--help"], env={}) is False


class TestCacheAndCheck:
    def test_fetches_once_and_caches_for_24h(self, tmp_path):
        calls = 0

        def fake_fetch():
            nonlocal calls
            calls += 1
            return "v2.0.0"

        assert check_for_update("0.6.7", cache_dir=tmp_path, now=1000.0, fetch_fn=fake_fetch) == "2.0.0"
        assert calls == 1

        # Subsequent call within 24h reads cache without fetching again and still notifies
        assert check_for_update("0.6.7", cache_dir=tmp_path, now=2000.0, fetch_fn=fake_fetch) == "2.0.0"
        assert calls == 1

        # Once upgraded to 2.0.0, cached 2.0.0 no longer triggers banner
        assert check_for_update("2.0.0", cache_dir=tmp_path, now=2500.0, fetch_fn=fake_fetch) is None
        assert calls == 1

        # After 24h, fetches again
        assert (
            check_for_update(
                "2.0.0",
                cache_dir=tmp_path,
                now=1000.0 + UPDATE_CHECK_INTERVAL + 1.0,
                fetch_fn=lambda: "v2.1.0",
            )
            == "2.1.0"
        )

    def test_offline_failure_records_timestamp_so_subsequent_calls_do_not_stall(self, tmp_path):
        calls = 0

        def failing_fetch():
            nonlocal calls
            calls += 1
            return None

        assert check_for_update("0.6.7", cache_dir=tmp_path, now=5000.0, fetch_fn=failing_fetch) is None
        assert calls == 1
        assert (tmp_path / CACHE_FILENAME).exists()

        # Within 24h, does not re-attempt failing network fetch
        assert check_for_update("0.6.7", cache_dir=tmp_path, now=5100.0, fetch_fn=failing_fetch) is None
        assert calls == 1

    def test_cache_file_has_private_permissions(self, tmp_path):
        check_for_update("0.6.7", cache_dir=tmp_path, now=1000.0, fetch_fn=lambda: "v2.0.0")
        cache_file = tmp_path / CACHE_FILENAME
        assert (cache_file.stat().st_mode & 0o777) == 0o600
        data = json.loads(cache_file.read_text(encoding="utf-8"))
        assert data["latest_version"] == "2.0.0"


class TestBannerFormattingAndCli:
    def test_banner_and_status_line_content(self):
        banner = format_update_banner("0.6.7", "2.0.0")
        assert "Upgrade available: v0.6.7 -> v2.0.0" in banner
        assert "uv tool install --force bubblewrap-tui==2.0.0" in banner
        assert "releases/latest" in banner

        status = format_update_status_line("0.6.7", "2.0.0")
        assert "Upgrade available: v0.6.7 -> v2.0.0" in status
        assert "uv tool install --force bubblewrap-tui==2.0.0" in status

    def test_maybe_check_and_notify_writes_to_stream(self, tmp_path):
        buf = io.StringIO()
        ver = maybe_check_and_notify(
            "0.6.7",
            ["ps"],
            stream=buf,
            cache_dir=tmp_path,
            env={},
            fetch_fn=lambda: "v2.0.0",
        )
        assert ver == "2.0.0"
        assert "Upgrade available: v0.6.7 -> v2.0.0" in buf.getvalue()
        assert BUI_UPGRADE_CMD in buf.getvalue()

    def test_cli_main_prints_banner_to_stderr_not_stdout(self, tmp_path, monkeypatch, capsys):
        import bui.cli as cli_mod

        monkeypatch.delenv("BUI_NO_UPDATE_CHECK", raising=False)
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
        monkeypatch.setattr(sys, "argv", ["bui", "ps"])

        with (
            patch.object(cli_mod, "maybe_run_first_run_setup", return_value=True),
            patch("bui.core.desktop.ensure_manager_desktop_entry"),
            patch.object(cli_mod, "handle_ps_command", side_effect=lambda _a: print("no running instances")),
            patch("bui.core.update_check._fetch_latest_release_tag", return_value="99.0.0"),
        ):
            with pytest.raises(SystemExit) as exc:
                cli_mod.main()
            assert exc.value.code == 0

        captured = capsys.readouterr()
        assert "Upgrade available:" in captured.err
        assert BUI_UPGRADE_CMD in captured.err
        assert "Upgrade available:" not in captured.out

    def test_cli_is_tui_invocation_classification(self):
        from bui.cli import _is_tui_invocation

        assert _is_tui_invocation([]) is True
        assert _is_tui_invocation(["--refresh", "5"]) is True
        assert _is_tui_invocation(["profile"]) is True
        assert _is_tui_invocation(["profile", "browser"]) is True
        assert _is_tui_invocation(["--", "bash"]) is True

        assert _is_tui_invocation(["profile", "list"]) is False
        assert _is_tui_invocation(["ps"]) is False
        assert _is_tui_invocation(["shell", "work-ai"]) is False
        assert _is_tui_invocation(["--profile", "untrusted", "--", "bash"]) is False
        assert _is_tui_invocation(["--compartment", "work-ai", "--", "bash"]) is False
        assert _is_tui_invocation(["--help"]) is False


@pytest.mark.asyncio
async def test_manager_app_displays_update_notice_in_status_bar(tmp_path):
    from textual.widgets import Static

    from bui.manager.app import CompartmentManagerApp

    app = CompartmentManagerApp(
        base_dir=tmp_path / "compartments",
        running_dir=tmp_path / "running",
        profiles_dir=tmp_path / "profiles",
        refresh_interval=0,
        update_available="99.0.0",
    )
    async with app.run_test(size=(120, 32)) as pilot:
        await pilot.pause(0.1)
        status = app.query_one("#status-bar", Static)
        rendered = str(status.render())
        assert "Upgrade available:" in rendered
        assert "v99.0.0" in rendered
        assert "uv tool install --force bubblewrap-tui==99.0.0" in rendered


class TestLegacyMigrationStub:
    def test_legacy_stub_install_flag_exits_zero_with_migration_instructions(self):
        script = Path(__file__).resolve().parent.parent / "scripts" / "legacy_update_notice.py"
        proc = subprocess.run(
            [sys.executable, str(script), "--install"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0
        assert "non-backwards-compatible upgrade" in proc.stdout
        assert "was NOT modified" in proc.stdout
        assert "uv tool install --force bubblewrap-tui==2.0.0" in proc.stdout
        assert "git+" not in proc.stdout

    def test_legacy_stub_bare_invocation_exits_nonzero_on_stderr(self):
        script = Path(__file__).resolve().parent.parent / "scripts" / "legacy_update_notice.py"
        proc = subprocess.run(
            [sys.executable, str(script)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 1
        assert "non-backwards-compatible upgrade" in proc.stderr
        assert "replaced ~/.local/bin/bui with this notice" in proc.stderr
        assert "uv tool install --force bubblewrap-tui==2.0.0" in proc.stderr
        assert "git+" not in proc.stderr


class TestPrereleaseComparisonAndFirstRunOptOut:
    """PEP 440 pre-release comparison and first-run GitHub update-check disclosure/opt-out (#382, #385)."""

    def test_pep440_prerelease_version_comparison(self):
        from bui.core.update_check import is_newer_version, parse_pep440_version

        assert is_newer_version("2.0.0", "2.0.0a5") is True
        assert is_newer_version("2.0.0a5", "2.0.0") is False
        assert is_newer_version("2.0.0a5", "2.0.0a4") is True
        assert is_newer_version("2.0.0b1", "2.0.0a5") is True
        assert is_newer_version("2.0.0", "2.0.0rc1") is True
        assert parse_pep440_version("v2.0.0a5") < parse_pep440_version("2.0.0")

    def test_update_check_opt_out_and_first_run_disclosure(self, tmp_path, monkeypatch):
        import stat
        from bui.core.install_lifecycle import (
            HostPaths,
            UPDATE_OPTOUT_NAME,
            format_first_run_setup_summary,
            maybe_run_first_run_setup,
            plan_first_run_setup,
        )
        from bui.core.update_check import is_update_check_opted_out, should_skip_update_check

        home = tmp_path / "home"
        home.mkdir(mode=0o700)
        paths = HostPaths.resolve(
            home_dir=home,
            config_home=tmp_path / "cfg",
            state_home=tmp_path / "state",
            data_home=tmp_path / "data",
            cache_home=tmp_path / "cache",
            runtime_dir=tmp_path / "rt",
        )
        setup_plan = plan_first_run_setup(paths)
        summary = format_first_run_setup_summary(setup_plan, paths)
        assert "GitHub" in summary and "update" in summary.lower()

        answers = iter(["y", "n"])
        ok = maybe_run_first_run_setup(
            paths=paths,
            assume_yes=False,
            is_tty_fn=lambda: True,
            input_fn=lambda _p: next(answers),
            output_fn=lambda _s: None,
        )
        assert ok is True
        optout_file = paths.state_dir / UPDATE_OPTOUT_NAME
        assert optout_file.is_file()
        assert stat.S_IMODE(optout_file.stat().st_mode) == 0o600
        assert is_update_check_opted_out(state_dir=paths.state_dir) is True

        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
        monkeypatch.delenv("BUI_NO_UPDATE_CHECK", raising=False)
        monkeypatch.delenv("CI", raising=False)
        assert should_skip_update_check(["bui", "list"], state_dir=paths.state_dir) is True
