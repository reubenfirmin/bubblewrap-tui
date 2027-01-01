"""Tests for package structure, entrypoints, defaults, and import boundaries."""

import ast
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
SRC_ROOT = PROJECT_ROOT / "src"
CORE_ROOT = SRC_ROOT / "bui" / "core"

FORBIDDEN_CORE_PREFIXES = ("textual", "bui.tui", "bui.manager")


def _run_python(code: str, extra_args: list[str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_ROOT}{os.pathsep}{existing}" if existing else str(SRC_ROOT)
    cmd = [sys.executable, "-c", code, *(extra_args or [])]
    return subprocess.run(cmd, cwd=PROJECT_ROOT, env=env, capture_output=True, text=True, timeout=30)


class TestImportBoundaries:
    """Enforce architectural boundary: bui.core must never import UI packages."""

    def test_core_files_have_no_forbidden_ast_imports(self):
        """Static AST check across all bui.core modules (top-level and deferred)."""
        violations: list[str] = []

        for py_file in sorted(CORE_ROOT.rglob("*.py")):
            tree = ast.parse(py_file.read_text(), filename=str(py_file))
            rel = py_file.relative_to(PROJECT_ROOT)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if any(
                            alias.name == prefix or alias.name.startswith(f"{prefix}.")
                            for prefix in FORBIDDEN_CORE_PREFIXES
                        ):
                            violations.append(f"{rel}:{node.lineno}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if any(
                        node.module == prefix or node.module.startswith(f"{prefix}.")
                        for prefix in FORBIDDEN_CORE_PREFIXES
                    ):
                        violations.append(f"{rel}:{node.lineno}: from {node.module} import ...")

        assert violations == [], "bui.core must not import UI packages:\n" + "\n".join(violations)

    def test_importing_all_core_modules_never_loads_ui_packages(self):
        """Runtime check: importing every module in bui.core keeps textual/tui/manager unloaded."""
        code = """
import importlib
import pkgutil
import sys
import bui.core

for info in pkgutil.walk_packages(bui.core.__path__, prefix="bui.core."):
    importlib.import_module(info.name)

bad = [
    m for m in sys.modules
    if m in ("textual", "bui.tui", "bui.manager")
    or m.startswith(("textual.", "bui.tui.", "bui.manager."))
]
assert not bad, f"Forbidden modules loaded by bui.core: {bad}"
"""
        result = _run_python(code)
        assert result.returncode == 0, f"Core import boundary check failed:\n{result.stderr}"

    def test_bui_launch_help_does_not_import_textual(self):
        """bui-launch --help runs headlessly via the CLI entrypoint without importing textual (#302)."""
        code = """
import sys
from bui.cli.launch_cli import main

try:
    main(["--help"])
except SystemExit as exc:
    assert exc.code == 0

bad = [
    m for m in sys.modules
    if m in ("textual", "bui.tui", "bui.manager")
    or m.startswith(("textual.", "bui.tui.", "bui.manager."))
]
assert not bad, f"bui-launch imported UI packages: {bad}"
"""
        result = _run_python(code)
        assert result.returncode == 0, f"bui-launch check failed:\n{result.stderr}"


class TestPackagingMetadata:
    """Verify pyproject.toml metadata, scripts, resources, and defaults."""

    def test_pyproject_scripts_and_version_match(self):
        """pyproject.toml defines both entrypoints and matches bui.__version__."""
        import bui

        pyproject = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text())
        assert pyproject["project"]["version"] == bui.__version__
        assert bui.BUI_VERSION == bui.__version__

        scripts = pyproject["project"]["scripts"]
        assert scripts == {
            "bui": "bui.cli:main",
            "bui-launch": "bui.cli.launch_cli:main",
        }

    def test_entrypoints_show_help(self):
        """bui and bui-launch --help exit 0 cleanly."""
        for module in ("bui.cli", "bui.cli.launch_cli"):
            code = f"import sys; sys.argv = ['prog', '--help']; from {module} import main; main()"
            result = _run_python(code)
            assert result.returncode == 0, f"{module} --help failed:\n{result.stderr}"
            assert "usage:" in result.stdout.lower() or "bubblewrap" in result.stdout.lower()

    def test_package_resources_load(self):
        """Packaged non-code assets (styles.css, dns_proxy_script.py, WirePlumber Lua) load cleanly."""
        import hashlib
        import importlib.resources

        from bui.core.desktop.media_policy import (
            BUI_MEDIA_POLICY_VERSION,
            render_wireplumber_lua_script,
        )
        from bui.core.net.dns_proxy import DNS_PROXY_SCRIPT_PATH
        from bui.core.net import dns_proxy_script
        from bui.tui.app import APP_CSS

        assert DNS_PROXY_SCRIPT_PATH.is_file()
        assert hasattr(dns_proxy_script, "DnsProxy")
        assert len(APP_CSS) > 100

        lua_asset = importlib.resources.files("bui.core.desktop.assets").joinpath(
            "bui-media-policy.lua"
        )
        assert lua_asset.is_file()
        expected_lua_body = (
            PROJECT_ROOT / "src" / "bui" / "core" / "desktop" / "assets" / "bui-media-policy.lua"
        ).read_text(encoding="utf-8")
        rendered_lua = render_wireplumber_lua_script()
        assert f'local POLICY_VERSION = "{BUI_MEDIA_POLICY_VERSION}"' in rendered_lua
        assert rendered_lua.endswith(expected_lua_body)
        assert "linking/bui-media-guard" in rendered_lua
        assert "node/bui-block-audio-group-and-state" in rendered_lua

    def test_built_wheel_includes_wireplumber_lua_asset(self, tmp_path):
        """Regression (#268): built wheel ships bui-media-policy.lua and loads via importlib.resources."""
        import hashlib
        import zipfile

        from bui.core.desktop.media_policy import render_wireplumber_lua_script

        expected_hash = hashlib.sha256(
            render_wireplumber_lua_script().encode("utf-8")
        ).hexdigest()

        build = subprocess.run(
            ["uv", "build", "--wheel", "--offline", "--out-dir", str(tmp_path)],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if build.returncode != 0:
            pytest.skip(f"offline wheel build unavailable: {build.stderr.strip()}")
        wheels = list(tmp_path.glob("*.whl"))
        assert len(wheels) == 1
        with zipfile.ZipFile(wheels[0]) as zf:
            names = set(zf.namelist())
        assert "bui/core/desktop/assets/bui-media-policy.lua" in names
        assert "bui/core/desktop/assets/__init__.py" in names

        # Import directly from the built wheel (without src/ on sys.path) and render Lua
        env = os.environ.copy()
        env["PYTHONPATH"] = str(wheels[0])
        res = subprocess.run(
            [
                sys.executable,
                "-c",
                "from bui.core.desktop.media_policy import render_wireplumber_lua_script; "
                "import hashlib; "
                "h = hashlib.sha256(render_wireplumber_lua_script().encode()).hexdigest(); "
                f"assert h == {expected_hash!r}, h",
            ],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr

    def test_etc_default_is_false(self):
        """bind_etc should default to False (unchecked)."""
        from bui.core.model.fields.system_paths import bind_etc

        assert bind_etc.default is False

    def test_importing_tui_app_has_no_filesystem_logging_side_effects(self, tmp_path):
        """Importing bui.tui.app must not create log files or hijack root logging (T32)."""
        state_dir = tmp_path / "xdg_state"
        code = f"""
import logging, os
os.environ["XDG_STATE_HOME"] = {str(state_dir)!r}
root_handlers_before = list(logging.getLogger().handlers)
import bui.tui.app
assert list(logging.getLogger().handlers) == root_handlers_before
"""
        result = _run_python(code)
        assert result.returncode == 0, f"TUI import side-effect check failed:\n{result.stderr}"
        assert not (state_dir / "bui").exists()


class TestWorkflowAndDependencyPinHardening:
    """Verify CI workflow fedora digest pin, live-wireplumber gate, tag quoting, and dep upper bounds (#382)."""

    def test_workflows_pin_fedora_digest_require_wireplumber_and_validate_tag(self):
        repo_root = Path(__file__).resolve().parents[1]
        test_yml = (repo_root / ".github" / "workflows" / "test.yml").read_text(encoding="utf-8")
        rel_yml = (repo_root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

        assert "fedora:44@sha256:" in test_yml
        assert "fedora:44@sha256:" in rel_yml
        assert "needs: [test, live-sandbox, live-wireplumber]" in rel_yml
        assert "json.dumps(tag)" in rel_yml
        assert "ast.parse" in rel_yml
        for wf_name, yml in (("test.yml", test_yml), ("release.yml", rel_yml)):
            assert "install -d -m 0700 -o ci -g ci /tmp/ci-uv-cache" in yml, wf_name
            for line in yml.splitlines():
                if "runuser -u ci" in line and " uv " in line:
                    assert "UV_CACHE_DIR=/tmp/ci-uv-cache" in line, f"{wf_name}: {line}"

    def test_pyproject_has_major_version_upper_bounds(self):
        repo_root = Path(__file__).resolve().parents[1]
        pyproject = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
        assert "textual>=7.3.0,<9.0" in pyproject
        assert "dpkt>=1.9.8,<2.0" in pyproject
        assert "pyseccomp>=0.1.2,<1.0" in pyproject
