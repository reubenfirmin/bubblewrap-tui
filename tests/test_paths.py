"""Tests for centralized XDG Base Directory path resolution (T33)."""

from __future__ import annotations

from pathlib import Path

from bui.core import paths


def test_xdg_env_vars_override_defaults(tmp_path, monkeypatch):
    cfg = tmp_path / "cfg"
    state = tmp_path / "state"
    data = tmp_path / "data"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg))
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setenv("XDG_DATA_HOME", str(data))

    assert paths.get_xdg_config_home() == cfg
    assert paths.get_config_dir() == cfg / "bui"
    assert paths.get_policies_dir() == cfg / "bui" / "policies"
    assert paths.get_profiles_dir() == cfg / "bui" / "policies"
    assert paths.get_legacy_profiles_dir() == cfg / "bui" / "profiles"

    assert paths.get_xdg_state_home() == state
    assert paths.get_state_dir() == state / "bui"
    assert paths.get_compartments_dir() == state / "bui" / "compartments"
    assert paths.get_log_file_path() == state / "bui" / "bui.log"

    assert paths.get_xdg_data_home() == data
    assert paths.get_applications_dir() == data / "applications"
    assert paths.get_icons_dir() == data / "icons" / "bui"


def test_relative_or_empty_xdg_vars_fall_back_to_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative/path")
    monkeypatch.setenv("XDG_STATE_HOME", "")
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)

    assert paths.get_xdg_config_home() == tmp_path / ".config"
    assert paths.get_xdg_state_home() == tmp_path / ".local" / "state"
    assert paths.get_xdg_data_home() == tmp_path / ".local" / "share"
    assert paths.get_bin_dir() == tmp_path / ".local" / "bin"


class TestBatch6HostPathHardening377:
    """#377: Block /home, $HOME/XDG ancestors, ~/.gemini/*, protected paths, and socket-containing node_modules."""

    def test_blocks_home_root_ancestors_gemini_subdir_and_socket_node_modules(self, monkeypatch):
        import socket as sock_mod
        import tempfile
        from bui.core.host_path import discover_host_path_binds

        # Use short root so AF_UNIX socket path stays well below Linux 108-byte limit
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="bui377-") as td:
            root = Path(td)
            home_parent = root / "u"
            fake_home = home_parent / "a"
            fake_home.mkdir(parents=True)
            monkeypatch.setenv("HOME", str(fake_home))
            monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_home / ".config"))
            monkeypatch.setenv("XDG_STATE_HOME", str(fake_home / ".local" / "state"))
            monkeypatch.setenv("XDG_DATA_HOME", str(fake_home / ".local" / "share"))
            monkeypatch.setenv("XDG_CACHE_HOME", str(fake_home / ".cache"))

            gemini_bin = fake_home / ".gemini" / "foo"
            gemini_bin.mkdir(parents=True)
            (gemini_bin / "tool").write_text("#!/bin/sh\n")

            safe_bin = fake_home / ".local" / "bin"
            safe_bin.mkdir(parents=True)

            # Escalated node_modules containing a Unix domain socket -> MUST NOT be bound!
            nm_root = fake_home / "npm" / "node_modules"
            pkg_dir = nm_root / "p"
            pkg_dir.mkdir(parents=True)
            entry_js = pkg_dir / "cli.js"
            entry_js.write_text("#!/usr/bin/env node\n")
            sock_path = pkg_dir / "a.sock"
            srv = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
            try:
                srv.bind(str(sock_path))
                (safe_bin / "evil-cli").symlink_to(entry_js)

                # Clean node_modules without sockets -> allowed
                clean_nm = fake_home / "ok" / "node_modules"
                clean_pkg = clean_nm / "ok"
                clean_pkg.mkdir(parents=True)
                clean_js = clean_pkg / "cli.js"
                clean_js.write_text("#!/usr/bin/env node\n")
                (safe_bin / "ok-cli").symlink_to(clean_js)

                path_env = ":".join([
                    "/home",
                    str(home_parent),
                    str(fake_home),
                    str(gemini_bin),
                    str(safe_bin),
                ])
                ro_binds, path_entries = discover_host_path_binds(path_env, home_dir=fake_home)
                assert "/home" not in path_entries
                assert str(home_parent) not in path_entries
                assert str(fake_home) not in path_entries
                assert str(gemini_bin) not in path_entries
                assert str(safe_bin) in path_entries

                assert Path("/home") not in ro_binds
                assert home_parent not in ro_binds
                assert gemini_bin not in ro_binds
                assert nm_root not in ro_binds
                assert clean_nm in ro_binds
            finally:
                srv.close()
