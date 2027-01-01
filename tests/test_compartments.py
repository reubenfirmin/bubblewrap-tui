"""Tests for Qubes-style Compartment model, storage, config application, and CLI."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest

from bui import cli
from bui.core import launch
from bui.core.compartments import (
    COMPARTMENT_COLORS,
    Compartment,
    CompartmentError,
    CompartmentExistsError,
    CompartmentNotFoundError,
    CompartmentValidationError,
    NetworkOverrides,
    TrackedLaunchers,
    apply_compartment_to_config,
    clone_compartment,
    create_compartment,
    destroy_compartment,
    list_compartments,
    load_compartment,
    reset_compartment,
    save_compartment,
    slugify_compartment_name,
    validate_compartment_color,
    validate_compartment_name,
)
from bui.core.model import BoundDirectory, OverlayConfig, SandboxConfig
from bui.core.model.network_filter import FilterMode, NetworkMode
from bui.core.compartments import apply_compartment_to_config, create_compartment
from bui.core.model import SandboxConfig
from bui.core.validators import validate_hostname


class TestValidation:
    """Validate compartment names, colors, and metadata schemas."""

    @pytest.mark.parametrize("name", ["work", "ai-agent_1", "proj.v2", "A", "a" * 64])
    def test_valid_names(self, name):
        assert validate_compartment_name(name) == name

    @pytest.mark.parametrize(
        "bad_name",
        [
            "",
            ".hidden",
            "-leading-dash",
            "../escape",
            "a/b",
            "a\\b",
            "has space",
            "foo..bar",
            "bad;cmd",
            "a" * 65,
        ],
    )
    def test_invalid_names_rejected(self, bad_name):
        with pytest.raises(CompartmentValidationError):
            validate_compartment_name(bad_name)

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("new compartment", "new-compartment"),
            ("  My Work / AI!!  ", "My-Work-AI"),
            ("foo..bar", "foo.bar"),
            ("---hello---", "hello"),
            ("a" * 80, "a" * 64),
            ("   / !@#  ", ""),
            ("work-agents", "work-agents"),
            ("my_app.v2", "my_app.v2"),
            ("Antigravity", "Antigravity"),
        ],
    )
    def test_slugify_compartment_name(self, raw, expected):
        slug = slugify_compartment_name(raw)
        assert slug == expected
        if slug:
            assert validate_compartment_name(slug) == slug

    def test_validation_error_suggests_slug(self):
        with pytest.raises(CompartmentValidationError, match="Try 'new-compartment'"):
            validate_compartment_name("new compartment")
        with pytest.raises(CompartmentValidationError, match="Try 'foo.bar'"):
            validate_compartment_name("foo..bar")

    def test_compact_header_persistence_validation_clone_and_cli(self, tmp_path, capsys):
        # Default False, strict bool validation, preserved on clone, honored by CLI create/show
        comp = create_compartment("hdr-default", base_dir=tmp_path)
        assert comp.compact_header is False
        assert load_compartment("hdr-default", base_dir=tmp_path).compact_header is False

        with pytest.raises(CompartmentValidationError, match="compact_header"):
            Compartment.from_dict({"name": "bad-hdr", "compact_header": "yes"})

        cli.handle_compartment_command(
            ["create", "hdr-compact", "--compact-header"],
            base_dir=tmp_path,
        )
        capsys.readouterr()
        loaded = load_compartment("hdr-compact", base_dir=tmp_path)
        assert loaded.compact_header is True

        cloned = clone_compartment("hdr-compact", "hdr-clone", base_dir=tmp_path)
        assert cloned.compact_header is True

        cli.handle_compartment_command(["show", "hdr-compact"], base_dir=tmp_path)
        assert "header:      compact" in capsys.readouterr().out

        # run_compartment_command uses compartment.compact_header and honors explicit CLI override
        with (
            patch(
                "bui.core.launch.load_profile",
                return_value=SandboxConfig(command=["true"]),
            ),
            patch("bui.core.launch.execute_sandbox") as mock_exec,
        ):
            launch.run_compartment_command(
                "hdr-compact", ["true"], base_dir=tmp_path, bind_cwd=False
            )
            assert mock_exec.call_args.kwargs.get("compact_header") is True

            launch.run_compartment_command(
                "hdr-compact", ["true"], base_dir=tmp_path, bind_cwd=False, compact_header=False
            )
            assert not mock_exec.call_args.kwargs.get("compact_header", False)

    def test_valid_and_invalid_colors(self):
        for color in COMPARTMENT_COLORS:
            assert validate_compartment_color(color) == color
        with pytest.raises(CompartmentValidationError):
            validate_compartment_color("magenta")

    def test_corrupted_or_mismatched_metadata_rejected(self, tmp_path):
        comp_dir = tmp_path / "broken"
        comp_dir.mkdir()
        (comp_dir / "compartment.json").write_text("{not valid json")
        with pytest.raises(CompartmentError):
            load_compartment("broken", base_dir=tmp_path)

        (comp_dir / "compartment.json").write_text(json.dumps({"name": "other"}))
        with pytest.raises(CompartmentValidationError):
            load_compartment("broken", base_dir=tmp_path)

    def test_invalid_network_override_rejected(self):
        with pytest.raises(CompartmentValidationError):
            NetworkOverrides.from_dict({"network_mode": "bogus"})
        with pytest.raises(CompartmentValidationError):
            NetworkOverrides.from_dict({"hostname_mode": "bogus"})
        with pytest.raises(CompartmentValidationError):
            NetworkOverrides.from_dict({"ip_mode": "bogus"})
        with pytest.raises(CompartmentValidationError):
            NetworkOverrides.from_dict({"share_net": "yes"})


class TestCompartmentStorageLifecycle:
    """Test create, load, save, list, clone, reset, and destroy."""

    def test_create_load_roundtrip_and_permissions(self, tmp_path):
        comp = create_compartment(
            "antigravity",
            policy="untrusted",
            color="purple",
            disposable=False,
            bound_dirs=[
                BoundDirectory(path=Path("/opt/antigravity"), readonly=True),
                BoundDirectory(path=Path("/tmp/work"), readonly=False),
            ],
            env_vars={"EDITOR": "vim", "FOO": "bar"},
            network=NetworkOverrides(
                share_net=True,
                network_mode="filter",
                hostname_mode="whitelist",
                extra_hosts=["api.openai.com"],
                ip_mode="blacklist",
                extra_cidrs=["198.51.100.0/24"],
                expose_ports=[8080],
                host_ports=[5432],
            ),
            description="AI IDE compartment",
            base_dir=tmp_path,
        )

        comp_dir = comp.get_dir(tmp_path)
        home_dir = comp.get_home_dir(tmp_path)
        meta_path = comp.get_metadata_path(tmp_path)

        assert comp_dir.is_dir()
        assert home_dir.is_dir()
        assert meta_path.is_file()
        assert stat.S_IMODE(comp_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(home_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(meta_path.stat().st_mode) == 0o600

        loaded = load_compartment("antigravity", base_dir=tmp_path)
        assert loaded.name == "antigravity"
        assert loaded.policy == "untrusted"
        assert loaded.color == "purple"
        assert loaded.disposable is False
        assert loaded.description == "AI IDE compartment"
        assert len(loaded.bound_dirs) == 2
        assert loaded.bound_dirs[0].path == Path("/opt/antigravity")
        assert loaded.bound_dirs[0].readonly is True
        assert loaded.bound_dirs[1].readonly is False
        assert loaded.env_vars == {"EDITOR": "vim", "FOO": "bar"}
        assert loaded.network.extra_hosts == ["api.openai.com"]
        assert loaded.network.expose_ports == [8080]
        assert loaded.network.host_ports == [5432]

    def test_create_disposable_does_not_create_home_dir(self, tmp_path):
        comp = create_compartment("ephem", disposable=True, base_dir=tmp_path)
        assert comp.get_metadata_path(tmp_path).exists()
        assert not comp.get_home_dir(tmp_path).exists()

    def test_create_duplicate_raises(self, tmp_path):
        create_compartment("dup", base_dir=tmp_path)
        with pytest.raises(CompartmentExistsError):
            create_compartment("dup", base_dir=tmp_path)

    def test_load_missing_raises(self, tmp_path):
        with pytest.raises(CompartmentNotFoundError):
            load_compartment("missing", base_dir=tmp_path)

    def test_list_compartments_sorted_and_skips_invalid(self, tmp_path):
        create_compartment("zeta", color="red", base_dir=tmp_path)
        create_compartment("alpha", color="green", base_dir=tmp_path)
        # Non-compartment / dot directories should be ignored
        (tmp_path / ".hidden").mkdir()
        (tmp_path / "stray-dir").mkdir()
        bad = tmp_path / "corrupt"
        bad.mkdir()
        (bad / "compartment.json").write_text("not-json")

        comps = list_compartments(base_dir=tmp_path)
        assert [c.name for c in comps] == ["alpha", "zeta"]

    def test_save_updates_metadata(self, tmp_path):
        comp = create_compartment("work", base_dir=tmp_path)
        comp.color = "orange"
        comp.launchers.shims.append("pi-work")
        save_compartment(comp, base_dir=tmp_path)

        reloaded = load_compartment("work", base_dir=tmp_path)
        assert reloaded.color == "orange"
        assert reloaded.launchers.shims == ["pi-work"]

    def test_clone_copies_config_and_home_but_not_launchers(self, tmp_path):
        src = create_compartment(
            "base",
            policy="untrusted",
            color="green",
            env_vars={"A": "1"},
            base_dir=tmp_path,
        )
        src.launchers = TrackedLaunchers(
            desktop_entries=["bui-base-chrome.desktop"],
            shims=["base-tool"],
        )
        save_compartment(src, base_dir=tmp_path)
        (src.get_home_dir(tmp_path) / "state.txt").write_text("hello")

        cloned = clone_compartment("base", "copy1", copy_home=True, base_dir=tmp_path)
        assert cloned.policy == "untrusted"
        assert cloned.color == "green"
        assert cloned.env_vars == {"A": "1"}
        assert cloned.launchers.desktop_entries == []
        assert cloned.launchers.shims == []
        assert (cloned.get_home_dir(tmp_path) / "state.txt").read_text() == "hello"

        # Clone without copying home
        cloned_clean = clone_compartment("base", "copy2", copy_home=False, base_dir=tmp_path)
        assert cloned_clean.get_home_dir(tmp_path).is_dir()
        assert not (cloned_clean.get_home_dir(tmp_path) / "state.txt").exists()

    def test_reset_wipes_home_safely_without_following_symlinks(self, tmp_path):
        outside_dir = tmp_path / "outside"
        outside_dir.mkdir()
        outside_secret = outside_dir / "keep-me.txt"
        outside_secret.write_text("important host file")

        comp = create_compartment("ai", base_dir=tmp_path)
        home = comp.get_home_dir(tmp_path)
        (home / "installed-tool").write_text("bin")
        # Read-only subdir inside home
        ro_dir = home / "readonly-dir"
        ro_dir.mkdir()
        (ro_dir / "locked").write_text("data")
        os.chmod(ro_dir, 0o500)
        # Symlink pointing outside compartment home
        (home / "escape-link").symlink_to(outside_dir)

        reset_compartment("ai", base_dir=tmp_path)

        # Home is freshly recreated and empty; metadata preserved; outside untouched
        assert home.is_dir()
        assert list(home.iterdir()) == []
        assert comp.get_metadata_path(tmp_path).is_file()
        assert outside_secret.read_text() == "important host file"

    def test_destroy_removes_compartment_and_tracked_launchers_safely(self, tmp_path):
        comp_root = tmp_path / "compartments"
        bin_dir = tmp_path / "bin"
        apps_dir = tmp_path / "applications"
        outside = tmp_path / "outside.txt"
        bin_dir.mkdir()
        apps_dir.mkdir()
        outside.write_text("do not delete")

        comp = create_compartment("chatgpt", base_dir=comp_root)
        shim = bin_dir / "chatgpt-sb"
        shim.write_text("#!/bin/sh\n# bui-managed-shim: compartment=chatgpt target=/usr/bin/chatgpt\nexec bui-launch chatgpt -- /usr/bin/chatgpt \"$@\"\n")
        desktop = apps_dir / "bui-chatgpt-app.desktop"
        desktop.write_text("[Desktop Entry]\nName=ChatGPT [chatgpt]\nX-Bui-Compartment=chatgpt\n")
        untouched = bin_dir / "unrelated"
        untouched.write_text("keep")

        # Include a path-traversal entry to verify it is ignored
        comp.launchers = TrackedLaunchers(
            desktop_entries=["bui-chatgpt-app.desktop", "../outside.txt"],
            shims=["chatgpt-sb", "../outside.txt"],
        )
        save_compartment(comp, base_dir=comp_root)
        (comp.get_home_dir(comp_root) / "cookie.db").write_text("session")

        result = destroy_compartment(
            "chatgpt",
            base_dir=comp_root,
            bin_dir=bin_dir,
            applications_dir=apps_dir,
        )

        assert not comp.get_dir(comp_root).exists()
        assert not shim.exists()
        assert not desktop.exists()
        assert untouched.exists()
        assert outside.read_text() == "do not delete"
        assert str(shim) in result["removed_shims"]
        assert str(desktop) in result["removed_desktop_entries"]


class TestApplyCompartmentToConfig:
    """Verify SandboxConfig mutation and plain-bind vs tmpfs home generation."""

    def test_persistent_compartment_uses_plain_bind_not_overlayfs(
        self, untrusted_config, tmp_path
    ):
        comp = create_compartment(
            "pi-work",
            policy="untrusted",
            bound_dirs=[BoundDirectory(path=Path("/opt/tools"), readonly=True)],
            env_vars={"CUSTOM_KEY": "secret-val"},
            network=NetworkOverrides(
                hostname_mode="whitelist",
                extra_hosts=["api.anthropic.com"],
                extra_cidrs=["198.51.100.0/24"],
                expose_ports=[3000],
            ),
            base_dir=tmp_path,
        )

        host_home = apply_compartment_to_config(untrusted_config, comp, base_dir=tmp_path)
        assert host_home == comp.get_home_dir(tmp_path)
        assert host_home.is_dir()

        cmd = untrusted_config.build_command()
        # Plain --bind of compartment home -> /home/sandbox (NO overlayfs!)
        assert "--overlay" not in cmd
        assert "--overlay-src" not in cmd
        bind_idx = cmd.index(str(host_home))
        assert cmd[bind_idx - 1] == "--bind"
        assert cmd[bind_idx + 1] == "/home/sandbox"

        # Extra bound dir & env var applied
        assert "/opt/tools" in cmd
        assert untrusted_config.environment.custom_env_vars["CUSTOM_KEY"] == "secret-val"
        assert untrusted_config.environment.custom_env_vars["HOME"] == "/home/sandbox"

        # Network overrides merged on top of untrusted policy
        nf = untrusted_config.network_filter
        assert nf.mode == NetworkMode.FILTER
        assert nf.hostname_filter.mode == FilterMode.WHITELIST
        assert "api.anthropic.com" in nf.hostname_filter.hosts
        assert "198.51.100.0/24" in nf.ip_filter.cidrs
        assert "127.0.0.0/8" in nf.ip_filter.cidrs  # preserved from untrusted
        assert 3000 in nf.port_forwarding.expose_ports

    def test_disposable_compartment_uses_tmpfs_home(self, untrusted_config, tmp_path):
        comp = create_compartment("throwaway", disposable=True, base_dir=tmp_path)

        host_home = apply_compartment_to_config(untrusted_config, comp, base_dir=tmp_path)
        assert host_home is None
        assert not comp.get_home_dir(tmp_path).exists()

        cmd = untrusted_config.build_command()
        assert "--overlay" not in cmd
        # Verify --tmpfs /home/sandbox is emitted
        pairs = list(zip(cmd, cmd[1:]))
        assert ("--tmpfs", "/home/sandbox") in pairs

    def test_allow_loopback_override_true_strips_loopback_cidrs(self, untrusted_config, tmp_path):
        comp = create_compartment(
            "dev-loopback",
            policy="untrusted",
            network=NetworkOverrides(allow_loopback=True),
            base_dir=tmp_path,
        )
        apply_compartment_to_config(untrusted_config, comp, base_dir=tmp_path)
        nf = untrusted_config.network_filter
        assert "127.0.0.0/8" not in nf.ip_filter.cidrs
        assert "::1/128" not in nf.ip_filter.cidrs
        assert "10.0.0.0/8" in nf.ip_filter.cidrs  # LAN/private ranges stay blocked

        # Round-trip serialization preserves allow_loopback=True
        reloaded = load_compartment("dev-loopback", base_dir=tmp_path)
        assert reloaded.network.allow_loopback is True

    def test_allow_loopback_override_false_blocks_loopback_on_ai_cli(self, tmp_path):
        from bui.core.default_profiles import build_starter_profiles
        from bui.core.profiles import deserialize

        ai_cfg = deserialize(SandboxConfig, build_starter_profiles()["ai-cli"], command=["/bin/true"])
        assert "127.0.0.0/8" not in ai_cfg.network.ip_cidrs

        comp = create_compartment(
            "strict-agent",
            policy="ai-cli",
            network=NetworkOverrides(allow_loopback=False),
            base_dir=tmp_path,
        )
        apply_compartment_to_config(ai_cfg, comp, base_dir=tmp_path)
        assert "127.0.0.0/8" in ai_cfg.network.ip_cidrs
        assert "::1/128" in ai_cfg.network.ip_cidrs


class TestConcurrentCompartmentUsage:
    """Verify concurrent launches in the same persistent compartment are safe."""

    def test_concurrent_config_generation_and_writes(self, tmp_path):
        comp = create_compartment("shared-dev", base_dir=tmp_path)

        def worker(idx: int) -> list[str]:
            cfg = SandboxConfig(command=["/bin/true"])
            cfg.overlays.append(OverlayConfig(source="", dest="/home/sandbox", mode="persistent"))
            home_dir = apply_compartment_to_config(cfg, comp, base_dir=tmp_path)
            assert home_dir is not None
            # Simulate concurrent writes inside the shared persistent home
            (home_dir / f"worker-{idx}.txt").write_text(f"ok-{idx}")
            return cfg.build_command()

        with ThreadPoolExecutor(max_workers=8) as pool:
            cmds = list(pool.map(worker, range(8)))

        for cmd in cmds:
            assert "--overlay" not in cmd
            assert str(comp.get_home_dir(tmp_path)) in cmd
        for idx in range(8):
            assert (comp.get_home_dir(tmp_path) / f"worker-{idx}.txt").read_text() == f"ok-{idx}"

    def test_concurrent_live_bwrap_in_same_compartment(self, tmp_path):
        """If bwrap can run in this environment, verify two concurrent processes share home."""
        if shutil.which("bwrap") is None:
            pytest.skip("bwrap not installed")

        # Probe whether nested userns bwrap is allowed in this test environment
        probe = subprocess.run(
            ["bwrap", "--unshare-user", "--ro-bind", "/", "/", "--", "/bin/true"],
            capture_output=True,
        )
        if probe.returncode != 0:
            pytest.skip("bwrap user namespaces unavailable in this environment")

        comp = create_compartment("concurrent-live", base_dir=tmp_path)
        home_dir = comp.get_home_dir(tmp_path)

        def make_bwrap_cmd(marker: str) -> list[str]:
            cfg = SandboxConfig(
                command=["/bin/sh", "-c", f"echo {marker} > /home/sandbox/{marker}.txt && sleep 0.2"],
                bound_dirs=[
                    BoundDirectory(path=Path(p), readonly=True)
                    for p in ("/usr", "/bin", "/lib", "/lib64")
                    if Path(p).exists()
                ],
            )
            cfg.user.unshare_user = True
            cfg.user.uid = 1000
            cfg.user.gid = 1000
            cfg.user.username = "sandbox"
            cfg.user.synthetic_passwd = False
            cfg.vfs.dev_mode = "minimal"
            cfg.vfs.mount_proc = False
            cfg.vfs.mount_tmp = True
            cfg.network.share_net = False
            cfg.network.bind_resolv_conf = False
            cfg.network.bind_ssl_certs = False
            apply_compartment_to_config(cfg, comp, base_dir=tmp_path)
            return cfg.build_command()

        p1 = subprocess.Popen(make_bwrap_cmd("proc1"), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p2 = subprocess.Popen(make_bwrap_cmd("proc2"), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out1, err1 = p1.communicate(timeout=15)
        out2, err2 = p2.communicate(timeout=15)

        assert p1.returncode == 0, f"proc1 failed: {err1.decode()}"
        assert p2.returncode == 0, f"proc2 failed: {err2.decode()}"
        assert (home_dir / "proc1.txt").read_text().strip() == "proc1"
        assert (home_dir / "proc2.txt").read_text().strip() == "proc2"


class TestCompartmentCLI:
    """Test `bui compartment ...` and `--compartment` CLI wiring."""

    def test_cli_crud_flow(self, tmp_path, capsys):
        cli.handle_compartment_command(
            [
                "create",
                "work",
                "--policy",
                "untrusted",
                "--color",
                "green",
                "--bind",
                str(tmp_path),
                "--bind-env",
                "FOO=bar",
                "--description",
                "Work agents",
            ],
            base_dir=tmp_path,
        )
        assert "Created compartment 'work'" in capsys.readouterr().out

        cli.handle_compartment_command(["list", "--json"], base_dir=tmp_path)
        listed = json.loads(capsys.readouterr().out)
        assert len(listed) == 1
        assert listed[0]["name"] == "work"
        assert listed[0]["color"] == "green"

        cli.handle_compartment_command(["show", "work", "--json"], base_dir=tmp_path)
        shown = json.loads(capsys.readouterr().out)
        assert shown["env_vars"] == {"FOO": "bar"}
        assert shown["description"] == "Work agents"

        (tmp_path / "work" / "home" / "note.txt").write_text("data")
        cli.handle_compartment_command(["clone", "work", "work2"], base_dir=tmp_path)
        assert "Cloned compartment 'work' -> 'work2'" in capsys.readouterr().out
        assert (tmp_path / "work2" / "home" / "note.txt").read_text() == "data"

        cli.handle_compartment_command(["reset", "work"], base_dir=tmp_path)
        assert "Reset home directory" in capsys.readouterr().out
        assert not (tmp_path / "work" / "home" / "note.txt").exists()

        cli.handle_compartment_command(["destroy", "work"], base_dir=tmp_path)
        assert "Removed:" in capsys.readouterr().out
        assert not (tmp_path / "work").exists()

    def test_cli_parse_args_compartment_flag(self):
        with patch.object(sys, "argv", ["bui", "--compartment", "work", "--bind-cwd", "--", "bash"]):
            parsed = cli.parse_args()
            assert parsed.compartment_name == "work"
            assert parsed.bind_cwd is True
            assert parsed.command == ["bash"]

    def test_cli_double_dash_command_named_compartment(self):
        """`bui -- compartment` must treat 'compartment' as the command, not subcommand."""
        with patch.object(sys, "argv", ["bui", "--", "compartment"]):
            parsed = cli.parse_args()
            assert parsed.command == ["compartment"]
            assert parsed.compartment_name is None

    def test_cli_dispatch_compartment_subcommand(self, tmp_path):
        with patch.object(sys, "argv", ["bui", "compartment", "list"]):
            with patch("bui.cli.handle_compartment_command") as mock_handle:
                with pytest.raises(SystemExit) as exc:
                    cli.parse_args()
                assert exc.value.code == 0
                mock_handle.assert_called_once_with(["list"])

    def test_bui_launch_compartment_option(self, tmp_path, untrusted_config):
        create_compartment("pi", policy="untrusted", base_dir=tmp_path)
        with patch("bui.core.launch.load_profile", return_value=untrusted_config), patch(
            "bui.core.launch.validate_network_filter", return_value=True
        ), patch("bui.core.launch.execute_sandbox") as mock_exec:
            launch.run_compartment_command(
                "pi",
                ["/bin/true"],
                bind_cwd=False,
                base_dir=tmp_path,
            )
            mock_exec.assert_called_once()
            exec_args = mock_exec.call_args[0]
            cfg, _file_map, _build_fn, name, overlay_dirs = exec_args
            assert name == "pi"
            assert overlay_dirs == [tmp_path / "pi" / "home"]
            assert str(tmp_path / "pi" / "home") in cfg.build_command()

    def test_clone_skips_fifo_without_hanging_and_reset_stops_running_instances(self, tmp_path):
        """Regression (#164): clone skips FIFOs; reset/destroy stop live instances first."""
        from bui.core.compartments import clone_compartment, destroy_compartment, reset_compartment
        from bui.core.runtime import RunningInstance, register_running_instance

        comp = create_compartment("fifo-box", base_dir=tmp_path)
        home = comp.get_home_dir(tmp_path)
        (home / "normal.txt").write_text("ok")
        os.mkfifo(home / "trap.fifo")

        cloned = clone_compartment("fifo-box", "fifo-clone", base_dir=tmp_path)
        cloned_home = cloned.get_home_dir(tmp_path)
        assert (cloned_home / "normal.txt").read_text() == "ok"
        assert not (cloned_home / "trap.fifo").exists()

        # Verify reset_compartment calls kill_instance for running instances
        rdir = tmp_path / "running"
        rdir.mkdir(mode=0o700)
        from bui.core.runtime.registry import read_pid_starttime

        register_running_instance(
            RunningInstance(
                instance_id="runbox1",
                compartment="fifo-box",
                command=["bash"],
                root_pid=os.getpid(),
                root_pid_starttime=read_pid_starttime(os.getpid()),
            ),
            running_dir=rdir,
        )
        with patch("bui.core.runtime.lifecycle.kill_instance") as mock_kill:
            reset_compartment("fifo-box", base_dir=tmp_path, running_dir=rdir)
            mock_kill.assert_called_once()
        with patch("bui.core.runtime.lifecycle.kill_instance") as mock_kill2:
            destroy_compartment("fifo-box", base_dir=tmp_path, running_dir=rdir)
            mock_kill2.assert_called_once()

    def test_clone_refuses_live_home_preserves_symlinks_and_persists_deny_hosts(
        self, tmp_path, untrusted_config
    ):
        """Regression (#191, #193): refuse cloning live home, preserve symlinks O_NOFOLLOW, persist deny_hosts."""
        from bui.core.runtime import RunningInstance, register_running_instance

        rdir = tmp_path / "running"
        rdir.mkdir()
        src = create_compartment(
            "live-box",
            network=NetworkOverrides(
                hostname_mode="whitelist",
                extra_hosts=["github.com"],
                deny_hosts=["gist.github.com"],
                replace_hosts=True,
            ),
            base_dir=tmp_path,
        )
        host_secret = tmp_path / "host-secret.txt"
        host_secret.write_text("TOP-SECRET")
        (src.get_home_dir(tmp_path) / "link").symlink_to(host_secret)
        (src.get_home_dir(tmp_path) / "real.txt").write_text("ok")

        # Register live instance -> copy_home=True refused; copy_home=False allowed
        from bui.core.runtime.registry import read_pid_starttime

        register_running_instance(
            RunningInstance(
                instance_id="live1",
                compartment="live-box",
                command=["sh"],
                root_pid=os.getpid(),
                root_pid_starttime=read_pid_starttime(os.getpid()),
            ),
            running_dir=rdir,
        )
        with pytest.raises(CompartmentError, match="running instance"):
            clone_compartment("live-box", "clone-fail", copy_home=True, base_dir=tmp_path, running_dir=rdir)
        meta_clone = clone_compartment("live-box", "clone-meta", copy_home=False, base_dir=tmp_path, running_dir=rdir)
        assert meta_clone.network.deny_hosts == ["gist.github.com"]
        assert meta_clone.network.replace_hosts is True

        # Stopped -> copy_home=True copies real file and preserves symlink verbatim without dereferencing
        empty_rdir = tmp_path / "running-empty"
        empty_rdir.mkdir()
        full_clone = clone_compartment("live-box", "clone-ok", copy_home=True, base_dir=tmp_path, running_dir=empty_rdir)
        cloned_link = full_clone.get_home_dir(tmp_path) / "link"
        assert cloned_link.is_symlink()
        assert os.readlink(cloned_link) == str(host_secret)
        assert (full_clone.get_home_dir(tmp_path) / "real.txt").read_text() == "ok"

        # Applying compartment honors replace_hosts and deny_hosts
        untrusted_config.network.hostname_hosts = ["old-base.example"]
        apply_compartment_to_config(untrusted_config, full_clone, base_dir=tmp_path)
        assert untrusted_config.network.hostname_hosts == ["github.com"]
        assert untrusted_config.network.hostname_deny_hosts == ["gist.github.com"]

    def test_compartment_preserves_empty_tmpfs_and_layer_after_overlays(self, tmp_path, untrusted_config):
        """Regression (#203): empty_tmpfs and layer_after_overlays survive save, reload, merge, and command."""
        secret_dir = tmp_path / "secret"
        secret_dir.mkdir()
        (secret_dir / "hidden.txt").write_text("do-not-expose")

        comp = create_compartment(
            "masked-box",
            bound_dirs=[
                BoundDirectory(
                    path=secret_dir,
                    readonly=True,
                    empty_tmpfs=True,
                    layer_after_overlays=True,
                )
            ],
            base_dir=tmp_path,
        )
        # Save -> reload preserves both flags
        save_compartment(comp, base_dir=tmp_path)
        reloaded = load_compartment("masked-box", base_dir=tmp_path)
        assert len(reloaded.bound_dirs) == 1
        bd = reloaded.bound_dirs[0]
        assert bd.readonly is True
        assert bd.empty_tmpfs is True
        assert bd.layer_after_overlays is True

        # Merge -> build_command emits --tmpfs + --remount-ro AFTER overlays, never --ro-bind
        apply_compartment_to_config(untrusted_config, reloaded, base_dir=tmp_path)
        cmd = untrusted_config.build_command()
        triples = list(zip(cmd, cmd[1:], cmd[2:]))
        assert ("--ro-bind", str(secret_dir), str(secret_dir)) not in triples
        pairs = list(zip(cmd, cmd[1:]))
        assert ("--tmpfs", str(secret_dir)) in pairs
        assert ("--remount-ro", str(secret_dir)) in pairs
        assert pairs.index(("--tmpfs", str(secret_dir))) < pairs.index(("--remount-ro", str(secret_dir)))


# ---------------------------------------------------------------------------
# Compartment hostname RFC1123 derivation
# ---------------------------------------------------------------------------


class TestCompartmentHostnameDerivation:
    """Applying a compartment derives a valid RFC-1123 hostname."""

    @pytest.mark.parametrize(
        ("comp_name", "expected_prefix"),
        [
            ("my_app.v2", "my-app-v2"),
            ("foo_bar-", "foo-bar"),
            ("a" * 64, "a" * 63),
        ],
    )
    def test_apply_compartment_derives_valid_rfc1123_hostname(self, tmp_path, comp_name, expected_prefix):
        comp = create_compartment(comp_name, policy="ai-cli", color="blue", base_dir=tmp_path)
        cfg = SandboxConfig(command=["true"])
        cfg.hostname.unshare_uts = True
        cfg.hostname.custom_hostname = "sandbox"
        apply_compartment_to_config(cfg, comp, base_dir=tmp_path)
        derived = cfg.hostname.custom_hostname
        assert derived == expected_prefix
        assert validate_hostname(derived) == derived


class TestBatch6DisposableOverlaysResetAndLocks374:
    """#374: Disposable overlays stay strictly ephemeral, reset wipes overlays/, and compartment_lock retries on unlink."""

    def test_disposable_converts_all_persistent_overlays_and_creates_zero_disk_overlays(self, tmp_path):
        from bui.core import launch
        from bui.core.model import OverlayConfig, SandboxConfig

        comp_root = tmp_path / "compartments"
        comp = create_compartment("disp-ov", policy="untrusted", disposable=True, base_dir=comp_root)

        cfg = SandboxConfig(
            command=["/bin/true"],
            overlays=[
                OverlayConfig(source="", dest="/home/sandbox", mode="persistent"),
                OverlayConfig(source="", dest="/var/cache/app", mode="persistent", write_dir="/tmp/should-clear"),
                OverlayConfig(source="/usr", dest="/opt/merged", mode="persistent", write_dir="/tmp/should-clear2", work_dir="/tmp/w2"),
            ],
        )
        home_dir = apply_compartment_to_config(cfg, comp, base_dir=comp_root)
        assert home_dir is None
        assert all(ov.mode != "persistent" for ov in cfg.overlays)
        assert all(ov.write_dir == "" and ov.work_dir == "" for ov in cfg.overlays)
        by_dest = {ov.dest: ov for ov in cfg.overlays}
        assert by_dest["/home/sandbox"].mode == "tmpfs"
        assert by_dest["/var/cache/app"].mode == "tmpfs"
        assert by_dest["/opt/merged"].mode == "overlay" and by_dest["/opt/merged"].source == "/usr"

        # End-to-end launch creates zero <comp>/overlays or .overlay-work directories
        cfg_launch = SandboxConfig(
            command=["/bin/true"],
            overlays=[
                OverlayConfig(source="", dest="/home/sandbox", mode="persistent"),
                OverlayConfig(source="/usr", dest="/opt/merged", mode="persistent"),
            ],
        )
        cfg_launch.network.share_net = False
        with (
            patch("bui.core.launch.load_profile", return_value=cfg_launch),
            patch("bui.core.launch.validate_network_filter", return_value=True),
            patch("bui.core.launch.execute_sandbox", return_value=0),
        ):
            rc = launch.run_compartment_command(
                "disp-ov",
                ["/bin/true"],
                base_dir=comp_root,
                no_secrets=True,
                bind_cwd=False,
                quiet=True,
            )
        assert rc == 0
        comp_dir = comp.get_dir(comp_root)
        assert not (comp_dir / "overlays").exists()
        assert not (comp_dir / ".overlay-work").exists()

    def test_reset_compartment_wipes_overlays_and_overlay_work(self, tmp_path):
        comp_root = tmp_path / "compartments"
        comp = create_compartment("wipe-ov", base_dir=comp_root)
        comp_dir = comp.get_dir(comp_root)
        (comp.get_home_dir(comp_root) / "file.txt").write_text("home-data")
        (comp_dir / "overlays" / "opt-app-123").mkdir(parents=True)
        (comp_dir / "overlays" / "opt-app-123" / "state.db").write_text("overlay-data")
        (comp_dir / ".overlay-work" / "opt-app-123-0").mkdir(parents=True)
        (comp_dir / ".overlay-work" / "opt-app-123-0" / "work").mkdir()

        reset_compartment("wipe-ov", base_dir=comp_root, running_dir=tmp_path / "running")
        assert comp.get_home_dir(comp_root).is_dir()
        assert list(comp.get_home_dir(comp_root).iterdir()) == []
        assert not (comp_dir / "overlays").exists()
        assert not (comp_dir / ".overlay-work").exists()

    def test_compartment_lock_retries_when_lock_file_unlinked_mid_wait(self, tmp_path):
        import fcntl
        import threading
        import bui.core.compartments.storage as storage_mod
        from bui.core.compartments.storage import (
            compartment_lock,
            compartments_inventory_lock,
            save_compartment,
        )

        comp_root = tmp_path / "compartments"
        comp = create_compartment("lock-race", base_dir=comp_root)
        lock_file = comp_root / ".locks" / "lock-race.lock"
        lock_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

        # Hold an exclusive flock on inode A, wait deterministically until waiter
        # opens inode A, unlink lock_file while KEEPING fd_a open (preventing inode
        # reuse), release flock on fd_a, and verify waiter retries and holds flock
        # on the replacement live inode B.
        fd_a = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd_a, fcntl.LOCK_EX)
            st_a = os.fstat(fd_a)
            dev_ino_a = (st_a.st_dev, st_a.st_ino)

            waiter_opened_a = threading.Event()
            waiter_holding = threading.Event()
            release_waiter = threading.Event()
            open_inodes: list[tuple[int, int]] = []
            waiter_errors: list[BaseException] = []

            real_open = storage_mod._open_compartment_lock_fd

            def _spy_open(name: str, *, base_dir=None):
                fd, lp = real_open(name, base_dir=base_dir)
                st = os.fstat(fd)
                open_inodes.append((st.st_dev, st.st_ino))
                if len(open_inodes) == 1:
                    waiter_opened_a.set()
                return fd, lp

            def _waiter() -> None:
                try:
                    with compartment_lock("lock-race", base_dir=comp_root, shared=False):
                        waiter_holding.set()
                        assert release_waiter.wait(timeout=3.0)
                except BaseException as exc:
                    waiter_errors.append(exc)
                    waiter_holding.set()

            with patch.object(storage_mod, "_open_compartment_lock_fd", side_effect=_spy_open):
                t = threading.Thread(target=_waiter, daemon=True)
                t.start()
                assert waiter_opened_a.wait(timeout=3.0)
                assert open_inodes[0] == dev_ino_a

                # Unlink lock_file while fd_a stays open so inode A cannot be recycled.
                os.unlink(lock_file)
                fcntl.flock(fd_a, fcntl.LOCK_UN)

                assert waiter_holding.wait(timeout=3.0)
                assert waiter_errors == []

                # Verify the replacement path exists with a distinct inode AND is locked by waiter.
                probe_fd = os.open(str(lock_file), os.O_RDWR)
                try:
                    st_b = os.fstat(probe_fd)
                    assert (st_b.st_dev, st_b.st_ino) != dev_ino_a
                    with pytest.raises(BlockingIOError):
                        fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(probe_fd)

                release_waiter.set()
                t.join(timeout=3.0)
                assert not t.is_alive()
                assert waiter_errors == []
                assert len(open_inodes) >= 2
                assert open_inodes[-1] != dev_ino_a
        finally:
            try:
                fcntl.flock(fd_a, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(fd_a)

        # save_compartment works cleanly both standalone and inside update_compartment
        comp.description = "guarded-save"
        save_compartment(comp, base_dir=comp_root)
        assert load_compartment("lock-race", base_dir=comp_root).description == "guarded-save"

        # Same-thread shared -> exclusive upgrade must fail fast instead of self-deadlocking (#374)
        upgrade_err: list[BaseException] = []

        def _attempt_upgrades() -> None:
            try:
                with compartment_lock("lock-race", base_dir=comp_root, shared=True):
                    with pytest.raises(CompartmentError, match="upgrade"):
                        save_compartment(comp, base_dir=comp_root)
                    with pytest.raises(CompartmentError, match="upgrade"):
                        with compartment_lock("lock-race", base_dir=comp_root, shared=False):
                            pass
                with compartments_inventory_lock(base_dir=comp_root, shared=True):
                    with pytest.raises(CompartmentError, match="upgrade"):
                        with compartments_inventory_lock(base_dir=comp_root, shared=False):
                            pass
            except BaseException as exc:
                upgrade_err.append(exc)

        ut = threading.Thread(target=_attempt_upgrades, daemon=True)
        ut.start()
        ut.join(timeout=2.0)
        assert not ut.is_alive(), "same-thread lock upgrade deadlocked"
        assert upgrade_err == []
