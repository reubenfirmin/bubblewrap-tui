"""Regression tests for Batch 4 security fixes (#203, #202, #197, #206)."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from rich.text import Text
from textual.app import App, ComposeResult
from textual.widgets import DataTable, Static

from bui import cli
from bui.core import launch
from bui.core.commandoutput import print_audit_header, print_execution_header
from bui.core.compartments import create_compartment, load_compartment, save_compartment
from bui.core.default_profiles import build_starter_profiles
from bui.core.desktop.dbus_proxy import _create_proxy_dir
from bui.core.detection import RuntimeDirError
from bui.core.model import BoundDirectory, OverlayConfig, SandboxConfig
from bui.core.process_runner import _run_with_pty, redact_command_for_log
from bui.core.profiles import Profile, ProfileValidationError, deserialize, validate_config
from bui.core.runtime.inspector import InstanceSnapshot, ProcessInfo
from bui.core.runtime.lifecycle import kill_instance, pause_instance, resume_instance
from bui.core.runtime.registry import RunningInstance, is_instance_alive, validate_cgroup_dir
from bui.core.validators import parse_tmpfs_size_bytes
from bui.manager.inspector_modals import ExposePortModal
from bui.manager.tabs.network_models import PortRow
from bui.manager.tabs.network_panels import DnsLogPanel, ListeningPortsPanel
from bui.manager.tabs.processes import ProcessesTab


class TestStrictProfileAndRuntimeValidation:
    """#203 (M-19): strict profile type checks, post-override validation, and cgroup_root confinement."""

    def test_deserialize_rejects_wrong_scalar_and_container_types(self):
        base = build_starter_profiles()["browser"]

        # String "false" for boolean must fail closed (never coerce truthy)
        bad_bool = {**base, "_desktop_group": {"_values": {**base["_desktop_group"]["_values"], "dbus_raw": "false"}}}
        with pytest.raises(ProfileValidationError, match="must be a boolean"):
            deserialize(SandboxConfig, bad_bool, command=["true"])

        # Integer 1 for boolean must fail closed
        bad_int_bool = {**base, "_desktop_group": {"_values": {**base["_desktop_group"]["_values"], "allow_audio": 1}}}
        with pytest.raises(ProfileValidationError, match="must be a boolean"):
            deserialize(SandboxConfig, bad_int_bool, command=["true"])

        # Bool True or string "1000" for integer uid must fail closed
        bad_uid_bool = {**base, "_user_group": {"_values": {**base["_user_group"]["_values"], "uid": True}}}
        with pytest.raises(ProfileValidationError, match="must be an integer"):
            deserialize(SandboxConfig, bad_uid_bool, command=["true"])

        bad_uid_str = {**base, "_user_group": {"_values": {**base["_user_group"]["_values"], "uid": "1000"}}}
        with pytest.raises(ProfileValidationError, match="must be an integer"):
            deserialize(SandboxConfig, bad_uid_str, command=["true"])

        # Non-string list element in hostname_hosts must fail closed
        bad_hosts = {**base, "_network_group": {"_values": {**base["_network_group"]["_values"], "hostname_hosts": [123]}}}
        with pytest.raises(ProfileValidationError, match="must be strings"):
            deserialize(SandboxConfig, bad_hosts, command=["true"])

        # BoundDirectory.readonly string "false" must fail closed
        bad_bd = {**base, "bound_dirs": [{"path": "/tmp", "readonly": "false"}]}
        with pytest.raises(ProfileValidationError, match="must be a boolean"):
            deserialize(SandboxConfig, bad_bd, command=["true"])

        # Malformed non-dict section payload must fail closed
        bad_sec = {**base, "_desktop_group": "invalid"}
        with pytest.raises(ProfileValidationError, match="must be a JSON object"):
            deserialize(SandboxConfig, bad_sec, command=["true"])

    def test_validate_config_catches_direct_field_type_mutation(self):
        cfg = SandboxConfig(command=["true"])
        cfg.desktop.dbus_raw = "false"  # type: ignore[assignment]
        with pytest.raises(ProfileValidationError, match="must be a boolean"):
            validate_config(cfg)

    def test_compartment_launch_revalidates_after_compartment_overrides(self, tmp_path, untrusted_config):
        comp_root = tmp_path / "compartments"
        comp = create_compartment("dev", policy="untrusted", base_dir=comp_root)
        # Inject an invalid D-Bus name directly into compartment.json override
        comp.dbus_talk = ["not valid dbus name; --raw"]
        save_compartment(comp, base_dir=comp_root)

        with patch("bui.core.launch.load_profile", return_value=untrusted_config), \
             patch("bui.core.launch.execute_sandbox") as mock_exec:
            with pytest.raises(SystemExit) as exc:
                launch.run_compartment_command("dev", ["true"], base_dir=comp_root, bind_cwd=False)
            assert exc.value.code == 1
        mock_exec.assert_not_called()

    def test_nested_compartment_mount_validation_rejects_bad_types_and_combos(self, tmp_path, untrusted_config):
        import json

        from bui.core.compartments.model import Compartment, CompartmentValidationError

        proj = tmp_path / "proj"
        proj.mkdir()
        comp_root = tmp_path / "compartments"
        comp = create_compartment("mounts", policy="untrusted", base_dir=comp_root)
        meta_path = comp.get_metadata_path(comp_root)

        # String "false" for device on a read-only mount must fail closed (never emit --dev-bind)
        for bad_entry in (
            {"path": str(proj), "readonly": True, "device": "false"},
            {"path": str(proj), "readonly": "false", "device": False},
            {"path": str(proj), "readonly": False, "device": 1},
            {"path": str(proj), "readonly": True, "device": True},
        ):
            data = json.loads(meta_path.read_text(encoding="utf-8"))
            data["bound_dirs"] = [bad_entry]
            meta_path.write_text(json.dumps(data), encoding="utf-8")

            with pytest.raises(CompartmentValidationError):
                load_compartment("mounts", base_dir=comp_root)

            with patch("bui.core.launch.load_profile", return_value=untrusted_config), \
                 patch("bui.core.launch.execute_sandbox") as mock_exec:
                with pytest.raises(SystemExit) as exc:
                    launch.run_compartment_command("mounts", ["true"], base_dir=comp_root, bind_cwd=False)
                assert exc.value.code == 1
            mock_exec.assert_not_called()

        # Profile deserialization and Profile.load also reject incompatible device+readonly
        base = build_starter_profiles()["browser"]
        bad_profile = {**base, "bound_dirs": [{"path": str(proj), "readonly": True, "device": True}]}
        with pytest.raises(ProfileValidationError, match="device=True"):
            deserialize(SandboxConfig, bad_profile, command=["true"])
        profile_path = tmp_path / "bad_profile.json"
        import json as _json
        profile_path.write_text(_json.dumps(bad_profile), encoding="utf-8")
        with pytest.raises(ProfileValidationError, match="device=True"):
            Profile(profile_path).load(["true"])

        # Direct mutation after load is caught by validate_config before serialization
        mutated = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=proj, readonly=True)])
        mutated.bound_dirs[0].device = "false"  # type: ignore[assignment]
        with pytest.raises(ProfileValidationError, match="must be a boolean"):
            validate_config(mutated)

        # Valid read-only mount stays --ro-bind through load -> merge -> validate -> serialize
        valid_data = json.loads(meta_path.read_text(encoding="utf-8"))
        valid_data["bound_dirs"] = [{"path": str(proj), "readonly": True, "device": False}]
        meta_path.write_text(json.dumps(valid_data), encoding="utf-8")
        captured = {}
        with patch("bui.core.launch.load_profile", return_value=untrusted_config), \
             patch("bui.core.launch.execute_sandbox", side_effect=lambda cfg, *a, **k: captured.setdefault("cfg", cfg)):
            launch.run_compartment_command("mounts", ["true"], base_dir=comp_root, bind_cwd=False)
        cmd = captured["cfg"].build_command()
        assert "--ro-bind" in cmd and str(proj) in cmd
        assert "--dev-bind" not in cmd

        # Valid device mount (readonly=False, device=True) emits --dev-bind
        dev_bd = BoundDirectory(path=Path("/dev/null"), readonly=False, device=True)
        assert dev_bd.to_args() == ["--dev-bind", "/dev/null", "/dev/null"]
        assert Compartment.from_dict({"name": "ok", "bound_dirs": [{"path": "/dev/null", "readonly": False, "device": True}]}).bound_dirs[0].device is True

    def test_cgroup_path_confined_strictly_under_cgroup_root(self, tmp_path):
        fake_cg_root = tmp_path / "sys_fs_cgroup"
        fake_cg_root.mkdir()
        outside = tmp_path / "outside_dir"
        outside.mkdir()
        (outside / "cgroup.freeze").write_text("0\n")
        (outside / "cgroup.kill").write_text("0\n")
        (outside / "cgroup.procs").write_text("999999\n")

        # Symlink inside cgroup_root pointing outside must be rejected
        escape_link = fake_cg_root / "bui-escape.scope"
        escape_link.symlink_to(outside)

        # Direct path outside /sys/fs/cgroup (default cgroup_root) must be rejected
        assert validate_cgroup_dir(outside) is None
        assert validate_cgroup_dir(fake_cg_root, cgroup_root=fake_cg_root) is None
        assert validate_cgroup_dir(escape_link, cgroup_root=fake_cg_root) is None

        # Relative cgroup_path rejected in RunningInstance
        with pytest.raises(ValueError, match="absolute path"):
            RunningInstance(
                instance_id="rel1",
                compartment="a",
                command=["sh"],
                root_pid=99999999,
                cgroup_path="relative/cgroup",
            )

        # Lifecycle writes must NEVER touch files outside cgroup_root
        inst_outside = RunningInstance(
            instance_id="out1",
            compartment="a",
            command=["sh"],
            root_pid=99999999,
            cgroup_path=str(outside),
        )
        assert is_instance_alive(inst_outside) is False
        with pytest.raises(Exception):
            pause_instance(inst_outside, proc_root=tmp_path / "empty_proc")
        assert (outside / "cgroup.freeze").read_text() == "0\n"

        with pytest.raises(Exception):
            resume_instance(inst_outside, proc_root=tmp_path / "empty_proc")
        assert (outside / "cgroup.freeze").read_text() == "0\n"

        # Even during kill_instance, outside/cgroup.freeze and outside/cgroup.kill are untouched
        (outside / "cgroup.freeze").write_text("1\n")
        with patch("bui.core.runtime.lifecycle.os.kill"):
            kill_instance(inst_outside, running_dir=tmp_path / "r", proc_root=tmp_path / "empty_proc")
        assert (outside / "cgroup.freeze").read_text() == "1\n"
        assert (outside / "cgroup.kill").read_text() == "0\n"


class TestOverlaysAndTmpfsSize:
    """#202 (M-16): saved RAM overlays, bwrap --size bytes conversion, and non-home overlay isolation."""

    def test_saved_ram_overlay_survives_profile_round_trip(self, tmp_path):
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        cfg = SandboxConfig(command=["true"])
        cfg.overlays.append(OverlayConfig(source=str(src_dir), dest="/project", mode="overlay"))

        prof = Profile(tmp_path / "ram-ov.json")
        prof.save(cfg)
        loaded, warnings = prof.load(["true"])
        assert not any("unknown mode" in w for w in warnings)
        assert loaded.overlays[0].mode == "overlay"
        assert loaded.overlays[0].to_args() == ["--overlay-src", str(src_dir), "--tmp-overlay", "/project"]

    def test_parse_tmpfs_size_bytes_and_bwrap_serialization(self):
        assert parse_tmpfs_size_bytes("") is None
        assert parse_tmpfs_size_bytes("4096") == 4096
        assert parse_tmpfs_size_bytes("512K") == 512 * 1024
        assert parse_tmpfs_size_bytes("100m") == 100 * 1024 * 1024
        assert parse_tmpfs_size_bytes("2G") == 2 * 1024 * 1024 * 1024

        cfg = SandboxConfig(command=["true"])
        cfg.vfs.mount_tmp = True
        cfg.vfs.tmpfs_size = "512K"
        args = cfg.vfs.to_args()
        idx = args.index("--size")
        assert args[idx + 1] == str(512 * 1024)

    def test_non_home_persistent_overlays_avoid_slug_and_workdir_collisions(self, tmp_path, untrusted_config):
        comp_root = tmp_path / "compartments"
        comp = create_compartment("ovtest", policy="untrusted", base_dir=comp_root)

        # Pre-create a legacy overlay dir for /a/b-c to verify backwards-compatible reuse without collision
        legacy_dir = comp.get_dir(comp_root) / "overlays" / "a-b-c"
        legacy_dir.mkdir(parents=True)

        untrusted_config.overlays.append(OverlayConfig(source="/src1", dest="/a/b-c", mode="persistent"))
        untrusted_config.overlays.append(OverlayConfig(source="/src2", dest="/a-b/c", mode="persistent"))

        with patch("bui.core.launch.load_profile", return_value=untrusted_config), \
             patch("bui.core.launch.validate_network_filter", return_value=True), \
             patch("bui.core.launch.execute_sandbox") as mock_exec:
            launch.run_compartment_command("ovtest", ["true"], base_dir=comp_root, bind_cwd=False)

        final_cfg = mock_exec.call_args[0][0]
        non_home = [ov for ov in final_cfg.overlays if ov.dest in ("/a/b-c", "/a-b/c")]
        assert len(non_home) == 2
        # Legacy dir reused for first matching overlay; second gets distinct collision-free dir
        assert Path(non_home[0].write_dir) == legacy_dir
        assert Path(non_home[1].write_dir) != legacy_dir
        # Every non-home overlay gets its own dedicated work_dir
        assert non_home[0].work_dir != non_home[1].work_dir
        assert Path(non_home[0].work_dir).is_dir()
        assert Path(non_home[1].work_dir).is_dir()


class TestLogRedactionAndTuiMarkupEscaping:
    """#197 (M-17): wrapper-aware --setenv redaction and literal Rich Text rendering."""

    def test_redact_command_handles_systemd_pasta_and_bind_env_wrappers(self):
        nested = [
            "/usr/bin/systemd-run", "--user", "--scope", "--quiet", "--",
            "pasta", "--config-net", "--",
            "bwrap", "--setenv", "API_KEY", "super-secret-1", "--bind-env=TOKEN=super-secret-2",
            "--", "echo", "--setenv", "NOT_A_WRAPPER_FLAG", "keep-visible",
        ]
        redacted = redact_command_for_log(nested)
        joined = " ".join(redacted)
        assert "super-secret-1" not in joined
        assert "super-secret-2" not in joined
        assert "API_KEY <redacted>" in joined
        assert "--bind-env=TOKEN=<redacted>" in joined
        # User target command after final `--` is preserved verbatim
        assert redacted[-4:] == ["echo", "--setenv", "NOT_A_WRAPPER_FLAG", "keep-visible"]

    def test_foreground_headers_redact_setenv_values(self, capsys, tmp_path):
        cmd = ["bwrap", "--setenv", "GH_TOKEN", "ghp_supersecret123", "--", "bash"]
        print_execution_header(cmd)
        out1 = capsys.readouterr().out
        assert "ghp_supersecret123" not in out1
        assert "<redacted>" in out1

        print_audit_header(cmd, pcap_path=tmp_path / "audit.pcap")
        out2 = capsys.readouterr().out
        assert "ghp_supersecret123" not in out2
        assert "<redacted>" in out2

    @pytest.mark.asyncio
    async def test_tui_panels_render_untrusted_rich_markup_literally(self):
        malicious_host = "[bold red]PWNED[/bold red][link=https://evil]x[/link][/broken].example"
        malicious_proc = "[on red]fake-proc[/on red][/unclosed]"

        inst = RunningInstance(instance_id="m1", compartment="demo", command=["sh"], root_pid=1)
        proc = ProcessInfo(pid=10, ppid=1, name=malicious_proc, state="[red]S[/red]", cmdline=malicious_proc)
        snap = InstanceSnapshot(
            instance=inst,
            status="running",
            processes=[proc],
            process_tree=[proc],
            memory_bytes=0,
        )
        port_row = PortRow(
            proto="tcp",
            sandbox_port=8080,
            sandbox_display="127.0.0.1:8080",
            dial_address="127.0.0.1",
            process_label=malicious_proc,
            instance_id="m1",
            network_mode="filter",
        )

        class _Harness(App):
            def compose(self) -> ComposeResult:
                yield ListeningPortsPanel(id="ports")
                yield DnsLogPanel(id="dns")
                yield ProcessesTab(id="procs")

        app = _Harness()
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()

            ports_panel = app.query_one("#ports", ListeningPortsPanel)
            ports_panel.update_rows([port_row], listening_count=1, exposed_count=0)
            ports_cell = ports_panel.query_one("#ports-table", DataTable).get_row_at(0)[2]
            assert isinstance(ports_cell, Text)
            assert ports_cell.plain == malicious_proc
            assert ports_cell.spans == []

            dns_panel = app.query_one("#dns", DnsLogPanel)
            dns_panel.update_entries(
                [(snap, {"ts": 1700000000.0, "hostname": malicious_host, "action": "allow", "mode": "off"})],
                has_net_statuses=True,
            )
            dns_cell = dns_panel.query_one("#dns-log-table", DataTable).get_row_at(0)[1]
            assert isinstance(dns_cell, Text)
            assert dns_cell.plain == malicious_host
            assert dns_cell.spans == []

            proc_tab = app.query_one("#procs", ProcessesTab)
            proc_tab.render_snapshots([snap])
            cmd_cell = proc_tab.query_one("#proc-table", DataTable).get_row_at(0)[5]
            assert isinstance(cmd_cell, Text)
            assert cmd_cell.plain == malicious_proc
            assert cmd_cell.spans == []

            # ExposePortModal must not crash on broken Rich markup in process_hint
            app.push_screen(ExposePortModal(sandbox_port=8080, process_hint=malicious_proc))
            await pilot.pause()
            labels = [s.render() for s in app.screen.query(Static)]
            assert any(
                malicious_proc in getattr(r, "plain", str(r)) and not getattr(r, "spans", [])
                for r in labels
            )


class TestHygieneFixes:
    """#206 (M-23): PTY child FD hygiene, dbus_proxy RuntimeDirError import, hardened execute_bwrap."""

    def test_pty_child_closes_stray_inheritable_fds_and_keeps_extra_pass_fds(self, tmp_path):
        stray_r, stray_w = os.pipe()
        keep_r, keep_w = os.pipe()
        os.set_inheritable(stray_r, True)
        os.set_inheritable(keep_r, True)
        out_file = tmp_path / "child_fds.txt"

        probe = (
            f"import os; fds = sorted(int(x) for x in os.listdir('/proc/self/fd') if x.isdigit()); "
            f"open({str(out_file)!r}, 'w').write(','.join(map(str, fds)))"
        )
        try:
            rc = _run_with_pty([sys.executable, "-c", probe], extra_pass_fds=(keep_r,))
            assert rc == 0
        finally:
            for fd in (stray_r, stray_w, keep_r, keep_w):
                try:
                    os.close(fd)
                except OSError:
                    pass

        child_fds = {int(x) for x in out_file.read_text().split(",") if x}
        assert stray_r not in child_fds, f"Stray inheritable FD {stray_r} leaked into PTY child"
        assert keep_r in child_fds, f"Explicitly passed FD {keep_r} was closed in PTY child"

    def test_dbus_create_proxy_dir_handles_runtime_dir_error_fallback(self):
        with patch("bui.core.desktop.dbus_proxy.get_runtime_dir", side_effect=RuntimeDirError("unset")):
            proxy_dir = _create_proxy_dir()
        try:
            assert proxy_dir.is_dir()
            assert proxy_dir.name.startswith("bui-dbus-")
        finally:
            proxy_dir.rmdir()

    def test_execute_bwrap_validates_and_applies_git_protection(self, tmp_path):
        # 1. Invalid config fails closed before execvp
        bad_cfg = SandboxConfig(command=["true"])
        bad_cfg.user.uid = 999999
        with patch("os.execvp") as mock_execvp:
            with pytest.raises(SystemExit) as exc:
                cli.execute_bwrap(bad_cfg)
            assert exc.value.code == 1
        mock_execvp.assert_not_called()

        # 2. RW repo mount gets .git RO-bound before execvp
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        (repo / ".git" / "config").write_text("[core]\n")
        cfg = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=repo, readonly=False)])
        captured_cmd: list[str] = []

        def _capture_execvp(_prog, argv):
            captured_cmd.extend(argv)
            raise SystemExit(0)

        with patch("bui.cli.setup_virtual_files") as mock_vf, \
             patch("os.execvp", side_effect=_capture_execvp):
            mock_vf.return_value.get_file_map.return_value = {}
            with pytest.raises(SystemExit) as exc:
                cli.execute_bwrap(cfg)
            assert exc.value.code == 0

        triples = list(zip(captured_cmd, captured_cmd[1:], captured_cmd[2:]))
        assert ("--ro-bind", str(repo / ".git"), str(repo / ".git")) in triples
