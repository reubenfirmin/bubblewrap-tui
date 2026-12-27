"""Defensive policy contracts for codex_audit.md. All inputs are local fixtures."""

import os
import shlex
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from bui.core import launch
from bui.core.command_execution import _resolve_effective_net_mode
from bui.core.compartments import (
    CompartmentError,
    NetworkOverrides,
    apply_compartment_to_config,
    clone_compartment,
    create_compartment,
    list_compartment_secret_keys,
    list_compartments,
    load_compartment,
    reset_compartment,
    set_compartment_secret,
)
from bui.core.default_profiles import build_starter_profiles
from bui.core.model import BoundDirectory, OverlayConfig, SandboxConfig
from bui.core.net.control_server import LiveNetController
from bui.core.net.dns_forward import DNSForwarding
from bui.core.net.iptables import generate_iptables_rules
from bui.core.net.pasta_args import generate_pasta_args
from bui.core.profiles import deserialize, validate_config


def gap(reason):
    return pytest.mark.xfail(strict=True, raises=AssertionError, reason=reason)


@pytest.mark.parametrize("name", ["untrusted", "ai-cli", "browser", "ai-gui-electron"])
def test_starter_policy(name, monkeypatch):
    cfg = deserialize(SandboxConfig, build_starter_profiles()[name], command=["true"])
    assert validate_config(cfg) == []
    gui = name in {"browser", "ai-gui-electron"}
    assert cfg.desktop.allow_display == cfg.desktop.allow_dbus == gui
    assert not cfg.desktop.dbus_raw and not cfg.desktop.allow_audio and not cfg.desktop.allow_pipewire_raw
    assert cfg.namespace.enable_seccomp and cfg.namespace.seccomp_strict
    assert cfg.process.protect_git and cfg.environment.clear_env
    assert all(d.readonly and not d.device for d in cfg.bound_dirs)
    assert _resolve_effective_net_mode(cfg) == "filter"
    # Isolate common flags from desktop discovery on the test machine.
    monkeypatch.setattr("bui.core.bwrap.BubblewrapSerializer._get_desktop_args", lambda *_: [])
    argv = cfg.build_command()
    assert {"--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-uts",
            "--unshare-cgroup", "--clearenv"} <= set(argv)
    assert argv[argv.index("--cap-drop") + 1] == "ALL"
    pasta = generate_pasta_args(cfg.network_filter, auto_expose=False)
    for flag in ("--map-host-loopback", "-t", "-u", "-T", "-U"):
        assert pasta[pasta.index(flag) + 1] == "none"
    v4, v6 = generate_iptables_rules(cfg.network_filter, force_dns_proxy=True)
    for rules, destinations in (
        (v4, ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]),
        (v6, ["fc00::/7", "fe80::/10"]),
    ):
        output = [rule for rule in rules if " -A OUTPUT " in rule]
        assert output[0].endswith("-j BUI_KILLSWITCH")
        for dest in destinations:
            assert any(rule.endswith(f"-d {dest} -j DROP") for rule in output)


def test_distinct_compartment_storage_and_keys(tmp_path, untrusted_config):
    a, b = [create_compartment(n, base_dir=tmp_path) for n in ("red", "blue")]
    secret_path = set_compartment_secret(a.name, "TEST_KEY", "fixture", base_dir=tmp_path)
    assert secret_path.stat().st_mode & 0o777 == 0o600
    assert list_compartment_secret_keys(b.name, base_dir=tmp_path) == []
    home = apply_compartment_to_config(untrusted_config, b, base_dir=tmp_path)
    assert home == b.get_home_dir(tmp_path)
    assert not home.is_relative_to(a.get_dir(tmp_path))
    assert untrusted_config.overlays[0].write_dir == str(home)


@pytest.fixture
def captured_launch(tmp_path, monkeypatch, untrusted_config):
    project = tmp_path / "project"
    (project / ".git/hooks").mkdir(parents=True)
    (project / ".git/config").touch()
    monkeypatch.chdir(project)
    root = tmp_path / "state"
    create_compartment("scratch", base_dir=root, disposable=True)
    captured = Mock()
    monkeypatch.setattr(launch, "load_profile", lambda *_: untrusted_config)
    monkeypatch.setattr(launch, "execute_sandbox", captured)
    monkeypatch.setattr(launch, "validate_network_filter", lambda *_: True)
    monkeypatch.setattr(launch, "setup_virtual_files", lambda *_: Mock(get_file_map=lambda: {}))

    def run(**options):
        launch.run_compartment_command("scratch", ["true"], base_dir=root, **options)
        return captured.call_args.args[0]

    return run


def test_explicit_no_cwd_and_tmpfs(captured_launch):
    cfg = captured_launch(bind_cwd=False)
    assert not any(d.path == Path.cwd() for d in cfg.bound_dirs)
    assert cfg.overlays[0].mode == "tmpfs"


def test_explicit_workspace_gets_git_guards(captured_launch):
    cfg = captured_launch(bind_cwd=True)
    ro = {d.path for d in cfg.bound_dirs if d.readonly and d.layer_after_overlays}
    assert Path.cwd() / ".git" in ro


def test_auto_cwd_honors_explicit_read_only(captured_launch):
    cfg = captured_launch(bind_paths=[Path.cwd()])
    grants = [d for d in cfg.bound_dirs if (d.dest or d.path) == Path.cwd()]
    assert grants and all(d.readonly for d in grants)


def test_unchecked_manager_cwd_is_explicit(monkeypatch):
    from bui.manager import models

    run = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(models.subprocess, "run", run)
    monkeypatch.setattr(models.shutil, "which", lambda _: "bui-launch")
    models.spawn_compartment_launcher("scratch", ["true"], detach=True, bind_cwd=False)
    options, _, _ = launch.parse_launch_args(run.call_args.args[0][1:])
    assert options.bind_cwd is False


def test_interactive_dispatch_protects_git(tmp_path, monkeypatch):
    from bui import cli

    repo = tmp_path / "repo"
    (repo / ".git/hooks").mkdir(parents=True)
    (repo / ".git/config").touch()
    cfg = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(repo, readonly=False)])
    editor = SimpleNamespace(config=cfg, _execute_command=True, run=lambda: None)
    captured = Mock()
    monkeypatch.setattr("sys.argv", ["bui", "--", "true"])
    monkeypatch.setattr("bui.core.desktop.ensure_manager_desktop_entry", lambda: None)
    monkeypatch.setattr("bui.tui.app.BubblewrapTUI", lambda *a, **k: editor)
    monkeypatch.setattr(cli, "setup_virtual_files", lambda _: Mock(get_file_map=lambda: {}))
    monkeypatch.setattr(cli, "execute_sandbox", captured)
    cli.main()
    actual = captured.call_args.args[0]
    ro = {d.path for d in actual.bound_dirs if d.readonly and d.layer_after_overlays}
    assert repo / ".git" in ro


def test_tagged_display_excludes_original_absolute_socket(tmp_path, monkeypatch):
    from bui.core.model.serializers import desktop_to_args

    raw = str(tmp_path / "display")
    monkeypatch.setenv("WAYLAND_DISPLAY", raw)
    display = SimpleNamespace(type="wayland", paths=[raw], env_vars=["WAYLAND_DISPLAY"])
    monkeypatch.setattr("bui.core.detection.detect_display_server", lambda: display)
    cfg = SandboxConfig()
    cfg.desktop.allow_display = True
    args = desktop_to_args(cfg.desktop, wayland_security_socket="/private/tagged",
                           wayland_sandbox_path="/run/wayland-0", wayland_display_name="wayland-0")
    assert "/private/tagged" in args and raw not in args


def test_mixed_network_status_is_not_cut():
    from bui.manager.tabs.network_models import format_network_summary

    snaps = [SimpleNamespace(instance=SimpleNamespace(net_control_socket="test"),
                             status="running", net_rx_bytes=None, net_tx_bytes=None,
                             net_rx_rate=None, net_tx_rate=None)
             for _ in range(2)]
    _, cut = format_network_summary(
        compartment=None, snapshots=snaps, listening_count=0, exposed_count=0,
        net_statuses=[(snaps[0], {"cut": True}), (snaps[1], {"cut": False})],
    )
    assert not cut


def test_offline_override_wins(tmp_path, untrusted_config):
    comp = create_compartment("offline", network=NetworkOverrides(share_net=False),
                              base_dir=tmp_path)
    apply_compartment_to_config(untrusted_config, comp, base_dir=tmp_path)
    assert _resolve_effective_net_mode(untrusted_config) == "offline"


def test_filter_cannot_silently_select_direct(untrusted_config):
    untrusted_config.network.ip_mode = "off"
    untrusted_config.network.ip_cidrs.clear()
    assert _resolve_effective_net_mode(untrusted_config) != "full"


def test_failed_reload_keeps_deny_policy(monkeypatch):
    ctrl = LiveNetController(iptables_path="/fixture", dry_run=True)
    monkeypatch.setattr(ctrl, "_run_ipt_restore", lambda *_: False)
    policies = []

    def simulated_table(ipv6, args, **kwargs):
        if args[:2] == ["-P", "OUTPUT"]:
            policies.append(args[2])
        if args[:2] == ["-A", "OUTPUT"]:
            raise OSError("simulated interruption")

    monkeypatch.setattr(ctrl, "_run_ipt", simulated_table)
    result = ctrl.handle_request({"cmd": "firewall.reload", "ip_mode": "whitelist"})
    assert not result["ok"]
    assert policies and policies[-1] == "DROP"


def test_dns_change_requires_active_proxy():
    ctrl = LiveNetController(dry_run=True)
    assert not ctrl.handle_request({"cmd": "dns.block", "host": "example.invalid"})["ok"]


def test_strict_filter_rejects_rule_errors(monkeypatch, untrusted_config):
    from bui.core import seccomp_filter, virtual_files

    binding = Mock()
    builder = binding.SyscallFilter.return_value
    builder.add_rule.side_effect = OSError("simulated backend failure")
    builder.export_bpf.side_effect = lambda stream: stream.write(b"fixture")
    monkeypatch.setattr(seccomp_filter, "_get_seccomp_module", lambda: binding)
    files = Mock()
    try:
        virtual_files._add_seccomp_filter(files, untrusted_config)
    except seccomp_filter.SeccompError:
        return
    raise AssertionError("Strict mode continued after the backend rejected its rules")


def test_raw_bus_requires_boolean():
    from bui.core.profiles import ProfileValidationError

    data = build_starter_profiles()["browser"]
    data["_desktop_group"]["_values"]["dbus_raw"] = "false"
    try:
        cfg = deserialize(SandboxConfig, data, command=["true"])
        validate_config(cfg)
    except ProfileValidationError:
        return
    assert cfg.desktop.dbus_raw is False


def test_home_suggestion_preserves_filename(tmp_path):
    from bui.manager.launch_suggest import collect_compartment_suggestions

    comp = create_compartment("demo", base_dir=tmp_path)
    program = comp.get_home_dir(tmp_path) / ".local/bin/Demo Tool"
    program.parent.mkdir(parents=True)
    program.touch(mode=0o700)
    suggestions = collect_compartment_suggestions(
        comp, base_dir=tmp_path, applications_dir=tmp_path / "apps", bin_dir=tmp_path / "bin",
    )
    selected = next(item for item in suggestions if item.label == program.name)
    assert shlex.split(selected.command) == ["/home/sandbox/.local/bin/Demo Tool"]


def test_managed_shim_has_one_owner(tmp_path):
    from bui.core.desktop.shims import ShimError, add_shim

    for name in ("alpha", "beta"):
        create_compartment(name, base_dir=tmp_path)
    options = dict(shim_name="tool", base_dir=tmp_path, bin_dir=tmp_path / "bin")
    add_shim("alpha", "/bin/true", **options)
    try:
        add_shim("beta", "/bin/true", **options)
    except ShimError:
        return
    assert "tool" not in load_compartment("alpha", base_dir=tmp_path).launchers.shims


def test_failed_clone_is_not_published(tmp_path, monkeypatch):
    create_compartment("source", base_dir=tmp_path)
    monkeypatch.setattr("bui.core.compartments.storage._safe_copy_tree_fd",
                        Mock(side_effect=OSError("simulated copy failure")))
    with pytest.raises((OSError, CompartmentError)):
        clone_compartment("source", "clone", base_dir=tmp_path)
    assert [c.name for c in list_compartments(base_dir=tmp_path)] == ["source"]


def test_reset_requires_known_instance_state(tmp_path, monkeypatch):
    create_compartment("demo", base_dir=tmp_path)
    monkeypatch.setattr("bui.core.runtime.registry.get_running_instances_for",
                        Mock(side_effect=OSError("simulated registry failure")))
    remove = Mock()
    monkeypatch.setattr("bui.core.compartments.storage.safe_rmtree", remove)
    try:
        reset_compartment("demo", base_dir=tmp_path)
    except (OSError, CompartmentError):
        pass
    remove.assert_not_called()


def test_temp_cleanup_requires_known_instance_state(tmp_path, monkeypatch):
    from bui.core import fileutils

    (tmp_path / "bui-net-fixture").mkdir()
    monkeypatch.setattr("bui.core.runtime.registry.list_running_instances",
                        Mock(side_effect=OSError("simulated registry error")))
    remove = Mock()
    monkeypatch.setattr(fileutils, "safe_rmtree", remove)
    try:
        fileutils.clean_temp_files(tmp_dir=tmp_path)
    except OSError:
        pass
    remove.assert_not_called()


def test_valid_overlay_keeps_its_source(tmp_path, untrusted_config):
    overlay = OverlayConfig(source=str(tmp_path), dest="/project", mode="overlay")
    untrusted_config.overlays.append(overlay)
    validate_config(untrusted_config)
    assert overlay.to_args() == ["--overlay-src", str(tmp_path), "--tmp-overlay", "/project"]


@pytest.mark.parametrize("copy_home", [True, False])
def test_clone_scope(tmp_path, copy_home):
    project = tmp_path / "project"
    project.mkdir()
    src = create_compartment("source", base_dir=tmp_path, env_vars={"LABEL": "fixture"},
                             bound_dirs=[BoundDirectory(path=project, readonly=False)])
    (src.get_home_dir(tmp_path) / "marker").touch()
    set_compartment_secret("source", "TEST_KEY", "fixture", base_dir=tmp_path)
    clone_compartment("source", "clone", copy_home=copy_home, base_dir=tmp_path)
    clone = load_compartment("clone", base_dir=tmp_path)
    assert (clone.get_home_dir(tmp_path) / "marker").exists() == copy_home
    assert list_compartment_secret_keys("clone", base_dir=tmp_path) == []
    # Characterize the grants that survive even when the home is omitted.
    assert clone.env_vars == src.env_vars
    assert clone.bound_dirs[0].path == project and not clone.bound_dirs[0].readonly


def test_profile_override_retains_compartment_state(tmp_path, monkeypatch, untrusted_config):
    comp = create_compartment("demo", base_dir=tmp_path, policy="ai-cli")
    secret = set_compartment_secret("demo", "TEST_KEY", "fixture", base_dir=tmp_path)
    captured = Mock()
    monkeypatch.setattr(launch, "load_profile", Mock(return_value=untrusted_config))
    monkeypatch.setattr(launch, "execute_sandbox", captured)
    monkeypatch.setattr(launch, "validate_network_filter", lambda *_: True)
    monkeypatch.setattr(launch, "setup_virtual_files", lambda _: Mock(get_file_map=lambda: {}))
    launch.run_compartment_command(
        "demo", ["true"], base_dir=tmp_path, bind_cwd=False, profile_override="untrusted",
    )
    launch.load_profile.assert_called_once_with("untrusted", ["true"])
    assert captured.call_args.args[0].overlays[0].write_dir == str(comp.get_home_dir(tmp_path))
    assert captured.call_args.kwargs["secrets_file"] == str(secret)
    assert captured.call_args.kwargs["secret_keys"] == ["TEST_KEY"]


def test_starter_reload_preserves_dual_stack_rules(tmp_path, untrusted_config):
    dns = DNSForwarding(servers=(("169.254.53.53", "127.0.0.53"), ("fd00::53", "::1")))
    ctrl = LiveNetController(
        dry_run=True, dns_rules_file=tmp_path / "rules", dns_aliases=[a for a, _ in dns.servers],
        initial_state={"ip_mode": "blacklist", "ip_cidrs": untrusted_config.network.ip_cidrs},
    )
    initial = generate_iptables_rules(untrusted_config.network_filter, dns, force_dns_proxy=True)

    def normalize(rules):
        # Only the order within the contiguous loopback DNS accepts is immaterial.
        indices = [i for i, rule in enumerate(rules) if rule[2:4] == ["-o", "lo"]]
        assert indices == list(range(indices[0], indices[0] + 4))
        lo, hi = indices[0], indices[-1] + 1
        assert all(rule[-1] == "ACCEPT" for rule in rules[lo:hi])
        return rules[:lo] + sorted(rules[lo:hi]) + rules[hi:]

    for ipv6, rules in zip((False, True), initial, strict=True):
        assert normalize([r.split()[1:] for r in rules]) == normalize(ctrl._build_family_rules(ipv6))


def test_starter_requires_ipv6_backend(monkeypatch, untrusted_config):
    from bui.core.net.filtering import validate_filtering_requirements

    monkeypatch.setattr("bui.core.net.iptables.find_iptables", lambda: ("/fixture", None, False))
    with pytest.raises(SystemExit, match="1"):
        validate_filtering_requirements(untrusted_config.network_filter)


def test_default_bus_grants_are_scoped():
    from bui.core.desktop.dbus_proxy import build_dbus_proxy_args

    args = build_dbus_proxy_args("unix:path=/fixture", "/proxy", proxy_bin="proxy")
    assert "--filter" in args
    assert {arg for arg in args if arg.startswith("--talk=")} == {
        "--talk=org.freedesktop.Notifications",
        "--talk=org.kde.StatusNotifierWatcher",
        "--talk=org.freedesktop.StatusNotifierWatcher",
    }
    assert {arg for arg in args if arg.startswith("--call=")} == {
        f"--call=org.freedesktop.portal.Desktop=org.freedesktop.{interface}.*"
        for interface in ("portal.Settings", "portal.FileChooser", "portal.Request", "DBus.Properties")
    }
    assert not any(arg.startswith(("--own=", "--see=")) for arg in args)


def test_foreground_audit_registers_instance(monkeypatch, untrusted_config):
    from bui.core.net import pasta_exec

    proc = SimpleNamespace(pid=4242, wait=Mock(return_value=0), terminate=Mock())
    popen = Mock(return_value=proc)
    monkeypatch.setattr(pasta_exec, "subprocess", SimpleNamespace(Popen=popen, run=Mock(), SubprocessError=OSError))
    monkeypatch.setattr(pasta_exec, "generate_pasta_args", lambda *_: ["pasta"])
    untrusted_config.network.network_mode = "audit"
    register = Mock()
    pasta_exec.execute_with_audit(
        untrusted_config, None, lambda *_: ["bwrap", "--", "true"], quiet=True, on_spawn=register,
    )
    register.assert_called_once_with(4242)


def test_freeze_requires_confirmation(tmp_path):
    from bui.core.runtime.inspector import _is_cgroup_frozen

    (tmp_path / "cgroup.freeze").write_text("1\n")
    (tmp_path / "cgroup.events").write_text("populated 1\nfrozen 0\n")
    assert _is_cgroup_frozen(tmp_path) is not True


def test_terminal_metadata_is_single_line():
    from bui.core.fileutils import sanitize_terminal_text

    assert sanitize_terminal_text("first\nsecond\rthird\x00") == "first second third "


def test_scoped_command_redacts_custom_env():
    from bui.core.process_runner import redact_command_for_log
    from bui.core.runtime.scope import wrap_with_systemd_scope

    cmd = ["bwrap", "--setenv", "TEST", "fixture-value", "--", "true"]
    wrapped = wrap_with_systemd_scope(cmd, "bui-test.scope", systemd_run_bin="/fixture")
    assert "fixture-value" not in redact_command_for_log(wrapped)


def test_expired_cache_refreshes_only_once(tmp_path):
    from bui.core.update_check import check_for_update

    fetch = Mock(return_value="2.0.0")
    for now in (100, 111, 112):
        check_for_update("1.0.0", cache_dir=tmp_path, now=now, interval=10, fetch_fn=fetch)
    assert fetch.call_count == 2


def test_log_rotation_reads_only_a_bounded_tail(tmp_path, monkeypatch):
    from bui.core import process_runner

    monkeypatch.setattr(process_runner, "MAX_LAUNCH_LOG_BYTES", 64)
    log = tmp_path / "launch.log"
    log.write_bytes(b"fixture\n" * 16)
    read_all = Mock(wraps=log.read_bytes)
    monkeypatch.setattr(Path, "read_bytes", read_all)
    opened = process_runner._open_bounded_log(log)
    if opened is None:
        pytest.fail("The fixture log could not be opened")
    os.close(opened[0])
    read_all.assert_not_called()
    assert log.stat().st_size <= 64
