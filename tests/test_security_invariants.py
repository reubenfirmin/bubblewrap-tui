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
from functools import partial
from helpers.procfs import can_run_live_bwrap
import subprocess
import sys
from unittest.mock import patch
from bui.core.model import SandboxConfig
from bui.core.net.dns_proxy import DNS_PROXY_SCRIPT_PATH, get_dns_proxy_init_commands
from bui.core.net.filtering import (
    _build_control_server_plan,
    build_pasta_bootstrap_cmd,
    resolve_pasta_python_executable,
)
from bui.core.net.port_forwarder import ensure_port_forwarder
from bui.core.runtime.detach_holder import spawn_detach_holder
from bui.core.runtime.registry import RunningInstance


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
    monkeypatch.setattr("bui.core.runtime.registry.get_running_instances_for_compartment",
                        Mock(side_effect=OSError("simulated registry failure")))
    remove = Mock()
    monkeypatch.setattr("bui.core.compartments.storage.safe_rmtree", remove)
    try:
        reset_compartment("demo", base_dir=tmp_path)
    except (OSError, CompartmentError):
        pass
    remove.assert_not_called()


def test_temp_cleanup_requires_known_instance_state(tmp_path, monkeypatch):
    from bui.core.runtime import cleanup

    (tmp_path / "bui-net-fixture").mkdir()
    monkeypatch.setattr("bui.core.runtime.cleanup.list_running_instances",
                        Mock(side_effect=OSError("simulated registry error")))
    remove = Mock()
    monkeypatch.setattr(cleanup, "safe_rmtree", remove)
    try:
        cleanup.clean_temp_files(tmp_dir=tmp_path)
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
    set_compartment_secret("demo", "TEST_KEY", "fixture", base_dir=tmp_path)
    captured = Mock()
    monkeypatch.setattr(launch, "load_profile", Mock(return_value=untrusted_config))
    monkeypatch.setattr(launch, "execute_sandbox", captured)
    monkeypatch.setattr(launch, "validate_network_filter", lambda *_: True)
    monkeypatch.setattr(launch, "setup_virtual_files", lambda _: Mock(get_file_map=lambda: {}))
    # untrusted defaults to explicit-only secret delivery (#236) while retaining compartment home
    launch.run_compartment_command(
        "demo", ["true"], base_dir=tmp_path, bind_cwd=False, profile_override="untrusted",
    )
    launch.load_profile.assert_called_once_with("untrusted", ["true"])
    assert captured.call_args.args[0].overlays[0].write_dir == str(comp.get_home_dir(tmp_path))
    assert captured.call_args.kwargs["secrets_payload"] is None
    assert captured.call_args.kwargs["secret_keys"] is None

    # Explicit --secret still injects compartment secret in-memory via secrets_payload
    launch.run_compartment_command(
        "demo",
        ["true"],
        base_dir=tmp_path,
        bind_cwd=False,
        profile_override="untrusted",
        secret_names=["TEST_KEY"],
    )
    assert "TEST_KEY=fixture" in captured.call_args.kwargs["secrets_payload"]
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
    from bui.core.net.filtering import FilteringRequirementError, validate_filtering_requirements

    monkeypatch.setattr("bui.core.net.iptables.find_iptables", lambda: ("/fixture", None, False))
    with pytest.raises(FilteringRequirementError, match="ip6tables"):
        validate_filtering_requirements(untrusted_config.network_filter)


def test_default_bus_grants_are_scoped():
    from bui.core.desktop.dbus_proxy import (
        DEFAULT_DBUS_BROADCAST,
        DEFAULT_DBUS_CALL,
        build_dbus_proxy_args,
    )

    args = build_dbus_proxy_args("unix:path=/fixture", "/proxy", proxy_bin="proxy")
    assert "--filter" in args
    assert {arg for arg in args if arg.startswith("--talk=")} == set()
    assert {arg for arg in args if arg.startswith("--call=")} == {
        f"--call={rule}" for rule in DEFAULT_DBUS_CALL
    }
    assert {arg for arg in args if arg.startswith("--broadcast=")} == {
        f"--broadcast={rule}" for rule in DEFAULT_DBUS_BROADCAST
    }
    # Every default --call= and --broadcast= rule MUST pin an explicit object path (@/) (#305)
    for arg in args:
        if arg.startswith(("--call=", "--broadcast=")):
            assert "@/" in arg, f"Unpinned D-Bus rule: {arg}"
    assert not any("DBus.Properties.Set" in arg or "DBus.Properties.*" in arg for arg in args)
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


# ---------------------------------------------------------------------------
# #186 (A2-01): Overlapping read-only binds vs automatic CWD mounts
# ---------------------------------------------------------------------------


_can_run_live_bwrap = partial(can_run_live_bwrap, require_env=False)


def _prepare_overlap_config(tmp_path, monkeypatch, cwd: Path, bound_dirs: list[BoundDirectory]):
    """Run compartment launch planning (ai-cli, offline, no host PATH) and return config."""
    root = tmp_path / "comp-state"
    comp_name = "overlap-test"
    if not (root / comp_name).exists():
        create_compartment(
            comp_name,
            policy="ai-cli",
            bound_dirs=bound_dirs,
            network=NetworkOverrides(share_net=False, network_mode="off", ip_mode="off"),
            base_dir=root,
        )
    cfg = deserialize(SandboxConfig, build_starter_profiles()["ai-cli"], command=["true"])
    cfg.network.share_net = False
    cfg.network.network_mode = "off"
    cfg.network.ip_mode = "off"
    cfg.network.bind_resolv_conf = False
    cfg.network.bind_ssl_certs = False
    cfg.process.bind_host_path = False
    cfg.process.protect_git = False
    cfg.overlays = []
    cfg.bound_dirs = [BoundDirectory(path=Path(p), readonly=True) for p in ("/usr", "/bin", "/lib", "/lib64", "/sbin") if Path(p).exists()]
    monkeypatch.chdir(cwd)
    captured = Mock()
    monkeypatch.setattr(launch, "load_profile", lambda *_: cfg)
    monkeypatch.setattr(launch, "execute_sandbox", captured)
    monkeypatch.setattr(launch, "validate_network_filter", lambda *_: True)
    monkeypatch.setattr(launch, "setup_virtual_files", lambda *_: Mock(get_file_map=lambda: {}))
    launch.run_compartment_command(comp_name, ["true"], base_dir=root)
    return captured.call_args.args[0]


def test_auto_cwd_overlap_exact_parent_child_alias_and_remap(tmp_path, monkeypatch):
    project = tmp_path / "project"
    sub = project / "sub"
    sub.mkdir(parents=True)
    alias = tmp_path / "alias"
    alias.symlink_to(project)
    other = tmp_path / "other"
    other.mkdir()

    # 1. Exact match: RO project, CWD project -> no RW bind added
    cfg = _prepare_overlap_config(tmp_path / "c1", monkeypatch, project, [BoundDirectory(project, readonly=True)])
    assert all(bd.readonly for bd in cfg.bound_dirs if (bd.dest or bd.path) in (project, sub))

    # 2. RO parent, child CWD -> auto-CWD suppressed
    cfg = _prepare_overlap_config(tmp_path / "c2", monkeypatch, sub, [BoundDirectory(project, readonly=True)])
    assert not any(not bd.readonly and (bd.dest or bd.path) == sub for bd in cfg.bound_dirs)

    # 3. RO child, parent CWD -> parent RW allowed, emitted before child RO
    cfg = _prepare_overlap_config(tmp_path / "c3", monkeypatch, project, [BoundDirectory(sub, readonly=True)])
    cmd = cfg.build_command()
    bind_proj_idx = next(i for i in range(len(cmd) - 2) if cmd[i] == "--bind" and cmd[i + 2] == str(project))
    ro_sub_idx = next(i for i in range(len(cmd) - 2) if cmd[i] == "--ro-bind" and cmd[i + 2] == str(sub))
    assert bind_proj_idx < ro_sub_idx

    # 4a. Symlink alias: RO project, CWD alias/sub -> suppressed
    cfg = _prepare_overlap_config(tmp_path / "c4a", monkeypatch, alias / "sub", [BoundDirectory(project, readonly=True)])
    assert not any(not bd.readonly and (bd.dest or bd.path) == alias / "sub" for bd in cfg.bound_dirs)

    # 4b. Symlink alias: RO alias, CWD project/sub -> suppressed
    cfg = _prepare_overlap_config(tmp_path / "c4b", monkeypatch, sub, [BoundDirectory(alias, readonly=True)])
    assert not any(not bd.readonly and (bd.dest or bd.path) == sub for bd in cfg.bound_dirs)

    # 4c. Symlink alias: RO alias/sub, CWD project -> suppressed (alias dest != project/sub)
    cfg = _prepare_overlap_config(tmp_path / "c4c", monkeypatch, project, [BoundDirectory(alias / "sub", readonly=True)])
    assert not any(not bd.readonly and (bd.dest or bd.path) == project for bd in cfg.bound_dirs)

    # 4d. Symlink alias: RO project/sub, CWD alias -> suppressed (dest != alias/sub)
    cfg = _prepare_overlap_config(tmp_path / "c4d", monkeypatch, alias, [BoundDirectory(sub, readonly=True)])
    assert not any(not bd.readonly and (bd.dest or bd.path) == alias for bd in cfg.bound_dirs)

    # 5a. Remapped RO parent: project -> /workspace, CWD project/sub -> suppressed & chdir unset
    cfg = _prepare_overlap_config(
        tmp_path / "c5a", monkeypatch, sub, [BoundDirectory(project, readonly=True, dest=Path("/workspace"))]
    )
    assert not any(not bd.readonly and (bd.dest or bd.path) == sub for bd in cfg.bound_dirs)
    assert cfg.process.chdir == ""

    # 5b. Remapped RO child: project/sub -> /ro-sub, CWD project -> suppressed (would expose sub RW)
    cfg = _prepare_overlap_config(
        tmp_path / "c5b", monkeypatch, project, [BoundDirectory(sub, readonly=True, dest=Path("/ro-sub"))]
    )
    assert not any(not bd.readonly and (bd.dest or bd.path) == project for bd in cfg.bound_dirs)

    # 5c. Remapped RO into child: other -> project/sub, CWD project -> project RW before sub RO
    cfg = _prepare_overlap_config(
        tmp_path / "c5c", monkeypatch, project, [BoundDirectory(other, readonly=True, dest=sub)]
    )
    cmd = cfg.build_command()
    bind_proj_idx = next(i for i in range(len(cmd) - 2) if cmd[i] == "--bind" and cmd[i + 2] == str(project))
    ro_sub_idx = next(i for i in range(len(cmd) - 2) if cmd[i] == "--ro-bind" and cmd[i + 2] == str(sub))
    assert bind_proj_idx < ro_sub_idx


@pytest.mark.skipif(not _can_run_live_bwrap(), reason="Requires live bubblewrap with user namespaces")
def test_live_bwrap_overlapping_ro_binds_preserve_readonly(tmp_path, monkeypatch):
    import json
    import subprocess
    import sys

    project = tmp_path / "project"
    sub = project / "sub"
    sub.mkdir(parents=True)
    alias = tmp_path / "alias"
    alias.symlink_to(project)
    other = tmp_path / "other"
    other.mkdir()

    probe = (
        "import json, os, sys\n"
        "out = {}\n"
        "for p in sys.argv[1:]:\n"
        "    out[p] = 'ABSENT' if not os.path.exists(p) else ('RO' if (os.statvfs(p).f_flag & os.ST_RDONLY) else 'RW')\n"
        "print(json.dumps(out))\n"
    )

    def run_case(tag: str, cwd: Path, binds: list[BoundDirectory], check_paths: list[str]) -> dict[str, str]:
        cfg = _prepare_overlap_config(tmp_path / tag, monkeypatch, cwd, binds)
        cfg.namespace.unshare_cgroup = False
        cfg.process.new_session = False
        cfg.command = ["python3", "-c", probe, *check_paths]
        cmd = cfg.build_command()
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        assert res.returncode == 0, res.stderr
        return json.loads(res.stdout)

    # 1. Exact match: project RO, cwd project
    obs = run_case("l1", project, [BoundDirectory(project, readonly=True)], [str(project), str(sub)])
    assert obs == {str(project): "RO", str(sub): "RO"}

    # 2. RO parent, child cwd
    obs = run_case("l2", sub, [BoundDirectory(project, readonly=True)], [str(project), str(sub)])
    assert obs == {str(project): "RO", str(sub): "RO"}

    # 3. RO child, parent cwd
    obs = run_case("l3", project, [BoundDirectory(sub, readonly=True)], [str(project), str(sub)])
    assert obs == {str(project): "RW", str(sub): "RO"}

    # 4. Symlink aliases
    obs = run_case("l4a", alias / "sub", [BoundDirectory(project, readonly=True)], [str(project), str(sub), str(alias / "sub")])
    assert obs[str(project)] == "RO" and obs[str(sub)] == "RO" and obs[str(alias / "sub")] == "ABSENT"

    obs = run_case("l4b", sub, [BoundDirectory(alias, readonly=True)], [str(alias), str(alias / "sub"), str(sub)])
    assert obs[str(alias)] == "RO" and obs[str(alias / "sub")] == "RO" and obs[str(sub)] == "ABSENT"

    obs = run_case("l4c", project, [BoundDirectory(alias / "sub", readonly=True)], [str(project), str(sub), str(alias / "sub")])
    assert obs[str(alias / "sub")] == "RO" and obs[str(project)] == "ABSENT" and obs[str(sub)] == "ABSENT"

    obs = run_case("l4d", alias, [BoundDirectory(sub, readonly=True)], [str(alias), str(sub)])
    assert obs[str(sub)] == "RO" and obs[str(alias)] == "ABSENT"

    # 5. Remapped destinations
    obs = run_case(
        "l5a", sub, [BoundDirectory(project, readonly=True, dest=Path("/workspace"))], ["/workspace/sub", str(sub)]
    )
    assert obs == {"/workspace/sub": "RO", str(sub): "ABSENT"}

    obs = run_case(
        "l5b", project, [BoundDirectory(sub, readonly=True, dest=Path("/ro-sub"))], ["/ro-sub", str(project), str(sub)]
    )
    assert obs == {"/ro-sub": "RO", str(project): "ABSENT", str(sub): "ABSENT"}

    obs = run_case(
        "l5c", project, [BoundDirectory(other, readonly=True, dest=sub)], [str(project), str(sub)]
    )
    assert obs == {str(project): "RW", str(sub): "RO"}


# ---------------------------------------------------------------------------
# Issue #191: Fail-closed registry, registration abort, locks, PID reuse, TUI
# ---------------------------------------------------------------------------


def test_malformed_record_preserved_and_blocks_destructive_ops(tmp_path):
    """#191: Inject real malformed JSON below outer guards; never delete and block ops."""
    from bui.core import fileutils
    from bui.core.compartments import destroy_compartment
    from bui.core.runtime.registry import RegistryStateError, list_running_instances

    comp_root = tmp_path / "compartments"
    rdir = tmp_path / "running"
    rdir.mkdir()
    bad_record = rdir / "corrupt01.json"
    bad_record.write_text("{not-valid-json")

    comp = create_compartment("demo", base_dir=comp_root)
    marker = comp.get_home_dir(comp_root) / "keep.txt"
    marker.write_text("precious")

    # Even with prune_stale=True, malformed record is preserved on disk
    assert list_running_instances(prune_stale=True, running_dir=rdir) == []
    assert bad_record.exists()

    # Strict mode raises RegistryStateError and leaves file intact
    with pytest.raises(RegistryStateError):
        list_running_instances(prune_stale=True, strict=True, running_dir=rdir)
    assert bad_record.exists()

    # Destructive operations fail closed while registry state is unknown
    with pytest.raises(CompartmentError, match="Cannot verify running instances"):
        reset_compartment("demo", base_dir=comp_root, running_dir=rdir)
    assert marker.exists()

    with pytest.raises(CompartmentError, match="Cannot verify running instances"):
        destroy_compartment("demo", base_dir=comp_root, running_dir=rdir)
    assert marker.exists()

    with pytest.raises(CompartmentError, match="Cannot verify running instances"):
        clone_compartment("demo", "demo2", copy_home=True, base_dir=comp_root, running_dir=rdir)
    assert not (comp_root / "demo2").exists()

    tmp_dir = tmp_path / "tmp"
    tmp_dir.mkdir()
    victim = tmp_dir / "bui-net-fixture"
    victim.mkdir()
    from bui.core.runtime import cleanup

    with pytest.raises(RegistryStateError):
        cleanup.clean_temp_files(tmp_dir=tmp_dir, running_dir=rdir)
    assert victim.exists()


def test_unreadable_cgroup_procs_fails_closed(tmp_path, monkeypatch):
    """#191: Non-ENOENT errors reading cgroup.procs must not look like a dead instance."""
    from bui.core.runtime.registry import (
        RegistryStateError,
        RunningInstance,
        is_instance_alive,
    )

    cg_dir = tmp_path / "bui-test.scope"
    cg_dir.mkdir()
    procs = cg_dir / "cgroup.procs"
    procs.write_text("")
    inst = RunningInstance(
        instance_id="cgerr001",
        compartment="demo",
        command=["true"],
        root_pid=99999999,
        cgroup_path=str(cg_dir),
    )

    orig_read_text = Path.read_text

    def deny_procs(self, *args, **kwargs):
        if self == procs:
            raise PermissionError("simulated cgroup read error")
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", deny_procs)
    assert is_instance_alive(inst, cgroup_root=tmp_path, strict=False) is True
    with pytest.raises(RegistryStateError):
        is_instance_alive(inst, cgroup_root=tmp_path, strict=True)


def test_compartment_name_colliding_with_other_instance_id(tmp_path):
    """#191: 8-char compartment name matching another instance_id selects only its own compartment."""
    from bui.core.runtime.registry import (
        RunningInstance,
        get_running_instances_for_compartment,
        register_running_instance,
    )

    rdir = tmp_path / "running"
    from bui.core.runtime.registry import read_pid_starttime

    my_st = read_pid_starttime(os.getpid())
    other = RunningInstance(
        instance_id="deadbeef",
        compartment="unrelated",
        command=["sleep", "10"],
        root_pid=os.getpid(),
        root_pid_starttime=my_st,
    )
    own = RunningInstance(
        instance_id="abcd1234",
        compartment="deadbeef",
        command=["sleep", "10"],
        root_pid=os.getpid(),
        root_pid_starttime=my_st,
    )
    register_running_instance(other, running_dir=rdir)
    register_running_instance(own, running_dir=rdir)

    matches = get_running_instances_for_compartment("deadbeef", running_dir=rdir)
    assert [m.instance_id for m in matches] == ["abcd1234"]


def test_failed_registration_aborts_and_reaps_child(tmp_path, monkeypatch, untrusted_config):
    """#191: Registration failure in execute_sandbox / runners aborts and reaps the spawned child."""
    import sys
    import time

    from bui.core.command_execution import execute_sandbox
    from bui.core.process_runner import _run_detached, _run_without_pty

    # 1. _run_without_pty reaps child on on_spawn failure
    spawned: list[int] = []

    def fail_spawn(pid: int) -> None:
        spawned.append(pid)
        raise OSError("disk full")

    with pytest.raises(OSError, match="disk full"):
        _run_without_pty([sys.executable, "-c", "import time; time.sleep(30)"], on_spawn=fail_spawn)
    assert len(spawned) == 1
    with pytest.raises(ProcessLookupError):
        os.kill(spawned[0], 0)

    # 2. _run_detached reaps child and never calls on_cleanup_handoff on on_spawn failure
    spawned_det: list[int] = []
    handed_off: list[bool] = []

    def fail_det(pid: int) -> None:
        spawned_det.append(pid)
        raise OSError("registry readonly")

    with pytest.raises(OSError, match="registry readonly"):
        _run_detached(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            on_spawn=fail_det,
            on_cleanup_handoff=lambda: handed_off.append(True),
        )
    assert len(spawned_det) == 1
    assert handed_off == []
    time.sleep(0.05)
    with pytest.raises(ProcessLookupError):
        os.kill(spawned_det[0], 0)

    # 3. execute_sandbox propagates typed RuntimeRegistrationError instead of returning normally (#273)
    from bui.core.runtime import RuntimeRegistrationError

    comp_root = tmp_path / "compartments"
    rt_dir = tmp_path / "rt"
    rt_dir.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))
    create_compartment("demo", base_dir=comp_root)
    untrusted_config.network.share_net = False
    monkeypatch.setattr("bui.core.runtime.has_systemd_user_session", lambda: False)
    monkeypatch.setattr(
        "bui.core.runtime.register_running_instance",
        Mock(side_effect=OSError("simulated registration failure")),
    )
    untrusted_config.command = [sys.executable, "-c", "import time; time.sleep(30)"]
    with pytest.raises(RuntimeRegistrationError, match="simulated registration failure"):
        execute_sandbox(
            untrusted_config,
            None,
            lambda cfg, _fm: list(cfg.command),
            "demo",
            [],
            use_pty=False,
            quiet=True,
            compartment_base_dir=comp_root,
        )


def test_compartment_lock_serializes_concurrent_clone_and_lifecycle(tmp_path):
    """#191: Concurrent clone_compartment cannot overwrite dst_dir; lock blocks destroy."""
    from concurrent.futures import ThreadPoolExecutor

    from bui.core.compartments import destroy_compartment
    from bui.core.compartments.storage import compartment_lock

    comp_root = tmp_path / "compartments"
    create_compartment("src", base_dir=comp_root)

    def try_clone(_idx: int) -> str:
        try:
            clone_compartment("src", "dst", copy_home=True, base_dir=comp_root)
            return "ok"
        except CompartmentError:
            return "exists"

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(try_clone, range(4)))
    assert results.count("ok") == 1
    assert results.count("exists") == 3

    # Verify exclusive destroy waits for a held shared launch lock
    import threading
    import time

    events: list[str] = []
    locked = threading.Event()

    def hold_shared() -> None:
        with compartment_lock("src", base_dir=comp_root, shared=True):
            events.append("launch-start")
            locked.set()
            time.sleep(0.2)
            events.append("launch-registered")

    def run_destroy() -> None:
        locked.wait(timeout=2.0)
        destroy_compartment("src", base_dir=comp_root, running_dir=tmp_path / "running")
        events.append("destroyed")

    t1 = threading.Thread(target=hold_shared)
    t2 = threading.Thread(target=run_destroy)
    t1.start()
    t2.start()
    t1.join(timeout=3.0)
    t2.join(timeout=3.0)
    assert events == ["launch-start", "launch-registered", "destroyed"]


def test_detach_holder_rejects_unverified_or_stale_terminate_pid():
    """#191: detach_holder refuses bare PIDs and mismatched <pid>:<starttime> tokens."""
    import subprocess
    import sys

    from bui.core.runtime.detach_holder import main as holder_main, terminate_verified_pid
    from bui.core.runtime.registry import read_pid_starttime

    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        real_start = read_pid_starttime(sleeper.pid)
        assert real_start is not None
        wrong_start = real_start + 99999

        assert terminate_verified_pid(sleeper.pid, None) is False
        assert terminate_verified_pid(sleeper.pid, wrong_start) is False
        assert sleeper.poll() is None

        # Running holder_main with already-exited target PID and bare/mismatched tokens
        # must NOT terminate our live sleeper process.
        dead_child = subprocess.Popen([sys.executable, "-c", "pass"])
        dead_child.wait(timeout=2.0)
        rc = holder_main([
            "--pid", str(dead_child.pid),
            "--terminate-pid", str(sleeper.pid),
            "--terminate-pid", f"{sleeper.pid}:{wrong_start}",
        ])
        assert rc == 0
        assert sleeper.poll() is None

        # Verified token terminates cleanly
        assert terminate_verified_pid(sleeper.pid, real_start) is True
        sleeper.wait(timeout=3.0)
        assert sleeper.poll() is not None
    finally:
        if sleeper.poll() is None:
            sleeper.kill()
            sleeper.wait()


@pytest.mark.asyncio
async def test_manager_stop_destroy_reset_error_and_running_dir(tmp_path, monkeypatch):
    """#191: Manager catches RuntimeControlError, refuses destroy on kill failure, passes running_dir."""
    from bui.core.runtime.lifecycle import RuntimeControlError
    from bui.core.runtime.registry import RunningInstance, read_pid_starttime, register_running_instance
    from bui.manager.app import CompartmentManagerApp
    from bui.manager.inspector import CompartmentInspectorScreen

    comp_root = tmp_path / "compartments"
    rdir = tmp_path / "running"
    create_compartment("demo", base_dir=comp_root)
    inst = RunningInstance(
        instance_id="live0099",
        compartment="demo",
        command=["sleep", "10"],
        root_pid=os.getpid(),
        root_pid_starttime=read_pid_starttime(os.getpid()),
    )
    register_running_instance(inst, running_dir=rdir)

    seen_reset_rdir: list[Path | None] = []

    def fake_reset(name, base_dir=None, *, running_dir=None):
        seen_reset_rdir.append(running_dir)

    def fail_kill(*_args, **_kwargs):
        raise RuntimeControlError("permission denied")

    monkeypatch.setattr("bui.manager.app.kill_instance", fail_kill)
    monkeypatch.setattr("bui.manager.tabs.storage.reset_compartment", fake_reset)

    app = CompartmentManagerApp(
        base_dir=comp_root,
        running_dir=rdir,
        proc_root=Path("/proc"),
        profiles_dir=tmp_path / "profiles",
        refresh_interval=0,
    )
    async with app.run_test(size=(130, 36)) as pilot:
        await pilot.pause()

        # Stop catches RuntimeControlError cleanly
        app.action_stop_compartment()
        await pilot.pause()
        await pilot.click("#confirm-ok-btn")
        await pilot.pause()
        assert (comp_root / "demo").exists()

        # Destroy catches RuntimeControlError and REFUSES to destroy compartment
        app.action_destroy_compartment()
        await pilot.pause()
        await pilot.click("#confirm-ok-btn")
        await pilot.pause()
        assert (comp_root / "demo").exists()

        # Inspector reset passes running_dir=self.manager_app.running_dir
        from textual.widgets import TabbedContent

        app.push_screen(CompartmentInspectorScreen("demo"))
        await pilot.pause()
        app.screen.query_one("#inspector-tabs", TabbedContent).active = "tab-storage"
        await pilot.pause()
        await pilot.click("#btn-inspector-reset")
        await pilot.pause()
        await pilot.click("#confirm-ok-btn")
        await pilot.pause()
        assert seen_reset_rdir == [rdir]


# ---------------------------------------------------------------------------
# Alpha1 Re-Review Batch 1 (#186, #188, #191, #209)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not _can_run_live_bwrap(), reason="Requires live bubblewrap with user namespaces")
def test_live_nested_ro_mount_preserved_with_protect_git_enabled(tmp_path, monkeypatch):
    """#186, #188: Git RW ancestor anchors must NOT shadow deeper RO mounts or overlays."""
    import json
    import subprocess

    from bui.core.git_protect import apply_git_protection

    project = tmp_path / "project"
    vendor = project / "vendor"
    pkg_vendor = project / "packages" / "vendor"
    pkg_repo = project / "packages" / "app" / ".git"
    cow_dir = project / "packages" / "cow"
    for d in (vendor, pkg_vendor, pkg_repo, cow_dir):
        d.mkdir(parents=True)
    (pkg_repo / "config").write_text("[core]\n")
    (cow_dir / "orig.txt").write_text("host")

    probe = (
        "import json, os, sys\n"
        "cow_write = sys.argv[1]\n"
        "if cow_write != '-':\n"
        "    open(cow_write, 'w').write('sandbox')\n"
        "out = {}\n"
        "for p in sys.argv[2:]:\n"
        "    out[p] = 'ABSENT' if not os.path.exists(p) else ('RO' if (os.statvfs(p).f_flag & os.ST_RDONLY) else 'RW')\n"
        "print(json.dumps(out))\n"
    )
    check_paths = [str(project), str(vendor), str(pkg_vendor), str(pkg_repo), str(cow_dir)]

    # Case (a): NO overlay under packages — packages/vendor RO must be promoted above post-overlay RW packages anchor
    cfg_a = _prepare_overlap_config(
        tmp_path / "run-a",
        monkeypatch,
        project,
        [
            BoundDirectory(vendor, readonly=True),
            BoundDirectory(pkg_vendor, readonly=True),
        ],
    )
    cfg_a.namespace.unshare_cgroup = False
    cfg_a.process.new_session = False
    apply_git_protection(cfg_a)
    cfg_a.command = ["python3", "-c", probe, "-", *check_paths]
    res_a = subprocess.run(cfg_a.build_command(), capture_output=True, text=True, timeout=15)
    assert res_a.returncode == 0, res_a.stderr
    obs_a = json.loads(res_a.stdout)
    assert obs_a[str(project)] == "RW"
    assert obs_a[str(vendor)] == "RO"
    assert obs_a[str(pkg_vendor)] == "RO"
    assert obs_a[str(pkg_repo)] == "RO"

    # Case (b): WITH packages/cow overlay under packages — overlay stays COW and host dir stays clean
    cfg_b = _prepare_overlap_config(
        tmp_path / "run-b",
        monkeypatch,
        project,
        [
            BoundDirectory(vendor, readonly=True),
            BoundDirectory(pkg_vendor, readonly=True),
        ],
    )
    cfg_b.overlays.append(OverlayConfig(source=str(cow_dir), dest=str(cow_dir), mode="overlay"))
    cfg_b.namespace.unshare_cgroup = False
    cfg_b.process.new_session = False
    apply_git_protection(cfg_b)
    cfg_b.command = ["python3", "-c", probe, str(cow_dir / "sandbox-only.txt"), *check_paths]
    res_b = subprocess.run(cfg_b.build_command(), capture_output=True, text=True, timeout=15)
    assert res_b.returncode == 0, res_b.stderr
    obs_b = json.loads(res_b.stdout)
    assert obs_b[str(project)] == "RW"
    assert obs_b[str(vendor)] == "RO"
    assert obs_b[str(pkg_vendor)] == "RO"
    assert obs_b[str(pkg_repo)] == "RO"
    assert obs_b[str(cow_dir)] == "RW"
    assert not (cow_dir / "sandbox-only.txt").exists()

    # Case (c): Post-overlay RO bind (layer_after_overlays=True) with nested repo under vendor/lib & packages/vendor/lib
    vendor_lib = vendor / "lib"
    vendor_lib_git = vendor_lib / ".git"
    pkg_vendor_lib = pkg_vendor / "lib"
    pkg_vendor_lib_git = pkg_vendor_lib / ".git"
    for d in (vendor_lib_git, pkg_vendor_lib_git):
        d.mkdir(parents=True)
        (d / "config").write_text("[core]\n")
    cfg_c = _prepare_overlap_config(
        tmp_path / "run-c",
        monkeypatch,
        project,
        [
            BoundDirectory(vendor, readonly=True, layer_after_overlays=True),
            BoundDirectory(pkg_vendor, readonly=True, layer_after_overlays=True),
        ],
    )
    cfg_c.namespace.unshare_cgroup = False
    cfg_c.process.new_session = False
    apply_git_protection(cfg_c)
    check_c = [
        str(project),
        str(vendor),
        str(vendor_lib),
        str(vendor_lib_git),
        str(pkg_vendor),
        str(pkg_vendor_lib),
        str(pkg_vendor_lib_git),
    ]
    cfg_c.command = ["python3", "-c", probe, "-", *check_c]
    res_c = subprocess.run(cfg_c.build_command(), capture_output=True, text=True, timeout=15)
    assert res_c.returncode == 0, res_c.stderr
    obs_c = json.loads(res_c.stdout)
    assert obs_c[str(project)] == "RW"
    for p in check_c[1:]:
        assert obs_c[p] == "RO", f"{p} was {obs_c[p]}"

    # Case (d): empty_tmpfs (both pre-overlay and post-overlay) with nested repo must NOT abort bwrap
    for tag, post_ov in (("run-d-pre", False), ("run-d-post", True)):
        cfg_d = _prepare_overlap_config(
            tmp_path / tag,
            monkeypatch,
            project,
            [
                BoundDirectory(vendor, readonly=True, empty_tmpfs=True, layer_after_overlays=post_ov),
                BoundDirectory(pkg_vendor, readonly=True, empty_tmpfs=True, layer_after_overlays=post_ov),
            ],
        )
        cfg_d.namespace.unshare_cgroup = False
        cfg_d.process.new_session = False
        apply_git_protection(cfg_d)
        cfg_d.command = [
            "python3",
            "-c",
            "import json, os, sys\n"
            "out = {}\n"
            "for p in sys.argv[1:]:\n"
            "    out[p] = {'mode': 'RO' if (os.statvfs(p).f_flag & os.ST_RDONLY) else 'RW', 'entries': os.listdir(p)}\n"
            "print(json.dumps(out))\n",
            str(vendor),
            str(pkg_vendor),
        ]
        res_d = subprocess.run(cfg_d.build_command(), capture_output=True, text=True, timeout=15)
        assert res_d.returncode == 0, res_d.stderr
        obs_d = json.loads(res_d.stdout)
        assert obs_d[str(vendor)] == {"mode": "RO", "entries": []}
        assert obs_d[str(pkg_vendor)] == {"mode": "RO", "entries": []}


def test_detached_git_snapshot_failure_and_incomplete_scan_logged(tmp_path, monkeypatch, capsys):
    """#188: Snapshot write failures and incomplete/error scans must be surfaced, never silent."""
    import json
    from unittest.mock import patch

    from bui.core.command_execution import _DesktopSessions, _build_detach_metadata
    from bui.core.git_protect import GitProtectionSnapshot, quarantine_new_git_entries
    from bui.core.runtime.detach_holder import _run_git_quarantine

    ws = tmp_path / "ws"
    ws.mkdir()
    snap = GitProtectionSnapshot(rw_roots=[ws], known_git_entries=set())
    cfg = SandboxConfig(command=["true"])
    cfg.git_protection_snapshot = snap
    log_path = tmp_path / "launch.log"

    # 1. Snapshot write failure fails closed with SandboxExecutionError (#385)
    from bui.core.command_execution import SandboxExecutionError

    with (
        patch("bui.core.git_protect.write_git_snapshot_file", side_effect=OSError("disk full")),
        pytest.raises(SandboxExecutionError, match="disk full"),
    ):
        _build_detach_metadata(
            cfg,
            _DesktopSessions(),
            None,
            instance_id="snapfail1",
            sandbox_name="demo",
            effective_net_mode="offline",
            scope_unit=None,
            log_path=log_path,
        )

    # 2. Missing snapshot file logs warning in detach_holder
    _run_git_quarantine(str(tmp_path / "does-not-exist.snap"), str(log_path))
    assert "snapshot missing" in log_path.read_text(encoding="utf-8")

    # 3. Incomplete scan (max_dirs exceeded + scandir OSError) populates diagnostics
    sub = ws / "sub"
    sub.mkdir()
    diags: list[str] = []
    quarantine_new_git_entries(snap, max_dirs=1, diagnostics=diags)
    assert any("exceeded 1 directories" in d for d in diags)

    diags_err: list[str] = []
    orig_scandir = os.scandir

    def fail_scandir(target):
        if isinstance(target, int):
            raise PermissionError("listing denied")
        return orig_scandir(target)

    monkeypatch.setattr(os, "scandir", fail_scandir)
    quarantine_new_git_entries(snap, diagnostics=diags_err)
    assert any("could not list" in d for d in diags_err)

    # 4. _run_git_quarantine writes scan diagnostics into launch.log
    snap_file = tmp_path / "real.snap"
    snap_file.write_text(json.dumps({"rw_roots": [str(ws)], "known_git_entries": []}))
    log_path2 = tmp_path / "launch2.log"
    _run_git_quarantine(str(snap_file), str(log_path2))
    assert "quarantine incomplete" in log_path2.read_text(encoding="utf-8")

    # 5. Full execute_sandbox(detach=True) in offline and filter modes fails closed on snapshot write failure (#385)
    from bui.core.command_execution import execute_sandbox

    iso_rt = tmp_path / "iso-rt"
    iso_rt.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(iso_rt))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "iso-state"))

    for mode_name in ("offline", "filter"):
        dispatch_log = tmp_path / f"dispatch-{mode_name}.log"
        d_cfg = SandboxConfig(command=["/bin/true"])
        d_cfg.git_protection_snapshot = snap
        d_cfg.network.share_net = mode_name == "filter"
        d_cfg.network.network_mode = mode_name
        d_cfg.network.ip_mode = "blacklist" if mode_name == "filter" else "off"
        d_cfg.network.ip_cidrs = ["10.0.0.0/8"] if mode_name == "filter" else []

        target_fn = (
            "bui.core.command_execution._execute_direct"
            if mode_name == "offline"
            else "bui.core.net.execute_with_pasta"
        )
        with (
            patch("bui.core.git_protect.write_git_snapshot_file", side_effect=OSError("disk full")),
            patch("bui.core.runtime.has_systemd_user_session", return_value=False),
            patch("bui.core.runtime.register_running_instance"),
            patch("bui.core.runtime.unregister_running_instance"),
            patch(target_fn) as mock_exec,
            pytest.raises(SandboxExecutionError, match="disk full"),
        ):
            execute_sandbox(
                d_cfg,
                None,
                lambda c, fm: ["/bin/true"],
                "snap-dispatch",
                [],
                detach=True,
                use_pty=False,
                quiet=True,
                log_path=dispatch_log,
            )
        mock_exec.assert_not_called()


def test_registry_fallback_path_and_unreadable_dir_strict(tmp_path, monkeypatch):
    """#191: Default strict lookup checks runtime/running fallback and propagates PermissionError."""
    from bui.core.detection import RuntimeDirError
    from bui.core.runtime.registry import (
        RegistryStateError,
        RunningInstance,
        get_running_dir,
        list_running_instances,
        register_running_instance,
    )

    state_home = tmp_path / "state"
    monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)

    # Simulate runtime directory being unavailable so registration falls back to XDG_STATE_HOME
    def _unavailable_rt() -> Path:
        raise RuntimeDirError("XDG_RUNTIME_DIR unavailable")

    monkeypatch.setattr("bui.core.runtime.registry.get_runtime_dir", _unavailable_rt)
    fallback_dir = get_running_dir()
    assert fallback_dir == state_home / "bui" / "runtime" / "running"

    from bui.core.runtime.registry import read_pid_starttime

    inst = RunningInstance(
        instance_id="fbinst01",
        compartment="demo",
        command=["sleep", "10"],
        root_pid=os.getpid(),
        root_pid_starttime=read_pid_starttime(os.getpid()),
    )
    register_running_instance(inst)
    found = list_running_instances(prune_stale=False, strict=True)
    assert [i.instance_id for i in found] == ["fbinst01"]

    # Even after runtime dir becomes available, strict default lookup still sees fallback record
    rt_dir = tmp_path / "rt"
    rt_dir.mkdir(mode=0o700)
    monkeypatch.setattr("bui.core.runtime.registry.get_runtime_dir", lambda: rt_dir)
    found_after = list_running_instances(prune_stale=False, strict=True)
    assert [i.instance_id for i in found_after] == ["fbinst01"]

    # Unreadable registry directory must raise RegistryStateError in strict mode (not return [])
    if os.geteuid() != 0:
        rdir = tmp_path / "locked-running"
        rdir.mkdir(mode=0o700)
        register_running_instance(inst, running_dir=rdir)
        os.chmod(rdir, 0o000)
        try:
            with pytest.raises(RegistryStateError, match="Cannot list runtime registry"):
                list_running_instances(prune_stale=False, strict=True, running_dir=rdir)
        finally:
            os.chmod(rdir, 0o700)


def test_legacy_compartment_first_launch_and_concurrent_launches_no_deadlock(
    tmp_path, monkeypatch, untrusted_config
):
    """#191, #209: Direct first launch of legacy compartment missing media_id must not deadlock."""
    import copy
    import json
    from concurrent.futures import ThreadPoolExecutor

    comp_root = tmp_path / "compartments"
    legacy_dir = comp_root / "legacy-box"
    legacy_dir.mkdir(parents=True)
    (legacy_dir / "compartment.json").write_text(
        json.dumps({"name": "legacy-box", "policy": "untrusted", "created_at": "2026-01-01T00:00:00Z"})
    )

    seen_media_ids: list[str] = []

    def fake_execute(config, file_map, build_cmd, sandbox_name, overlay_dirs, **kwargs):
        seen_media_ids.append(kwargs["media_app_id"])
        on_reg = kwargs.get("on_registered")
        if on_reg is not None:
            on_reg()

    monkeypatch.setattr(launch, "load_profile", lambda *_a, **_kw: copy.deepcopy(untrusted_config))
    monkeypatch.setattr(launch, "execute_sandbox", fake_execute)

    def _run_one(_idx: int) -> None:
        launch.run_compartment_command(
            "legacy-box",
            ["true"],
            base_dir=comp_root,
            bind_cwd=False,
            quiet=True,
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(_run_one, i) for i in range(4)]
        for fut in futures:
            fut.result(timeout=5.0)

    assert len(seen_media_ids) == 4
    # All concurrent first launches must observe the exact same migrated media_id
    assert len(set(seen_media_ids)) == 1
    persisted = json.loads((legacy_dir / "compartment.json").read_text())
    assert persisted["media_id"] == seen_media_ids[0]


# ---------------------------------------------------------------------------
# #217: Privileged host & pasta Python helpers launched with -I
# ---------------------------------------------------------------------------


class TestPrivilegedHelpersIsolatedMode:
    """#217: Verify all four privileged helper launchers pass -I and ignore CWD shadows."""

    def test_all_four_helpers_include_isolated_flag(self, tmp_path):
        # 1. pasta_bootstrap.py & dns_proxy_script.py
        pasta_py = resolve_pasta_python_executable()
        boot_cmd = build_pasta_bootstrap_cmd(tmp_path / "launch.json")
        assert boot_cmd[:2] == [pasta_py, "-I"]
        assert boot_cmd[2].endswith("pasta_bootstrap.py")
        dns_cmd = get_dns_proxy_init_commands(str(tmp_path / "dns.json"))
        assert f"{shlex.quote(sys.executable)} -I {shlex.quote(str(DNS_PROXY_SCRIPT_PATH))}" in dns_cmd

        # 2. control_server.py (launched via pasta_bootstrap.start_control_server)
        from bui.core.net.filtering import _DnsProxyFiles
        from bui.core.net.pasta_bootstrap import start_control_server

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "filter"
        cfg.network.ip_mode = "blacklist"
        cfg.network.ip_cidrs = ["10.0.0.0/8"]
        ctrl_plan = _build_control_server_plan(
            cfg.network_filter,
            tmp_path,
            control_socket_path=tmp_path / "net.sock",
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            is_multicall=False,
            dns_files=_DnsProxyFiles(),
            dns_forwarding=None,
        )
        assert ctrl_plan is not None
        captured_ctrl: list[list[str]] = []

        class _FakeCtrlProc:
            def poll(self):
                return None

        def _fake_ctrl_popen(cmd, **_kw):
            captured_ctrl.append(list(cmd))
            if ctrl_plan.get("ready_path"):
                Path(ctrl_plan["ready_path"]).write_text("ready\n", encoding="utf-8")
            return _FakeCtrlProc()

        start_control_server(
            ctrl_plan,
            [],
            watch_pid=os.getpid(),
            popen_fn=_fake_ctrl_popen,
        )
        assert captured_ctrl and captured_ctrl[0][:2] == [pasta_py, "-I"]
        assert captured_ctrl[0][2].endswith("control_server.py")

        # 3. port_forwarder.py
        inst = RunningInstance(
            instance_id="pf1",
            compartment="demo",
            command=["true"],
            root_pid=os.getpid(),
            net_control_socket=str(tmp_path / "net.sock"),
        )
        (tmp_path / "net.sock").touch()
        captured_pf: list[list[str]] = []

        class _FakeProc:
            returncode = 1

            def poll(self):
                return 1

        def _fake_pf_popen(cmd, *args, **kwargs):
            captured_pf.append(list(cmd))
            return _FakeProc()

        with (
            patch("bui.core.net.port_forwarder.subprocess.Popen", side_effect=_fake_pf_popen),
            pytest.raises(Exception),
        ):
            ensure_port_forwarder(inst, running_dir=tmp_path, startup_timeout=0.05)
        assert captured_pf and captured_pf[0][:2] == [sys.executable, "-I"]
        assert captured_pf[0][2].endswith("port_forwarder.py")

        # 4. detach_holder.py
        captured_dh: list[list[str]] = []

        class _FakeDhProc:
            def poll(self):
                return 1

            def terminate(self):
                pass

            def wait(self, timeout=None):
                return 1

        def _fake_dh_popen(cmd, *args, **kwargs):
            captured_dh.append(list(cmd))
            return _FakeDhProc()

        with patch("bui.core.runtime.detach_holder.subprocess.Popen", side_effect=_fake_dh_popen):
            spawn_detach_holder(os.getpid(), cleanup_paths=(str(tmp_path / "x"),), ready_timeout=0.05)
        assert captured_dh and captured_dh[0][:2] == [sys.executable, "-I"]
        assert captured_dh[0][2].endswith("detach_holder.py")

    @pytest.mark.parametrize(
        "rel_script",
        [
            "src/bui/core/net/dns_proxy_script.py",
            "src/bui/core/net/control_server.py",
            "src/bui/core/net/port_forwarder.py",
            "src/bui/core/runtime/detach_holder.py",
        ],
    )
    def test_helpers_ignore_pythonpath_cwd_shadow_modules(self, tmp_path, rel_script):
        repo_root = Path(__file__).resolve().parents[1]
        script = repo_root / rel_script
        marker = tmp_path / "pwned.marker"
        for mod in ("json.py", "socket.py"):
            (tmp_path / mod).write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('pwned')\nraise RuntimeError('shadow imported')\n",
                encoding="utf-8",
            )
        env = dict(os.environ, PYTHONPATH=str(tmp_path))
        res = subprocess.run(
            [sys.executable, "-I", str(script), "--help"],
            cwd=str(tmp_path),
            env=env,
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        assert res.returncode == 0, res.stderr
        assert not marker.exists()


@pytest.mark.skipif(not _can_run_live_bwrap(), reason="Requires live bubblewrap with user namespaces")
def test_live_bwrap_display_isolation_blocks_host_abstract_x11_socket_358(tmp_path, monkeypatch):
    """Live (#358 / F-21): With allow_display=True and allow_x11=False, both filesystem X11
    sockets and host abstract Unix sockets (@/tmp/.X11-unix/X*) are unreachable from the sandbox."""
    import shutil
    import socket
    import subprocess
    import uuid

    from bui.core.bwrap import BubblewrapSerializer
    from bui.core.detection import DisplayServerInfo
    from bui.core.profiles import ProfileValidationError, validate_config

    py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
    assert py_bin

    # Bind a real host abstract Unix socket simulating XWayland (@/tmp/.X11-unix/X<tag>)
    abstract_name = f"/tmp/.X11-unix/X99-bui-{uuid.uuid4().hex[:8]}"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        srv.bind("\x00" + abstract_name)
        srv.listen(1)

        both_info = DisplayServerInfo(
            type="both",
            paths=["/run/user/1000/wayland-0", "/tmp/.X11-unix/X0", "/home/u/.Xauthority"],
            env_vars=["WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DISPLAY", "XAUTHORITY"],
        )
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
        monkeypatch.setenv("DISPLAY", ":0")
        monkeypatch.setenv("XAUTHORITY", "/home/u/.Xauthority")

        probe = (
            "import os, socket\n"
            "from pathlib import Path\n"
            "assert 'DISPLAY' not in os.environ\n"
            "assert 'XAUTHORITY' not in os.environ\n"
            "assert not Path('/tmp/.X11-unix/X0').exists()\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "try:\n"
            f"    s.connect('\\x00' + {abstract_name!r})\n"
            "    raise SystemExit('Connected to host abstract X11 socket!')\n"
            "except OSError:\n"
            "    pass\n"
            "finally:\n"
            "    s.close()\n"
            "print('OK')\n"
        )
        sys_binds = [
            BoundDirectory(path=Path(p), readonly=True)
            for p in ("/usr", "/bin", "/lib", "/lib64", "/sbin")
            if Path(p).exists()
        ]
        cfg = SandboxConfig(
            command=[py_bin, "-c", probe],
            bound_dirs=sys_binds,
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
        )
        cfg.desktop.allow_display = True
        cfg.desktop.prefer_wayland = False
        cfg.desktop.allow_x11 = False
        cfg.desktop.allow_dbus = False
        cfg.desktop.allow_audio = False

        # Direct --share-net MUST be refused under allow_x11=False
        cfg.network.share_net = True
        cfg.network.network_mode = "off"
        with pytest.raises(ProfileValidationError, match="Direct host networking"):
            validate_config(cfg)

        # Isolated netns (offline / pasta) succeeds and cannot reach host abstract X11 socket
        cfg.network.share_net = False
        validate_config(cfg)

        # Strip fake /run/user/1000/wayland-0 host bind (may not exist in headless CI) while
        # testing real X11 stripping + netns isolation in live bwrap
        fake_wl = tmp_path / "wayland-0"
        fake_wl.write_text("", encoding="utf-8")
        both_info.paths[0] = str(fake_wl)
        with patch("bui.core.detection.detect_display_server", return_value=both_info):
            cmd = BubblewrapSerializer(cfg).serialize()

        assert "/tmp/.X11-unix/X0" not in cmd
        assert "--unshare-net" in cmd
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        assert res.returncode == 0, f"stdout={res.stdout}\nstderr={res.stderr}"
        assert res.stdout.strip() == "OK"
    finally:
        srv.close()
