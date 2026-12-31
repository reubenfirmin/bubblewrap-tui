"""Ordinary-CI starter permission matrix (#326).

Exercises all built-in starters (``untrusted``, ``ai-cli``, ``ai-gui-electron``,
``browser``) across persistent, disposable, and one-off policy launches using
isolated temp paths, synthetic secrets, and a stub at the executor boundary —
never launching a real workload or reading host credentials.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from bui.core import launch
from bui.core.compartments import (
    create_compartment,
    load_compartment,
    set_compartment_secret,
    update_compartment,
)
from bui.core.default_profiles import build_starter_profiles
from bui.core.model import SandboxConfig


@dataclass(frozen=True)
class StarterExpectation:
    """Authoritative permission expectations for one built-in starter policy."""

    bind_cwd: bool
    bind_host_path: bool
    bind_opt_apps: bool
    protect_git: bool
    disable_userns: bool
    seccomp_strict: bool
    unshare_pid: bool
    unshare_ipc: bool
    unshare_uts: bool
    unshare_cgroup: bool
    share_net: bool
    network_mode: str
    ip_mode: str
    hostname_mode: str
    blocks_loopback_cidr: bool
    allow_display: bool
    require_wayland_security_context: bool
    allow_dbus: bool
    dbus_raw: bool
    allow_gpu: bool
    allow_audio: bool
    allow_speaker: bool
    allow_mic: bool
    allow_camera: bool
    bind_fonts: bool
    mount_shm: bool
    tasks_max: str
    persistent_secrets_delivery: str


EXPECTED_STARTERS: dict[str, StarterExpectation] = {
    "untrusted": StarterExpectation(
        bind_cwd=False,
        bind_host_path=False,
        bind_opt_apps=False,
        protect_git=True,
        disable_userns=True,
        seccomp_strict=True,
        unshare_pid=True,
        unshare_ipc=True,
        unshare_uts=True,
        unshare_cgroup=True,
        share_net=True,
        network_mode="filter",
        ip_mode="blacklist",
        hostname_mode="off",
        blocks_loopback_cidr=True,
        allow_display=False,
        require_wayland_security_context=True,
        allow_dbus=False,
        dbus_raw=False,
        allow_gpu=False,
        allow_audio=False,
        allow_speaker=False,
        allow_mic=False,
        allow_camera=False,
        bind_fonts=False,
        mount_shm=False,
        tasks_max="512",
        persistent_secrets_delivery="explicit",
    ),
    "ai-cli": StarterExpectation(
        bind_cwd=True,
        bind_host_path=True,
        bind_opt_apps=False,
        protect_git=True,
        disable_userns=True,
        seccomp_strict=True,
        unshare_pid=True,
        unshare_ipc=True,
        unshare_uts=True,
        unshare_cgroup=True,
        share_net=True,
        network_mode="filter",
        ip_mode="blacklist",
        hostname_mode="off",
        blocks_loopback_cidr=False,
        allow_display=False,
        require_wayland_security_context=True,
        allow_dbus=False,
        dbus_raw=False,
        allow_gpu=False,
        allow_audio=False,
        allow_speaker=False,
        allow_mic=False,
        allow_camera=False,
        bind_fonts=False,
        mount_shm=False,
        tasks_max="512",
        persistent_secrets_delivery="all",
    ),
    "ai-gui-electron": StarterExpectation(
        bind_cwd=True,
        bind_host_path=False,
        bind_opt_apps=True,
        protect_git=True,
        disable_userns=False,
        seccomp_strict=True,
        unshare_pid=True,
        unshare_ipc=True,
        unshare_uts=True,
        unshare_cgroup=True,
        share_net=True,
        network_mode="filter",
        ip_mode="blacklist",
        hostname_mode="off",
        blocks_loopback_cidr=False,
        allow_display=True,
        require_wayland_security_context=True,
        allow_dbus=True,
        dbus_raw=False,
        allow_gpu=True,
        allow_audio=False,
        allow_speaker=False,
        allow_mic=False,
        allow_camera=False,
        bind_fonts=True,
        mount_shm=True,
        tasks_max="1024",
        persistent_secrets_delivery="all",
    ),
    "browser": StarterExpectation(
        bind_cwd=False,
        bind_host_path=False,
        bind_opt_apps=True,
        protect_git=True,
        disable_userns=False,
        seccomp_strict=True,
        unshare_pid=True,
        unshare_ipc=True,
        unshare_uts=True,
        unshare_cgroup=True,
        share_net=True,
        network_mode="filter",
        ip_mode="blacklist",
        hostname_mode="off",
        blocks_loopback_cidr=True,
        allow_display=True,
        require_wayland_security_context=True,
        allow_dbus=True,
        dbus_raw=False,
        allow_gpu=True,
        allow_audio=False,
        allow_speaker=False,
        allow_mic=False,
        allow_camera=False,
        bind_fonts=True,
        mount_shm=True,
        tasks_max="1024",
        persistent_secrets_delivery="all",
    ),
}

SYNTHETIC_SECRETS: dict[str, str] = {
    "TEST_API_KEY": "SYNTHETIC_VALUE_ALPHA_DO_NOT_LEAK",
    "TEST_OTHER_TOKEN": "SYNTHETIC_VALUE_BETA_DO_NOT_LEAK",
}


def _assert_core_policy_dimensions(
    config: SandboxConfig,
    exp: StarterExpectation,
    *,
    expected_hostname: str = "sandbox",
) -> None:
    """Verify read-only system mounts, network/hostname, desktop/media, and namespaces."""
    # Read-only system mounts (e.g. /usr)
    ro_paths = {bd.path for bd in config.bound_dirs if bd.readonly and not bd.empty_tmpfs}
    if Path("/usr").exists():
        assert Path("/usr") in ro_paths
    assert not any(bd.path == Path("/usr") and not bd.readonly for bd in config.bound_dirs)

    # Process & protection
    assert config.process.protect_git is exp.protect_git
    assert config.process.bind_host_path is exp.bind_host_path
    assert config.process.bind_opt_apps is exp.bind_opt_apps
    assert config.process.tasks_max == exp.tasks_max

    # Namespaces & seccomp
    assert config.namespace.disable_userns is exp.disable_userns
    assert config.namespace.seccomp_strict is exp.seccomp_strict
    assert config.namespace.unshare_pid is exp.unshare_pid
    assert config.namespace.unshare_ipc is exp.unshare_ipc
    assert config.namespace.unshare_cgroup is exp.unshare_cgroup
    assert config.hostname.unshare_uts is exp.unshare_uts
    assert config.hostname.custom_hostname == expected_hostname

    # Network & private/LAN/metadata blacklist
    assert config.network.share_net is exp.share_net
    assert config.network.network_mode == exp.network_mode
    assert config.network.ip_mode == exp.ip_mode
    assert config.network.hostname_mode == exp.hostname_mode
    cidrs = set(config.network.ip_cidrs)
    for required_blocked in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"):
        assert required_blocked in cidrs
    assert ("127.0.0.0/8" in cidrs) is exp.blocks_loopback_cidr
    assert ("::1/128" in cidrs) is exp.blocks_loopback_cidr

    # Desktop, GPU, fonts, shm & media defaults
    assert config.desktop.allow_display is exp.allow_display
    assert config.desktop.require_wayland_security_context is exp.require_wayland_security_context
    assert config.desktop.allow_dbus is exp.allow_dbus
    assert config.desktop.dbus_raw is exp.dbus_raw
    assert config.desktop.allow_gpu is exp.allow_gpu
    assert config.desktop.allow_audio is exp.allow_audio
    assert config.desktop.allow_speaker is exp.allow_speaker
    assert config.desktop.allow_mic is exp.allow_mic
    assert config.desktop.allow_camera is exp.allow_camera
    assert config.desktop.bind_fonts is exp.bind_fonts
    assert config.vfs.mount_shm is exp.mount_shm


def _capture_compartment_launch(
    comp_name: str,
    *,
    base_dir: Path,
    profiles_dir: Path,
    project_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    bind_cwd: bool | None = None,
    bind_paths: list[Path] | None = None,
    bind_rw_paths: list[Path] | None = None,
    no_secrets: bool = False,
    secret_names: list[str] | None = None,
    profile_override: str | None = None,
) -> tuple[SandboxConfig, dict[str, Any]]:
    """Run ``run_compartment_command`` against an isolated stub at the executor boundary."""
    captured: dict[str, Any] = {}

    def _stub_exec(cfg, file_map, build_cmd_fn, sandbox_name, overlay_dirs, **kwargs):
        captured["config"] = cfg
        captured["sandbox_name"] = sandbox_name
        captured["overlay_dirs"] = list(overlay_dirs)
        captured["kwargs"] = dict(kwargs)
        return 0

    monkeypatch.chdir(project_cwd)
    monkeypatch.setattr(launch, "BUI_PROFILES_DIR", profiles_dir)
    with (
        patch.object(launch, "validate_network_filter", return_value=True),
        patch.object(launch, "apply_host_path_binds", return_value=[]),
        patch.object(launch, "execute_sandbox", side_effect=_stub_exec),
    ):
        rc = launch.run_compartment_command(
            comp_name,
            ["/bin/true"],
            profile_override=profile_override,
            bind_cwd=bind_cwd,
            bind_paths=bind_paths,
            bind_rw_paths=bind_rw_paths,
            base_dir=base_dir,
            no_secrets=no_secrets,
            secret_names=secret_names,
            quiet=True,
        )
    assert rc == 0
    return captured["config"], captured


def _capture_oneoff_policy_launch(
    starter: str,
    *,
    profiles_dir: Path,
    project_cwd: Path,
    monkeypatch: pytest.MonkeyPatch,
    bind_cwd: bool | None = None,
    bind_paths: list[Path] | None = None,
    bind_rw_paths: list[Path] | None = None,
) -> tuple[SandboxConfig, dict[str, Any]]:
    """Run ``run_profile_command`` against an isolated stub at the executor boundary."""
    captured: dict[str, Any] = {}

    def _stub_exec(cfg, file_map, build_cmd_fn, sandbox_name, overlay_dirs, **kwargs):
        captured["config"] = cfg
        captured["sandbox_name"] = sandbox_name
        captured["overlay_dirs"] = list(overlay_dirs)
        captured["kwargs"] = dict(kwargs)
        return 0

    monkeypatch.chdir(project_cwd)
    monkeypatch.setattr(launch, "BUI_PROFILES_DIR", profiles_dir)
    with (
        patch.object(launch, "validate_network_filter", return_value=True),
        patch.object(launch, "apply_host_path_binds", return_value=[]),
    ):
        rc = launch.run_profile_command(
            starter,
            ["/bin/true"],
            bind_cwd=bind_cwd,
            bind_paths=bind_paths,
            bind_rw_paths=bind_rw_paths,
            quiet=True,
            execute_fn=_stub_exec,
        )
    assert rc == 0
    return captured["config"], captured


def _rw_paths(config: SandboxConfig) -> set[Path]:
    return {bd.path.resolve() for bd in config.bound_dirs if not bd.readonly and not bd.empty_tmpfs}


def _ro_paths(config: SandboxConfig) -> set[Path]:
    return {bd.path.resolve() for bd in config.bound_dirs if bd.readonly and not bd.empty_tmpfs}


class TestStarterPermissionMatrixCI:
    """Comprehensive CI matrix verifying every starter's resolved permissions (#326)."""

    def test_matrix_enumerates_every_shipped_starter(self):
        """Adding or renaming a starter policy must fail CI until expectations are recorded."""
        shipped = set(build_starter_profiles())
        assert set(EXPECTED_STARTERS) == shipped

    @pytest.mark.parametrize("starter", sorted(EXPECTED_STARTERS))
    @pytest.mark.parametrize("disposable", [False, True], ids=["persistent", "disposable"])
    def test_compartment_persistent_and_disposable_matrix_with_secret_modes(
        self, starter: str, disposable: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
    ):
        exp = EXPECTED_STARTERS[starter]
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        project = tmp_path / "project"
        project.mkdir()

        comp = create_compartment(
            f"box-{starter}-{'disp' if disposable else 'pers'}",
            policy=starter,
            disposable=disposable,
            base_dir=comp_root,
        )
        for k, v in SYNTHETIC_SECRETS.items():
            set_compartment_secret(comp.name, k, v, base_dir=comp_root)

        # 1. Default secret mode
        cfg, cap = _capture_compartment_launch(
            comp.name,
            base_dir=comp_root,
            profiles_dir=profiles_dir,
            project_cwd=project,
            monkeypatch=monkeypatch,
        )
        _assert_core_policy_dimensions(cfg, exp, expected_hostname=comp.name)

        # Home resolution: persistent -> OverlayConfig(mode="persistent", write_dir=<comp>/home); disposable -> tmpfs
        home_overlays = [ov for ov in cfg.overlays if ov.dest == "/home/sandbox"]
        assert len(home_overlays) == 1
        if disposable:
            assert home_overlays[0].mode == "tmpfs"
            assert cap["overlay_dirs"] == []
        else:
            assert home_overlays[0].mode == "persistent"
            assert Path(home_overlays[0].write_dir).resolve() == comp.get_home_dir(comp_root).resolve()
            assert comp.get_home_dir(comp_root).resolve() in [p.resolve() for p in cap["overlay_dirs"]]

        # Project / CWD access: auto-mounted RW only when persistent AND starter enables bind_cwd
        if not disposable and exp.bind_cwd:
            assert project.resolve() in _rw_paths(cfg)
        else:
            assert project.resolve() not in _rw_paths(cfg)

        # Default managed secret delivery (#325): disposable is ALWAYS explicit; persistent follows starter
        expected_default_delivery = "explicit" if disposable else exp.persistent_secrets_delivery
        assert cfg.environment.secrets_delivery == expected_default_delivery
        if expected_default_delivery == "all":
            assert sorted(cap["kwargs"].get("secret_keys") or []) == sorted(SYNTHETIC_SECRETS)
            assert cap["kwargs"].get("secrets_payload") is not None
        else:
            assert not cap["kwargs"].get("secret_keys")
            assert cap["kwargs"].get("secrets_payload") is None

        # 2. Explicit --secret KEY selects ONLY that key
        _cfg_one, cap_one = _capture_compartment_launch(
            comp.name,
            base_dir=comp_root,
            profiles_dir=profiles_dir,
            project_cwd=project,
            monkeypatch=monkeypatch,
            secret_names=["TEST_API_KEY"],
        )
        assert cap_one["kwargs"].get("secret_keys") == ["TEST_API_KEY"]
        payload_one = cap_one["kwargs"].get("secrets_payload") or ""
        assert "TEST_API_KEY=" in payload_one
        assert "TEST_OTHER_TOKEN=" not in payload_one

        # 3. --no-secrets withholds all keys unconditionally
        _cfg_none, cap_none = _capture_compartment_launch(
            comp.name,
            base_dir=comp_root,
            profiles_dir=profiles_dir,
            project_cwd=project,
            monkeypatch=monkeypatch,
            no_secrets=True,
        )
        assert not cap_none["kwargs"].get("secret_keys")
        assert cap_none["kwargs"].get("secrets_payload") is None

        # Secret values must NEVER appear in stdout/stderr or effective preview output
        preview = launch.preview_compartment_permissions(
            comp.name,
            base_dir=comp_root,
            profiles_dir=profiles_dir,
            cwd=project,
        )
        preview_text = preview.format_text()
        captured_io = capsys.readouterr()
        for val in SYNTHETIC_SECRETS.values():
            assert val not in captured_io.out
            assert val not in captured_io.err
            assert val not in preview_text

    @pytest.mark.parametrize("starter", sorted(EXPECTED_STARTERS))
    def test_oneoff_policy_launch_matrix(
        self, starter: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        exp = EXPECTED_STARTERS[starter]
        profiles_dir = tmp_path / "policies"
        project = tmp_path / "project"
        project.mkdir()

        cfg, cap = _capture_oneoff_policy_launch(
            starter,
            profiles_dir=profiles_dir,
            project_cwd=project,
            monkeypatch=monkeypatch,
        )
        _assert_core_policy_dimensions(cfg, exp, expected_hostname="sandbox")

        # Unbacked persistent /home/sandbox converts to ephemeral tmpfs (no disk home created)
        home_overlays = [ov for ov in cfg.overlays if ov.dest == "/home/sandbox"]
        assert any(ov.mode == "tmpfs" for ov in home_overlays)
        assert cap["sandbox_name"] is None
        assert cap["overlay_dirs"] == []
        # One-off policy runs never auto-mount CWD without explicit --bind-cwd / --bind-rw
        assert project.resolve() not in _rw_paths(cfg)
        # No compartment secrets are injected in one-off policy launches
        assert not cap["kwargs"].get("secret_keys")
        assert cap["kwargs"].get("secrets_payload") is None

    @pytest.mark.parametrize("starter", ["ai-cli", "ai-gui-electron"])
    def test_ai_oneoff_readonly_project_examples(
        self, starter: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Both AI one-off examples with ``--bind <project>`` mount the project strictly read-only."""
        profiles_dir = tmp_path / "policies"
        project = tmp_path / "repo"
        project.mkdir()

        cfg, _cap = _capture_oneoff_policy_launch(
            starter,
            profiles_dir=profiles_dir,
            project_cwd=project,
            monkeypatch=monkeypatch,
            bind_paths=[project],
        )
        assert project.resolve() in _ro_paths(cfg)
        assert project.resolve() not in _rw_paths(cfg)

    def test_disposable_explicit_writable_grant_keeps_tmpfs_home_and_explicit_secrets(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Disposable launch with ``--bind-rw <project>`` grants RW project while keeping tmpfs home & explicit secrets."""
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        project = tmp_path / "workspace"
        project.mkdir()

        comp = create_compartment("disp-ai", policy="ai-cli", disposable=True, base_dir=comp_root)
        set_compartment_secret(comp.name, "TEST_API_KEY", SYNTHETIC_SECRETS["TEST_API_KEY"], base_dir=comp_root)

        cfg, cap = _capture_compartment_launch(
            comp.name,
            base_dir=comp_root,
            profiles_dir=profiles_dir,
            project_cwd=project,
            monkeypatch=monkeypatch,
            bind_rw_paths=[project],
        )
        assert project.resolve() in _rw_paths(cfg)
        assert any(ov.dest == "/home/sandbox" and ov.mode == "tmpfs" for ov in cfg.overlays)
        assert cfg.environment.secrets_delivery == "explicit"
        assert not cap["kwargs"].get("secret_keys")
        assert cap["kwargs"].get("secrets_payload") is None

    def test_base_policy_change_retains_compartment_home_and_updates_effective_permissions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Switching a persistent compartment's base policy retains its home files and updates grants."""
        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"
        project = tmp_path / "proj"
        project.mkdir()

        comp = create_compartment("switchable", policy="untrusted", base_dir=comp_root)
        home_marker = comp.get_home_dir(comp_root) / "user-notes.txt"
        home_marker.write_text("retained across policy change", encoding="utf-8")
        set_compartment_secret(comp.name, "TEST_API_KEY", SYNTHETIC_SECRETS["TEST_API_KEY"], base_dir=comp_root)

        # Under untrusted: explicit secrets, no auto-CWD, disable_userns=True
        cfg_before, cap_before = _capture_compartment_launch(
            comp.name,
            base_dir=comp_root,
            profiles_dir=profiles_dir,
            project_cwd=project,
            monkeypatch=monkeypatch,
        )
        assert project.resolve() not in _rw_paths(cfg_before)
        assert cfg_before.environment.secrets_delivery == "explicit"
        assert not cap_before["kwargs"].get("secret_keys")

        # Switch base policy to ai-gui-electron -> home stays intact, grants update
        update_compartment(comp.name, lambda c: setattr(c, "policy", "ai-gui-electron"), base_dir=comp_root)
        assert load_compartment(comp.name, base_dir=comp_root).policy == "ai-gui-electron"
        assert home_marker.read_text(encoding="utf-8") == "retained across policy change"

        cfg_after, cap_after = _capture_compartment_launch(
            comp.name,
            base_dir=comp_root,
            profiles_dir=profiles_dir,
            project_cwd=project,
            monkeypatch=monkeypatch,
        )
        _assert_core_policy_dimensions(
            cfg_after, EXPECTED_STARTERS["ai-gui-electron"], expected_hostname=comp.name
        )
        assert project.resolve() in _rw_paths(cfg_after)
        assert cap_after["kwargs"].get("secret_keys") == ["TEST_API_KEY"]
        assert any(
            ov.dest == "/home/sandbox"
            and ov.mode == "persistent"
            and Path(ov.write_dir).resolve() == comp.get_home_dir(comp_root).resolve()
            for ov in cfg_after.overlays
        )

    @pytest.mark.asyncio
    async def test_manager_and_cli_default_to_identical_untrusted_policy_366(
        self, tmp_path: Path
    ):
        """#366 (D-01): Fresh CLI and Manager compartment creation both default to 'untrusted'."""
        from textual.widgets import Input, Select
        from bui.cli.compartments import handle_compartment_command
        from bui.manager.app import CompartmentManagerApp
        from bui.manager.modals import NewCompartmentModal

        comp_root = tmp_path / "compartments"
        profiles_dir = tmp_path / "policies"

        # 1. CLI default creation
        handle_compartment_command(["create", "cli-default"], base_dir=comp_root)
        cli_comp = load_compartment("cli-default", base_dir=comp_root)
        assert cli_comp.policy == "untrusted"

        # 2. Manager NewCompartmentModal default creation
        app = CompartmentManagerApp(
            base_dir=comp_root,
            running_dir=tmp_path / "running",
            proc_root=tmp_path / "proc",
            profiles_dir=profiles_dir,
            refresh_interval=0,
        )
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            assert isinstance(app.screen, NewCompartmentModal)
            assert app.screen.query_one("#new-comp-policy", Select).value == "untrusted"
            app.screen.query_one("#new-comp-name", Input).value = "mgr-default"
            await pilot.click("#new-comp-create-btn")
            await pilot.pause()

        mgr_comp = load_compartment("mgr-default", base_dir=comp_root)
        assert mgr_comp.policy == cli_comp.policy == "untrusted"
        assert mgr_comp.disposable == cli_comp.disposable is False
