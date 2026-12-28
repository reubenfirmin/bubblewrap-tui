"""Regression tests for Alpha2 Batch 1 (#217, #216, #218, #222)."""

from __future__ import annotations

import json
import os
import shlex
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from bui.core.compartments.apply import apply_compartment_to_config
from bui.core.compartments.model import (
    Compartment,
    CompartmentValidationError,
    NetworkOverrides,
)
from bui.core.compartments.secrets import (
    get_secrets_path,
    set_compartment_secret,
    write_scoped_secrets_file,
)
from bui.core.compartments.storage import (
    clone_compartment,
    create_compartment,
    destroy_compartment,
    reset_compartment,
)
from bui.core.default_profiles import (
    _sync_single_profile,
    build_starter_profiles,
    ensure_profiles_initialized,
)
from bui.core.model import FilterMode, SandboxConfig
from bui.core.net.dns_proxy import DNS_PROXY_SCRIPT_PATH, get_dns_proxy_init_commands
from bui.core.net.dns_proxy_script import DnsProxy
from bui.core.net.filtering import _build_control_server_setup
from bui.core.net.iptables import generate_init_script
from bui.core.net.port_forwarder import ensure_port_forwarder
from bui.core.profiles import Profile
from bui.core.runtime.detach_holder import spawn_detach_holder
from bui.core.runtime.registry import RunningInstance


# ---------------------------------------------------------------------------
# #217: Privileged host & pasta Python helpers launched with -I
# ---------------------------------------------------------------------------


class TestPrivilegedHelpersIsolatedMode:
    """#217: Verify all four privileged helper launchers pass -I and ignore CWD shadows."""

    def test_all_four_helpers_include_isolated_flag(self, tmp_path):
        # 1. dns_proxy_script.py
        dns_cmd = get_dns_proxy_init_commands(str(tmp_path / "dns.json"))
        assert f"{shlex.quote(sys.executable)} -I {shlex.quote(str(DNS_PROXY_SCRIPT_PATH))}" in dns_cmd

        # 2. control_server.py
        from bui.core.net.filtering import _DnsProxyFiles

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "filter"
        cfg.network.ip_mode = "blacklist"
        cfg.network.ip_cidrs = ["10.0.0.0/8"]
        ctrl_cmd = _build_control_server_setup(
            cfg.network_filter,
            tmp_path,
            control_socket_path=tmp_path / "net.sock",
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            is_multicall=False,
            dns_files=_DnsProxyFiles(),
            dns_forwarding=None,
        )
        assert f"{shlex.quote(sys.executable)} -I " in ctrl_cmd
        assert "control_server.py" in ctrl_cmd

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


# ---------------------------------------------------------------------------
# #216: Network policy mode inversions fail closed without explicit replace
# ---------------------------------------------------------------------------


class TestNetworkModeInversionProtection:
    """#216: Switching blacklist <-> whitelist never converts denials into grants."""

    def test_cidr_blacklist_to_whitelist_requires_replace_cidrs(self, untrusted_config, tmp_path):
        comp = Compartment(
            name="inv-ip",
            policy="untrusted",
            network=NetworkOverrides(ip_mode="whitelist", extra_cidrs=["198.51.100.1/32"]),
        )
        with pytest.raises(CompartmentValidationError, match="replace_cidrs=True"):
            apply_compartment_to_config(untrusted_config, comp, base_dir=tmp_path)

        # Explicit replacement drops ALL 23 inherited private/LAN/metadata blacklist CIDRs
        comp_ok = Compartment(
            name="inv-ip",
            policy="untrusted",
            network=NetworkOverrides(
                ip_mode="whitelist",
                extra_cidrs=["198.51.100.1/32"],
                replace_cidrs=True,
            ),
        )
        apply_compartment_to_config(untrusted_config, comp_ok, base_dir=tmp_path)
        assert untrusted_config.network.ip_mode == "whitelist"
        assert untrusted_config.network.ip_cidrs == ["198.51.100.1/32"]
        script = generate_init_script(
            untrusted_config.network_filter,
            "/sbin/iptables",
            "/sbin/ip6tables",
            False,
        )
        assert "-d 198.51.100.1/32 -j ACCEPT" in script
        assert "-d 10.0.0.0/8 -j ACCEPT" not in script
        assert "-d 169.254.0.0/16 -j ACCEPT" not in script
        assert "-d fc00::/7 -j ACCEPT" not in script

    def test_cidr_whitelist_to_blacklist_and_roundtrip_validation(self, tmp_path):
        wl_cfg = SandboxConfig(command=["true"])
        wl_cfg.network.share_net = True
        wl_cfg.network.network_mode = "filter"
        wl_cfg.network.ip_mode = "whitelist"
        wl_cfg.network.ip_cidrs = ["198.51.100.1/32"]

        comp = Compartment(
            name="wl-to-bl",
            policy="custom",
            network=NetworkOverrides(ip_mode="blacklist", extra_cidrs=["10.0.0.0/8"]),
        )
        with pytest.raises(CompartmentValidationError, match="replace_cidrs=True"):
            apply_compartment_to_config(wl_cfg, comp, base_dir=tmp_path)

        # Round-trip replace_cidrs through JSON serialization & reject non-bool
        ov = NetworkOverrides(ip_mode="whitelist", replace_cidrs=True, extra_cidrs=[])
        assert NetworkOverrides.from_dict(ov.to_dict()).replace_cidrs is True
        with pytest.raises(CompartmentValidationError, match="replace_cidrs"):
            NetworkOverrides.from_dict({"replace_cidrs": "true"})

    def test_hostname_mode_inversions_and_dns_proxy_policy(self, tmp_path):
        bl_cfg = SandboxConfig(command=["true"])
        bl_cfg.network.share_net = True
        bl_cfg.network.network_mode = "filter"
        bl_cfg.network.hostname_mode = "blacklist"
        bl_cfg.network.hostname_hosts = ["evil.example"]

        # Blacklist -> whitelist without replace_hosts raises
        comp_bad = Compartment(
            name="inv-dns",
            policy="custom",
            network=NetworkOverrides(hostname_mode="whitelist", extra_hosts=["good.example"]),
        )
        with pytest.raises(CompartmentValidationError, match="replace_hosts=True"):
            apply_compartment_to_config(bl_cfg, comp_bad, base_dir=tmp_path)

        # Blacklist -> whitelist WITH replace_hosts=True drops evil.example completely
        comp_good = Compartment(
            name="inv-dns",
            policy="custom",
            network=NetworkOverrides(
                hostname_mode="whitelist",
                extra_hosts=["good.example"],
                replace_hosts=True,
            ),
        )
        apply_compartment_to_config(bl_cfg, comp_good, base_dir=tmp_path)
        assert bl_cfg.network.hostname_mode == "whitelist"
        assert bl_cfg.network.hostname_hosts == ["good.example"]
        proxy = DnsProxy(
            upstream_dns="1.1.1.1",
            mode=bl_cfg.network.hostname_mode,
            hosts=bl_cfg.network.hostname_hosts,
        )
        assert proxy._should_block_locked("evil.example") is True
        assert proxy._should_block_locked("good.example") is False

        # Intentional empty replacement list works cleanly
        empty_cfg = SandboxConfig(command=["true"])
        empty_cfg.network.hostname_mode = "blacklist"
        empty_cfg.network.hostname_hosts = ["evil.example"]
        comp_empty = Compartment(
            name="inv-empty",
            policy="custom",
            network=NetworkOverrides(hostname_mode="whitelist", extra_hosts=[], replace_hosts=True),
        )
        apply_compartment_to_config(empty_cfg, comp_empty, base_dir=tmp_path)
        assert empty_cfg.network.hostname_hosts == []

        # Same-mode override stays additive
        add_cfg = SandboxConfig(command=["true"])
        add_cfg.network.hostname_mode = "blacklist"
        add_cfg.network.hostname_hosts = ["a.example"]
        comp_add = Compartment(
            name="add-same",
            policy="custom",
            network=NetworkOverrides(hostname_mode="blacklist", extra_hosts=["b.example"]),
        )
        apply_compartment_to_config(add_cfg, comp_add, base_dir=tmp_path)
        assert add_cfg.network.hostname_hosts == ["a.example", "b.example"]

    def test_profile_editor_clears_list_on_blacklist_whitelist_toggle(self):
        from bui.tui.ui.tabs.network import NetworkConfigTab

        cfg = SandboxConfig(command=["true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "filter"
        cfg.network.ip_mode = "blacklist"
        cfg.network.ip_cidrs = ["10.0.0.0/8", "192.168.0.0/16"]
        cfg.network.hostname_mode = "blacklist"
        cfg.network.hostname_hosts = ["evil.example"]

        tab = NetworkConfigTab(cfg)
        tab.post_message = lambda _msg: True  # type: ignore[method-assign]
        tab._on_ip_mode_change("whitelist")
        assert cfg.network.ip_mode == "whitelist"
        assert cfg.network.ip_cidrs == []

        tab._on_hostname_mode_change("whitelist")
        assert cfg.network.hostname_mode == "whitelist"
        assert cfg.network.hostname_hosts == []

    def test_two_step_editor_transition_off_clears_inherited_lists(self):
        from bui.tui.ui.tabs.network import NetworkConfigTab

        for start_mode, end_mode in (("blacklist", "whitelist"), ("whitelist", "blacklist")):
            cfg = SandboxConfig(command=["true"])
            cfg.network.share_net = True
            cfg.network.network_mode = "filter"
            cfg.network.ip_mode = start_mode
            cfg.network.ip_cidrs = ["10.0.0.0/8", "fc00::/7"]
            cfg.network.hostname_mode = start_mode
            cfg.network.hostname_hosts = ["evil.example"]

            tab = NetworkConfigTab(cfg)
            tab.post_message = lambda _msg: True  # type: ignore[method-assign]
            tab._on_ip_mode_change("off")
            tab._on_ip_mode_change(end_mode)
            assert cfg.network.ip_mode == end_mode
            assert cfg.network.ip_cidrs == []

            tab._on_hostname_mode_change("off")
            tab._on_hostname_mode_change(end_mode)
            assert cfg.network.hostname_mode == end_mode
            assert cfg.network.hostname_hosts == []

    def test_off_base_with_nonempty_list_fails_closed_when_override_enables_mode(self, tmp_path):
        # Base policy in 'off' mode retaining stale CIDR/host entries
        cfg = SandboxConfig(command=["true"])
        cfg.network.ip_mode = "off"
        cfg.network.ip_cidrs = ["10.0.0.0/8"]
        cfg.network.hostname_mode = "off"
        cfg.network.hostname_hosts = ["evil.example"]

        comp_ip = Compartment(
            name="from-off-ip",
            policy="custom",
            network=NetworkOverrides(ip_mode="whitelist", extra_cidrs=["1.1.1.1/32"]),
        )
        with pytest.raises(CompartmentValidationError, match="replace_cidrs=True"):
            apply_compartment_to_config(cfg, comp_ip, base_dir=tmp_path)

        comp_host = Compartment(
            name="from-off-host",
            policy="custom",
            network=NetworkOverrides(hostname_mode="whitelist", extra_hosts=["good.example"]),
        )
        with pytest.raises(CompartmentValidationError, match="replace_hosts=True"):
            apply_compartment_to_config(cfg, comp_host, base_dir=tmp_path)

        # Explicit empty replacement clears stale lists cleanly
        comp_clear = Compartment(
            name="from-off-clear",
            policy="custom",
            network=NetworkOverrides(
                ip_mode="whitelist",
                extra_cidrs=[],
                replace_cidrs=True,
                hostname_mode="whitelist",
                extra_hosts=[],
                replace_hosts=True,
            ),
        )
        apply_compartment_to_config(cfg, comp_clear, base_dir=tmp_path)
        assert cfg.network.ip_mode == "whitelist"
        assert cfg.network.ip_cidrs == []
        assert cfg.network.hostname_mode == "whitelist"
        assert cfg.network.hostname_hosts == []

    def test_saved_override_policy_switch_blacklist_to_whitelist_fails_closed(self, tmp_path, monkeypatch):
        """Regression (#216): changing only base policy from blacklist to whitelist must not convert denials into grants."""
        from bui.core.compartments.storage import load_compartment, save_compartment
        from bui.core.net.dns_proxy_script import DnsProxy
        from bui.core.net.iptables import generate_init_script

        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir(mode=0o700)
        comp_root = tmp_path / "compartments"

        bl_profile = SandboxConfig(command=["true"])
        bl_profile.network.share_net = True
        bl_profile.network.network_mode = "filter"
        bl_profile.network.ip_mode = "blacklist"
        bl_profile.network.hostname_mode = "blacklist"
        Profile(profiles_dir / "bl-base.json").save(bl_profile)

        wl_profile = SandboxConfig(command=["true"])
        wl_profile.network.share_net = True
        wl_profile.network.network_mode = "filter"
        wl_profile.network.ip_mode = "whitelist"
        wl_profile.network.hostname_mode = "whitelist"
        Profile(profiles_dir / "wl-base.json").save(wl_profile)

        monkeypatch.setattr("bui.core.profiles.BUI_PROFILES_DIR", profiles_dir)

        comp = create_compartment(
            "saved-roundtrip",
            policy="bl-base",
            network=NetworkOverrides(
                extra_cidrs=["10.0.0.0/8", "fc00::/7"],
                extra_hosts=["blocked.example"],
            ),
            base_dir=comp_root,
        )
        assert comp.network.extra_cidrs_mode == "blacklist"
        assert comp.network.extra_hosts_mode == "blacklist"

        # 1. Reload and apply against blacklist base -> DROP rules + DNS block
        reloaded = load_compartment("saved-roundtrip", base_dir=comp_root)
        cfg_bl, _ = Profile(profiles_dir / "bl-base.json").load(["true"])
        apply_compartment_to_config(cfg_bl, reloaded, base_dir=comp_root)
        script = generate_init_script(cfg_bl.network_filter, "/sbin/iptables", "/sbin/ip6tables", False)
        assert "-d 10.0.0.0/8 -j DROP" in script
        assert "-d fc00::/7 -j DROP" in script
        proxy = DnsProxy(
            upstream_dns="1.1.1.1",
            mode=cfg_bl.network.hostname_mode,
            hosts=cfg_bl.network.hostname_hosts,
        )
        assert proxy._should_block_locked("blocked.example") is True

        # 2. Switch ONLY compartment.policy to whitelist base, save, reload, apply -> MUST fail closed
        reloaded.policy = "wl-base"
        save_compartment(reloaded, base_dir=comp_root)
        reloaded2 = load_compartment("saved-roundtrip", base_dir=comp_root)
        assert reloaded2.network.extra_cidrs_mode == "blacklist"
        assert reloaded2.network.extra_hosts_mode == "blacklist"
        cfg_wl, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        with pytest.raises(CompartmentValidationError, match="replace_hosts=True"):
            apply_compartment_to_config(cfg_wl, reloaded2, base_dir=comp_root)

        # Also verify IPv4/IPv6 CIDR mismatch guard independently
        reloaded2.network.extra_hosts = []
        with pytest.raises(CompartmentValidationError, match="replace_cidrs=True"):
            apply_compartment_to_config(cfg_wl, reloaded2, base_dir=comp_root)

    def test_legacy_untagged_and_off_mode_saves_never_authorize_whitelist(self, tmp_path, monkeypatch):
        """Regression (#216): routine saves and policy switches must not promote legacy/off untagged entries to whitelist."""
        from bui.core.compartments.storage import load_compartment, save_compartment
        from bui.core.net.dns_proxy_script import DnsProxy
        from bui.core.net.iptables import generate_init_script

        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir(mode=0o700)
        comp_root = tmp_path / "compartments"

        bl_profile = SandboxConfig(command=["true"])
        bl_profile.network.share_net = True
        bl_profile.network.network_mode = "filter"
        bl_profile.network.ip_mode = "blacklist"
        bl_profile.network.hostname_mode = "blacklist"
        Profile(profiles_dir / "bl-base.json").save(bl_profile)

        off_profile = SandboxConfig(command=["true"])
        off_profile.network.share_net = True
        off_profile.network.network_mode = "filter"
        off_profile.network.ip_mode = "off"
        off_profile.network.hostname_mode = "off"
        Profile(profiles_dir / "off-base.json").save(off_profile)

        wl_profile = SandboxConfig(command=["true"])
        wl_profile.network.share_net = True
        wl_profile.network.network_mode = "filter"
        wl_profile.network.ip_mode = "whitelist"
        wl_profile.network.hostname_mode = "whitelist"
        Profile(profiles_dir / "wl-base.json").save(wl_profile)

        monkeypatch.setattr("bui.core.profiles.BUI_PROFILES_DIR", profiles_dir)

        # Case 1: Legacy alpha1 compartment JSON (no extra_*_mode fields) saved under blacklist base
        legacy_dir = comp_root / "legacy-bl"
        legacy_dir.mkdir(parents=True, mode=0o700)
        (legacy_dir / "home").mkdir(mode=0o700)
        legacy_payload = {
            "name": "legacy-bl",
            "policy": "bl-base",
            "color": "blue",
            "disposable": False,
            "bound_dirs": [],
            "env_vars": {},
            "network": {
                "share_net": None,
                "network_mode": None,
                "hostname_mode": None,
                "extra_hosts": ["blocked.example"],
                "ip_mode": None,
                "extra_cidrs": ["10.0.0.0/8", "fc00::/7"],
                "allow_loopback": None,
                "expose_ports": [],
                "host_ports": [],
            },
            "dbus_talk": [],
            "dbus_own": [],
            "dbus_see": [],
            "description": "",
        }
        (legacy_dir / "compartment.json").write_text(json.dumps(legacy_payload), encoding="utf-8")

        legacy = load_compartment("legacy-bl", base_dir=comp_root)
        cfg_bl, _ = Profile(profiles_dir / "bl-base.json").load(["true"])
        apply_compartment_to_config(cfg_bl, legacy, base_dir=comp_root)
        script = generate_init_script(cfg_bl.network_filter, "/sbin/iptables", "/sbin/ip6tables", False)
        assert "-d 10.0.0.0/8 -j DROP" in script
        assert "-d fc00::/7 -j DROP" in script
        proxy = DnsProxy(
            upstream_dns="1.1.1.1",
            mode=cfg_bl.network.hostname_mode,
            hosts=cfg_bl.network.hostname_hosts,
        )
        assert proxy._should_block_locked("blocked.example") is True

        # Switch ONLY policy to whitelist, save, reload, apply -> MUST fail closed (never become ACCEPT/allow)
        legacy.policy = "wl-base"
        save_compartment(legacy, base_dir=comp_root)
        legacy_after = load_compartment("legacy-bl", base_dir=comp_root)
        assert legacy_after.network.extra_hosts_mode == "blacklist"
        assert legacy_after.network.extra_cidrs_mode == "blacklist"
        cfg_wl, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        with pytest.raises(CompartmentValidationError, match="replace_hosts=True"):
            apply_compartment_to_config(cfg_wl, legacy_after, base_dir=comp_root)
        legacy_after.network.extra_hosts = []
        with pytest.raises(CompartmentValidationError, match="replace_cidrs=True"):
            apply_compartment_to_config(cfg_wl, legacy_after, base_dir=comp_root)

        # Case 2: Additions saved while filtering was off -> switching to whitelist + save fails closed
        off_comp = create_compartment(
            "off-mode-comp",
            policy="off-base",
            network=NetworkOverrides(
                extra_hosts=["maybe-blocked.example"],
                extra_cidrs=["10.0.0.0/8"],
            ),
            base_dir=comp_root,
        )
        assert off_comp.network.extra_hosts_mode == "off"
        assert off_comp.network.extra_cidrs_mode == "off"
        off_comp.policy = "wl-base"
        save_compartment(off_comp, base_dir=comp_root)
        off_after = load_compartment("off-mode-comp", base_dir=comp_root)
        assert off_after.network.extra_hosts_mode == "off"
        assert off_after.network.extra_cidrs_mode == "off"
        cfg_wl2, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        with pytest.raises(CompartmentValidationError, match="replace_hosts=True"):
            apply_compartment_to_config(cfg_wl2, off_after, base_dir=comp_root)
        off_after.network.extra_hosts = []
        with pytest.raises(CompartmentValidationError, match="replace_cidrs=True"):
            apply_compartment_to_config(cfg_wl2, off_after, base_dir=comp_root)

        # Case 3: Routine save on a legacy untagged compartment already pointing at whitelist
        # must NOT retroactively stamp "whitelist"
        wl_legacy_dir = comp_root / "legacy-wl"
        wl_legacy_dir.mkdir(parents=True, mode=0o700)
        (wl_legacy_dir / "home").mkdir(mode=0o700)
        wl_legacy_payload = dict(legacy_payload, name="legacy-wl", policy="wl-base")
        (wl_legacy_dir / "compartment.json").write_text(json.dumps(wl_legacy_payload), encoding="utf-8")
        wl_legacy = load_compartment("legacy-wl", base_dir=comp_root)
        wl_legacy.color = "green"
        save_compartment(wl_legacy, base_dir=comp_root)
        wl_legacy_after = load_compartment("legacy-wl", base_dir=comp_root)
        assert wl_legacy_after.network.extra_hosts_mode is None
        assert wl_legacy_after.network.extra_cidrs_mode is None
        cfg_wl3, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        with pytest.raises(CompartmentValidationError, match="untagged saved extra_hosts"):
            apply_compartment_to_config(cfg_wl3, wl_legacy_after, base_dir=comp_root)

    def test_saved_replacement_list_policy_switch_fails_closed(self, tmp_path, monkeypatch):
        """Regression (#216): nonempty saved replace_hosts/replace_cidrs inheriting mode must not invert on policy switch."""
        from bui.core.compartments.storage import load_compartment, save_compartment
        from bui.core.net.dns_proxy_script import DnsProxy
        from bui.core.net.iptables import generate_init_script

        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir(mode=0o700)
        comp_root = tmp_path / "compartments"

        bl_profile = SandboxConfig(command=["true"])
        bl_profile.network.share_net = True
        bl_profile.network.network_mode = "filter"
        bl_profile.network.ip_mode = "blacklist"
        bl_profile.network.hostname_mode = "blacklist"
        Profile(profiles_dir / "bl-base.json").save(bl_profile)

        wl_profile = SandboxConfig(command=["true"])
        wl_profile.network.share_net = True
        wl_profile.network.network_mode = "filter"
        wl_profile.network.ip_mode = "whitelist"
        wl_profile.network.hostname_mode = "whitelist"
        Profile(profiles_dir / "wl-base.json").save(wl_profile)

        monkeypatch.setattr("bui.core.profiles.BUI_PROFILES_DIR", profiles_dir)

        comp = create_compartment(
            "saved-replace",
            policy="bl-base",
            network=NetworkOverrides(
                replace_hosts=True,
                replace_cidrs=True,
                extra_hosts=["blocked.example"],
                extra_cidrs=["10.0.0.0/8", "fc00::/7"],
            ),
            base_dir=comp_root,
        )
        assert comp.network.extra_hosts_mode == "blacklist"
        assert comp.network.extra_cidrs_mode == "blacklist"

        # 1. Under original blacklist base -> DROP rules + DNS block
        cfg_bl, _ = Profile(profiles_dir / "bl-base.json").load(["true"])
        apply_compartment_to_config(cfg_bl, comp, base_dir=comp_root)
        script = generate_init_script(cfg_bl.network_filter, "/sbin/iptables", "/sbin/ip6tables", False)
        assert "-d 10.0.0.0/8 -j DROP" in script
        assert "-d fc00::/7 -j DROP" in script
        proxy = DnsProxy(
            upstream_dns="1.1.1.1",
            mode=cfg_bl.network.hostname_mode,
            hosts=cfg_bl.network.hostname_hosts,
        )
        assert proxy._should_block_locked("blocked.example") is True

        # 2. Switch ONLY policy to whitelist, save, reload -> MUST fail closed
        comp.policy = "wl-base"
        save_compartment(comp, base_dir=comp_root)
        reloaded = load_compartment("saved-replace", base_dir=comp_root)
        assert reloaded.network.extra_hosts_mode == "blacklist"
        assert reloaded.network.extra_cidrs_mode == "blacklist"
        cfg_wl, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        with pytest.raises(CompartmentValidationError, match="hostname_mode explicitly"):
            apply_compartment_to_config(cfg_wl, reloaded, base_dir=comp_root)
        reloaded_ip_only = load_compartment("saved-replace", base_dir=comp_root)
        reloaded_ip_only.network.extra_hosts = []
        with pytest.raises(CompartmentValidationError, match="ip_mode explicitly"):
            apply_compartment_to_config(cfg_wl, reloaded_ip_only, base_dir=comp_root)

        # Also verify legacy untagged replacement JSON fails closed on policy switch + save
        legacy_dir = comp_root / "legacy-rep"
        legacy_dir.mkdir(parents=True, mode=0o700)
        (legacy_dir / "home").mkdir(mode=0o700)
        (legacy_dir / "compartment.json").write_text(
            json.dumps({
                "name": "legacy-rep",
                "policy": "bl-base",
                "color": "blue",
                "disposable": False,
                "bound_dirs": [],
                "env_vars": {},
                "network": {
                    "share_net": None,
                    "network_mode": None,
                    "hostname_mode": None,
                    "replace_hosts": True,
                    "extra_hosts": ["blocked.example"],
                    "ip_mode": None,
                    "replace_cidrs": True,
                    "extra_cidrs": ["10.0.0.0/8", "fc00::/7"],
                    "allow_loopback": None,
                    "expose_ports": [],
                    "host_ports": [],
                },
                "dbus_talk": [],
                "dbus_own": [],
                "dbus_see": [],
                "description": "",
            }),
            encoding="utf-8",
        )
        legacy = load_compartment("legacy-rep", base_dir=comp_root)
        legacy.policy = "wl-base"
        save_compartment(legacy, base_dir=comp_root)
        legacy_after = load_compartment("legacy-rep", base_dir=comp_root)
        assert legacy_after.network.extra_hosts_mode == "blacklist"
        assert legacy_after.network.extra_cidrs_mode == "blacklist"
        with pytest.raises(CompartmentValidationError, match="hostname_mode explicitly"):
            apply_compartment_to_config(Profile(profiles_dir / "wl-base.json").load(["true"])[0], legacy_after, base_dir=comp_root)

        # 3. Pinning modes explicitly to blacklist preserves both denials under whitelist base
        pinned = load_compartment("saved-replace", base_dir=comp_root)
        pinned.network.hostname_mode = "blacklist"
        pinned.network.ip_mode = "blacklist"
        cfg_pin, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        apply_compartment_to_config(cfg_pin, pinned, base_dir=comp_root)
        assert cfg_pin.network.hostname_mode == "blacklist"
        assert cfg_pin.network.ip_mode == "blacklist"
        script_pin = generate_init_script(cfg_pin.network_filter, "/sbin/iptables", "/sbin/ip6tables", False)
        assert "-d 10.0.0.0/8 -j DROP" in script_pin
        assert "-d fc00::/7 -j DROP" in script_pin
        assert DnsProxy(upstream_dns="1.1.1.1", mode="blacklist", hosts=cfg_pin.network.hostname_hosts)._should_block_locked("blocked.example") is True

        # 4. Explicit whitelist replacement AND empty replacement continue to work
        explicit_wl = Compartment(
            name="explicit-wl-rep",
            policy="wl-base",
            network=NetworkOverrides(
                hostname_mode="whitelist",
                ip_mode="whitelist",
                replace_hosts=True,
                replace_cidrs=True,
                extra_hosts=["allowed.example"],
                extra_cidrs=["198.51.100.1/32"],
            ),
        )
        cfg_ok, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        apply_compartment_to_config(cfg_ok, explicit_wl, base_dir=comp_root)
        assert cfg_ok.network.hostname_hosts == ["allowed.example"]
        assert cfg_ok.network.ip_cidrs == ["198.51.100.1/32"]

        empty_rep = Compartment(
            name="empty-rep",
            policy="wl-base",
            network=NetworkOverrides(
                replace_hosts=True,
                replace_cidrs=True,
                extra_hosts=[],
                extra_cidrs=[],
            ),
        )
        cfg_empty, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        cfg_empty.network.hostname_hosts = ["old.example"]
        cfg_empty.network.ip_cidrs = ["10.0.0.0/8"]
        apply_compartment_to_config(cfg_empty, empty_rep, base_dir=comp_root)
        assert cfg_empty.network.hostname_hosts == []
        assert cfg_empty.network.ip_cidrs == []


# ---------------------------------------------------------------------------
# #218: Upgrade-safe starter profile sync & legacy default detection
# ---------------------------------------------------------------------------


class TestStarterProfileUpgradeSafety:
    """#218: Private atomic writes, retry after malformed repair, legacy warnings."""

    def test_fresh_seed_uses_private_modes(self, tmp_path):
        profiles_dir = tmp_path / "profiles"
        old_umask = os.umask(0o022)
        try:
            assert ensure_profiles_initialized(profiles_dir) is True
        finally:
            os.umask(old_umask)
        assert stat.S_IMODE(profiles_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE((profiles_dir / ".defaults").stat().st_mode) == 0o700
        assert stat.S_IMODE((profiles_dir / "untrusted.json").stat().st_mode) == 0o600
        assert stat.S_IMODE((profiles_dir / ".defaults" / ".stamp").stat().st_mode) == 0o600

    def test_malformed_profile_holds_back_stamp_and_retries_after_repair(self, tmp_path):
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)

        untrusted_path = profiles_dir / "untrusted.json"
        baseline_path = profiles_dir / ".defaults" / "untrusted.json"
        stamp_path = profiles_dir / ".defaults" / ".stamp"

        # Simulate older baseline where bind_cwd was True and current profile is temporarily malformed
        old_defaults = build_starter_profiles()["untrusted"]
        old_defaults["_process_group"]["_values"]["bind_cwd"] = True
        baseline_path.write_text(json.dumps(old_defaults, indent=2), encoding="utf-8")
        stamp_path.write_text("stale-stamp", encoding="utf-8")
        untrusted_path.write_text("{ broken json", encoding="utf-8")

        ensure_profiles_initialized(profiles_dir)
        # Stamp must NOT have advanced because untrusted.json failed to sync
        assert stamp_path.read_text(encoding="utf-8") == "stale-stamp"
        assert untrusted_path.read_text(encoding="utf-8") == "{ broken json"

        # Once user repairs the JSON (keeping old bind_cwd=True), next run retries and upgrades it
        untrusted_path.write_text(json.dumps(old_defaults, indent=2), encoding="utf-8")
        ensure_profiles_initialized(profiles_dir)
        repaired = json.loads(untrusted_path.read_text(encoding="utf-8"))
        assert repaired["_process_group"]["_values"]["bind_cwd"] is False
        assert stamp_path.read_text(encoding="utf-8") != "stale-stamp"

    def test_legacy_no_baseline_starters_emit_migration_warnings(self, tmp_path):
        profiles_dir = tmp_path / "legacy-profiles"
        profiles_dir.mkdir(mode=0o700)

        starters = build_starter_profiles()
        legacy_untrusted = starters["untrusted"]
        legacy_untrusted["_process_group"]["_values"]["bind_cwd"] = True
        u_path = profiles_dir / "untrusted.json"
        u_path.write_text(json.dumps(legacy_untrusted, indent=2), encoding="utf-8")
        os.chmod(u_path, 0o600)

        legacy_browser = starters["browser"]
        legacy_browser["_desktop_group"]["_values"]["require_wayland_security_context"] = False
        b_path = profiles_dir / "browser.json"
        b_path.write_text(json.dumps(legacy_browser, indent=2), encoding="utf-8")
        os.chmod(b_path, 0o600)

        # ensure_profiles_initialized preserves legacy files untouched when no .defaults/ exists
        assert ensure_profiles_initialized(profiles_dir) is False
        assert not (profiles_dir / ".defaults").exists()

        _, u_warnings = Profile(u_path).load(["true"])
        assert any("Legacy starter policy 'untrusted'" in w and "bind_cwd" in w for w in u_warnings)

        _, b_warnings = Profile(b_path).load(["true"])
        assert any(
            "Legacy starter policy 'browser'" in w and "require_wayland_security_context" in w
            for w in b_warnings
        )

    def test_sync_atomic_write_preserves_prior_file_on_interrupt(self, tmp_path):
        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        u_path = profiles_dir / "untrusted.json"
        b_path = profiles_dir / ".defaults" / "untrusted.json"
        orig_text = u_path.read_text(encoding="utf-8")
        new_defaults = build_starter_profiles()["untrusted"]
        new_defaults["_hostname_group"]["_values"]["custom_hostname"] = "updated"

        with (
            patch("bui.core.default_profiles.write_text_atomic_replace", side_effect=OSError("disk full")),
        ):
            assert _sync_single_profile(u_path, b_path, new_defaults) is False
        assert u_path.read_text(encoding="utf-8") == orig_text

    def test_faulty_unversioned_stamp_from_prior_release_is_invalidated_and_resynced(self, tmp_path):
        """Regression (#218): prior release stamp left after skipped malformed JSON is invalidated once."""
        from bui.core.default_profiles import _starter_digest

        profiles_dir = tmp_path / "profiles"
        defaults_dir = profiles_dir / ".defaults"
        defaults_dir.mkdir(parents=True, mode=0o700)
        starters = build_starter_profiles()

        # Simulate old baselines + profiles for untrusted and browser
        old_untrusted = json.loads(json.dumps(starters["untrusted"]))
        old_untrusted["_process_group"]["_values"]["bind_cwd"] = True
        (profiles_dir / "untrusted.json").write_text(json.dumps(old_untrusted, indent=2), encoding="utf-8")
        (defaults_dir / "untrusted.json").write_text(json.dumps(old_untrusted, indent=2), encoding="utf-8")

        old_browser = json.loads(json.dumps(starters["browser"]))
        old_browser["_desktop_group"]["_values"]["require_wayland_security_context"] = False
        (profiles_dir / "browser.json").write_text(json.dumps(old_browser, indent=2), encoding="utf-8")
        (defaults_dir / "browser.json").write_text(json.dumps(old_browser, indent=2), encoding="utf-8")

        # Keep a user customization on ai-cli
        custom_ai_cli = json.loads(json.dumps(starters["ai-cli"]))
        custom_ai_cli.setdefault("_environment_group", {}).setdefault("_values", {})["custom_env_vars"] = {
            "USER_KEEP": "yes"
        }
        (profiles_dir / "ai-cli.json").write_text(json.dumps(custom_ai_cli, indent=2), encoding="utf-8")
        (defaults_dir / "ai-cli.json").write_text(json.dumps(starters["ai-cli"], indent=2), encoding="utf-8")

        # Simulate deleted starter (baseline exists, profile deleted)
        (defaults_dir / "ai-gui-electron.json").write_text(
            json.dumps(starters["ai-gui-electron"], indent=2),
            encoding="utf-8",
        )

        # Write old unversioned digest stamp matching prior release behavior (564754b)
        stamp_path = defaults_dir / ".stamp"
        stamp_path.write_text(_starter_digest(starters), encoding="utf-8")

        ensure_profiles_initialized(profiles_dir)

        repaired_u = json.loads((profiles_dir / "untrusted.json").read_text(encoding="utf-8"))
        repaired_b = json.loads((profiles_dir / "browser.json").read_text(encoding="utf-8"))
        kept_ai = json.loads((profiles_dir / "ai-cli.json").read_text(encoding="utf-8"))
        assert repaired_u["_process_group"]["_values"]["bind_cwd"] is False
        assert repaired_b["_desktop_group"]["_values"]["require_wayland_security_context"] is True
        assert kept_ai["_environment_group"]["_values"]["custom_env_vars"] == {"USER_KEEP": "yes"}
        assert not (profiles_dir / "ai-gui-electron.json").exists()
        assert stamp_path.read_text(encoding="utf-8").strip().startswith("v2:")


# ---------------------------------------------------------------------------
# #222: Atomic 0600/0700 profile saves, permissive warnings & retention markers
# ---------------------------------------------------------------------------


class TestPrivateProfileSavesAndRetention:
    """#222: Profile writes are atomic 0600 in 0700 dirs; retention boundaries hold."""

    @pytest.mark.parametrize("umask_val", [0o022, 0o077])
    def test_profile_save_modes_and_interrupted_write_preservation(self, tmp_path, umask_val):
        pdir = tmp_path / f"profiles-{oct(umask_val)}"
        profile_path = pdir / "work.json"
        cfg = SandboxConfig(command=["bash"])
        cfg.environment.custom_env_vars["MY_CUSTOM_ENV"] = "env-val-123"

        old_umask = os.umask(umask_val)
        try:
            Profile(profile_path).save(cfg)
            assert stat.S_IMODE(pdir.stat().st_mode) == 0o700
            assert stat.S_IMODE(profile_path.stat().st_mode) == 0o600
            before = profile_path.read_text(encoding="utf-8")

            # Interrupted write leaves prior profile intact
            cfg2 = SandboxConfig(command=["bash"])
            cfg2.environment.custom_env_vars["MY_CUSTOM_ENV"] = "new-val"
            with (
                patch("bui.core.fileutils.os.replace", side_effect=OSError("interrupted")),
                pytest.raises(Exception),
            ):
                Profile(profile_path).save(cfg2)
            assert profile_path.read_text(encoding="utf-8") == before
            assert stat.S_IMODE(profile_path.stat().st_mode) == 0o600
        finally:
            os.umask(old_umask)

    def test_profile_load_warns_on_permissive_file(self, tmp_path):
        profile_path = tmp_path / "custom.json"
        Profile(profile_path).save(SandboxConfig(command=["bash"]))
        _, ok_warnings = Profile(profile_path).load(["bash"])
        assert not any("permissive mode" in w for w in ok_warnings)

        os.chmod(profile_path, 0o644)
        _, perm_warnings = Profile(profile_path).load(["bash"])
        assert any("permissive mode" in w and "0o644" in w for w in perm_warnings)

    def test_shell_launch_repairs_managed_profile_permissions_with_notice_box(self, tmp_path, monkeypatch, capsys):
        """Regression (#222): shell launch repairs 0755/0644 -> 0700/0600, emits banner, second run quiet, failed repair actionable."""
        from bui.core import launch

        profiles_dir = tmp_path / "profiles"
        ensure_profiles_initialized(profiles_dir)
        ai_cli_path = profiles_dir / "ai-cli.json"
        data = json.loads(ai_cli_path.read_text(encoding="utf-8"))
        secret_env_val = "ULTRA_SECRET_ENV_VALUE_999"
        data.setdefault("_environment_group", {}).setdefault("_values", {})["custom_env_vars"] = {
            "MY_ENV": secret_env_val
        }
        ai_cli_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.chmod(profiles_dir, 0o755)
        os.chmod(ai_cli_path, 0o644)
        before_bytes = ai_cli_path.read_bytes()

        monkeypatch.setattr(launch, "BUI_PROFILES_DIR", profiles_dir)

        # First launch auto-repairs dir -> 0700 and file -> 0600 with titled notice box
        launch.load_profile("ai-cli", ["/bin/true"])
        err1 = capsys.readouterr().err
        assert stat.S_IMODE(profiles_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(ai_cli_path.stat().st_mode) == 0o600
        assert ai_cli_path.read_bytes() == before_bytes
        assert "Policy permissions repaired" in err1
        assert "╭─" in err1
        assert secret_env_val not in err1

        # Second launch is completely quiet
        launch.load_profile("ai-cli", ["/bin/true"])
        assert capsys.readouterr().err == ""

        # Failed repair (fchmod denied) emits actionable titled banner
        os.chmod(ai_cli_path, 0o644)
        with patch("bui.core.profiles.os.fchmod", side_effect=PermissionError("operation not permitted")):
            launch.load_profile("ai-cli", ["/bin/true"])
        err3 = capsys.readouterr().err
        assert "Policy permission repair failed" in err3
        assert "chmod 600" in err3
        assert secret_env_val not in err3
        assert stat.S_IMODE(ai_cli_path.stat().st_mode) == 0o644

        # Symlinked profile refused without touching target
        target = tmp_path / "external.json"
        target.write_bytes(before_bytes)
        os.chmod(target, 0o644)
        ai_cli_path.unlink()
        ai_cli_path.symlink_to(target)
        launch.load_profile("ai-cli", ["/bin/true"])
        err4 = capsys.readouterr().err
        assert "symlink" in err4.lower()
        assert "Policy permission repair failed" in err4
        assert stat.S_IMODE(target.stat().st_mode) == 0o644

    def test_linked_profiles_dir_never_chmods_target_file_or_prints_success(self, tmp_path, monkeypatch, capsys):
        """Regression (#222): symlinked profiles dir stops before file repair and never chmods outside it."""
        from bui.core import launch
        from bui.core.profiles import repair_managed_profile_permissions

        real_dir = tmp_path / "external-profiles"
        real_dir.mkdir(mode=0o755)
        real_profile = real_dir / "ai-cli.json"
        real_profile.write_text(json.dumps({
            "_environment_group": {"_values": {"custom_env_vars": {"K": "SENSITIVE_VAL_XYZ"}}},
        }), encoding="utf-8")
        os.chmod(real_dir, 0o755)
        os.chmod(real_profile, 0o644)

        linked_dir = tmp_path / "profiles"
        linked_dir.symlink_to(real_dir)
        linked_profile = linked_dir / "ai-cli.json"

        repaired, errors = repair_managed_profile_permissions(
            linked_profile,
            managed_profiles_dir=linked_dir,
        )
        assert repaired == []
        assert any("symlink" in e.lower() for e in errors)
        assert stat.S_IMODE(real_dir.stat().st_mode) == 0o755
        assert stat.S_IMODE(real_profile.stat().st_mode) == 0o644

        monkeypatch.setattr(launch, "BUI_PROFILES_DIR", linked_dir)
        launch.load_profile("ai-cli", ["/bin/true"])
        err = capsys.readouterr().err
        assert "Policy permission repair failed" in err
        assert "Policy permissions repaired" not in err
        assert "SENSITIVE_VAL_XYZ" not in err
        assert stat.S_IMODE(real_dir.stat().st_mode) == 0o755
        assert stat.S_IMODE(real_profile.stat().st_mode) == 0o644

    def test_resource_limit_warning_without_systemd_uses_notice_box(self, monkeypatch, capsys):
        """Regression (#222): systemd-unavailable resource limit warning uses titled notice box."""
        from bui.core import command_execution

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.process.memory_max = "256M"
        cfg.namespace.enable_seccomp = False
        cfg.namespace.seccomp_strict = False
        cfg.network.share_net = False

        monkeypatch.setattr("bui.core.runtime.has_systemd_user_session", lambda: False)
        monkeypatch.setattr(command_execution, "_execute_direct", lambda *a, **k: 0)
        with pytest.raises(SystemExit) as exc:
            command_execution.execute_sandbox(
                cfg,
                None,
                lambda c, _f: ["bwrap", "--", "/bin/true"],
                None,
                [],
                use_pty=False,
                quiet=False,
            )
        assert exc.value.code == 0
        err = capsys.readouterr().err
        assert "Resource limits not enforced" in err
        assert "╭─" in err
        assert "MemoryMax=256M" in err

    def test_short_write_loops_and_preserves_prior_profile_on_partial_failure(self, tmp_path):
        from bui.core.fileutils import write_file_atomic

        profile_path = tmp_path / "work.json"
        cfg = SandboxConfig(command=["bash"])
        cfg.environment.custom_env_vars["BIG"] = "x" * 2048
        Profile(profile_path).save(cfg)
        orig_bytes = profile_path.read_bytes()
        assert len(orig_bytes) > 2000

        real_write = os.write
        calls = 0

        def _partial_then_fail(fd, buf):
            nonlocal calls
            calls += 1
            if calls == 1:
                return real_write(fd, bytes(buf[:8]))
            raise OSError("simulated disk full after short write")

        cfg2 = SandboxConfig(command=["bash"])
        cfg2.environment.custom_env_vars["BIG"] = "y" * 2048
        with (
            patch("bui.core.fileutils.os.write", side_effect=_partial_then_fail),
            pytest.raises(Exception),
        ):
            Profile(profile_path).save(cfg2)
        assert profile_path.read_bytes() == orig_bytes

        # Multi-chunk short write completes cleanly without truncation
        chunked_path = tmp_path / "chunked.txt"
        payload = "hello world " * 20

        def _chunk_write(fd, buf):
            return real_write(fd, bytes(buf[:7]))

        with patch("bui.core.fileutils.os.write", side_effect=_chunk_write):
            write_file_atomic(chunked_path, payload, 0o600)
        assert chunked_path.read_text(encoding="utf-8") == payload

    def test_retention_boundaries_across_clone_reset_and_destroy(self, tmp_path):
        from bui.core.compartments.model import get_compartment_log_path
        from bui.core.process_runner import _open_bounded_log
        from bui.core.runtime.detach_holder import append_bounded_log
        from bui.core.runtime.registry import RunningInstance, register_running_instance

        comp_root = tmp_path / "compartments"
        run_dir = tmp_path / "run"
        profile_path = tmp_path / "profiles" / "shared-pol.json"
        profile_env_marker = "PROFILE_ENV_MARKER_111"
        secret_marker = "SECRET_MARKER_9a8b7c"
        env_marker = "ENV_MARKER_1d2e3f"
        arg_marker = "ARG_MARKER_4g5h6i"
        out_marker = "OUT_MARKER_7j8k9l"

        pcfg = SandboxConfig(command=["true"])
        pcfg.environment.custom_env_vars["SHARED_PROF_ENV"] = profile_env_marker
        Profile(profile_path).save(pcfg)

        comp = create_compartment("ret-src", policy="shared-pol", base_dir=comp_root)
        comp.env_vars["APP_ENV"] = env_marker
        from bui.core.compartments.storage import save_compartment

        save_compartment(comp, base_dir=comp_root)
        set_compartment_secret("ret-src", "API_TOKEN", secret_marker, base_dir=comp_root)
        home_file = comp.get_home_dir(comp_root) / "note.txt"
        home_file.write_text("home-data", encoding="utf-8")

        # Exercise real launch header, registry entry, and launch.log output destinations
        log_path = get_compartment_log_path("ret-src", base_dir=comp_root)
        opened = _open_bounded_log(
            log_path,
            header="launch ret-src",
            details=[f"[bui] exec: echo {arg_marker}"],
        )
        assert opened is not None
        os.close(opened[0])
        append_bounded_log(log_path, f"{out_marker}\n")

        reg_dir = tmp_path / "reg"
        inst = RunningInstance(
            instance_id="ret-inst-1",
            compartment="ret-src",
            command=["echo", arg_marker],
            root_pid=os.getpid(),
        )
        reg_path = register_running_instance(inst, running_dir=reg_dir)
        assert arg_marker in log_path.read_text(encoding="utf-8")
        assert out_marker in log_path.read_text(encoding="utf-8")
        assert arg_marker in reg_path.read_text(encoding="utf-8")

        # Secret file is private 0600 and scoped copy lives under private dir
        sec_path = get_secrets_path("ret-src", base_dir=comp_root)
        assert stat.S_IMODE(sec_path.stat().st_mode) == 0o600
        scoped, _ = write_scoped_secrets_file("ret-src", ["API_TOKEN"], base_dir=comp_root)
        assert stat.S_IMODE(scoped.stat().st_mode) == 0o600
        scoped.unlink()

        # Clone copies compartment env_vars, references same profile, excludes secrets
        clone_compartment("ret-src", "ret-dst", base_dir=comp_root)
        dst_meta = json.loads((comp_root / "ret-dst" / "compartment.json").read_text(encoding="utf-8"))
        assert dst_meta["policy"] == "shared-pol"
        assert dst_meta["env_vars"]["APP_ENV"] == env_marker
        assert not get_secrets_path("ret-dst", base_dir=comp_root).exists()

        # Reset wipes home dir while retaining secrets and launch.log
        reset_compartment("ret-src", base_dir=comp_root, running_dir=run_dir)
        assert not home_file.exists()
        assert secret_marker in sec_path.read_text(encoding="utf-8")
        assert out_marker in log_path.read_text(encoding="utf-8")

        # Destroy removes compartment dir (secrets, env_vars, logs) while retaining shared profile JSON
        destroy_compartment("ret-src", base_dir=comp_root, running_dir=run_dir)
        assert not (comp_root / "ret-src").exists()
        assert profile_path.exists()
        assert profile_env_marker in profile_path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Follow-up regressions (#216 loopback independence, #218 migration fail-closed, #222 legacy repair)
# ---------------------------------------------------------------------------


class TestAlpha2ReopenRegressionsBatch1:
    def test_allow_loopback_independent_of_broad_blacklist_and_whitelist(self, tmp_path):
        """Regression (#216): allow_loopback=True keeps 0.0.0.0/0 & ::/0 drops; allow_loopback=False drops lo in whitelist."""
        from bui.core.net.control_server import LiveNetController
        from bui.core.net.iptables import generate_init_script, is_pure_loopback_cidr

        assert is_pure_loopback_cidr("127.0.0.0/8") is True
        assert is_pure_loopback_cidr("::1/128") is True
        assert is_pure_loopback_cidr("0.0.0.0/0") is False
        assert is_pure_loopback_cidr("::/0") is False
        assert is_pure_loopback_cidr("126.0.0.0/7") is False

        # Case A: Broad dual-stack blacklist + allow_loopback=True
        cfg_bl = SandboxConfig(command=["true"])
        cfg_bl.network.share_net = True
        cfg_bl.network.network_mode = "filter"
        cfg_bl.network.ip_mode = "blacklist"
        cfg_bl.network.ip_cidrs = ["0.0.0.0/0", "::/0"]
        comp_allow = Compartment(
            name="allow-lo-broad",
            policy="custom",
            network=NetworkOverrides(allow_loopback=True),
        )
        apply_compartment_to_config(cfg_bl, comp_allow, base_dir=tmp_path)
        assert "0.0.0.0/0" in cfg_bl.network.ip_cidrs
        assert "::/0" in cfg_bl.network.ip_cidrs
        assert cfg_bl.network.allow_loopback is True

        script_bl = generate_init_script(cfg_bl.network_filter, "/sbin/iptables", "/sbin/ip6tables", False)
        assert script_bl.index("iptables -A OUTPUT -o lo -j ACCEPT") < script_bl.index("iptables -A OUTPUT -d 0.0.0.0/0 -j DROP")
        assert script_bl.index("ip6tables -A OUTPUT -o lo -j ACCEPT") < script_bl.index("ip6tables -A OUTPUT -d ::/0 -j DROP")

        ctrl_bl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            initial_state={
                "ip_mode": "blacklist",
                "ip_cidrs": ["0.0.0.0/0", "::/0"],
                "allow_loopback": True,
            },
            dry_run=True,
        )
        v4_live = ctrl_bl._build_family_rules(ipv6=False)
        v6_live = ctrl_bl._build_family_rules(ipv6=True)
        assert v4_live.index(["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"]) < v4_live.index(["-A", "OUTPUT", "-d", "0.0.0.0/0", "-j", "DROP"])
        assert v6_live.index(["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"]) < v6_live.index(["-A", "OUTPUT", "-d", "::/0", "-j", "DROP"])

        # Case B: IP whitelist + allow_loopback=False
        cfg_wl = SandboxConfig(command=["true"])
        cfg_wl.network.share_net = True
        cfg_wl.network.network_mode = "filter"
        cfg_wl.network.ip_mode = "whitelist"
        cfg_wl.network.ip_cidrs = ["198.51.100.1/32", "2001:db8::1/128"]
        comp_deny = Compartment(
            name="deny-lo-wl",
            policy="custom",
            network=NetworkOverrides(allow_loopback=False),
        )
        apply_compartment_to_config(cfg_wl, comp_deny, base_dir=tmp_path)
        script_wl = generate_init_script(cfg_wl.network_filter, "/sbin/iptables", "/sbin/ip6tables", False)
        assert "iptables -A OUTPUT -o lo -j ACCEPT" not in script_wl
        assert "ip6tables -A OUTPUT -o lo -j ACCEPT" not in script_wl
        assert "iptables -A OUTPUT -d 127.0.0.0/8 -j DROP" in script_wl
        assert "ip6tables -A OUTPUT -d ::1/128 -j DROP" in script_wl
        assert "iptables -A OUTPUT -d 198.51.100.1/32 -j ACCEPT" in script_wl
        assert "ip6tables -A OUTPUT -d 2001:db8::1/128 -j ACCEPT" in script_wl

        ctrl_wl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            initial_state={
                "ip_mode": "whitelist",
                "ip_cidrs": ["198.51.100.1/32", "2001:db8::1/128"],
                "allow_loopback": False,
            },
            dry_run=True,
        )
        v4_wl = ctrl_wl._build_family_rules(ipv6=False)
        v6_wl = ctrl_wl._build_family_rules(ipv6=True)
        assert ["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"] not in v4_wl
        assert ["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"] not in v6_wl
        assert ["-A", "OUTPUT", "-d", "127.0.0.0/8", "-j", "DROP"] in v4_wl
        assert ["-A", "OUTPUT", "-d", "::1/128", "-j", "DROP"] in v6_wl
        assert ["-A", "OUTPUT", "-d", "198.51.100.1/32", "-j", "ACCEPT"] in v4_wl
        assert ["-A", "OUTPUT", "-d", "2001:db8::1/128", "-j", "ACCEPT"] in v6_wl

    def test_failed_migration_fails_closed_without_seeding_and_recovers_on_retry(
        self, tmp_path, monkeypatch, capsys
    ):
        """Regression (#218): blocked/failed legacy profiles/ -> policies/ migration must never silently seed defaults."""
        from bui.core import launch

        cfg_root = tmp_path / "bui"
        legacy_dir = cfg_root / "profiles"
        policies_dir = cfg_root / "policies"
        ensure_profiles_initialized(legacy_dir)
        ai_cli_path = legacy_dir / "ai-cli.json"
        data = json.loads(ai_cli_path.read_text(encoding="utf-8"))
        data["_network_group"]["_values"]["share_net"] = False
        data["_process_group"]["_values"]["bind_cwd"] = False
        ai_cli_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        monkeypatch.setattr(launch, "BUI_PROFILES_DIR", policies_dir)
        monkeypatch.setattr("bui.core.profiles.BUI_PROFILES_DIR", policies_dir)

        # Simulated rename failure on first and second launch -> exits 1, NEVER seeds policies/
        with patch("bui.core.default_profiles.os.rename", side_effect=PermissionError("denied")):
            for _ in range(2):
                with pytest.raises(SystemExit) as exc:
                    launch.load_profile("ai-cli", ["/bin/true"])
                assert exc.value.code == 1
                err = capsys.readouterr().err
                assert "Policy directory migration failed" in err
                assert not policies_dir.exists()

        # Retry succeeds -> migrates atomically and preserves share_net=False & bind_cwd=False
        loaded_cfg = launch.load_profile("ai-cli", ["/bin/true"])
        assert policies_dir.is_dir()
        assert not legacy_dir.exists()
        assert loaded_cfg.network.share_net is False
        assert loaded_cfg.process.bind_cwd is False

        # Subsequent launch also preserves user restrictions
        loaded_cfg2 = launch.load_profile("ai-cli", ["/bin/true"])
        assert loaded_cfg2.network.share_net is False
        assert loaded_cfg2.process.bind_cwd is False

        # Symlinked legacy profiles/ dir refuses launch without seeding
        cfg2 = tmp_path / "bui2"
        cfg2.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        (cfg2 / "profiles").symlink_to(outside)
        monkeypatch.setattr(launch, "BUI_PROFILES_DIR", cfg2 / "policies")
        with pytest.raises(SystemExit) as exc:
            launch.load_profile("ai-cli", ["/bin/true"])
        assert exc.value.code == 1
        assert "Policy directory migration failed" in capsys.readouterr().err
        assert not (cfg2 / "policies").exists()

    def test_legacy_fallback_repairs_permissions_once_and_refuses_symlinks(
        self, tmp_path, monkeypatch, capsys
    ):
        """Regression (#222): empty policies/ + permissive legacy profiles/ai-cli.json repairs once and stays quiet."""
        from bui.core import launch

        cfg_root = tmp_path / "bui"
        policies_dir = cfg_root / "policies"
        legacy_dir = cfg_root / "profiles"
        policies_dir.mkdir(parents=True, mode=0o700)
        ensure_profiles_initialized(legacy_dir)
        ai_cli_path = legacy_dir / "ai-cli.json"
        before_bytes = ai_cli_path.read_bytes()
        os.chmod(legacy_dir, 0o755)
        os.chmod(ai_cli_path, 0o644)

        monkeypatch.setattr(launch, "BUI_PROFILES_DIR", policies_dir)
        monkeypatch.setattr("bui.core.profiles.BUI_PROFILES_DIR", policies_dir)

        # First launch repairs 0755/0644 -> 0700/0600 and emits banner
        launch.load_profile("ai-cli", ["/bin/true"])
        err1 = capsys.readouterr().err
        assert stat.S_IMODE(legacy_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(ai_cli_path.stat().st_mode) == 0o600
        assert ai_cli_path.read_bytes() == before_bytes
        assert "Policy permissions repaired" in err1

        # Second launch is completely quiet
        launch.load_profile("ai-cli", ["/bin/true"])
        assert capsys.readouterr().err == ""

        # Symlinked legacy ai-cli.json is ignored by fallback and target mode stays 0644
        target = tmp_path / "ext.json"
        target.write_bytes(before_bytes)
        os.chmod(target, 0o644)
        ai_cli_path.unlink()
        ai_cli_path.symlink_to(target)
        cfg_builtin = launch.load_profile("ai-cli", ["/bin/true"])
        assert cfg_builtin is not None
        assert stat.S_IMODE(target.stat().st_mode) == 0o644
