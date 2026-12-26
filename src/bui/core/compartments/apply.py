"""Project a Compartment's home mount and overrides onto a SandboxConfig."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from bui.core.compartments.model import Compartment
from bui.core.model.bound_directory import BoundDirectory
from bui.core.model.overlay_config import OverlayConfig
from bui.core.model.sandbox_config import SandboxConfig


def _resolve_sandbox_home(config: SandboxConfig) -> str:
    """Determine the target home mount point inside the sandbox."""
    uid = config._user_group.get("uid")
    username = config._user_group.get("username")
    synthetic_passwd = config._user_group.get("synthetic_passwd")

    if synthetic_passwd and username:
        return "/root" if uid == 0 else f"/home/{username}"

    custom_home = config.environment.custom_env_vars.get("HOME")
    if custom_home:
        return custom_home

    return "/home/sandbox"


def _extend_unique(target: list[Any], additions: list[Any]) -> None:
    for item in additions:
        if item not in target:
            target.append(item)


def apply_compartment_to_config(
    config: SandboxConfig,
    compartment: Compartment,
    *,
    base_dir: Path | None = None,
) -> Path | None:
    """Apply a compartment's home mount and overrides onto a SandboxConfig.

    Replaces any base-policy overlay targeting the sandbox home directory with:
    - a ``tmpfs`` mount if ``compartment.disposable`` is True
    - a plain ``--bind`` of ``<compartment>/home`` (via ``OverlayConfig`` with
      empty ``source``) if persistent, avoiding overlayfs concurrent-mount issues.

    Returns:
        The persistent host home directory Path, or None if disposable.
    """
    home_dest = _resolve_sandbox_home(config)

    remaining_overlays = [
        ov for ov in config.overlays if ov.dest not in (home_dest, "/home/sandbox")
    ]

    host_home_dir: Path | None = None
    if compartment.disposable:
        home_overlay = OverlayConfig(source="", dest=home_dest, mode="tmpfs")
    else:
        host_home_dir = compartment.get_home_dir(base_dir)
        host_home_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        home_overlay = OverlayConfig(
            source="",
            dest=home_dest,
            mode="persistent",
            write_dir=str(host_home_dir),
        )

    config.overlays = [home_overlay, *remaining_overlays]
    config.environment.custom_env_vars["HOME"] = home_dest
    config.environment.custom_env_vars["BUI_COMPARTMENT"] = compartment.name
    config.environment.custom_env_vars["BUI_COLOR"] = compartment.color

    # Give the compartment its own hostname unless the base profile customized it
    if config._hostname_group.get("unshare_uts"):
        current_host = config._hostname_group.get("custom_hostname") or ""
        if current_host in ("", "sandbox"):
            config._hostname_group.set("custom_hostname", compartment.name)

    for bd in compartment.bound_dirs:
        config.bound_dirs.append(
            BoundDirectory(path=bd.path, readonly=bd.readonly, device=bd.device)
        )

    for key, value in compartment.env_vars.items():
        config.environment.custom_env_vars[key] = value

    net = compartment.network
    nv = config._network_group._values
    if net.share_net is not None:
        config._network_group.set("share_net", net.share_net)
    if net.network_mode is not None:
        config._network_group.set("network_mode", net.network_mode)
    if net.hostname_mode is not None:
        config._network_group.set("hostname_mode", net.hostname_mode)
    if net.extra_hosts:
        _extend_unique(nv.setdefault("hostname_hosts", []), net.extra_hosts)
    if net.ip_mode is not None:
        config._network_group.set("ip_mode", net.ip_mode)
    if net.extra_cidrs:
        _extend_unique(nv.setdefault("ip_cidrs", []), net.extra_cidrs)
    if net.expose_ports:
        _extend_unique(nv.setdefault("expose_ports", []), net.expose_ports)
    if net.host_ports:
        _extend_unique(nv.setdefault("host_ports", []), net.host_ports)

    dv = config._desktop_group._values
    if compartment.dbus_talk:
        _extend_unique(dv.setdefault("dbus_talk", []), compartment.dbus_talk)
    if compartment.dbus_own:
        _extend_unique(dv.setdefault("dbus_own", []), compartment.dbus_own)
    if compartment.dbus_see:
        _extend_unique(dv.setdefault("dbus_see", []), compartment.dbus_see)

    return host_home_dir
