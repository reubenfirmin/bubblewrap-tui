"""Project a Compartment's home mount and overrides onto a SandboxConfig."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from bui.core.compartments.model import Compartment, CompartmentError
from bui.core.fileutils import ensure_private_dir
from bui.core.model.bound_directory import BoundDirectory
from bui.core.model.overlay_config import OverlayConfig
from bui.core.model.sandbox_config import SandboxConfig


def _derive_uts_hostname(compartment_name: str) -> str:
    """Derive a valid RFC 1123 UTS hostname from a compartment name (#223)."""
    sanitized = re.sub(r"[^a-zA-Z0-9-]", "-", compartment_name)
    sanitized = re.sub(r"-+", "-", sanitized).strip("-")
    sanitized = sanitized[:63].rstrip("-")
    return sanitized or "sandbox"


def _resolve_sandbox_home(config: SandboxConfig) -> str:
    """Determine the target home mount point inside the sandbox."""
    uid = config.user.uid
    username = config.user.username
    synthetic_passwd = config.user.synthetic_passwd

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
    create_dirs: bool = True,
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
        # Convert ALL remaining persistent overlays to strictly ephemeral in-memory
        # mounts so disposable runs never write to <comp>/overlays/ or custom write_dirs (#374).
        ephemeral_remaining: list[OverlayConfig] = []
        for ov in remaining_overlays:
            if ov.mode == "persistent":
                if ov.source:
                    ephemeral_remaining.append(
                        OverlayConfig(
                            source=ov.source,
                            dest=ov.dest,
                            mode="overlay",
                            write_dir="",
                            work_dir="",
                        )
                    )
                else:
                    ephemeral_remaining.append(
                        OverlayConfig(
                            source="",
                            dest=ov.dest,
                            mode="tmpfs",
                            write_dir="",
                            work_dir="",
                        )
                    )
            else:
                ephemeral_remaining.append(ov)
        remaining_overlays = ephemeral_remaining
        # Disposable compartments must not auto-mount the host working directory RW (#186);
        # users can still opt in explicitly via `--bind-cwd`.
        config.process.bind_cwd = False
        # Disposable compartments default to explicit secret delivery so stored compartment
        # keys are never auto-injected unless requested via `--secret KEY` (#325).
        config.environment.secrets_delivery = "explicit"
    else:
        host_home_dir = compartment.get_home_dir(base_dir)
        if create_dirs:
            try:
                ensure_private_dir(compartment.get_dir(base_dir))
                ensure_private_dir(host_home_dir)
            except PermissionError as e:
                raise CompartmentError(
                    f"Refusing unsafe/symlinked compartment home directory {host_home_dir}: {e}"
                ) from e
        home_overlay = OverlayConfig(
            source="",
            dest=home_dest,
            mode="persistent",
            write_dir=str(host_home_dir),
            internal_compartment_storage=True,
        )

    config.overlays = [home_overlay, *remaining_overlays]
    config.environment.custom_env_vars["HOME"] = home_dest
    config.environment.custom_env_vars["BUI_COMPARTMENT"] = compartment.name
    config.environment.custom_env_vars["BUI_COLOR"] = compartment.color

    # Give the compartment its own hostname unless the base profile customized it
    if config.hostname.unshare_uts:
        current_host = config.hostname.custom_hostname or ""
        if current_host in ("", "sandbox"):
            config.hostname.custom_hostname = _derive_uts_hostname(compartment.name)

    for bd in compartment.bound_dirs:
        config.bound_dirs.append(
            BoundDirectory(
                path=bd.path,
                readonly=bd.readonly,
                device=bd.device,
                dest=bd.dest,
                empty_tmpfs=bd.empty_tmpfs,
                layer_after_overlays=bd.layer_after_overlays,
            )
        )

    for key, value in compartment.env_vars.items():
        config.environment.custom_env_vars[key] = value

    net = compartment.network
    if net.share_net is not None:
        config.network.share_net = net.share_net
    if net.network_mode is not None:
        config.network.network_mode = net.network_mode

    # Fail closed on blacklist <-> whitelist inversions without explicit replacement
    # so inherited denials can never silently become allow grants (#216).
    base_host_mode = config.network.hostname_mode
    base_hosts = list(config.network.hostname_hosts)
    if net.hostname_mode is not None:
        if (
            net.hostname_mode != base_host_mode
            and net.hostname_mode in ("whitelist", "blacklist")
            and base_hosts
            and not net.replace_hosts
        ):
            from bui.core.compartments.model import CompartmentValidationError

            raise CompartmentValidationError(
                f"Compartment '{compartment.name}' switches hostname_mode from "
                f"'{base_host_mode}' to '{net.hostname_mode}' while base policy defines "
                f"{len(base_hosts)} host(s); set replace_hosts=True with an explicit "
                "replacement list to prevent activating or inverting inherited rules."
            )
        config.network.hostname_mode = net.hostname_mode
    if net.extra_hosts and net.hostname_mode is None:
        eff_host_mode = config.network.hostname_mode
        if (
            net.extra_hosts_mode is not None
            and eff_host_mode in ("whitelist", "blacklist")
            and net.extra_hosts_mode != eff_host_mode
        ):
            from bui.core.compartments.model import CompartmentValidationError

            action = (
                "set hostname_mode explicitly to confirm replacement intent"
                if net.replace_hosts
                else "set replace_hosts=True or update the compartment list/mode"
            )
            raise CompartmentValidationError(
                f"Compartment '{compartment.name}' has saved extra_hosts recorded under "
                f"'{net.extra_hosts_mode}' mode, but base policy '{compartment.policy}' uses "
                f"'{eff_host_mode}'; {action} to avoid converting denials into grants."
            )
        if net.extra_hosts_mode is None and eff_host_mode == "whitelist":
            from bui.core.compartments.model import CompartmentValidationError

            raise CompartmentValidationError(
                f"Compartment '{compartment.name}' has untagged saved extra_hosts applied to "
                f"whitelist base policy '{compartment.policy}'; review the list and set "
                "hostname_mode explicitly to confirm intent."
            )
    if net.replace_hosts:
        config.network.hostname_hosts = list(net.extra_hosts)
    elif net.extra_hosts:
        _extend_unique(config.network.hostname_hosts, net.extra_hosts)
    if net.deny_hosts:
        _extend_unique(config.network.hostname_deny_hosts, net.deny_hosts)

    base_ip_mode = config.network.ip_mode
    base_cidrs = list(config.network.ip_cidrs)
    if net.ip_mode is not None:
        if (
            net.ip_mode != base_ip_mode
            and net.ip_mode in ("whitelist", "blacklist")
            and base_cidrs
            and not net.replace_cidrs
        ):
            from bui.core.compartments.model import CompartmentValidationError

            raise CompartmentValidationError(
                f"Compartment '{compartment.name}' switches ip_mode from "
                f"'{base_ip_mode}' to '{net.ip_mode}' while base policy defines "
                f"{len(base_cidrs)} CIDR(s); set replace_cidrs=True with an explicit "
                "replacement list to prevent activating or inverting inherited rules."
            )
        config.network.ip_mode = net.ip_mode
    if net.extra_cidrs and net.ip_mode is None:
        eff_ip_mode = config.network.ip_mode
        if (
            net.extra_cidrs_mode is not None
            and eff_ip_mode in ("whitelist", "blacklist")
            and net.extra_cidrs_mode != eff_ip_mode
        ):
            from bui.core.compartments.model import CompartmentValidationError

            action = (
                "set ip_mode explicitly to confirm replacement intent"
                if net.replace_cidrs
                else "set replace_cidrs=True or update the compartment list/mode"
            )
            raise CompartmentValidationError(
                f"Compartment '{compartment.name}' has saved extra_cidrs recorded under "
                f"'{net.extra_cidrs_mode}' mode, but base policy '{compartment.policy}' uses "
                f"'{eff_ip_mode}'; {action} to avoid converting denials into grants."
            )
        if net.extra_cidrs_mode is None and eff_ip_mode == "whitelist":
            from bui.core.compartments.model import CompartmentValidationError

            raise CompartmentValidationError(
                f"Compartment '{compartment.name}' has untagged saved extra_cidrs applied to "
                f"whitelist base policy '{compartment.policy}'; review the list and set "
                "ip_mode explicitly to confirm intent."
            )
    if net.replace_cidrs:
        config.network.ip_cidrs = list(net.extra_cidrs)
    elif net.extra_cidrs:
        _extend_unique(config.network.ip_cidrs, net.extra_cidrs)
    if net.allow_loopback is not None:
        config.network.allow_loopback = net.allow_loopback
    if net.allow_loopback is True:
        if config.network.ip_mode == "blacklist":
            from bui.core.net.iptables import is_pure_loopback_cidr

            config.network.ip_cidrs = [
                c for c in config.network.ip_cidrs if not is_pure_loopback_cidr(c)
            ]
    elif net.allow_loopback is False:
        if config.network.ip_mode == "blacklist":
            _extend_unique(config.network.ip_cidrs, ["127.0.0.0/8", "::1/128"])
        elif (
            config.network.ip_mode == "off"
            and config.network.share_net
            and config.network.network_mode == "off"
        ):
            # Only promote plain unfiltered networking to filter mode; never overwrite
            # audit mode (#219) or override whitelist semantics (#216).
            config.network.network_mode = "filter"
            config.network.ip_mode = "blacklist"
            _extend_unique(config.network.ip_cidrs, ["127.0.0.0/8", "::1/128"])
    if net.expose_ports:
        _extend_unique(config.network.expose_ports, net.expose_ports)
    if net.host_ports:
        _extend_unique(config.network.host_ports, net.host_ports)

    if compartment.dbus_talk:
        _extend_unique(config.desktop.dbus_talk, compartment.dbus_talk)
    if compartment.dbus_own:
        _extend_unique(config.desktop.dbus_own, compartment.dbus_own)
    if compartment.dbus_see:
        _extend_unique(config.desktop.dbus_see, compartment.dbus_see)

    return host_home_dir
