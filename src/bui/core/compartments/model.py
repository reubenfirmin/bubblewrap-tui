"""Compartment data model, exceptions, and validation."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bui.core.fileutils import utc_now_iso
from bui.core.model.bound_directory import BoundDirectory
from bui.core.net.utils import parse_expose_port_spec
from bui.core.paths import get_compartments_dir

# Base storage directory for compartments
BUI_COMPARTMENTS_DIR = get_compartments_dir()

# Qubes-inspired color palette for visual identification
COMPARTMENT_COLORS: tuple[str, ...] = (
    "blue",
    "green",
    "yellow",
    "orange",
    "red",
    "purple",
    "gray",
    "black",
)

# Valid compartment name: 1-64 chars, starts with alphanumeric, no slashes/spaces
_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

_VALID_NETWORK_MODES = {"off", "filter", "audit"}
_VALID_FILTER_MODES = {"off", "whitelist", "blacklist"}


class CompartmentError(Exception):
    """Base error for compartment operations."""


class CompartmentValidationError(CompartmentError):
    """Raised when compartment name, color, or metadata is invalid."""


class CompartmentExistsError(CompartmentError):
    """Raised when attempting to create a compartment that already exists."""


class CompartmentNotFoundError(CompartmentError):
    """Raised when a requested compartment does not exist."""


def validate_compartment_name(name: str) -> str:
    """Validate and return a safe compartment name."""
    if not isinstance(name, str) or not _NAME_RE.match(name):
        raise CompartmentValidationError(
            f"Invalid compartment name {name!r}: must be 1-64 characters, "
            "start with a letter or digit, and contain only letters, digits, '.', '_', or '-'."
        )
    if ".." in name:
        raise CompartmentValidationError(
            f"Invalid compartment name {name!r}: '..' is not allowed."
        )
    return name


def validate_compartment_color(color: str) -> str:
    """Validate compartment color tag."""
    if not isinstance(color, str) or color not in COMPARTMENT_COLORS:
        allowed = ", ".join(COMPARTMENT_COLORS)
        raise CompartmentValidationError(
            f"Invalid color {color!r}: must be one of {allowed}."
        )
    return color


def resolve_base_dir(base_dir: Path | None = None) -> Path:
    """Return the compartments root directory."""
    if base_dir is not None:
        return base_dir
    return BUI_COMPARTMENTS_DIR


def get_compartment_dir(name: str, base_dir: Path | None = None) -> Path:
    """Return the validated directory path for a compartment."""
    validate_compartment_name(name)
    return resolve_base_dir(base_dir) / name


def get_compartment_log_path(name: str, base_dir: Path | None = None) -> Path:
    """Return path to a compartment's detached ``launch.log``."""
    return get_compartment_dir(name, base_dir) / "launch.log"


@dataclass
class NetworkOverrides:
    """Per-compartment overrides applied on top of the base policy's network config."""

    share_net: bool | None = None
    network_mode: str | None = None  # "off", "filter", "audit"
    hostname_mode: str | None = None  # "off", "whitelist", "blacklist"
    extra_hosts: list[str] = field(default_factory=list)
    deny_hosts: list[str] = field(default_factory=list)
    replace_hosts: bool = False
    ip_mode: str | None = None  # "off", "whitelist", "blacklist"
    extra_cidrs: list[str] = field(default_factory=list)
    allow_loopback: bool | None = None  # True=allow lo, False=block lo, None=inherit policy
    expose_ports: list[int | str] = field(default_factory=list)
    host_ports: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "share_net": self.share_net,
            "network_mode": self.network_mode,
            "hostname_mode": self.hostname_mode,
            "extra_hosts": list(self.extra_hosts),
            "ip_mode": self.ip_mode,
            "extra_cidrs": list(self.extra_cidrs),
            "allow_loopback": self.allow_loopback,
            "expose_ports": list(self.expose_ports),
            "host_ports": list(self.host_ports),
        }
        if self.deny_hosts:
            result["deny_hosts"] = list(self.deny_hosts)
        if self.replace_hosts:
            result["replace_hosts"] = True
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> NetworkOverrides:
        if not data:
            return cls()
        if not isinstance(data, dict):
            raise CompartmentValidationError("network overrides must be a JSON object")

        network_mode = data.get("network_mode")
        if network_mode is not None and network_mode not in _VALID_NETWORK_MODES:
            raise CompartmentValidationError(f"Invalid network_mode override: {network_mode!r}")

        hostname_mode = data.get("hostname_mode")
        if hostname_mode is not None and hostname_mode not in _VALID_FILTER_MODES:
            raise CompartmentValidationError(f"Invalid hostname_mode override: {hostname_mode!r}")

        ip_mode = data.get("ip_mode")
        if ip_mode is not None and ip_mode not in _VALID_FILTER_MODES:
            raise CompartmentValidationError(f"Invalid ip_mode override: {ip_mode!r}")

        share_net = data.get("share_net")
        if share_net is not None and not isinstance(share_net, bool):
            raise CompartmentValidationError("network.share_net must be a boolean or null")

        allow_loopback = data.get("allow_loopback")
        if allow_loopback is not None and not isinstance(allow_loopback, bool):
            raise CompartmentValidationError("network.allow_loopback must be a boolean or null")

        expose_ports: list[int | str] = []
        for raw_port in data.get("expose_ports", []):
            try:
                expose_ports.append(parse_expose_port_spec(raw_port).to_config_value())
            except ValueError as e:
                raise CompartmentValidationError(f"Invalid expose_ports entry {raw_port!r}: {e}") from e

        replace_hosts = data.get("replace_hosts", False)
        if not isinstance(replace_hosts, bool):
            raise CompartmentValidationError("network.replace_hosts must be a boolean")

        return cls(
            share_net=share_net,
            network_mode=network_mode,
            hostname_mode=hostname_mode,
            extra_hosts=[str(h) for h in data.get("extra_hosts", [])],
            deny_hosts=[str(h) for h in data.get("deny_hosts", [])],
            replace_hosts=replace_hosts,
            ip_mode=ip_mode,
            extra_cidrs=[str(c) for c in data.get("extra_cidrs", [])],
            allow_loopback=allow_loopback,
            expose_ports=expose_ports,
            host_ports=[int(p) for p in data.get("host_ports", [])],
        )


@dataclass
class TrackedLaunchers:
    """Launchers registered to a compartment for automatic cleanup on destroy."""

    desktop_entries: list[str] = field(default_factory=list)
    shims: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, list[str]]:
        return {
            "desktop_entries": list(self.desktop_entries),
            "shims": list(self.shims),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> TrackedLaunchers:
        if not data:
            return cls()
        if not isinstance(data, dict):
            raise CompartmentValidationError("launchers must be a JSON object")
        return cls(
            desktop_entries=[str(x) for x in data.get("desktop_entries", [])],
            shims=[str(x) for x in data.get("shims", [])],
        )


@dataclass
class Compartment:
    """A named, isolated execution compartment ("Qube")."""

    name: str
    policy: str = "untrusted"
    color: str = "blue"
    disposable: bool = False
    bound_dirs: list[BoundDirectory] = field(default_factory=list)
    env_vars: dict[str, str] = field(default_factory=dict)
    network: NetworkOverrides = field(default_factory=NetworkOverrides)
    dbus_talk: list[str] = field(default_factory=list)
    dbus_own: list[str] = field(default_factory=list)
    dbus_see: list[str] = field(default_factory=list)
    launchers: TrackedLaunchers = field(default_factory=TrackedLaunchers)
    description: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        validate_compartment_name(self.name)
        validate_compartment_color(self.color)
        if not isinstance(self.policy, str) or not self.policy.strip():
            raise CompartmentValidationError("Compartment policy must be a non-empty string")
        if not isinstance(self.disposable, bool):
            raise CompartmentValidationError("Compartment disposable flag must be a boolean")

    def get_dir(self, base_dir: Path | None = None) -> Path:
        """Return this compartment's root state directory."""
        return resolve_base_dir(base_dir) / self.name

    def get_home_dir(self, base_dir: Path | None = None) -> Path:
        """Return this compartment's persistent home directory path."""
        return self.get_dir(base_dir) / "home"

    def get_metadata_path(self, base_dir: Path | None = None) -> Path:
        """Return path to ``compartment.json``."""
        return self.get_dir(base_dir) / "compartment.json"

    def get_log_path(self, base_dir: Path | None = None) -> Path:
        """Return path to this compartment's detached ``launch.log``."""
        return self.get_dir(base_dir) / "launch.log"

    def to_dict(self) -> dict[str, Any]:
        """Serialize compartment metadata to a JSON-compatible dict."""
        return {
            "schema_version": 1,
            "name": self.name,
            "policy": self.policy,
            "color": self.color,
            "disposable": self.disposable,
            "description": self.description,
            "created_at": self.created_at,
            "bound_dirs": [
                {
                    "path": str(bd.path),
                    "readonly": bd.readonly,
                    "device": bd.device,
                }
                for bd in self.bound_dirs
            ],
            "env_vars": dict(self.env_vars),
            "network": self.network.to_dict(),
            "dbus_talk": list(self.dbus_talk),
            "dbus_own": list(self.dbus_own),
            "dbus_see": list(self.dbus_see),
            "launchers": self.launchers.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Compartment:
        """Deserialize and validate compartment metadata from a dict."""
        if not isinstance(data, dict):
            raise CompartmentValidationError("Compartment metadata must be a JSON object")

        if "name" not in data:
            raise CompartmentValidationError("Compartment metadata missing required field 'name'")

        raw_dirs = data.get("bound_dirs", [])
        if not isinstance(raw_dirs, list):
            raise CompartmentValidationError("bound_dirs must be a list")

        bound_dirs: list[BoundDirectory] = []
        for entry in raw_dirs:
            if not isinstance(entry, dict) or "path" not in entry:
                raise CompartmentValidationError(f"Invalid bound_dirs entry: {entry!r}")
            bound_dirs.append(
                BoundDirectory(
                    path=Path(entry["path"]),
                    readonly=bool(entry.get("readonly", True)),
                    device=bool(entry.get("device", False)),
                )
            )

        raw_env = data.get("env_vars", {})
        if not isinstance(raw_env, dict):
            raise CompartmentValidationError("env_vars must be a JSON object")
        env_vars = {str(k): str(v) for k, v in raw_env.items()}

        return cls(
            name=data["name"],
            policy=data.get("policy", "untrusted"),
            color=data.get("color", "blue"),
            disposable=data.get("disposable", False),
            bound_dirs=bound_dirs,
            env_vars=env_vars,
            network=NetworkOverrides.from_dict(data.get("network")),
            dbus_talk=[str(x) for x in data.get("dbus_talk", [])],
            dbus_own=[str(x) for x in data.get("dbus_own", [])],
            dbus_see=[str(x) for x in data.get("dbus_see", [])],
            launchers=TrackedLaunchers.from_dict(data.get("launchers")),
            description=str(data.get("description", "")),
            created_at=str(data.get("created_at") or utc_now_iso()),
        )
