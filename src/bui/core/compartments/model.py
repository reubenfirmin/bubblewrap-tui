"""Compartment data model, exceptions, and validation."""

from __future__ import annotations

import hashlib
import re
import uuid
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
_MEDIA_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

_VALID_NETWORK_MODES = {"off", "filter", "audit"}
_VALID_FILTER_MODES = {"off", "whitelist", "blacklist"}
VALID_SECRETS_BACKENDS = frozenset({"plaintext", "keyring"})

_SECRET_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RESERVED_SECRET_KEYS = frozenset({
    "PATH",
    "HOME",
    "SHELL",
    "IFS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_ORIGIN_PATH",
    "LD_DYNAMIC_WEAK",
    "ENV",
    "BASH_ENV",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "NODE_OPTIONS",
    "PERL5OPT",
    "RUBYOPT",
    "BUI_COMPARTMENT",
    "BUI_COLOR",
})


def validate_secret_key(key: str) -> str:
    """Validate an environment variable name for a compartment secret (#236, #384)."""
    if not isinstance(key, str):
        raise CompartmentValidationError("Secret key must be a string")
    cleaned = key.strip()
    if not cleaned or cleaned != key or not _SECRET_KEY_RE.match(cleaned):
        raise CompartmentValidationError(
            f"Invalid secret key {key!r}: must be a valid POSIX env var name "
            "(letters, digits, underscore; cannot start with a digit)."
        )
    if cleaned in _RESERVED_SECRET_KEYS:
        raise CompartmentValidationError(
            f"Secret key {cleaned!r} is reserved and cannot be overridden via secrets."
        )
    return cleaned


from bui.core.model.errors import BuiError


class CompartmentError(BuiError):
    """Base error for compartment operations."""


class CompartmentValidationError(CompartmentError):
    """Raised when compartment name, color, or metadata is invalid."""


class CompartmentExistsError(CompartmentError):
    """Raised when attempting to create a compartment that already exists."""


class CompartmentNotFoundError(CompartmentError):
    """Raised when a requested compartment does not exist."""


def slugify_compartment_name(name: str) -> str:
    """Normalize arbitrary user input into a valid compartment name slug."""
    if not isinstance(name, str):
        return ""
    stripped = name.strip()
    if stripped and _NAME_RE.match(stripped) and ".." not in stripped:
        return stripped
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", stripped)
    slug = re.sub(r"\.{2,}", ".", slug)
    slug = re.sub(r"-{2,}", "-", slug)
    slug = re.sub(r"^[^a-zA-Z0-9]+", "", slug)
    slug = slug.rstrip(".-")[:64].rstrip(".-")
    return slug


def validate_compartment_name(name: str) -> str:
    """Validate and return a safe compartment name."""
    if not isinstance(name, str) or not _NAME_RE.match(name):
        hint = ""
        if isinstance(name, str):
            suggestion = slugify_compartment_name(name)
            if suggestion and suggestion != name and _NAME_RE.match(suggestion) and ".." not in suggestion:
                hint = f" Try {suggestion!r}."
        raise CompartmentValidationError(
            f"Invalid compartment name {name!r}: must be 1-64 characters, "
            "start with a letter or digit, and contain only letters, digits, '.', '_', or '-'."
            f"{hint}"
        )
    if ".." in name:
        suggestion = slugify_compartment_name(name)
        hint = (
            f" Try {suggestion!r}."
            if suggestion and suggestion != name and _NAME_RE.match(suggestion) and ".." not in suggestion
            else ""
        )
        raise CompartmentValidationError(
            f"Invalid compartment name {name!r}: '..' is not allowed.{hint}"
        )
    return name


def new_media_id() -> str:
    """Generate a fresh unique stable PipeWire media identity for a compartment (#209)."""
    return uuid.uuid4().hex


def validate_media_id(media_id: str) -> str:
    """Validate a compartment PipeWire media identity (no colons, slashes, or traversal)."""
    if not isinstance(media_id, str) or not _MEDIA_ID_RE.match(media_id) or ".." in media_id:
        raise CompartmentValidationError(
            f"Invalid media_id {media_id!r}: must be 1-64 characters of letters, digits, '.', '_', or '-'."
        )
    return media_id


def legacy_media_id(name: str, created_at: str) -> str:
    """Deterministic fallback media identity for read-only legacy compartment.json files."""
    digest = hashlib.sha256(f"{name}:{created_at}".encode("utf-8")).hexdigest()[:32]
    return f"legacy-{digest}"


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


def _require_str_list(raw: Any, field_name: str) -> list[str]:
    """Validate that ``raw`` is a list of strings without coercion."""
    if not isinstance(raw, list):
        raise CompartmentValidationError(f"{field_name} must be a list")
    for item in raw:
        if not isinstance(item, str):
            raise CompartmentValidationError(
                f"{field_name} entries must be strings, got {type(item).__name__} ({item!r})"
            )
    return list(raw)


@dataclass
class NetworkOverrides:
    """Per-compartment overrides applied on top of the base policy's network config."""

    share_net: bool | None = None
    network_mode: str | None = None  # "off", "filter", "audit"
    hostname_mode: str | None = None  # "off", "whitelist", "blacklist"
    extra_hosts: list[str] = field(default_factory=list)
    extra_hosts_mode: str | None = None  # Intended mode when extra_hosts was saved (#216)
    deny_hosts: list[str] = field(default_factory=list)
    replace_hosts: bool = False
    ip_mode: str | None = None  # "off", "whitelist", "blacklist"
    extra_cidrs: list[str] = field(default_factory=list)
    extra_cidrs_mode: str | None = None  # Intended mode when extra_cidrs was saved (#216)
    replace_cidrs: bool = False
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
        if self.extra_hosts_mode is not None:
            result["extra_hosts_mode"] = self.extra_hosts_mode
        if self.extra_cidrs_mode is not None:
            result["extra_cidrs_mode"] = self.extra_cidrs_mode
        if self.deny_hosts:
            result["deny_hosts"] = list(self.deny_hosts)
        if self.replace_hosts:
            result["replace_hosts"] = True
        if self.replace_cidrs:
            result["replace_cidrs"] = True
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

        raw_expose = data.get("expose_ports", [])
        if not isinstance(raw_expose, list):
            raise CompartmentValidationError("network.expose_ports must be a list")
        expose_ports: list[int | str] = []
        for raw_port in raw_expose:
            try:
                expose_ports.append(parse_expose_port_spec(raw_port).to_config_value())
            except ValueError as e:
                raise CompartmentValidationError(f"Invalid expose_ports entry {raw_port!r}: {e}") from e

        raw_host_ports = data.get("host_ports", [])
        if not isinstance(raw_host_ports, list):
            raise CompartmentValidationError("network.host_ports must be a list")
        host_ports: list[int] = []
        for raw_hp in raw_host_ports:
            if isinstance(raw_hp, bool) or not isinstance(raw_hp, int) or not (1 <= raw_hp <= 65535):
                raise CompartmentValidationError(
                    f"network.host_ports entries must be integers in 1..65535, got {raw_hp!r}"
                )
            host_ports.append(raw_hp)

        extra_hosts = _require_str_list(data.get("extra_hosts", []), "network.extra_hosts")
        deny_hosts = _require_str_list(data.get("deny_hosts", []), "network.deny_hosts")
        extra_cidrs = _require_str_list(data.get("extra_cidrs", []), "network.extra_cidrs")

        from bui.core.net.control_server import _validate_host as _validate_dns_host_pattern
        import ipaddress as _ipaddress

        for h in extra_hosts:
            if h != h.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in h):
                raise CompartmentValidationError(
                    f"Invalid network.extra_hosts entry {h!r}: must not contain surrounding whitespace or control characters"
                )
            try:
                _validate_dns_host_pattern(h)
            except ValueError as e:
                raise CompartmentValidationError(f"Invalid network.extra_hosts entry {h!r}: {e}") from e
        for h in deny_hosts:
            if h != h.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in h):
                raise CompartmentValidationError(
                    f"Invalid network.deny_hosts entry {h!r}: must not contain surrounding whitespace or control characters"
                )
            try:
                _validate_dns_host_pattern(h)
            except ValueError as e:
                raise CompartmentValidationError(f"Invalid network.deny_hosts entry {h!r}: {e}") from e
        for c in extra_cidrs:
            if c != c.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in c):
                raise CompartmentValidationError(
                    f"Invalid network.extra_cidrs entry {c!r}: must not contain surrounding whitespace or control characters"
                )
            try:
                _ipaddress.ip_network(c, strict=False)
            except ValueError as e:
                raise CompartmentValidationError(f"Invalid network.extra_cidrs entry {c!r}: {e}") from e

        replace_hosts = data.get("replace_hosts", False)
        if not isinstance(replace_hosts, bool):
            raise CompartmentValidationError("network.replace_hosts must be a boolean")

        replace_cidrs = data.get("replace_cidrs", False)
        if not isinstance(replace_cidrs, bool):
            raise CompartmentValidationError("network.replace_cidrs must be a boolean")

        extra_hosts_mode = data.get("extra_hosts_mode")
        if extra_hosts_mode is not None and extra_hosts_mode not in _VALID_FILTER_MODES:
            raise CompartmentValidationError(
                f"Invalid extra_hosts_mode override: {extra_hosts_mode!r}"
            )

        extra_cidrs_mode = data.get("extra_cidrs_mode")
        if extra_cidrs_mode is not None and extra_cidrs_mode not in _VALID_FILTER_MODES:
            raise CompartmentValidationError(
                f"Invalid extra_cidrs_mode override: {extra_cidrs_mode!r}"
            )

        return cls(
            share_net=share_net,
            network_mode=network_mode,
            hostname_mode=hostname_mode,
            extra_hosts=extra_hosts,
            extra_hosts_mode=extra_hosts_mode,
            deny_hosts=deny_hosts,
            replace_hosts=replace_hosts,
            ip_mode=ip_mode,
            extra_cidrs=extra_cidrs,
            extra_cidrs_mode=extra_cidrs_mode,
            replace_cidrs=replace_cidrs,
            allow_loopback=allow_loopback,
            expose_ports=expose_ports,
            host_ports=host_ports,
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
            desktop_entries=_require_str_list(
                data.get("desktop_entries", []), "launchers.desktop_entries"
            ),
            shims=_require_str_list(data.get("shims", []), "launchers.shims"),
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
    media_id: str = field(default_factory=new_media_id)
    compact_header: bool = False
    secrets_backend: str = "plaintext"
    secret_keys: list[str] = field(default_factory=list)
    pending_keyring_purge: bool = False
    pending_keyring_purge_keys: list[str] = field(default_factory=list)
    pending_keyring_unresolved_keys: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        validate_compartment_name(self.name)
        validate_compartment_color(self.color)
        validate_media_id(self.media_id)
        if not isinstance(self.policy, str) or not self.policy.strip():
            raise CompartmentValidationError("Compartment policy must be a non-empty string")
        if not isinstance(self.disposable, bool):
            raise CompartmentValidationError("Compartment disposable flag must be a boolean")
        if not isinstance(self.compact_header, bool):
            raise CompartmentValidationError("Compartment compact_header flag must be a boolean")
        if self.secrets_backend not in VALID_SECRETS_BACKENDS:
            raise CompartmentValidationError(
                f"Invalid secrets_backend {self.secrets_backend!r}: must be 'plaintext' or 'keyring'"
            )
        if not isinstance(self.secret_keys, list) or not all(isinstance(k, str) for k in self.secret_keys):
            raise CompartmentValidationError("Compartment secret_keys must be a list of strings")
        self.secret_keys = [validate_secret_key(k) for k in self.secret_keys]
        if not isinstance(self.pending_keyring_purge, bool):
            raise CompartmentValidationError("Compartment pending_keyring_purge must be a boolean")
        if not isinstance(self.pending_keyring_purge_keys, list) or not all(
            isinstance(k, str) for k in self.pending_keyring_purge_keys
        ):
            raise CompartmentValidationError("Compartment pending_keyring_purge_keys must be a list of strings")
        self.pending_keyring_purge_keys = [
            validate_secret_key(k) for k in self.pending_keyring_purge_keys
        ]
        if not isinstance(self.pending_keyring_unresolved_keys, list) or not all(
            isinstance(k, str) for k in self.pending_keyring_unresolved_keys
        ):
            raise CompartmentValidationError(
                "Compartment pending_keyring_unresolved_keys must be a list of strings"
            )
        self.pending_keyring_unresolved_keys = [
            validate_secret_key(k) for k in self.pending_keyring_unresolved_keys
        ]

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
            "compact_header": self.compact_header,
            "description": self.description,
            "created_at": self.created_at,
            "media_id": self.media_id,
            **({"secrets_backend": self.secrets_backend} if self.secrets_backend != "plaintext" else {}),
            **({"secret_keys": sorted(set(self.secret_keys))} if self.secret_keys else {}),
            **({"pending_keyring_purge": True} if self.pending_keyring_purge else {}),
            **(
                {"pending_keyring_purge_keys": sorted(set(self.pending_keyring_purge_keys))}
                if self.pending_keyring_purge_keys
                else {}
            ),
            **(
                {"pending_keyring_unresolved_keys": sorted(set(self.pending_keyring_unresolved_keys))}
                if self.pending_keyring_unresolved_keys
                else {}
            ),
            "bound_dirs": [
                {
                    "path": str(bd.path),
                    "readonly": bd.readonly,
                    "device": bd.device,
                    **({"dest": str(bd.dest)} if bd.dest is not None else {}),
                    **({"empty_tmpfs": True} if bd.empty_tmpfs else {}),
                    **({"layer_after_overlays": True} if bd.layer_after_overlays else {}),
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
            try:
                bound_dirs.append(BoundDirectory.from_dict(entry))
            except ValueError as e:
                raise CompartmentValidationError(str(e)) from e

        raw_env = data.get("env_vars", {})
        if not isinstance(raw_env, dict):
            raise CompartmentValidationError("env_vars must be a JSON object")
        env_vars: dict[str, str] = {}
        for k, v in raw_env.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise CompartmentValidationError(
                    f"env_vars entries must map strings to strings, got {k!r}: {v!r}"
                )
            env_vars[k] = v

        raw_description = data.get("description", "")
        if raw_description is None:
            description = ""
        elif isinstance(raw_description, str):
            description = raw_description
        else:
            raise CompartmentValidationError(
                f"description must be a string, got {type(raw_description).__name__}"
            )

        created_at = str(data.get("created_at") or utc_now_iso())
        raw_media_id = data.get("media_id")
        if raw_media_id is None or raw_media_id == "":
            media_id = legacy_media_id(str(data["name"]), created_at)
        else:
            media_id = validate_media_id(raw_media_id)

        compact_header = data.get("compact_header", False)
        if not isinstance(compact_header, bool):
            raise CompartmentValidationError("Compartment compact_header flag must be a boolean")

        secrets_backend = data.get("secrets_backend", "plaintext")
        if not isinstance(secrets_backend, str) or secrets_backend not in VALID_SECRETS_BACKENDS:
            raise CompartmentValidationError(
                f"Invalid secrets_backend {secrets_backend!r}: must be 'plaintext' or 'keyring'"
            )
        secret_keys = _require_str_list(data.get("secret_keys", []), "secret_keys")
        pending_keyring_purge = data.get("pending_keyring_purge", False)
        if not isinstance(pending_keyring_purge, bool):
            raise CompartmentValidationError("Compartment pending_keyring_purge must be a boolean")
        pending_keyring_purge_keys = _require_str_list(
            data.get("pending_keyring_purge_keys", []), "pending_keyring_purge_keys"
        )
        pending_keyring_unresolved_keys = _require_str_list(
            data.get("pending_keyring_unresolved_keys", []), "pending_keyring_unresolved_keys"
        )

        return cls(
            name=data["name"],
            policy=data.get("policy", "untrusted"),
            color=data.get("color", "blue"),
            disposable=data.get("disposable", False),
            bound_dirs=bound_dirs,
            env_vars=env_vars,
            network=NetworkOverrides.from_dict(data.get("network")),
            dbus_talk=_require_str_list(data.get("dbus_talk", []), "dbus_talk"),
            dbus_own=_require_str_list(data.get("dbus_own", []), "dbus_own"),
            dbus_see=_require_str_list(data.get("dbus_see", []), "dbus_see"),
            launchers=TrackedLaunchers.from_dict(data.get("launchers")),
            description=description,
            created_at=created_at,
            media_id=media_id,
            compact_header=compact_header,
            secrets_backend=secrets_backend,
            secret_keys=secret_keys,
            pending_keyring_purge=pending_keyring_purge,
            pending_keyring_purge_keys=pending_keyring_purge_keys,
            pending_keyring_unresolved_keys=pending_keyring_unresolved_keys,
        )
