"""Typed dataclass sections for ``SandboxConfig``.

Each section holds explicit, statically typed fields (with ``default_factory``
for all mutable defaults) and references its immutable ``UIField`` metadata
descriptors for TUI binding and bwrap serialization.
"""

from __future__ import annotations

from dataclasses import MISSING, dataclass, field, fields as dc_fields
from typing import Any, ClassVar

from bui.core.model.network_filter import DEFAULT_MAX_PCAP_BYTES
from bui.core.model.fields import (
    # Desktop
    allow_audio,
    allow_camera,
    allow_dbus,
    allow_display,
    allow_file_chooser,
    allow_gpu,
    allow_mic,
    allow_pipewire_raw,
    allow_speaker,
    allow_x11,
    bind_fonts,
    bind_user_config,
    dbus_raw,
    prefer_wayland,
    require_wayland_security_context,
    # Environment
    clear_env,
    custom_hostname,
    # Isolation
    disable_userns,
    enable_seccomp,
    seccomp_strict,
    unshare_cgroup,
    unshare_ipc,
    unshare_pid,
    unshare_uts,
    # Network
    bind_resolv_conf,
    bind_ssl_certs,
    expose_ports,
    host_ports,
    hostname_hosts,
    hostname_mode,
    ip_cidrs,
    ip_mode,
    network_mode,
    share_net,
    # Process
    as_pid_1,
    bind_cwd,
    bind_host_path,
    bind_opt_apps,
    chdir,
    cpu_quota,
    die_with_parent,
    memory_max,
    new_session,
    protect_git,
    tasks_max,
    # System paths
    bind_bin,
    bind_etc,
    bind_lib,
    bind_lib64,
    bind_sbin,
    bind_usr,
    # User
    gid_field,
    synthetic_passwd,
    uid_field,
    unshare_user,
    username_field,
    # VFS
    dev_mode,
    mount_proc,
    mount_shm,
    mount_tmp,
    tmpfs_size,
)
from bui.core.model.ui_field import UIField


@dataclass
class SectionBase:
    """Common metadata and serialization helpers shared by all config sections."""

    section_name: ClassVar[str]
    section_title: ClassVar[str]
    wire_key: ClassVar[str]
    ui_fields: ClassVar[tuple[UIField, ...]] = ()

    @property
    def name(self) -> str:
        return self.section_name

    @property
    def title(self) -> str:
        return self.section_title

    @property
    def items(self) -> tuple[UIField, ...]:
        return self.ui_fields

    def to_dict(self) -> dict[str, Any]:
        """Return a dict mapping each dataclass field name to its current value."""
        return {f.name: getattr(self, f.name) for f in dc_fields(self)}

    def apply_dict(self, values: dict[str, Any]) -> None:
        """Apply serialized field values into this section with strict type checks.

        Mutates existing ``list`` fields in place so widgets holding references
        to filter/port lists stay synchronized; converts list values to ``set``
        for set-typed fields. Unknown keys are ignored for forward/backward
        compatibility with user profile files.

        Raises:
            ProfileValidationError: If any known field has an incompatible runtime
                type (for example, string ``"false"`` for a boolean field).
        """
        valid_fields = {f.name: f for f in dc_fields(self)}
        for key, value in values.items():
            f = valid_fields.get(key)
            if f is None:
                continue
            current = getattr(self, key)
            if f.default_factory is not MISSING:
                template = f.default_factory()
            elif f.default is not MISSING:
                template = f.default
            else:
                template = current
            validated = self._coerce_and_validate_field(key, template, value)
            if isinstance(current, list) and isinstance(validated, list):
                current.clear()
                current.extend(validated)
            else:
                setattr(self, key, validated)

    def validate_field_types(self, profile_name: str | None = None) -> None:
        """Verify all current field values match their declared section defaults."""
        prefix = f"Profile '{profile_name}': " if profile_name else ""
        for f in dc_fields(self):
            current = getattr(self, f.name)
            if f.default_factory is not MISSING:
                template = f.default_factory()
            elif f.default is not MISSING:
                template = f.default
            else:
                continue
            self._coerce_and_validate_field(f.name, template, current, prefix=prefix)

    def _coerce_and_validate_field(
        self,
        key: str,
        template: Any,
        value: Any,
        *,
        prefix: str = "",
    ) -> Any:
        from bui.core.model.errors import ProfileValidationError

        if self.section_name == "network" and key == "allow_loopback":
            if value is not None and not isinstance(value, bool):
                raise ProfileValidationError(
                    f"{prefix}Field '{self.section_name}.{key}' must be a boolean or null, "
                    f"got {type(value).__name__} ({value!r})"
                )
            return value

        if isinstance(template, bool):
            if not isinstance(value, bool):
                raise ProfileValidationError(
                    f"{prefix}Field '{self.section_name}.{key}' must be a boolean, "
                    f"got {type(value).__name__} ({value!r})"
                )
            return value

        if isinstance(template, int):
            if value is None and self.section_name == "user" and key in ("uid", "gid"):
                return None
            if isinstance(value, bool) or not isinstance(value, int):
                raise ProfileValidationError(
                    f"{prefix}Field '{self.section_name}.{key}' must be an integer, "
                    f"got {type(value).__name__} ({value!r})"
                )
            return value

        if isinstance(template, str):
            if not isinstance(value, str):
                raise ProfileValidationError(
                    f"{prefix}Field '{self.section_name}.{key}' must be a string, "
                    f"got {type(value).__name__} ({value!r})"
                )
            return value

        if isinstance(template, list):
            if not isinstance(value, list):
                raise ProfileValidationError(
                    f"{prefix}Field '{self.section_name}.{key}' must be a list, "
                    f"got {type(value).__name__}"
                )
            if key == "host_ports":
                for item in value:
                    if isinstance(item, bool) or not isinstance(item, int):
                        raise ProfileValidationError(
                            f"{prefix}Field '{self.section_name}.{key}' entries must be integers, "
                            f"got {type(item).__name__} ({item!r})"
                        )
            elif key == "expose_ports":
                for item in value:
                    if isinstance(item, bool) or not isinstance(item, (int, str)):
                        raise ProfileValidationError(
                            f"{prefix}Field '{self.section_name}.{key}' entries must be int or str, "
                            f"got {type(item).__name__} ({item!r})"
                        )
            else:
                for item in value:
                    if not isinstance(item, str):
                        raise ProfileValidationError(
                            f"{prefix}Field '{self.section_name}.{key}' entries must be strings, "
                            f"got {type(item).__name__} ({item!r})"
                        )
            return list(value)

        if isinstance(template, set):
            if not isinstance(value, (list, set)):
                raise ProfileValidationError(
                    f"{prefix}Field '{self.section_name}.{key}' must be a list/set of strings, "
                    f"got {type(value).__name__}"
                )
            for item in value:
                if not isinstance(item, str):
                    raise ProfileValidationError(
                        f"{prefix}Field '{self.section_name}.{key}' entries must be strings, "
                        f"got {type(item).__name__} ({item!r})"
                    )
            return set(value)

        if isinstance(template, dict):
            if not isinstance(value, dict):
                raise ProfileValidationError(
                    f"{prefix}Field '{self.section_name}.{key}' must be an object/dict, "
                    f"got {type(value).__name__}"
                )
            for k, v in value.items():
                if not isinstance(k, str) or not isinstance(v, str):
                    raise ProfileValidationError(
                        f"{prefix}Field '{self.section_name}.{key}' must map strings to strings"
                    )
            return dict(value)

        return value

    def reset_to_defaults(self) -> None:
        """Reset all fields to their defaults, clearing lists in place."""
        for f in dc_fields(self):
            current = getattr(self, f.name)
            if f.default_factory is not MISSING:
                fresh = f.default_factory()
                if isinstance(current, list) and isinstance(fresh, list):
                    current.clear()
                    current.extend(fresh)
                else:
                    setattr(self, f.name, fresh)
            elif f.default is not MISSING:
                setattr(self, f.name, f.default)

    def to_args(self) -> list[str]:
        """Serialize this section's fields to bwrap CLI arguments."""
        args: list[str] = []
        for item in self.ui_fields:
            if item.name:
                args.extend(item.to_bwrap_args(getattr(self, item.name)))
        return args

    def to_summary(self) -> str | None:
        """Return a human-readable summary bullet for this section, or None."""
        active = []
        for item in self.ui_fields:
            if not item.name:
                continue
            value = getattr(self, item.name)
            if value and value != item.default:
                active.append(item.label)
        if active:
            return f"• {self.section_title}: {', '.join(active)}"
        return None


@dataclass
class VfsConfig(SectionBase):
    """Virtual filesystem mounts (``/dev``, ``/proc``, ``/tmp``, ``/dev/shm``)."""

    section_name: ClassVar[str] = "vfs"
    section_title: ClassVar[str] = "Virtual Filesystems"
    wire_key: ClassVar[str] = "_vfs_group"
    ui_fields: ClassVar[tuple[UIField, ...]] = (
        dev_mode,
        mount_proc,
        mount_tmp,
        mount_shm,
        tmpfs_size,
    )

    dev_mode: str = "minimal"
    mount_proc: bool = True
    mount_tmp: bool = True
    mount_shm: bool = False
    tmpfs_size: str = ""

    def to_args(self) -> list[str]:
        from bui.core.model.serializers import vfs_to_args
        return vfs_to_args(self)

    def to_summary(self) -> str | None:
        from bui.core.model.serializers import vfs_to_summary
        return vfs_to_summary(self)


@dataclass
class SystemPathsConfig(SectionBase):
    """UI shortcut state for read-only host system paths (derived from ``bound_dirs``)."""

    section_name: ClassVar[str] = "system_paths"
    section_title: ClassVar[str] = "System Paths (read-only)"
    wire_key: ClassVar[str] = "_system_paths_group"
    ui_fields: ClassVar[tuple[UIField, ...]] = (
        bind_usr,
        bind_bin,
        bind_lib,
        bind_lib64,
        bind_sbin,
        bind_etc,
    )

    bind_usr: bool = True
    bind_bin: bool = True
    bind_lib: bool = True
    bind_lib64: bool = True
    bind_sbin: bool = True
    bind_etc: bool = False

    def to_summary(self) -> str | None:
        return None


@dataclass
class UserConfig(SectionBase):
    """User namespace identity and synthetic ``/etc/passwd`` settings."""

    section_name: ClassVar[str] = "user"
    section_title: ClassVar[str] = "User"
    wire_key: ClassVar[str] = "_user_group"
    ui_fields: ClassVar[tuple[UIField, ...]] = (
        unshare_user,
        synthetic_passwd,
        uid_field,
        gid_field,
        username_field,
    )

    unshare_user: bool = True
    synthetic_passwd: bool = True
    uid: int = 1000
    gid: int = 1000
    username: str = ""

    def to_args(self) -> list[str]:
        from bui.core.model.serializers import user_to_args
        return user_to_args(self)

    def to_summary(self) -> str | None:
        from bui.core.model.serializers import user_to_summary
        return user_to_summary(self)


@dataclass
class IsolationConfig(SectionBase):
    """Kernel namespace isolation and seccomp syscall filtering."""

    section_name: ClassVar[str] = "isolation"
    section_title: ClassVar[str] = "Isolate"
    wire_key: ClassVar[str] = "_isolation_group"
    ui_fields: ClassVar[tuple[UIField, ...]] = (
        unshare_pid,
        unshare_ipc,
        unshare_cgroup,
        disable_userns,
        enable_seccomp,
        seccomp_strict,
    )

    unshare_pid: bool = True
    unshare_ipc: bool = True
    unshare_cgroup: bool = True
    disable_userns: bool = True
    enable_seccomp: bool = True
    seccomp_strict: bool = True

    def to_args(self) -> list[str]:
        from bui.core.model.serializers import isolation_to_args
        return isolation_to_args(self)

    def to_summary(self) -> str | None:
        from bui.core.model.serializers import isolation_to_summary
        return isolation_to_summary(self)


@dataclass
class HostnameConfig(SectionBase):
    """UTS namespace isolation and custom sandbox hostname."""

    section_name: ClassVar[str] = "hostname"
    section_title: ClassVar[str] = "Hostname"
    wire_key: ClassVar[str] = "_hostname_group"
    ui_fields: ClassVar[tuple[UIField, ...]] = (
        unshare_uts,
        custom_hostname,
    )

    unshare_uts: bool = True
    custom_hostname: str = ""

    def to_summary(self) -> str | None:
        from bui.core.model.serializers import hostname_to_summary
        return hostname_to_summary(self)


@dataclass
class ProcessConfig(SectionBase):
    """Process lifecycle, CWD/PATH/opt auto-binding, git protection, and cgroup limits."""

    section_name: ClassVar[str] = "process"
    section_title: ClassVar[str] = "Process"
    wire_key: ClassVar[str] = "_process_group"
    ui_fields: ClassVar[tuple[UIField, ...]] = (
        die_with_parent,
        new_session,
        as_pid_1,
        chdir,
        bind_cwd,
        bind_host_path,
        bind_opt_apps,
        protect_git,
        tasks_max,
        memory_max,
        cpu_quota,
    )

    die_with_parent: bool = True
    new_session: bool = True
    as_pid_1: bool = False
    chdir: str = ""
    bind_cwd: bool = False
    bind_host_path: bool = False
    bind_opt_apps: bool = False
    protect_git: bool = True
    tasks_max: str = "512"
    memory_max: str = ""
    cpu_quota: str = ""


@dataclass
class NetworkConfig(SectionBase):
    """Network isolation, DNS/SSL mounts, pasta filtering, and port forwarding."""

    section_name: ClassVar[str] = "network"
    section_title: ClassVar[str] = "Network"
    wire_key: ClassVar[str] = "_network_group"
    ui_fields: ClassVar[tuple[UIField, ...]] = (
        share_net,
        bind_resolv_conf,
        bind_ssl_certs,
        network_mode,
        hostname_mode,
        hostname_hosts,
        ip_mode,
        ip_cidrs,
        expose_ports,
        host_ports,
    )

    share_net: bool = False
    bind_resolv_conf: bool = False
    bind_ssl_certs: bool = False
    network_mode: str = "off"
    hostname_mode: str = "off"
    hostname_hosts: list[str] = field(default_factory=list)
    hostname_deny_hosts: list[str] = field(default_factory=list)
    ip_mode: str = "off"
    ip_cidrs: list[str] = field(default_factory=list)
    dns_server: str = ""
    expose_ports: list[int | str] = field(default_factory=list)
    host_ports: list[int] = field(default_factory=list)
    max_pcap_bytes: int = DEFAULT_MAX_PCAP_BYTES
    allow_loopback: bool | None = None

    def to_args(self) -> list[str]:
        from bui.core.model.serializers import network_to_args
        return network_to_args(self)

    def to_summary(self) -> str | None:
        from bui.core.model.serializers import network_to_summary
        return network_to_summary(self)


@dataclass
class DesktopConfig(SectionBase):
    """Desktop integration: filtered D-Bus, Wayland/X11 display, GPU, audio, fonts."""

    section_name: ClassVar[str] = "desktop"
    section_title: ClassVar[str] = "Desktop Integration"
    wire_key: ClassVar[str] = "_desktop_group"
    ui_fields: ClassVar[tuple[UIField, ...]] = (
        allow_dbus,
        dbus_raw,
        allow_file_chooser,
        allow_display,
        prefer_wayland,
        require_wayland_security_context,
        allow_x11,
        allow_gpu,
        allow_audio,
        allow_speaker,
        allow_camera,
        allow_mic,
        allow_pipewire_raw,
        bind_fonts,
        bind_user_config,
    )

    allow_dbus: bool = False
    dbus_raw: bool = False
    allow_file_chooser: bool = False
    allow_display: bool = False
    prefer_wayland: bool = True
    require_wayland_security_context: bool = True
    allow_x11: bool = False
    allow_gpu: bool = False
    allow_audio: bool = False
    allow_speaker: bool = False
    allow_camera: bool = False
    allow_mic: bool = False
    allow_pipewire_raw: bool = False
    bind_fonts: bool = False
    bind_user_config: bool = False
    dbus_talk: list[str] = field(default_factory=list)
    dbus_call: list[str] = field(default_factory=list)
    dbus_own: list[str] = field(default_factory=list)
    dbus_see: list[str] = field(default_factory=list)

    @property
    def wants_mediated_media(self) -> bool:
        """Return True if mediated PipeWire SecurityContext media is requested."""
        return not self.allow_pipewire_raw and bool(
            self.allow_audio or self.allow_speaker or self.allow_camera or self.allow_mic
        )

    def to_args(self) -> list[str]:
        from bui.core.model.serializers import desktop_to_args
        return desktop_to_args(self)

    def to_summary(self) -> str | None:
        from bui.core.model.serializers import desktop_to_summary
        return desktop_to_summary(self)


@dataclass
class EnvironmentConfig(SectionBase):
    """Environment variable clearing, passthrough, unsets, and custom values."""

    section_name: ClassVar[str] = "env_vars"
    section_title: ClassVar[str] = "Environment Variables"
    wire_key: ClassVar[str] = "_environment_group"
    ui_fields: ClassVar[tuple[UIField, ...]] = (clear_env,)

    clear_env: bool = True
    keep_env_vars: set[str] = field(default_factory=set)
    unset_env_vars: set[str] = field(default_factory=set)
    custom_env_vars: dict[str, str] = field(default_factory=dict)
    secrets_delivery: str = "explicit"  # "all" or "explicit" (--secret KEY required) (#236, #381)

    def to_args(self) -> list[str]:
        from bui.core.model.serializers import environment_to_args
        return environment_to_args(self)

    def to_summary(self) -> str | None:
        from bui.core.model.serializers import environment_to_summary
        return environment_to_summary(self)


__all__ = [
    "DesktopConfig",
    "EnvironmentConfig",
    "HostnameConfig",
    "IsolationConfig",
    "NetworkConfig",
    "ProcessConfig",
    "SectionBase",
    "SystemPathsConfig",
    "UserConfig",
    "VfsConfig",
]
