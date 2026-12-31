"""Profile serialization for bui."""

from __future__ import annotations

import errno
import json
import logging
import os
import re
import stat
import tempfile
import types
from dataclasses import dataclass, fields, is_dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Union, get_args, get_origin, get_type_hints

from bui.core.constants import MAX_UID_GID
from bui.core.model import SandboxConfig, SectionBase
from bui.core.model.errors import (
    BuiError,
    ProfileError,
    ProfileNotFoundError,
    ProfileValidationError,
)
from bui.core.paths import (
    get_config_dir,
    get_policies_dir,
    get_state_dir,
    get_xdg_config_home,
    get_xdg_state_home,
)

log = logging.getLogger(__name__)


class LegacyPolicyMigrationError(ProfileError):
    """Raised when migrating legacy ``profiles/`` to ``policies/`` fails or is refused (#218)."""


_PROFILE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")


def validate_profile_name(name: str) -> str:
    """Validate a bare policy name against path traversal and unsafe characters."""
    if not isinstance(name, str):
        raise ProfileValidationError("Policy name must be a string")
    cleaned = name.strip()
    if cleaned.endswith(".json"):
        cleaned = cleaned[:-5]
    if (
        not cleaned
        or ".." in cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or not _PROFILE_NAME_RE.match(cleaned)
    ):
        raise ProfileValidationError(
            f"Invalid policy name {name!r}: must start with a letter or digit, "
            "be 1-64 chars of [a-zA-Z0-9._-], and contain no path traversal ('..')."
        )
    return cleaned


def _path_forms(path: Path) -> tuple[Path, ...]:
    """Return deduplicated lexical-normalized and symlink-resolved forms of ``path``."""
    from bui.core.primitives.path_policy import canonical_posix_path

    lex = canonical_posix_path(path, abspath=True)
    res = path.resolve(strict=False)
    if res == lex:
        return (lex,)
    return (lex, res)


def check_protected_bind_path(
    path: Path,
    dest: Path | None = None,
) -> str | None:
    """Return a clear, actionable refusal reason if binding ``path`` (at ``dest``) is forbidden (#321).

    Unconditionally refuses non-internal host binds exposing:
    - Root filesystem ``/``
    - Host ``/tmp`` (and ``tempfile.gettempdir()``), ``/tmp/bui-*`` internal helper dirs,
      and the entire ``/tmp/.X11-unix`` subtree (#346)
    - The entire ``/run``, ``/var/run``, and ``$XDG_RUNTIME_DIR`` subtrees (for both RO
      and RW binds and overlay sources, #346), as well as ``$XDG_STATE_HOME/bui/runtime``
    - ``bui``'s own state and config directories (``$XDG_STATE_HOME/bui``,
      ``$XDG_CONFIG_HOME/bui``) and ``$XDG_STATE_HOME`` itself

    Explicit ``$HOME`` and ``~/.config`` binds are not refused here (they emit
    warnings in :func:`validate_config` and receive automatic post-overlay masks
    in :class:`~bui.core.bwrap.BubblewrapSerializer`).
    """
    from bui.core.detection import RuntimeDirError, get_runtime_dir
    from bui.core.primitives.path_policy import canonical_posix_path, is_within_path

    src_forms = _path_forms(path)
    dest_norm = (
        canonical_posix_path(dest, abspath=False)
        if dest is not None
        else src_forms[0]
    )

    # Intentional warning-only exceptions (validated as warnings in validate_config()):
    # - $HOME itself (explicit user override)
    # - $XDG_CONFIG_HOME itself (Quick Shortcut bind_user_config, ONLY when it does not
    #   also enclose bui's state or runtime directories)
    try:
        home_forms: set[Path] = set(_path_forms(Path.home()))
    except RuntimeError:
        home_forms = set()
    xdg_config_home_forms: set[Path] = set(_path_forms(get_xdg_config_home()))

    # 1. Root filesystem / and internal /run/bui-secrets.env delivery path (#343)
    if Path("/") in src_forms or dest_norm == Path("/"):
        return (
            "Blocked: binding '/' exposes the entire host filesystem, runtime sockets, "
            "and bui state. Bind only the specific project directory you need."
        )
    from bui.core.compartments.secrets import SANDBOX_SECRETS_PATH

    if dest_norm == Path(SANDBOX_SECRETS_PATH):
        return (
            f"Blocked: binding to '{SANDBOX_SECRETS_PATH}' conflicts with bui's internal "
            "secrets delivery path."
        )

    # 2. Host /tmp (and $TMPDIR), /tmp/bui-* internal helper directories,
    #    and the entire /tmp/.X11-unix subtree (#346)
    tmp_roots: list[Path] = []
    for raw_tmp in (Path("/tmp"), Path(tempfile.gettempdir())):
        for form in _path_forms(raw_tmp):
            if form not in tmp_roots:
                tmp_roots.append(form)

    x11_roots: list[Path] = []
    for raw_x11 in (Path("/tmp/.X11-unix"), *(r / ".X11-unix" for r in tmp_roots)):
        for form in _path_forms(raw_x11):
            if form not in x11_roots:
                x11_roots.append(form)

    for p in (*src_forms, dest_norm):
        for x11_root in x11_roots:
            if is_within_path(p, x11_root):
                return (
                    f"Blocked: binding '{path}' exposes host X11/XWayland sockets "
                    "(/tmp/.X11-unix), which allow keylogging and input injection. "
                    "Use the policy's Display / allow_x11 setting only if you explicitly accept raw X11 access."
                )

    for p in src_forms:
        if p in tmp_roots:
            if p == Path("/tmp"):
                return (
                    "Blocked: binding host '/tmp' exposes host runtime files, X11 sockets, "
                    "and helper data across compartments. Bind a specific subdirectory "
                    "(e.g. /tmp/my-project) instead."
                )
            return (
                f"Blocked: binding host temp directory '{path}' exposes shared runtime "
                "and helper data across compartments. Bind a specific subdirectory instead."
            )
        for tmp_root in tmp_roots:
            if p != tmp_root and is_within_path(p, tmp_root):
                rel = p.relative_to(tmp_root)
                if rel.parts and rel.parts[0].startswith("bui-"):
                    return (
                        f"Blocked: '{path}' is inside a bui internal temp directory "
                        f"({tmp_root / rel.parts[0]}), which holds sandbox helper scripts "
                        "and runtime files."
                    )

    # 3. Entire /run, /var/run, and $XDG_RUNTIME_DIR subtrees (RO & RW, #346),
    #    plus any enclosing ancestor of $XDG_RUNTIME_DIR (except explicit $HOME)
    uid_rt = Path(f"/run/user/{os.getuid()}")
    blocked_runtime_roots: list[Path] = []
    for anc in (Path("/run"), Path("/var/run"), Path("/run/user"), uid_rt):
        for form in _path_forms(anc):
            if form not in blocked_runtime_roots:
                blocked_runtime_roots.append(form)

    user_rt_bases: list[Path] = list(_path_forms(uid_rt))
    env_rt = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if env_rt and Path(env_rt).is_absolute():
        for form in _path_forms(Path(env_rt)):
            if form not in blocked_runtime_roots:
                blocked_runtime_roots.append(form)
            if form not in user_rt_bases:
                user_rt_bases.append(form)
    try:
        for form in _path_forms(Path(get_runtime_dir())):
            if form not in blocked_runtime_roots:
                blocked_runtime_roots.append(form)
            if form not in user_rt_bases:
                user_rt_bases.append(form)
    except RuntimeDirError:
        pass

    # Check bui's private runtime dir first so diagnostics stay specific.
    for p in (*src_forms, dest_norm):
        for rt_base in user_rt_bases:
            if p != rt_base and is_within_path(p, rt_base):
                rel = p.relative_to(rt_base)
                if rel.parts and (rel.parts[0] == "bui" or rel.parts[0].startswith("bui-")):
                    return (
                        f"Blocked: '{path}' accesses bui's private runtime directory "
                        f"({rt_base / rel.parts[0]}), which holds compartment control, "
                        "proxy, and secrets handoff sockets."
                    )

    src_hits_rt_subtree = any(
        is_within_path(p, root) for p in src_forms for root in blocked_runtime_roots
    )
    dest_hits_rt_subtree = any(
        is_within_path(dest_norm, root) for root in blocked_runtime_roots
    )
    if src_hits_rt_subtree or dest_hits_rt_subtree:
        if dest is not None and dest_hits_rt_subtree and not src_hits_rt_subtree:
            return (
                f"Blocked: mounting onto '{dest_norm}' would shadow or expose host "
                "runtime sockets (D-Bus, Wayland, PipeWire, and bui control sockets)."
            )
        return (
            f"Blocked: binding '{path}' exposes host runtime sockets "
            "(/run, /var/run, or $XDG_RUNTIME_DIR — D-Bus, Wayland, PipeWire, systemd, "
            "Docker, and bui control sockets)."
        )

    for p in src_forms:
        if p in home_forms:
            continue
        for rt_base in user_rt_bases:
            if is_within_path(rt_base, p):
                return (
                    f"Blocked: binding '{path}' exposes host runtime directory "
                    f"({rt_base}) and its control/proxy sockets. Bind a specific "
                    "subdirectory instead."
                )

    # 4. bui's own state tree ($XDG_STATE_HOME/bui, including runtime fallback) and
    #    EVERY enclosing ancestor (e.g. ~/.local, ~/.local/state, custom XDG parents)
    #    except the intentional $HOME warning-only override
    state_dir = get_state_dir()
    state_forms = _path_forms(state_dir)
    for p in src_forms:
        for sf in state_forms:
            if is_within_path(p, sf):
                if is_within_path(p, sf / "runtime"):
                    return (
                        f"Blocked: '{path}' is inside bui's runtime fallback directory "
                        f"({state_dir / 'runtime'}), which holds private control and "
                        "secrets handoff sockets."
                    )
                return (
                    f"Blocked: '{path}' is inside bui's state directory ({state_dir}), "
                    "which holds compartment homes, metadata, and secrets."
                )
            if is_within_path(sf, p) and p not in home_forms:
                return (
                    f"Blocked: binding '{path}' exposes bui's state directory ({state_dir}), "
                    "which holds compartment homes, metadata, and secrets. Bind a specific "
                    "subdirectory instead."
                )

    # 5. bui's own config tree ($XDG_CONFIG_HOME/bui) and EVERY enclosing ancestor
    #    (e.g. custom XDG parent dirs) except explicit $HOME and $XDG_CONFIG_HOME
    config_dir = get_config_dir()
    config_forms = _path_forms(config_dir)
    for p in src_forms:
        for cf in config_forms:
            if is_within_path(p, cf):
                return (
                    f"Blocked: '{path}' is inside bui's config directory ({config_dir}), "
                    "which holds sandbox policies."
                )
            if (
                is_within_path(cf, p)
                and p not in home_forms
                and p not in xdg_config_home_forms
            ):
                return (
                    f"Blocked: binding '{path}' exposes bui's config directory ({config_dir}), "
                    "which holds sandbox policies. Bind a specific subdirectory instead."
                )

    return None


def validate_config(config: SandboxConfig, profile_name: str | None = None) -> list[str]:
    """Validate a SandboxConfig and return list of warnings.

    Args:
        config: The SandboxConfig to validate
        profile_name: Optional profile name for context in error messages

    Raises ProfileValidationError for critical issues.
    Returns list of non-critical warnings.
    """
    from bui.core.desktop.dbus_proxy import DBusProxyError, validate_dbus_call_rule, validate_dbus_name
    from bui.core.validators import (
        validate_cpu_quota,
        validate_hostname,
        validate_memory_max,
        validate_tasks_max,
        validate_tmpfs_size,
        validate_username,
    )

    warnings = []
    prefix = f"Policy '{profile_name}': " if profile_name else ""

    # Enforce strict runtime field types across all persisted sections (#203)
    for section in config.persisted_sections():
        section.validate_field_types(profile_name=profile_name)

    # Validate UID/GID range (0-65535)
    if config.user.uid is not None:
        if isinstance(config.user.uid, bool) or not isinstance(config.user.uid, int) or not (0 <= config.user.uid <= MAX_UID_GID):
            raise ProfileValidationError(
                f"{prefix}Invalid UID: {config.user.uid} (must be 0-{MAX_UID_GID})"
            )

    if config.user.gid is not None:
        if isinstance(config.user.gid, bool) or not isinstance(config.user.gid, int) or not (0 <= config.user.gid <= MAX_UID_GID):
            raise ProfileValidationError(
                f"{prefix}Invalid GID: {config.user.gid} (must be 0-{MAX_UID_GID})"
            )

    def _check_strict_validated(
        field_label: str,
        raw: object,
        validated: str | None,
        *,
        case_insensitive: bool = False,
    ) -> None:
        if not isinstance(raw, str) or validated is None:
            raise ProfileValidationError(f"{prefix}Invalid {field_label}: {raw!r}")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw) or raw != raw.strip():
            raise ProfileValidationError(
                f"{prefix}Invalid {field_label}: {raw!r} "
                "(leading/trailing whitespace and control characters are not allowed)"
            )
        matches = (validated.lower() == raw.lower()) if case_insensitive else (validated == raw)
        if not validated or not matches:
            raise ProfileValidationError(f"{prefix}Invalid {field_label}: {raw!r}")

    # Validate username (blocks /etc/passwd newline/colon injection and /home/.. traversal, #317 / M-17)
    raw_username = config.user.username
    if raw_username:
        _check_strict_validated(
            "username",
            raw_username,
            validate_username(raw_username) if isinstance(raw_username, str) else None,
        )

    # Validate custom hostname
    raw_hostname = config.hostname.custom_hostname
    if raw_hostname:
        _check_strict_validated(
            "hostname",
            raw_hostname,
            validate_hostname(raw_hostname) if isinstance(raw_hostname, str) else None,
        )

    # Validate tmpfs size
    raw_tmpfs_size = config.vfs.tmpfs_size
    if raw_tmpfs_size:
        _check_strict_validated(
            "tmpfs_size",
            raw_tmpfs_size,
            validate_tmpfs_size(raw_tmpfs_size) if isinstance(raw_tmpfs_size, str) else None,
        )

    # Validate systemd cgroup v2 resource limits
    for field_name, validator, ci in (
        ("tasks_max", validate_tasks_max, True),
        ("memory_max", validate_memory_max, True),
        ("cpu_quota", validate_cpu_quota, False),
    ):
        raw_val = getattr(config.process, field_name)
        if raw_val:
            _check_strict_validated(
                field_name,
                raw_val,
                validator(raw_val) if isinstance(raw_val, str) else None,
                case_insensitive=ci,
            )

    # Validate optional explicit upstream DNS server IP (#201, #317 / M-17)
    import ipaddress

    raw_dns_server = config.network.dns_server
    if raw_dns_server:
        if (
            not isinstance(raw_dns_server, str)
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_dns_server)
            or raw_dns_server != raw_dns_server.strip()
        ):
            raise ProfileValidationError(
                f"{prefix}Invalid network.dns_server: {raw_dns_server!r} "
                "(leading/trailing whitespace and control characters are not allowed)"
            )
        try:
            dns_ip = ipaddress.ip_address(raw_dns_server)
        except ValueError as e:
            raise ProfileValidationError(
                f"{prefix}Invalid network.dns_server: {raw_dns_server!r} (must be an IPv4 or IPv6 address)"
            ) from e
        if dns_ip.is_loopback or dns_ip.is_unspecified or dns_ip.is_multicast:
            raise ProfileValidationError(
                f"{prefix}Invalid network.dns_server: {raw_dns_server!r} "
                "(loopback, unspecified, and multicast addresses are not allowed)"
            )

    # Validate network modes, IP CIDRs, port forwards, and chdir at load time (#316 / L-02)
    if config.network.network_mode not in ("off", "filter", "audit"):
        raise ProfileValidationError(
            f"{prefix}Invalid network.network_mode: {config.network.network_mode!r} "
            "(must be 'off', 'filter', or 'audit')"
        )
    if config.network.hostname_mode not in ("off", "whitelist", "blacklist"):
        raise ProfileValidationError(
            f"{prefix}Invalid network.hostname_mode: {config.network.hostname_mode!r} "
            "(must be 'off', 'whitelist', or 'blacklist')"
        )
    if config.network.ip_mode not in ("off", "whitelist", "blacklist"):
        raise ProfileValidationError(
            f"{prefix}Invalid network.ip_mode: {config.network.ip_mode!r} "
            "(must be 'off', 'whitelist', or 'blacklist')"
        )
    ip_cidrs = getattr(config.network, "ip_cidrs", None) or []
    if not isinstance(ip_cidrs, list):
        raise ProfileValidationError(f"{prefix}network.ip_cidrs must be a list")
    for raw_cidr in ip_cidrs:
        if (
            not isinstance(raw_cidr, str)
            or not raw_cidr
            or raw_cidr != raw_cidr.strip()
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_cidr)
        ):
            raise ProfileValidationError(f"{prefix}Invalid network.ip_cidrs entry: {raw_cidr!r}")
        try:
            ipaddress.ip_network(raw_cidr, strict=False)
        except ValueError as e:
            raise ProfileValidationError(
                f"{prefix}Invalid network.ip_cidrs entry {raw_cidr!r}: {e}"
            ) from e

    host_ports = getattr(config.network, "host_ports", None) or []
    if not isinstance(host_ports, list):
        raise ProfileValidationError(f"{prefix}network.host_ports must be a list")
    for raw_hp in host_ports:
        if isinstance(raw_hp, bool) or not isinstance(raw_hp, int) or not (1 <= raw_hp <= 65535):
            raise ProfileValidationError(
                f"{prefix}Invalid network.host_ports entry: {raw_hp!r} (must be integer 1..65535)"
            )

    from bui.core.net.utils import parse_expose_port_spec

    expose_ports = getattr(config.network, "expose_ports", None) or []
    if not isinstance(expose_ports, list):
        raise ProfileValidationError(f"{prefix}network.expose_ports must be a list")
    for raw_ep in expose_ports:
        try:
            parse_expose_port_spec(raw_ep)
        except ValueError as e:
            raise ProfileValidationError(
                f"{prefix}Invalid network.expose_ports entry {raw_ep!r}: {e}"
            ) from e

    raw_chdir = getattr(config.process, "chdir", "")
    if raw_chdir:
        if (
            not isinstance(raw_chdir, str)
            or not raw_chdir.startswith("/")
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_chdir)
            or raw_chdir != raw_chdir.strip()
        ):
            raise ProfileValidationError(
                f"{prefix}Invalid process.chdir: {raw_chdir!r} "
                "(must be an absolute path without control characters or surrounding whitespace)"
            )

    # Validate hostname filter lists against leading-dot / empty-label / invalid wildcards (#311)
    from bui.core.net.control_server import _validate_host as _validate_dns_host_pattern

    for net_field in ("hostname_hosts", "hostname_deny_hosts"):
        host_entries = getattr(config.network, net_field, None) or []
        if not isinstance(host_entries, list):
            raise ProfileValidationError(f"{prefix}network.{net_field} must be a list")
        for entry in host_entries:
            if (
                not isinstance(entry, str)
                or entry != entry.strip()
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in entry)
            ):
                raise ProfileValidationError(
                    f"{prefix}network.{net_field}: invalid hostname entry {entry!r} "
                    "(must not contain leading/trailing whitespace or control characters)"
                )
            try:
                _validate_dns_host_pattern(entry)
            except ValueError as e:
                raise ProfileValidationError(f"{prefix}network.{net_field}: {e}") from e

    # Validate audit recording byte cap (#219)
    raw_max_pcap = config.network.max_pcap_bytes
    if isinstance(raw_max_pcap, bool) or not isinstance(raw_max_pcap, int) or raw_max_pcap < 1:
        raise ProfileValidationError(
            f"{prefix}Invalid network.max_pcap_bytes: {raw_max_pcap!r} (must be a positive integer)"
        )

    # Validate secrets delivery mode (#236)
    raw_delivery = getattr(config.environment, "secrets_delivery", "all")
    if raw_delivery not in ("all", "explicit"):
        raise ProfileValidationError(
            f"{prefix}Invalid environment.secrets_delivery: {raw_delivery!r} (must be 'all' or 'explicit')"
        )

    # Validate D-Bus filter names and call rules
    for dbus_field in ("dbus_talk", "dbus_own", "dbus_see"):
        entries = getattr(config.desktop, dbus_field) or []
        if not isinstance(entries, list):
            raise ProfileValidationError(f"{prefix}{dbus_field} must be a list")
        for entry in entries:
            try:
                validate_dbus_name(entry)
            except DBusProxyError as e:
                raise ProfileValidationError(f"{prefix}{e}") from e

    dbus_call_entries = config.desktop.dbus_call or []
    if not isinstance(dbus_call_entries, list):
        raise ProfileValidationError(f"{prefix}dbus_call must be a list")
    for entry in dbus_call_entries:
        try:
            validate_dbus_call_rule(entry)
        except DBusProxyError as e:
            raise ProfileValidationError(f"{prefix}{e}") from e

    # Validate dev_mode is a known value
    valid_dev_modes = {"none", "minimal", "full"}
    if config.vfs.dev_mode not in valid_dev_modes:
        warnings.append(
            f"Unknown dev_mode '{config.vfs.dev_mode}', defaulting to 'minimal'"
        )
        config.vfs.dev_mode = "minimal"

    # Refuse Direct --share-net when display isolation is active so XWayland's abstract
    # Unix socket (@/tmp/.X11-unix/X*) is never reachable through the host network namespace (#358).
    if (
        config.desktop.allow_display
        and (config.desktop.require_wayland_security_context or not config.desktop.allow_x11)
        and config.network.share_net
        and not config.network_filter.requires_pasta()
    ):
        raise ProfileValidationError(
            f"{prefix}Direct host networking (--share-net) cannot be combined with isolated "
            "display access (require_wayland_security_context=true or allow_x11=false) "
            "because sharing the host network namespace exposes XWayland's abstract Unix "
            "socket (@/tmp/.X11-unix/X*). Use Filter/Audit networking (pasta) or Offline "
            "mode, or explicitly enable allow_x11=true with require_wayland_security_context=false."
        )

    # Validate overlay configs (#202: preserve copy-on-write RAM 'overlay' mode; #243, #356, #377)
    import tempfile as _tempfile
    from bui.core.primitives.path_policy import (
        canonical_posix_path as _ov_canonical_posix_path,
        is_within_path as _ov_is_within_path,
        validate_canonical_absolute_posix_path,
    )

    shared_tmp_roots: set[Path] = {Path("/tmp"), Path("/var/tmp"), Path("/dev/shm")}
    for extra_tmp in (Path("/tmp"), Path(_tempfile.gettempdir())):
        shared_tmp_roots.add(_ov_canonical_posix_path(extra_tmp, abspath=False))
        try:
            shared_tmp_roots.add(extra_tmp.resolve())
        except OSError:
            pass

    seen_overlay_work_dirs: list[tuple[int, Path, Path]] = []

    for i, overlay in enumerate(config.overlays):
        if overlay.mode not in ("tmpfs", "overlay", "persistent"):
            warnings.append(f"Overlay {i}: unknown mode '{overlay.mode}', using 'tmpfs'")
            overlay.mode = "tmpfs"
        dest_raw = getattr(overlay, "dest", "")
        try:
            canon_dest = validate_canonical_absolute_posix_path(
                dest_raw,
                field_label="dest",
            )
        except ValueError as e:
            raise ProfileValidationError(f"{prefix}Overlay {i}: {e}") from e

        for ov_field in ("source", "write_dir", "work_dir"):
            raw_val = getattr(overlay, ov_field, "")
            if raw_val:
                try:
                    validate_canonical_absolute_posix_path(
                        raw_val,
                        field_label=ov_field,
                    )
                except ValueError as e:
                    raise ProfileValidationError(f"{prefix}Overlay {i}: {e}") from e
        # Validate overlay host paths and destinations against protected host boundaries (#308)
        if canon_dest == "/":
            raise ProfileValidationError(
                f"{prefix}Overlay {i}: Blocked: mounting an overlay onto '/' would shadow "
                "the entire sandbox root filesystem."
            )
        dest_blocked = check_protected_bind_path(Path("/nonexistent-bui-overlay-dest-check"), Path(canon_dest))
        if dest_blocked:
            raise ProfileValidationError(f"{prefix}Overlay {i}: {dest_blocked}")

        if overlay.mode in ("overlay", "persistent") and overlay.source:
            src_blocked = check_protected_bind_path(Path(overlay.source), Path(canon_dest))
            if src_blocked:
                raise ProfileValidationError(f"{prefix}Overlay {i} (source): {src_blocked}")

        effective_work_dir = overlay.get_work_dir() if overlay.mode == "persistent" else ""
        is_internal = bool(getattr(overlay, "internal_compartment_storage", False))

        if overlay.mode == "persistent" and not is_internal:
            if overlay.write_dir:
                write_blocked = check_protected_bind_path(Path(overlay.write_dir), Path(canon_dest))
                if write_blocked:
                    raise ProfileValidationError(
                        f"{prefix}Overlay {i} (write_dir): {write_blocked}"
                    )
            if effective_work_dir:
                work_path = Path(effective_work_dir)
                work_blocked = check_protected_bind_path(work_path, Path(canon_dest))
                if work_blocked:
                    raise ProfileValidationError(
                        f"{prefix}Overlay {i} (work_dir): {work_blocked}"
                    )
                # Forbid synthesizing or placing .overlay-work directly inside shared /tmp (#377).
                work_parent_forms = {_ov_canonical_posix_path(work_path.parent, abspath=False)}
                try:
                    work_parent_forms.add(work_path.parent.resolve())
                except OSError:
                    pass
                if any(wp in shared_tmp_roots for wp in work_parent_forms):
                    raise ProfileValidationError(
                        f"{prefix}Overlay {i} (work_dir): Blocked: refusing overlay work_dir "
                        f"'{effective_work_dir}' inside shared temp directory '{work_path.parent}'. "
                        "Place write_dir in a private subdirectory or set an explicit private work_dir."
                    )

        # Validate write_dir and effective work_dir disjointness and uniqueness (#377)
        if overlay.mode == "persistent" and overlay.write_dir:
            src = Path(overlay.source).resolve() if overlay.source else None
            dest = Path(overlay.dest).resolve() if overlay.dest else None
            write = Path(overlay.write_dir).resolve()
            if src and write == src:
                raise ProfileValidationError(
                    f"Overlay {i}: write_dir cannot be same as source"
                )
            if dest and write == dest:
                raise ProfileValidationError(
                    f"Overlay {i}: write_dir cannot be same as mount point"
                )
            if effective_work_dir and (overlay.source or overlay.work_dir):
                work_lex = _ov_canonical_posix_path(effective_work_dir, abspath=False)
                work_res = Path(effective_work_dir).resolve()
                write_lex = _ov_canonical_posix_path(overlay.write_dir, abspath=False)
                if (
                    _ov_is_within_path(work_res, write)
                    or _ov_is_within_path(write, work_res)
                    or _ov_is_within_path(work_lex, write_lex)
                    or _ov_is_within_path(write_lex, work_lex)
                ):
                    raise ProfileValidationError(
                        f"{prefix}Overlay {i}: work_dir '{effective_work_dir}' must be disjoint "
                        f"from write_dir '{overlay.write_dir}'"
                    )
                if src is not None:
                    src_lex = _ov_canonical_posix_path(overlay.source, abspath=False)
                    if (
                        _ov_is_within_path(work_res, src)
                        or _ov_is_within_path(src, work_res)
                        or _ov_is_within_path(work_lex, src_lex)
                        or _ov_is_within_path(src_lex, work_lex)
                    ):
                        raise ProfileValidationError(
                            f"{prefix}Overlay {i}: work_dir '{effective_work_dir}' must be disjoint "
                            f"from source '{overlay.source}'"
                        )
                for prev_idx, prev_lex, prev_res in seen_overlay_work_dirs:
                    if (
                        _ov_is_within_path(work_res, prev_res)
                        or _ov_is_within_path(prev_res, work_res)
                        or _ov_is_within_path(work_lex, prev_lex)
                        or _ov_is_within_path(prev_lex, work_lex)
                    ):
                        raise ProfileValidationError(
                            f"{prefix}Overlay {i}: work_dir '{effective_work_dir}' overlaps "
                            f"Overlay {prev_idx}'s work_dir '{prev_lex}'; each persistent overlay "
                            "must use a unique work_dir"
                        )
                seen_overlay_work_dirs.append((i, work_lex, work_res))

    # Strictly validate all bound directories (types + incompatible flag combos) (#203)
    from bui.core.model.bound_directory import BoundDirectory

    for i, bd in enumerate(config.bound_dirs):
        if not isinstance(bd, BoundDirectory):
            raise ProfileValidationError(
                f"{prefix}bound_dirs[{i}] must be a BoundDirectory, got {type(bd).__name__}"
            )
        try:
            bd.validate()
        except ValueError as e:
            raise ProfileValidationError(f"{prefix}bound_dirs[{i}]: {e}") from e
        # Reject non-canonical bind destinations (e.g. //home/sandbox/ro, /a//b, /a/..)
        # so mount-order comparisons and bwrap targets always agree (#248).
        if bd.dest is not None:
            raw_bd_dest = str(bd.dest)
            if (
                not raw_bd_dest.startswith("/")
                or any(part in (".", "..") for part in raw_bd_dest.split("/"))
            ):
                raise ProfileValidationError(
                    f"{prefix}bound_dirs[{i}]: invalid dest {raw_bd_dest!r} "
                    "(must be an absolute path without '.' or '..' components)"
                )
            canon_bd_dest = os.path.normpath(raw_bd_dest)
            if canon_bd_dest.startswith("//"):
                canon_bd_dest = "/" + canon_bd_dest.lstrip("/")
            if raw_bd_dest != canon_bd_dest:
                raise ProfileValidationError(
                    f"{prefix}bound_dirs[{i}]: non-canonical dest {raw_bd_dest!r} "
                    f"(use normalized path {canon_bd_dest!r} without repeated or trailing slashes)"
                )
        else:
            raw_bd_path = str(bd.path)
            if raw_bd_path.startswith("//"):
                canon_bd_path = "/" + os.path.normpath(raw_bd_path).lstrip("/")
                raise ProfileValidationError(
                    f"{prefix}bound_dirs[{i}]: non-canonical path {raw_bd_path!r} "
                    f"(use normalized path {canon_bd_path!r} without leading double slashes)"
                )

    # Unconditionally refuse dangerous host runtime, /tmp, and bui state/config binds (#248, #321, #343).
    from bui.core.compartments.secrets import SANDBOX_SECRETS_PATH as _SANDBOX_SECRETS_PATH
    from bui.core.primitives.path_policy import canonical_posix_path as _canonical_posix_path

    for i, bd in enumerate(config.bound_dirs):
        if bd.internal_system:
            continue
        if bd.empty_tmpfs:
            tmpfs_dest = _canonical_posix_path(bd.dest if bd.dest is not None else bd.path, abspath=False)
            if tmpfs_dest in (Path("/"), Path(_SANDBOX_SECRETS_PATH)):
                raise ProfileValidationError(
                    f"{prefix}bound_dirs[{i}]: Blocked: empty tmpfs target '{tmpfs_dest}' is forbidden."
                )
            continue
        blocked_reason = check_protected_bind_path(bd.path, bd.dest)
        if blocked_reason:
            raise ProfileValidationError(f"{prefix}bound_dirs[{i}]: {blocked_reason}")

    # Warn about non-existent bound directories (don't fail - they might be created later)
    for bd in config.bound_dirs:
        if not bd.path.exists():
            warnings.append(f"Bound directory does not exist: {bd.path}")

    # Warn about VFS conflicts and broad personal host binds ($HOME, ~/.config)
    try:
        home_resolved = Path.home().resolve(strict=False)
    except RuntimeError:
        home_resolved = None
    xdg_config_resolved = get_xdg_config_home().resolve(strict=False)

    for bd in config.bound_dirs:
        if bd.empty_tmpfs or bd.internal_system:
            continue
        src_resolved = bd.path.resolve(strict=False)
        dest_resolved = (bd.dest if bd.dest is not None else bd.path).resolve(strict=False)
        if dest_resolved == Path("/proc") and config.vfs.mount_proc:
            warnings.append("/proc bound directory conflicts with VFS /proc option")
        if dest_resolved == Path("/tmp") and config.vfs.mount_tmp:
            warnings.append("/tmp bound directory conflicts with VFS /tmp option")
        if home_resolved is not None and src_resolved == home_resolved:
            warnings.append(
                f"Binding your entire host home directory ({bd.path}) exposes personal "
                "files, credentials, and bui state/config inside the sandbox"
            )
        elif src_resolved == xdg_config_resolved:
            warnings.append(
                f"Binding host config directory ({bd.path}) exposes application settings "
                "and bui policies inside the sandbox"
            )

    return warnings

# Default policies directory (with backwards-compatible alias)
BUI_POLICIES_DIR = get_policies_dir()
BUI_PROFILES_DIR = BUI_POLICIES_DIR


def resolve_legacy_policy_path(policies_dir: Path, stem: str) -> Path | None:
    """Safely look up ``<stem>.json`` in sibling legacy ``profiles/`` dir if present (#213).

    Only checks sibling ``profiles/`` when ``policies_dir.name == 'policies'``.
    Refuses symlinked directories, symlinked files, non-regular files, and
    entries not owned by the current user.
    """
    if policies_dir.name != "policies":
        return None
    legacy_dir = policies_dir.parent / "profiles"
    my_uid = os.getuid()
    try:
        dir_st = os.lstat(legacy_dir)
    except OSError:
        return None
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode) or dir_st.st_uid != my_uid:
        return None
    candidate = legacy_dir / f"{stem}.json"
    try:
        file_st = os.lstat(candidate)
    except OSError:
        return None
    if stat.S_ISLNK(file_st.st_mode) or not stat.S_ISREG(file_st.st_mode) or file_st.st_uid != my_uid:
        return None
    return candidate


@dataclass(frozen=True)
class ResolvedPolicy:
    """Resolved policy lookup result (from disk, legacy ``profiles/``, or built-in starter)."""

    stem: str
    path: Path | None
    is_bare_name: bool
    is_builtin: bool
    config: SandboxConfig
    raw_data: dict[str, Any]
    warnings: list[str]
    repaired_notices: list[str]
    repair_errors: list[str]


def resolve_policy_path(
    policy_ref: str,
    *,
    profiles_dir: Path | None = None,
    initialize: bool = False,
    validate_bare_name: bool = False,
    materialize_builtin: bool = False,
) -> tuple[str, Path | None, bool, Path]:
    """Locate a policy file path without loading it.

    Handles bare names vs explicit paths, optional starter initialization,
    sibling legacy ``profiles/`` fallback, and optional built-in materialization.

    Returns:
        ``(stem, existing_path_or_none, is_bare_name, expected_path)``
    """
    from bui.core.default_profiles import (
        ensure_profiles_initialized,
        materialize_builtin_profile,
    )

    target_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR
    is_bare = "/" not in policy_ref and "\\" not in policy_ref
    if is_bare:
        if validate_bare_name:
            stem = validate_profile_name(policy_ref)
        else:
            stem = policy_ref[:-5] if policy_ref.endswith(".json") else policy_ref
        if initialize:
            ensure_profiles_initialized(target_dir)
        expected = target_dir / f"{stem}.json"
    else:
        expected = Path(policy_ref).expanduser().resolve()
        stem = expected.stem

    path: Path | None = expected if expected.exists() else None
    if path is None and is_bare:
        legacy = resolve_legacy_policy_path(target_dir, stem)
        if legacy is not None:
            path = legacy

    if path is None and is_bare and materialize_builtin:
        materialized = materialize_builtin_profile(stem, target_dir)
        if materialized is not None and materialized.exists():
            path = materialized

    return stem, path, is_bare, expected


def resolve_policy(
    policy_ref: str,
    *,
    command: list[str] | None = None,
    profiles_dir: Path | None = None,
    initialize: bool = True,
    validate_bare_name: bool = False,
    repair_permissions: bool = False,
    materialize_builtin: bool = False,
    validate: bool = True,
) -> ResolvedPolicy:
    """Single canonical policy resolver across CLI, launcher, TUI, and Manager (#275).

    Resolves bare names (with starter seeding, sibling legacy ``profiles/``
    fallback, and non-deleted built-in starter fallback) as well as explicit
    filesystem paths, optionally repairing managed file permissions before
    loading and validating the resulting ``SandboxConfig``.
    """
    from bui.core.default_profiles import get_builtin_profile_data

    target_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR
    effective_cmd = list(command) if command is not None else ["/bin/bash"]

    stem, existing_path, is_bare, expected_path = resolve_policy_path(
        policy_ref,
        profiles_dir=target_dir,
        initialize=initialize,
        validate_bare_name=validate_bare_name,
        materialize_builtin=materialize_builtin,
    )

    if existing_path is None:
        if is_bare and not (target_dir / ".defaults" / f"{stem}.json").exists():
            builtin_data = get_builtin_profile_data(stem)
            if builtin_data is not None:
                config = deserialize(SandboxConfig, builtin_data, command=effective_cmd)
                warnings = (
                    validate_config(config, profile_name=stem) if validate else []
                )
                return ResolvedPolicy(
                    stem=stem,
                    path=None,
                    is_bare_name=True,
                    is_builtin=True,
                    config=config,
                    raw_data=builtin_data,
                    warnings=warnings,
                    repaired_notices=[],
                    repair_errors=[],
                )
        raise ProfileNotFoundError(
            f"Policy not found: {expected_path}",
            path=expected_path,
        )

    repaired_notices: list[str] = []
    repair_errors: list[str] = []
    if repair_permissions and is_bare and os.path.lexists(existing_path):
        managed_dir_for_repair = existing_path.parent
        if managed_dir_for_repair == target_dir or (
            target_dir.name == "policies"
            and managed_dir_for_repair == target_dir.parent / "profiles"
        ):
            repaired_notices, repair_errors = repair_managed_profile_permissions(
                existing_path,
                managed_profiles_dir=managed_dir_for_repair,
            )

    try:
        raw_data = json.loads(existing_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise ProfileError(f"Corrupted policy {existing_path}: {e}") from e
    except OSError as e:
        raise ProfileError(f"Failed to read policy {existing_path}: {e}") from e

    # Deserialize and validate strictly from the single JSON read above so a concurrent
    # save can never leave raw_data and config describing different versions (#275).
    profile = Profile(existing_path)
    config, warnings = profile.load_from_data(raw_data, effective_cmd, validate=validate)

    if repair_errors:
        warnings = [w for w in warnings if "overly permissive mode" not in w]

    return ResolvedPolicy(
        stem=stem,
        path=existing_path,
        is_bare_name=is_bare,
        is_builtin=False,
        config=config,
        raw_data=raw_data if isinstance(raw_data, dict) else {},
        warnings=warnings,
        repaired_notices=repaired_notices,
        repair_errors=repair_errors,
    )

# Fields excluded from profile JSON (system_paths is UI-only; internal_* flags are never persisted, #308)
EXCLUDE_FIELDS = {
    "command",
    "system_paths",
    "runtime_bindings",
    "internal_system",
    "internal_compartment_storage",
}

# Section attribute names on SandboxConfig mapped to their typed section attributes
_SECTION_ATTRS = (
    "vfs",
    "user",
    "namespace",
    "hostname",
    "process",
    "network",
    "desktop",
    "environment",
)


def serialize(obj: Any) -> dict | list | str | int | float | bool | None:
    """Recursively serialize a config object to JSON-compatible dict."""
    if isinstance(obj, SandboxConfig):
        result: dict[str, Any] = {
            "bound_dirs": serialize(obj.bound_dirs),
            "overlays": serialize(obj.overlays),
            "drop_caps": serialize(obj.drop_caps),
        }
        for section in obj.persisted_sections():
            result[section.wire_key] = {"_values": serialize(section.to_dict())}
        return result

    if isinstance(obj, SectionBase):
        return {"_values": serialize(obj.to_dict())}

    if is_dataclass(obj) and not isinstance(obj, type):
        result = {}
        for f in fields(obj):
            if f.name in EXCLUDE_FIELDS:
                continue
            result[f.name] = serialize(getattr(obj, f.name))
        return result

    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, set):
        return list(obj)
    if isinstance(obj, list):
        return [serialize(v) for v in obj]
    if isinstance(obj, dict):
        return {k: serialize(v) for k, v in obj.items()}
    return obj


def deserialize(cls: type, data: dict, **overrides) -> Any:
    """Deserialize a dict into a config instance."""
    if not isinstance(data, dict):
        raise ProfileValidationError(f"Expected JSON object for {cls.__name__}, got {type(data).__name__}")

    if cls is SandboxConfig:
        return _deserialize_sandbox_config(data, **overrides)

    from bui.core.model.bound_directory import BoundDirectory
    from bui.core.model.overlay_config import OverlayConfig

    if cls is BoundDirectory:
        try:
            return BoundDirectory.from_dict(data)
        except ValueError as e:
            raise ProfileValidationError(str(e)) from e

    if cls is OverlayConfig:
        try:
            return OverlayConfig.from_dict(data)
        except ValueError as e:
            raise ProfileValidationError(str(e)) from e

    if is_dataclass(cls):
        hints = get_type_hints(cls)
        kwargs = {}
        for f in fields(cls):
            if f.name in overrides:
                kwargs[f.name] = overrides[f.name]
                continue
            if f.name not in data:
                continue
            kwargs[f.name] = _deserialize_value(data[f.name], hints.get(f.name), field_name=f"{cls.__name__}.{f.name}")
        try:
            return cls(**kwargs)
        except ValueError as e:
            raise ProfileValidationError(str(e)) from e

    raise ValueError(f"Cannot deserialize {cls}")


def _deserialize_value(value: Any, field_type: Any, *, field_name: str = "value") -> Any:
    """Deserialize a value based on its type hint with strict scalar/container checks."""
    origin = get_origin(field_type)
    args = get_args(field_type)

    if value is None:
        if field_type is None or field_type is Any:
            return None
        if origin in (Union, types.UnionType) and type(None) in args:
            return None
        raise ProfileValidationError(f"Field '{field_name}' cannot be null")

    if origin in (Union, types.UnionType) and args:
        non_none = [a for a in args if a is not type(None)]
        if len(non_none) == 1:
            return _deserialize_value(value, non_none[0], field_name=field_name)

    if field_type is bool:
        if not isinstance(value, bool):
            raise ProfileValidationError(
                f"Field '{field_name}' must be a boolean, got {type(value).__name__} ({value!r})"
            )
        return value

    if field_type is int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ProfileValidationError(
                f"Field '{field_name}' must be an integer, got {type(value).__name__} ({value!r})"
            )
        return value

    if field_type is str:
        if not isinstance(value, str):
            raise ProfileValidationError(
                f"Field '{field_name}' must be a string, got {type(value).__name__} ({value!r})"
            )
        return value

    if field_type is not None and isinstance(field_type, type) and issubclass(field_type, Enum):
        try:
            return field_type(value)
        except ValueError as e:
            raise ProfileValidationError(f"Invalid enum value for '{field_name}': {value!r}") from e

    if origin is list and args:
        if not isinstance(value, list):
            raise ProfileValidationError(
                f"Field '{field_name}' must be a list, got {type(value).__name__}"
            )
        item_type = args[0]
        if is_dataclass(item_type):
            return [deserialize(item_type, v) for v in value]
        if item_type is Path:
            out: list[Path] = []
            for v in value:
                if not isinstance(v, (str, Path)):
                    raise ProfileValidationError(f"Field '{field_name}' entries must be path strings")
                out.append(Path(v))
            return out
        return [_deserialize_value(v, item_type, field_name=f"{field_name}[]") for v in value]

    if origin is set:
        if not isinstance(value, (list, set)):
            raise ProfileValidationError(
                f"Field '{field_name}' must be a list/set, got {type(value).__name__}"
            )
        if args:
            return {_deserialize_value(v, args[0], field_name=f"{field_name}[]") for v in value}
        return set(value)

    if field_type is Path:
        if not isinstance(value, (str, Path)):
            raise ProfileValidationError(
                f"Field '{field_name}' must be a path string, got {type(value).__name__}"
            )
        return Path(value)

    if is_dataclass(field_type):
        return deserialize(field_type, value)

    return value


def repair_managed_profile_permissions(
    profile_path: Path,
    *,
    managed_profiles_dir: Path | None = None,
) -> tuple[list[str], list[str]]:
    """Safely tighten a managed profiles dir to ``0o700`` and profile file to ``0o600`` (#222).

    Never follows symlinks and never touches files outside ``managed_profiles_dir``.
    Returns ``(repaired_notices, error_warnings)`` with no environment values included.
    """
    managed_dir = managed_profiles_dir if managed_profiles_dir is not None else BUI_PROFILES_DIR
    if profile_path.parent != managed_dir:
        return [], []

    repaired: list[str] = []
    errors: list[str] = []
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    my_uid = os.getuid()

    # 1. Open and verify managed profiles directory ONCE (dir_fd + O_NOFOLLOW) (#222).
    # Stop immediately if the parent cannot be trusted so we never chmod outside it.
    try:
        dfd = os.open(str(managed_dir), os.O_RDONLY | o_directory | o_nofollow)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            errors.append(
                f"Managed policies directory {managed_dir} is a symlink or non-directory; "
                "refusing automatic chmod. Replace it with a user-owned 0700 directory."
            )
        else:
            errors.append(
                f"Could not inspect managed policies directory {managed_dir} ({e}); "
                f"ensure it exists and run: chmod 700 {managed_dir}"
            )
        return repaired, errors

    try:
        try:
            dir_st = os.fstat(dfd)
        except OSError as e:
            errors.append(
                f"Could not inspect managed policies directory {managed_dir} ({e}); "
                f"ensure it exists and run: chmod 700 {managed_dir}"
            )
            return repaired, errors

        if not stat.S_ISDIR(dir_st.st_mode):
            errors.append(
                f"Managed policies directory {managed_dir} is a symlink or non-directory; "
                "refusing automatic chmod. Replace it with a user-owned 0700 directory."
            )
            return repaired, errors
        if dir_st.st_uid != my_uid:
            errors.append(
                f"Managed policies directory {managed_dir} is not owned by the current user; "
                "refusing automatic chmod."
            )
            return repaired, errors

        old_dir_mode = stat.S_IMODE(dir_st.st_mode)
        if old_dir_mode & 0o077:
            try:
                os.fchmod(dfd, 0o700)
                check_st = os.fstat(dfd)
                if stat.S_IMODE(check_st.st_mode) & 0o077:
                    raise OSError(f"mode remained {oct(stat.S_IMODE(check_st.st_mode))}")
                repaired.append(
                    f"Tightened managed policies directory {managed_dir} from {oct(old_dir_mode)} to 0o700."
                )
            except OSError as e:
                errors.append(
                    f"Could not tighten {managed_dir} from {oct(old_dir_mode)} to 0o700 ({e}); "
                    f"run: chmod 700 {managed_dir}"
                )

        # 2. Managed policy JSON file (0o600), opened strictly relative to verified dir_fd
        try:
            rfd = os.open(profile_path.name, os.O_RDONLY | o_nofollow, dir_fd=dfd)
        except OSError as e:
            if e.errno == errno.ELOOP:
                errors.append(
                    f"Managed policy {profile_path} is a symlink or non-regular file; "
                    "refusing automatic chmod. Replace it with a regular 0600 file."
                )
            else:
                errors.append(
                    f"Could not inspect managed policy {profile_path} ({e}); "
                    f"ensure it exists and run: chmod 600 {profile_path}"
                )
            return repaired, errors

        try:
            try:
                file_st = os.fstat(rfd)
            except OSError as e:
                errors.append(
                    f"Could not inspect managed policy {profile_path} ({e}); "
                    f"ensure it exists and run: chmod 600 {profile_path}"
                )
                return repaired, errors

            if not stat.S_ISREG(file_st.st_mode):
                errors.append(
                    f"Managed policy {profile_path} is a symlink or non-regular file; "
                    "refusing automatic chmod. Replace it with a regular 0600 file."
                )
            elif file_st.st_uid != my_uid:
                errors.append(
                    f"Managed policy {profile_path} is not owned by the current user; "
                    "refusing automatic chmod."
                )
            else:
                old_mode = stat.S_IMODE(file_st.st_mode)
                if old_mode & 0o077:
                    try:
                        os.fchmod(rfd, 0o600)
                        check_st = os.fstat(rfd)
                        if stat.S_IMODE(check_st.st_mode) & 0o077:
                            raise OSError(f"mode remained {oct(stat.S_IMODE(check_st.st_mode))}")
                        repaired.append(
                            f"Tightened policy '{profile_path.stem}' ({profile_path}) "
                            f"from {oct(old_mode)} to 0o600."
                        )
                    except OSError as e:
                        errors.append(
                            f"Could not tighten {profile_path} from {oct(old_mode)} to 0o600 ({e}); "
                            f"run: chmod 600 {profile_path}"
                        )
        finally:
            os.close(rfd)
    finally:
        os.close(dfd)

    return repaired, errors


class Profile:
    """Handles saving and loading sandbox profiles."""

    def __init__(self, path: Path):
        self.path = path

    @property
    def name(self) -> str:
        """Get the profile name (filename without extension)."""
        return self.path.stem

    def save(self, config: SandboxConfig) -> None:
        """Save config atomically to profile file with private 0700 dir / 0600 file modes (#222)."""
        from bui.core.fileutils import ensure_private_dir, write_text_atomic_replace

        data = serialize(config)
        try:
            ensure_private_dir(self.path.parent)
            write_text_atomic_replace(self.path, json.dumps(data, indent=2), 0o600)
        except (OSError, PermissionError) as e:
            raise ProfileError(f"Failed to save policy to {self.path}: {e}") from e

    def load_from_data(
        self,
        data: Any,
        command: list[str],
        *,
        validate: bool = True,
    ) -> tuple[SandboxConfig, list[str]]:
        """Deserialize and optionally validate an already-read JSON payload (#275)."""
        config = deserialize(SandboxConfig, data, command=command)
        if not validate:
            return config, []
        warnings = validate_config(config, profile_name=self.name)
        try:
            mode = stat.S_IMODE(os.stat(self.path).st_mode)
            if mode & 0o077:
                warnings.append(
                    f"Policy '{self.name}' ({self.path}) has overly permissive mode "
                    f"{oct(mode)} (expected 0o600); run 'chmod 600 {self.path}' or "
                    "re-save to protect custom env_vars."
                )
        except OSError:
            pass
        from bui.core.default_profiles import detect_legacy_starter_security_regressions

        warnings.extend(detect_legacy_starter_security_regressions(self.path, config))
        return config, warnings

    def load(self, command: list[str]) -> tuple[SandboxConfig, list[str]]:
        """Load profile and create config with given command from a single read.

        Returns:
            Tuple of (config, warnings) where warnings is a list of non-critical issues.

        Raises:
            ProfileError: For file read or JSON parse failures.
            ProfileValidationError: For critical validation failures.
        """
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise ProfileError(f"Corrupted policy {self.path}: {e}") from e
        except OSError as e:
            raise ProfileError(f"Failed to read policy {self.path}: {e}") from e
        return self.load_from_data(data, command, validate=True)

    def delete(self) -> None:
        """Delete the profile file."""
        self.path.unlink()

    @classmethod
    def list_profiles(cls, directory: Path) -> list["Profile"]:
        """List all valid profiles in a directory, skipping filenames that fail ``validate_profile_name`` (#315 / L-04)."""
        if not directory.exists():
            return []
        result: list[Profile] = []
        for p in sorted(directory.glob("*.json")):
            try:
                validate_profile_name(p.stem)
            except ProfileValidationError:
                continue
            result.append(cls(p))
        return result


def _deserialize_sandbox_config(data: dict, **overrides) -> SandboxConfig:
    """Deserialize a ``SandboxConfig`` from JSON dict data.

    Accepts both the canonical on-disk wire format (``{"_vfs_group": {"_values": ...}}``)
    and flat section keys (``{"vfs": {...}}``).
    """
    hints = get_type_hints(SandboxConfig)
    top_fields = {"command", "bound_dirs", "overlays", "drop_caps"}
    kwargs: dict[str, Any] = {}

    for f in fields(SandboxConfig):
        if f.name not in top_fields:
            continue
        if f.name in overrides:
            kwargs[f.name] = overrides[f.name]
            continue
        if f.name not in data:
            continue
        kwargs[f.name] = _deserialize_value(data[f.name], hints.get(f.name), field_name=f.name)

    config = SandboxConfig(**kwargs)
    _restore_group_values(config, data)
    return config


def _restore_group_values(config: SandboxConfig, data: dict) -> None:
    """Restore typed section values from serialized profile data."""
    for attr in _SECTION_ATTRS:
        section: SectionBase = getattr(config, attr)
        raw = None
        matched_key = None
        for key in (section.wire_key, attr, section.section_name):
            if key in data:
                matched_key = key
                raw = data[key]
                break
        if matched_key is None:
            continue
        if not isinstance(raw, dict):
            raise ProfileValidationError(
                f"Section '{matched_key}' must be a JSON object, got {type(raw).__name__}"
            )
        if "_values" in raw:
            if not isinstance(raw["_values"], dict):
                raise ProfileValidationError(
                    f"Section '{matched_key}._values' must be a JSON object, "
                    f"got {type(raw['_values']).__name__}"
                )
            values = raw["_values"]
        else:
            values = raw
        section.apply_dict(values)
