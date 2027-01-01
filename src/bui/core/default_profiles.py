"""Out-of-the-box starter profiles and silent 3-way default sync for bui.

Profiles in bui are plain user-owned JSON files in ``~/.config/bui/profiles/``.
Installation and upgrades are handled strictly by ``uv`` (``uv tool install`` /
``uv tool upgrade``):

- On first run (when ``~/.config/bui/profiles/`` does not exist yet), bui
  silently seeds the starter profiles alongside baseline snapshots in
  ``.defaults/``.
- When a package upgrade ships updated starter defaults, bui silently 3-way
  merges newly updated fields into existing starter profiles *only* where the
  user has not customized them. User edits are always preserved, and deleted
  profiles are never recreated.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from bui.core.fileutils import ensure_private_dir, write_text_atomic_replace
from bui.core.profiles import BUI_PROFILES_DIR, Profile


def _default_system_bound_dirs() -> list[dict]:
    """Build read-only system path binds for directories that exist on host."""
    bound_dirs = []
    for path_str in ["/usr", "/bin", "/lib", "/lib64", "/sbin"]:
        if Path(path_str).exists():
            bound_dirs.append({"path": path_str, "readonly": True})
    return bound_dirs


def _private_network_cidrs(*, include_loopback: bool = True) -> list[str]:
    """CIDRs blocked by default to prevent LAN/VPN/metadata (and optionally loopback) access."""
    cidrs: list[str] = []
    if include_loopback:
        cidrs.extend([
            # Loopback (intra-compartment; host loopback is separately blocked by
            # pasta --map-host-loopback none -T none -U none)
            "127.0.0.0/8",
            "::1/128",
        ])
    cidrs.extend([
        # Unspecified / "this network"
        "0.0.0.0/8",
        "::/128",
        # RFC1918 private networks
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        # CGNAT / Tailscale / Shared Address Space (RFC 6598)
        "100.64.0.0/10",
        # Link-local / cloud metadata (169.254.169.254)
        "169.254.0.0/16",
        "fe80::/10",
        # IPv6 unique local (ULA)
        "fc00::/7",
        # Multicast & limited broadcast
        "224.0.0.0/4",
        "255.255.255.255/32",
        "ff00::/8",
        # NAT64, IPv4-mapped, deprecated site-local, 6to4, and Teredo IPv6
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "::ffff:0.0.0.0/96",
        "fec0::/10",
        "2002::/16",
        "2001::/32",
        # IETF protocol assignments / benchmarking / reserved
        "192.0.0.0/24",
        "198.18.0.0/15",
        "240.0.0.0/4",
    ])
    return cidrs


def _make_base_profile(bound_dirs: list[dict]) -> dict:
    """Return the shared baseline defaults for untrusted sandboxes."""
    return {
        "bound_dirs": [dict(d) for d in bound_dirs],
        "overlays": [
            {
                "source": "",
                "dest": "/home/sandbox",
                "mode": "persistent",
            }
        ],
        "drop_caps": [],
        "_vfs_group": {
            "_values": {
                "dev_mode": "minimal",
                "mount_proc": True,
                "mount_tmp": True,
                "tmpfs_size": "",
            }
        },
        # Note: _system_paths_group is NOT included - it's UI-only state
        # Checkbox states are derived from bound_dirs when loading a profile
        # Note: overlay_home is UI-only - derived from overlays list
        "_user_group": {
            "_values": {
                "unshare_user": True,
                "uid": 1000,
                "gid": 1000,
                "username": "sandbox",
                "synthetic_passwd": True,  # Generate /etc/passwd and /etc/group
            }
        },
        "_isolation_group": {
            "_values": {
                "unshare_pid": True,
                "unshare_ipc": True,
                "unshare_cgroup": True,
                "disable_userns": True,  # Block nested namespace creation
                "seccomp_strict": True,  # Block exploit primitives (io_uring, userfaultfd, etc.)
            }
        },
        "_hostname_group": {
            "_values": {
                "unshare_uts": True,
                "custom_hostname": "sandbox",
            }
        },
        "_process_group": {
            "_values": {
                "die_with_parent": True,
                "new_session": True,
                "as_pid_1": False,
                "chdir": "",
                "bind_cwd": False,
                "bind_host_path": False,
                "bind_opt_apps": False,
                "protect_git": True,
                "tasks_max": "512",
                "memory_max": "",
                "cpu_quota": "",
            }
        },
        "_network_group": {
            "_values": {
                "share_net": True,
                "bind_resolv_conf": True,
                "bind_ssl_certs": True,
                # Block localhost and local network access to prevent untrusted code
                # from accessing local services (databases, web servers, etc.)
                "network_mode": "filter",
                "hostname_mode": "off",
                "hostname_hosts": [],
                "ip_mode": "blacklist",
                "ip_cidrs": _private_network_cidrs(),
                "expose_ports": [],
                "host_ports": [],
            }
        },
        "_desktop_group": {
            "_values": {
                "allow_dbus": False,
                "allow_display": False,
                "bind_user_config": False,
            }
        },
        "_environment_group": {
            "_values": {
                "clear_env": True,
                "keep_env_vars": ["TERM"],  # Needed for terminal colors
                "unset_env_vars": [],
                "custom_env_vars": {
                    "HOME": "/home/sandbox",
                    "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin",
                },
            }
        },
    }


def build_starter_profiles() -> dict[str, dict]:
    """Build definitions for the out-of-the-box starter profiles."""
    bound_dirs = _default_system_bound_dirs()

    # 1. untrusted: general-purpose safe CLI sandbox (explicit-only secret delivery, #236)
    untrusted = _make_base_profile(bound_dirs)
    untrusted["_environment_group"]["_values"]["secrets_delivery"] = "explicit"

    # 2. ai-cli: CLI/TUI coding agents (pi, Claude Code, Codex, etc.)
    # Allow intra-compartment loopback (127.0.0.1 / ::1) so dev servers, pytest
    # HTTP servers, LSPs, and Playwright CDP work; host localhost remains
    # isolated by pasta --map-host-loopback none -T none -U none.
    ai_cli = _make_base_profile(bound_dirs)
    ai_cli["_process_group"]["_values"]["bind_cwd"] = True
    ai_cli["_process_group"]["_values"]["bind_host_path"] = True
    ai_cli["_vfs_group"]["_values"]["mount_shm"] = False
    ai_cli["_network_group"]["_values"]["ip_cidrs"] = _private_network_cidrs(include_loopback=False)
    ai_cli["_desktop_group"]["_values"].update({
        "allow_dbus": False,
        "dbus_raw": False,
        "allow_display": False,
        "prefer_wayland": True,
        "allow_gpu": False,
        "allow_audio": False,
        "allow_speaker": False,
        "allow_camera": False,
        "allow_mic": False,
        "bind_fonts": False,
    })
    ai_cli["_environment_group"]["_values"]["keep_env_vars"] = ["TERM", "COLORTERM", "LANG"]
    ai_cli["_environment_group"]["_values"]["secrets_delivery"] = "all"

    # 3. ai-gui-electron: Electron/Chromium AI harnesses (ChatGPT Desktop, Antigravity, VS Code)
    # Note: disable_userns is False so Chromium's internal renderer sandbox works
    # without --no-sandbox; outer bwrap + seccomp_strict + pasta + xdg-dbus-proxy
    # still isolate the app from the host.
    ai_gui_electron = _make_base_profile(bound_dirs)
    ai_gui_electron["_vfs_group"]["_values"]["mount_shm"] = True
    ai_gui_electron["_isolation_group"]["_values"]["disable_userns"] = False
    ai_gui_electron["_process_group"]["_values"]["bind_cwd"] = True
    ai_gui_electron["_process_group"]["_values"]["bind_opt_apps"] = True
    ai_gui_electron["_process_group"]["_values"]["tasks_max"] = "1024"
    ai_gui_electron["_network_group"]["_values"]["ip_cidrs"] = _private_network_cidrs(include_loopback=False)
    ai_gui_electron["_desktop_group"]["_values"].update({
        "allow_dbus": True,
        "dbus_raw": False,
        "allow_display": True,
        "prefer_wayland": True,
        "require_wayland_security_context": True,
        "allow_gpu": True,
        "allow_audio": False,
        "allow_speaker": False,
        "allow_camera": False,
        "allow_mic": False,
        "bind_fonts": True,
    })
    ai_gui_electron["_environment_group"]["_values"]["keep_env_vars"] = ["TERM", "LANG"]
    ai_gui_electron["_environment_group"]["_values"]["secrets_delivery"] = "all"
    ai_gui_electron["_environment_group"]["_values"]["custom_env_vars"].update({
        "ELECTRON_OZONE_PLATFORM_HINT": "auto",
    })

    # 4. browser: Sandboxed Chrome/Firefox/Brave with Wayland, GPU, audio, filtered D-Bus
    browser = _make_base_profile(bound_dirs)
    browser["_vfs_group"]["_values"]["mount_shm"] = True
    browser["_isolation_group"]["_values"]["disable_userns"] = False
    browser["_process_group"]["_values"]["bind_cwd"] = False
    browser["_process_group"]["_values"]["bind_opt_apps"] = True
    browser["_process_group"]["_values"]["tasks_max"] = "1024"
    browser["_desktop_group"]["_values"].update({
        "allow_dbus": True,
        "dbus_raw": False,
        "allow_display": True,
        "prefer_wayland": True,
        "require_wayland_security_context": True,
        "allow_gpu": True,
        "allow_audio": False,
        "allow_speaker": False,
        "allow_camera": False,
        "allow_mic": False,
        "bind_fonts": True,
    })
    browser["_environment_group"]["_values"]["keep_env_vars"] = ["TERM", "LANG"]
    browser["_environment_group"]["_values"]["secrets_delivery"] = "all"
    browser["_environment_group"]["_values"]["custom_env_vars"].update({
        "ELECTRON_OZONE_PLATFORM_HINT": "auto",
        "MOZ_ENABLE_WAYLAND": "1",
    })

    return {
        "untrusted": untrusted,
        "ai-cli": ai_cli,
        "ai-gui-electron": ai_gui_electron,
        "browser": browser,
    }


def merge_profile_defaults(previous: Any, current: Any, updated: Any) -> Any:
    """Apply changed defaults only where the user has not changed a value."""
    if current == previous:
        return updated
    if not all(isinstance(value, dict) for value in (previous, current, updated)):
        # Lists and scalars are atomic: preserve user edits in their entirety.
        return current

    merged = {}
    missing = object()
    for key in dict.fromkeys([*current, *updated]):
        value = merge_profile_defaults(
            previous.get(key, missing), current.get(key, missing), updated.get(key, missing)
        )
        if value is not missing:
            merged[key] = value
    return merged


def _starter_digest(starters: dict[str, dict]) -> str:
    payload = json.dumps(starters, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _get_section_values_dict(
    data: dict[str, Any], wire_key: str, flat_key: str
) -> dict[str, Any] | None:
    """Return a profile section's values dict using ``_restore_group_values`` layout precedence (#385)."""
    for key in (wire_key, flat_key):
        if key in data:
            raw = data[key]
            if not isinstance(raw, dict):
                return None
            if "_values" in raw:
                vals = raw["_values"]
                return vals if isinstance(vals, dict) else None
            return raw
    return None


def _sync_single_profile(profile_path: Path, baseline_path: Path, defaults: dict) -> bool:
    """Atomically 3-way merge ``defaults`` into an existing starter profile with history.

    Returns ``True`` when the profile is up-to-date (or intentionally deleted by
    the user), and ``False`` if baseline history is missing or either JSON file
    is unreadable/malformed so ``.stamp`` is held back for automatic retry (#218).
    """
    if not profile_path.exists():
        return True
    if not baseline_path.exists():
        return False

    try:
        current = json.loads(profile_path.read_text(encoding="utf-8"))
        previous = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False

    if not isinstance(current, dict) or not isinstance(previous, dict):
        return False

    if current == defaults:
        merged = copy.deepcopy(current)
    else:
        merged = copy.deepcopy(merge_profile_defaults(previous, current, defaults))

    # Set-delta merge newly shipped security blacklist CIDRs into user-edited
    # blacklist ip_cidrs while preserving user additions and prior removals,
    # supporting both wire (`_network_group._values`) and flat (`network`) layouts (#385).
    prev_net = _get_section_values_dict(previous, "_network_group", "network") or {}
    cur_net = _get_section_values_dict(current, "_network_group", "network") or {}
    def_net = _get_section_values_dict(defaults, "_network_group", "network") or {}
    if (
        prev_net.get("ip_mode") == "blacklist"
        and cur_net.get("ip_mode") == "blacklist"
        and def_net.get("ip_mode") == "blacklist"
        and isinstance(prev_net.get("ip_cidrs"), list)
        and isinstance(cur_net.get("ip_cidrs"), list)
        and isinstance(def_net.get("ip_cidrs"), list)
    ):
        prev_set = set(prev_net["ip_cidrs"])
        newly_added_security = [c for c in def_net["ip_cidrs"] if c not in prev_set]
        if newly_added_security:
            mrg_net = _get_section_values_dict(merged, "_network_group", "network")
            if mrg_net is None:
                mrg_net = merged.setdefault("_network_group", {}).setdefault("_values", {})
            existing = list(mrg_net.get("ip_cidrs", cur_net["ip_cidrs"]))
            existing_set = set(existing)
            changed_cidrs = False
            for cidr in newly_added_security:
                if cidr not in existing_set:
                    existing.append(cidr)
                    existing_set.add(cidr)
                    changed_cidrs = True
            if changed_cidrs:
                mrg_net["ip_cidrs"] = existing

    # Never silently widen an existing policy's secret delivery from 'explicit' to 'all' on upgrade (#325).
    cur_env = _get_section_values_dict(current, "_environment_group", "environment") or {}
    mrg_env = _get_section_values_dict(merged, "_environment_group", "environment")
    if cur_env.get("secrets_delivery") == "explicit" and (
        mrg_env is None or mrg_env.get("secrets_delivery") != "explicit"
    ):
        if mrg_env is None:
            mrg_env = merged.setdefault("_environment_group", {}).setdefault("_values", {})
        mrg_env["secrets_delivery"] = "explicit"

    try:
        if merged != current:
            write_text_atomic_replace(profile_path, json.dumps(merged, indent=2), 0o600)
        write_text_atomic_replace(baseline_path, json.dumps(defaults, indent=2), 0o600)
    except OSError:
        return False
    return True


def describe_secret_delivery_default(
    policy_name: str,
    *,
    disposable: bool = False,
    profiles_dir: Path | None = None,
) -> tuple[str, str]:
    """Return ``(effective_mode, summary)`` for managed secret delivery (#325).

    ``effective_mode`` is ``"explicit"`` or ``"all"``:
    - Disposable compartments always default to ``"explicit"`` (``--secret KEY`` required).
    - Persistent compartments inherit the policy's ``environment.secrets_delivery``
      (``"explicit"`` on ``untrusted``; ``"all"`` on ``ai-cli``, ``ai-gui-electron``, ``browser``).
    """
    if disposable:
        return (
            "explicit",
            "Explicit only (--secret KEY required on disposable launches)",
        )

    delivery = "all"
    try:
        from bui.core.profiles import resolve_policy

        resolved = resolve_policy(
            policy_name,
            command=["/bin/true"],
            profiles_dir=profiles_dir,
            initialize=False,
            validate=False,
        )
        delivery = getattr(resolved.config.environment, "secrets_delivery", "all")
    except Exception:
        starters = build_starter_profiles()
        starter = starters.get(policy_name)
        if starter is not None:
            delivery = (
                starter.get("_environment_group", {})
                .get("_values", {})
                .get("secrets_delivery", "all")
            )

    if delivery == "explicit":
        return ("explicit", "Explicit only (--secret KEY required)")
    return (
        "all",
        "All stored compartment keys on persistent launches (explicit only if disposable)",
    )


def detect_legacy_starter_security_regressions(
    profile_path: Path,
    config: Any,
) -> list[str]:
    """Warn when a pre-baseline starter profile misses critical security defaults (#218).

    Only triggers for built-in starter names that have no ``.defaults/<name>.json``
    history file, preserving deliberate user customizations while flagging legacy
    installations that missed alpha1/alpha2 hardening defaults.
    """
    stem = profile_path.stem
    starters = build_starter_profiles()
    if stem not in starters:
        return []
    baseline_path = profile_path.parent / ".defaults" / profile_path.name
    if baseline_path.exists():
        return []

    issues: list[str] = []
    starter_vals = starters[stem]
    starter_net = starter_vals.get("_network_group", {}).get("_values", {})
    starter_cidrs = set(starter_net.get("ip_cidrs") or ())

    # Common security regressions across all built-in starters (#218, #385)
    if getattr(config.desktop, "allow_x11", False):
        issues.append("allow_x11 is true (shipped default: false)")
    if getattr(config.desktop, "allow_pipewire_raw", False):
        issues.append("allow_pipewire_raw is true (shipped default: false)")
    if not getattr(config.environment, "clear_env", True):
        issues.append("clear_env is false (shipped default: true)")
    if getattr(config.vfs, "dev_mode", "minimal") == "full":
        issues.append("dev_mode is 'full' (shipped default: 'minimal')")
    if config.network.share_net:
        if config.network.ip_mode == "off":
            issues.append("ip_mode is 'off' (shipped default: private/LAN blacklist)")
        elif config.network.ip_mode == "blacklist":
            cur_cidrs = set(getattr(config.network, "ip_cidrs", ()) or ())
            critical_cidrs = (
                "169.254.0.0/16",
                "100.64.0.0/10",
                "fe80::/10",
                "fc00::/7",
                "64:ff9b::/96",
                "::ffff:0.0.0.0/96",
            )
            missing_cidrs = [
                c for c in critical_cidrs if c in starter_cidrs and c not in cur_cidrs
            ]
            if missing_cidrs:
                issues.append(
                    f"ip_cidrs missing shipped security CIDR(s): {', '.join(missing_cidrs)}"
                )

    if stem == "untrusted":
        if config.process.bind_cwd:
            issues.append("bind_cwd is true (shipped default: false)")
        if not config.process.protect_git:
            issues.append("protect_git is false (shipped default: true)")
        if not config.namespace.disable_userns:
            issues.append("disable_userns is false (shipped default: true)")
        if not config.namespace.seccomp_strict:
            issues.append("seccomp_strict is false (shipped default: true)")
        if getattr(config.environment, "secrets_delivery", "all") != "explicit":
            issues.append("secrets_delivery is 'all' (shipped default: 'explicit')")
    elif stem == "browser":
        if config.process.bind_cwd:
            issues.append("bind_cwd is true (shipped default: false)")
        if config.desktop.allow_display and not config.desktop.require_wayland_security_context:
            issues.append("require_wayland_security_context is false (shipped default: true)")
        if config.desktop.dbus_raw:
            issues.append("dbus_raw is true (shipped default: false)")
        if not config.process.protect_git:
            issues.append("protect_git is false (shipped default: true)")
        if not config.namespace.seccomp_strict:
            issues.append("seccomp_strict is false (shipped default: true)")
    elif stem == "ai-gui-electron":
        if config.desktop.allow_display and not config.desktop.require_wayland_security_context:
            issues.append("require_wayland_security_context is false (shipped default: true)")
        if config.desktop.dbus_raw:
            issues.append("dbus_raw is true (shipped default: false)")
        if not config.process.protect_git:
            issues.append("protect_git is false (shipped default: true)")
        if not config.namespace.seccomp_strict:
            issues.append("seccomp_strict is false (shipped default: true)")
    elif stem == "ai-cli":
        if not config.process.protect_git:
            issues.append("protect_git is false (shipped default: true)")
        if not config.namespace.disable_userns:
            issues.append("disable_userns is false (shipped default: true)")
        if not config.namespace.seccomp_strict:
            issues.append("seccomp_strict is false (shipped default: true)")

    if not issues:
        return []
    return [
        f"Legacy starter policy '{stem}' ({profile_path}) has no .defaults/ baseline "
        f"and misses shipped security defaults: {'; '.join(issues)}. "
        "Review and update via 'bui policy' or remove the file and re-run to re-seed defaults."
    ]


def _stamp_value(starters: dict[str, dict]) -> str:
    """Return a versioned stamp string so pre-alpha2 buggy stamps invalidate once (#218)."""
    return f"v2:{_starter_digest(starters)}"


def _baselines_match_starters(
    target_dir: Path,
    defaults_dir: Path,
    starters: dict[str, dict],
) -> bool:
    """Return True iff every existing starter profile has a baseline matching shipped defaults."""
    for name, defaults in starters.items():
        profile_path = target_dir / f"{name}.json"
        if not profile_path.exists():
            continue
        baseline_path = defaults_dir / f"{name}.json"
        if not baseline_path.exists():
            return False
        try:
            stored = json.loads(baseline_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        if stored != defaults:
            return False
    return True


def _maybe_migrate_legacy_profiles_dir(target_dir: Path) -> bool:
    """One-time atomic migration from legacy ``profiles/`` to ``policies/`` (#213, #218).

    Never follows symlinks and refuses directories not owned by the current user.
    Preserves custom JSON files, ``.defaults/``, ``.stamp``, and deleted-starter
    baselines in place. Raises :class:`LegacyPolicyMigrationError` when a legacy
    ``profiles/`` entry exists but cannot be safely migrated so callers fail closed
    instead of silently seeding fresh defaults that may weaken user restrictions.
    """
    from bui.core.profiles import LegacyPolicyMigrationError

    if target_dir.name != "policies" or os.path.lexists(target_dir):
        return False
    legacy_dir = target_dir.parent / "profiles"
    if not os.path.lexists(legacy_dir):
        return False
    try:
        st = os.lstat(legacy_dir)
    except OSError as e:
        raise LegacyPolicyMigrationError(
            f"Could not inspect legacy profiles directory {legacy_dir}: {e}. "
            f"Fix permissions or manually move verified JSON policies into {target_dir}."
        ) from e
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise LegacyPolicyMigrationError(
            f"Refusing to migrate untrusted legacy profiles directory {legacy_dir} "
            "(symlink, non-directory, or not owned by current user). "
            f"Replace it or manually move verified JSON policies into {target_dir}."
        )
    try:
        os.rename(legacy_dir, target_dir)
        return True
    except OSError as e:
        raise LegacyPolicyMigrationError(
            f"Failed to migrate legacy profiles directory {legacy_dir} to {target_dir}: {e}. "
            f"Fix directory permissions or move your policies manually into {target_dir} before retrying."
        ) from e


def ensure_profiles_initialized(profiles_dir: Path | None = None) -> bool:
    """Seed out-of-the-box policies on first run, or atomically merge new defaults after upgrades.

    - If ``policies_dir`` does not exist yet and a user-owned legacy ``profiles/``
      sibling exists, atomically migrates it to ``policies/``.
    - If ``policies_dir`` still does not exist: creates ``0700`` directories, writes
      all starter policies and their ``.defaults/`` baselines atomically (mode
      ``0600``), and returns ``True``.
    - If ``policies_dir`` already exists and has a ``.defaults/`` baseline dir:
      checks ``.defaults/.stamp`` and, only when shipped starter defaults have
      changed (or a prior sync failed), atomically 3-way merges untouched fields
      into existing starter policies without recreating deleted ones. Holds back
      ``.stamp`` if any policy fails to sync so repaired files retry automatically.
    - Never writes to stdout.
    """
    target_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR
    _maybe_migrate_legacy_profiles_dir(target_dir)
    defaults_dir = target_dir / ".defaults"
    stamp_path = defaults_dir / ".stamp"

    if not target_dir.exists():
        starters = build_starter_profiles()
        ensure_private_dir(target_dir)
        ensure_private_dir(defaults_dir)
        for name, profile_data in starters.items():
            text = json.dumps(profile_data, indent=2)
            write_text_atomic_replace(target_dir / f"{name}.json", text, 0o600)
            write_text_atomic_replace(defaults_dir / f"{name}.json", text, 0o600)
        write_text_atomic_replace(stamp_path, _stamp_value(starters), 0o600)
        return True

    if not defaults_dir.exists():
        return False

    starters = build_starter_profiles()
    stamp = _stamp_value(starters)
    try:
        if (
            stamp_path.exists()
            and stamp_path.read_text(encoding="utf-8").strip() == stamp
            and _baselines_match_starters(target_dir, defaults_dir, starters)
        ):
            return False
    except OSError:
        pass

    all_synced = True
    for name, profile_data in starters.items():
        profile_path = target_dir / f"{name}.json"
        baseline_path = defaults_dir / f"{name}.json"
        if not profile_path.exists() and not baseline_path.exists():
            # Newly added built-in starter in an upgrade (never existed before): seed it.
            text = json.dumps(profile_data, indent=2)
            try:
                ensure_private_dir(target_dir)
                ensure_private_dir(defaults_dir)
                write_text_atomic_replace(profile_path, text, 0o600)
                write_text_atomic_replace(baseline_path, text, 0o600)
            except OSError:
                all_synced = False
        else:
            if not _sync_single_profile(profile_path, baseline_path, profile_data):
                all_synced = False
    if all_synced:
        try:
            write_text_atomic_replace(stamp_path, stamp, 0o600)
        except OSError:
            pass
    return False


def get_builtin_profile_data(name: str) -> dict[str, Any] | None:
    """Return a copy of the built-in starter profile dict for ``name``, or None."""
    stem = name[:-5] if name.endswith(".json") else name
    starters = build_starter_profiles()
    return starters.get(stem)


def list_available_profile_names(
    profiles_dir: Path | None = None,
    *,
    initialize: bool = True,
) -> list[str]:
    """Return sorted profile names combining on-disk profiles and non-deleted built-ins.

    Guarantees out-of-the-box profiles (``ai-cli``, ``ai-gui-electron``,
    ``browser``, ``untrusted``) are selectable when ``profiles_dir`` pre-existed
    without ``.defaults/``, while still respecting explicit user deletions of
    previously seeded starter profiles.

    Pass ``initialize=False`` for strictly read-only callers (such as shell tab
    completion) so listing never creates config directories or starter files (#261).
    """
    target_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR
    if initialize:
        ensure_profiles_initialized(target_dir)
    defaults_dir = target_dir / ".defaults"
    names = {p.name for p in Profile.list_profiles(target_dir)}
    if not initialize and target_dir.name == "policies":
        legacy_dir = target_dir.parent / "profiles"
        if legacy_dir.is_dir():
            names.update(p.name for p in Profile.list_profiles(legacy_dir))
    for starter_name in build_starter_profiles():
        if starter_name in names:
            continue
        # Only skip if this starter was previously seeded (baseline exists) and explicitly deleted
        if (defaults_dir / f"{starter_name}.json").exists():
            continue
        names.add(starter_name)
    return sorted(names)


def materialize_builtin_profile(name: str, profiles_dir: Path | None = None) -> Path | None:
    """Ensure a built-in starter profile exists as a private 0o600 JSON file without clobbering or following symlinks (#317 / M-16)."""
    import os

    stem = name[:-5] if name.endswith(".json") else name
    data = get_builtin_profile_data(stem)
    if data is None:
        return None
    target_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR
    target_path = target_dir / f"{stem}.json"
    if os.path.lexists(target_path):
        if target_path.is_symlink():
            raise PermissionError(
                f"Refusing to materialize built-in profile through symlink: {target_path}"
            )
        return target_path
    ensure_private_dir(target_dir)
    write_text_atomic_replace(target_path, json.dumps(data, indent=2), 0o600)
    return target_path


def list_profiles(profiles_dir: Path | None = None) -> None:
    """Print available policies (built-in starters + user-saved policies)."""
    target_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR
    names = list_available_profile_names(target_dir)

    if not names:
        print("No policies found")
        print(f"(policies are stored in {target_dir})")
        return

    print("Policies:")
    for name in names:
        print(f"  {name}")
    print(f"\nPolicy directory: {target_dir}")
