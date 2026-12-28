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

import hashlib
import json
from pathlib import Path
from typing import Any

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

    # 1. untrusted: general-purpose safe CLI sandbox
    untrusted = _make_base_profile(bound_dirs)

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


def _sync_single_profile(profile_path: Path, baseline_path: Path, defaults: dict) -> None:
    """Silently 3-way merge ``defaults`` into an existing starter profile with history."""
    if not profile_path.exists() or not baseline_path.exists():
        return

    try:
        current = json.loads(profile_path.read_text())
        previous = json.loads(baseline_path.read_text())
    except (OSError, ValueError):
        return

    if not isinstance(current, dict) or not isinstance(previous, dict):
        return

    if current == defaults:
        merged = current
    else:
        merged = merge_profile_defaults(previous, current, defaults)

    if merged != current:
        profile_path.write_text(json.dumps(merged, indent=2))
    baseline_path.write_text(json.dumps(defaults, indent=2))


def ensure_profiles_initialized(profiles_dir: Path | None = None) -> bool:
    """Seed out-of-the-box profiles on first run, or silently merge new defaults after upgrades.

    - If ``profiles_dir`` does not exist yet: creates it, writes all starter
      profiles and their ``.defaults/`` baselines, and returns ``True``.
    - If ``profiles_dir`` already exists and has a ``.defaults/`` baseline dir:
      checks ``.defaults/.stamp`` and, only when shipped starter defaults have
      changed (e.g. after ``uv tool upgrade``), silently 3-way merges untouched
      fields into existing starter profiles without recreating deleted ones.
    - Never writes to stdout.
    """
    target_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR
    defaults_dir = target_dir / ".defaults"
    stamp_path = defaults_dir / ".stamp"

    if not target_dir.exists():
        starters = build_starter_profiles()
        defaults_dir.mkdir(parents=True, exist_ok=True)
        for name, profile_data in starters.items():
            text = json.dumps(profile_data, indent=2)
            (target_dir / f"{name}.json").write_text(text)
            (defaults_dir / f"{name}.json").write_text(text)
        stamp_path.write_text(_starter_digest(starters))
        return True

    if not defaults_dir.exists():
        return False

    starters = build_starter_profiles()
    digest = _starter_digest(starters)
    try:
        if stamp_path.exists() and stamp_path.read_text().strip() == digest:
            return False
    except OSError:
        pass

    for name, profile_data in starters.items():
        profile_path = target_dir / f"{name}.json"
        baseline_path = defaults_dir / f"{name}.json"
        if not profile_path.exists() and not baseline_path.exists():
            # Newly added built-in starter in an upgrade (never existed before): seed it.
            text = json.dumps(profile_data, indent=2)
            profile_path.write_text(text)
            baseline_path.write_text(text)
        else:
            _sync_single_profile(profile_path, baseline_path, profile_data)
    try:
        stamp_path.write_text(digest)
    except OSError:
        pass
    return False


def get_builtin_profile_data(name: str) -> dict[str, Any] | None:
    """Return a copy of the built-in starter profile dict for ``name``, or None."""
    stem = name[:-5] if name.endswith(".json") else name
    starters = build_starter_profiles()
    return starters.get(stem)


def list_available_profile_names(profiles_dir: Path | None = None) -> list[str]:
    """Return sorted profile names combining on-disk profiles and non-deleted built-ins.

    Guarantees out-of-the-box profiles (``ai-cli``, ``ai-gui-electron``,
    ``browser``, ``untrusted``) are selectable when ``profiles_dir`` pre-existed
    without ``.defaults/``, while still respecting explicit user deletions of
    previously seeded starter profiles.
    """
    target_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR
    ensure_profiles_initialized(target_dir)
    defaults_dir = target_dir / ".defaults"
    names = {p.name for p in Profile.list_profiles(target_dir)}
    for starter_name in build_starter_profiles():
        if starter_name in names:
            continue
        # Only skip if this starter was previously seeded (baseline exists) and explicitly deleted
        if (defaults_dir / f"{starter_name}.json").exists():
            continue
        names.add(starter_name)
    return sorted(names)


def materialize_builtin_profile(name: str, profiles_dir: Path | None = None) -> Path | None:
    """Ensure a built-in starter profile exists as a JSON file on disk (without clobbering)."""
    stem = name[:-5] if name.endswith(".json") else name
    data = get_builtin_profile_data(stem)
    if data is None:
        return None
    target_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR
    target_path = target_dir / f"{stem}.json"
    if not target_path.exists():
        target_dir.mkdir(parents=True, exist_ok=True)
        target_path.write_text(json.dumps(data, indent=2))
    return target_path


def list_profiles(profiles_dir: Path | None = None) -> None:
    """Print available profiles (built-in starters + user-saved profiles)."""
    target_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR
    names = list_available_profile_names(target_dir)

    if not names:
        print("No profiles found")
        print(f"(profiles are stored in {target_dir})")
        return

    print("Profiles:")
    for name in names:
        print(f"  {name}")
    print(f"\nProfile directory: {target_dir}")
