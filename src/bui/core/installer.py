"""Installation and update utilities for bui."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

BUI_PACKAGE_NAME = "bubblewrap-tui"
BUI_REPO_URL = "git+https://github.com/reubenfirmin/bubblewrap-tui"
BUI_API_URL = "https://api.github.com/repos/reubenfirmin/bubblewrap-tui/releases/latest"
UPDATE_CHECK_INTERVAL = 86400  # 1 day in seconds


def get_cache_dir() -> Path:
    """Get the cache directory for bui."""
    cache_dir = Path.home() / ".cache" / "bui"
    cache_dir.mkdir(parents=True, exist_ok=True)
    return cache_dir


def get_install_path() -> Path:
    """Get the installation path."""
    return Path.home() / ".local" / "bin" / "bui"


def is_local_bin_on_path() -> bool:
    """Check if ~/.local/bin is on PATH."""
    local_bin = str(Path.home() / ".local" / "bin")
    return local_bin in os.environ.get("PATH", "").split(os.pathsep)


def should_check_for_updates() -> bool:
    """Check if enough time has passed since last update check."""
    last_check_file = get_cache_dir() / "last_update_check"
    if not last_check_file.exists():
        return True
    try:
        last_check = float(last_check_file.read_text().strip())
        return (time.time() - last_check) > UPDATE_CHECK_INTERVAL
    except (ValueError, OSError):
        return True


def record_update_check() -> None:
    """Record that we just checked for updates."""
    last_check_file = get_cache_dir() / "last_update_check"
    last_check_file.write_text(str(time.time()))


def parse_version(version: str) -> tuple[int, ...]:
    """Parse version string into comparable tuple."""
    version = version.lstrip("v")
    try:
        return tuple(int(p) for p in version.split("."))
    except ValueError:
        return (0,)


def check_for_updates(current_version: str) -> str | None:
    """Check GitHub for a newer version.

    Args:
        current_version: Current version string

    Returns:
        New version string if available, None otherwise
    """
    import json

    if not should_check_for_updates():
        return None

    try:
        req = urllib.request.Request(
            BUI_API_URL, headers={"Accept": "application/vnd.github.v3+json"}
        )
        with urllib.request.urlopen(req, timeout=5) as response:
            data = json.loads(response.read().decode())
            latest_version = data.get("tag_name", "")

        record_update_check()

        if parse_version(latest_version) > parse_version(current_version):
            return latest_version
    except Exception:
        pass

    return None


def get_config_dir() -> Path:
    """Get the config directory for bui."""
    config_dir = Path.home() / ".config" / "bui"
    config_dir.mkdir(parents=True, exist_ok=True)
    return config_dir


def get_profiles_dir() -> Path:
    """Get the profiles directory for bui."""
    profiles_dir = get_config_dir() / "profiles"
    profiles_dir.mkdir(parents=True, exist_ok=True)
    return profiles_dir


def _merge_profile_defaults(previous, current, updated):
    """Apply changed defaults only where the user has not changed a value."""
    if current == previous:
        return updated
    if not all(isinstance(value, dict) for value in (previous, current, updated)):
        # Lists are one setting: preserve edited rules/grants in their entirety.
        return current

    merged = {}
    missing = object()
    for key in dict.fromkeys([*current, *updated]):
        value = _merge_profile_defaults(
            previous.get(key, missing), current.get(key, missing), updated.get(key, missing)
        )
        if value is not missing:
            merged[key] = value
    return merged


def _update_default_profile(profile_path: Path, defaults: dict) -> None:
    """Track supplied defaults separately so installs preserve profile edits."""
    baseline_path = profile_path.parent / ".defaults" / profile_path.name
    new_path = profile_path.with_suffix(profile_path.suffix + ".new")
    defaults_text = json.dumps(defaults, indent=2)

    if not profile_path.exists():
        profile_path.write_text(defaults_text)
        merged = defaults
        print(f"Created default profile: {profile_path}")
    else:
        try:
            current = json.loads(profile_path.read_text())
        except (OSError, ValueError):
            current = None
        try:
            previous = json.loads(baseline_path.read_text())
        except (OSError, ValueError):
            previous = None

        if current == defaults:
            merged = current
        elif isinstance(current, dict) and isinstance(previous, dict):
            merged = _merge_profile_defaults(previous, current, defaults)
        else:
            # Without a usable baseline, edits cannot be distinguished from old
            # defaults. Leave both the profile and any baseline untouched.
            new_path.write_text(defaults_text)
            print(f"Preserved existing profile: {profile_path} (no usable default history)")
            print(f"Review updated defaults: {new_path}")
            return

        if merged != current:
            profile_path.write_text(json.dumps(merged, indent=2))
            print(f"Updated default profile: {profile_path} (preserved user edits)")
        else:
            print(f"Kept existing profile: {profile_path}")

    # Store the supplied defaults, not the merged user profile, for the next update.
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(defaults_text)
    if merged != defaults:
        new_path.write_text(defaults_text)
        print(f"Preserved custom settings; review updated defaults: {new_path}")
    else:
        new_path.unlink(missing_ok=True)


def _default_system_bound_dirs() -> list[dict]:
    """Build read-only system path binds for directories that exist on host."""
    bound_dirs = []
    for path_str in ["/usr", "/bin", "/lib", "/lib64", "/sbin"]:
        if Path(path_str).exists():
            bound_dirs.append({"path": path_str, "readonly": True})
    return bound_dirs


def _private_network_cidrs() -> list[str]:
    """CIDRs blocked by default to prevent loopback/LAN exfiltration."""
    return [
        # Loopback
        "127.0.0.0/8",
        "::1/128",
        # Private networks
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        # Link-local
        "169.254.0.0/16",
        "fe80::/10",
        # IPv6 unique local
        "fc00::/7",
    ]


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


def _build_builtin_profiles() -> dict[str, dict]:
    """Build definitions for all curated built-in profiles."""
    bound_dirs = _default_system_bound_dirs()

    # 1. untrusted: general-purpose safe CLI sandbox (unchanged defaults)
    untrusted = _make_base_profile(bound_dirs)

    # 2. ai-cli: CLI/TUI coding agents (pi, Claude Code, Codex, etc.)
    ai_cli = _make_base_profile(bound_dirs)
    ai_cli["_vfs_group"]["_values"]["mount_shm"] = False
    ai_cli["_desktop_group"]["_values"].update({
        "allow_dbus": False,
        "dbus_raw": False,
        "allow_display": False,
        "prefer_wayland": True,
        "allow_gpu": False,
        "allow_audio": False,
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
    ai_gui_electron["_desktop_group"]["_values"].update({
        "allow_dbus": True,
        "dbus_raw": False,
        "allow_display": True,
        "prefer_wayland": True,
        "allow_gpu": True,
        "allow_audio": True,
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
    browser["_desktop_group"]["_values"].update({
        "allow_dbus": True,
        "dbus_raw": False,
        "allow_display": True,
        "prefer_wayland": True,
        "allow_gpu": True,
        "allow_audio": True,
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


def create_default_profiles() -> None:
    """Update built-in defaults while preserving user profile edits."""
    profiles_dir = get_profiles_dir()
    for name, profile_data in _build_builtin_profiles().items():
        _update_default_profile(profiles_dir / f"{name}.json", profile_data)


def do_install(version: str, source_path: Path | None = None) -> None:
    """Initialize bui profiles and optionally install a standalone executable.

    When installed as a Python package via ``uv tool install``, console scripts
    (``bui``, ``bui-launch``, ``bui-manager``) are already managed by ``uv`` in
    ``~/.local/bin``; this function creates or refreshes built-in default
    profiles while preserving user edits.

    Args:
        version: Version string for display
        source_path: Optional standalone script path to copy to ~/.local/bin/bui
    """
    local_bin = Path.home() / ".local" / "bin"
    install_path = local_bin / "bui"

    if not is_local_bin_on_path():
        print("~/.local/bin is not on your PATH.")
        print("\nTo add it, add this line to your shell rc file (~/.bashrc, ~/.zshrc, etc.):")
        print('  export PATH="$HOME/.local/bin:$PATH"')
        print("\nThen restart your shell or run: source ~/.bashrc")
        sys.exit(1)

    if source_path is not None:
        local_bin.mkdir(parents=True, exist_ok=True)
        if not install_path.exists() or not source_path.samefile(install_path):
            shutil.copy2(source_path, install_path)
        install_path.chmod(0o755)
        print(f"Installed bui v{version} to {install_path}")
    else:
        print(f"Configured bui v{version}")

    # Create or refresh built-in default profiles
    create_default_profiles()


def get_latest_version() -> str | None:
    """Fetch the latest version tag from GitHub.

    Returns:
        Latest version string, or None if fetch fails
    """
    import json

    try:
        req = urllib.request.Request(
            BUI_API_URL, headers={"Accept": "application/vnd.github.v3+json"}
        )
        with urllib.request.urlopen(req, timeout=10) as response:
            data = json.loads(response.read().decode())
            return data.get("tag_name", "").lstrip("v")
    except Exception:
        return None


def do_update(current_version: str) -> None:
    """Upgrade bui via uv tool and refresh built-in profiles.

    Args:
        current_version: Currently installed version
    """
    if shutil.which("uv") is None:
        print("Error: 'uv' is required for self-update.", file=sys.stderr)
        print(f"Install uv, then run: uv tool install --force {BUI_REPO_URL}", file=sys.stderr)
        sys.exit(1)

    latest_version = get_latest_version()
    if latest_version:
        print(f"Upgrading bui ({current_version} -> v{latest_version}) via uv...")
    else:
        print("Upgrading bui via uv...")

    try:
        subprocess.run(["uv", "tool", "upgrade", BUI_PACKAGE_NAME], check=True)
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"Error upgrading via uv: {e}", file=sys.stderr)
        print(f"Try: uv tool install --force {BUI_REPO_URL}", file=sys.stderr)
        sys.exit(1)

    # Run the upgraded binary so the new version supplies its updated default profiles.
    bui_bin = shutil.which("bui") or str(get_install_path())
    try:
        subprocess.run([bui_bin, "--install"], check=True)
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"Error refreshing default profiles: {e}", file=sys.stderr)
        sys.exit(1)


def show_update_notice(current_version: str, new_version: str) -> None:
    """Display update available notice.

    Args:
        current_version: Current version string
        new_version: Available version string
    """
    msg1 = f"Update available: {current_version} -> {new_version}"
    msg2 = "Run 'bui --update' to install the latest version."
    width = max(len(msg1), len(msg2)) + 4
    print()
    print(f"┌{'─' * width}┐")
    print(f"│  {msg1.ljust(width - 2)}│")
    print(f"│  {msg2.ljust(width - 2)}│")
    print(f"└{'─' * width}┘")
    print()
