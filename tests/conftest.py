"""Shared fixtures for bubblewrap-tui tests."""

import os
from pathlib import Path

import pytest

from bui.core.model import (
    BoundDirectory,
    FilterMode,
    HostnameFilter,
    IPFilter,
    NetworkFilter,
    NetworkMode,
    OverlayConfig,
    PortForwarding,
    SandboxConfig,
)


@pytest.fixture(autouse=True)
def _disable_update_check_by_default(monkeypatch, tmp_path_factory):
    """Keep tests offline, deterministic, and isolated from host compartment locks, keyring, and runtime state."""
    iso_state = tmp_path_factory.mktemp("bui-xdg-state")
    iso_comps = tmp_path_factory.mktemp("bui-compartments-default")
    monkeypatch.setenv("BUI_NO_UPDATE_CHECK", "1")
    monkeypatch.setenv("XDG_STATE_HOME", str(iso_state))
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
    monkeypatch.setattr(
        "bui.core.compartments.secrets.dbus_probe._has_session_bus",
        lambda: bool(os.environ.get("DBUS_SESSION_BUS_ADDRESS")),
    )
    monkeypatch.setattr(
        "bui.core.compartments.model.BUI_COMPARTMENTS_DIR",
        iso_comps,
    )


@pytest.fixture
def fake_keyring(monkeypatch):
    """In-memory stand-in for host D-Bus Secret Service + ``secret-tool``."""
    from helpers.secrets import install_fake_keyring

    return install_fake_keyring(monkeypatch)


@pytest.fixture
def untrusted_config(tmp_path):
    """Load the real seeded default profile, not a hand-written profile fixture."""
    from bui.core.default_profiles import ensure_profiles_initialized
    from bui.core.profiles import Profile

    profiles_dir = tmp_path / "profiles"
    ensure_profiles_initialized(profiles_dir)
    config, warnings = Profile(profiles_dir / "untrusted.json").load(["true"])
    assert warnings == []
    return config


@pytest.fixture
def mock_env(monkeypatch):
    """Clean environment for testing."""
    # Clear environment variables that affect detection
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
    monkeypatch.delenv("XAUTHORITY", raising=False)


@pytest.fixture
def minimal_config():
    """SandboxConfig with command only (defaults for everything else)."""
    return SandboxConfig(command=["bash"])


@pytest.fixture
def full_config():
    """SandboxConfig with many options enabled for comprehensive testing."""
    config = SandboxConfig(
        command=["python", "script.py", "--arg"],
        bound_dirs=[
            BoundDirectory(path=Path("/home/user/documents"), readonly=True),
            BoundDirectory(path=Path("/home/user/workspace"), readonly=False),
        ],
        overlays=[
            OverlayConfig(source="/home/user/data", dest="/data", mode="tmpfs"),
            OverlayConfig(
                source="/home/user/persist",
                dest="/persist",
                mode="persistent",
                write_dir="/var/persist-writes",
            ),
        ],
        drop_caps={"CAP_NET_RAW", "CAP_SYS_ADMIN"},
    )
    # Configure environment
    config.environment.clear_env = True
    config.environment.keep_env_vars = {"PATH", "HOME"}
    config.environment.custom_env_vars = {"MY_VAR": "my_value"}

    # Configure hostname
    config.hostname.custom_hostname = "sandbox"

    # Configure VFS and system paths
    config.vfs.dev_mode = "minimal"
    config.vfs.mount_proc = True
    config.vfs.mount_tmp = True
    config.vfs.tmpfs_size = "100M"
    config.system_paths.bind_usr = True
    config.system_paths.bind_bin = True
    config.system_paths.bind_lib = True
    config.system_paths.bind_etc = False

    # Configure network
    config.network.share_net = True
    config.network.bind_resolv_conf = True
    config.network.bind_ssl_certs = True

    # Configure network filtering (mode=off so it doesn't change bwrap output)
    config.network.hostname_mode = "whitelist"
    config.network.hostname_hosts = ["github.com", "registry.npmjs.org"]
    config.network.expose_ports = [8080]
    config.network.host_ports = [5432, 6379]

    # Configure desktop
    config.desktop.allow_dbus = False
    config.desktop.allow_display = False
    config.desktop.bind_user_config = False

    # Configure user identity
    config.user.unshare_user = True
    config.user.uid = 1000
    config.user.gid = 1000

    # Configure namespace (without unshare_user - that's in user group now)
    config.namespace.unshare_pid = True
    config.namespace.unshare_ipc = True

    # Configure process
    config.process.die_with_parent = True
    config.process.new_session = True
    config.process.as_pid_1 = False
    config.process.chdir = "/home/user"

    return config


@pytest.fixture
def tmp_profile(tmp_path):
    """Temporary directory for profile files."""
    profile_dir = tmp_path / "profiles"
    profile_dir.mkdir()
    return profile_dir


@pytest.fixture
def bound_dir_readonly():
    """A readonly bound directory."""
    return BoundDirectory(path=Path("/home/user/documents"), readonly=True)


@pytest.fixture
def bound_dir_readwrite():
    """A read-write bound directory."""
    return BoundDirectory(path=Path("/tmp/workspace"), readonly=False)


@pytest.fixture
def overlay_tmpfs():
    """An empty tmpfs directory (no source needed)."""
    return OverlayConfig(source="", dest="/data", mode="tmpfs")


@pytest.fixture
def overlay_overlay():
    """An overlay with source (writable layer on existing dir, changes in RAM)."""
    return OverlayConfig(source="/home/user/data", dest="/data", mode="overlay")


@pytest.fixture
def overlay_persistent():
    """A persistent overlay configuration."""
    return OverlayConfig(
        source="/home/user/persist",
        dest="/persist",
        mode="persistent",
        write_dir="/var/persist-writes",
    )


@pytest.fixture
def network_filter_whitelist():
    """A NetworkFilter with whitelist mode."""
    return NetworkFilter(
        mode=NetworkMode.FILTER,
        hostname_filter=HostnameFilter(
            mode=FilterMode.WHITELIST,
            hosts=["github.com", "registry.npmjs.org"],
        ),
        ip_filter=IPFilter(
            mode=FilterMode.OFF,
            cidrs=[],
        ),
        port_forwarding=PortForwarding(host_ports=[5432, 6379]),
    )


@pytest.fixture
def network_filter_blacklist():
    """A NetworkFilter with blacklist mode."""
    return NetworkFilter(
        mode=NetworkMode.FILTER,
        hostname_filter=HostnameFilter(
            mode=FilterMode.OFF,
            hosts=[],
        ),
        ip_filter=IPFilter(
            mode=FilterMode.BLACKLIST,
            cidrs=["10.0.0.0/8", "192.168.0.0/16"],
        ),
    )


_UNEXPECTED_SKIPS: list[tuple[str, str]] = []


def _extract_skip_reason(report: pytest.TestReport) -> str:
    longrepr = report.longrepr
    if isinstance(longrepr, tuple) and len(longrepr) >= 3:
        return str(longrepr[2])
    return str(longrepr)


def _is_allowed_live_skip(nodeid: str, reason: str) -> bool:
    if os.environ.get("BUI_TEST_HOST_DNS") != "1":
        if (
            nodeid.endswith("::test_untrusted_with_host_dns_and_https")
            or "BUI_TEST_HOST_DNS=1" in reason
            or "BUI_TEST_HOST_DNS=0" in reason
        ):
            return True
    if (
        nodeid.endswith("::test_live_bwrap_gpu_sysfs_symlinks_resolve")
        and "no host GPU render node" in reason
    ):
        from bui.core.detection import find_gpu_paths

        if not find_gpu_paths()[0]:
            return True
    return False


def pytest_configure(config: pytest.Config) -> None:
    _UNEXPECTED_SKIPS.clear()


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    if os.environ.get("BUI_FAIL_ON_UNEXPECTED_SKIP") != "1":
        return
    if report.when not in ("setup", "call"):
        return
    if not report.skipped or getattr(report, "wasxfail", False):
        return
    reason = _extract_skip_reason(report)
    if not _is_allowed_live_skip(report.nodeid, reason):
        _UNEXPECTED_SKIPS.append((report.nodeid, reason))


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if os.environ.get("BUI_FAIL_ON_UNEXPECTED_SKIP") != "1":
        return
    if _UNEXPECTED_SKIPS and exitstatus == pytest.ExitCode.OK:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_terminal_summary(terminalreporter, exitstatus: int, config: pytest.Config) -> None:
    if os.environ.get("BUI_FAIL_ON_UNEXPECTED_SKIP") != "1" or not _UNEXPECTED_SKIPS:
        return
    terminalreporter.section("unexpected skips (BUI_FAIL_ON_UNEXPECTED_SKIP=1)")
    for nodeid, reason in _UNEXPECTED_SKIPS:
        terminalreporter.write_line(f"SKIPPED: {nodeid} ({reason})")
