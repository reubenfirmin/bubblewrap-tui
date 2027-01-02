"""Transparent first-run setup prompt and clean ``bui --uninstall`` (#261).

Since ``bui`` is distributed via PyPI (``uv tool install bubblewrap-tui``) where
wheels do not execute post-install hooks, first-run host setup runs explicitly on
the first interactive invocation of ``bui`` with a full file list and ``[Y/n]``
confirmation before writing anything. ``bui --uninstall`` previews and safely
removes all verified ``bui``-managed host artifacts (refusing symlinks and
unowned/unrelated files) and uninstalls or prints the uninstall command for the
installed package.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

from bui.core.compartments import Compartment, CompartmentError
from bui.core.compartments.secrets import (
    SecretsRecoveryState,
    detect_keyring_status,
    purge_compartment_keyring_secrets,
)
from bui.core.compartments.storage import (
    _load_compartment_unlocked,
    compartment_lock,
    compartments_inventory_lock,
)
from bui.core.default_profiles import build_starter_profiles, ensure_profiles_initialized
from bui.core.desktop.entries import (
    ensure_manager_desktop_entry,
    list_managed_desktop_entries,
)
from bui.core.desktop.media_policy import get_wireplumber_policy_paths
from bui.core.desktop.shims import SHIM_MARKER_PREFIX, list_shims
from bui.core.detection import RuntimeDirError, get_runtime_dir
from bui.core.fileutils import ensure_private_dir, write_text_atomic_replace
from bui.core.model.errors import BuiError
from bui.core.paths import (
    get_applications_dir,
    get_bin_dir,
    get_cache_dir,
    get_compartments_dir,
    get_config_dir,
    get_icons_dir,
    get_legacy_profiles_dir,
    get_policies_dir,
    get_state_dir,
    get_xdg_config_home,
    get_xdg_data_home,
)
from bui.core.primitives.fs_tree import open_dir_nofollow, safe_rmtree
from bui.core.runtime.cleanup import (
    DEFAULT_CLEANUP_MIN_AGE_SECONDS,
    _BUI_AUDIT_PROOF_FILES,
    _BUI_AUDIT_TMP_FILES,
    _BUI_DBUS_TMP_FILES,
    _BUI_NET_PROOF_FILES,
    _BUI_NET_TMP_FILES,
    _BUI_VFILES_PROOF_FILES,
    _BUI_VFILES_TMP_FILES,
    _GENERIC_TMP_FILES,
    _classify_bui_tmp_dir,
    _classify_bui_tmp_dir_with_stat,
    _is_bui_proof_tmp_entry,
    _is_recognized_tmp_entry,
    plan_temp_cleanup,
)
from bui.core.runtime.registry import (
    RegistryStateError,
    _validate_private_registry_subdir,
    list_running_instances,
)

SETUP_SENTINEL_NAME = ".setup-done"
DESKTOP_SENTINEL_NAME = ".desktop-installed"
UPDATE_OPTOUT_NAME = ".no-update-check"


class UninstallError(BuiError):
    """Raised when ``bui --uninstall`` must fail closed (e.g. live sandboxes or locked keyring)."""


@dataclass(frozen=True)
class HostPaths:
    """Resolved host directory roots for setup and uninstall operations."""

    home_dir: Path
    xdg_config_home: Path
    xdg_data_home: Path
    config_dir: Path
    policies_dir: Path
    legacy_profiles_dir: Path
    state_dir: Path
    compartments_dir: Path
    cache_dir: Path
    applications_dir: Path
    icons_dir: Path
    bin_dir: Path
    runtime_bui_dir: Path | None
    tmp_dir: Path

    @classmethod
    def resolve(
        cls,
        *,
        home_dir: Path | None = None,
        config_home: Path | None = None,
        state_home: Path | None = None,
        data_home: Path | None = None,
        cache_home: Path | None = None,
        runtime_dir: Path | None = None,
        tmp_dir: Path | None = None,
    ) -> HostPaths:
        eff_home = home_dir if home_dir is not None else Path.home()
        eff_cfg_home = config_home if config_home is not None else (
            eff_home / ".config" if home_dir is not None else get_xdg_config_home()
        )
        eff_data_home = data_home if data_home is not None else (
            eff_home / ".local" / "share" if home_dir is not None else get_xdg_data_home()
        )
        eff_state_home = state_home if state_home is not None else (
            eff_home / ".local" / "state" if home_dir is not None else get_state_dir().parent
        )
        eff_cache_home = cache_home if cache_home is not None else (
            eff_home / ".cache" if home_dir is not None else get_cache_dir().parent
        )

        cfg_dir = eff_cfg_home / "bui" if (home_dir is not None or config_home is not None) else get_config_dir()
        pol_dir = cfg_dir / "policies" if (home_dir is not None or config_home is not None) else get_policies_dir()
        leg_dir = cfg_dir / "profiles" if (home_dir is not None or config_home is not None) else get_legacy_profiles_dir()
        st_dir = eff_state_home / "bui" if (home_dir is not None or state_home is not None) else get_state_dir()
        comp_dir = st_dir / "compartments" if (home_dir is not None or state_home is not None) else get_compartments_dir()
        c_dir = eff_cache_home / "bui" if (home_dir is not None or cache_home is not None) else get_cache_dir()
        apps_dir = eff_data_home / "applications" if (home_dir is not None or data_home is not None) else get_applications_dir()
        ico_dir = eff_data_home / "icons" / "bui" if (home_dir is not None or data_home is not None) else get_icons_dir()
        b_dir = eff_home / ".local" / "bin" if home_dir is not None else get_bin_dir()

        rt_bui: Path | None
        if runtime_dir is not None:
            rt_bui = runtime_dir / "bui"
        elif home_dir is not None:
            rt_bui = None
        else:
            try:
                rt_bui = get_runtime_dir() / "bui"
            except RuntimeDirError:
                rt_bui = None

        eff_tmp = tmp_dir if tmp_dir is not None else Path(tempfile.gettempdir())
        return cls(
            home_dir=eff_home,
            xdg_config_home=eff_cfg_home,
            xdg_data_home=eff_data_home,
            config_dir=cfg_dir,
            policies_dir=pol_dir,
            legacy_profiles_dir=leg_dir,
            state_dir=st_dir,
            compartments_dir=comp_dir,
            cache_dir=c_dir,
            applications_dir=apps_dir,
            icons_dir=ico_dir,
            bin_dir=b_dir,
            runtime_bui_dir=rt_bui,
            tmp_dir=eff_tmp,
        )


@dataclass(frozen=True)
class VerifiedFileIdentity:
    """Confirmed file identity captured during uninstall planning and rechecked before unlink (#261)."""

    dev: int
    ino: int
    size: int
    mtime_ns: int
    sha256: str


_MAX_VALIDATED_FILE_BYTES = 2 * 1024 * 1024


def _read_owned_regular_file_verified(
    path: Path,
    my_uid: int,
    *,
    capture_bytes: bool = False,
    max_bytes: int = _MAX_VALIDATED_FILE_BYTES,
) -> tuple[VerifiedFileIdentity, bytes] | None:
    """Open ``path`` with ``O_NOFOLLOW``, verify regular file & UID, and hash its contents."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != my_uid:
            return None
        if capture_bytes and st.st_size > max_bytes:
            return None
        hasher = hashlib.sha256()
        buf = bytearray() if capture_bytes else None
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if capture_bytes and total > max_bytes:
                return None
            hasher.update(chunk)
            if buf is not None:
                buf.extend(chunk)
        ident = VerifiedFileIdentity(
            dev=st.st_dev,
            ino=st.st_ino,
            size=st.st_size,
            mtime_ns=st.st_mtime_ns,
            sha256=hasher.hexdigest(),
        )
        return ident, bytes(buf) if buf is not None else b""
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _is_owned_regular_file(path: Path, my_uid: int) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode) and st.st_uid == my_uid


def _is_owned_dir(path: Path, my_uid: int) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode) and st.st_uid == my_uid


def _owned_dir_dev_ino(path: Path, my_uid: int) -> tuple[int, int] | None:
    """Return ``(st_dev, st_ino)`` if ``path`` is an owned non-symlink directory, else None (#371)."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != my_uid:
        return None
    return (st.st_dev, st.st_ino)


_CONFIG_DIR_MARKERS: frozenset[str] = frozenset({"policies", "profiles", ".defaults"})
_CACHE_DIR_MARKERS: frozenset[str] = frozenset({"update_check.json", "update-check.json"})
_STATE_FILE_MARKERS: frozenset[str] = frozenset(
    {SETUP_SENTINEL_NAME, DESKTOP_SENTINEL_NAME, UPDATE_OPTOUT_NAME, "bui.log"}
)
_STATE_RUNTIME_SUBDIRS: frozenset[str] = frozenset({"running", "helpers", "tokens"})


def _verify_bui_managed_dir(
    path: Path,
    my_uid: int,
    kind: str,
) -> tuple[int, int] | None:
    """Verify ``path`` is a user-owned non-symlink dir containing positive ``bui`` artifact markers (#371).

    Prevents ``XDG_*`` pointing at an unrelated ``bui/`` directory from being
    recursively deleted during ``bui --uninstall``. Returns pinned ``(st_dev, st_ino)``
    on success or ``None`` if untrusted / lacking positive markers.
    """
    try:
        dir_fd = open_dir_nofollow(path)
    except OSError:
        return None

    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != my_uid:
            return None

        has_marker = False
        with os.scandir(dir_fd) as it:
            for entry in it:
                try:
                    est = os.lstat(entry.name, dir_fd=dir_fd)
                except OSError:
                    continue
                if stat.S_ISLNK(est.st_mode) or est.st_uid != my_uid:
                    continue
                name = entry.name
                if kind == "config":
                    if stat.S_ISDIR(est.st_mode) and name in _CONFIG_DIR_MARKERS:
                        has_marker = True
                        break
                elif kind == "cache":
                    if stat.S_ISREG(est.st_mode) and name in _CACHE_DIR_MARKERS:
                        has_marker = True
                        break
                elif kind == "icons":
                    if (
                        stat.S_ISREG(est.st_mode)
                        and name.startswith("bui-")
                        and name.endswith((".png", ".svg"))
                    ):
                        has_marker = True
                        break
                elif kind == "state":
                    if stat.S_ISREG(est.st_mode) and name in _STATE_FILE_MARKERS:
                        has_marker = True
                        break
                    if stat.S_ISDIR(est.st_mode) and name == "compartments":
                        has_marker = True
                        break
                    if stat.S_ISDIR(est.st_mode) and name == "runtime":
                        try:
                            rt_fd = os.open(
                                name,
                                os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0),
                                dir_fd=dir_fd,
                            )
                        except OSError:
                            continue
                        try:
                            with os.scandir(rt_fd) as rt_it:
                                for rt_entry in rt_it:
                                    if rt_entry.name in _STATE_RUNTIME_SUBDIRS:
                                        try:
                                            rst = os.lstat(rt_entry.name, dir_fd=rt_fd)
                                        except OSError:
                                            continue
                                        if (
                                            stat.S_ISDIR(rst.st_mode)
                                            and not stat.S_ISLNK(rst.st_mode)
                                            and rst.st_uid == my_uid
                                        ):
                                            has_marker = True
                                            break
                        finally:
                            os.close(rt_fd)
                        if has_marker:
                            break
        if not has_marker:
            return None
        return (st.st_dev, st.st_ino)
    except OSError:
        return None
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


def _is_bui_manager_desktop_bytes(data: bytes) -> bool:
    text = data.decode("utf-8", errors="replace")
    return "Name=bui Compartment Manager" in text and "Exec=" in text and "bui" in text


def _is_bui_managed_desktop_bytes(data: bytes) -> bool:
    text = data.decode("utf-8", errors="replace")
    in_main = False
    seen_main = False
    owners: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            if sec == "Desktop Entry":
                if seen_main:
                    return False
                seen_main = True
                in_main = True
            else:
                in_main = False
            continue
        if in_main and "=" in raw_line:
            key, val = raw_line.split("=", 1)
            if key.strip() == "X-Bui-Compartment":
                owners.append(val.strip())
    return seen_main and len(owners) == 1 and bool(owners[0])


def _is_bui_shim_bytes(data: bytes) -> bool:
    head = data[:512].decode("utf-8", errors="ignore")
    if SHIM_MARKER_PREFIX not in head:
        return False
    text = data.decode("utf-8", errors="replace")
    for line in text.splitlines():
        if line.startswith(SHIM_MARKER_PREFIX):
            rest = line[len(SHIM_MARKER_PREFIX) :].strip()
            try:
                tokens = shlex.split(rest)
            except ValueError:
                return False
            meta: dict[str, str] = {}
            for part in tokens:
                if "=" in part:
                    k, v = part.split("=", 1)
                    meta[k] = v
            return bool(meta.get("compartment"))
    return False


def _is_bui_wireplumber_bytes(data: bytes) -> bool:
    head = data[:512].decode("utf-8", errors="replace")
    return "Managed by bui" in head


def _is_bui_manager_desktop_file(path: Path, my_uid: int) -> bool:
    verified = _read_owned_regular_file_verified(path, my_uid, capture_bytes=True)
    return verified is not None and _is_bui_manager_desktop_bytes(verified[1])


def _is_bui_wireplumber_file(path: Path, my_uid: int) -> bool:
    verified = _read_owned_regular_file_verified(path, my_uid, capture_bytes=True)
    return verified is not None and _is_bui_wireplumber_bytes(verified[1])


# ---------------------------------------------------------------------------
# First-run transparent setup prompt
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SetupPlan:
    """Exact minimal host paths to be created on first interactive run."""

    policies_dir: Path
    starter_policy_files: tuple[Path, ...]
    defaults_dir: Path
    defaults_files: tuple[Path, ...]
    defaults_stamp: Path
    desktop_entry: Path | None
    desktop_sentinel: Path | None
    setup_sentinel: Path

    @property
    def planned_files(self) -> tuple[Path, ...]:
        """Exact regular files written by first-run setup."""
        items: list[Path] = [
            *self.starter_policy_files,
            *self.defaults_files,
            self.defaults_stamp,
        ]
        if self.desktop_entry is not None:
            items.append(self.desktop_entry)
        if self.desktop_sentinel is not None:
            items.append(self.desktop_sentinel)
        items.append(self.setup_sentinel)
        return tuple(items)

    @property
    def planned_paths(self) -> list[Path]:
        items: list[Path] = [
            self.policies_dir,
            *self.starter_policy_files,
            self.defaults_dir,
            *self.defaults_files,
            self.defaults_stamp,
        ]
        if self.desktop_entry is not None:
            items.append(self.desktop_entry)
        if self.desktop_sentinel is not None:
            items.append(self.desktop_sentinel)
        items.append(self.setup_sentinel)
        return items


def is_first_run_setup_needed(paths: HostPaths) -> bool:
    """Return True if ``bui`` has never initialized host config/state on this account."""
    if (paths.state_dir / SETUP_SENTINEL_NAME).exists():
        return False
    if (paths.state_dir / DESKTOP_SENTINEL_NAME).exists():
        return False
    if paths.policies_dir.exists() or paths.legacy_profiles_dir.exists():
        return False
    return True


def plan_first_run_setup(paths: HostPaths) -> SetupPlan:
    """Compute the exact minimal list of host files created during first-run setup."""
    starter_names = sorted(build_starter_profiles())
    starter_files = tuple(paths.policies_dir / f"{name}.json" for name in starter_names)
    defaults_dir = paths.policies_dir / ".defaults"
    defaults_files = tuple(defaults_dir / f"{name}.json" for name in starter_names)
    defaults_stamp = defaults_dir / ".stamp"
    has_desktop = (paths.home_dir / "Desktop").is_dir()
    desktop_entry = paths.applications_dir / "bui.desktop" if has_desktop else None
    desktop_sentinel = paths.state_dir / DESKTOP_SENTINEL_NAME if has_desktop else None
    return SetupPlan(
        policies_dir=paths.policies_dir,
        starter_policy_files=starter_files,
        defaults_dir=defaults_dir,
        defaults_files=defaults_files,
        defaults_stamp=defaults_stamp,
        desktop_entry=desktop_entry,
        desktop_sentinel=desktop_sentinel,
        setup_sentinel=paths.state_dir / SETUP_SENTINEL_NAME,
    )


def format_first_run_setup_summary(plan: SetupPlan, paths: HostPaths) -> str:
    """Render a transparent human-readable summary of first-run host writes."""
    lines = [
        "bui first-run setup — host files to be created:",
        f"  Starter policies ({len(plan.starter_policy_files)} files):",
    ]
    for pf in plan.starter_policy_files:
        lines.append(f"    - {pf}")
    lines.append("  Upgrade-merge baselines:")
    for df in plan.defaults_files:
        lines.append(f"    - {df}")
    lines.append(f"    - {plan.defaults_stamp}")
    if plan.desktop_entry is not None:
        lines.append("  Desktop menu launcher & marker:")
        lines.append(f"    - {plan.desktop_entry}")
        if plan.desktop_sentinel is not None:
            lines.append(f"    - {plan.desktop_sentinel}")
    lines.append("  Setup marker:")
    lines.append(f"    - {plan.setup_sentinel}")
    lines.extend([
        "",
        "Not copied upfront:",
        f"  - Compartment homes ({paths.compartments_dir}/) and cache ({paths.cache_dir}/) are created only on demand.",
        "  - WirePlumber media policy is only installed if you explicitly run `bui media setup`.",
        "",
        "Network update check:",
        "  - bui checks GitHub Releases once per 24 hours for newer versions (metadata only; no telemetry).",
        "  - You can opt out persistently below or anytime via BUI_NO_UPDATE_CHECK=1.",
        "",
        "Clean removal: run `bui --uninstall` at any time to preview and remove all bui-managed host files.",
    ])
    return "\n".join(lines)


def _is_interactive_tty() -> bool:
    """Return True when both stdin and stdout are attached to a terminal."""
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except Exception:
        return False


def _default_is_tty() -> bool:
    return _is_interactive_tty()


def _prompt_on_stream(prompt_text: str, stream: TextIO) -> str:
    """Write ``prompt_text`` to ``stream`` and read a response line from stdin (#300)."""
    stream.write(prompt_text)
    stream.flush()
    line = sys.stdin.readline()
    if line == "":
        raise EOFError
    return line.rstrip("\r\n")


def maybe_run_first_run_setup(
    *,
    paths: HostPaths | None = None,
    assume_yes: bool = False,
    machine_readable: bool = False,
    is_tty_fn: Callable[[], bool] | None = None,
    input_fn: Callable[[str], str] | None = None,
    output_fn: Callable[[str], None] | None = None,
) -> bool:
    """Run transparent first-run setup if needed.

    When ``machine_readable=True`` (e.g., ``--json`` CLI commands), setup
    summaries, consent prompts, and cancellation notices are routed to
    ``sys.stderr`` so ``sys.stdout`` remains strictly parseable machine output
    on both fresh and initialized hosts (#300).

    Returns:
        ``True`` to continue launching ``bui``; ``False`` if the user declined
        setup (in which case zero host files are written).
    """
    eff_paths = paths if paths is not None else HostPaths.resolve()
    if not is_first_run_setup_needed(eff_paths):
        return True

    tty_check = is_tty_fn if is_tty_fn is not None else _is_interactive_tty
    if not assume_yes and not tty_check():
        # Non-interactive / script / test invocation: do not block on stdin.
        return True

    target_stream = sys.stderr if machine_readable else sys.stdout
    out = output_fn if output_fn is not None else (lambda msg: print(msg, file=target_stream))
    if input_fn is not None:
        prompt = input_fn
    elif machine_readable:
        prompt = lambda text: _prompt_on_stream(text, sys.stderr)
    else:
        prompt = input

    plan = plan_first_run_setup(eff_paths)
    out(format_first_run_setup_summary(plan, eff_paths))

    opt_out_updates = False
    if not assume_yes:
        try:
            answer = prompt("Proceed? [Y/n] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            out("\nSetup cancelled — no host files were written.")
            return False
        if answer not in ("", "y", "yes"):
            out("Setup cancelled — no host files were written.")
            return False
        try:
            upd_ans = prompt("Enable daily GitHub release update checks? [Y/n] ").strip().lower()
        except (EOFError, StopIteration):
            upd_ans = ""
        except KeyboardInterrupt:
            out("\nSetup cancelled — no host files were written.")
            return False
        if upd_ans in ("n", "no"):
            opt_out_updates = True

    ensure_profiles_initialized(eff_paths.policies_dir)
    if plan.desktop_entry is not None:
        ensure_manager_desktop_entry(
            home_dir=eff_paths.home_dir,
            applications_dir=eff_paths.applications_dir,
            state_dir=eff_paths.state_dir,
        )
    ensure_private_dir(eff_paths.state_dir)
    write_text_atomic_replace(eff_paths.state_dir / SETUP_SENTINEL_NAME, "ok\n", 0o600)
    if opt_out_updates:
        write_text_atomic_replace(eff_paths.state_dir / UPDATE_OPTOUT_NAME, "1\n", 0o600)
    return True


# ---------------------------------------------------------------------------
# Clean bui --uninstall
# ---------------------------------------------------------------------------

@dataclass
class UninstallPlan:
    """Categorized preview of all verified ``bui``-managed host artifacts."""

    keep_data: bool = False
    manager_desktop_entry: Path | None = None
    managed_desktop_entries: list[Path] = field(default_factory=list)
    icons_dir: Path | None = None
    managed_shims: list[Path] = field(default_factory=list)
    wireplumber_files: list[Path] = field(default_factory=list)
    config_dir: Path | None = None
    cache_dir: Path | None = None
    state_dir: Path | None = None
    state_non_data_files: list[Path] = field(default_factory=list)
    runtime_dir: Path | None = None
    tmp_dirs: list[Path] = field(default_factory=list)
    preserved_audit_dirs: list[Path] = field(default_factory=list)
    compartments_to_remove: list[Compartment] = field(default_factory=list)
    keyring_compartments: list[Compartment] = field(default_factory=list)
    skipped_untrusted: list[Path] = field(default_factory=list)
    file_identities: dict[Path, VerifiedFileIdentity] = field(default_factory=dict)
    dir_identities: dict[Path, tuple[int, int]] = field(default_factory=dict)

    def has_anything_to_remove(self) -> bool:
        return bool(
            self.manager_desktop_entry
            or self.managed_desktop_entries
            or self.icons_dir
            or self.managed_shims
            or self.wireplumber_files
            or self.config_dir
            or self.cache_dir
            or self.state_dir
            or self.state_non_data_files
            or self.runtime_dir
            or self.tmp_dirs
        )


@dataclass(frozen=True)
class PackageRemovalAction:
    """Shared package-removal decision used by both uninstall preview and execution (#286)."""

    install_kind: str
    auto_cmd: tuple[str, ...] | None
    manual_hint: str
    uninstall_package: bool = True

    @property
    def will_run_automatically(self) -> bool:
        """True iff package removal is enabled and a runnable command is available."""
        return bool(self.uninstall_package and self.auto_cmd)

    def format_preview_line(self) -> str | None:
        if self.will_run_automatically:
            cmd_str = shlex.join(self.auto_cmd) if self.auto_cmd else self.manual_hint
            return f"Package removal: will run `{cmd_str}` after cleanup."
        if not self.uninstall_package:
            if self.manual_hint:
                return f"Package removal: disabled (manual removal if desired: {self.manual_hint})"
            return "Package removal: disabled."
        if self.install_kind == "uv-tool":
            return (
                "Package removal: manual removal required (`uv` not found on PATH); "
                f"after cleanup, run: {self.manual_hint}"
            )
        if self.manual_hint:
            return f"Package removal: manual removal required; after cleanup, run: {self.manual_hint}"
        return None


def resolve_package_removal(
    *,
    executable: str | Path | None = None,
    uninstall_package: bool = True,
) -> PackageRemovalAction:
    """Resolve the package-removal plan shared by preview and confirmed uninstall (#286)."""
    install_kind, auto_pkg_cmd, install_hint = detect_install_method(executable=executable)
    runnable = tuple(auto_pkg_cmd) if (uninstall_package and auto_pkg_cmd) else None
    return PackageRemovalAction(
        install_kind=install_kind,
        auto_cmd=runnable,
        manual_hint=install_hint,
        uninstall_package=uninstall_package,
    )


def detect_install_method(executable: str | Path | None = None) -> tuple[str, list[str] | None, str]:
    """Detect how ``bui`` was installed without breaking symlinked tool venvs (#261).

    Returns ``(kind, auto_cmd_or_none, human_instruction)`` where ``kind`` is
    one of ``'uv-tool'``, ``'pipx'``, or ``'other'``.
    """
    raw_exe = executable if executable is not None else sys.executable
    candidates = [
        os.path.abspath(str(raw_exe)).replace("\\", "/"),
        str(Path(raw_exe).resolve()).replace("\\", "/"),
    ]
    if executable is None and sys.prefix:
        candidates.append(os.path.abspath(sys.prefix).replace("\\", "/") + "/")

    for norm in candidates:
        if "/uv/tools/bubblewrap-tui/" in norm:
            uv_bin = shutil.which("uv")
            cmd = [uv_bin, "tool", "uninstall", "bubblewrap-tui"] if uv_bin else None
            return "uv-tool", cmd, "uv tool uninstall bubblewrap-tui"
        if "/pipx/venvs/bubblewrap-tui/" in norm:
            return "pipx", None, "pipx uninstall bubblewrap-tui"
    return "other", None, "uv tool uninstall bubblewrap-tui   (or: pip uninstall bubblewrap-tui)"


def _check_no_live_sandboxes_strict_readonly(
    eff_paths: HostPaths,
    *,
    using_default_host_paths: bool,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
) -> None:
    """Strictly verify no sandboxes are running across ALL registry locations without writing (#261)."""
    live_by_id: dict[str, str] = {}

    if running_dir is not None:
        candidate_dirs = [running_dir]
        check_via_default = False
    elif using_default_host_paths:
        candidate_dirs = []
        check_via_default = True
    else:
        candidate_dirs = []
        seen: set[Path] = set()
        if eff_paths.runtime_bui_dir is not None:
            rt_running = eff_paths.runtime_bui_dir / "running"
            candidate_dirs.append(rt_running)
            seen.add(rt_running)
        for fallback in (
            eff_paths.state_dir / "runtime" / "running",
            eff_paths.state_dir / "running",
        ):
            if fallback not in seen:
                seen.add(fallback)
                candidate_dirs.append(fallback)
        check_via_default = False

    try:
        if check_via_default:
            for inst in list_running_instances(
                prune_stale=False,
                strict=True,
                running_dir=None,
                proc_root=proc_root,
            ):
                live_by_id[inst.instance_id] = inst.compartment or inst.instance_id
        else:
            if running_dir is None:
                if eff_paths.runtime_bui_dir is not None and os.path.lexists(eff_paths.runtime_bui_dir):
                    _validate_private_registry_subdir(eff_paths.runtime_bui_dir)
                if os.path.lexists(eff_paths.state_dir):
                    st_state = os.lstat(eff_paths.state_dir)
                    if (
                        stat.S_ISLNK(st_state.st_mode)
                        or not stat.S_ISDIR(st_state.st_mode)
                        or st_state.st_uid != os.getuid()
                    ):
                        raise RegistryStateError(
                            f"Untrusted state directory for runtime registry check: {eff_paths.state_dir}"
                        )
                state_rt = eff_paths.state_dir / "runtime"
                if os.path.lexists(state_rt):
                    _validate_private_registry_subdir(state_rt)
            for rdir in candidate_dirs:
                if os.path.lexists(rdir):
                    _validate_private_registry_subdir(rdir)
                for inst in list_running_instances(
                    prune_stale=False,
                    strict=True,
                    running_dir=rdir,
                    proc_root=proc_root,
                ):
                    live_by_id[inst.instance_id] = inst.compartment or inst.instance_id
    except (RegistryStateError, OSError, ValueError) as e:
        raise UninstallError(
            f"Cannot verify running sandbox instances ({e}); refusing to uninstall."
        ) from e

    if live_by_id:
        ids = ", ".join(list(live_by_id.values())[:5])
        raise UninstallError(
            f"{len(live_by_id)} sandbox instance(s) are still running ({ids}). "
            "Stop them first (`bui ps` / `bui kill`) before running `bui --uninstall`."
        )


def _scan_compartments_strict_readonly(
    compartments_dir: Path,
    my_uid: int,
) -> list[Compartment]:
    """Read-only, fail-closed compartment inventory for uninstall (#261).

    Never migrates metadata or creates lock files during preview/refusal.
    Refuses incomplete, unreadable, corrupt, or untrusted compartment entries
    so state deletion cannot silently abandon keyring secrets.
    """
    compartments: list[Compartment] = []
    try:
        with os.scandir(compartments_dir) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError as e:
        raise UninstallError(
            f"Cannot read compartment inventory under {compartments_dir} ({e}); "
            "refusing to uninstall state data (use `--keep-data` to preserve it)."
        ) from e

    for entry in entries:
        entry_path = Path(entry.path)
        if entry.name == ".locks":
            continue
        if entry.name.startswith("."):
            raise UninstallError(
                f"Unexpected hidden entry in compartment inventory ({entry_path}); "
                "refusing to uninstall state data (inspect it or use `--keep-data`)."
            )
        try:
            st = os.lstat(entry_path)
        except OSError as e:
            raise UninstallError(
                f"Cannot inspect compartment entry {entry_path} ({e}); "
                "refusing to uninstall state data."
            ) from e
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != my_uid:
            raise UninstallError(
                f"Untrusted or non-directory compartment entry {entry_path}; "
                "refusing to uninstall state data (inspect it or use `--keep-data`)."
            )
        meta_path = entry_path / "compartment.json"
        if not os.path.lexists(meta_path):
            raise UninstallError(
                f"Incomplete compartment '{entry.name}' (missing {meta_path}); "
                "refusing to uninstall state data so secrets cannot be orphaned "
                "(inspect it or use `--keep-data`)."
            )
        try:
            comp, _needs_mig = _load_compartment_unlocked(
                entry.name,
                base_dir=compartments_dir,
                migrate_media_id=False,
            )
        except (CompartmentError, OSError, ValueError) as e:
            raise UninstallError(
                f"Unreadable or corrupt compartment '{entry.name}' ({e}); "
                "refusing to uninstall state data (inspect it or use `--keep-data`)."
            ) from e
        compartments.append(comp)

    return compartments


def _path_identity_and_ancestors(
    path: Path,
) -> tuple[Path, tuple[int, int] | None, set[tuple[int, int]]]:
    """Return ``(realpath, exact_dev_ino_or_none, ancestor_dev_inos)`` for ``path`` (#289)."""
    resolved = Path(os.path.realpath(path))
    exact_id: tuple[int, int] | None = None
    ancestors: set[tuple[int, int]] = set()
    cur = resolved
    while True:
        try:
            st = os.stat(cur)
        except OSError:
            st = None
        if st is not None:
            dev_ino = (st.st_dev, st.st_ino)
            if cur == resolved:
                exact_id = dev_ino
            ancestors.add(dev_ino)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return resolved, exact_id, ancestors


def _format_path_with_alias(orig: Path, resolved: Path) -> str:
    if resolved != orig:
        return f"{orig} -> {resolved}"
    return str(orig)


def _find_keep_data_conflicts(plan: UninstallPlan, eff_paths: HostPaths) -> list[str]:
    """Detect planned removal targets that overlap retained compartment data under ``--keep-data`` (#289).

    Checks canonicalized realpaths and ``(st_dev, st_ino)`` ancestor chains so
    shared roots, nested paths in either direction, and symlink/filesystem
    aliases are all caught before any deletion occurs.
    """
    if not plan.keep_data:
        return []

    comp_orig = eff_paths.compartments_dir
    comp_res, comp_id, comp_anc = _path_identity_and_ancestors(comp_orig)
    state_orig = eff_paths.state_dir
    state_res, state_id, state_anc = _path_identity_and_ancestors(state_orig)

    conflicts: list[str] = []

    recursive_targets: list[tuple[str, Path]] = []
    if plan.config_dir is not None:
        recursive_targets.append(("config_dir", plan.config_dir))
    if plan.cache_dir is not None:
        recursive_targets.append(("cache_dir", plan.cache_dir))
    if plan.runtime_dir is not None:
        recursive_targets.append(("runtime_dir", plan.runtime_dir))
    if plan.icons_dir is not None:
        recursive_targets.append(("icons_dir", plan.icons_dir))
    if plan.state_dir is not None:
        recursive_targets.append(("state_dir", plan.state_dir))
    for tmp_dir in plan.tmp_dirs:
        recursive_targets.append(("tmp_dir", tmp_dir))

    for label, target in recursive_targets:
        t_res, t_id, t_anc = _path_identity_and_ancestors(target)
        t_desc = f"{label} ({_format_path_with_alias(target, t_res)})"
        comp_desc = f"compartments_dir ({_format_path_with_alias(comp_orig, comp_res)})"
        state_desc = f"state_dir ({_format_path_with_alias(state_orig, state_res)})"

        covers_comp = (
            t_res == comp_res
            or t_res in comp_res.parents
            or (t_id is not None and t_id in comp_anc)
        )
        inside_comp = (
            comp_res in t_res.parents
            or (comp_id is not None and comp_id in t_anc and t_id != comp_id)
        )
        covers_state = (
            t_res == state_res
            or t_res in state_res.parents
            or (t_id is not None and t_id in state_anc)
        )

        if covers_comp and covers_state:
            conflicts.append(f"{t_desc} overlaps retained {comp_desc} and {state_desc}")
        elif covers_comp:
            conflicts.append(f"{t_desc} overlaps retained {comp_desc}")
        elif inside_comp:
            conflicts.append(f"{t_desc} is inside retained {comp_desc}")
        elif covers_state:
            conflicts.append(f"{t_desc} overlaps retained {state_desc}")

    file_targets: list[tuple[str, Path]] = []
    if plan.manager_desktop_entry is not None:
        file_targets.append(("manager_desktop_entry", plan.manager_desktop_entry))
    for p in plan.managed_desktop_entries:
        file_targets.append(("managed_desktop_entry", p))
    for p in plan.managed_shims:
        file_targets.append(("managed_shim", p))
    for p in plan.wireplumber_files:
        file_targets.append(("wireplumber_file", p))
    for p in plan.state_non_data_files:
        file_targets.append(("state_marker", p))

    for label, target in file_targets:
        f_res, _f_id, f_anc = _path_identity_and_ancestors(target)
        in_comp = (
            f_res == comp_res
            or comp_res in f_res.parents
            or (comp_id is not None and comp_id in f_anc)
        )
        if in_comp:
            f_desc = f"{label} ({_format_path_with_alias(target, f_res)})"
            comp_desc = f"compartments_dir ({_format_path_with_alias(comp_orig, comp_res)})"
            conflicts.append(f"{f_desc} is inside retained {comp_desc}")

    return conflicts


def _check_keep_data_conflicts_or_raise(plan: UninstallPlan, eff_paths: HostPaths) -> None:
    """Fail closed if any planned ``--keep-data`` removal overlaps retained compartment data (#289)."""
    conflicts = _find_keep_data_conflicts(plan, eff_paths)
    if conflicts:
        bullet_list = "\n".join(f"  - {c}" for c in conflicts)
        raise UninstallError(
            "Refusing to uninstall with --keep-data because planned removal path(s) "
            f"overlap retained compartment data:\n{bullet_list}\n"
            "Separate the overlapping XDG directories before retrying so compartment homes are preserved."
        )


def plan_uninstall(
    *,
    paths: HostPaths | None = None,
    keep_data: bool = False,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    min_age_seconds: float = DEFAULT_CLEANUP_MIN_AGE_SECONDS,
) -> UninstallPlan:
    """Scan and verify all ``bui``-managed host artifacts to remove without writing.

    Fails closed via :class:`UninstallError` if live sandboxes are running,
    registry state cannot be read safely, or compartment inventory is incomplete.
    """
    using_default_paths = paths is None
    eff_paths = paths if paths is not None else HostPaths.resolve()
    my_uid = os.getuid()
    plan = UninstallPlan(keep_data=keep_data)

    # 1. Fail closed if any sandbox is still running across ALL registry locations (read-only)
    _check_no_live_sandboxes_strict_readonly(
        eff_paths,
        using_default_host_paths=using_default_paths,
        running_dir=running_dir,
        proc_root=proc_root,
    )

    # 2. Manager bui.desktop
    mgr_desktop = eff_paths.applications_dir / "bui.desktop"
    if os.path.lexists(mgr_desktop):
        verified = _read_owned_regular_file_verified(mgr_desktop, my_uid, capture_bytes=True)
        if verified is not None and _is_bui_manager_desktop_bytes(verified[1]):
            plan.manager_desktop_entry = mgr_desktop
            plan.file_identities[mgr_desktop] = verified[0]
        else:
            plan.skipped_untrusted.append(mgr_desktop)

    # 3. Managed compartment .desktop entries + bui icons dir
    if _is_owned_dir(eff_paths.applications_dir, my_uid):
        for entry in list_managed_desktop_entries(applications_dir=eff_paths.applications_dir):
            verified = _read_owned_regular_file_verified(entry.path, my_uid, capture_bytes=True)
            if verified is not None and _is_bui_managed_desktop_bytes(verified[1]):
                plan.managed_desktop_entries.append(entry.path)
                plan.file_identities[entry.path] = verified[0]
            else:
                plan.skipped_untrusted.append(entry.path)

    if os.path.lexists(eff_paths.icons_dir):
        icons_dev_ino = _verify_bui_managed_dir(eff_paths.icons_dir, my_uid, "icons")
        if icons_dev_ino is not None:
            plan.icons_dir = eff_paths.icons_dir
            plan.dir_identities[eff_paths.icons_dir] = icons_dev_ino
        else:
            plan.skipped_untrusted.append(eff_paths.icons_dir)

    # 4. Managed CLI shims in ~/.local/bin (strictly verified header, non-symlink, user-owned)
    if _is_owned_dir(eff_paths.bin_dir, my_uid):
        for shim in list_shims(bin_dir=eff_paths.bin_dir):
            verified = _read_owned_regular_file_verified(shim.path, my_uid, capture_bytes=True)
            if verified is not None and _is_bui_shim_bytes(verified[1]):
                plan.managed_shims.append(shim.path)
                plan.file_identities[shim.path] = verified[0]
            else:
                plan.skipped_untrusted.append(shim.path)

    # 5. Optional WirePlumber media policy files
    wp_conf, wp_lua = get_wireplumber_policy_paths(
        config_home=eff_paths.xdg_config_home,
        data_home=eff_paths.xdg_data_home,
    )
    for wp_file in (wp_conf, wp_lua):
        if os.path.lexists(wp_file):
            verified = _read_owned_regular_file_verified(wp_file, my_uid, capture_bytes=True)
            if verified is not None and _is_bui_wireplumber_bytes(verified[1]):
                plan.wireplumber_files.append(wp_file)
                plan.file_identities[wp_file] = verified[0]
            else:
                plan.skipped_untrusted.append(wp_file)

    # 6. Config & cache directories (require positive bui artifact markers, #371)
    for attr_name, kind, dir_path in (
        ("config_dir", "config", eff_paths.config_dir),
        ("cache_dir", "cache", eff_paths.cache_dir),
    ):
        if os.path.lexists(dir_path):
            dev_ino = _verify_bui_managed_dir(dir_path, my_uid, kind)
            if dev_ino is not None:
                setattr(plan, attr_name, dir_path)
                plan.dir_identities[dir_path] = dev_ino
            else:
                plan.skipped_untrusted.append(dir_path)

    # 7. State directory & compartments (strict read-only inventory + positive bui marker check, #371)
    if os.path.lexists(eff_paths.state_dir):
        if not _is_owned_dir(eff_paths.state_dir, my_uid):
            plan.skipped_untrusted.append(eff_paths.state_dir)
        elif keep_data:
            for fname in (SETUP_SENTINEL_NAME, DESKTOP_SENTINEL_NAME, UPDATE_OPTOUT_NAME, "bui.log"):
                cand = eff_paths.state_dir / fname
                verified = _read_owned_regular_file_verified(cand, my_uid, capture_bytes=False)
                if verified is not None:
                    plan.state_non_data_files.append(cand)
                    plan.file_identities[cand] = verified[0]
        else:
            state_dev_ino = _verify_bui_managed_dir(eff_paths.state_dir, my_uid, "state")
            if state_dev_ino is None:
                plan.skipped_untrusted.append(eff_paths.state_dir)
            else:
                if os.path.lexists(eff_paths.compartments_dir):
                    if not _is_owned_dir(eff_paths.compartments_dir, my_uid):
                        raise UninstallError(
                            f"Untrusted compartments directory {eff_paths.compartments_dir}; "
                            "refusing to uninstall state data (use `--keep-data` to preserve it)."
                        )
                    comps = _scan_compartments_strict_readonly(eff_paths.compartments_dir, my_uid)
                    plan.compartments_to_remove.extend(comps)
                    for comp in comps:
                        if SecretsRecoveryState.needs_destroy_purge(comp):
                            plan.keyring_compartments.append(comp)
                plan.state_dir = eff_paths.state_dir
                plan.dir_identities[eff_paths.state_dir] = state_dev_ino

    # 8. Runtime & temporary directories (shared planner ensures agreement with bui --clean, #308, #314)
    helper_roots: list[Path] = []
    if eff_paths.runtime_bui_dir is not None:
        rt_helpers = eff_paths.runtime_bui_dir / "helpers"
        if _is_owned_dir(rt_helpers, my_uid):
            helper_roots.append(rt_helpers)
    state_helpers = eff_paths.state_dir / "runtime" / "helpers"
    if _is_owned_dir(state_helpers, my_uid):
        helper_roots.append(state_helpers)

    eff_running_dir = running_dir
    if eff_running_dir is None and not using_default_paths:
        if eff_paths.runtime_bui_dir is not None and _is_owned_dir(
            eff_paths.runtime_bui_dir / "running", my_uid
        ):
            eff_running_dir = eff_paths.runtime_bui_dir / "running"
        else:
            eff_running_dir = eff_paths.state_dir / "runtime" / "running"

    tmp_plan = plan_temp_cleanup(
        tmp_dir=eff_paths.tmp_dir,
        running_dir=eff_running_dir,
        proc_root=proc_root,
        min_age_seconds=min_age_seconds,
        extra_helper_dirs=helper_roots,
    )
    plan.tmp_dirs.extend(tmp_plan.to_remove)
    for tmp_p in tmp_plan.to_remove:
        ident = tmp_plan.to_remove_identities.get(tmp_p)
        if ident is not None:
            plan.dir_identities[tmp_p] = ident
    plan.preserved_audit_dirs.extend(tmp_plan.audit_retained)
    plan.skipped_untrusted.extend(tmp_plan.untrusted)

    if eff_paths.runtime_bui_dir is not None and os.path.lexists(eff_paths.runtime_bui_dir):
        rt_dev_ino = _owned_dir_dev_ino(eff_paths.runtime_bui_dir, my_uid)
        if rt_dev_ino is not None:
            has_retained_in_runtime = any(
                p.is_relative_to(eff_paths.runtime_bui_dir)
                for p in (*tmp_plan.audit_retained, *tmp_plan.active_retained)
            )
            if not has_retained_in_runtime:
                plan.runtime_dir = eff_paths.runtime_bui_dir
                plan.dir_identities[eff_paths.runtime_bui_dir] = rt_dev_ino
                pruned_tmp = [
                    p for p in plan.tmp_dirs if p.is_relative_to(eff_paths.runtime_bui_dir)
                ]
                for p in pruned_tmp:
                    plan.dir_identities.pop(p, None)
                plan.tmp_dirs = [
                    p for p in plan.tmp_dirs if not p.is_relative_to(eff_paths.runtime_bui_dir)
                ]
        else:
            plan.skipped_untrusted.append(eff_paths.runtime_bui_dir)

    if keep_data:
        _check_keep_data_conflicts_or_raise(plan, eff_paths)

    return plan


def format_uninstall_plan(
    plan: UninstallPlan,
    *,
    install_kind: str = "other",
    install_hint: str = "",
    package_action: PackageRemovalAction | None = None,
) -> str:
    """Format a clear categorized preview of everything ``bui --uninstall`` will remove."""
    lines: list[str] = ["bui --uninstall — host artifacts to remove:"]
    if not plan.has_anything_to_remove():
        lines.append("  (No bui-managed host files found.)")
    else:
        desktop_items: list[Path] = []
        if plan.manager_desktop_entry is not None:
            desktop_items.append(plan.manager_desktop_entry)
        desktop_items.extend(plan.managed_desktop_entries)
        if desktop_items or plan.icons_dir is not None:
            lines.append("  Desktop entries & icons:")
            for p in desktop_items:
                lines.append(f"    - {p}")
            if plan.icons_dir is not None:
                lines.append(f"    - {plan.icons_dir}/")
        if plan.managed_shims:
            lines.append("  Managed CLI shims:")
            for p in plan.managed_shims:
                lines.append(f"    - {p}")
        if plan.wireplumber_files:
            lines.append("  WirePlumber media policy:")
            for p in plan.wireplumber_files:
                lines.append(f"    - {p}")
        if plan.config_dir is not None:
            lines.append("  Config & policies:")
            lines.append(f"    - {plan.config_dir}/")
        if plan.cache_dir is not None:
            lines.append("  Cache:")
            lines.append(f"    - {plan.cache_dir}/")
        if plan.state_dir is not None:
            lines.append("  State & compartment data:")
            lines.append(f"    - {plan.state_dir}/")
            if plan.compartments_to_remove:
                names = ", ".join(c.name for c in plan.compartments_to_remove)
                lines.append(
                    f"      WARNING: includes {len(plan.compartments_to_remove)} compartment(s) "
                    f"and their persistent homes ({names}). Pass --keep-data to preserve them."
                )
            if plan.keyring_compartments:
                kr_names = ", ".join(c.name for c in plan.keyring_compartments)
                lines.append(
                    f"      Keyring secrets will be purged for: {kr_names}"
                )
        elif plan.state_non_data_files:
            lines.append("  State markers/logs (--keep-data preserves compartment homes & secrets):")
            for p in plan.state_non_data_files:
                lines.append(f"    - {p}")
        if plan.runtime_dir is not None or plan.tmp_dirs:
            lines.append("  Runtime & temporary files:")
            if plan.runtime_dir is not None:
                lines.append(f"    - {plan.runtime_dir}/")
            for p in plan.tmp_dirs:
                lines.append(f"    - {p}/")

    if plan.preserved_audit_dirs:
        lines.append("")
        lines.append("Preserved retained audit captures (delete manually if no longer needed):")
        for p in plan.preserved_audit_dirs:
            lines.append(f"  - {p}/")

    if plan.skipped_untrusted:
        lines.append("")
        lines.append("Skipped symlinks or non-bui paths (left untouched for safety):")
        for p in plan.skipped_untrusted:
            lines.append(f"  - {p}")

    eff_pkg = package_action
    if eff_pkg is None and install_hint:
        eff_pkg = PackageRemovalAction(
            install_kind=install_kind,
            auto_cmd=None,
            manual_hint=install_hint,
            uninstall_package=True,
        )
    if eff_pkg is not None:
        pkg_line = eff_pkg.format_preview_line()
        if pkg_line:
            lines.append("")
            lines.append(pkg_line)

    return "\n".join(lines)


def _safe_unlink_owned_file(
    path: Path,
    my_uid: int,
    *,
    expected_identity: VerifiedFileIdentity | None = None,
    content_validator: Callable[[bytes], bool] | None = None,
) -> tuple[bool, bool]:
    """Revalidate ownership, managed marker, and confirmed file identity via pinned parent ``dir_fd`` before unlinking (#261, #371).

    Returns ``(removed, skipped_mismatch)``. Never unlinks a symlink, non-owned
    file, modified file, or file whose managed marker is missing.
    """
    if expected_identity is None:
        return False, True

    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    try:
        parent_fd = os.open(str(path.parent), os.O_RDONLY | o_dir | o_nofollow | o_cloexec)
    except FileNotFoundError:
        return False, False
    except OSError:
        return False, True

    try:
        try:
            fd = os.open(path.name, os.O_RDONLY | o_nofollow | o_cloexec, dir_fd=parent_fd)
        except FileNotFoundError:
            return False, False
        except OSError:
            return False, True

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != my_uid:
                return False, True
            capture_bytes = content_validator is not None
            if capture_bytes and st.st_size > _MAX_VALIDATED_FILE_BYTES:
                return False, True
            hasher = hashlib.sha256()
            buf = bytearray() if capture_bytes else None
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if capture_bytes and total > _MAX_VALIDATED_FILE_BYTES:
                    return False, True
                hasher.update(chunk)
                if buf is not None:
                    buf.extend(chunk)
            current_ident = VerifiedFileIdentity(
                dev=st.st_dev,
                ino=st.st_ino,
                size=st.st_size,
                mtime_ns=st.st_mtime_ns,
                sha256=hasher.hexdigest(),
            )
            data = bytes(buf) if buf is not None else b""
        except OSError:
            return False, True
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

        if content_validator is not None and not content_validator(data):
            return False, True
        if current_ident != expected_identity:
            return False, True

        try:
            lst = os.lstat(path.name, dir_fd=parent_fd)
        except FileNotFoundError:
            return False, False
        except OSError:
            return False, True
        if (
            stat.S_ISLNK(lst.st_mode)
            or not stat.S_ISREG(lst.st_mode)
            or lst.st_uid != my_uid
            or (lst.st_dev, lst.st_ino) != (expected_identity.dev, expected_identity.ino)
        ):
            return False, True

        try:
            os.unlink(path.name, dir_fd=parent_fd)
        except FileNotFoundError:
            return False, False
        return True, False
    finally:
        try:
            os.close(parent_fd)
        except OSError:
            pass


def _safe_remove_owned_dir(
    path: Path,
    my_uid: int,
    *,
    expected_dev_ino: tuple[int, int] | None = None,
    managed_kind: str | None = None,
) -> bool:
    if managed_kind is not None:
        actual = _verify_bui_managed_dir(path, my_uid, managed_kind)
    else:
        actual = _owned_dir_dev_ino(path, my_uid)
    if actual is None:
        return False
    pinned = expected_dev_ino if expected_dev_ino is not None else actual
    if actual != pinned:
        return False
    safe_rmtree(path, expected_uid=my_uid, expected_dev_ino=pinned)
    return True


def _safe_remove_dir_preserving(
    target_dir: Path,
    preserved_exact: frozenset[Path],
    preserved_ancestors: frozenset[Path],
    my_uid: int,
    *,
    skip_entry_name: str | None = None,
) -> None:
    """Recursively remove ``target_dir`` entries while preserving specified subtrees (#314, #371)."""
    try:
        dir_fd = open_dir_nofollow(target_dir)
    except OSError:
        return
    try:
        dst = os.fstat(dir_fd)
        if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != my_uid:
            return
        with os.scandir(dir_fd) as it:
            entry_names = [e.name for e in it]
        for name in entry_names:
            if skip_entry_name is not None and name == skip_entry_name:
                continue
            ep = target_dir / name
            ep_res = ep.resolve(strict=False)
            if ep_res in preserved_exact:
                continue
            try:
                est = os.lstat(name, dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            if stat.S_ISDIR(est.st_mode) and not stat.S_ISLNK(est.st_mode):
                if ep_res in preserved_ancestors:
                    _safe_remove_dir_preserving(ep, preserved_exact, preserved_ancestors, my_uid)
                    try:
                        os.rmdir(name, dir_fd=dir_fd)
                    except OSError as e:
                        if e.errno not in (errno.ENOENT, errno.ENOTEMPTY, errno.EEXIST):
                            raise
                else:
                    safe_rmtree(
                        ep,
                        expected_uid=my_uid,
                        expected_dev_ino=(est.st_dev, est.st_ino),
                    )
            else:
                try:
                    os.unlink(name, dir_fd=dir_fd)
                except FileNotFoundError:
                    pass
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


def _safe_remove_state_dir_under_lock(
    state_dir: Path,
    compartments_dir: Path,
    my_uid: int,
    *,
    preserved_paths: Sequence[Path] = (),
    expected_dev_ino: tuple[int, int] | None = None,
) -> bool:
    """Remove ``state_dir`` while keeping ``compartments/.locks/.inventory.lock`` linked until empty (#261, #314, #371).

    Removes confirmed entries first while the inventory lock file remains linked
    on disk (blocking concurrent ``create_compartment()`` calls), preserves any
    retained Audit capture directories located under the state fallback tree,
    then removes the lock files and containing directories using non-recursive
    ``os.rmdir()`` so no newly created compartment or preserved capture is ever
    deleted recursively.
    """
    actual_dev_ino = _verify_bui_managed_dir(state_dir, my_uid, "state")
    if actual_dev_ino is None:
        return False
    if expected_dev_ino is not None and actual_dev_ino != expected_dev_ino:
        return False

    preserved_exact = frozenset(p.resolve(strict=False) for p in preserved_paths)
    preserved_ancestors = frozenset(anc for p in preserved_exact for anc in p.parents)
    state_res = state_dir.resolve(strict=False)
    has_preserved_inside = state_res in preserved_exact or state_res in preserved_ancestors

    try:
        rel_comp = compartments_dir.relative_to(state_dir)
    except ValueError:
        if has_preserved_inside:
            _safe_remove_dir_preserving(state_dir, preserved_exact, preserved_ancestors, my_uid)
            try:
                os.rmdir(state_dir)
            except OSError as e:
                if e.errno not in (errno.ENOENT, errno.ENOTEMPTY, errno.EEXIST):
                    raise
            return True
        return _safe_remove_owned_dir(state_dir, my_uid, expected_dev_ino=expected_dev_ino)

    if len(rel_comp.parts) != 1:
        if has_preserved_inside:
            _safe_remove_dir_preserving(state_dir, preserved_exact, preserved_ancestors, my_uid)
            try:
                os.rmdir(state_dir)
            except OSError as e:
                if e.errno not in (errno.ENOENT, errno.ENOTEMPTY, errno.EEXIST):
                    raise
            return True
        return _safe_remove_owned_dir(state_dir, my_uid, expected_dev_ino=expected_dev_ino)

    comp_name = rel_comp.parts[0]
    _safe_remove_dir_preserving(
        state_dir,
        preserved_exact,
        preserved_ancestors,
        my_uid,
        skip_entry_name=comp_name,
    )

    if _is_owned_dir(compartments_dir, my_uid):
        try:
            comp_fd = open_dir_nofollow(compartments_dir)
        except OSError:
            comp_fd = None
        if comp_fd is not None:
            try:
                with os.scandir(comp_fd) as it:
                    comp_names = [e.name for e in it]
                for name in comp_names:
                    if name == ".locks":
                        continue
                    ep = compartments_dir / name
                    try:
                        est = os.lstat(name, dir_fd=comp_fd)
                    except FileNotFoundError:
                        continue
                    if stat.S_ISDIR(est.st_mode) and not stat.S_ISLNK(est.st_mode):
                        safe_rmtree(
                            ep,
                            expected_uid=my_uid,
                            expected_dev_ino=(est.st_dev, est.st_ino),
                        )
                    else:
                        try:
                            os.unlink(name, dir_fd=comp_fd)
                        except FileNotFoundError:
                            pass
            finally:
                os.close(comp_fd)

        locks_dir = compartments_dir / ".locks"
        if _is_owned_dir(locks_dir, my_uid):
            try:
                locks_fd = open_dir_nofollow(locks_dir)
            except OSError:
                locks_fd = None
            if locks_fd is not None:
                try:
                    with os.scandir(locks_fd) as it:
                        lock_names = [e.name for e in it]
                    for name in lock_names:
                        ep = locks_dir / name
                        try:
                            est = os.lstat(name, dir_fd=locks_fd)
                        except FileNotFoundError:
                            continue
                        if stat.S_ISDIR(est.st_mode) and not stat.S_ISLNK(est.st_mode):
                            safe_rmtree(
                                ep,
                                expected_uid=my_uid,
                                expected_dev_ino=(est.st_dev, est.st_ino),
                            )
                        else:
                            try:
                                os.unlink(name, dir_fd=locks_fd)
                            except FileNotFoundError:
                                pass
                finally:
                    os.close(locks_fd)
            try:
                os.rmdir(locks_dir)
            except OSError as e:
                if e.errno not in (errno.ENOENT, errno.ENOTEMPTY, errno.EEXIST):
                    raise

        try:
            os.rmdir(compartments_dir)
        except OSError as e:
            if e.errno not in (errno.ENOENT, errno.ENOTEMPTY, errno.EEXIST):
                raise

    try:
        os.rmdir(state_dir)
    except OSError as e:
        if e.errno not in (errno.ENOENT, errno.ENOTEMPTY, errno.EEXIST):
            raise
    return True


def run_uninstall(
    *,
    paths: HostPaths | None = None,
    keep_data: bool = False,
    dry_run: bool = False,
    assume_yes: bool = False,
    uninstall_package: bool = True,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    executable: str | Path | None = None,
    input_fn: Callable[[str], str] | None = None,
    output_fn: Callable[[str], None] | None = None,
    run_cmd_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> int:
    """Preview, confirm, and remove all verified ``bui``-managed host artifacts."""
    out = output_fn if output_fn is not None else print
    prompt = input_fn if input_fn is not None else input
    runner = run_cmd_fn if run_cmd_fn is not None else subprocess.run

    using_default_paths = paths is None
    eff_paths = paths if paths is not None else HostPaths.resolve()
    plan = plan_uninstall(
        paths=paths,
        keep_data=keep_data,
        running_dir=running_dir,
        proc_root=proc_root,
    )
    pkg_action = resolve_package_removal(
        executable=executable,
        uninstall_package=uninstall_package,
    )
    out(format_uninstall_plan(plan, package_action=pkg_action))

    if dry_run:
        out("\nDry run — no files were removed.")
        return 0

    if not plan.has_anything_to_remove() and not pkg_action.will_run_automatically:
        out("\nNothing to remove.")
        return 0

    my_uid = os.getuid()
    with contextlib.ExitStack() as pinned_dir_stack:
        # Hold open read-only dir FDs on planned directories across the
        # confirmation prompt so removing and recreating a directory cannot
        # recycle the same (st_dev, st_ino) before revalidation (#371).
        for planned_dir, expected_ident in plan.dir_identities.items():
            try:
                pfd = open_dir_nofollow(planned_dir)
            except OSError:
                continue
            try:
                pst = os.fstat(pfd)
                if (
                    stat.S_ISDIR(pst.st_mode)
                    and pst.st_uid == my_uid
                    and (pst.st_dev, pst.st_ino) == expected_ident
                ):
                    pinned_dir_stack.callback(os.close, pfd)
                else:
                    os.close(pfd)
            except OSError:
                try:
                    os.close(pfd)
                except OSError:
                    pass

        if not assume_yes:
            if input_fn is None and not _is_interactive_tty():
                raise UninstallError(
                    "Refusing to uninstall non-interactively without `--yes` "
                    "(use `bui --uninstall --dry-run` to preview)."
                )
            try:
                answer = prompt("\nRemove these bui-managed files? [y/N] ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                out("\nUninstall cancelled.")
                return 1
            if answer not in ("y", "yes"):
                out("Uninstall cancelled.")
                return 0

        previewed_comp_identities = frozenset(
            (c.name, c.media_id) for c in plan.compartments_to_remove
        )
        previewed_keyring_targets = frozenset(
            (c.name, c.media_id, tuple(SecretsRecoveryState.all_keys_to_purge(c)))
            for c in plan.keyring_compartments
        )

        removed_count = 0
        removed_wp = False
        skipped_changed: list[Path] = []
        state_removed = False

        def _unlink_verified(
            p: Path,
            content_validator: Callable[[bytes], bool] | None = None,
        ) -> bool:
            removed, mismatched = _safe_unlink_owned_file(
                p,
                my_uid,
                expected_identity=plan.file_identities.get(p),
                content_validator=content_validator,
            )
            if mismatched:
                skipped_changed.append(p)
            return removed

        def _remove_verified_dir(p: Path, *, managed_kind: str | None = None) -> bool:
            expected = plan.dir_identities.get(p)
            if expected is None:
                if os.path.lexists(p):
                    skipped_changed.append(p)
                return False
            if _safe_remove_owned_dir(
                p,
                my_uid,
                expected_dev_ino=expected,
                managed_kind=managed_kind,
            ):
                return True
            if os.path.lexists(p):
                skipped_changed.append(p)
            return False

        # Coordinate final live-sandbox check, WirePlumber/runtime teardown, and
        # state deletion with ALL concurrent launches (compartment AND ephemeral)
        # under BOTH full and --keep-data uninstalls (#261, #314 / M-09).
        with contextlib.ExitStack() as lock_stack:
            if os.path.lexists(eff_paths.state_dir) and not _is_owned_dir(
                eff_paths.state_dir, my_uid
            ):
                raise UninstallError(
                    f"Untrusted state directory {eff_paths.state_dir}; "
                    "refusing to uninstall."
                )
            if os.path.lexists(eff_paths.compartments_dir) and not _is_owned_dir(
                eff_paths.compartments_dir, my_uid
            ):
                raise UninstallError(
                    f"Untrusted compartments directory {eff_paths.compartments_dir}; "
                    "refusing to uninstall (inspect it before retrying)."
                )

            state_dir_changed = False
            if plan.state_dir is not None:
                state_expected = plan.dir_identities.get(plan.state_dir)
                current_state_ident = _verify_bui_managed_dir(plan.state_dir, my_uid, "state")
                if state_expected is None or current_state_ident != state_expected:
                    state_dir_changed = True
                    if os.path.lexists(plan.state_dir):
                        skipped_changed.append(plan.state_dir)

            holding_inventory_lock = False
            if not state_dir_changed:
                state_dir_existed = os.path.lexists(eff_paths.state_dir)
                compartments_dir_existed = os.path.lexists(eff_paths.compartments_dir)
                locks_dir_existed = os.path.lexists(eff_paths.compartments_dir / ".locks")

                lock_stack.enter_context(
                    compartments_inventory_lock(
                        base_dir=eff_paths.compartments_dir, shared=False
                    )
                )
                holding_inventory_lock = True

                def _cleanup_temp_lock_dirs() -> None:
                    if state_removed:
                        return
                    locks_dir = eff_paths.compartments_dir / ".locks"
                    if not locks_dir_existed:
                        try:
                            (locks_dir / ".inventory.lock").unlink(missing_ok=True)
                        except OSError:
                            pass
                        try:
                            os.rmdir(locks_dir)
                        except OSError:
                            pass
                    if not compartments_dir_existed:
                        try:
                            os.rmdir(eff_paths.compartments_dir)
                        except OSError:
                            pass
                    if not state_dir_existed:
                        try:
                            os.rmdir(eff_paths.state_dir)
                        except OSError:
                            pass

                lock_stack.callback(_cleanup_temp_lock_dirs)

            verify_compartment_inventory = bool(
                not keep_data and plan.state_dir is not None and not state_dir_changed
            )

            def _verify_inventory_unchanged() -> list[Compartment]:
                scanned = _scan_compartments_strict_readonly(
                    eff_paths.compartments_dir, my_uid
                )
                final_identities = frozenset((c.name, c.media_id) for c in scanned)
                final_keyring_targets = frozenset(
                    (c.name, c.media_id, tuple(SecretsRecoveryState.all_keys_to_purge(c)))
                    for c in scanned
                    if SecretsRecoveryState.needs_destroy_purge(c)
                )
                if (
                    final_identities != previewed_comp_identities
                    or final_keyring_targets != previewed_keyring_targets
                ):
                    raise UninstallError(
                        "Compartment inventory or keyring purge targets changed after preview; "
                        "aborting without removing any files. Re-run `bui --uninstall` to review a fresh preview."
                    )
                return scanned

            if verify_compartment_inventory:
                locked_comps = _verify_inventory_unchanged()
                for comp in sorted(locked_comps, key=lambda c: c.name):
                    lock_stack.enter_context(
                        compartment_lock(
                            comp.name, base_dir=eff_paths.compartments_dir, shared=False
                        )
                    )
                final_comps = _verify_inventory_unchanged()
                plan.compartments_to_remove = final_comps
                plan.keyring_compartments = [
                    c for c in final_comps if SecretsRecoveryState.needs_destroy_purge(c)
                ]

            # Final strict read-only live-sandbox check under exclusive inventory (& compartment) locks
            _check_no_live_sandboxes_strict_readonly(
                eff_paths,
                using_default_host_paths=using_default_paths,
                running_dir=running_dir,
                proc_root=proc_root,
            )

            # Recheck --keep-data path overlap conflicts right before applying any removals (#289)
            if keep_data:
                _check_keep_data_conflicts_or_raise(plan, eff_paths)

            # Re-verify inventory after the live-sandbox check before touching keyring or disk
            if verify_compartment_inventory:
                final_comps = _verify_inventory_unchanged()
                plan.compartments_to_remove = final_comps
                plan.keyring_compartments = [
                    c for c in final_comps if SecretsRecoveryState.needs_destroy_purge(c)
                ]

            # Fail closed on keyring purge BEFORE deleting ~/.local/state/bui/ so media_id &
            # pending purge state are never lost if the keyring is locked or unavailable (#236).
            if plan.keyring_compartments and not state_dir_changed:
                kr = detect_keyring_status()
                if not kr.ready:
                    raise UninstallError(
                        f"Cannot purge keyring secrets during uninstall: {kr.reason}. "
                        "Unlock your keyring and retry, or re-run with `--keep-data`."
                    )
                for comp in plan.keyring_compartments:
                    keys_to_purge = SecretsRecoveryState.all_keys_to_purge(comp)
                    try:
                        purge_compartment_keyring_secrets(comp.media_id, keys_to_purge)
                    except CompartmentError as e:
                        raise UninstallError(
                            f"Failed to purge keyring secrets for compartment '{comp.name}': {e}"
                        ) from e

            if plan.manager_desktop_entry is not None and _unlink_verified(
                plan.manager_desktop_entry, _is_bui_manager_desktop_bytes
            ):
                removed_count += 1
            for p in plan.managed_desktop_entries:
                if _unlink_verified(p, _is_bui_managed_desktop_bytes):
                    removed_count += 1
            if plan.icons_dir is not None and _remove_verified_dir(
                plan.icons_dir, managed_kind="icons"
            ):
                removed_count += 1
            for p in plan.managed_shims:
                if _unlink_verified(p, _is_bui_shim_bytes):
                    removed_count += 1

            # Remove WirePlumber policy AND restart WirePlumber BEFORE deleting
            # runtime_dir / state_dir / .locks so racing launches cannot observe a
            # partially removed media policy (#314 / M-09).
            for p in plan.wireplumber_files:
                if _unlink_verified(p, _is_bui_wireplumber_bytes):
                    removed_count += 1
                    removed_wp = True

            if removed_wp:
                systemctl = shutil.which("systemctl")
                if systemctl:
                    try:
                        runner(
                            [systemctl, "--user", "restart", "wireplumber"],
                            capture_output=True,
                            text=True,
                            timeout=5.0,
                            check=False,
                        )
                    except (OSError, subprocess.SubprocessError):
                        pass

            # Remove runtime_dir and verified /tmp dirs BEFORE unlinking state_dir/.locks (#314 / M-09).
            if plan.runtime_dir is not None and _remove_verified_dir(plan.runtime_dir):
                removed_count += 1
            for p in plan.tmp_dirs:
                planned_ident = plan.dir_identities.get(p)
                if planned_ident is None:
                    if os.path.lexists(p):
                        skipped_changed.append(p)
                    continue
                verdict, verified_st = _classify_bui_tmp_dir_with_stat(p, my_uid)
                if (
                    verdict == "remove"
                    and verified_st is not None
                    and (verified_st.st_dev, verified_st.st_ino) == planned_ident
                ):
                    try:
                        safe_rmtree(
                            p,
                            expected_uid=my_uid,
                            expected_dev_ino=planned_ident,
                        )
                        removed_count += 1
                    except OSError:
                        if os.path.lexists(p):
                            skipped_changed.append(p)
                elif os.path.lexists(p):
                    skipped_changed.append(p)

            if plan.config_dir is not None and _remove_verified_dir(
                plan.config_dir, managed_kind="config"
            ):
                removed_count += 1
            if plan.cache_dir is not None and _remove_verified_dir(
                plan.cache_dir, managed_kind="cache"
            ):
                removed_count += 1
            for p in plan.state_non_data_files:
                if _unlink_verified(p, None):
                    removed_count += 1

            # Finally remove state_dir (keeping .locks/.inventory.lock linked until the very end
            # and preserving any retained Audit captures under the state fallback tree, #314).
            if plan.state_dir is not None and not state_dir_changed:
                state_expected = plan.dir_identities.get(plan.state_dir)
                if holding_inventory_lock:
                    if _safe_remove_state_dir_under_lock(
                        plan.state_dir,
                        eff_paths.compartments_dir,
                        my_uid,
                        preserved_paths=plan.preserved_audit_dirs,
                        expected_dev_ino=state_expected,
                    ):
                        state_removed = True
                        removed_count += 1
                    elif os.path.lexists(plan.state_dir):
                        skipped_changed.append(plan.state_dir)
                elif _remove_verified_dir(plan.state_dir, managed_kind="state"):
                    state_removed = True
                    removed_count += 1

    if skipped_changed:
        out("\nSkipped modified or non-bui file(s) (left untouched for safety):")
        for p in skipped_changed:
            out(f"  - {p}")

    out(f"\nRemoved {removed_count} bui-managed host item(s).")

    if pkg_action.will_run_automatically and pkg_action.auto_cmd:
        cmd_list = list(pkg_action.auto_cmd)
        out(f"Running: {shlex.join(cmd_list)}")
        try:
            res = runner(cmd_list, capture_output=True, text=True, check=False, timeout=60.0)
            if res.returncode != 0:
                err = (res.stderr or res.stdout or "").strip()
                out(f"Warning: package uninstall returned exit {res.returncode}: {err}")
                out(f"Run manually: {pkg_action.manual_hint}")
                return 1
            out("Uninstalled bubblewrap-tui via uv tool.")
        except (OSError, subprocess.SubprocessError) as e:
            out(f"Warning: could not run package uninstall ({e}). Run manually: {pkg_action.manual_hint}")
            return 1
    elif pkg_action.uninstall_package and pkg_action.manual_hint:
        out(f"To remove the installed Python package, run:\n  {pkg_action.manual_hint}")

    return 0
