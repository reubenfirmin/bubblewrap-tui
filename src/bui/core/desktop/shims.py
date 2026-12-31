"""Host-binary and compartment-local CLI shim management (`~/.local/bin`)."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bui.core.compartments import (
    CompartmentError,
    load_compartment,
    update_compartment,
    validate_secret_key,
)
from bui.core.fileutils import write_file_atomic
from bui.core.paths import get_bin_dir

BUI_BIN_DIR = get_bin_dir()
SHIM_MARKER_PREFIX = "# bui-managed-shim:"

_SHIM_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,127}$")
_RESERVED_SHIM_NAMES = {"bui", "bui-launch"}


from bui.core.model.errors import BuiError


class ShimError(BuiError):
    """Raised when creating, inspecting, or removing a CLI shim fails."""


@dataclass
class ManagedShim:
    """Metadata for a bui-managed CLI shim in ``~/.local/bin``."""

    name: str
    path: Path
    compartment: str
    target_binary: str
    bind_cwd: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "path": str(self.path),
            "compartment": self.compartment,
            "target_binary": self.target_binary,
            "bind_cwd": self.bind_cwd,
        }


def validate_shim_name(name: str) -> str:
    """Validate a CLI shim filename."""
    if not isinstance(name, str) or not _SHIM_NAME_RE.match(name) or ".." in name:
        raise ShimError(
            f"Invalid shim name {name!r}: must start with alphanumeric and contain "
            "only letters, digits, '.', '_', '+', or '-'."
        )
    if name in _RESERVED_SHIM_NAMES:
        raise ShimError(f"Cannot overwrite reserved bui executable name {name!r}")
    return name


def is_bui_shim(path: Path) -> bool:
    """Return True if ``path`` is a non-symlink regular text file carrying the bui shim marker (#317 / M-15, #315 / L-03).

    Opens with ``O_NOFOLLOW | O_NONBLOCK`` and verifies ``stat.S_ISREG`` via
    ``os.fstat(fd)`` before reading so symlinks, FIFOs, sockets, devices, or
    directories are never followed and can never block.
    """
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        head = os.read(fd, 512)
        text = head.decode("utf-8", errors="ignore")
    except OSError:
        return False
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return SHIM_MARKER_PREFIX in text


def _validate_no_control_chars(value: str, label: str) -> str:
    """Reject newlines, NULs, and C0/DEL control characters in shim metadata/args (#242)."""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ShimError(
            f"Invalid {label} {value!r}: newlines and control characters are not allowed"
        )
    return value


def resolve_launcher_bin(launcher_bin: str = "bui-launch") -> str:
    """Resolve bare ``bui-launch`` to an absolute host path when available (#256)."""
    _validate_no_control_chars(launcher_bin, "launcher binary")
    if launcher_bin == "bui-launch":
        found = shutil.which("bui-launch")
        if found:
            resolved = str(Path(found).resolve())
            return _validate_no_control_chars(resolved, "launcher binary")
    return launcher_bin


def _parse_shim_metadata(path: Path) -> ManagedShim | None:
    """Parse compartment and target info from a bui-managed shim script."""
    if not is_bui_shim(path):
        return None
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None

    meta: dict[str, str] = {}
    for line in lines:
        if line.startswith(SHIM_MARKER_PREFIX):
            rest = line[len(SHIM_MARKER_PREFIX) :].strip()
            try:
                tokens = shlex.split(rest)
            except ValueError:
                return None
            for part in tokens:
                if "=" in part:
                    k, v = part.split("=", 1)
                    meta[k] = v
            break

    compartment = meta.get("compartment")
    if not compartment:
        return None

    return ManagedShim(
        name=path.name,
        path=path,
        compartment=compartment,
        target_binary=meta.get("target", ""),
        bind_cwd=meta.get("bind_cwd", "true").lower() == "true",
    )


def resolve_target_binary(
    binary_spec: str,
    *,
    compartment_home: Path | None = None,
    bin_dir: Path | None = None,
) -> tuple[str, str]:
    """Resolve ``binary_spec`` to ``(sandbox_exec_path, default_shim_name)``.

    Supports:
    - Sandbox-local paths (e.g. ``/home/sandbox/.local/bin/claude``)
    - Explicit host paths (e.g. ``/usr/bin/pi``, ``/opt/tool/bin/tool``)
    - Bare command names resolved on host ``PATH`` (skipping an existing shim in
      ``bin_dir`` if possible so wrapping e.g. ``pi`` resolves the real binary)
    - Bare command names installed inside ``compartment_home`` (``.local/bin``,
      ``.deno/bin``, ``.cargo/bin``, ``.npm-global/bin``)
    """
    if not binary_spec or not binary_spec.strip():
        raise ShimError("Binary path or name cannot be empty")
    _validate_no_control_chars(binary_spec, "target binary")

    spec = binary_spec.strip()

    # 1. Explicit sandbox-local path under /home/sandbox/ (or /root/)
    if spec.startswith("/home/sandbox/") or spec.startswith("/root/"):
        return _validate_no_control_chars(spec, "target binary"), Path(spec).name

    # 2. Explicit host path containing a slash
    if "/" in spec:
        p = Path(spec).expanduser()
        if not p.exists():
            raise ShimError(f"Binary not found: {p}")
        resolved = p.resolve()
        _validate_no_control_chars(str(resolved), "resolved target binary")
        # If the user passed a path inside the compartment's host home dir, map to /home/sandbox/...
        if compartment_home is not None and compartment_home.exists():
            try:
                rel = resolved.relative_to(compartment_home.resolve())
                sandbox_target = f"/home/sandbox/{rel}"
                _validate_no_control_chars(sandbox_target, "sandbox target binary")
                return sandbox_target, resolved.name
            except ValueError:
                pass
        if not os.access(resolved, os.X_OK):
            raise ShimError(f"Path is not executable: {resolved}")
        return str(resolved), p.name

    # 3. Bare command name: resolve on host PATH (skipping bui shims in bin_dir)
    path_env = os.environ.get("PATH", "")
    resolved_host: Path | None = None
    for dir_str in path_env.split(os.pathsep):
        if not dir_str:
            continue
        candidate = Path(dir_str) / spec
        if candidate.is_file() and os.access(candidate, os.X_OK):
            if bin_dir is not None:
                try:
                    resolved_cand = candidate.resolve()
                    if resolved_cand.parent == bin_dir.resolve() and (
                        is_bui_shim(candidate) or is_bui_shim(resolved_cand)
                    ):
                        continue
                except OSError:
                    pass
            elif is_bui_shim(candidate) or is_bui_shim(candidate.resolve()):
                continue
            resolved_host = candidate.resolve()
            break

    if resolved_host is not None:
        return _validate_no_control_chars(str(resolved_host), "resolved target binary"), spec

    # 4. Bare command name installed inside the compartment's home directory
    if compartment_home is not None and compartment_home.exists():
        for subdir in (".local/bin", ".deno/bin", ".cargo/bin", ".npm-global/bin", "bin"):
            candidate = compartment_home / subdir / spec
            if candidate.is_file() and os.access(candidate, os.X_OK):
                resolved_cand = candidate.resolve()
                _validate_no_control_chars(str(resolved_cand), "resolved target binary")
                return f"/home/sandbox/{subdir}/{spec}", spec

    raise ShimError(f"Executable {spec!r} not found on host PATH or in compartment home")


def render_shim_script(
    compartment: str,
    target_binary: str,
    *,
    bind_cwd: bool = True,
    extra_binds: list[Path] | None = None,
    extra_env: list[str] | None = None,
    no_secrets: bool = False,
    secret_names: list[str] | None = None,
    launcher_bin: str = "bui-launch",
) -> str:
    """Render the POSIX ``/bin/sh`` shim wrapper script with strict shell quoting.

    When ``bind_cwd=True`` (the default), ``--bind-cwd`` is intentionally omitted
    so ``bui-launch`` applies its compartment auto-CWD safety guard (refusing to
    auto-mount ``$HOME``, ``/``, or sensitive host directories and honoring
    profile ``bind_cwd: false``). When ``bind_cwd=False``, ``--no-bind-cwd`` is
    passed explicitly.
    """
    _validate_no_control_chars(compartment, "compartment")
    _validate_no_control_chars(target_binary, "target binary")
    _validate_no_control_chars(launcher_bin, "launcher binary")
    if no_secrets and secret_names:
        raise ShimError("Cannot combine --no-secrets with --secret")
    parts: list[str] = [shlex.quote(launcher_bin), shlex.quote(compartment)]
    if not bind_cwd:
        parts.append("--no-bind-cwd")
    if no_secrets:
        parts.append("--no-secrets")
    for sec_key in secret_names or []:
        try:
            valid_key = validate_secret_key(sec_key)
        except CompartmentError as e:
            raise ShimError(str(e)) from e
        parts.extend(["--secret", shlex.quote(valid_key)])
    for p in extra_binds or []:
        p_str = _validate_no_control_chars(str(p), "extra bind path")
        parts.extend(["--bind", shlex.quote(p_str)])
    for env_spec in extra_env or []:
        _validate_no_control_chars(env_spec, "extra env")
        parts.extend(["--bind-env", shlex.quote(env_spec)])
    parts.extend(["--", shlex.quote(target_binary), '"$@"'])

    marker = (
        f"{SHIM_MARKER_PREFIX} "
        f"compartment={shlex.quote(compartment)} "
        f"target={shlex.quote(target_binary)} "
        f"bind_cwd={'true' if bind_cwd else 'false'}"
    )
    return f"#!/bin/sh\n{marker}\nexec {' '.join(parts)}\n"


def add_shim(
    compartment_name: str,
    binary_spec: str,
    *,
    shim_name: str | None = None,
    bind_cwd: bool = True,
    extra_binds: list[Path] | None = None,
    extra_env: list[str] | None = None,
    no_secrets: bool = False,
    secret_names: list[str] | None = None,
    force: bool = False,
    launcher_bin: str = "bui-launch",
    base_dir: Path | None = None,
    bin_dir: Path | None = None,
) -> ManagedShim:
    """Create a CLI shim in ``bin_dir`` bound to ``compartment_name``."""
    try:
        comp = load_compartment(compartment_name, base_dir=base_dir)
    except CompartmentError as e:
        raise ShimError(str(e)) from e

    target_bin_dir = bin_dir if bin_dir is not None else BUI_BIN_DIR
    comp_home = None if comp.disposable else comp.get_home_dir(base_dir)
    resolved_launcher = resolve_launcher_bin(launcher_bin)

    target_binary, default_name = resolve_target_binary(
        binary_spec,
        compartment_home=comp_home,
        bin_dir=target_bin_dir,
    )
    final_name = validate_shim_name(shim_name or default_name)

    target_bin_dir.mkdir(parents=True, exist_ok=True)
    shim_path = target_bin_dir / final_name

    # Collision protection: never follow symlinks or overwrite an unmanaged binary or
    # another compartment's shim unless --force (#205, #315 / L-03)
    previous_owner: str | None = None
    if shim_path.is_symlink():
        if not force:
            raise ShimError(
                f"Refusing to overwrite existing symlink at {shim_path}. "
                "Choose a different name with --as <name> or pass --force."
            )
    elif shim_path.exists():
        existing = _parse_shim_metadata(shim_path)
        if existing is None:
            if not force:
                raise ShimError(
                    f"Refusing to overwrite existing non-bui executable at {shim_path}. "
                    "Choose a different name with --as <name> or pass --force."
                )
        elif existing.compartment != comp.name:
            if not force:
                raise ShimError(
                    f"Shim '{final_name}' is already owned by compartment '{existing.compartment}'. "
                    "Choose a different name with --as <name> or pass --force to transfer ownership."
                )
            previous_owner = existing.compartment

    content = render_shim_script(
        comp.name,
        target_binary,
        bind_cwd=bind_cwd,
        extra_binds=extra_binds,
        extra_env=extra_env,
        no_secrets=no_secrets,
        secret_names=secret_names,
        launcher_bin=resolved_launcher,
    )
    # Atomic write + os.replace ensures --force replaces a symlink itself rather than
    # following it and clobbering an unrelated target file.
    tmp_shim = target_bin_dir / f".{final_name}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        write_file_atomic(tmp_shim, content, 0o755)
        os.replace(tmp_shim, shim_path)
    except Exception:
        tmp_shim.unlink(missing_ok=True)
        raise

    if previous_owner is not None:
        try:
            def _rm_prev(c) -> None:
                if final_name in c.launchers.shims:
                    c.launchers.shims.remove(final_name)

            update_compartment(previous_owner, _rm_prev, base_dir=base_dir)
        except CompartmentError:
            pass

    def _add_shim_meta(c) -> None:
        if final_name not in c.launchers.shims:
            c.launchers.shims.append(final_name)

    try:
        update_compartment(
            comp.name,
            _add_shim_meta,
            base_dir=base_dir,
            expected_media_id=comp.media_id,
        )
    except CompartmentError as e:
        raise ShimError(str(e)) from e

    return ManagedShim(
        name=final_name,
        path=shim_path,
        compartment=comp.name,
        target_binary=target_binary,
        bind_cwd=bind_cwd,
    )


def list_shims(
    *,
    compartment: str | None = None,
    bin_dir: Path | None = None,
) -> list[ManagedShim]:
    """List all bui-managed CLI shims in ``bin_dir``."""
    target_bin_dir = bin_dir if bin_dir is not None else BUI_BIN_DIR
    if not target_bin_dir.exists():
        return []

    shims: list[ManagedShim] = []
    for entry in sorted(target_bin_dir.iterdir()):
        if entry.is_symlink() or not entry.is_file():
            continue
        parsed = _parse_shim_metadata(entry)
        if parsed is None:
            continue
        if compartment is not None and parsed.compartment != compartment:
            continue
        shims.append(parsed)
    return shims


def remove_shim(
    shim_name: str,
    *,
    expected_compartment: str | None = None,
    base_dir: Path | None = None,
    bin_dir: Path | None = None,
) -> Path:
    """Remove a bui-managed CLI shim and untrack it from its compartment."""
    if "/" in shim_name or "\\" in shim_name or shim_name in ("", ".", ".."):
        raise ShimError(f"Invalid shim name: {shim_name!r}")

    target_bin_dir = bin_dir if bin_dir is not None else BUI_BIN_DIR
    shim_path = target_bin_dir / shim_name

    if shim_path.is_symlink():
        raise ShimError(f"Refusing to remove symlink instead of regular shim: {shim_path}")
    if not shim_path.exists():
        raise ShimError(f"Shim not found: {shim_path}")

    parsed = _parse_shim_metadata(shim_path)
    if parsed is None:
        raise ShimError(f"Refusing to remove non-bui executable: {shim_path}")
    if expected_compartment is not None and parsed.compartment != expected_compartment:
        raise ShimError(
            f"Refusing to remove shim '{shim_name}' owned by '{parsed.compartment}' "
            f"(expected '{expected_compartment}')"
        )

    shim_path.unlink()

    try:
        def _rm_shim_meta(c) -> None:
            if shim_name in c.launchers.shims:
                c.launchers.shims.remove(shim_name)

        update_compartment(parsed.compartment, _rm_shim_meta, base_dir=base_dir)
    except CompartmentError:
        pass

    return shim_path
