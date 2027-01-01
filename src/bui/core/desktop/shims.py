"""Host-binary and compartment-local CLI shim management (`~/.local/bin`)."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import stat
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from bui.core.compartments import (
    CompartmentError,
    load_compartment,
    update_compartment,
    validate_secret_key,
)
from bui.core.fileutils import verify_owned_dir_chain, write_file_atomic
from bui.core.paths import get_bin_dir
from bui.core.primitives.path_policy import canonical_posix_path, is_within_path

BUI_BIN_DIR = get_bin_dir()
SHIM_MARKER_PREFIX = "# bui-managed-shim:"
SHIM_META_PREFIX = "# bui-managed-shim-meta:"

_SHIM_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,127}$")
_RESERVED_SHIM_NAMES = {"bui", "bui-launch"}


from bui.core.model.errors import BuiError


class ShimError(BuiError):
    """Raised when creating, inspecting, or removing a CLI shim fails."""


@dataclass(frozen=True)
class LauncherScope:
    """Validated per-launcher secret, mount, env, and execution scope (#348).

    Stored as structured JSON metadata in managed ``.desktop`` entries
    (``X-Bui-Scope``) and CLI shims (``# bui-managed-shim-meta:``) so Manager
    never recovers permissions by parsing or evaluating shell text.
    """

    no_secrets: bool = False
    secret_names: tuple[str, ...] = ()
    bind_cwd: bool = False
    extra_binds: tuple[str, ...] = ()
    extra_env: tuple[str, ...] = ()
    detach: bool = True
    verified: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 1,
            "no_secrets": bool(self.no_secrets),
            "secret_names": list(self.secret_names),
            "bind_cwd": bool(self.bind_cwd),
            "extra_binds": list(self.extra_binds),
            "extra_env": list(self.extra_env),
            "detach": bool(self.detach),
        }


def unverified_fail_closed_scope(*, detach: bool) -> LauncherScope:
    """Return a fail-closed scope when a managed launcher lacks verifiable metadata (#348)."""
    return LauncherScope(
        no_secrets=True,
        secret_names=(),
        bind_cwd=False,
        extra_binds=(),
        extra_env=(),
        detach=bool(detach),
        verified=False,
    )


def serialize_launcher_scope(scope: LauncherScope) -> str:
    """Serialize a validated :class:`LauncherScope` to compact single-line JSON (#348)."""
    return json.dumps(scope.to_dict(), separators=(",", ":"), ensure_ascii=True)


def parse_launcher_scope_json(raw: str) -> LauncherScope | None:
    """Strictly parse and validate serialized :class:`LauncherScope` JSON (#348).

    Returns ``None`` on any malformed JSON, wrong field type, invalid secret key,
    control characters, or contradictory flags so callers fail closed.
    """
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    if data.get("version") != 1:
        return None

    no_secrets = data.get("no_secrets")
    bind_cwd = data.get("bind_cwd")
    detach = data.get("detach")
    raw_secrets = data.get("secret_names")
    raw_binds = data.get("extra_binds")
    raw_env = data.get("extra_env")

    if (
        type(no_secrets) is not bool
        or type(bind_cwd) is not bool
        or type(detach) is not bool
        or not isinstance(raw_secrets, list)
        or not isinstance(raw_binds, list)
        or not isinstance(raw_env, list)
    ):
        return None

    secrets: list[str] = []
    seen_secrets: set[str] = set()
    for item in raw_secrets:
        if not isinstance(item, str):
            return None
        try:
            key = validate_secret_key(item)
        except CompartmentError:
            return None
        if key not in seen_secrets:
            seen_secrets.add(key)
            secrets.append(key)

    if no_secrets and secrets:
        return None

    binds: list[str] = []
    for item in raw_binds:
        if not isinstance(item, str) or not item.strip():
            return None
        try:
            _validate_no_control_chars(item, "extra bind path")
        except ShimError:
            return None
        binds.append(item)

    envs: list[str] = []
    for item in raw_env:
        if not isinstance(item, str) or "=" not in item:
            return None
        k, _v = item.split("=", 1)
        if not k:
            return None
        try:
            _validate_no_control_chars(item, "extra env")
        except ShimError:
            return None
        envs.append(item)

    return LauncherScope(
        no_secrets=no_secrets,
        secret_names=tuple(secrets),
        bind_cwd=bind_cwd,
        extra_binds=tuple(binds),
        extra_env=tuple(envs),
        detach=detach,
        verified=True,
    )


@dataclass
class ManagedShim:
    """Metadata for a bui-managed CLI shim in ``~/.local/bin``."""

    name: str
    path: Path
    compartment: str
    target_binary: str
    bind_cwd: bool = True
    scope: LauncherScope = field(
        default_factory=lambda: unverified_fail_closed_scope(detach=False)
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "path": str(self.path),
            "compartment": self.compartment,
            "target_binary": self.target_binary,
            "bind_cwd": self.bind_cwd,
            "scope": self.scope.to_dict(),
            "scope_verified": self.scope.verified,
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


def _trusted_owner_uids() -> frozenset[int]:
    """Return UIDs trusted to own system/user executable paths (root + current UID).

    Inside an unprivileged user namespace where host UID 0 is unmapped, root-owned
    system directories such as ``/usr`` and ``/tmp`` report the kernel overflow UID
    (typically 65534); only in that case is the overflow UID treated as root.
    """
    uids = {0, os.getuid()}
    try:
        usr_uid = os.stat("/usr").st_uid
    except OSError:
        usr_uid = 0
    if usr_uid not in uids:
        try:
            overflow_uid = int(Path("/proc/sys/kernel/overflowuid").read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            overflow_uid = 65534
        if usr_uid == overflow_uid:
            uids.add(overflow_uid)
    return frozenset(uids)


def _is_trusted_dir_chain(directory: Path) -> bool:
    """Verify ``directory`` and its ancestors are owned by root/self and not world-writable (#362).

    The target directory itself must NEVER have ``S_IWOTH`` (even with sticky bit,
    so ``/tmp`` or ``/var/tmp`` directly in ``PATH`` are always rejected). Higher
    ancestors may be sticky world-writable system dirs such as ``/tmp``.
    """
    if not directory.is_absolute():
        return False
    trusted_uids = _trusted_owner_uids()
    try:
        cur = directory.resolve(strict=True)
    except OSError:
        return False
    try:
        st = os.stat(cur)
    except OSError:
        return False
    if not stat.S_ISDIR(st.st_mode):
        return False
    if st.st_uid not in trusted_uids:
        return False
    if st.st_mode & stat.S_IWOTH:
        return False

    for ancestor in cur.parents:
        try:
            ast = os.stat(ancestor)
        except OSError:
            return False
        if not stat.S_ISDIR(ast.st_mode):
            return False
        if ast.st_uid not in trusted_uids:
            return False
        if (ast.st_mode & stat.S_IWOTH) and not (ast.st_mode & stat.S_ISVTX):
            return False
    return True


def _is_trusted_executable(candidate: Path) -> bool:
    """Verify ``candidate`` resolves to a regular, executable, owned, non-world-writable binary (#362)."""
    if not candidate.is_absolute():
        return False
    if not _is_trusted_dir_chain(candidate.parent):
        return False
    try:
        resolved = candidate.resolve(strict=True)
        st = os.stat(resolved)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    if st.st_uid not in _trusted_owner_uids():
        return False
    if st.st_mode & stat.S_IWOTH:
        return False
    if not os.access(resolved, os.X_OK):
        return False
    return _is_trusted_dir_chain(resolved.parent)


def resolve_trusted_bui_bin(name: str) -> Path | None:
    """Resolve ``bui`` or ``bui-launch`` safely without trusting relative/world-writable PATH (#362).

    Search order:
    1. Running interpreter's own bin directory (``Path(sys.executable).parent``) and
       resolved bin directory (``Path(sys.executable).resolve().parent``), verified
       against ownership, regular executable file, and non-world-writable parent chain.
    2. Trusted absolute, non-world-writable entries in ``PATH`` (skipping ``""``,
       relative entries like ``.``, and world-writable directories).
    """
    _validate_no_control_chars(name, "launcher binary")
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        return None

    checked_dirs: set[Path] = set()
    sibling_dirs: list[Path] = []
    if sys.executable:
        exe_path = Path(sys.executable)
        if exe_path.is_absolute():
            sibling_dirs.append(exe_path.parent)
        try:
            resolved_exe = exe_path.resolve(strict=True)
            if resolved_exe.parent not in sibling_dirs:
                sibling_dirs.append(resolved_exe.parent)
        except OSError:
            pass

    for bin_dir in sibling_dirs:
        if bin_dir in checked_dirs:
            continue
        checked_dirs.add(bin_dir)
        cand = bin_dir / name
        if _is_trusted_executable(cand):
            return cand.resolve()

    path_env = os.environ.get("PATH", "")
    for raw_dir in path_env.split(os.pathsep):
        if not raw_dir:
            continue
        dir_path = Path(raw_dir)
        if not dir_path.is_absolute():
            continue
        if dir_path in checked_dirs:
            continue
        checked_dirs.add(dir_path)
        if not _is_trusted_dir_chain(dir_path):
            continue
        cand = dir_path / name
        if _is_trusted_executable(cand):
            return cand.resolve()

    return None


def resolve_launcher_bin(launcher_bin: str = "bui-launch") -> str:
    """Resolve bare ``bui-launch``/``bui`` to a trusted absolute host path, failing closed if absent (#256, #362)."""
    _validate_no_control_chars(launcher_bin, "launcher binary")
    if launcher_bin in ("bui-launch", "bui"):
        found = resolve_trusted_bui_bin(launcher_bin)
        if found is None:
            raise ShimError(
                f"Could not find a trusted absolute executable for {launcher_bin!r}; "
                "refusing bare PATH fallback"
            )
        return _validate_no_control_chars(str(found), "launcher binary")
    if not os.path.isabs(launcher_bin):
        raise ShimError(
            f"Launcher binary must be an absolute path (got {launcher_bin!r}); "
            "refusing bare PATH fallback"
        )
    return launcher_bin


def _parse_shim_metadata(path: Path) -> ManagedShim | None:
    """Parse compartment, target, and structured scope metadata from a bui-managed shim."""
    if not is_bui_shim(path):
        return None
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None

    meta: dict[str, str] = {}
    meta_json_lines: list[str] = []
    for line in lines:
        if line.startswith(SHIM_MARKER_PREFIX) and not meta:
            rest = line[len(SHIM_MARKER_PREFIX) :].strip()
            try:
                tokens = shlex.split(rest)
            except ValueError:
                return None
            for part in tokens:
                if "=" in part:
                    k, v = part.split("=", 1)
                    meta[k] = v
        elif line.startswith(SHIM_META_PREFIX):
            meta_json_lines.append(line[len(SHIM_META_PREFIX) :].strip())

    compartment = meta.get("compartment")
    if not compartment:
        return None

    # Require exactly one valid structured scope metadata line; otherwise fail closed (#348).
    parsed_scope: LauncherScope | None = None
    if len(meta_json_lines) == 1:
        parsed_scope = parse_launcher_scope_json(meta_json_lines[0])
    scope = (
        parsed_scope
        if parsed_scope is not None
        else unverified_fail_closed_scope(detach=False)
    )
    effective_bind_cwd = (
        scope.bind_cwd if scope.verified else (meta.get("bind_cwd", "true").lower() == "true")
    )

    return ManagedShim(
        name=path.name,
        path=path,
        compartment=compartment,
        target_binary=meta.get("target", ""),
        bind_cwd=effective_bind_cwd,
        scope=scope,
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
        # Check lexical containment inside compartment_home BEFORE calling .resolve()
        # so symlinks inside compartment_home cannot silently escape to host binaries (#383).
        if compartment_home is not None:
            p_lex = canonical_posix_path(p, abspath=True)
            comp_home_lex = canonical_posix_path(compartment_home, abspath=True)
            comp_home_res = (
                compartment_home.resolve()
                if compartment_home.exists()
                else comp_home_lex
            )
            if is_within_path(p_lex, comp_home_lex) or is_within_path(p_lex, comp_home_res):
                if not os.path.lexists(p):
                    raise ShimError(f"Binary not found: {p}")
                resolved = p.resolve()
                if not is_within_path(resolved, comp_home_res):
                    raise ShimError(
                        f"Refusing symlink inside compartment home that escapes "
                        f"{compartment_home}: {p} -> {resolved}"
                    )
                if not resolved.exists():
                    raise ShimError(f"Binary not found: {p}")
                _validate_no_control_chars(str(resolved), "resolved target binary")
                rel = resolved.relative_to(comp_home_res)
                sandbox_target = f"/home/sandbox/{rel}"
                _validate_no_control_chars(sandbox_target, "sandbox target binary")
                return sandbox_target, resolved.name

        if not p.exists():
            raise ShimError(f"Binary not found: {p}")
        resolved = p.resolve()
        _validate_no_control_chars(str(resolved), "resolved target binary")
        # If the user passed a path resolving inside the compartment's host home dir, map to /home/sandbox/...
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

    # 3. Bare command name: resolve on trusted absolute, non-world-writable host PATH
    #    (skipping relative dirs like '.', world-writable dirs, and bui shims, #362)
    path_env = os.environ.get("PATH", "")
    resolved_host: Path | None = None
    for dir_str in path_env.split(os.pathsep):
        if not dir_str:
            continue
        dir_path = Path(dir_str)
        if not dir_path.is_absolute() or not _is_trusted_dir_chain(dir_path):
            continue
        candidate = dir_path / spec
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
        comp_home_res = compartment_home.resolve()
        for subdir in (".local/bin", ".deno/bin", ".cargo/bin", ".npm-global/bin", "bin"):
            candidate = compartment_home / subdir / spec
            if not os.path.lexists(candidate):
                continue
            resolved_cand = candidate.resolve()
            if not is_within_path(resolved_cand, comp_home_res):
                raise ShimError(
                    f"Refusing symlink inside compartment home that escapes "
                    f"{compartment_home}: {candidate} -> {resolved_cand}"
                )
            if candidate.is_file() and os.access(candidate, os.X_OK):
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
    validated_secrets: list[str] = []
    for sec_key in secret_names or []:
        try:
            valid_key = validate_secret_key(sec_key)
        except CompartmentError as e:
            raise ShimError(str(e)) from e
        validated_secrets.append(valid_key)
        parts.extend(["--secret", shlex.quote(valid_key)])
    validated_binds: list[str] = []
    for p in extra_binds or []:
        p_str = _validate_no_control_chars(str(p), "extra bind path")
        validated_binds.append(p_str)
        parts.extend(["--bind", shlex.quote(p_str)])
    validated_env: list[str] = []
    for env_spec in extra_env or []:
        _validate_no_control_chars(env_spec, "extra env")
        if "=" not in env_spec or not env_spec.split("=", 1)[0]:
            raise ShimError(
                f"Invalid --bind-env value {env_spec!r}: expected VAR=VALUE"
            )
        validated_env.append(env_spec)
        parts.extend(["--bind-env", shlex.quote(env_spec)])
    parts.extend(["--", shlex.quote(target_binary), '"$@"'])

    scope = LauncherScope(
        no_secrets=bool(no_secrets),
        secret_names=tuple(dict.fromkeys(validated_secrets)),
        bind_cwd=bool(bind_cwd),
        extra_binds=tuple(validated_binds),
        extra_env=tuple(validated_env),
        detach=False,
        verified=True,
    )
    marker = (
        f"{SHIM_MARKER_PREFIX} "
        f"compartment={shlex.quote(compartment)} "
        f"target={shlex.quote(target_binary)} "
        f"bind_cwd={'true' if bind_cwd else 'false'}"
    )
    meta_line = f"{SHIM_META_PREFIX} {serialize_launcher_scope(scope)}"
    return f"#!/bin/sh\n{marker}\n{meta_line}\nexec {' '.join(parts)}\n"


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

    try:
        verify_owned_dir_chain(target_bin_dir, create_mode=0o755)
    except (PermissionError, OSError) as e:
        raise ShimError(f"Untrusted shim directory {target_bin_dir}: {e}") from e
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
    # following it and clobbering an unrelated target file; mode 0o700 prevents other
    # local users from reading --bind-env values embedded in the shim script (#384).
    tmp_shim = target_bin_dir / f".{final_name}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        write_file_atomic(tmp_shim, content, 0o700)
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

    scope = LauncherScope(
        no_secrets=bool(no_secrets),
        secret_names=tuple(dict.fromkeys(secret_names or ())),
        bind_cwd=bool(bind_cwd),
        extra_binds=tuple(str(p) for p in (extra_binds or ())),
        extra_env=tuple(extra_env or ()),
        detach=False,
        verified=True,
    )
    return ManagedShim(
        name=final_name,
        path=shim_path,
        compartment=comp.name,
        target_binary=target_binary,
        bind_cwd=bind_cwd,
        scope=scope,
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
    try:
        verify_owned_dir_chain(target_bin_dir, allow_missing_leaf=True)
    except (PermissionError, OSError) as e:
        raise ShimError(f"Untrusted shim directory {target_bin_dir}: {e}") from e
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
