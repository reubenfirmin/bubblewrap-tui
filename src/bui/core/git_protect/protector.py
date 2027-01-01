"""Pre-launch RW mount scanning, ancestor anchoring, and read-only ``.git`` bind planning (#277)."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import TYPE_CHECKING

from bui.core.git_protect.config_parser import (
    BARE_GIT_CONTROL_NAMES,
    BARE_GIT_QUARANTINE_NAMES,
    GitProtectionError,
    _GIT_BOOL_LITERALS,
    _MAX_INCLUDE_DEPTH,
    _collect_commondir_files_in_git_dir,
    _collect_config_files_in_git_dir,
    _collect_hooks_dirs_in_git_dir,
    _extract_command_path_candidates,
    _iter_git_config_items,
    _iter_git_dir_control_entries,
    _normalize_lexical,
    _parse_git_config_includes,
    _resolve_git_config_path,
    _resolve_symlink_hops,
    _validate_git_dir_symlinks,
    is_bare_git_dir,
    is_bare_git_dir_fd,
)
from bui.core.git_protect.quarantine import GitProtectionSnapshot, _MAX_SCAN_DIRS
from bui.core.model.bound_directory import BoundDirectory

if TYPE_CHECKING:
    from bui.core.model.sandbox_config import SandboxConfig


def _dest_for(host_target: Path, host_root: Path, sandbox_root: Path) -> Path | None:
    """Return sandbox destination path, or ``None`` when identical to ``host_target``."""
    if sandbox_root == host_root:
        return None
    return sandbox_root / host_target.relative_to(host_root)


def _is_under_any(path: Path, roots: set[Path]) -> bool:
    norm = _normalize_lexical(path)
    return any(norm == r or r in norm.parents for r in roots)


def _find_rw_mounts_for(
    target: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
    *,
    include_nested: bool = False,
) -> list[tuple[Path, Path, Path, Path]]:
    """Return deepest matching ``(host_root, sandbox_root, resolved_root, canonical_host_target)``
    for each distinct sandbox destination containing ``target``.

    When ``include_nested=True``, also matches narrower RW mounts (e.g. single-file
    or subdirectory ``--bind-rw`` mounts) whose host root lies strictly inside
    ``target`` so protected Git control/hooks/template directories cannot be
    bypassed by binding an individual file inside them (#380).
    """
    norm_target = _normalize_lexical(target)
    best_by_dest: dict[Path, tuple[int, Path, Path, Path, Path]] = {}

    resolved_target_cache: Path | None = None
    resolved_target_computed = False

    def _get_resolved_target() -> Path | None:
        nonlocal resolved_target_cache, resolved_target_computed
        if not resolved_target_computed:
            resolved_target_computed = True
            try:
                resolved_target_cache = norm_target.resolve(strict=False)
            except OSError:
                resolved_target_cache = None
        return resolved_target_cache

    for host_root, sandbox_root, resolved_root in rw_mounts:
        norm_root = _normalize_lexical(host_root)
        rel: Path | None = None
        if norm_target == norm_root or norm_root in norm_target.parents:
            rel = norm_target.relative_to(norm_root)
        else:
            # Also check resolved parent AND resolved target itself when traversing a host symlink (#247)
            try:
                resolved_parent = norm_target.parent.resolve()
                resolved_candidate = resolved_parent / norm_target.name
                if resolved_candidate == resolved_root or resolved_root in resolved_candidate.parents:
                    rel = resolved_candidate.relative_to(resolved_root)
            except OSError:
                pass
            if rel is None:
                resolved_target = _get_resolved_target()
                if resolved_target is not None and (
                    resolved_target == resolved_root or resolved_root in resolved_target.parents
                ):
                    rel = resolved_target.relative_to(resolved_root)
            if rel is None and include_nested:
                if norm_target in norm_root.parents:
                    rel = Path(".")
                else:
                    resolved_target = _get_resolved_target()
                    if resolved_target is not None and resolved_target in resolved_root.parents:
                        rel = Path(".")
        if rel is None:
            continue

        canonical_host = norm_root if rel == Path(".") else (norm_root / rel)
        sandbox_dest = sandbox_root if rel == Path(".") else (sandbox_root / rel)
        depth = len(norm_root.parts)
        prev = best_by_dest.get(sandbox_dest)
        if prev is None or depth > prev[0]:
            best_by_dest[sandbox_dest] = (depth, host_root, sandbox_root, resolved_root, canonical_host)

    return [
        (host_root, sandbox_root, resolved_root, canonical_host)
        for _dest, (_depth, host_root, sandbox_root, resolved_root, canonical_host) in sorted(
            best_by_dest.items(), key=lambda item: (len(item[0].parts), str(item[0]))
        )
    ]


def _ensure_no_symlink_components(host_root: Path, host_target: Path) -> None:
    """Raise ``GitProtectionError`` if ``host_target`` or any component under ``host_root`` is a symlink."""
    norm_root = _normalize_lexical(host_root)
    norm_target = _normalize_lexical(host_target)
    try:
        rel = norm_target.relative_to(norm_root)
    except ValueError:
        resolved_root = norm_root.resolve()
        resolved_parent = norm_target.parent.resolve()
        rel = (resolved_parent / norm_target.name).relative_to(resolved_root)

    cur = norm_root
    for part in rel.parts:
        cur = cur / part
        try:
            if cur.is_symlink():
                raise GitProtectionError(
                    f"Refusing to mount symlinked path along protected git target: {cur}"
                )
        except OSError as e:
            raise GitProtectionError(f"Cannot inspect git path {cur}: {e}") from e


def _anchor_ancestors(
    host_root: Path,
    sandbox_root: Path,
    host_target: Path,
    binds: list[BoundDirectory],
    protected_non_rw_dests: set[Path] | frozenset[Path] = frozenset(),
    *,
    rw_mounts: list[tuple[Path, Path, Path]] | None = None,
) -> None:
    """Emit RW mountpoint anchors top-down from the shallowest enclosing RW mount (#349).

    When overlapping RW mounts cover ``sandbox_target`` (e.g. outer ``/workspace``
    plus inner ``--bind-cwd`` ``/workspace/a/b``), anchoring only from the deepest
    mount leaves intermediate directories like ``/workspace/a`` movable from the
    outer mount. Starting from the shallowest enclosing RW mount anchors every
    intermediate directory top-down (including ancestors above ``empty_tmpfs`` masks).
    """
    norm_root = _normalize_lexical(host_root)
    norm_target = _normalize_lexical(host_target)
    try:
        rel_primary = norm_target.relative_to(norm_root)
    except ValueError:
        return

    norm_sroot = _normalize_lexical(sandbox_root)
    sandbox_target = norm_sroot if rel_primary == Path(".") else (norm_sroot / rel_primary)

    effective_mounts = rw_mounts if rw_mounts else [(host_root, sandbox_root, host_root)]
    enclosing: list[tuple[int, Path, Path]] = []
    for m_hr, m_sr, _m_rr in effective_mounts:
        n_sr = _normalize_lexical(m_sr)
        if n_sr in sandbox_target.parents:
            enclosing.append((len(n_sr.parts), _normalize_lexical(m_hr), n_sr))

    if not enclosing:
        return

    # Shallowest enclosing RW mount defines where top-down anchoring starts (#349).
    enclosing.sort(key=lambda item: item[0])
    shallowest_sr = enclosing[0][2]
    rel_from_shallowest = sandbox_target.relative_to(shallowest_sr)

    cur_s = shallowest_sr
    for part in rel_from_shallowest.parts[:-1]:
        cur_s = cur_s / part
        # Resolve the host path backing cur_s via the deepest RW mount owning cur_s.
        owner_hr: Path | None = None
        owner_sr: Path | None = None
        best_depth = -1
        for m_hr, m_sr, _m_rr in effective_mounts:
            n_sr = _normalize_lexical(m_sr)
            if cur_s == n_sr or n_sr in cur_s.parents:
                d = len(n_sr.parts)
                if d > best_depth:
                    best_depth = d
                    owner_hr = _normalize_lexical(m_hr)
                    owner_sr = n_sr
        if owner_hr is None or owner_sr is None:
            continue
        rel_owner = cur_s.relative_to(owner_sr)
        cur_h = owner_hr if rel_owner == Path(".") else (owner_hr / rel_owner)
        if cur_h.is_symlink():
            raise GitProtectionError(
                f"Refusing to anchor symlinked ancestor directory: {cur_h}"
            )
        if protected_non_rw_dests and _is_under_any(cur_s, set(protected_non_rw_dests)):
            continue
        dest_path = None if cur_h == cur_s else cur_s
        binds.append(
            BoundDirectory(
                path=cur_h,
                dest=dest_path,
                readonly=False,
                layer_after_overlays=True,
            )
        )


def _hop_resides_in_rw(
    hop: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
) -> bool:
    """Return True if the symlink entry ``hop`` itself (not merely its target) lives inside an RW mount."""
    norm_hop = _normalize_lexical(hop)
    for host_root, _sandbox_root, resolved_root in rw_mounts:
        norm_root = _normalize_lexical(host_root)
        if norm_hop == norm_root or norm_root in norm_hop.parents:
            return True
        try:
            res_parent = norm_hop.parent.resolve()
            res_hop = res_parent / norm_hop.name
            if res_hop == resolved_root or resolved_root in res_hop.parents:
                return True
        except OSError:
            pass
    return False


def _assert_no_rw_symlink_hops(
    path: Path,
    *,
    label: str,
    rw_mounts: list[tuple[Path, Path, Path]],
    allow_start_in_rw: bool = False,
) -> Path:
    """Resolve ``path`` hop-by-hop and fail closed if any symlink hop itself lies inside an RW mount (#354)."""
    symlink_hops, final_target = _resolve_symlink_hops(path)
    norm_start = _normalize_lexical(path)
    for hop in symlink_hops:
        if allow_start_in_rw and hop == norm_start:
            continue
        if _hop_resides_in_rw(hop, rw_mounts):
            raise GitProtectionError(
                f"Refusing RW mount: {label} ({path}) traverses intermediate in-workspace "
                f"symlink hop {hop}."
            )
    return final_target


def _protect_single_target_ro(
    target_path: Path,
    *,
    config_file: Path,
    label: str,
    require_exists: bool,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    protected_non_rw_dests: set[Path] | frozenset[Path],
    empty_tmpfs_dests: set[Path] | frozenset[Path] = frozenset(),
    binds: list[BoundDirectory],
    added_targets: list[Path],
) -> None:
    """Bind ``target_path`` read-only on every matching RW mount view (and reject RW symlink hops, #354, #380)."""
    matches = _find_rw_mounts_for(target_path, rw_mounts, include_nested=True)
    if not matches:
        # Even if the lexical and final resolved paths sit outside RW mounts, an
        # intermediate symlink hop inside an RW mount lets sandboxed code redirect it (#354).
        _assert_no_rw_symlink_hops(target_path, label=label, rw_mounts=rw_mounts)
        return

    for host_root, sandbox_root, _resolved_root, canonical in matches:
        _ensure_no_symlink_components(host_root, canonical)
        _assert_no_rw_symlink_hops(target_path, label=label, rw_mounts=rw_mounts)
        sandbox_target = _dest_for(canonical, host_root, sandbox_root) or canonical
        if not canonical.exists():
            if require_exists and not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
                raise GitProtectionError(
                    f"Git config {config_file} sets {label} to non-existent in-workspace path {canonical}. "
                    "Refusing RW mount because sandboxed code could create it and execute host code."
                )
            return
        effective_non_rw = set(protected_non_rw_dests) | protected_ro_sandbox_dirs
        if empty_tmpfs_dests and _is_under_any(_normalize_lexical(sandbox_target), set(empty_tmpfs_dests)):
            _anchor_ancestors(
                host_root,
                sandbox_root,
                canonical,
                binds,
                protected_non_rw_dests=effective_non_rw,
                rw_mounts=rw_mounts,
            )
            continue
        is_direct_rw_root = _normalize_lexical(canonical) == _normalize_lexical(host_root)
        if is_direct_rw_root or not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
            _anchor_ancestors(
                host_root,
                sandbox_root,
                canonical,
                binds,
                protected_non_rw_dests=effective_non_rw,
                rw_mounts=rw_mounts,
            )
            binds.append(
                BoundDirectory(
                    path=canonical,
                    dest=_dest_for(canonical, host_root, sandbox_root),
                    readonly=True,
                    layer_after_overlays=True,
                )
            )
            added_targets.append(canonical)
        if canonical.is_dir():
            protected_ro_sandbox_dirs.add(_normalize_lexical(sandbox_target))


def _check_symlink_hops_against_rw(
    symlink_path: Path,
    *,
    label: str,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    protected_non_rw_dests: set[Path] | frozenset[Path],
    empty_tmpfs_dests: set[Path] | frozenset[Path],
    binds: list[BoundDirectory],
    added_targets: list[Path],
    protect_final_target: bool = True,
) -> Path:
    """Resolve ``symlink_path`` hop-by-hop, failing closed on ANY intermediate RW symlink hop (#312)."""
    symlink_hops, final_target = _resolve_symlink_hops(symlink_path)
    norm_start = _normalize_lexical(symlink_path)
    # Every intermediate symlink hop (except the starting hook/git-control symlink itself)
    # that lands inside an RW mount MUST fail closed: sandboxed code could repoint it.
    for hop in symlink_hops:
        if hop == norm_start:
            continue
        if _hop_resides_in_rw(hop, rw_mounts):
            raise GitProtectionError(
                f"Refusing RW mount: {label} ({symlink_path}) traverses intermediate in-workspace "
                f"symlink hop {hop}."
            )
    if protect_final_target:
        _protect_single_target_ro(
            final_target,
            config_file=symlink_path,
            label=label,
            require_exists=True,
            rw_mounts=rw_mounts,
            protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            binds=binds,
            added_targets=added_targets,
        )
    elif _find_rw_mounts_for(final_target, rw_mounts, include_nested=True):
        raise GitProtectionError(
            f"Refusing RW mount: external {label} symlink ({symlink_path}) resolves into "
            f"writable workspace at {final_target}."
        )
    return final_target


def _protect_hooks_dir_symlinks(
    hooks_dir: Path,
    *,
    label: str,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    protected_non_rw_dests: set[Path] | frozenset[Path],
    empty_tmpfs_dests: set[Path] | frozenset[Path],
    binds: list[BoundDirectory],
    added_targets: list[Path],
) -> None:
    """Protect in-workspace targets of symlinked hook scripts and ancestor symlinks hop-by-hop (#247, #312, #354)."""
    if hooks_dir.is_symlink():
        target = _check_symlink_hops_against_rw(
            hooks_dir,
            label=f"{label} symlink",
            rw_mounts=rw_mounts,
            protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            binds=binds,
            added_targets=added_targets,
            protect_final_target=True,
        )
        if target.is_dir():
            hooks_dir = target
        else:
            return
    else:
        # Check ancestor symlink hops along hooks_dir (e.g. /outside/link/hooks where
        # /outside/link -> /rw_mount/hop -> /outside/safe, #354).
        resolved_hooks = _assert_no_rw_symlink_hops(
            hooks_dir,
            label=label,
            rw_mounts=rw_mounts,
        )
        if resolved_hooks != _normalize_lexical(hooks_dir) and _find_rw_mounts_for(
            resolved_hooks, rw_mounts, include_nested=True
        ):
            _protect_single_target_ro(
                resolved_hooks,
                config_file=hooks_dir,
                label=label,
                require_exists=True,
                rw_mounts=rw_mounts,
                protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
                protected_non_rw_dests=protected_non_rw_dests,
                empty_tmpfs_dests=empty_tmpfs_dests,
                binds=binds,
                added_targets=added_targets,
            )

    if not hooks_dir.is_dir():
        return

    try:
        entries = sorted(hooks_dir.iterdir())
    except OSError:
        return

    for entry in entries:
        try:
            is_sym = entry.is_symlink()
        except OSError:
            continue
        if not is_sym:
            continue
        _check_symlink_hops_against_rw(
            entry,
            label=f"{label} hook symlink ({entry.name})",
            rw_mounts=rw_mounts,
            protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            binds=binds,
            added_targets=added_targets,
            protect_final_target=True,
        )


def _is_absolute_or_tilde_config_path(raw: str) -> bool:
    return raw.startswith(("/", "~"))


def _protect_command_string(
    raw_cmd: str,
    *,
    label: str,
    config_file: Path,
    repo_root: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    protected_non_rw_dests: set[Path] | frozenset[Path],
    empty_tmpfs_dests: set[Path] | frozenset[Path],
    binds: list[BoundDirectory],
    added_targets: list[Path],
    allow_relative_targets: bool = True,
) -> None:
    for cand, is_primary_local in _extract_command_path_candidates(raw_cmd):
        if not allow_relative_targets and not _is_absolute_or_tilde_config_path(cand):
            continue
        target = _resolve_git_config_path(cand, repo_root, config_file)
        _protect_single_target_ro(
            target,
            config_file=config_file,
            label=label,
            require_exists=is_primary_local,
            rw_mounts=rw_mounts,
            protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            binds=binds,
            added_targets=added_targets,
        )


def _protect_config_exec_targets(
    config_file: Path,
    repo_root: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    protected_non_rw_dests: set[Path] | frozenset[Path],
    binds: list[BoundDirectory],
    added_targets: list[Path],
    *,
    empty_tmpfs_dests: set[Path] | frozenset[Path] = frozenset(),
    allow_relative_targets: bool = True,
) -> None:
    """Protect in-workspace Git execution targets across core/filter/diff/merge/credential/gpg/alias (#188, #312)."""
    for sec, key, val in _iter_git_config_items(config_file):
        if not val:
            continue
        if sec == "core" and key == "hookspath":
            if not allow_relative_targets and not _is_absolute_or_tilde_config_path(val):
                continue
            target = _resolve_git_config_path(val, repo_root, config_file)
            _protect_single_target_ro(
                target,
                config_file=config_file,
                label="core.hooksPath",
                require_exists=True,
                rw_mounts=rw_mounts,
                protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
                protected_non_rw_dests=protected_non_rw_dests,
                empty_tmpfs_dests=empty_tmpfs_dests,
                binds=binds,
                added_targets=added_targets,
            )
            _protect_hooks_dir_symlinks(
                target,
                label="core.hooksPath",
                rw_mounts=rw_mounts,
                protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
                protected_non_rw_dests=protected_non_rw_dests,
                empty_tmpfs_dests=empty_tmpfs_dests,
                binds=binds,
                added_targets=added_targets,
            )
            continue

        if sec == "init" and key == "templatedir":
            if not allow_relative_targets and not _is_absolute_or_tilde_config_path(val):
                continue
            target = _resolve_git_config_path(val, repo_root, config_file)
            _protect_single_target_ro(
                target,
                config_file=config_file,
                label="init.templateDir",
                require_exists=True,
                rw_mounts=rw_mounts,
                protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
                protected_non_rw_dests=protected_non_rw_dests,
                empty_tmpfs_dests=empty_tmpfs_dests,
                binds=binds,
                added_targets=added_targets,
            )
            _protect_hooks_dir_symlinks(
                target,
                label="init.templateDir",
                rw_mounts=rw_mounts,
                protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
                protected_non_rw_dests=protected_non_rw_dests,
                empty_tmpfs_dests=empty_tmpfs_dests,
                binds=binds,
                added_targets=added_targets,
            )
            _protect_hooks_dir_symlinks(
                target / "hooks",
                label="init.templateDir/hooks",
                rw_mounts=rw_mounts,
                protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
                protected_non_rw_dests=protected_non_rw_dests,
                empty_tmpfs_dests=empty_tmpfs_dests,
                binds=binds,
                added_targets=added_targets,
            )
            continue

        cmd_val: str | None = None
        label = f"{sec}.{key}"
        if sec == "core" and key in (
            "fsmonitor",
            "sshcommand",
            "pager",
            "editor",
            "askpass",
            "gitproxy",
            "alternaterefscommand",
        ):
            if key == "fsmonitor" and val.lower() in _GIT_BOOL_LITERALS:
                continue
            cmd_val = val
        elif sec == "pager":
            if val.lower() in _GIT_BOOL_LITERALS:
                continue
            cmd_val = val
        elif sec == "interactive" and key == "difffilter":
            cmd_val = val
        elif sec == "gc" and key == "recentobjectshook":
            cmd_val = val
        elif sec == "uploadpack" and key == "packobjectshook":
            cmd_val = val
        elif sec == "submodule" and key == "update" and val.startswith("!"):
            cmd_val = val[1:].lstrip()
        elif sec == "trailer" and key == "cmd":
            cmd_val = val
        elif sec == "imap" and key == "tunnel":
            cmd_val = val
        elif sec == "browser" and key in ("cmd", "path"):
            cmd_val = val
        elif sec == "man" and key in ("cmd", "path", "viewer"):
            cmd_val = val
        elif sec == "web" and key == "browser":
            cmd_val = val
        elif sec == "gui" and key == "editor":
            cmd_val = val
        elif sec == "filter" and key in ("clean", "smudge", "process"):
            cmd_val = val
        elif sec == "diff" and key in ("textconv", "external", "command"):
            cmd_val = val
        elif sec == "merge" and key == "driver":
            cmd_val = val
        elif sec in ("mergetool", "difftool") and key in ("cmd", "path"):
            cmd_val = val
        elif sec == "credential" and key == "helper":
            cmd_val = val[1:].lstrip() if val.startswith("!") else val
        elif sec == "gpg" and key in ("program", "defaultkeycommand"):
            cmd_val = val
        elif sec == "alias" and val.startswith("!"):
            cmd_val = val[1:].lstrip()
        elif sec == "sequence" and key == "editor":
            cmd_val = val
        elif sec == "sendemail" and key in ("sendmailcmd", "smtpserver"):
            cmd_val = val
        elif sec == "remote" and key in ("uploadpack", "receivepack"):
            cmd_val = val

        if cmd_val:
            _protect_command_string(
                cmd_val,
                label=label,
                config_file=config_file,
                repo_root=repo_root,
                rw_mounts=rw_mounts,
                protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
                protected_non_rw_dests=protected_non_rw_dests,
                empty_tmpfs_dests=empty_tmpfs_dests,
                binds=binds,
                added_targets=added_targets,
                allow_relative_targets=allow_relative_targets,
            )


def _protect_config_includes(
    config_file: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    binds: list[BoundDirectory],
    added_targets: list[Path],
    visited_configs: set[tuple[Path, Path, bool]],
    *,
    repo_root: Path | None = None,
    protected_non_rw_dests: set[Path] | frozenset[Path] = frozenset(),
    empty_tmpfs_dests: set[Path] | frozenset[Path] = frozenset(),
    allow_relative_targets: bool = True,
    depth: int = 0,
) -> None:
    """Protect ``[include]`` / ``[includeIf]`` targets and exec targets that fall inside any RW mount."""
    norm_cfg = _normalize_lexical(config_file)
    effective_root = _normalize_lexical(repo_root if repo_root is not None else config_file.parent)
    visit_key = (norm_cfg, effective_root, allow_relative_targets)
    if visit_key in visited_configs:
        return
    if depth > _MAX_INCLUDE_DEPTH:
        raise GitProtectionError(
            f"Git config include nesting exceeded {_MAX_INCLUDE_DEPTH} levels at {config_file}; "
            "refusing RW mount (fail-closed)."
        )
    visited_configs.add(visit_key)

    _protect_config_exec_targets(
        config_file,
        effective_root,
        rw_mounts,
        protected_ro_sandbox_dirs,
        protected_non_rw_dests,
        binds,
        added_targets,
        empty_tmpfs_dests=empty_tmpfs_dests,
        allow_relative_targets=allow_relative_targets,
    )

    for inc_path in _parse_git_config_includes(config_file):
        matches = _find_rw_mounts_for(inc_path, rw_mounts)
        if not matches:
            # Always check for intermediate RW symlink hops before accepting an empty match (#354).
            _assert_no_rw_symlink_hops(
                inc_path,
                label=f"git config include in {config_file}",
                rw_mounts=rw_mounts,
            )
            try:
                can_read = inc_path.is_file() and os.access(inc_path, os.R_OK)
            except OSError:
                can_read = False
            if can_read:
                _protect_config_includes(
                    inc_path,
                    rw_mounts,
                    protected_ro_sandbox_dirs,
                    binds,
                    added_targets,
                    visited_configs,
                    repo_root=effective_root,
                    protected_non_rw_dests=protected_non_rw_dests,
                    empty_tmpfs_dests=empty_tmpfs_dests,
                    allow_relative_targets=allow_relative_targets,
                    depth=depth + 1,
                )
            continue

        for host_root, sandbox_root, _resolved_root, canonical_inc in matches:
            _ensure_no_symlink_components(host_root, canonical_inc)
            _assert_no_rw_symlink_hops(
                inc_path,
                label=f"git config include in {config_file}",
                rw_mounts=rw_mounts,
            )

            if not canonical_inc.exists():
                raise GitProtectionError(
                    f"Git config {config_file} includes non-existent in-workspace file {canonical_inc}. "
                    "Refusing RW mount because sandboxed code could create this file and inject host git config."
                )
            if not canonical_inc.is_file():
                raise GitProtectionError(
                    f"Git config {config_file} includes non-regular in-workspace path {canonical_inc}."
                )

            sandbox_target = _dest_for(canonical_inc, host_root, sandbox_root) or canonical_inc
            effective_non_rw = set(protected_non_rw_dests) | protected_ro_sandbox_dirs
            if empty_tmpfs_dests and _is_under_any(_normalize_lexical(sandbox_target), set(empty_tmpfs_dests)):
                _anchor_ancestors(
                    host_root,
                    sandbox_root,
                    canonical_inc,
                    binds,
                    protected_non_rw_dests=effective_non_rw,
                    rw_mounts=rw_mounts,
                )
                continue
            if not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
                _anchor_ancestors(
                    host_root,
                    sandbox_root,
                    canonical_inc,
                    binds,
                    protected_non_rw_dests=effective_non_rw,
                    rw_mounts=rw_mounts,
                )
                binds.append(
                    BoundDirectory(
                        path=canonical_inc,
                        dest=_dest_for(canonical_inc, host_root, sandbox_root),
                        readonly=True,
                        layer_after_overlays=True,
                    )
                )
                added_targets.append(canonical_inc)

        _protect_config_includes(
            matches[0][3],
            rw_mounts,
            protected_ro_sandbox_dirs,
            binds,
            added_targets,
            visited_configs,
            repo_root=effective_root,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            allow_relative_targets=allow_relative_targets,
            depth=depth + 1,
        )


def _resolve_commondir_targets(commondir_file: Path) -> list[tuple[Path, bool]]:
    """Return ``(resolved_target, is_primary_exact)`` candidates for a ``commondir`` file (#342, #380).

    Modern Git trims trailing ``\\r\\n`` (preserving significant trailing spaces),
    while older Git / ``strbuf_rtrim()`` trims all trailing ASCII whitespace.
    Returning both when they differ protects either layout cleanly.
    """
    try:
        raw_text = commondir_file.read_bytes().decode("utf-8", errors="replace")
    except OSError as e:
        raise GitProtectionError(f"Unable to read {commondir_file}: {e}") from e
    raw_exact = raw_text.rstrip("\r\n")
    raw_rtrim = raw_text.rstrip(" \t\r\n\v\f")
    out: list[tuple[Path, bool]] = []
    if raw_exact:
        p = Path(raw_exact)
        out.append((_normalize_lexical(p if p.is_absolute() else (commondir_file.parent / p)), True))
    if raw_rtrim and raw_rtrim != raw_exact:
        p2 = Path(raw_rtrim)
        t2 = _normalize_lexical(p2 if p2.is_absolute() else (commondir_file.parent / p2))
        if all(existing != t2 for existing, _ in out):
            out.append((t2, False))
    return out


def _protect_commondir_files(
    norm_git_dir: Path,
    effective_root: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    inspected_git_dirs: set[tuple[Path, Path]],
    binds: list[BoundDirectory],
    added_targets: list[Path],
    visited_configs: set[tuple[Path, Path, bool]],
    *,
    protected_non_rw_dests: set[Path] | frozenset[Path],
    empty_tmpfs_dests: set[Path] | frozenset[Path],
    protect_parent_root: bool = True,
    whole_ro_git_dirs: set[Path] | None = None,
    visited_git_dirs: set[Path] | None = None,
) -> None:
    for commondir_file in _collect_commondir_files_in_git_dir(norm_git_dir):
        candidates = _resolve_commondir_targets(commondir_file)
        if not candidates:
            continue
        any_valid = False
        first_missing_rw: Path | None = None
        for common_target, is_exact in candidates:
            _assert_no_rw_symlink_hops(
                common_target,
                label=f"commondir in {commondir_file}",
                rw_mounts=rw_mounts,
            )
            common_matches = _find_rw_mounts_for(common_target, rw_mounts)
            if common_matches:
                canonical_common = common_matches[0][3]
                if canonical_common.is_symlink():
                    raise GitProtectionError(
                        f"Git commondir {commondir_file} points to symlinked in-workspace path {canonical_common}."
                    )
                if not canonical_common.is_dir():
                    if first_missing_rw is None:
                        first_missing_rw = canonical_common
                    continue
                any_valid = True
                _protect_git_dir(
                    canonical_common,
                    rw_mounts,
                    protected_ro_sandbox_dirs,
                    inspected_git_dirs,
                    binds,
                    added_targets,
                    visited_configs,
                    repo_root=effective_root,
                    protected_non_rw_dests=protected_non_rw_dests,
                    empty_tmpfs_dests=empty_tmpfs_dests,
                    whole_ro_git_dirs=whole_ro_git_dirs,
                    visited_git_dirs=visited_git_dirs,
                )
                if (
                    protect_parent_root
                    and canonical_common.name == ".git"
                    and canonical_common.parent != effective_root
                ):
                    _protect_git_dir(
                        canonical_common,
                        rw_mounts,
                        protected_ro_sandbox_dirs,
                        inspected_git_dirs,
                        binds,
                        added_targets,
                        visited_configs,
                        repo_root=canonical_common.parent,
                        protected_non_rw_dests=protected_non_rw_dests,
                        empty_tmpfs_dests=empty_tmpfs_dests,
                        whole_ro_git_dirs=whole_ro_git_dirs,
                        visited_git_dirs=visited_git_dirs,
                    )
            elif common_target.is_dir():
                any_valid = True
                _protect_git_dir(
                    common_target,
                    rw_mounts,
                    protected_ro_sandbox_dirs,
                    inspected_git_dirs,
                    binds,
                    added_targets,
                    visited_configs,
                    repo_root=effective_root,
                    protected_non_rw_dests=protected_non_rw_dests,
                    empty_tmpfs_dests=empty_tmpfs_dests,
                    whole_ro_git_dirs=whole_ro_git_dirs,
                    visited_git_dirs=visited_git_dirs,
                )
        if not any_valid and first_missing_rw is not None:
            raise GitProtectionError(
                f"Git commondir {commondir_file} points to missing/invalid in-workspace path {first_missing_rw}."
            )


def _protect_git_dir(
    git_dir: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    inspected_git_dirs: set[tuple[Path, Path]],
    binds: list[BoundDirectory],
    added_targets: list[Path],
    visited_configs: set[tuple[Path, Path, bool]],
    *,
    repo_root: Path | None = None,
    protected_non_rw_dests: set[Path] | frozenset[Path] = frozenset(),
    empty_tmpfs_dests: set[Path] | frozenset[Path] = frozenset(),
    discovered_repo_roots: list[Path] | None = None,
    whole_ro_git_dirs: set[Path] | None = None,
    visited_git_dirs: set[Path] | None = None,
) -> None:
    """Mount ``git_dir`` read-only on every matching RW view, anchor ancestors, validate symlinks, and guard includes/commondir."""
    norm_git_dir = _normalize_lexical(git_dir)
    gitdir_rw_matches = _find_rw_mounts_for(norm_git_dir, rw_mounts, include_nested=True)
    if gitdir_rw_matches and git_dir.is_symlink():
        raise GitProtectionError(f"Refusing to mount symlinked .git directory: {git_dir}")
    if not git_dir.is_dir():
        return
    if visited_git_dirs is not None:
        visited_git_dirs.add(norm_git_dir)

    # Match Git's setup.c: for a main repo without explicit linked-worktree root,
    # core.worktree in <git_dir>/config sets the repository's worktree toplevel (#312).
    effective_root = _normalize_lexical(repo_root if repo_root is not None else norm_git_dir.parent)
    if repo_root is None:
        main_cfg = norm_git_dir / "config"
        if main_cfg.is_file():
            configured_wt: Path | None = None
            for sec, key, val in _iter_git_config_items(main_cfg):
                if sec == "core" and key == "worktree" and val:
                    configured_wt = _resolve_git_config_path(val, norm_git_dir, main_cfg)
            if configured_wt is not None:
                effective_root = configured_wt

    inspect_key = (norm_git_dir, effective_root)
    if inspect_key in inspected_git_dirs:
        return
    inspected_git_dirs.add(inspect_key)
    if discovered_repo_roots is not None and effective_root not in discovered_repo_roots:
        discovered_repo_roots.append(effective_root)

    for host_root, sandbox_root, _resolved_root, canonical_git in gitdir_rw_matches:
        _ensure_no_symlink_components(host_root, canonical_git)
        sandbox_target = _dest_for(canonical_git, host_root, sandbox_root) or canonical_git
        effective_non_rw = set(protected_non_rw_dests) | protected_ro_sandbox_dirs
        if empty_tmpfs_dests and _is_under_any(_normalize_lexical(sandbox_target), set(empty_tmpfs_dests)):
            _anchor_ancestors(
                host_root,
                sandbox_root,
                canonical_git,
                binds,
                protected_non_rw_dests=effective_non_rw,
                rw_mounts=rw_mounts,
            )
            continue
        is_direct_rw_root = _normalize_lexical(canonical_git) == _normalize_lexical(host_root)
        if is_direct_rw_root or not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
            _anchor_ancestors(
                host_root,
                sandbox_root,
                canonical_git,
                binds,
                protected_non_rw_dests=effective_non_rw,
                rw_mounts=rw_mounts,
            )
            binds.append(
                BoundDirectory(
                    path=canonical_git,
                    dest=_dest_for(canonical_git, host_root, sandbox_root),
                    readonly=True,
                    layer_after_overlays=True,
                )
            )
            added_targets.append(canonical_git)
        if canonical_git.is_dir():
            protected_ro_sandbox_dirs.add(_normalize_lexical(sandbox_target))

    if gitdir_rw_matches:
        _validate_git_dir_symlinks(norm_git_dir)
        if whole_ro_git_dirs is not None:
            for _hr, _sr, _rr, canonical_git in _find_rw_mounts_for(norm_git_dir, rw_mounts):
                whole_ro_git_dirs.add(_normalize_lexical(canonical_git))
    else:
        # External/enclosing git_dir: reject any sensitive control symlink whose hop or
        # target resolves back into a writable mount (#312).
        for candidate, desc in _iter_git_dir_control_entries(norm_git_dir):
            if candidate.is_symlink():
                _check_symlink_hops_against_rw(
                    candidate,
                    label=desc,
                    rw_mounts=rw_mounts,
                    protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
                    protected_non_rw_dests=protected_non_rw_dests,
                    empty_tmpfs_dests=empty_tmpfs_dests,
                    binds=binds,
                    added_targets=added_targets,
                    protect_final_target=False,
                )

    for hooks_dir in _collect_hooks_dirs_in_git_dir(norm_git_dir):
        _protect_hooks_dir_symlinks(
            hooks_dir,
            label=str(hooks_dir),
            rw_mounts=rw_mounts,
            protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            binds=binds,
            added_targets=added_targets,
        )

    _protect_commondir_files(
        norm_git_dir,
        effective_root,
        rw_mounts,
        protected_ro_sandbox_dirs,
        inspected_git_dirs,
        binds,
        added_targets,
        visited_configs,
        protected_non_rw_dests=protected_non_rw_dests,
        empty_tmpfs_dests=empty_tmpfs_dests,
        protect_parent_root=True,
        whole_ro_git_dirs=whole_ro_git_dirs,
        visited_git_dirs=visited_git_dirs,
    )

    for cfg_file, cfg_repo_root, allow_rel_when_none in _collect_config_files_in_git_dir(norm_git_dir):
        root_cand = cfg_repo_root if cfg_repo_root is not None else effective_root
        allow_rel = True if cfg_repo_root is not None else allow_rel_when_none
        if discovered_repo_roots is not None and cfg_repo_root is not None and cfg_repo_root not in discovered_repo_roots:
            discovered_repo_roots.append(cfg_repo_root)
        _protect_config_includes(
            cfg_file,
            rw_mounts,
            protected_ro_sandbox_dirs,
            binds,
            added_targets,
            visited_configs,
            repo_root=root_cand,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            allow_relative_targets=allow_rel,
        )


def _record_preexisting_bare_ref_entries(
    bare_dir: Path,
    recorded_bare_controls: list[Path],
    *,
    max_dirs: int = 8192,
) -> None:
    """Snapshot pre-existing bare-like ref/reflog entries inside ``<bare>/refs`` and ``<bare>/logs``.

    Real standalone bare mirrors with remote tracking branches such as ``hooks/*`` or
    ``objects/*`` alongside ``refs/remotes/origin/HEAD`` (and ``logs/refs/remotes/origin/HEAD``)
    trigger ``is_bare_git_dir_fd()`` during post-exit quarantine; recording their pre-launch
    entries/inodes prevents false corruption on clean exit while still quarantining newly
    planted ``config`` files, newly planted bare repos, or inode-replaced entries (#347).
    """
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    recorded_set = set(recorded_bare_controls)
    scanned = 0
    for sub in ("refs", "logs"):
        sub_root = bare_dir / sub
        if not sub_root.is_dir() or sub_root.is_symlink():
            continue
        queue: list[Path] = [sub_root]
        while queue and scanned < max_dirs:
            cur = queue.pop(0)
            scanned += 1
            fd: int | None = None
            try:
                fd = os.open(str(cur), os.O_RDONLY | o_dir | o_nofollow)
                if is_bare_git_dir_fd(fd, dir_name=cur.name):
                    for ctrl_name in BARE_GIT_QUARANTINE_NAMES:
                        try:
                            os.lstat(ctrl_name, dir_fd=fd)
                        except OSError:
                            continue
                        cand = cur / ctrl_name
                        if cand not in recorded_set:
                            recorded_set.add(cand)
                            recorded_bare_controls.append(cand)
                with os.scandir(fd) as it:
                    for entry in it:
                        if entry.is_dir(follow_symlinks=False):
                            queue.append(cur / entry.name)
            except OSError:
                continue
            finally:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass


def _protect_bare_git_dir(
    bare_dir: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    inspected_git_dirs: set[tuple[Path, Path]],
    binds: list[BoundDirectory],
    added_targets: list[Path],
    visited_configs: set[tuple[Path, Path, bool]],
    *,
    protected_non_rw_dests: set[Path] | frozenset[Path] = frozenset(),
    empty_tmpfs_dests: set[Path] | frozenset[Path] = frozenset(),
    discovered_repo_roots: list[Path] | None = None,
    recorded_bare_controls: list[Path] | None = None,
    whole_ro_git_dirs: set[Path] | None = None,
    visited_git_dirs: set[Path] | None = None,
) -> None:
    """Protect a bare Git repository directory by RO-binding its control entries and inspecting configs/hooks (#347)."""
    norm_bare = _normalize_lexical(bare_dir)
    bare_rw_matches = _find_rw_mounts_for(norm_bare, rw_mounts)
    bare_nested_matches = _find_rw_mounts_for(norm_bare, rw_mounts, include_nested=True)
    if bare_nested_matches and bare_dir.is_symlink():
        raise GitProtectionError(f"Refusing to mount symlinked bare git directory: {bare_dir}")
    if not bare_dir.is_dir():
        return

    effective_root = norm_bare
    main_cfg = norm_bare / "config"
    if main_cfg.is_file() and not main_cfg.is_symlink():
        configured_wt: Path | None = None
        for sec, key, val in _iter_git_config_items(main_cfg):
            if sec == "core" and key == "worktree" and val:
                configured_wt = _resolve_git_config_path(val, norm_bare, main_cfg)
        if configured_wt is not None:
            effective_root = configured_wt

    if bare_rw_matches and recorded_bare_controls is not None:
        for candidate, _desc in _iter_git_dir_control_entries(norm_bare):
            if os.path.lexists(candidate) and candidate not in recorded_bare_controls:
                recorded_bare_controls.append(candidate)
        _record_preexisting_bare_ref_entries(norm_bare, recorded_bare_controls)

    inspect_key = (norm_bare, effective_root)
    if inspect_key in inspected_git_dirs:
        return
    inspected_git_dirs.add(inspect_key)
    if discovered_repo_roots is not None and effective_root not in discovered_repo_roots:
        discovered_repo_roots.append(effective_root)

    if bare_rw_matches:
        _validate_git_dir_symlinks(norm_bare)
        for ctrl_name in BARE_GIT_CONTROL_NAMES:
            ctrl_path = norm_bare / ctrl_name
            if not os.path.lexists(ctrl_path):
                continue
            if ctrl_path.is_symlink():
                raise GitProtectionError(
                    f"Refusing to mount bare git repository with symlinked {ctrl_name}: {ctrl_path}"
                )
            _protect_single_target_ro(
                ctrl_path,
                config_file=norm_bare,
                label=f"bare git control entry ({ctrl_name})",
                require_exists=False,
                rw_mounts=rw_mounts,
                protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
                protected_non_rw_dests=protected_non_rw_dests,
                empty_tmpfs_dests=empty_tmpfs_dests,
                binds=binds,
                added_targets=added_targets,
            )
    else:
        if bare_nested_matches:
            # Narrower RW bind(s) inside an enclosing bare repo (e.g. --bind-rw /bare/hooks/pre-commit, #380).
            for ctrl_name in BARE_GIT_CONTROL_NAMES:
                ctrl_path = norm_bare / ctrl_name
                if not os.path.lexists(ctrl_path):
                    continue
                if ctrl_path.is_symlink():
                    if _find_rw_mounts_for(ctrl_path, rw_mounts, include_nested=True):
                        raise GitProtectionError(
                            f"Refusing to mount bare git repository with symlinked {ctrl_name}: {ctrl_path}"
                        )
                    continue
                _protect_single_target_ro(
                    ctrl_path,
                    config_file=norm_bare,
                    label=f"bare git control entry ({ctrl_name})",
                    require_exists=False,
                    rw_mounts=rw_mounts,
                    protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
                    protected_non_rw_dests=protected_non_rw_dests,
                    empty_tmpfs_dests=empty_tmpfs_dests,
                    binds=binds,
                    added_targets=added_targets,
                )
        for candidate, desc in _iter_git_dir_control_entries(norm_bare):
            if candidate.is_symlink():
                _check_symlink_hops_against_rw(
                    candidate,
                    label=desc,
                    rw_mounts=rw_mounts,
                    protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
                    protected_non_rw_dests=protected_non_rw_dests,
                    empty_tmpfs_dests=empty_tmpfs_dests,
                    binds=binds,
                    added_targets=added_targets,
                    protect_final_target=False,
                )

    for hooks_dir in _collect_hooks_dirs_in_git_dir(norm_bare):
        _protect_hooks_dir_symlinks(
            hooks_dir,
            label=str(hooks_dir),
            rw_mounts=rw_mounts,
            protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            binds=binds,
            added_targets=added_targets,
        )

    _protect_commondir_files(
        norm_bare,
        effective_root,
        rw_mounts,
        protected_ro_sandbox_dirs,
        inspected_git_dirs,
        binds,
        added_targets,
        visited_configs,
        protected_non_rw_dests=protected_non_rw_dests,
        empty_tmpfs_dests=empty_tmpfs_dests,
        protect_parent_root=False,
        whole_ro_git_dirs=whole_ro_git_dirs,
        visited_git_dirs=visited_git_dirs,
    )

    for cfg_file, cfg_repo_root, allow_rel_when_none in _collect_config_files_in_git_dir(norm_bare):
        root_cand = cfg_repo_root if cfg_repo_root is not None else effective_root
        allow_rel = True if cfg_repo_root is not None else allow_rel_when_none
        if discovered_repo_roots is not None and cfg_repo_root is not None and cfg_repo_root not in discovered_repo_roots:
            discovered_repo_roots.append(cfg_repo_root)
        _protect_config_includes(
            cfg_file,
            rw_mounts,
            protected_ro_sandbox_dirs,
            binds,
            added_targets,
            visited_configs,
            repo_root=root_cand,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            allow_relative_targets=allow_rel,
        )


def _protect_git_pointer_file(
    git_file: Path,
    rw_mounts: list[tuple[Path, Path, Path]],
    protected_ro_sandbox_dirs: set[Path],
    inspected_git_dirs: set[tuple[Path, Path]],
    binds: list[BoundDirectory],
    added_targets: list[Path],
    visited_configs: set[tuple[Path, Path, bool]],
    *,
    protected_non_rw_dests: set[Path] | frozenset[Path] = frozenset(),
    empty_tmpfs_dests: set[Path] | frozenset[Path] = frozenset(),
    discovered_repo_roots: list[Path] | None = None,
    whole_ro_git_dirs: set[Path] | None = None,
    visited_git_dirs: set[Path] | None = None,
) -> None:
    """Protect a ``.git`` pointer file (``gitdir: ...``) and its in-workspace target gitdir."""
    norm_file = _normalize_lexical(git_file)
    for host_root, sandbox_root, _resolved_root, canonical_file in _find_rw_mounts_for(norm_file, rw_mounts):
        _ensure_no_symlink_components(host_root, canonical_file)
        sandbox_target = _dest_for(canonical_file, host_root, sandbox_root) or canonical_file
        effective_non_rw = set(protected_non_rw_dests) | protected_ro_sandbox_dirs
        if empty_tmpfs_dests and _is_under_any(_normalize_lexical(sandbox_target), set(empty_tmpfs_dests)):
            _anchor_ancestors(
                host_root,
                sandbox_root,
                canonical_file,
                binds,
                protected_non_rw_dests=effective_non_rw,
                rw_mounts=rw_mounts,
            )
            continue
        if not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
            _anchor_ancestors(
                host_root,
                sandbox_root,
                canonical_file,
                binds,
                protected_non_rw_dests=effective_non_rw,
                rw_mounts=rw_mounts,
            )
            binds.append(
                BoundDirectory(
                    path=canonical_file,
                    dest=_dest_for(canonical_file, host_root, sandbox_root),
                    readonly=True,
                    layer_after_overlays=True,
                )
            )
            added_targets.append(canonical_file)

    try:
        content = norm_file.read_bytes().decode("utf-8", errors="replace")
    except OSError as e:
        raise GitProtectionError(f"Unable to read git pointer file {norm_file}: {e}") from e

    if not content:
        return

    # Match Git's setup.c: split strictly on LF (\n), trim trailing CR (\r),
    # and strip only leading spaces/tabs after 'gitdir:' (preserving bare \r and trailing spaces, #312, #342).
    first_line = content.split("\n", 1)[0].rstrip("\r")
    stripped_lead = first_line.lstrip(" \t")
    if not stripped_lead.lower().startswith("gitdir:"):
        return

    raw_target = stripped_lead[len("gitdir:") :].lstrip(" \t")
    if not raw_target:
        return

    target_p = Path(raw_target)
    resolved_gitdir = _normalize_lexical(
        target_p if target_p.is_absolute() else (norm_file.parent / target_p)
    )
    # Reject any intermediate RW symlink hop along gitdir: target (#354).
    _assert_no_rw_symlink_hops(
        resolved_gitdir,
        label=f"gitdir pointer in {norm_file}",
        rw_mounts=rw_mounts,
    )
    gitdir_matches = _find_rw_mounts_for(resolved_gitdir, rw_mounts)
    if gitdir_matches:
        canonical_gitdir = gitdir_matches[0][3]
        if canonical_gitdir.is_symlink() or not canonical_gitdir.is_dir():
            raise GitProtectionError(
                f"Git pointer file {norm_file} references invalid/missing in-workspace gitdir {canonical_gitdir}."
            )
        _protect_git_dir(
            canonical_gitdir,
            rw_mounts,
            protected_ro_sandbox_dirs,
            inspected_git_dirs,
            binds,
            added_targets,
            visited_configs,
            repo_root=norm_file.parent,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            discovered_repo_roots=discovered_repo_roots,
            whole_ro_git_dirs=whole_ro_git_dirs,
            visited_git_dirs=visited_git_dirs,
        )
    elif resolved_gitdir.is_dir():
        _protect_git_dir(
            resolved_gitdir,
            rw_mounts,
            protected_ro_sandbox_dirs,
            inspected_git_dirs,
            binds,
            added_targets,
            visited_configs,
            repo_root=norm_file.parent,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            discovered_repo_roots=discovered_repo_roots,
            whole_ro_git_dirs=whole_ro_git_dirs,
            visited_git_dirs=visited_git_dirs,
        )


def _find_git_entries(root_dir: Path, *, max_dirs: int = _MAX_SCAN_DIRS) -> tuple[list[Path], list[Path]]:
    """Exhaustively find ``.git`` entries and bare Git repositories within ``root_dir`` (#347, #349).

    Fails closed with :class:`GitProtectionError` if a ``.git`` entry is a symlink
    or a special (non-regular, non-directory) file such as a FIFO/socket/device.
    """
    found: list[Path] = []
    bare_dirs: list[Path] = []
    stack: list[str] = [str(root_dir)]
    dirs_scanned = 0

    while stack:
        current = stack.pop()
        dirs_scanned += 1
        if dirs_scanned > max_dirs:
            raise GitProtectionError(
                f"Git protection scan of {root_dir} exceeded {max_dirs} directories; "
                "refusing incomplete RW mount while protect_git=true. "
                "Mount a narrower project directory or disable protect_git."
            )
        cur_path = Path(current)
        is_bare = is_bare_git_dir(cur_path)
        if is_bare:
            bare_dirs.append(cur_path)
        try:
            with os.scandir(current) as it:
                for entry in it:
                    if entry.name == ".git":
                        if entry.is_symlink():
                            raise GitProtectionError(
                                f"Refusing to mount workspace containing symlinked .git entry: {entry.path}"
                            )
                        try:
                            est = entry.stat(follow_symlinks=False)
                        except OSError as e:
                            raise GitProtectionError(
                                f"Unable to stat .git entry {entry.path}: {e}"
                            ) from e
                        if not (stat.S_ISREG(est.st_mode) or stat.S_ISDIR(est.st_mode)):
                            raise GitProtectionError(
                                f"Refusing to mount workspace containing non-regular, non-directory .git entry: {entry.path}"
                            )
                        found.append(Path(entry.path))
                    elif entry.is_dir(follow_symlinks=False):
                        if is_bare and entry.name in ("objects", "refs", "logs", "hooks", "info", "worktrees", "modules"):
                            continue
                        stack.append(entry.path)
        except GitProtectionError:
            raise
        except OSError as e:
            raise GitProtectionError(
                f"Unable to scan directory {current} during git protection (fail-closed): {e}"
            ) from e

    found.sort()
    bare_dirs.sort()
    return found, bare_dirs


def _host_global_git_config_files() -> list[Path]:
    """Return readable host global/system Git config files (abspath-normalizing GIT_CONFIG_* env, #312, #380)."""
    candidates: list[Path] = []
    if "GIT_CONFIG_GLOBAL" in os.environ:
        raw_global = os.environ["GIT_CONFIG_GLOBAL"].strip()
        if raw_global:
            candidates.append(Path(os.path.abspath(raw_global)))
    else:
        xdg_cfg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        if xdg_cfg:
            candidates.append(Path(os.path.abspath(xdg_cfg)) / "git" / "config")
        else:
            try:
                candidates.append(Path.home() / ".config" / "git" / "config")
            except RuntimeError:
                pass
        try:
            candidates.append(Path.home() / ".gitconfig")
        except RuntimeError:
            pass

    if not os.environ.get("GIT_CONFIG_NOSYSTEM"):
        raw_sys = os.environ.get("GIT_CONFIG_SYSTEM", "").strip()
        candidates.append(Path(os.path.abspath(raw_sys)) if raw_sys else Path("/etc/gitconfig"))

    readable: list[Path] = []
    seen: set[Path] = set()
    for p in candidates:
        try:
            norm = _normalize_lexical(p)
            if norm in seen:
                continue
            seen.add(norm)
            if p.is_file() and os.access(p, os.R_OK):
                readable.append(p)
        except OSError:
            continue
    return readable


def _collect_git_protected_binds(
    roots: list[tuple[Path, bool, tuple[Path, ...]]],
    rw_mounts: list[tuple[Path, Path, Path]],
    *,
    max_dirs: int = _MAX_SCAN_DIRS,
    protected_non_rw_dests: set[Path] | frozenset[Path] = frozenset(),
    empty_tmpfs_dests: set[Path] | frozenset[Path] = frozenset(),
) -> tuple[list[BoundDirectory], list[Path], list[Path], set[Path]]:
    """Return ``(binds_to_add, protected_ro_targets, discovered_git_and_bare_entries, whole_ro_git_dirs)``.

    Shares ``whole_ro_git_dirs``, ``protected_ro_sandbox_dirs``, ``inspected_git_dirs``,
    ``visited_configs``, and ``discovered_repo_roots`` across all ``rw_mounts``, scanning
    enclosing ancestors + ``.git`` dirs + ``.git`` pointer files across every RW mount
    before inspecting standalone bare repos and global configs (#347).
    """
    binds: list[BoundDirectory] = []
    protected_targets: list[Path] = []
    protected_ro_sandbox_dirs: set[Path] = set()
    inspected_git_dirs: set[tuple[Path, Path]] = set()
    visited_configs: set[tuple[Path, Path, bool]] = set()
    discovered_repo_roots: list[Path] = []
    recorded_bare_controls: list[Path] = []
    whole_ro_git_dirs: set[Path] = set()
    visited_git_dirs: set[Path] = set()

    candidate_ancestors: list[Path] = []
    seen_ancestors: set[Path] = set()
    for repo_root, _scan_children, extra_ancestor_roots in roots:
        try:
            canonical_root = repo_root.resolve(strict=True)
        except OSError as e:
            raise GitProtectionError(f"Cannot resolve writable mount root {repo_root}: {e}") from e
        for base in (
            canonical_root,
            _normalize_lexical(repo_root),
            *(_normalize_lexical(extra_root) for extra_root in extra_ancestor_roots),
        ):
            for anc in base.parents:
                if anc == Path("/"):
                    break
                if anc not in seen_ancestors:
                    seen_ancestors.add(anc)
                    candidate_ancestors.append(anc)

    bare_ancestors: list[Path] = []
    for ancestor in candidate_ancestors:
        parent_git = ancestor / ".git"
        try:
            exists_lstat = os.path.lexists(parent_git)
        except OSError as e:
            raise GitProtectionError(
                f"Cannot inspect enclosing ancestor git metadata {parent_git}: {e}"
            ) from e
        if exists_lstat:
            try:
                if parent_git.is_symlink():
                    raise GitProtectionError(
                        f"Refusing symlinked enclosing .git entry at {parent_git}."
                    )
                pst = os.lstat(parent_git)
                if stat.S_ISDIR(pst.st_mode):
                    _protect_git_dir(
                        parent_git,
                        rw_mounts,
                        protected_ro_sandbox_dirs,
                        inspected_git_dirs,
                        binds,
                        protected_targets,
                        visited_configs,
                        repo_root=ancestor,
                        protected_non_rw_dests=protected_non_rw_dests,
                        empty_tmpfs_dests=empty_tmpfs_dests,
                        discovered_repo_roots=discovered_repo_roots,
                        whole_ro_git_dirs=whole_ro_git_dirs,
                        visited_git_dirs=visited_git_dirs,
                    )
                    continue
                if stat.S_ISREG(pst.st_mode):
                    _protect_git_pointer_file(
                        parent_git,
                        rw_mounts,
                        protected_ro_sandbox_dirs,
                        inspected_git_dirs,
                        binds,
                        protected_targets,
                        visited_configs,
                        protected_non_rw_dests=protected_non_rw_dests,
                        empty_tmpfs_dests=empty_tmpfs_dests,
                        discovered_repo_roots=discovered_repo_roots,
                        whole_ro_git_dirs=whole_ro_git_dirs,
                        visited_git_dirs=visited_git_dirs,
                    )
                    continue
                raise GitProtectionError(
                    f"Refusing special (non-file, non-directory) enclosing .git entry at {parent_git}."
                )
            except GitProtectionError:
                raise
            except OSError as e:
                raise GitProtectionError(
                    f"Failed to inspect enclosing git metadata {parent_git}: {e}"
                ) from e
        elif is_bare_git_dir(ancestor):
            bare_ancestors.append(ancestor)

    entries: list[Path] = []
    seen_entries: set[Path] = set()
    bare_dirs: list[Path] = []
    seen_bare_dirs: set[Path] = set()
    for repo_root, scan_children, _extra in roots:
        if not scan_children:
            continue
        r_entries, r_bare_dirs = _find_git_entries(repo_root, max_dirs=max_dirs)
        for e in r_entries:
            ne = _normalize_lexical(e)
            if ne not in seen_entries:
                seen_entries.add(ne)
                entries.append(e)
        for b in r_bare_dirs:
            nb = _normalize_lexical(b)
            if nb not in seen_bare_dirs:
                seen_bare_dirs.add(nb)
                bare_dirs.append(b)

    dir_entries = [e for e in entries if e.is_dir()]
    file_entries = [e for e in entries if e.is_file()]

    for git_dir in dir_entries:
        _protect_git_dir(
            git_dir,
            rw_mounts,
            protected_ro_sandbox_dirs,
            inspected_git_dirs,
            binds,
            protected_targets,
            visited_configs,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            discovered_repo_roots=discovered_repo_roots,
            whole_ro_git_dirs=whole_ro_git_dirs,
            visited_git_dirs=visited_git_dirs,
        )

    for git_file in file_entries:
        _protect_git_pointer_file(
            git_file,
            rw_mounts,
            protected_ro_sandbox_dirs,
            inspected_git_dirs,
            binds,
            protected_targets,
            visited_configs,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            discovered_repo_roots=discovered_repo_roots,
            whole_ro_git_dirs=whole_ro_git_dirs,
            visited_git_dirs=visited_git_dirs,
        )

    for bare_dir in (*bare_ancestors, *bare_dirs):
        norm_bare = _normalize_lexical(bare_dir)
        if norm_bare in whole_ro_git_dirs or norm_bare in visited_git_dirs:
            # Already protected via _protect_git_dir() (e.g. separate-git-dir referenced
            # by work/.git across any RW mount); do not re-inspect as a standalone bare repo
            # with repo_root=sep-gitdir (#347).
            continue
        _protect_bare_git_dir(
            bare_dir,
            rw_mounts,
            protected_ro_sandbox_dirs,
            inspected_git_dirs,
            binds,
            protected_targets,
            visited_configs,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
            discovered_repo_roots=discovered_repo_roots,
            recorded_bare_controls=recorded_bare_controls,
            whole_ro_git_dirs=whole_ro_git_dirs,
            visited_git_dirs=visited_git_dirs,
        )

    # Inspect readable host global/system git configs against each repo root and RW mount (#312, #380)
    global_configs = _host_global_git_config_files()
    if global_configs:
        actual_repo_roots: list[Path] = list(discovered_repo_roots)
        for entry in entries:
            if entry.is_file():
                parent = _normalize_lexical(entry.parent)
                if parent not in actual_repo_roots:
                    actual_repo_roots.append(parent)
        for anc in candidate_ancestors:
            norm_anc = _normalize_lexical(anc)
            if os.path.lexists(anc / ".git") or (
                norm_anc not in whole_ro_git_dirs
                and norm_anc not in visited_git_dirs
                and is_bare_git_dir(anc)
            ):
                if norm_anc not in actual_repo_roots:
                    actual_repo_roots.append(norm_anc)
        actual_repo_root_set = set(actual_repo_roots)
        for gcfg in global_configs:
            # RO-bind global/system git configs that reside inside any RW mount (#380).
            _protect_single_target_ro(
                gcfg,
                config_file=gcfg,
                label="global/system git config",
                require_exists=True,
                rw_mounts=rw_mounts,
                protected_ro_sandbox_dirs=protected_ro_sandbox_dirs,
                protected_non_rw_dests=protected_non_rw_dests,
                empty_tmpfs_dests=empty_tmpfs_dests,
                binds=binds,
                added_targets=protected_targets,
            )
            for r_root in actual_repo_roots:
                _protect_config_includes(
                    gcfg,
                    rw_mounts,
                    protected_ro_sandbox_dirs,
                    binds,
                    protected_targets,
                    visited_configs,
                    repo_root=r_root,
                    protected_non_rw_dests=protected_non_rw_dests,
                    empty_tmpfs_dests=empty_tmpfs_dests,
                    allow_relative_targets=True,
                )
            # Non-git RW mounts (even alongside a git repo mount): still guard global
            # [include]/[includeIf] and absolute/~ exec paths pointing inside those RW mounts.
            for repo_root, _scan_children, _extra in roots:
                norm_rr = _normalize_lexical(repo_root)
                if norm_rr not in actual_repo_root_set:
                    _protect_config_includes(
                        gcfg,
                        rw_mounts,
                        protected_ro_sandbox_dirs,
                        binds,
                        protected_targets,
                        visited_configs,
                        repo_root=norm_rr,
                        protected_non_rw_dests=protected_non_rw_dests,
                        empty_tmpfs_dests=empty_tmpfs_dests,
                        allow_relative_targets=False,
                    )

    all_known_entries = [*entries, *recorded_bare_controls, *sorted(whole_ro_git_dirs)]
    return binds, protected_targets, all_known_entries, whole_ro_git_dirs


def apply_git_protection(
    config: SandboxConfig,
    *,
    max_dirs: int = _MAX_SCAN_DIRS,
) -> list[Path]:
    """Append ancestor mountpoint anchors and RO ``.git`` / bare-repo binds on all RW mounts (#188, #347, #349, #380).

    Must be called *after* read-write binds (such as ``bind_cwd`` and
    compartment mounts). Resolves symlinked RW bind roots so bwrap's symlink
    dereference never bypasses protection, scans exhaustively (failing closed
    if incomplete), and records ``config.git_protection_snapshot`` (with pre-launch
    ``(st_dev, st_ino)`` tuples) for post-exit quarantine of newly created or
    inode-swapped ``.git`` and bare-repo entries.
    """
    existing_keys = {
        (bd.dest or bd.path, bd.readonly, bd.empty_tmpfs) for bd in config.bound_dirs
    }
    rw_mounts: list[tuple[Path, Path, Path]] = []
    rw_dir_roots: list[Path] = []
    lexical_roots_by_canonical: dict[Path, list[Path]] = {}

    def _record_lexical_root(resolved_path: Path, raw_path: Path) -> None:
        norm_resolved = _normalize_lexical(resolved_path)
        norm_raw = _normalize_lexical(raw_path)
        if norm_raw == norm_resolved:
            return
        bucket = lexical_roots_by_canonical.setdefault(norm_resolved, [])
        if norm_raw not in bucket:
            bucket.append(norm_raw)

    def _register_rw_root(raw_path: Path, sandbox_dest: Path, *, label: str) -> None:
        try:
            is_link = raw_path.is_symlink()
            if is_link:
                resolved = raw_path.resolve(strict=True)
                if not resolved.is_dir():
                    raise GitProtectionError(
                        f"Symlinked {label} {raw_path} resolves to non-directory {resolved}."
                    )
                rw_mounts.append((resolved, sandbox_dest, resolved))
                rw_dir_roots.append(resolved)
                _record_lexical_root(resolved, raw_path)
            else:
                if raw_path.is_dir():
                    resolved = raw_path.resolve(strict=True)
                    rw_mounts.append((resolved, sandbox_dest, resolved))
                    rw_dir_roots.append(resolved)
                    _record_lexical_root(resolved, raw_path)
                elif raw_path.is_file():
                    # Include single-file RW binds in target matching (#380)
                    resolved = raw_path.resolve(strict=True)
                    rw_mounts.append((resolved, sandbox_dest, resolved))
                    _record_lexical_root(resolved, raw_path)
        except GitProtectionError:
            raise
        except OSError as e:
            if raw_path.is_symlink():
                raise GitProtectionError(
                    f"Cannot resolve symlinked {label} {raw_path}: {e}"
                ) from e
            if os.path.lexists(raw_path):
                raise GitProtectionError(
                    f"Cannot resolve {label} {raw_path}: {e}"
                ) from e

    for bd in config.bound_dirs:
        if bd.readonly or bd.device or bd.empty_tmpfs:
            continue
        _register_rw_root(bd.path, bd.dest or bd.path, label="RW bind root")

    # Source-less persistent overlays emit a direct RW `--bind <write_dir> <dest>` in bwrap;
    # protect non-compartment ones just like explicit RW binds (#308).
    direct_rw_overlay_dests: set[Path] = set()
    for ov in config.overlays:
        if (
            ov.mode == "persistent"
            and not ov.source
            and ov.write_dir
            and ov.dest
            and not getattr(ov, "internal_compartment_storage", False)
        ):
            ov_dest = Path(ov.dest)
            direct_rw_overlay_dests.add(_normalize_lexical(ov_dest))
            _register_rw_root(
                Path(ov.write_dir),
                ov_dest,
                label="persistent overlay RW root",
            )

    ro_dests = {
        _normalize_lexical(bd.dest or bd.path)
        for bd in config.bound_dirs
        if bd.readonly or bd.empty_tmpfs
    }
    empty_tmpfs_dests = {
        _normalize_lexical(bd.dest or bd.path)
        for bd in config.bound_dirs
        if bd.empty_tmpfs
    }
    overlay_dests = {
        _normalize_lexical(Path(ov.dest))
        for ov in config.overlays
        if ov.dest and _normalize_lexical(Path(ov.dest)) not in direct_rw_overlay_dests
    }
    protected_non_rw_dests = ro_dests | overlay_dests

    added: list[Path] = []
    seen_targets: set[Path] = set()
    known_entries: set[Path] = set()
    known_inodes: dict[str, tuple[int, int]] = {}
    all_ro_git_dirs: set[Path] = set()
    scanned_roots: set[Path] = set()
    root_specs: list[tuple[Path, bool, tuple[Path, ...]]] = []
    for host_root, _sandbox_root, _resolved_root in rw_mounts:
        norm_root = _normalize_lexical(host_root)
        if norm_root in scanned_roots:
            continue
        scanned_roots.add(norm_root)
        root_specs.append(
            (
                host_root,
                host_root.is_dir(),
                tuple(lexical_roots_by_canonical.get(norm_root, ())),
            )
        )

    pending_binds: list[BoundDirectory] = []
    if root_specs:
        binds, targets, entries, ro_git_dirs = _collect_git_protected_binds(
            root_specs,
            rw_mounts=rw_mounts,
            max_dirs=max_dirs,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
        )
        all_ro_git_dirs.update(ro_git_dirs)
        for entry in entries:
            norm_entry = _normalize_lexical(entry)
            known_entries.add(norm_entry)
            try:
                est = os.lstat(norm_entry)
                known_inodes[os.path.normpath(str(norm_entry))] = (est.st_dev, est.st_ino)
            except OSError:
                pass
        pending_binds.extend(binds)

        for target in targets:
            if target not in seen_targets:
                seen_targets.add(target)
                added.append(target)

    # Never emit an RW ancestor anchor at or beneath any RO/empty_tmpfs-protected directory
    # (even when narrower RW binds precede outer RW repo binds, #380).
    all_ro_guard_dests = set(ro_dests) | {
        _normalize_lexical(bd.dest or bd.path)
        for bd in pending_binds
        if bd.readonly or bd.empty_tmpfs
    }
    for bd in pending_binds:
        dest_norm = _normalize_lexical(bd.dest or bd.path)
        if not bd.readonly and not bd.empty_tmpfs:
            if _is_under_any(dest_norm, all_ro_guard_dests):
                continue
            if bd.layer_after_overlays and overlay_dests:
                if any(dest_norm in ov.parents for ov in overlay_dests):
                    bd.layer_after_overlays = False
        key = (bd.dest or bd.path, bd.readonly, bd.empty_tmpfs)
        if key in existing_keys:
            continue
        config.bound_dirs.append(bd)
        existing_keys.add(key)

    config.git_protection_snapshot = GitProtectionSnapshot(
        rw_roots=tuple(dict.fromkeys(rw_dir_roots)),
        known_git_entries=frozenset(known_entries),
        known_entry_inodes=tuple(
            (path, dev, ino) for path, (dev, ino) in sorted(known_inodes.items())
        ),
        ro_git_dirs=frozenset(all_ro_git_dirs),
    )
    return added
