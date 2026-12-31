"""Pre-launch RW mount scanning, ancestor anchoring, and read-only ``.git`` bind planning (#277)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

from bui.core.git_protect.config_parser import (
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
) -> list[tuple[Path, Path, Path, Path]]:
    """Return deepest matching ``(host_root, sandbox_root, resolved_root, canonical_host_target)``
    for each distinct sandbox destination containing ``target``.
    """
    norm_target = _normalize_lexical(target)
    best_by_dest: dict[Path, tuple[int, Path, Path, Path, Path]] = {}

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
                try:
                    resolved_target = norm_target.resolve(strict=False)
                    if resolved_target == resolved_root or resolved_root in resolved_target.parents:
                        rel = resolved_target.relative_to(resolved_root)
                except OSError:
                    pass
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
        for _depth, host_root, sandbox_root, resolved_root, canonical_host in best_by_dest.values()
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
) -> None:
    """Emit RW mountpoint anchors top-down for every directory strictly between ``host_root`` and ``host_target``."""
    norm_root = _normalize_lexical(host_root)
    norm_target = _normalize_lexical(host_target)
    try:
        rel = norm_target.relative_to(norm_root)
    except ValueError:
        return

    cur = host_root
    for part in rel.parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise GitProtectionError(
                f"Refusing to anchor symlinked ancestor directory: {cur}"
            )
        dest_path = _dest_for(cur, host_root, sandbox_root)
        dest_norm = _normalize_lexical(dest_path or cur)
        if protected_non_rw_dests and _is_under_any(dest_norm, set(protected_non_rw_dests)):
            continue
        binds.append(
            BoundDirectory(
                path=cur,
                dest=dest_path,
                readonly=False,
                layer_after_overlays=True,
            )
        )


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
    """Bind ``target_path`` read-only on every matching RW mount view."""
    matches = _find_rw_mounts_for(target_path, rw_mounts)
    if not matches:
        return

    for host_root, sandbox_root, _resolved_root, canonical in matches:
        _ensure_no_symlink_components(host_root, canonical)
        if not canonical.exists():
            if require_exists:
                raise GitProtectionError(
                    f"Git config {config_file} sets {label} to non-existent in-workspace path {canonical}. "
                    "Refusing RW mount because sandboxed code could create it and execute host code."
                )
            return
        sandbox_target = _dest_for(canonical, host_root, sandbox_root) or canonical
        if empty_tmpfs_dests and _is_under_any(_normalize_lexical(sandbox_target), set(empty_tmpfs_dests)):
            continue
        if not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
            _anchor_ancestors(
                host_root,
                sandbox_root,
                canonical,
                binds,
                protected_non_rw_dests=protected_non_rw_dests,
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
        if _find_rw_mounts_for(hop, rw_mounts):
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
    elif _find_rw_mounts_for(final_target, rw_mounts):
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
    """Protect in-workspace targets of symlinked hook scripts hop-by-hop (#247, #312)."""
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

        cmd_val: str | None = None
        label = f"{sec}.{key}"
        if sec == "core" and key in ("fsmonitor", "sshcommand", "pager", "editor", "askpass", "gitproxy"):
            if key == "fsmonitor" and val.lower() in _GIT_BOOL_LITERALS:
                continue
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
        elif sec == "sendemail" and key == "sendmailcmd":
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
            if empty_tmpfs_dests and _is_under_any(_normalize_lexical(sandbox_target), set(empty_tmpfs_dests)):
                continue
            if not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
                _anchor_ancestors(
                    host_root,
                    sandbox_root,
                    canonical_inc,
                    binds,
                    protected_non_rw_dests=protected_non_rw_dests,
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
) -> None:
    """Mount ``git_dir`` read-only on every matching RW view, anchor ancestors, validate symlinks, and guard includes/commondir."""
    norm_git_dir = _normalize_lexical(git_dir)
    gitdir_rw_matches = _find_rw_mounts_for(norm_git_dir, rw_mounts)
    if gitdir_rw_matches and git_dir.is_symlink():
        raise GitProtectionError(f"Refusing to mount symlinked .git directory: {git_dir}")
    if not git_dir.is_dir():
        return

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
        if empty_tmpfs_dests and _is_under_any(_normalize_lexical(sandbox_target), set(empty_tmpfs_dests)):
            continue
        if not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
            _anchor_ancestors(
                host_root,
                sandbox_root,
                canonical_git,
                binds,
                protected_non_rw_dests=protected_non_rw_dests,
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
        protected_ro_sandbox_dirs.add(_normalize_lexical(sandbox_target))

    if gitdir_rw_matches:
        _validate_git_dir_symlinks(norm_git_dir)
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

    for commondir_file in _collect_commondir_files_in_git_dir(norm_git_dir):
        try:
            raw_common = commondir_file.read_bytes().decode("utf-8", errors="replace").rstrip("\r\n")
        except OSError as e:
            raise GitProtectionError(f"Unable to read {commondir_file}: {e}") from e
        if not raw_common:
            continue
        common_p = Path(raw_common)
        common_target = _normalize_lexical(
            common_p if common_p.is_absolute() else (commondir_file.parent / common_p)
        )
        common_matches = _find_rw_mounts_for(common_target, rw_mounts)
        if common_matches:
            canonical_common = common_matches[0][3]
            if canonical_common.is_symlink() or not canonical_common.is_dir():
                raise GitProtectionError(
                    f"Git commondir {commondir_file} points to missing/invalid in-workspace path {canonical_common}."
                )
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
            )
            if canonical_common.parent != effective_root:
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
                )
        elif common_target.is_dir():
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
) -> None:
    """Protect a ``.git`` pointer file (``gitdir: ...``) and its in-workspace target gitdir."""
    norm_file = _normalize_lexical(git_file)
    for host_root, sandbox_root, _resolved_root, canonical_file in _find_rw_mounts_for(norm_file, rw_mounts):
        _ensure_no_symlink_components(host_root, canonical_file)
        sandbox_target = _dest_for(canonical_file, host_root, sandbox_root) or canonical_file
        if empty_tmpfs_dests and _is_under_any(_normalize_lexical(sandbox_target), set(empty_tmpfs_dests)):
            continue
        if not _is_under_any(sandbox_target, protected_ro_sandbox_dirs):
            _anchor_ancestors(
                host_root,
                sandbox_root,
                canonical_file,
                binds,
                protected_non_rw_dests=protected_non_rw_dests,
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
        )


def _find_git_entries(root_dir: Path, *, max_dirs: int = _MAX_SCAN_DIRS) -> list[Path]:
    """Exhaustively find ``.git`` files/directories within ``root_dir`` using ``os.scandir``."""
    found: list[Path] = []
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
        try:
            with os.scandir(current) as it:
                for entry in it:
                    if entry.name == ".git":
                        if entry.is_symlink():
                            raise GitProtectionError(
                                f"Refusing to mount workspace containing symlinked .git entry: {entry.path}"
                            )
                        found.append(Path(entry.path))
                    elif entry.is_dir(follow_symlinks=False):
                        stack.append(entry.path)
        except OSError as e:
            raise GitProtectionError(
                f"Unable to scan directory {current} during git protection (fail-closed): {e}"
            ) from e

    found.sort()
    return found


def _host_global_git_config_files() -> list[Path]:
    """Return readable host global/system Git config files (honoring GIT_CONFIG_* env, #312)."""
    candidates: list[Path] = []
    if "GIT_CONFIG_GLOBAL" in os.environ:
        raw_global = os.environ["GIT_CONFIG_GLOBAL"].strip()
        if raw_global:
            candidates.append(Path(raw_global))
    else:
        xdg_cfg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        if xdg_cfg:
            candidates.append(Path(xdg_cfg) / "git" / "config")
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
        candidates.append(Path(raw_sys) if raw_sys else Path("/etc/gitconfig"))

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
    repo_root: Path,
    rw_mounts: list[tuple[Path, Path, Path]] | None = None,
    *,
    max_dirs: int = _MAX_SCAN_DIRS,
    protected_non_rw_dests: set[Path] | frozenset[Path] = frozenset(),
    empty_tmpfs_dests: set[Path] | frozenset[Path] = frozenset(),
) -> tuple[list[BoundDirectory], list[Path], list[Path]]:
    """Return ``(binds_to_add, protected_ro_targets, discovered_git_entries)``."""
    binds: list[BoundDirectory] = []
    protected_targets: list[Path] = []
    protected_ro_sandbox_dirs: set[Path] = set()
    inspected_git_dirs: set[tuple[Path, Path]] = set()
    visited_configs: set[tuple[Path, Path, bool]] = set()
    discovered_repo_roots: list[Path] = []

    if rw_mounts is None:
        rw_mounts = [(repo_root, repo_root, repo_root.resolve())]

    try:
        canonical_root = repo_root.resolve(strict=True)
    except OSError as e:
        raise GitProtectionError(f"Cannot resolve writable mount root {repo_root}: {e}") from e

    candidate_ancestors: list[Path] = []
    seen_ancestors: set[Path] = set()
    for base in (canonical_root, _normalize_lexical(repo_root)):
        for anc in base.parents:
            if anc == Path("/"):
                break
            if anc not in seen_ancestors:
                seen_ancestors.add(anc)
                candidate_ancestors.append(anc)

    for ancestor in candidate_ancestors:
        parent_git = ancestor / ".git"
        try:
            exists_lstat = os.path.lexists(parent_git)
        except OSError as e:
            raise GitProtectionError(
                f"Cannot inspect enclosing ancestor git metadata {parent_git}: {e}"
            ) from e
        if not exists_lstat:
            continue
        try:
            if parent_git.is_symlink():
                raise GitProtectionError(
                    f"Refusing symlinked enclosing .git entry at {parent_git}."
                )
            if parent_git.is_dir():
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
                )
                continue
            if parent_git.is_file():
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
                )
                continue
        except GitProtectionError:
            raise
        except OSError as e:
            raise GitProtectionError(
                f"Failed to inspect enclosing git metadata {parent_git}: {e}"
            ) from e

    entries = _find_git_entries(repo_root, max_dirs=max_dirs)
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
        )

    # Inspect readable host global/system git configs against each repo root and RW mount (#312 / M-01)
    global_configs = _host_global_git_config_files()
    if global_configs:
        actual_repo_roots: list[Path] = list(discovered_repo_roots)
        for entry in entries:
            if entry.is_file():
                parent = _normalize_lexical(entry.parent)
                if parent not in actual_repo_roots:
                    actual_repo_roots.append(parent)
        for anc in candidate_ancestors:
            if os.path.lexists(anc / ".git"):
                norm_anc = _normalize_lexical(anc)
                if norm_anc not in actual_repo_roots:
                    actual_repo_roots.append(norm_anc)
        for gcfg in global_configs:
            if actual_repo_roots:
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
            else:
                # Non-git RW mount: still guard global [include]/[includeIf] and absolute/~ exec paths
                # that point inside the RW mount, without falsely requiring repo-relative .githooks.
                _protect_config_includes(
                    gcfg,
                    rw_mounts,
                    protected_ro_sandbox_dirs,
                    binds,
                    protected_targets,
                    visited_configs,
                    repo_root=_normalize_lexical(repo_root),
                    protected_non_rw_dests=protected_non_rw_dests,
                    empty_tmpfs_dests=empty_tmpfs_dests,
                    allow_relative_targets=False,
                )

    return binds, protected_targets, entries


def apply_git_protection(
    config: SandboxConfig,
    *,
    max_dirs: int = _MAX_SCAN_DIRS,
) -> list[Path]:
    """Append ancestor mountpoint anchors and RO ``.git`` binds on all RW mounts.

    Must be called *after* read-write binds (such as ``bind_cwd`` and
    compartment mounts). Resolves symlinked RW bind roots so bwrap's symlink
    dereference never bypasses protection, scans exhaustively (failing closed
    if incomplete), and records ``config.git_protection_snapshot`` for post-exit
    quarantine of newly created ``.git`` entries (#188).
    """
    existing_keys = {
        (bd.dest or bd.path, bd.readonly, bd.empty_tmpfs) for bd in config.bound_dirs
    }
    rw_mounts: list[tuple[Path, Path, Path]] = []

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
            else:
                if not raw_path.is_dir():
                    return
                resolved = raw_path.resolve(strict=True)
                rw_mounts.append((resolved, sandbox_dest, resolved))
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
        if bd.readonly or bd.device:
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
    scanned_roots: set[Path] = set()
    for host_root, _sandbox_root, _resolved_root in rw_mounts:
        norm_root = _normalize_lexical(host_root)
        if norm_root in scanned_roots:
            continue
        scanned_roots.add(norm_root)
        binds, targets, entries = _collect_git_protected_binds(
            host_root,
            rw_mounts=rw_mounts,
            max_dirs=max_dirs,
            protected_non_rw_dests=protected_non_rw_dests,
            empty_tmpfs_dests=empty_tmpfs_dests,
        )
        for entry in entries:
            known_entries.add(_normalize_lexical(entry))
        for bd in binds:
            if bd.layer_after_overlays and not bd.readonly and not bd.empty_tmpfs and overlay_dests:
                dest_norm = _normalize_lexical(bd.dest or bd.path)
                if any(dest_norm in ov.parents for ov in overlay_dests):
                    bd.layer_after_overlays = False
            key = (bd.dest or bd.path, bd.readonly, bd.empty_tmpfs)
            if key in existing_keys:
                continue
            config.bound_dirs.append(bd)
            existing_keys.add(key)

        for target in targets:
            if target not in seen_targets:
                seen_targets.add(target)
                added.append(target)

    config.git_protection_snapshot = GitProtectionSnapshot(
        rw_roots=tuple(dict.fromkeys(hr for hr, _, _ in rw_mounts)),
        known_git_entries=frozenset(known_entries),
    )
    return added
