"""Fuzzy command & ``.desktop`` application autosuggest for ``LaunchCommandModal`` (T25)."""

from __future__ import annotations

import os
import shlex
import stat
from dataclasses import dataclass
from pathlib import Path

from bui.core.compartments import Compartment
from bui.core.fileutils import sanitize_terminal_text
from bui.core.primitives.fs_tree import open_dir_nofollow
from bui.core.desktop import (
    DesktopEntryError,
    LauncherScope,
    ShimError,
    discover_host_desktop_entries,
    list_managed_desktop_entries,
    list_shims,
)

# Freedesktop Exec= field codes stripped when building a standalone launch command
_DESKTOP_FIELD_CODES = frozenset({
    "%f", "%F", "%u", "%U", "%i", "%c", "%k", "%d", "%D", "%n", "%N", "%v", "%m",
})

# Common per-user executable directories inside a compartment's persistent $HOME
_HOME_BIN_RELDIRS: tuple[str, ...] = (
    ".local/bin",
    ".cargo/bin",
    ".deno/bin",
    ".npm-global/bin",
    "go/bin",
    "bin",
)

_SKIP_HOST_BINARIES = frozenset({"bui", "bui-launch"})

_SOURCE_PRIORITY: dict[str, int] = {
    "compartment": 0,
    "home": 1,
    "desktop": 2,
    "path": 3,
}


@dataclass(frozen=True)
class LaunchSuggestion:
    """Single ranked launch suggestion for ``LaunchCommandModal``."""

    label: str
    command: str
    source: str  # "compartment", "home", "desktop", "path"
    detail: str = ""
    terminal: bool = False
    scope: LauncherScope | None = None
    managed: bool = False


def _format_managed_scope_detail(base_detail: str, scope: LauncherScope) -> str:
    """Append concise per-launcher restriction summary to suggestion detail (#348)."""
    tags: list[str] = []
    if not scope.verified:
        tags.append("unverified scope: secrets withheld")
    else:
        if scope.no_secrets:
            tags.append("no secrets")
        elif scope.secret_names:
            tags.append("secrets: " + ",".join(scope.secret_names))
        if scope.extra_binds:
            tags.append(f"+{len(scope.extra_binds)} bind")
        if scope.extra_env:
            tags.append(f"+{len(scope.extra_env)} env")
        if scope.bind_cwd:
            tags.append("cwd")
    if not tags:
        return base_detail
    return f"{base_detail} [{'; '.join(tags)}]"


def clean_desktop_exec(exec_line: str) -> str:
    """Parse a Freedesktop ``Exec=`` value and strip ``%u``/``%f`` field codes."""
    try:
        tokens = shlex.split(exec_line)
    except ValueError:
        return exec_line.strip()
    cleaned = [tok for tok in tokens if tok not in _DESKTOP_FIELD_CODES]
    return shlex.join(cleaned)


def _extract_managed_desktop_command(exec_line: str) -> str:
    """Extract the inner sandbox command from a ``bui-launch ... -- <cmd>`` Exec line."""
    try:
        tokens = shlex.split(exec_line)
    except ValueError:
        return clean_desktop_exec(exec_line)
    if "--" in tokens:
        idx = tokens.index("--")
        inner = [tok for tok in tokens[idx + 1 :] if tok not in _DESKTOP_FIELD_CODES]
        if inner:
            return shlex.join(inner)
    return clean_desktop_exec(exec_line)


MAX_COMPARTMENT_HOME_SUGGESTION_ENTRIES = 2_000


def collect_compartment_suggestions(
    compartment: Compartment | None,
    *,
    base_dir: Path | None = None,
    applications_dir: Path | None = None,
    bin_dir: Path | None = None,
    max_home_entries: int = MAX_COMPARTMENT_HOME_SUGGESTION_ENTRIES,
) -> list[LaunchSuggestion]:
    """Collect compartment-local suggestions (managed launchers + capped persistent $HOME bins)."""
    if compartment is None:
        return []

    suggestions: list[LaunchSuggestion] = []
    seen_commands: set[str] = set()
    seen_managed: set[tuple[str, str, LauncherScope]] = set()

    # 1a. Managed .desktop entries registered to this compartment
    try:
        managed_apps = list_managed_desktop_entries(
            compartment=compartment.name,
            applications_dir=applications_dir,
        )
    except (OSError, DesktopEntryError):
        managed_apps = []

    for app in managed_apps:
        cmd = _extract_managed_desktop_command(app.exec_line)
        if not cmd:
            continue
        # Strip trailing " [compartment]" badge for a cleaner label
        label = app.name
        badge = f" [{compartment.name}]"
        if label.endswith(badge):
            label = label[: -len(badge)].strip()
        clean_label = sanitize_terminal_text(label or app.entry_id)
        dedup_key = (clean_label, cmd, app.scope)
        if dedup_key in seen_managed:
            continue
        seen_managed.add(dedup_key)
        seen_commands.add(cmd)
        detail = _format_managed_scope_detail("compartment app", app.scope)
        suggestions.append(
            LaunchSuggestion(
                label=clean_label,
                command=cmd,
                source="compartment",
                detail=sanitize_terminal_text(detail),
                terminal=(not app.scope.detach) if app.scope.verified else app.terminal,
                scope=app.scope,
                managed=True,
            )
        )

    # 1b. Managed CLI shims registered to this compartment
    try:
        shims = list_shims(compartment=compartment.name, bin_dir=bin_dir)
    except (OSError, ShimError):
        shims = []

    for shim in shims:
        raw_bin = shim.target_binary.strip()
        if not raw_bin:
            continue
        cmd = shlex.quote(raw_bin)
        clean_label = sanitize_terminal_text(shim.name)
        dedup_key = (clean_label, cmd, shim.scope)
        if dedup_key in seen_managed:
            continue
        seen_managed.add(dedup_key)
        seen_commands.add(cmd)
        detail = _format_managed_scope_detail(f"shim → {raw_bin}", shim.scope)
        suggestions.append(
            LaunchSuggestion(
                label=clean_label,
                command=cmd,
                source="compartment",
                detail=sanitize_terminal_text(detail),
                terminal=not shim.scope.detach,
                scope=shim.scope,
                managed=True,
            )
        )

    # 2. Executables installed inside the compartment's persistent $HOME
    # Traverse strictly via dir_fd + O_NOFOLLOW and cap scanned entries (#317 / M-13).
    if not compartment.disposable and max_home_entries > 0:
        home_dir = compartment.get_home_dir(base_dir)
        try:
            home_fd = open_dir_nofollow(home_dir)
        except OSError:
            home_fd = None
        if home_fd is not None:
            try:
                home_resolved = home_dir.resolve()
                inspected = 0
                for rel in _HOME_BIN_RELDIRS:
                    if inspected >= max_home_entries:
                        break
                    cur_fd = home_fd
                    cur_owned = False
                    opened_ok = True
                    try:
                        for part in Path(rel).parts:
                            nxt_fd = open_dir_nofollow(part, dir_fd=cur_fd)
                            if cur_owned:
                                os.close(cur_fd)
                            cur_fd = nxt_fd
                            cur_owned = True
                    except OSError:
                        opened_ok = False
                    if not opened_ok or not cur_owned:
                        if cur_owned:
                            try:
                                os.close(cur_fd)
                            except OSError:
                                pass
                        continue
                    try:
                        names: list[str] = []
                        with os.scandir(cur_fd) as it:
                            for de in it:
                                inspected += 1
                                names.append(de.name)
                                if inspected >= max_home_entries:
                                    break
                        names.sort(key=str.lower)
                        for name in names:
                            try:
                                est = os.lstat(name, dir_fd=cur_fd)
                            except OSError:
                                continue
                            is_exec_file = False
                            if stat.S_ISREG(est.st_mode):
                                is_exec_file = bool(est.st_mode & 0o111)
                            elif stat.S_ISLNK(est.st_mode):
                                # Allow internal symlinks only if target stays strictly inside home_resolved
                                try:
                                    raw_target = os.readlink(name, dir_fd=cur_fd)
                                except OSError:
                                    continue
                                target_path = Path(raw_target)
                                if not target_path.is_absolute():
                                    target_path = home_resolved / rel / target_path
                                try:
                                    resolved_child = target_path.resolve()
                                except OSError:
                                    continue
                                if not resolved_child.is_relative_to(home_resolved):
                                    continue
                                try:
                                    tst = os.lstat(resolved_child)
                                except OSError:
                                    continue
                                is_exec_file = stat.S_ISREG(tst.st_mode) and bool(tst.st_mode & 0o111)
                            if not is_exec_file:
                                continue
                            sandbox_path = f"/home/sandbox/{rel}/{name}"
                            quoted_cmd = shlex.quote(sandbox_path)
                            if quoted_cmd in seen_commands:
                                continue
                            seen_commands.add(quoted_cmd)
                            suggestions.append(
                                LaunchSuggestion(
                                    label=sanitize_terminal_text(name),
                                    command=quoted_cmd,
                                    source="home",
                                    detail=sanitize_terminal_text(f"~/{rel}/{name}"),
                                    terminal=True,
                                )
                            )
                    except OSError:
                        pass
                    finally:
                        try:
                            os.close(cur_fd)
                        except OSError:
                            pass
            except OSError:
                pass
            finally:
                try:
                    os.close(home_fd)
                except OSError:
                    pass

    return suggestions


def collect_host_suggestions(
    *,
    host_desktop_dirs: list[Path] | tuple[Path, ...] | None = None,
    path_env: str | None = None,
) -> list[LaunchSuggestion]:
    """Collect host ``.desktop`` applications and ``$PATH`` executables (thread-safe)."""
    suggestions: list[LaunchSuggestion] = []

    # 3. Host .desktop applications
    try:
        entries = discover_host_desktop_entries(search_dirs=host_desktop_dirs)
    except (OSError, DesktopEntryError):
        entries = []

    for entry in entries:
        cmd = clean_desktop_exec(entry.exec_line)
        if not cmd:
            continue
        detail = entry.comment or entry.desktop_id
        suggestions.append(
            LaunchSuggestion(
                label=sanitize_terminal_text(entry.name),
                command=cmd,
                source="desktop",
                detail=sanitize_terminal_text(detail),
                terminal=entry.terminal,
            )
        )

    # 4. Host $PATH executables
    raw_path = path_env if path_env is not None else os.environ.get("PATH", "")
    seen_bins: set[str] = set()
    for part in raw_path.split(os.pathsep):
        if not part:
            continue
        pdir = Path(part)
        if not pdir.is_dir():
            continue
        try:
            with os.scandir(pdir) as it:
                for de in it:
                    name = de.name
                    if name in seen_bins or name in _SKIP_HOST_BINARIES or name.startswith("."):
                        continue
                    try:
                        if de.is_dir():
                            continue
                        if not os.access(de.path, os.X_OK):
                            continue
                    except OSError:
                        continue
                    seen_bins.add(name)
                    suggestions.append(
                        LaunchSuggestion(
                            label=sanitize_terminal_text(name),
                            command=shlex.quote(name),
                            source="path",
                            detail=sanitize_terminal_text(de.path),
                            terminal=True,
                        )
                    )
        except OSError:
            continue

    return suggestions


def _command_binary_name(command: str) -> str:
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    if not tokens:
        return ""
    # Skip leading `env VAR=val ...` wrappers
    idx = 0
    if Path(tokens[0]).name == "env":
        idx = 1
        while idx < len(tokens) and ("=" in tokens[idx] or tokens[idx].startswith("-")):
            idx += 1
    if idx >= len(tokens):
        return ""
    return Path(tokens[idx]).name


def _is_subsequence(needle: str, haystack: str) -> bool:
    it = iter(haystack)
    return all(ch in it for ch in needle)


def _dedup_suggestions(
    items: list[LaunchSuggestion],
    *,
    limit: int,
) -> list[LaunchSuggestion]:
    """Deduplicate suggestions without collapsing managed entries with distinct scopes (#348)."""
    result: list[LaunchSuggestion] = []
    seen_unmanaged_cmds: set[str] = set()
    seen_managed: set[tuple[str, str, LauncherScope | None]] = set()
    for item in items:
        if item.managed:
            mkey = (item.label, item.command, item.scope)
            if mkey in seen_managed:
                continue
            seen_managed.add(mkey)
            seen_unmanaged_cmds.add(item.command)
        else:
            if item.command in seen_unmanaged_cmds:
                continue
            seen_unmanaged_cmds.add(item.command)
        result.append(item)
        if len(result) >= limit:
            break
    return result


def filter_launch_suggestions(
    suggestions: list[LaunchSuggestion],
    query: str,
    *,
    limit: int = 30,
) -> list[LaunchSuggestion]:
    """Filter and rank launch suggestions by fuzzy match quality and source priority."""
    q = query.strip().lower()
    if not q:
        # Before typing: show compartment apps, home bins, and top desktop apps (omit raw $PATH noise)
        ordered = sorted(
            (s for s in suggestions if s.source != "path"),
            key=lambda s: (_SOURCE_PRIORITY.get(s.source, 9), s.label.lower()),
        )
        return _dedup_suggestions(ordered, limit=limit)

    # Match against full query or first token when the user has already started typing flags
    first_token = q.split()[0]
    scored: list[tuple[int, int, int, str, LaunchSuggestion]] = []

    for item in suggestions:
        label_l = item.label.lower()
        cmd_l = item.command.lower()
        bin_l = _command_binary_name(item.command).lower()
        detail_l = item.detail.lower()

        rank: int | None = None
        if label_l == q or bin_l == q or cmd_l == q:
            rank = 0
        elif label_l.startswith(q) or bin_l.startswith(q):
            rank = 1
        elif q in label_l or q in bin_l:
            rank = 2
        elif q in cmd_l or q in detail_l:
            rank = 3
        elif first_token != q and (label_l == first_token or bin_l == first_token):
            rank = 2
        elif first_token != q and (label_l.startswith(first_token) or bin_l.startswith(first_token)):
            rank = 3
        elif len(q) >= 2 and (_is_subsequence(q, label_l) or _is_subsequence(q, bin_l)):
            rank = 4

        if rank is not None:
            src_prio = _SOURCE_PRIORITY.get(item.source, 9)
            scored.append((rank, src_prio, len(item.label), label_l, item))

    scored.sort(key=lambda tup: (tup[0], tup[1], tup[2], tup[3]))
    return _dedup_suggestions([item for _, _, _, _, item in scored], limit=limit)
