"""Terminal output formatting and ANSI color highlighting for sandbox execution.

Pure stdlib (no Textual/Rich dependency) so ``bui-launch`` and ``bui shell``
stay fast while presenting readable, color-coded banners and command previews.
Honors ``NO_COLOR``, ``FORCE_COLOR``, and ``isatty()``.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import sys
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

if TYPE_CHECKING:
    from bui.core.model.network_filter import NetworkFilter
    from bui.core.net.dns_forward import DNSForwarding

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

# Standard 16-color SGR codes (readable on both dark and light terminal themes)
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RED = "\033[31m"
_BOLD_RED = "\033[1;31m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_BOLD_YELLOW = "\033[1;33m"
_BLUE = "\033[34m"
_MAGENTA = "\033[35m"
_CYAN = "\033[36m"
_BOLD_CYAN = "\033[1;36m"
_DIM_CYAN = "\033[2;36m"

# bwrap flag arity & category classification for syntax highlighting
_BWRAP_RW_FLAGS: dict[str, int] = {
    "--bind": 2,
    "--bind-try": 2,
    "--dev-bind": 2,
    "--dev-bind-try": 2,
    "--overlay": 3,
    "--overlay-src": 1,
    "--tmp-overlay": 1,
}

_BWRAP_RO_FLAGS: dict[str, int] = {
    "--ro-bind": 2,
    "--ro-bind-try": 2,
    "--ro-bind-data": 2,
    "--bind-data": 2,
    "--file": 2,
    "--symlink": 2,
    "--dir": 1,
    "--dev": 1,
    "--proc": 1,
    "--tmpfs": 1,
    "--size": 1,
}

_BWRAP_ISOLATION_FLAGS: dict[str, int] = {
    "--unshare-all": 0,
    "--unshare-user": 0,
    "--unshare-user-try": 0,
    "--unshare-ipc": 0,
    "--unshare-pid": 0,
    "--unshare-net": 0,
    "--unshare-uts": 0,
    "--unshare-cgroup": 0,
    "--unshare-cgroup-try": 0,
    "--share-net": 0,
    "--disable-userns": 0,
    "--assert-userns-disabled": 0,
    "--die-with-parent": 0,
    "--new-session": 0,
    "--as-pid-1": 0,
    "--uid": 1,
    "--gid": 1,
    "--hostname": 1,
    "--chdir": 1,
    "--seccomp": 1,
    "--cap-drop": 1,
    "--cap-add": 1,
    "--info-fd": 1,
}

_BWRAP_ENV_FLAGS: dict[str, int] = {
    "--clearenv": 0,
    "--setenv": 2,
    "--unsetenv": 1,
}

_PASTA_VALUE_FLAGS: set[str] = {
    "--dns-forward",
    "--dns-host",
    "-D",
    "--dns",
    "-t",
    "-T",
    "-u",
    "-U",
    "--pcap",
    "-p",
    "-a",
    "-n",
    "-g",
    "-H",
    "--hostname",
    "-i",
    "-o",
    "-I",
    "-m",
    "-M",
    "-S",
    "--fqdn",
}


def use_color(stream: TextIO | None = None) -> bool:
    """Return True if ANSI color output should be enabled for ``stream``."""
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if os.environ.get("TERM") == "dumb":
        return False
    target = stream if stream is not None else sys.stdout
    try:
        return bool(target.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def _style(text: str, code: str, enabled: bool) -> str:
    if not enabled or not text:
        return text
    return f"{code}{text}{_RESET}"


def _visible_len(text: str) -> int:
    return len(_ANSI_RE.sub("", text))


def _box_width(lines: list[str], title: str) -> int:
    term_cols = shutil.get_terminal_size((80, 24)).columns
    content_max = max(
        [_visible_len(title) + 4, *(_visible_len(line) for line in lines), 56]
    )
    return min(max(content_max + 4, 60), max(term_cols, 60))


def _render_box(
    title: str,
    lines: list[str],
    *,
    border_code: str,
    title_code: str,
    color: bool,
) -> str:
    """Render a rounded Unicode box around ``lines`` with an inline title."""
    width = _box_width(lines, title)
    inner = width - 2

    title_chunk = f" {title} " if title else ""
    top_fill = max(1, inner - _visible_len(title_chunk) - 1)
    top = (
        _style("╭─", border_code, color)
        + _style(title_chunk, title_code, color)
        + _style("─" * top_fill + "╮", border_code, color)
    )

    body: list[str] = []
    left = _style("│", border_code, color)
    right = _style("│", border_code, color)
    for line in lines:
        vis = _visible_len(line)
        pad = max(0, inner - 2 - vis)
        if vis <= inner - 2:
            body.append(f"{left} {line}{' ' * pad} {right}")
        else:
            # Long unbroken line (e.g. paths): leave right edge open instead of mangling
            body.append(f"{left} {line}")

    bottom = _style("╰" + "─" * inner + "╯", border_code, color)
    return "\n".join([top, *body, bottom])


def print_notice_box(
    title: str,
    *lines: str,
    stream: TextIO | None = None,
) -> None:
    """Print a yellow rounded notice/warning banner (sanitized against terminal escapes, #306)."""
    from bui.core.fileutils import sanitize_terminal_text

    out = stream if stream is not None else sys.stderr
    color = use_color(out)
    safe_title = sanitize_terminal_text(title)
    styled_lines = [
        sanitize_terminal_text(line).replace("--bind-cwd", _style("--bind-cwd", _BOLD_CYAN, color))
        for line in lines
    ]
    print(
        _render_box(
            f"⚠ {safe_title}",
            styled_lines,
            border_code=_YELLOW,
            title_code=_BOLD_YELLOW,
            color=color,
        ),
        file=out,
    )


def print_error_box(
    title: str,
    *lines: str,
    stream: TextIO | None = None,
) -> None:
    """Print a red rounded error banner to stderr (sanitized against terminal escapes, #306)."""
    from bui.core.fileutils import sanitize_terminal_text

    out = stream if stream is not None else sys.stderr
    color = use_color(out)
    safe_title = sanitize_terminal_text(title)
    safe_lines = [sanitize_terminal_text(line) for line in lines]
    print(
        _render_box(
            f"✖ Error: {safe_title}",
            safe_lines,
            border_code=_RED,
            title_code=_BOLD_RED,
            color=color,
        ),
        file=out,
    )


def format_command_colored(full_cmd: list[str], *, color: bool = True) -> str:
    """Syntax-highlight a ``pasta`` + ``bwrap`` command line by security role.

    Color categories (when ``color=True``):
    - ``pasta`` / ``bwrap`` binaries: bold cyan
    - ``pasta`` networking flags: magenta
    - Read-write mounts (``--bind``, ``--dev-bind``, ``--overlay``): bold yellow
    - Read-only mounts & VFS (``--ro-bind``, ``--dev``, ``--proc``, ``--tmpfs``): green
    - Isolation & process flags (``--unshare-*``, ``--seccomp``, ``--hostname``): blue
    - Environment flags (``--clearenv``, ``--setenv``, ``--unsetenv``): dim cyan
    - Target command (after final ``--``): bold default foreground

    When ``color=False``, returns ``shlex.join(full_cmd)``.
    """
    if not color:
        return shlex.join(full_cmd)

    parts: list[str] = []
    i = 0
    n = len(full_cmd)

    # Determine whether this starts with pasta wrapper before bwrap
    in_pasta = bool(full_cmd) and Path(full_cmd[0]).name == "pasta"
    in_bwrap = bool(full_cmd) and Path(full_cmd[0]).name == "bwrap"
    in_target = False

    def _emit_group(code: str, count: int) -> None:
        nonlocal i
        end = min(n, i + count)
        chunk = " ".join(shlex.quote(tok) for tok in full_cmd[i:end])
        parts.append(_style(chunk, code, True))
        i = end

    while i < n:
        tok = full_cmd[i]

        if in_target:
            _emit_group(_BOLD, n - i)
            break

        if in_pasta:
            if i == 0:
                _emit_group(_BOLD_CYAN, 1)
                continue
            if tok == "--":
                _emit_group(_DIM, 1)
                in_pasta = False
                if i < n and Path(full_cmd[i]).name == "bwrap":
                    in_bwrap = True
                    _emit_group(_BOLD_CYAN, 1)
                else:
                    in_target = True
                continue
            if tok in _PASTA_VALUE_FLAGS and i + 1 < n:
                _emit_group(_MAGENTA, 2)
            else:
                _emit_group(_MAGENTA, 1)
            continue

        if in_bwrap:
            if i == 0 and Path(tok).name == "bwrap":
                _emit_group(_BOLD_CYAN, 1)
                continue
            if tok == "--":
                _emit_group(_DIM, 1)
                in_bwrap = False
                in_target = True
                continue
            if tok in _BWRAP_RW_FLAGS:
                _emit_group(_BOLD_YELLOW, 1 + _BWRAP_RW_FLAGS[tok])
                continue
            if tok in _BWRAP_RO_FLAGS:
                _emit_group(_GREEN, 1 + _BWRAP_RO_FLAGS[tok])
                continue
            if tok in _BWRAP_ISOLATION_FLAGS:
                _emit_group(_BLUE, 1 + _BWRAP_ISOLATION_FLAGS[tok])
                continue
            if tok in _BWRAP_ENV_FLAGS:
                _emit_group(_DIM_CYAN, 1 + _BWRAP_ENV_FLAGS[tok])
                continue
            if not tok.startswith("-"):
                # Positional target command without `--`
                in_bwrap = False
                in_target = True
                continue
            _emit_group(_DIM, 1)
            continue

        # Fallback for arbitrary commands
        _emit_group(_BOLD, 1)

    return " ".join(parts)


def _format_legend(color: bool) -> str:
    if not color:
        return ""
    items = [
        _style("RW mount", _BOLD_YELLOW, True),
        _style("RO mount", _GREEN, True),
        _style("isolation", _BLUE, True),
        _style("env", _DIM_CYAN, True),
        _style("net", _MAGENTA, True),
        _style("command", _BOLD, True),
    ]
    sep = _style(" · ", _DIM, True)
    return _style("Legend: ", _DIM, True) + sep.join(items)


def _rule(title: str, *, color: bool) -> str:
    width = min(max(shutil.get_terminal_size((80, 24)).columns, 60), 96)
    if not title:
        return _style("─" * width, _DIM, color)
    label = f" {title} "
    fill = max(2, width - _visible_len(label) - 3)
    return (
        _style("──", _DIM, color)
        + _style(label, _BOLD_CYAN, color)
        + _style("─" * fill, _DIM, color)
    )


def print_compact_header(
    sandbox_name: str | None = None,
    *,
    network_mode: str | None = None,
    pcap_path: Path | None = None,
    max_pcap_bytes: int | None = None,
) -> None:
    """Print an ergonomic one-line compartment reminder reporting effective network mode (#228, #355)."""
    color = use_color(sys.stdout)
    name = sandbox_name or "sandbox"
    tag = _style(f"[{name}]", _BOLD_CYAN, color)
    mode = (network_mode or ("audit" if pcap_path is not None else "offline")).lower()
    if mode in ("full", "direct", "off"):
        net_desc = _style(
            "network is DIRECT (shared host network — no firewall/DNS filtering)",
            _BOLD_YELLOW,
            color,
        )
    elif mode == "audit":
        net_desc = "network is audited (isolated namespace, traffic recorded)"
    elif mode == "filter":
        net_desc = "network is filtered (isolated namespace)"
    else:
        net_desc = "network is offline (no network access)"
    print(f"Running in a bui compartment: {tag}. Filesystem is sandboxed; {net_desc}.")
    if pcap_path is not None:
        cap_note = ""
        if max_pcap_bytes is not None:
            from bui.core.net.audit import _format_bytes

            cap_note = f", cap {_format_bytes(max_pcap_bytes)}"
        print(
            _style(
                f"Audit capture: {pcap_path} (private 0600{cap_note}; "
                "summary prints on foreground/interrupted exit).",
                _DIM,
                color,
            )
        )
    print()


def _infer_compact_network_mode(
    cmd: list[str],
    network_filter: "NetworkFilter | None",
    network_mode: str | None,
) -> str:
    if network_mode:
        return network_mode
    if network_filter is not None:
        if network_filter.is_audit_mode():
            return "audit"
        if network_filter.requires_pasta():
            return "filter"
    # Direct host networking passes --share-net to bwrap without pasta.
    bwrap_flags = cmd[: cmd.index("--")] if "--" in cmd else cmd
    if "--share-net" in bwrap_flags:
        return "full"
    return "offline"


def print_execution_header(
    cmd: list[str],
    network_filter: "NetworkFilter | None" = None,
    sandbox_name: str | None = None,
    overlay_dirs: list[str] | None = None,
    dns_forwarding: "DNSForwarding | None" = None,
    resource_limits: dict[str, str] | None = None,
    secret_keys: list[str] | None = None,
    *,
    compact: bool = False,
    network_mode: str | None = None,
    effective_permissions: object | None = None,
) -> None:
    """Print the execution header with syntax-highlighted command and details."""
    if compact:
        print_compact_header(
            sandbox_name,
            network_mode=_infer_compact_network_mode(cmd, network_filter, network_mode),
        )
        return
    color = use_color(sys.stdout)
    has_pasta = bool(network_filter and network_filter.requires_pasta())

    title_parts = ["bui"]
    if sandbox_name:
        title_parts.append(sandbox_name)
    mode_tag = "network filtering" if has_pasta else "sandbox"
    header_title = f"{' · '.join(title_parts)} ({mode_tag})"

    print(_rule(header_title, color=color))

    if has_pasta:
        from bui.core.net.pasta_args import generate_pasta_args

        pasta_args = generate_pasta_args(network_filter, dns_forwarding=dns_forwarding)
        full_cmd = pasta_args + ["--"] + cmd
    else:
        full_cmd = cmd

    from bui.core.process_runner import redact_command_for_log

    print(format_command_colored(redact_command_for_log(full_cmd), color=color))
    legend = _format_legend(color)
    if legend:
        print(legend)

    if effective_permissions is not None and hasattr(effective_permissions, "format_lines"):
        print(f"\n{_style('Effective permissions:', _BOLD, color)}")
        for line in effective_permissions.format_lines(compact=False):
            print(f"  {line}")

    if sandbox_name and overlay_dirs:
        print(f"\n{_style('Compartment:', _BOLD, color)} {_style(sandbox_name, _BOLD_CYAN, color)}")
        print(_style("Persistent storage:", _DIM, color))
        for d in overlay_dirs:
            print(f"  {_style(f'{d}/', _YELLOW, color)}")

    if has_pasta and network_filter is not None:
        summary_lines = network_filter.get_filtering_summary()
        if summary_lines:
            print(f"\n{_style('Network filtering:', _BOLD, color)}")
            for line in summary_lines:
                print(f"  {_style(line, _MAGENTA, color)}")

    if resource_limits:
        limits_str = ", ".join(f"{k}={v}" for k, v in resource_limits.items())
        print(f"\n{_style('Resource limits (cgroup):', _BOLD, color)} {_style(limits_str, _BLUE, color)}")

    if secret_keys:
        keys_str = ", ".join(secret_keys)
        print(f"\n{_style('Secrets (keys only):', _BOLD, color)} {_style(keys_str, _GREEN, color)}")
    elif effective_permissions is None and sandbox_name:
        print(f"\n{_style('Secrets (keys only):', _BOLD, color)} {_style('none', _DIM, color)}")

    print(_rule("", color=color) + "\n")


def print_audit_header(
    cmd: list[str],
    pcap_path: Path,
    sandbox_name: str | None = None,
    overlay_dirs: list[str] | None = None,
    *,
    max_pcap_bytes: int | None = None,
    compact: bool = False,
) -> None:
    """Print the execution header for audit mode."""
    if compact:
        print_compact_header(
            sandbox_name,
            network_mode="audit",
            pcap_path=pcap_path,
            max_pcap_bytes=max_pcap_bytes,
        )
        return
    color = use_color(sys.stdout)
    title = f"bui · {sandbox_name} (network auditing)" if sandbox_name else "bui (network auditing)"

    from bui.core.process_runner import redact_command_for_log

    print(_rule(title, color=color))
    print(format_command_colored(redact_command_for_log(cmd), color=color))
    legend = _format_legend(color)
    if legend:
        print(legend)

    if sandbox_name and overlay_dirs:
        print(f"\n{_style('Compartment:', _BOLD, color)} {_style(sandbox_name, _BOLD_CYAN, color)}")
        print(_style("Persistent storage:", _DIM, color))
        for d in overlay_dirs:
            print(f"  {_style(f'{d}/', _YELLOW, color)}")

    print(f"\n{_style('Network auditing enabled:', _BOLD, color)}")
    print(f"  Capturing traffic to: {_style(str(pcap_path), _MAGENTA, color)} (private 0600)")
    if max_pcap_bytes is not None:
        from bui.core.net.audit import _format_bytes

        print(f"  Recording byte cap: {_style(_format_bytes(max_pcap_bytes), _DIM, color)} (partial capture if exceeded)")
    print(_style("  Retained on exit (skipped by bui --clean; delete manually when done).", _DIM, color))
    print(_style("  Summary prints on foreground/interrupted exit (detached runs retain file only).", _DIM, color))

    print(_rule("", color=color) + "\n")
