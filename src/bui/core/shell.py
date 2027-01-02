"""Interactive shell resolution and compartment prompt injection for ``bui shell``."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

# Map bui compartment color tags to shell-native colors.
_ANSI_COLORS: dict[str, str] = {
    "red": "1;31",
    "orange": "1;33",
    "yellow": "1;93",
    "green": "1;32",
    "blue": "1;34",
    "purple": "1;35",
    "gray": "1;90",
    "black": "1;30",
}

_FISH_COLORS: dict[str, str] = {
    "red": "red",
    "orange": "bryellow",
    "yellow": "yellow",
    "green": "green",
    "blue": "blue",
    "purple": "magenta",
    "gray": "brblack",
    "black": "black",
}

_ZSH_COLORS: dict[str, str] = {
    "red": "red",
    "orange": "yellow",
    "yellow": "yellow",
    "green": "green",
    "blue": "blue",
    "purple": "magenta",
    "gray": "white",
    "black": "black",
}


def resolve_user_shell(shell_env: str | None = None) -> str:
    """Resolve the user's preferred interactive shell executable.

    Checks ``shell_env`` (or ``$SHELL``), falling back to ``bash`` and finally
    ``/bin/sh`` if the configured shell is unset or not executable.
    """
    candidate = shell_env if shell_env is not None else os.environ.get("SHELL", "")
    if candidate:
        p = Path(candidate)
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    bash = shutil.which("bash")
    if bash:
        return bash
    return "/bin/sh"


def _build_fish_init_command(color: str) -> str:
    """Build a fish ``--init-command`` snippet that prefixes ``fish_prompt``.

    Reads ``$BUI_COMPARTMENT`` from the environment rather than interpolating
    the name into shell source, and wraps any existing ``fish_prompt`` while
    preserving ``$status``.
    """
    fish_color = _FISH_COLORS.get(color, "blue")
    return (
        "set -g fish_greeting; "
        "function __bui_st; return $argv[1]; end; "
        "if functions -q fish_prompt; and not functions -q __bui_orig_prompt; "
        "functions -c fish_prompt __bui_orig_prompt; "
        "function fish_prompt; "
        "set -l s $status; "
        f"set_color --bold {fish_color}; "
        'printf "[bui:%s]\\n" "$BUI_COMPARTMENT"; '
        "set_color normal; "
        "__bui_st $s; "
        "__bui_orig_prompt; "
        "end; "
        "end"
    )


def build_interactive_shell_command(
    compartment_name: str,
    *,
    color: str = "blue",
    shell_path: str | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Build ``(argv, extra_env)`` for an interactive ``bui shell`` session.

    Uses the user's configured shell (``$SHELL``) and injects a clear
    ``[bui:<compartment>]`` prompt line (followed by a newline so long paths do
    not crowd narrow terminals) styled with the compartment's color tag, plus
    ``SHELL``, ``BUI_COMPARTMENT``, and ``BUI_COLOR`` env vars.
    """
    from bui.core.compartments.model import validate_compartment_name

    compartment_name = validate_compartment_name(compartment_name)
    shell = resolve_user_shell(shell_path)
    shell_name = Path(shell).name
    extra_env: dict[str, str] = {
        "SHELL": shell,
        "BUI_COMPARTMENT": compartment_name,
        "BUI_COLOR": color,
    }

    if shell_name == "fish":
        return [shell, "--init-command", _build_fish_init_command(color)], extra_env

    if shell_name == "bash":
        ansi = _ANSI_COLORS.get(color, "1;34")
        extra_env["PS1"] = f"\\[\\033[{ansi}m\\][bui:{compartment_name}]\\[\\033[0m\\] \\w\\n\\$ "
        return [shell], extra_env

    if shell_name == "zsh":
        zsh_color = _ZSH_COLORS.get(color, "blue")
        extra_env["PROMPT"] = f"%F{{{zsh_color}}}[bui:{compartment_name}]%f %~\n%# "
        return [shell], extra_env

    extra_env["PS1"] = f"[bui:{compartment_name}]\n$ "
    return [shell], extra_env
