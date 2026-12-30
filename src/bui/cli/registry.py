"""Single source of truth for CLI subcommands, shared launch flags, and completion lists (#270).

Pure Python stdlib only so ``bui --help``, ``bui __complete``, and ``bui-launch``
can import this module in <1ms without pulling in core or TUI packages.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

SETUP_ACCEPT_FLAGS: frozenset[str] = frozenset({"-y", "--yes"})

TOP_LEVEL_SUBCOMMANDS: tuple[str, ...] = (
    "shell",
    "policy",
    "compartment",
    "secret",
    "desktop",
    "shim",
    "ps",
    "top",
    "pause",
    "resume",
    "kill",
    "logs",
    "media",
    "net",
    "completion",
)

# Single source of truth for lazy subcommand dispatch in ``bui.cli`` (#270).
# Values are ``(handler_name, call_style)`` where ``call_style`` is one of:
#   - ``"args"``: ``handler(bui_args[1:])``
#   - ``"subcmd_args"``: ``handler(subcmd, bui_args[1:])``
#   - ``"args_cmd"``: ``handler(bui_args[1:], command_args)``
SUBCOMMAND_DISPATCH: dict[str, tuple[str, str]] = {
    "shell": ("handle_shell_command", "args_cmd"),
    "policy": ("handle_profile_command", "args"),
    "profile": ("handle_profile_command", "args"),
    "compartment": ("handle_compartment_command", "args"),
    "secret": ("handle_secret_command", "args"),
    "desktop": ("handle_desktop_command", "args"),
    "shim": ("handle_shim_command", "args"),
    "ps": ("handle_ps_command", "args"),
    "top": ("handle_top_command", "args"),
    "pause": ("handle_lifecycle_command", "subcmd_args"),
    "resume": ("handle_lifecycle_command", "subcmd_args"),
    "kill": ("handle_lifecycle_command", "subcmd_args"),
    "logs": ("handle_logs_command", "args"),
    "media": ("handle_media_command", "args"),
    "net": ("handle_net_command", "args"),
    "completion": ("handle_completion_command", "args"),
    "__complete": ("handle_complete_internal", "args"),
}

CLI_SUBCOMMANDS: frozenset[str] = frozenset(SUBCOMMAND_DISPATCH)

SUBCOMMAND_ACTIONS: dict[str, tuple[str, ...]] = {
    "policy": ("edit", "list", "show", "delete"),
    "compartment": ("create", "list", "show", "clone", "reset", "destroy"),
    "secret": ("set", "list", "remove", "status", "migrate"),
    "desktop": ("list-host", "add", "list", "remove"),
    "shim": ("add", "list", "remove"),
    "media": ("status", "setup", "set"),
    "net": ("status", "cut", "restore", "allow-host", "block-host", "log", "ports", "expose", "unexpose"),
    "completion": ("bash", "zsh", "fish"),
}


@dataclass(frozen=True)
class LaunchFlagSpec:
    """Declarative definition for one shared CLI launch flag."""

    names: tuple[str, ...]
    help: str
    kwargs: tuple[tuple[str, Any], ...] = ()
    in_shell: bool = True

    @property
    def primary_flag(self) -> str:
        return self.names[0]


COMMON_LAUNCH_FLAG_SPECS: tuple[LaunchFlagSpec, ...] = (
    LaunchFlagSpec(
        names=("--compartment", "-c"),
        help="Named compartment to run inside (uses its policy, home, and overrides)",
        kwargs=(("metavar", "NAME"),),
        in_shell=False,
    ),
    LaunchFlagSpec(
        names=("--policy", "--profile"),
        help="Policy name or path (default: compartment's policy, or 'untrusted' for ephemeral runs)",
        kwargs=(("dest", "profile"), ("metavar", "NAME"), ("default", None)),
        in_shell=True,
    ),
    LaunchFlagSpec(
        names=("--bind", "--bind-dir"),
        help="Bind host path read-only (repeatable)",
        kwargs=(("metavar", "PATH"), ("action", "append"), ("default", ())),
        in_shell=True,
    ),
    LaunchFlagSpec(
        names=("--bind-rw",),
        help="Bind host path read-write (repeatable)",
        kwargs=(("metavar", "PATH"), ("action", "append"), ("default", ())),
        in_shell=True,
    ),
    LaunchFlagSpec(
        names=("--bind-cwd",),
        help="Bind current working directory read-write (default for compartments unless disabled by policy)",
        kwargs=(("action", "store_true"), ("default", None)),
        in_shell=True,
    ),
    LaunchFlagSpec(
        names=("--no-bind-cwd",),
        help="Do not automatically bind current working directory in a compartment",
        kwargs=(("dest", "bind_cwd"), ("action", "store_false")),
        in_shell=True,
    ),
    LaunchFlagSpec(
        names=("--bind-env",),
        help="Set environment variable inside compartment (repeatable)",
        kwargs=(("metavar", "VAR=VALUE"), ("action", "append"), ("default", ())),
        in_shell=True,
    ),
    LaunchFlagSpec(
        names=("--no-secrets",),
        help="Do not inject stored compartment secrets into this launch",
        kwargs=(("action", "store_true"),),
        in_shell=True,
    ),
    LaunchFlagSpec(
        names=("--secret",),
        help="Inject only the named compartment secret key (repeatable)",
        kwargs=(("metavar", "KEY"), ("action", "append"), ("default", ())),
        in_shell=True,
    ),
    LaunchFlagSpec(
        names=("--compact-header",),
        help="Print a concise compartment reminder instead of full bwrap/pasta commands",
        kwargs=(("dest", "compact_header"), ("action", "store_true"), ("default", None)),
        in_shell=True,
    ),
    LaunchFlagSpec(
        names=("--verbose-header",),
        help="Print the full bwrap/pasta command header (overrides compartment compact_header)",
        kwargs=(("dest", "compact_header"), ("action", "store_false")),
        in_shell=True,
    ),
    LaunchFlagSpec(
        names=("--detach", "-d"),
        help="Launch detached in a new session without PTY (for GUI apps and .desktop entries)",
        kwargs=(("action", "store_true"),),
        in_shell=False,
    ),
    LaunchFlagSpec(
        names=("--no-pty",),
        help="Run in foreground without allocating a PTY",
        kwargs=(("action", "store_true"),),
        in_shell=True,
    ),
    LaunchFlagSpec(
        names=("--quiet", "-q"),
        help="Suppress execution summary header",
        kwargs=(("action", "store_true"),),
        in_shell=False,
    ),
)

LAUNCH_FLAGS: tuple[str, ...] = tuple(spec.primary_flag for spec in COMMON_LAUNCH_FLAG_SPECS)

SHELL_FLAGS: tuple[str, ...] = tuple(
    spec.primary_flag for spec in COMMON_LAUNCH_FLAG_SPECS if spec.in_shell
)

# Top-level `bui`-only flags (not shared with `bui-launch` / `bui shell`), combined
# programmatically with LAUNCH_FLAGS so parsing and tab-completion can never drift (#270).
# Action-specific modifiers (`--dry-run`, `--keep-data`) are listed in CLEAN_FLAGS /
# UNINSTALL_FLAGS rather than bare top-level flags so completion stays aligned with
# supported combinations (#284, #285).
BUI_ONLY_TOP_LEVEL_FLAGS: tuple[str, ...] = (
    "--refresh",
    "--list-policies",
    "--clean",
    "--uninstall",
    "--yes",
    "--version",
    "--help",
)

CLEAN_FLAGS: tuple[str, ...] = ("--dry-run", "--yes", "--help")
UNINSTALL_FLAGS: tuple[str, ...] = ("--keep-data", "--dry-run", "--yes", "--help")

BUI_TOP_LEVEL_FLAGS: tuple[str, ...] = tuple(
    dict.fromkeys((*LAUNCH_FLAGS, *BUI_ONLY_TOP_LEVEL_FLAGS))
)


def split_bui_argv(argv: Sequence[str]) -> tuple[list[str], list[str], bool]:
    """Split ``argv`` on the first ``--`` separator into ``(own_args, command_args, has_sep)``."""
    tokens = list(argv)
    if "--" in tokens:
        sep_idx = tokens.index("--")
        return tokens[:sep_idx], tokens[sep_idx + 1 :], True
    return tokens, [], False


def extract_leading_subcommand(
    own_args: Sequence[str],
) -> tuple[str | None, list[str], bool]:
    """Interpret leading global ``-y``/``--yes`` flags before a subcommand (#287).

    Returns ``(subcommand_or_none, remaining_args, leading_assume_yes)``.
    When a known subcommand follows zero or more leading ``-y``/``--yes`` flags,
    returns ``(subcmd, args_after_subcmd, leading_assume_yes)``. Otherwise
    returns ``(None, list(own_args), leading_assume_yes)`` so top-level parsing
    still sees every option.
    """
    tokens = list(own_args)
    idx = 0
    leading_yes = False
    while idx < len(tokens) and tokens[idx] in SETUP_ACCEPT_FLAGS:
        leading_yes = True
        idx += 1
    if idx < len(tokens) and tokens[idx] in SUBCOMMAND_DISPATCH:
        return tokens[idx], tokens[idx + 1 :], leading_yes
    return None, tokens, leading_yes


def _flag_takes_value(spec: LaunchFlagSpec) -> bool:
    kw = dict(spec.kwargs)
    return kw.get("action") not in ("store_true", "store_false", "version", "help")


# Flags that consume the following argv token as a value (used by tab completion #270).
LAUNCH_VALUE_FLAGS: frozenset[str] = frozenset(
    name
    for spec in COMMON_LAUNCH_FLAG_SPECS
    if _flag_takes_value(spec)
    for name in spec.names
)

BUI_VALUE_FLAGS: frozenset[str] = LAUNCH_VALUE_FLAGS | frozenset({"--refresh"})


def add_common_launch_args(
    parser: argparse.ArgumentParser,
    *,
    suppress_help: bool = False,
    shell_only: bool = False,
) -> None:
    """Register shared sandbox launch flags on ``bui``, ``bui-launch``, and ``bui shell`` parsers."""
    for spec in COMMON_LAUNCH_FLAG_SPECS:
        if shell_only and not spec.in_shell:
            continue
        kw = dict(spec.kwargs)
        if kw.get("default") == ():
            kw["default"] = []
        kw["help"] = argparse.SUPPRESS if suppress_help else spec.help
        parser.add_argument(*spec.names, **kw)
