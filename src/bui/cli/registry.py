"""Single source of truth for CLI subcommands, shared launch flags, and completion lists (#270).

Pure Python stdlib only so ``bui --help``, ``bui __complete``, and ``bui-launch``
can import this module in <1ms without pulling in core or TUI packages.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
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
#   - ``"raw_args"``: ``handler(raw_sub_args)`` (preserves ``--`` and trailing tokens)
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
    "__complete": ("handle_complete_internal", "raw_args"),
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
        kwargs=(("dest", "bind_cwd"), ("action", "store_false"), ("default", argparse.SUPPRESS)),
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
        kwargs=(("dest", "compact_header"), ("action", "store_false"), ("default", argparse.SUPPRESS)),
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
        names=("--sanitize-output",),
        help="Strip ANSI/OSC/CSI terminal control sequences from untrusted command output (implies --no-pty)",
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


def _flag_takes_value(spec: LaunchFlagSpec) -> bool:
    kw = dict(spec.kwargs)
    return kw.get("action") not in ("store_true", "store_false", "version", "help")


# Flags that consume the following argv token as a value (used by tab completion #270 & pre-splitting #352).
LAUNCH_VALUE_FLAGS: frozenset[str] = frozenset(
    name
    for spec in COMMON_LAUNCH_FLAG_SPECS
    if _flag_takes_value(spec)
    for name in spec.names
)

LAUNCH_BOOL_FLAGS: frozenset[str] = frozenset(
    name
    for spec in COMMON_LAUNCH_FLAG_SPECS
    if not _flag_takes_value(spec)
    for name in spec.names
) | frozenset({"-h", "--help"})

BUI_VALUE_FLAGS: frozenset[str] = LAUNCH_VALUE_FLAGS | frozenset({"--refresh"})

BUI_BOOL_FLAGS: frozenset[str] = LAUNCH_BOOL_FLAGS | frozenset(
    {
        "--version",
        "-V",
        "--list-policies",
        "--list-profiles",
        "--clean",
        "--uninstall",
        "--keep-data",
        "--dry-run",
        "-y",
        "--yes",
    }
)


def split_leading_flags_before_command(
    raw_argv: Sequence[str],
    *,
    value_flags: frozenset[str],
    bool_flags: frozenset[str],
    stop_at_sep: bool = True,
) -> tuple[list[str], list[str], bool]:
    """Split leading CLI flags from the inner command without requiring ``--`` (#317, #352).

    Stops consuming flags at the very first positional command token (or at an
    explicit ``--`` separator when ``stop_at_sep=True``) so arguments appearing
    after the command name (e.g. ``--bind-rw``, ``--secret``, ``--policy``,
    ``-d``, ``--help``) can never be smuggled into sandbox or top-level CLI
    options. Handles exact flags, ``--flag=value`` forms, and clustered short
    flags (e.g. ``-dc comp``, ``-dqc comp``, ``-ccomp``, ``-dq``).

    Returns ``(flag_tokens, command_tokens, has_sep)``.
    """
    tokens = list(raw_argv)
    flag_tokens: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if stop_at_sep and tok == "--":
            return flag_tokens, tokens[i + 1 :], True
        if tok in value_flags:
            flag_tokens.append(tok)
            if i + 1 < n and not (stop_at_sep and tokens[i + 1] == "--"):
                flag_tokens.append(tokens[i + 1])
                i += 2
            else:
                i += 1
            continue
        if "=" in tok and tok.split("=", 1)[0] in value_flags:
            flag_tokens.append(tok)
            i += 1
            continue
        if tok in bool_flags:
            flag_tokens.append(tok)
            i += 1
            continue
        # Handle clustered short flags (e.g. `-dc comp`, `-dqc comp`, `-ccomp`, `-dq`, #338, #352).
        if tok.startswith("-") and not tok.startswith("--") and "=" not in tok and len(tok) > 2:
            consumes_next = False
            for j, ch in enumerate(tok[1:], start=1):
                short = f"-{ch}"
                if short in bool_flags:
                    continue
                if short in value_flags:
                    # Value is either inline (remaining chars) or the next argv token if at end.
                    if j == len(tok) - 1:
                        consumes_next = True
                    break
                # Unknown short option: pass token through so argparse rejects it cleanly.
                break
            flag_tokens.append(tok)
            if consumes_next and i + 1 < n and not (stop_at_sep and tokens[i + 1] == "--"):
                flag_tokens.append(tokens[i + 1])
                i += 2
            else:
                i += 1
            continue
        if tok.startswith("-") and tok != "-":
            # Unknown option before the command name: pass to argparse to reject cleanly.
            flag_tokens.append(tok)
            i += 1
            continue
        # First positional command token reached — halt option scanning immediately.
        return flag_tokens, tokens[i:], False
    return flag_tokens, [], False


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


def split_bui_argv(argv: Sequence[str]) -> tuple[list[str], list[str], bool]:
    """Split ``argv`` into ``(own_args, command_args, has_sep)`` (#352).

    - For recognized leading subcommands (optionally preceded by ``-y``/``--yes``),
      splits strictly on the first ``--`` separator so subcommand parsers see all
      their own arguments intact.
    - For top-level launch/manager invocations, stops scanning ``bui`` options at
      the first ``--`` separator OR the first positional command token, preventing
      trailing command flags from being smuggled into ``bui`` options.
    """
    tokens = list(argv)
    subcmd, _sub_args, _leading_yes = extract_leading_subcommand(tokens)
    if subcmd is not None:
        if "--" in tokens:
            sep_idx = tokens.index("--")
            return tokens[:sep_idx], tokens[sep_idx + 1 :], True
        return tokens, [], False

    return split_leading_flags_before_command(
        tokens,
        value_flags=BUI_VALUE_FLAGS,
        bool_flags=BUI_BOOL_FLAGS,
        stop_at_sep=True,
    )


def add_common_launch_args(
    parser: argparse.ArgumentParser,
    *,
    suppress_help: bool = False,
    shell_only: bool = False,
) -> None:
    """Register shared sandbox launch flags on ``bui``, ``bui-launch``, and ``bui shell`` parsers."""
    cwd_group = parser.add_mutually_exclusive_group()
    header_group = parser.add_mutually_exclusive_group()
    for spec in COMMON_LAUNCH_FLAG_SPECS:
        if shell_only and not spec.in_shell:
            continue
        kw = dict(spec.kwargs)
        if kw.get("default") == ():
            kw["default"] = []
        kw["help"] = argparse.SUPPRESS if suppress_help else spec.help
        if spec.primary_flag in ("--bind-cwd", "--no-bind-cwd"):
            cwd_group.add_argument(*spec.names, **kw)
        elif spec.primary_flag in ("--compact-header", "--verbose-header"):
            header_group.add_argument(*spec.names, **kw)
        else:
            parser.add_argument(*spec.names, **kw)


def create_shell_parser() -> argparse.ArgumentParser:
    """Build the argument parser for ``bui shell`` derived from the shared flag registry (#270, #293)."""
    parser = argparse.ArgumentParser(
        prog="bui shell",
        description="Open an interactive shell inside a compartment (opens picker if none given).",
        allow_abbrev=False,
    )
    parser.add_argument(
        "compartment",
        nargs="?",
        default=None,
        help="Compartment name (omit for interactive picker)",
    )
    add_common_launch_args(parser, shell_only=True)
    return parser


def validate_launch_options(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
    *,
    has_compartment: bool,
) -> None:
    """Reject unsupported launch option combinations before side effects (#293)."""
    secret_names = list(getattr(args, "secret", None) or ())
    no_secrets = bool(getattr(args, "no_secrets", False))

    if secret_names and not has_compartment:
        parser.error("--secret requires --compartment.")

    if no_secrets and not has_compartment:
        parser.error("--no-secrets requires --compartment.")

    if no_secrets and secret_names:
        parser.error("--no-secrets and --secret cannot be combined.")

    for env_spec in getattr(args, "bind_env", None) or ():
        if "=" not in env_spec or not env_spec.split("=", 1)[0]:
            parser.error(f"Invalid --bind-env value {env_spec!r}: expected VAR=VALUE.")


@dataclass(frozen=True)
class LaunchRequest:
    """Normalized launch request shared across ``bui``, ``bui-launch``, and ``bui shell`` (#293)."""

    command: tuple[str, ...]
    compartment_name: str | None = None
    profile_path: str | None = None
    bind_cwd: bool | None = None
    bind_paths: tuple[Path, ...] = ()
    bind_rw_paths: tuple[Path, ...] = ()
    bind_env: tuple[str, ...] = ()
    detach: bool = False
    use_pty: bool = True
    quiet: bool = False
    no_secrets: bool = False
    secret_names: tuple[str, ...] = ()
    compact_header: bool | None = None
    sanitize_output: bool = False

    def compartment_kwargs(self) -> dict[str, object]:
        """Build keyword arguments for ``bui.core.launch.run_compartment_command``."""
        kwargs: dict[str, object] = {
            "compartment_name": self.compartment_name,
            "command": list(self.command),
            "profile_override": self.profile_path,
            "bind_cwd": self.bind_cwd,
            "bind_paths": list(self.bind_paths),
            "bind_rw_paths": list(self.bind_rw_paths),
            "bind_env": list(self.bind_env),
            "detach": self.detach,
            "use_pty": self.use_pty,
            "quiet": self.quiet,
            "no_secrets": self.no_secrets,
            "secret_names": list(self.secret_names),
        }
        if self.compact_header is not None:
            kwargs["compact_header"] = self.compact_header
        if self.sanitize_output:
            kwargs["sanitize_output"] = True
        return kwargs

    def profile_kwargs(self, *, default_profile: str = "untrusted") -> dict[str, object]:
        """Build keyword arguments for ``bui.core.launch.run_profile_command``."""
        kwargs: dict[str, object] = {
            "profile_path": self.profile_path or default_profile,
            "command": list(self.command),
            "bind_cwd": self.bind_cwd,
            "bind_paths": list(self.bind_paths),
            "bind_rw_paths": list(self.bind_rw_paths),
            "bind_env": list(self.bind_env),
            "detach": self.detach,
            "use_pty": self.use_pty,
            "quiet": self.quiet,
        }
        if self.compact_header is not None:
            kwargs["compact_header"] = self.compact_header
        if self.sanitize_output:
            kwargs["sanitize_output"] = True
        return kwargs


def build_launch_request(
    args: argparse.Namespace,
    command: Sequence[str],
    *,
    compartment_name: str | None = None,
    extra_bind_env: Sequence[str] = (),
) -> LaunchRequest:
    """Build a normalized :class:`LaunchRequest` from parsed CLI launch flags (#293)."""
    resolved_comp = compartment_name if compartment_name is not None else getattr(args, "compartment", None)
    bind_paths = tuple(Path(p).expanduser().resolve() for p in (getattr(args, "bind", None) or ()))
    bind_rw_paths = tuple(Path(p).expanduser().resolve() for p in (getattr(args, "bind_rw", None) or ()))
    bind_env = tuple([*extra_bind_env, *(getattr(args, "bind_env", None) or ())])
    sanitize_output = bool(getattr(args, "sanitize_output", False))
    return LaunchRequest(
        command=tuple(command),
        compartment_name=resolved_comp,
        profile_path=getattr(args, "profile", None),
        bind_cwd=getattr(args, "bind_cwd", None),
        bind_paths=bind_paths,
        bind_rw_paths=bind_rw_paths,
        bind_env=bind_env,
        detach=bool(getattr(args, "detach", False)),
        use_pty=not (bool(getattr(args, "no_pty", False)) or sanitize_output),
        quiet=bool(getattr(args, "quiet", False)),
        no_secrets=bool(getattr(args, "no_secrets", False)),
        secret_names=tuple(getattr(args, "secret", None) or ()),
        compact_header=getattr(args, "compact_header", None),
        sanitize_output=sanitize_output,
    )
