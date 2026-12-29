"""Shell tab-completion generator and fast completion helper for ``bui`` / ``bui-launch``.

Intentionally imports ONLY from ``bui.core`` (zero Textual import) so tab
completion responds in milliseconds.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from bui.core.compartments import list_compartments
from bui.core.default_profiles import list_available_profile_names
from bui.core.runtime import list_running_instances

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

SHELL_FLAGS: tuple[str, ...] = (
    "--no-pty",
    "--bind-cwd",
    "--no-bind-cwd",
    "--bind",
    "--bind-rw",
    "--bind-env",
    "--no-secrets",
    "--secret",
    "--policy",
)

LAUNCH_FLAGS: tuple[str, ...] = (
    "--compartment",
    "--policy",
    "--bind",
    "--bind-rw",
    "--bind-cwd",
    "--no-bind-cwd",
    "--bind-env",
    "--no-secrets",
    "--secret",
    "--detach",
    "--no-pty",
    "--quiet",
)


def _compartment_names(base_dir: Path | None = None) -> list[str]:
    return [c.name for c in list_compartments(base_dir=base_dir)]


def _running_targets(running_dir: Path | None = None) -> list[str]:
    targets: list[str] = []
    for inst in list_running_instances(prune_stale=True, running_dir=running_dir):
        if inst.compartment and inst.compartment not in targets:
            targets.append(inst.compartment)
        if inst.instance_id not in targets:
            targets.append(inst.instance_id)
    return targets


def _profile_names(profiles_dir: Path | None = None) -> list[str]:
    return list_available_profile_names(profiles_dir)


def complete_words(
    words: list[str],
    cword: int,
    *,
    base_dir: Path | None = None,
    running_dir: Path | None = None,
    profiles_dir: Path | None = None,
) -> list[str]:
    """Return matching completion candidates for shell ``words`` at index ``cword``."""
    if not words:
        return list(TOP_LEVEL_SUBCOMMANDS)

    prog = Path(words[0]).name
    cur = words[cword] if 0 <= cword < len(words) else ""
    prev = words[cword - 1] if cword > 0 and cword - 1 < len(words) else ""
    before = words[1:cword]

    # Never complete bui options/compartments after `--`
    if "--" in before:
        return []

    def _filter(candidates: list[str] | tuple[str, ...]) -> list[str]:
        return [c for c in candidates if c.startswith(cur)]

    if prev in ("--compartment", "-c"):
        return _filter(_compartment_names(base_dir))
    if prev in ("--policy", "--profile"):
        return _filter(_profile_names(profiles_dir))

    # `bui-launch <compartment> ...`
    if prog == "bui-launch":
        if cur.startswith("-"):
            return _filter(LAUNCH_FLAGS)
        positionals = [w for w in before if not w.startswith("-")]
        if not positionals:
            return _filter(_compartment_names(base_dir))
        return []

    # `bui ...`
    if cword <= 1:
        if cur.startswith("-"):
            return _filter(
                (
                    "--compartment",
                    "--policy",
                    "--bind-cwd",
                    "--no-bind-cwd",
                    "--detach",
                    "--refresh",
                    "--list-policies",
                    "--clean",
                    "--version",
                    "--help",
                )
            )
        return _filter(TOP_LEVEL_SUBCOMMANDS)

    sub = words[1]

    if sub == "shell":
        if cur.startswith("-"):
            return _filter(SHELL_FLAGS)
        return _filter(_compartment_names(base_dir))

    if sub in ("pause", "resume", "kill"):
        if cur.startswith("-"):
            return _filter(("--pid", "--force") if sub == "kill" else ())
        return _filter(_running_targets(running_dir))

    if sub == "logs":
        if cur.startswith("-"):
            return _filter(("--lines", "--follow", "--path", "--clear"))
        return _filter(_compartment_names(base_dir))

    if sub == "media":
        if cword == 2:
            return _filter(SUBCOMMAND_ACTIONS["media"])
        action = words[2] if len(words) > 2 else ""
        if action == "set":
            if cword == 3:
                return _filter(["global", *_compartment_names(base_dir)])
            if cword == 4:
                return _filter(("speaker", "camera", "mic"))
            if cword == 5:
                return _filter(("on", "off"))
        return []

    if sub == "net":
        if cword == 2:
            return _filter(SUBCOMMAND_ACTIONS["net"])
        if cword == 3:
            return _filter(_running_targets(running_dir))
        return []

    if sub in ("policy", "profile"):
        if cword == 2:
            # Offer both actions (edit/list/show/delete) and policy names (shorthand `bui policy <name>`)
            candidates = list(dict.fromkeys([*SUBCOMMAND_ACTIONS["policy"], *_profile_names(profiles_dir)]))
            return _filter(candidates)
        action = words[2] if len(words) > 2 else ""
        if action in ("edit", "show", "delete", "rm") and cword == 3:
            return _filter(_profile_names(profiles_dir))
        return []

    if sub == "compartment":
        if cword == 2:
            return _filter(SUBCOMMAND_ACTIONS["compartment"])
        action = words[2] if len(words) > 2 else ""
        if action in ("show", "clone", "reset", "destroy") and cword == 3:
            return _filter(_compartment_names(base_dir))
        return []

    if sub == "secret":
        if cword == 2:
            return _filter(SUBCOMMAND_ACTIONS["secret"])
        action = words[2] if len(words) > 2 else ""
        if action in ("set", "list", "remove", "rm", "unset", "status", "migrate") and cword == 3:
            return _filter(_compartment_names(base_dir))
        if action == "migrate" and cword == 4:
            return _filter(("keyring", "plaintext"))
        if action in ("remove", "rm", "unset") and cword == 4:
            from bui.core.compartments import CompartmentError, list_compartment_secret_keys

            try:
                return _filter(list_compartment_secret_keys(words[3], base_dir=base_dir))
            except (CompartmentError, OSError):
                return []
        return []

    if sub in ("desktop", "shim"):
        if cword == 2:
            return _filter(SUBCOMMAND_ACTIONS[sub])
        action = words[2] if len(words) > 2 else ""
        if action in ("add", "list") and cword == 3:
            return _filter(_compartment_names(base_dir))
        return []

    if sub == "completion" and cword == 2:
        return _filter(SUBCOMMAND_ACTIONS["completion"])

    return []


def generate_completion_script(shell: str) -> str:
    """Return a shell completion script for ``bash``, ``zsh``, or ``fish``."""
    if shell == "bash":
        return """# Bash completion for bui and bui-launch
# Enable with: eval "$(bui completion bash)"
_bui_completions() {
    local IFS=$'\\n'
    COMPREPLY=( $(bui __complete "$COMP_CWORD" "${COMP_WORDS[@]}" 2>/dev/null) )
}
complete -o default -F _bui_completions bui bui-launch
"""
    if shell == "zsh":
        return """# Zsh completion for bui and bui-launch
# Enable with: eval "$(bui completion zsh)"
_bui_completions() {
    local -a completions
    local cword=$((CURRENT - 1))
    completions=("${(@f)$(bui __complete "$cword" "${words[@]}" 2>/dev/null)}")
    if (( ${#completions[@]} )); then
        compadd -a completions
    else
        _files
    fi
}
compdef _bui_completions bui bui-launch
"""
    if shell == "fish":
        return """# Fish completion for bui and bui-launch
# Enable with: bui completion fish | source
function __bui_complete
    set -l tokens (commandline -opc)
    set -l cur (commandline -ct)
    set -l cword (count $tokens)
    bui __complete $cword $tokens $cur 2>/dev/null
end
complete -c bui -f -a '(__bui_complete)'
complete -c bui-launch -f -a '(__bui_complete)'
"""
    raise ValueError(f"Unsupported shell: {shell!r}")


def handle_completion_command(argv: list[str]) -> None:
    """Handle ``bui completion bash|zsh|fish``."""
    parser = argparse.ArgumentParser(
        prog="bui completion",
        description="Output shell tab-completion script for bui and bui-launch.",
    )
    parser.add_argument("shell", choices=("bash", "zsh", "fish"), help="Target shell")
    args = parser.parse_args(argv)
    sys.stdout.write(generate_completion_script(args.shell))


def handle_complete_internal(
    argv: list[str],
    *,
    base_dir: Path | None = None,
    running_dir: Path | None = None,
) -> None:
    """Handle hidden ``bui __complete <cword> <words...>`` invoked by shell completion."""
    if not argv:
        return
    try:
        cword = int(argv[0])
    except ValueError:
        return
    words = argv[1:]
    for candidate in complete_words(words, cword, base_dir=base_dir, running_dir=running_dir):
        print(candidate)
