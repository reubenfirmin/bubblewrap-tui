"""Shell tab-completion generator and fast completion helper for ``bui`` / ``bui-launch``.

Intentionally imports ONLY from ``bui.core`` (zero Textual import) so tab
completion responds in milliseconds.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# Strict allowlist for emitted shell completion tokens (#381).
_SAFE_COMPLETION_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:/@-]+$")


def _is_safe_completion_token(candidate: str) -> bool:
    return isinstance(candidate, str) and bool(_SAFE_COMPLETION_TOKEN_RE.match(candidate))

from bui.cli.registry import (
    BUI_TOP_LEVEL_FLAGS,
    BUI_VALUE_FLAGS,
    CLEAN_FLAGS,
    LAUNCH_FLAGS,
    LAUNCH_VALUE_FLAGS,
    SETUP_ACCEPT_FLAGS,
    SHELL_FLAGS,
    SUBCOMMAND_ACTIONS,
    TOP_LEVEL_SUBCOMMANDS,
    UNINSTALL_FLAGS,
)


def _compartment_names(base_dir: Path | None = None) -> list[str]:
    from bui.core.compartments.storage import list_compartments

    return [c.name for c in list_compartments(base_dir=base_dir, migrate=False)]


def _running_targets(running_dir: Path | None = None) -> list[str]:
    from bui.core.runtime.registry import list_running_instances

    targets: list[str] = []
    for inst in list_running_instances(prune_stale=False, running_dir=running_dir):
        if inst.compartment and inst.compartment not in targets:
            targets.append(inst.compartment)
        if inst.instance_id not in targets:
            targets.append(inst.instance_id)
    return targets


def _profile_names(profiles_dir: Path | None = None) -> list[str]:
    from bui.core.default_profiles import list_available_profile_names

    return list_available_profile_names(profiles_dir, initialize=False)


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
        return [c for c in TOP_LEVEL_SUBCOMMANDS if _is_safe_completion_token(c)]

    prog = Path(words[0]).name
    cur = words[cword] if 0 <= cword < len(words) else ""
    prev = words[cword - 1] if cword > 0 and cword - 1 < len(words) else ""
    before = words[1:cword]

    # Never complete bui options/compartments after `--`
    if "--" in before:
        return []

    def _filter(candidates: list[str] | tuple[str, ...]) -> list[str]:
        return [c for c in candidates if _is_safe_completion_token(c) and c.startswith(cur)]

    if prev in ("--compartment", "-c"):
        return _filter(_compartment_names(base_dir))
    if prev in ("--policy", "--profile"):
        return _filter(_profile_names(profiles_dir))

    # `bui-launch <compartment> ...`
    if prog == "bui-launch":
        if cur.startswith("-"):
            return _filter(LAUNCH_FLAGS)
        positionals: list[str] = []
        i = 0
        while i < len(before):
            tok = before[i]
            if tok in LAUNCH_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            positionals.append(tok)
            i += 1
        if not positionals:
            return _filter(_compartment_names(base_dir))
        return []

    # `bui ...`: skip leading switches and value-taking options (before `--`) so
    # top-level option completion works after earlier options (e.g. `bui --quiet --bind`,
    # `bui --policy browser --bind`) (#270).
    sub_idx: int | None = None
    i = 0
    while i < len(before):
        tok = before[i]
        if tok in BUI_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        sub_idx = i + 1
        break

    if sub_idx is None:
        if cur.startswith("-"):
            if "--clean" in before:
                return _filter(CLEAN_FLAGS)
            if "--uninstall" in before:
                return _filter(UNINSTALL_FLAGS)
            if any(
                tok in LAUNCH_VALUE_FLAGS
                or tok in LAUNCH_FLAGS
                or tok == "--refresh"
                or tok.startswith(("--policy=", "--profile=", "--compartment=", "--refresh="))
                for tok in before
            ):
                return _filter(tuple(f for f in LAUNCH_FLAGS) + ("--yes", "--help"))
            return _filter(BUI_TOP_LEVEL_FLAGS)
        if not before or all(tok in SETUP_ACCEPT_FLAGS for tok in before):
            return _filter(TOP_LEVEL_SUBCOMMANDS)
        return []

    sub = words[sub_idx]
    sub_pos = cword - sub_idx  # 1 == first arg after subcommand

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
        if sub_pos == 1:
            return _filter(SUBCOMMAND_ACTIONS["media"])
        action = words[sub_idx + 1] if len(words) > sub_idx + 1 else ""
        if action == "set":
            if sub_pos == 2:
                return _filter(["global", *_compartment_names(base_dir)])
            if sub_pos == 3:
                return _filter(("speaker", "camera", "mic"))
            if sub_pos == 4:
                return _filter(("on", "off"))
        return []

    if sub == "net":
        if sub_pos == 1:
            return _filter(SUBCOMMAND_ACTIONS["net"])
        if sub_pos == 2:
            return _filter(_running_targets(running_dir))
        return []

    if sub in ("policy", "profile"):
        if sub_pos == 1:
            # Offer both actions (edit/list/show/delete) and policy names (shorthand `bui policy <name>`)
            candidates = list(dict.fromkeys([*SUBCOMMAND_ACTIONS["policy"], *_profile_names(profiles_dir)]))
            return _filter(candidates)
        action = words[sub_idx + 1] if len(words) > sub_idx + 1 else ""
        if action in ("edit", "show", "delete", "rm") and sub_pos == 2:
            return _filter(_profile_names(profiles_dir))
        return []

    if sub == "compartment":
        if sub_pos == 1:
            return _filter(SUBCOMMAND_ACTIONS["compartment"])
        action = words[sub_idx + 1] if len(words) > sub_idx + 1 else ""
        if action in ("show", "clone", "reset", "destroy") and sub_pos == 2:
            return _filter(_compartment_names(base_dir))
        return []

    if sub == "secret":
        if sub_pos == 1:
            return _filter(SUBCOMMAND_ACTIONS["secret"])
        action = words[sub_idx + 1] if len(words) > sub_idx + 1 else ""
        if action in ("set", "list", "remove", "rm", "unset", "status", "migrate") and sub_pos == 2:
            return _filter(_compartment_names(base_dir))
        if action == "migrate" and sub_pos == 3:
            return _filter(("keyring", "plaintext"))
        if action in ("remove", "rm", "unset") and sub_pos == 3:
            from bui.core.compartments import CompartmentError, list_compartment_secret_keys

            try:
                return _filter(
                    list_compartment_secret_keys(
                        words[sub_idx + 2], base_dir=base_dir, read_only=True
                    )
                )
            except (CompartmentError, OSError):
                return []
        return []

    if sub in ("desktop", "shim"):
        if sub_pos == 1:
            return _filter(SUBCOMMAND_ACTIONS[sub])
        action = words[sub_idx + 1] if len(words) > sub_idx + 1 else ""
        if action in ("add", "list") and sub_pos == 2:
            return _filter(_compartment_names(base_dir))
        return []

    if sub == "completion" and sub_pos == 1:
        return _filter(SUBCOMMAND_ACTIONS["completion"])

    return []


def generate_completion_script(shell: str) -> str:
    """Return a shell completion script for ``bash``, ``zsh``, or ``fish``."""
    if shell == "bash":
        return """# Bash completion for bui and bui-launch
# Enable with: eval "$(bui completion bash)"
_bui_completions() {
    mapfile -t COMPREPLY < <(bui __complete "$COMP_CWORD" "${COMP_WORDS[@]}" 2>/dev/null)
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
        if _is_safe_completion_token(candidate):
            print(candidate)
