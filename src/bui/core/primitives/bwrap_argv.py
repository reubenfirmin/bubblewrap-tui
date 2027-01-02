"""Arity-aware parser for ``bwrap`` command-line option lists (#307).

Pure stdlib primitive (zero upward ``bui`` imports) shared by ``pasta_args``,
``filtering``, and ``process_runner`` so option values (e.g.
``--setenv FOO --unshare-user`` or ``--setenv --cap-drop ALL`` or
``--setenv FOO --``) can never spoof real ``bwrap`` flags or corrupt argv
framing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

# Complete option arity table matching bubblewrap's ``parse_args_recurse()``.
BWRAP_OPTION_ARITY: dict[str, int] = {
    # 0-argument flags
    "--help": 0,
    "--version": 0,
    "--level-prefix": 0,
    "--unshare-all": 0,
    "--share-net": 0,
    "--unshare-user": 0,
    "--unshare-user-try": 0,
    "--unshare-ipc": 0,
    "--unshare-pid": 0,
    "--unshare-net": 0,
    "--unshare-uts": 0,
    "--unshare-cgroup": 0,
    "--unshare-cgroup-try": 0,
    "--disable-userns": 0,
    "--assert-userns-disabled": 0,
    "--clearenv": 0,
    "--new-session": 0,
    "--die-with-parent": 0,
    "--as-pid-1": 0,
    "--not-a-security-boundary": 0,
    # 1-argument options
    "--args": 1,
    "--argv0": 1,
    "--userns": 1,
    "--userns2": 1,
    "--pidns": 1,
    "--uid": 1,
    "--gid": 1,
    "--hostname": 1,
    "--chdir": 1,
    "--unsetenv": 1,
    "--lock-file": 1,
    "--sync-fd": 1,
    "--remount-ro": 1,
    "--overlay-src": 1,
    "--tmp-overlay": 1,
    "--ro-overlay": 1,
    "--exec-label": 1,
    "--file-label": 1,
    "--proc": 1,
    "--dev": 1,
    "--tmpfs": 1,
    "--mqueue": 1,
    "--dir": 1,
    "--seccomp": 1,
    "--add-seccomp-fd": 1,
    "--block-fd": 1,
    "--userns-block-fd": 1,
    "--info-fd": 1,
    "--json-status-fd": 1,
    "--cap-add": 1,
    "--cap-drop": 1,
    "--perms": 1,
    "--size": 1,
    # 2-argument options
    "--setenv": 2,
    "--bind": 2,
    "--bind-try": 2,
    "--dev-bind": 2,
    "--dev-bind-try": 2,
    "--ro-bind": 2,
    "--ro-bind-try": 2,
    "--bind-fd": 2,
    "--ro-bind-fd": 2,
    "--file": 2,
    "--bind-data": 2,
    "--ro-bind-data": 2,
    "--symlink": 2,
    "--chmod": 2,
    # 3-argument options
    "--overlay": 3,
}


@dataclass(frozen=True)
class BwrapOption:
    """A single parsed ``bwrap`` option flag and its exact positional arguments."""

    flag: str
    args: tuple[str, ...] = ()

    def to_tokens(self) -> list[str]:
        return [self.flag, *self.args]


@dataclass(frozen=True)
class ParsedBwrapArgv:
    """Structured representation of ``[bwrap] [OPTIONS...] [-- COMMAND...]``."""

    binary: str | None
    options: tuple[BwrapOption, ...]
    tail: tuple[str, ...]

    def has_flag(self, flag: str) -> bool:
        return any(opt.flag == flag for opt in self.options)

    def has_option(self, flag: str, *expected_args: str) -> bool:
        return any(opt.flag == flag and opt.args == expected_args for opt in self.options)

    def to_argv(self) -> list[str]:
        out: list[str] = []
        if self.binary is not None:
            out.append(self.binary)
        for opt in self.options:
            out.extend(opt.to_tokens())
        out.extend(self.tail)
        return out


def parse_bwrap_argv(cmd: Sequence[str]) -> ParsedBwrapArgv:
    """Parse ``bwrap`` argv respecting exact option arity (fail closed on unknown/truncated flags)."""
    tokens = list(cmd)
    if not tokens:
        return ParsedBwrapArgv(binary=None, options=(), tail=())

    if not tokens[0].startswith("-"):
        binary: str | None = tokens[0]
        i = 1
    else:
        binary = None
        i = 0

    options: list[BwrapOption] = []
    tail: tuple[str, ...] = ()
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok == "--" or not tok.startswith("-"):
            tail = tuple(tokens[i:])
            break
        arity = BWRAP_OPTION_ARITY.get(tok)
        if arity is None:
            raise ValueError(
                f"Unknown bwrap option {tok!r}; refusing to parse ambiguous option arity"
            )
        end = i + 1 + arity
        if end > n:
            raise ValueError(
                f"Truncated bwrap option {tok!r}: expected {arity} argument(s)"
            )
        options.append(BwrapOption(flag=tok, args=tuple(tokens[i + 1 : end])))
        i = end

    return ParsedBwrapArgv(binary=binary, options=tuple(options), tail=tail)
