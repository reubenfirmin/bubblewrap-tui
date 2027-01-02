"""Pure Freedesktop ``.desktop`` file parser and ``Exec=`` rewriter."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Freedesktop Exec field codes: file/URL codes kept in-place, metadata codes stripped
_FILE_URL_CODES = {"%f", "%F", "%u", "%U"}
_STRIPPED_CODES = {"%i", "%c", "%k", "%d", "%D", "%n", "%N", "%v", "%m"}

_SLUG_RE = re.compile(r"[^a-zA-Z0-9._-]+")


from bui.core.model.errors import BuiError


class DesktopEntryError(BuiError):
    """Raised when reading, transforming, or managing a ``.desktop`` entry fails."""


@dataclass
class DesktopEntryInfo:
    """Summary of a host ``.desktop`` file."""

    desktop_id: str  # filename stem, e.g. "google-chrome"
    path: Path
    name: str
    exec_line: str
    icon: str = ""
    comment: str = ""
    categories: list[str] = field(default_factory=list)
    terminal: bool = False
    no_display: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "desktop_id": self.desktop_id,
            "path": str(self.path),
            "name": self.name,
            "exec": self.exec_line,
            "icon": self.icon,
            "comment": self.comment,
            "categories": list(self.categories),
            "terminal": self.terminal,
        }


def parse_desktop_file(path: Path) -> list[tuple[str, list[tuple[str, str]]]]:
    """Parse a ``.desktop`` file preserving section order and exact key casing."""
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        raise DesktopEntryError(f"Failed to read {path}: {e}") from e

    sections: list[tuple[str, list[tuple[str, str]]]] = []
    current_section: str | None = None
    current_items: list[tuple[str, str]] = []

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            if current_section is not None:
                sections.append((current_section, current_items))
            current_section = line[1:-1].strip()
            current_items = []
        elif "=" in line and current_section is not None:
            key, val = line.split("=", 1)
            current_items.append((key.strip(), val.strip()))

    if current_section is not None:
        sections.append((current_section, current_items))

    return sections


def section_to_dict(items: list[tuple[str, str]]) -> dict[str, str]:
    result: dict[str, str] = {}
    for k, v in items:
        result[k] = v
    return result


def validate_desktop_value(value: str, label: str) -> str:
    """Reject newlines, carriage returns, NULs, and disallowed control chars in .desktop values (#249)."""
    if any(ch in ("\n", "\r", "\x00") or (ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in value):
        raise DesktopEntryError(
            f"Invalid {label} {value!r}: control/newline characters are not allowed"
        )
    return value


def _unescape_desktop_string(raw: str) -> str:
    """Pass 1 of Freedesktop Desktop Entry string unescaping (``\\s``, ``\\n``, ``\\t``, ``\\r``, ``\\\\``) (#383)."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\":
            if i + 1 >= n:
                raise DesktopEntryError(f"Invalid trailing backslash in Exec line: {raw!r}")
            nxt = raw[i + 1]
            if nxt == "s":
                out.append(" ")
            elif nxt == "n":
                out.append("\n")
            elif nxt == "t":
                out.append("\t")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "\\":
                out.append("\\")
            else:
                # Preserve non-string-layer escape verbatim for Pass 2 (e.g. legacy single-escaped \")
                out.append("\\")
                out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    unescaped = "".join(out)
    validate_desktop_value(unescaped, "Exec line")
    return unescaped


def parse_desktop_exec(raw_exec: str) -> list[tuple[str, bool]]:
    """Spec-compliant two-pass Freedesktop ``Exec=`` parser (#383).

    Returns a list of ``(token, was_quoted)`` pairs:
    1. Pass 1 unescapes Desktop Entry ``string``-layer sequences (``\\s``, ``\\t``, ``\\\\``, ...).
    2. Pass 2 splits whitespace-separated arguments honoring ONLY double-quote
       quoting (``"..."``) and the four Exec-layer escapes inside double quotes
       (``\\"``, ``\\` ``, ``\\$``, ``\\\\``). Single quotes are literal characters.
    """
    validate_desktop_value(raw_exec, "Exec line")
    pass1 = _unescape_desktop_string(raw_exec)

    tokens: list[tuple[str, bool]] = []
    buf: list[str] = []
    in_quotes = False
    had_token = False
    was_quoted = False

    i = 0
    n = len(pass1)
    while i < n:
        ch = pass1[i]
        if in_quotes:
            if ch == '"':
                in_quotes = False
                i += 1
            elif ch == "\\":
                if i + 1 >= n:
                    raise DesktopEntryError(f"Unclosed escape in quoted Exec argument: {raw_exec!r}")
                nxt = pass1[i + 1]
                if nxt in ('"', "`", "$", "\\"):
                    buf.append(nxt)
                else:
                    buf.append("\\")
                    buf.append(nxt)
                i += 2
            else:
                buf.append(ch)
                i += 1
        else:
            if ch in (" ", "\t"):
                if had_token:
                    tokens.append(("".join(buf), was_quoted))
                    buf = []
                    had_token = False
                    was_quoted = False
                i += 1
            elif ch == '"':
                in_quotes = True
                had_token = True
                was_quoted = True
                i += 1
            else:
                buf.append(ch)
                had_token = True
                i += 1

    if in_quotes:
        raise DesktopEntryError(f"Unclosed double quote in Exec line: {raw_exec!r}")
    if had_token:
        tokens.append(("".join(buf), was_quoted))

    return tokens


def quote_desktop_exec_arg(arg: str, *, literal: bool = False) -> str:
    """Quote an argument according to the Freedesktop Desktop Entry Exec spec (#205, #249, #315).

    Applies both layers required by the Freedesktop spec:
    1. Exec double-quoted escaping (``\\`` -> ``\\\\``, ``"`` -> ``\\"``, `` ` `` -> ``\\` ``, ``$`` -> ``\\$``)
    2. Desktop Entry ``string``-value backslash doubling (so every backslash written
       into the ``.desktop`` file survives first-pass string unescaping before Exec parsing).
    """
    validate_desktop_value(arg, "Exec argument")
    if not literal and arg in _FILE_URL_CODES:
        return arg
    # Escape literal '%' as '%%' per Freedesktop Desktop Entry specification.
    escaped_pct = arg.replace("%", "%%")
    needs_quote = any(c in escaped_pct for c in ' \t"\'\\><~|&;$*?#()`')
    if not needs_quote and escaped_pct:
        return escaped_pct
    # Layer 1 (Exec double-quote escaping) followed by Layer 2 (.desktop string backslash doubling):
    #   \ -> \\\\, " -> \\", ` -> \\`, $ -> \\$
    escaped = (
        escaped_pct.replace("\\", "\\\\\\\\")
        .replace('"', '\\\\"')
        .replace("`", "\\\\`")
        .replace("$", "\\\\$")
    )
    return f'"{escaped}"'


def rewrite_desktop_exec(
    original_exec: str,
    compartment: str,
    *,
    extra_binds: list[Path] | None = None,
    no_secrets: bool = False,
    secret_names: list[str] | None = None,
    detach: bool = True,
    launcher_bin: str = "bui-launch",
) -> str:
    """Rewrite a ``.desktop`` ``Exec=`` line to run via ``bui-launch`` (#383).

    Uses spec-compliant two-pass Freedesktop ``Exec=`` unescaping and preserves
    ``%f``/``%F``/``%u``/``%U`` field-code positions in place.
    """
    validate_desktop_value(original_exec, "Exec line")
    validate_desktop_value(compartment, "compartment")
    validate_desktop_value(launcher_bin, "launcher binary")
    if no_secrets and secret_names:
        raise DesktopEntryError("Cannot combine no_secrets with secret_names")
    for bind_path in extra_binds or []:
        validate_desktop_value(str(bind_path), "extra bind path")
    for sec_key in secret_names or []:
        validate_desktop_value(sec_key, "secret key")

    parsed_tokens = parse_desktop_exec(original_exec)
    if not parsed_tokens:
        raise DesktopEntryError("Empty Exec line in .desktop entry")

    cmd_items: list[tuple[str, bool]] = []
    has_executable = False
    for tok, was_quoted in parsed_tokens:
        if not was_quoted and tok in _FILE_URL_CODES:
            cmd_items.append((tok, True))
        elif not was_quoted and tok in _STRIPPED_CODES:
            continue
        else:
            # Unescape Freedesktop '%%' literal percent so re-quoting doesn't double-escape
            cmd_items.append((tok.replace("%%", "%"), False))
            has_executable = True

    if not has_executable or not cmd_items or cmd_items[0][1]:
        raise DesktopEntryError(f"No executable found in Exec line: {original_exec!r}")

    wrapped_prefix: list[str] = [launcher_bin, compartment]
    if detach:
        wrapped_prefix.append("--detach")
    if no_secrets:
        wrapped_prefix.append("--no-secrets")
    for sec_key in secret_names or []:
        wrapped_prefix.extend(["--secret", sec_key])
    for bind_path in extra_binds or []:
        wrapped_prefix.extend(["--bind", str(bind_path)])
    wrapped_prefix.append("--")

    quoted_parts = [quote_desktop_exec_arg(t, literal=True) for t in wrapped_prefix]
    for tok, is_field_code in cmd_items:
        quoted_parts.append(tok if is_field_code else quote_desktop_exec_arg(tok, literal=True))

    return " ".join(quoted_parts)


def slugify_desktop_id(value: str) -> str:
    return _SLUG_RE.sub("-", value).strip("-") or "app"
