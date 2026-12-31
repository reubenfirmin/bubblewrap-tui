"""Rich-formatted command preview and human-readable summarization for bwrap configs (#265, #267).

Kept separate from ``bui.core.bwrap`` so the hot-path launcher never imports ``rich``.
"""

from __future__ import annotations

import shlex
from typing import TYPE_CHECKING

from rich.markup import escape as escape_markup

from bui.core.bwrap import ALL_CAPS, BubblewrapSerializer
from bui.core.fileutils import sanitize_terminal_text
from bui.core.model.groups import COLORS, DEFAULT_COLOR


def _safe_markup(value: str, *, preserve_newlines: bool = False) -> str:
    """Strip terminal escape sequences before escaping Rich markup (#369)."""
    return escape_markup(sanitize_terminal_text(value, preserve_newlines=preserve_newlines))

if TYPE_CHECKING:
    from bui.core.model.sandbox_config import SandboxConfig
    from bui.core.runtime_bindings import RuntimeBindings

__all__ = [
    "COLORS",
    "DEFAULT_COLOR",
    "BubblewrapSummarizer",
    "format_colored_command",
]


def format_colored_command(
    serializer: BubblewrapSerializer,
    *,
    file_map: dict[str, str] | None = None,
    runtime_bindings: RuntimeBindings | None = None,
) -> str:
    """Render ``serializer.serialize_groups()`` with Rich color markup per group (#265)."""
    flag_groups, target_cmd = serializer.serialize_groups(
        file_map=file_map,
        runtime_bindings=runtime_bindings,
    )

    parts = ["[bold]bwrap[/bold]"]
    color_idx = 0

    for _group_name, group_args in flag_groups:
        if not group_args:
            continue
        color = COLORS[color_idx % len(COLORS)]
        color_idx += 1
        for arg in group_args:
            parts.append(f"[{color}]{_safe_markup(shlex.quote(arg), preserve_newlines=True)}[/]")

    # Separator and command (white, not colored - it's what the user asked to run)
    parts.append("[dim]--[/]")
    for arg in target_cmd:
        parts.append(_safe_markup(shlex.quote(arg), preserve_newlines=True))

    result = " ".join(parts)

    # Add pasta command preview if network filtering is active
    config = serializer.config
    nf = config.network_filter
    if config.network.share_net and nf.requires_pasta():
        from bui.core.net.pasta_args import generate_pasta_args

        color = COLORS[color_idx % len(COLORS)]
        pasta_parts = [f"[bold {color}]pasta[/]"]
        pasta_args = generate_pasta_args(nf)
        # Skip first element (pasta itself) since we handle it specially
        for arg in pasta_args[1:]:
            pasta_parts.append(f"[{color}]{_safe_markup(arg)}[/]")
        pasta_parts.append("[dim]--[/]")
        pasta_parts.append("[dim]<bwrap...>[/]")
        result += "\n\n" + " ".join(pasta_parts)

    return result


class BubblewrapSummarizer:
    """Generates human-readable summaries of SandboxConfig."""

    def __init__(self, config: SandboxConfig) -> None:
        self.config = config

    def summarize(self) -> str:
        """Generate a human-readable explanation of the sandbox."""
        lines: list[str] = []

        def _add_bulleted(summary: str) -> None:
            """Add summary lines with bullets for top-level items only."""
            for line in summary.split("\n"):
                if line and not line[0].isspace():
                    lines.append(f"• {line}")
                else:
                    lines.append(line)

        # Get summaries from all groups
        for group in self.config.get_all_groups():
            if group.name == "process":
                summary = self._get_process_summary()
            elif group.name == "isolation":
                summary = self._get_isolation_summary()
            elif group.name == "network":
                summary = self._get_network_summary()
            else:
                summary = group.to_summary()

            if summary:
                _add_bulleted(summary)

        # Overlays
        if self.config.overlays:
            lines.append(f"• Overlays ({len(self.config.overlays)}):")
            for ov in self.config.overlays:
                if ov.mode == "tmpfs":
                    lines.append(f"  - {ov.source} → {ov.dest}: Changes stored in RAM, discarded on exit")
                else:
                    lines.append(f"  - {ov.source} → {ov.dest}: Changes saved to {ov.write_dir}, originals untouched")

        # Capabilities
        if self.config.drop_caps:
            lines.append("• Sandbox CANNOT:")
            for cap in sorted(self.config.drop_caps):
                desc = ALL_CAPS.get(cap, "unknown")
                lines.append(f"  ✗ {desc.capitalize()}")

        # Bound directories
        if self.config.bound_dirs:
            ro_dirs = [str(d.path) for d in self.config.bound_dirs if d.readonly]
            rw_dirs = [str(d.path) for d in self.config.bound_dirs if not d.readonly]
            if ro_dirs:
                lines.append(f"• Host paths (read-only): {', '.join(ro_dirs)} — sandbox cannot modify")
            if rw_dirs:
                lines.append(f"• Host paths (read-write): {', '.join(rw_dirs)} — sandbox can modify these files")

        # Virtual files (synthetic passwd/group, seccomp, etc.) — pure description, no disk I/O (#267)
        virtual_files = self._get_virtual_files_summary()
        if virtual_files:
            lines.append("• Virtual files injected:")
            for vf_line in virtual_files:
                lines.append(f"  - {vf_line}")

        # Network filtering
        nf = self.config.network_filter
        if self.config.network.share_net and nf.requires_pasta():
            lines.append("• Network filtering (pasta):")
            for summary_line in nf.get_filtering_summary():
                lines.append(f"  - {summary_line}")

        # Command
        lines.append(f"• Running: {' '.join(self.config.command)}")

        return "\n".join(lines)

    def _get_process_summary(self) -> str | None:
        """Get process summary (needs environment and isolation sections)."""
        from bui.core.model.serializers import process_to_summary

        return process_to_summary(
            self.config.process,
            self.config.environment,
            self.config.namespace,
        )

    def _get_isolation_summary(self) -> str | None:
        """Get isolation summary."""
        from bui.core.model.serializers import isolation_to_summary

        return isolation_to_summary(self.config.namespace)

    def _get_network_summary(self) -> str | None:
        """Get network summary (needs network_filter context)."""
        from bui.core.model.serializers import network_to_summary

        return network_to_summary(
            self.config.network,
            self.config.network_filter,
        )

    def _get_virtual_files_summary(self) -> list[str]:
        """Describe virtual files without creating temporary files on disk (#267)."""
        from bui.core.virtual_files import describe_virtual_files

        return describe_virtual_files(self.config)

    def summarize_colored(self) -> str:
        """Generate a colored summary matching command group colors."""
        lines: list[str] = []
        color_idx = 0
        serializer = BubblewrapSerializer(self.config)

        # Process groups in order (matching serializer)
        for group in self.config.get_all_groups():
            if group.name == "process":
                args = serializer._get_process_args()
                summary = self._get_process_summary()
            elif group.name == "isolation":
                args = group.to_args()
                summary = self._get_isolation_summary()
            elif group.name == "network":
                args = serializer._get_network_args()
                summary = self._get_network_summary()
            else:
                args = group.to_args()
                summary = group.to_summary()

            if not summary:
                continue

            if args:
                color = COLORS[color_idx % len(COLORS)]
                color_idx += 1
            else:
                color = DEFAULT_COLOR

            for line in summary.split("\n"):
                safe_line = _safe_markup(line)
                if line and not line[0].isspace():
                    lines.append(f"[{color}]• {safe_line}[/]")
                else:
                    lines.append(f"[{color}]{safe_line}[/]")

        # Overlays
        if self.config.overlays:
            color = COLORS[color_idx % len(COLORS)]
            color_idx += 1
            lines.append(f"[{color}]• Overlays ({len(self.config.overlays)}):[/]")
            for ov in self.config.overlays:
                src = _safe_markup(str(ov.source))
                dst = _safe_markup(str(ov.dest))
                if ov.mode == "tmpfs":
                    lines.append(f"[{color}]  - {src} → {dst}: Changes stored in RAM, discarded on exit[/]")
                else:
                    wdir = _safe_markup(str(ov.write_dir))
                    lines.append(f"[{color}]  - {src} → {dst}: Changes saved to {wdir}, originals untouched[/]")

        # Capabilities
        if self.config.drop_caps:
            color = COLORS[color_idx % len(COLORS)]
            color_idx += 1
            lines.append(f"[{color}]• Sandbox CANNOT:[/]")
            for cap in sorted(self.config.drop_caps):
                desc = ALL_CAPS.get(cap, "unknown")
                lines.append(f"[{color}]  ✗ {_safe_markup(desc.capitalize())}[/]")

        # Bound directories
        if self.config.bound_dirs:
            color = COLORS[color_idx % len(COLORS)]
            color_idx += 1
            ro_dirs = [_safe_markup(str(d.path)) for d in self.config.bound_dirs if d.readonly]
            rw_dirs = [_safe_markup(str(d.path)) for d in self.config.bound_dirs if not d.readonly]
            if ro_dirs:
                lines.append(f"[{color}]• Host paths (read-only): {', '.join(ro_dirs)} — sandbox cannot modify[/]")
            if rw_dirs:
                lines.append(f"[{color}]• Host paths (read-write): {', '.join(rw_dirs)} — sandbox can modify these files[/]")

        # Network filtering
        nf = self.config.network_filter
        if self.config.network.share_net and nf.requires_pasta():
            color = COLORS[color_idx % len(COLORS)]
            color_idx += 1
            lines.append(f"[{color}]• Network filtering (pasta):[/]")
            for summary_line in nf.get_filtering_summary():
                lines.append(f"[{color}]  - {_safe_markup(summary_line)}[/]")

        # Command (white, not colored - it's what the user asked to run)
        lines.append(f"• Running: {_safe_markup(' '.join(self.config.command), preserve_newlines=True)}")

        return "\n".join(lines)
