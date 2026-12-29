"""Bubblewrap command serialization and summarization.

Uses the group-based architecture for color-matched command/summary display.
"""

from __future__ import annotations

import logging
import os
import shlex
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from rich.markup import escape as escape_markup

from bui.core.model.groups import COLORS, DEFAULT_COLOR

log = logging.getLogger(__name__)

if TYPE_CHECKING:
    from bui.core.model.sandbox_config import SandboxConfig
    from bui.core.runtime_bindings import RuntimeBindings


# Common capabilities that can be dropped, with descriptions
ALL_CAPS: dict[str, str] = {
    "CAP_CHOWN": "change file ownership",
    "CAP_DAC_OVERRIDE": "bypass file read/write/execute permission checks",
    "CAP_DAC_READ_SEARCH": "bypass file read permission and directory search",
    "CAP_FOWNER": "bypass permission checks requiring file owner match",
    "CAP_FSETID": "keep set-user-ID/set-group-ID bits when modifying files",
    "CAP_KILL": "send signals to processes owned by other users",
    "CAP_SETGID": "change process group ID",
    "CAP_SETUID": "change process user ID",
    "CAP_SETPCAP": "modify process capabilities",
    "CAP_LINUX_IMMUTABLE": "set immutable file attributes",
    "CAP_NET_BIND_SERVICE": "bind to privileged ports (below 1024)",
    "CAP_NET_BROADCAST": "send broadcast/multicast packets",
    "CAP_NET_ADMIN": "configure network interfaces and routing",
    "CAP_NET_RAW": "use raw network sockets (e.g., ping)",
    "CAP_IPC_LOCK": "lock memory pages",
    "CAP_IPC_OWNER": "bypass IPC permission checks",
    "CAP_SYS_MODULE": "load/unload kernel modules",
    "CAP_SYS_RAWIO": "access raw I/O ports",
    "CAP_SYS_CHROOT": "use chroot()",
    "CAP_SYS_PTRACE": "trace/debug other processes",
    "CAP_SYS_PACCT": "configure process accounting",
    "CAP_SYS_ADMIN": "perform privileged system operations (mount, namespace, etc.)",
    "CAP_SYS_BOOT": "reboot the system",
    "CAP_SYS_NICE": "raise process priority or change other processes' priority",
    "CAP_SYS_RESOURCE": "override resource limits",
    "CAP_SYS_TIME": "change the system clock",
    "CAP_SYS_TTY_CONFIG": "configure TTY devices",
    "CAP_MKNOD": "create device special files",
    "CAP_LEASE": "create file leases",
    "CAP_AUDIT_WRITE": "write to the kernel audit log",
    "CAP_AUDIT_CONTROL": "configure the audit subsystem",
    "CAP_SETFCAP": "set file capabilities",
}


class BubblewrapSerializer:
    """Serializes SandboxConfig to bwrap command-line arguments."""

    def __init__(self, config: SandboxConfig) -> None:
        self.config = config

    def get_virtual_user_data(self) -> list[tuple[str, str]]:
        """Get virtual user file data that needs to be passed via FDs.

        Returns list of (content, dest_path) tuples for files to inject.
        """
        synthetic_passwd = self.config.user.synthetic_passwd
        username = self.config.user.username
        uid = self.config.user.uid
        gid = self.config.user.gid

        # Only generate when synthetic_passwd enabled and username set
        if not synthetic_passwd or not username:
            return []

        # User requested synthetic passwd but uid/gid not configured - this is an error
        if uid is None or gid is None:
            raise ValueError(
                f"synthetic_passwd enabled with username '{username}' but "
                f"{'uid' if uid is None else 'gid'} is not set. "
                "Configure uid/gid in User Identity settings."
            )

        # Use /root for uid 0, otherwise /home/{username}
        home = "/root" if uid == 0 else f"/home/{username}"

        # Generate passwd: username:x:uid:gid::{home}:/bin/sh
        passwd_content = f"{username}:x:{uid}:{gid}::{home}:/bin/sh\n"
        # Generate group: username:x:gid:
        group_content = f"{username}:x:{gid}:\n"

        return [
            (passwd_content, "/etc/passwd"),
            (group_content, "/etc/group"),
        ]

    def _has_home_overlay(self, home: str) -> bool:
        """Check if either the user's home or /root has an overlay.

        /root is checked because it's the default home for UID 0.
        When synthetic_passwd is enabled, we need to know if there's already
        an overlay handling home directory creation to avoid creating duplicate
        directories.
        """
        for ov in self.config.overlays:
            if ov.dest == home or ov.dest == "/root":
                return True
        return False

    def _serialize_virtual_user_args(self, file_map: dict[str, str]) -> list[str]:
        """Serialize virtual user args using pre-created temp files.

        Args:
            file_map: Mapping of dest_path -> source_file_path

        Returns:
            bwrap args for virtual user setup
        """
        synthetic_passwd = self.config.user.synthetic_passwd
        username = self.config.user.username
        uid = self.config.user.uid

        if not synthetic_passwd or not username:
            return []

        # Use /root for uid 0, otherwise /home/{username}
        home = "/root" if uid == 0 else f"/home/{username}"
        args = []

        # Create /etc directory for passwd/group
        args.extend(["--dir", "/etc"])

        # Bind passwd/group from temp files
        if "/etc/passwd" in file_map:
            args.extend(["--ro-bind", file_map["/etc/passwd"], "/etc/passwd"])
        if "/etc/group" in file_map:
            args.extend(["--ro-bind", file_map["/etc/group"], "/etc/group"])

        # If no home overlay exists, we need to create /home/{user}
        # If there's an overlay for home, it handles creating the directory
        if not self._has_home_overlay(home):
            args.extend(["--dir", "/home"])
            args.extend(["--dir", home])
            # Set HOME environment variable
            args.extend(["--setenv", "HOME", home])

        return args

    def serialize(
        self,
        file_map: dict[str, str] | None = None,
        runtime_bindings: RuntimeBindings | None = None,
    ) -> list[str]:
        """Build the complete bwrap command.

        Args:
            file_map: Optional mapping of dest_path -> source_file_path for virtual user files
            runtime_bindings: Optional typed runtime sockets/helper bindings (defaults to
                ``self.config.runtime_bindings``)
        """
        bindings = runtime_bindings if runtime_bindings is not None else getattr(self.config, "runtime_bindings", None)
        args = ["bwrap"]
        desktop_args: list[str] = []

        # Get args from all groups
        for group in self.config.get_all_groups():
            # Special handling for process group (needs isolation group)
            if group.name == "process":
                args.extend(self._get_process_args())
            # Special handling for network group (needs network_filter)
            elif group.name == "network":
                args.extend(self._get_network_args())
            # Special handling for desktop group (mediated proxy sockets are layered
            # after user binds & overlays below so they cannot be shadowed, #248)
            elif group.name == "desktop":
                desktop_args = self._get_desktop_args(bindings)
                args.extend(desktop_args)
            else:
                args.extend(group.to_args())

        # Partition bound dirs into pre-overlay and post-overlay phases.
        # Promote any pre-overlay RO/empty_tmpfs bind that lies at or beneath a
        # post-overlay RW Git ancestor anchor OR any overlay destination into the
        # post-overlay phase so neither RW anchors nor overlays can silently shadow
        # explicit restrictions (#186, #188, #248).
        def _canonical_posix_path(raw: Any) -> Path:
            norm = os.path.normpath(str(raw))
            if norm.startswith("//"):
                norm = "/" + norm.lstrip("/")
            return Path(norm)

        def _bind_dest_path(bd: Any) -> Path:
            return _canonical_posix_path(bd.dest if bd.dest is not None else bd.path)

        def _bind_sort_key(bd: Any) -> tuple[int, int]:
            return (len(_bind_dest_path(bd).parts), 1 if (bd.readonly or bd.empty_tmpfs) else 0)

        pre_binds = [bd for bd in self.config.bound_dirs if not bd.layer_after_overlays]
        post_binds = [bd for bd in self.config.bound_dirs if bd.layer_after_overlays]
        post_rw_dests = [
            _bind_dest_path(bd)
            for bd in post_binds
            if not bd.readonly and not bd.empty_tmpfs
        ]
        overlay_dests = [
            _canonical_posix_path(ov.dest)
            for ov in self.config.overlays
            if getattr(ov, "dest", None)
        ]
        shadowing_ancestors = [*post_rw_dests, *overlay_dests]
        if shadowing_ancestors:
            kept_pre: list[Any] = []
            for bd in pre_binds:
                if bd.readonly or bd.empty_tmpfs:
                    d = _bind_dest_path(bd)
                    if any(d == p or p in d.parents for p in shadowing_ancestors):
                        post_binds.append(bd)
                        continue
                kept_pre.append(bd)
            pre_binds = kept_pre

        for bound_dir in sorted(pre_binds, key=_bind_sort_key):
            args.extend(bound_dir.to_args())

        # Overlays (override bound directories for specific subdirectories)
        for overlay in self.config.overlays:
            args.extend(overlay.to_args())

        # Post-overlay protection binds (e.g. .git RO anchors, host $PATH, command executable)
        # MUST come after overlays so an ancestor overlay cannot shadow read-only protections,
        # also depth-sorted so nested guards always layer over shallower ancestors (#186, #188).
        for bound_dir in sorted(post_binds, key=_bind_sort_key):
            args.extend(bound_dir.to_args())

        # Mediated desktop proxy / security-context sockets (D-Bus, Wayland, PipeWire)
        # MUST layer after user binds and overlays so mounting /run or $XDG_RUNTIME_DIR
        # cannot shadow the proxy sockets and expose raw host sockets (#248).
        args.extend(
            self._get_desktop_mediated_socket_args(
                bindings,
                desktop_emitted=bool(desktop_args),
            )
        )

        # Virtual user setup (must come AFTER overlays so bindings layer on top)
        if file_map:
            args.extend(self._serialize_virtual_user_args(file_map))

        # Optional per-compartment secrets (mounted RO or via memfd sentinel;
        # sourced & unlinked before exec so values never appear in argv/cmdline)
        secrets_file = bindings.secrets_file if bindings else None
        secrets_payload = bindings.secrets_payload if bindings else None
        has_secrets = bool(secrets_file or secrets_payload)
        if has_secrets:
            from bui.core.compartments.secrets import (
                SANDBOX_SECRETS_MEMFD_SENTINEL,
                SANDBOX_SECRETS_PATH,
            )

            source_token = secrets_file if secrets_file else SANDBOX_SECRETS_MEMFD_SENTINEL
            args.extend(["--ro-bind", source_token, SANDBOX_SECRETS_PATH])

        # Always drop all capabilities by default so sandboxed processes never
        # retain user-namespace capabilities (including CAP_NET_ADMIN / CAP_SYS_ADMIN).
        args.extend(["--cap-drop", "ALL"])
        for cap in self.config.drop_caps:
            if cap != "ALL":
                args.extend(["--cap-drop", cap])

        # Command separator and command
        args.append("--")
        target_cmd = list(self.config.command)
        if has_secrets:
            from bui.core.compartments.secrets import SANDBOX_SECRETS_PATH

            target_cmd = [
                "/bin/sh",
                "-c",
                (
                    f'unset ENV BASH_ENV; set -a; . "{SANDBOX_SECRETS_PATH}"; set +a; '
                    f'command -p rm -f "{SANDBOX_SECRETS_PATH}" && [ ! -e "{SANDBOX_SECRETS_PATH}" ] '
                    f'|| {{ echo "bui: failed to remove secrets file" >&2; exit 1; }}; '
                    'exec "$@"'
                ),
                "bui-secrets",
                *target_cmd,
            ]
        args.extend(target_cmd)

        return args

    def _get_process_args(self) -> list[str]:
        """Get process args (needs isolation section for PID namespace check)."""
        from bui.core.model.serializers import process_to_args
        return process_to_args(self.config.process, self.config.namespace)

    def _get_network_args(self) -> list[str]:
        """Get network args (checks network filtering)."""
        from bui.core.model.serializers import network_to_args
        return network_to_args(self.config.network, self.config.network_filter)

    def _get_desktop_args(self, bindings: RuntimeBindings | None = None) -> list[str]:
        """Get desktop args (mediated proxy socket binds are emitted post-overlay, #248)."""
        from bui.core.model.serializers import desktop_to_args
        return desktop_to_args(
            self.config.desktop,
            dbus_proxy_socket=bindings.dbus_proxy_socket if bindings else None,
            dbus_sandbox_path=bindings.dbus_sandbox_path if bindings else None,
            wayland_security_socket=bindings.wayland_security_socket if bindings else None,
            wayland_sandbox_path=bindings.wayland_sandbox_path if bindings else None,
            wayland_display_name=bindings.wayland_display_name if bindings else None,
            pipewire_security_socket=bindings.pipewire_security_socket if bindings else None,
            pipewire_sandbox_path=bindings.pipewire_sandbox_path if bindings else None,
            emit_mediated_sockets=False,
        )

    def _get_desktop_mediated_socket_args(
        self,
        bindings: RuntimeBindings | None = None,
        *,
        desktop_emitted: bool = True,
    ) -> list[str]:
        """Emit post-overlay mediated desktop socket binds so user binds cannot shadow them (#248)."""
        from bui.core.detection import RuntimeDirError, detect_dbus_session

        if not desktop_emitted:
            return []

        section = self.config.desktop
        args: list[str] = []
        bound_dests: set[str] = set()

        if section.allow_dbus and not section.dbus_raw:
            dbus_proxy_socket = bindings.dbus_proxy_socket if bindings else None
            dbus_sandbox_path = bindings.dbus_sandbox_path if bindings else None
            if dbus_proxy_socket:
                sandbox_bus = dbus_sandbox_path
                if not sandbox_bus:
                    try:
                        dbus_paths = detect_dbus_session()
                    except RuntimeDirError:
                        dbus_paths = []
                    sandbox_bus = dbus_paths[0] if dbus_paths else "/run/user/1000/bus"
                args.extend(["--bind", dbus_proxy_socket, sandbox_bus])
                bound_dests.add(sandbox_bus)
            else:
                try:
                    dbus_paths = detect_dbus_session()
                except RuntimeDirError:
                    dbus_paths = []
                if dbus_paths:
                    sandbox_bus = dbus_paths[0]
                    args.extend(["--bind", "<xdg-dbus-proxy>", sandbox_bus])
                    bound_dests.add(sandbox_bus)

        if section.allow_display:
            wl_sock = bindings.wayland_security_socket if bindings else None
            wl_dest = bindings.wayland_sandbox_path if bindings else None
            if wl_sock and wl_dest and wl_dest not in bound_dests:
                args.extend(["--bind", wl_sock, wl_dest])
                bound_dests.add(wl_dest)

        pw_sock = bindings.pipewire_security_socket if bindings else None
        pw_dest = bindings.pipewire_sandbox_path if bindings else None
        if pw_sock and pw_dest and not section.allow_pipewire_raw and pw_dest not in bound_dests:
            args.extend(["--bind", pw_sock, pw_dest])
            bound_dests.add(pw_dest)

        return args

    def serialize_colored(self) -> str:
        """Build the command with Rich color markup, rotating colors by group."""
        parts = ["[bold]bwrap[/bold]"]
        color_idx = 0

        # Process groups in order
        for group in self.config.get_all_groups():
            # Special handling for process group
            if group.name == "process":
                args = self._get_process_args()
            # Special handling for network group
            elif group.name == "network":
                args = self._get_network_args()
            else:
                args = group.to_args()

            if not args:
                continue

            color = COLORS[color_idx % len(COLORS)]
            color_idx += 1

            for arg in args:
                parts.append(f"[{color}]{escape_markup(shlex.quote(arg))}[/]")

        # Partition and sort bound directories (matching serialize())
        def _fmt_dest(bd: Any) -> Path:
            return Path(os.path.normpath(str(bd.dest if bd.dest is not None else bd.path)))

        def _fmt_sort_key(bd: Any) -> tuple[int, int]:
            return (len(_fmt_dest(bd).parts), 1 if (bd.readonly or bd.empty_tmpfs) else 0)

        pre_binds = [bd for bd in self.config.bound_dirs if not bd.layer_after_overlays]
        post_binds = [bd for bd in self.config.bound_dirs if bd.layer_after_overlays]
        post_rw_dests = [
            _fmt_dest(bd)
            for bd in post_binds
            if not bd.readonly and not bd.empty_tmpfs
        ]
        if post_rw_dests:
            kept_pre: list[Any] = []
            for bd in pre_binds:
                if bd.readonly or bd.empty_tmpfs:
                    d = _fmt_dest(bd)
                    if any(d == p or p in d.parents for p in post_rw_dests):
                        post_binds.append(bd)
                        continue
                kept_pre.append(bd)
            pre_binds = kept_pre

        pre_dir_args = []
        for bound_dir in sorted(pre_binds, key=_fmt_sort_key):
            pre_dir_args.extend(bound_dir.to_args())
        if pre_dir_args:
            color = COLORS[color_idx % len(COLORS)]
            color_idx += 1
            for arg in pre_dir_args:
                parts.append(f"[{color}]{escape_markup(shlex.quote(arg))}[/]")

        # Overlays (get their own color)
        overlay_args = []
        for overlay in self.config.overlays:
            overlay_args.extend(overlay.to_args())
        if overlay_args:
            color = COLORS[color_idx % len(COLORS)]
            color_idx += 1
            for arg in overlay_args:
                parts.append(f"[{color}]{escape_markup(shlex.quote(arg))}[/]")

        # Post-overlay protection binds (e.g. .git RO anchors, host $PATH, command executable)
        post_dir_args = []
        for bound_dir in sorted(post_binds, key=_fmt_sort_key):
            post_dir_args.extend(bound_dir.to_args())
        if post_dir_args:
            color = COLORS[color_idx % len(COLORS)]
            color_idx += 1
            for arg in post_dir_args:
                parts.append(f"[{color}]{escape_markup(shlex.quote(arg))}[/]")

        # Capability drops (always drop ALL plus any explicit entries)
        cap_args = ["--cap-drop", "ALL"]
        for cap in self.config.drop_caps:
            if cap != "ALL":
                cap_args.extend(["--cap-drop", cap])
        if cap_args:
            color = COLORS[color_idx % len(COLORS)]
            color_idx += 1
            for arg in cap_args:
                parts.append(f"[{color}]{escape_markup(shlex.quote(arg))}[/]")

        # Separator and command (white, not colored - it's what the user asked to run)
        parts.append("[dim]--[/]")
        for arg in self.config.command:
            parts.append(escape_markup(shlex.quote(arg)))

        result = " ".join(parts)

        # Add pasta command if network filtering is active
        nf = self.config.network_filter
        if self.config.network.share_net and nf.requires_pasta():
            from bui.core.net.pasta_args import generate_pasta_args
            color = COLORS[color_idx % len(COLORS)]
            pasta_parts = [f"[bold {color}]pasta[/]"]
            pasta_args = generate_pasta_args(nf)
            # Skip first element (pasta itself) since we handle it specially
            for arg in pasta_args[1:]:
                pasta_parts.append(f"[{color}]{escape_markup(arg)}[/]")
            # Add placeholder for the bwrap command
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
            # Special handling for process group
            if group.name == "process":
                summary = self._get_process_summary()
            # Special handling for isolation group
            elif group.name == "isolation":
                summary = self._get_isolation_summary()
            # Special handling for network group (includes SSL/OpenSSL RO paths, #238)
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

        # Virtual files (synthetic passwd/group, etc.)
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
        """Get summary of virtual files that will be injected."""
        from bui.core.seccomp_filter import SeccompError
        from bui.core.virtual_files import create_virtual_files

        try:
            vfiles = create_virtual_files(self.config)
            summary = vfiles.get_summary()
            vfiles.cleanup()
            return summary
        except SeccompError as e:
            return [f"/seccomp.bpf: UNAVAILABLE — {e}"]

    def summarize_colored(self) -> str:
        """Generate a colored summary matching command group colors."""
        lines: list[str] = []
        color_idx = 0

        # Process groups in order (matching serializer)
        for group in self.config.get_all_groups():
            # Special handling for process group
            if group.name == "process":
                args = BubblewrapSerializer(self.config)._get_process_args()
                summary = self._get_process_summary()
            # Special handling for isolation group
            elif group.name == "isolation":
                args = group.to_args()
                summary = self._get_isolation_summary()
            # Special handling for network group (needs network_filter context)
            elif group.name == "network":
                args = group.to_args()
                summary = self._get_network_summary()
            else:
                args = group.to_args()
                summary = group.to_summary()

            if not summary:
                continue

            # Check if this group has args (for color selection)
            if args:
                color = COLORS[color_idx % len(COLORS)]
                color_idx += 1
            else:
                color = DEFAULT_COLOR

            # Handle multi-line summaries - add bullets to top-level lines only
            for line in summary.split("\n"):
                safe_line = escape_markup(line)
                # Add bullet to lines that don't start with whitespace (not nested items)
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
                src = escape_markup(str(ov.source))
                dst = escape_markup(str(ov.dest))
                if ov.mode == "tmpfs":
                    lines.append(f"[{color}]  - {src} → {dst}: Changes stored in RAM, discarded on exit[/]")
                else:
                    wdir = escape_markup(str(ov.write_dir))
                    lines.append(f"[{color}]  - {src} → {dst}: Changes saved to {wdir}, originals untouched[/]")

        # Capabilities
        if self.config.drop_caps:
            color = COLORS[color_idx % len(COLORS)]
            color_idx += 1
            lines.append(f"[{color}]• Sandbox CANNOT:[/]")
            for cap in sorted(self.config.drop_caps):
                desc = ALL_CAPS.get(cap, "unknown")
                lines.append(f"[{color}]  ✗ {escape_markup(desc.capitalize())}[/]")

        # Bound directories
        if self.config.bound_dirs:
            color = COLORS[color_idx % len(COLORS)]
            color_idx += 1
            ro_dirs = [escape_markup(str(d.path)) for d in self.config.bound_dirs if d.readonly]
            rw_dirs = [escape_markup(str(d.path)) for d in self.config.bound_dirs if not d.readonly]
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
                lines.append(f"[{color}]  - {escape_markup(summary_line)}[/]")

        # Command (white, not colored - it's what the user asked to run)
        lines.append(f"• Running: {escape_markup(' '.join(self.config.command))}")

        return "\n".join(lines)
