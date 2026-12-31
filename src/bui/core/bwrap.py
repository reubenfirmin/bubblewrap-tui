"""Bubblewrap command serialization.

Display/Rich formatting and summarization live in ``bui.core.bwrap_display``
so the hot-path launcher never imports ``rich`` (#265).
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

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
        """Check if ``home`` already has an overlay handling directory creation (#385)."""
        for ov in self.config.overlays:
            if ov.dest == home:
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

    def serialize_groups(
        self,
        file_map: dict[str, str] | None = None,
        runtime_bindings: RuntimeBindings | None = None,
    ) -> tuple[list[tuple[str, list[str]]], list[str]]:
        """Build the canonical grouped bwrap flag plan and target command (#265).

        Both ``serialize()`` and ``serialize_colored()`` consume this single plan
        so execution and TUI previews never drift in mount ordering or flags.
        """
        bindings = (
            runtime_bindings
            if runtime_bindings is not None
            else getattr(self.config, "runtime_bindings", None)
        )
        groups: list[tuple[str, list[str]]] = []
        desktop_args: list[str] = []

        # Get args from all groups
        for group in self.config.get_all_groups():
            if group.name == "process":
                group_args = self._get_process_args()
            elif group.name == "network":
                group_args = self._get_network_args()
            elif group.name == "desktop":
                # Mediated proxy sockets are layered after user binds & overlays below
                # so they cannot be shadowed (#248).
                desktop_args = self._get_desktop_args(bindings)
                group_args = desktop_args
            else:
                group_args = group.to_args()

            if group_args:
                groups.append((group.name, group_args))

        # Partition bound dirs into pre-overlay and post-overlay phases.
        # Promote any pre-overlay RO/empty_tmpfs bind that lies at or beneath a
        # post-overlay RW Git ancestor anchor OR any overlay destination into the
        # post-overlay phase so neither RW anchors nor overlays can silently shadow
        # explicit restrictions (#186, #188, #248).
        from bui.core.primitives.path_policy import canonical_posix_path as _canonical_posix_path

        def _bind_dest_path(bd: Any) -> Path:
            return _canonical_posix_path(bd.dest if bd.dest is not None else bd.path)

        def _bind_sort_key(bd: Any) -> tuple[int, int]:
            # Order same-depth mounts: RW (0) < readonly (1) < empty_tmpfs (2) (#315 / L-05).
            rank = 2 if bd.empty_tmpfs else (1 if bd.readonly else 0)
            return (len(_bind_dest_path(bd).parts), rank)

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

        pre_dir_args: list[str] = []
        for bound_dir in sorted(pre_binds, key=_bind_sort_key):
            pre_dir_args.extend(bound_dir.to_args())
        if pre_dir_args:
            groups.append(("pre_binds", pre_dir_args))

        # Overlays (depth-sorted so shallower overlays cannot shadow deeper overlays, #315 / L-05)
        tmpfs_size_arg: str | None = None
        if getattr(self.config.vfs, "tmpfs_size", ""):
            from bui.core.validators import parse_tmpfs_size_bytes

            parsed_size = parse_tmpfs_size_bytes(self.config.vfs.tmpfs_size)
            tmpfs_size_arg = (
                str(parsed_size) if parsed_size is not None else self.config.vfs.tmpfs_size
            )
        overlay_args: list[str] = []
        for overlay in sorted(
            self.config.overlays,
            key=lambda ov: len(_canonical_posix_path(ov.dest).parts) if getattr(ov, "dest", None) else 0,
        ):
            overlay_args.extend(overlay.to_args(tmpfs_size_bytes=tmpfs_size_arg))
        if overlay_args:
            groups.append(("overlays", overlay_args))

        # Post-overlay protection binds (e.g. .git RO anchors, host $PATH, command executable)
        # MUST come after overlays so an ancestor overlay cannot shadow read-only protections,
        # also depth-sorted so nested guards always layer over shallower ancestors (#186, #188).
        # Also auto-mask bui config/state/runtime trees and ~/.local/bin whenever any
        # explicit bind or overlay source covers them (accounting for remapped dest, #346).
        auto_masks = self._compute_protected_tree_auto_masks(existing_post_binds=post_binds)
        if auto_masks:
            post_binds = [*post_binds, *auto_masks]

        post_dir_args: list[str] = []
        for bound_dir in sorted(post_binds, key=_bind_sort_key):
            post_dir_args.extend(bound_dir.to_args())
        if post_dir_args:
            groups.append(("post_binds", post_dir_args))

        # Mediated desktop proxy / security-context sockets (D-Bus, Wayland, PipeWire)
        # MUST layer after user binds and overlays so mounting /run or $XDG_RUNTIME_DIR
        # cannot shadow the proxy sockets and expose raw host sockets (#248).
        mediated_args = self._get_desktop_mediated_socket_args(
            bindings,
            desktop_emitted=bool(desktop_args),
        )
        if mediated_args:
            groups.append(("desktop_mediated", mediated_args))

        # Virtual user setup (must come AFTER overlays so bindings layer on top)
        if file_map:
            vuser_args = self._serialize_virtual_user_args(file_map)
            if vuser_args:
                groups.append(("virtual_user", vuser_args))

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
            groups.append(("secrets", ["--ro-bind", source_token, SANDBOX_SECRETS_PATH]))

        # Always drop all capabilities by default so sandboxed processes never
        # retain user-namespace capabilities (including CAP_NET_ADMIN / CAP_SYS_ADMIN).
        cap_args = ["--cap-drop", "ALL"]
        for cap in self.config.drop_caps:
            if cap != "ALL":
                cap_args.extend(["--cap-drop", cap])
        groups.append(("capabilities", cap_args))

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
                    'case "$1" in ""|-*) echo "bui: invalid command name" >&2; exit 126 ;; esac; '
                    'exec "$@"'
                ),
                "bui-secrets",
                *target_cmd,
            ]

        return groups, target_cmd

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
        flag_groups, target_cmd = self.serialize_groups(
            file_map=file_map,
            runtime_bindings=runtime_bindings,
        )
        args = ["bwrap"]
        for _group_name, group_args in flag_groups:
            args.extend(group_args)
        args.append("--")
        args.extend(target_cmd)
        return args

    def _compute_protected_tree_auto_masks(
        self,
        *,
        existing_post_binds: list[Any],
    ) -> list[Any]:
        """Emit post-overlay RO empty_tmpfs masks over bui trees & ~/.local/bin when covered (#346).

        Whenever an explicit non-internal bind or CoW overlay source covers
        ``$XDG_CONFIG_HOME/bui``, ``$XDG_STATE_HOME/bui``, ``$XDG_RUNTIME_DIR/bui``,
        or ``~/.local/bin`` (for example via an explicit ``$HOME`` or ``~/.config``
        bind, with or without a remapped ``dest``), layers an empty read-only tmpfs
        at the corresponding sandbox destination path so sandboxed code cannot read
        other compartments' secrets/state or tamper with policies/CLI shims.
        """
        from bui.core.detection import RuntimeDirError, get_runtime_dir
        from bui.core.model.bound_directory import BoundDirectory
        from bui.core.paths import get_config_dir, get_state_dir
        from bui.core.primitives.path_policy import canonical_posix_path, is_within_path

        candidate_binds = [
            bd
            for bd in self.config.bound_dirs
            if not (bd.internal_system or bd.empty_tmpfs or bd.device)
        ]
        candidate_overlays = [
            ov
            for ov in self.config.overlays
            if ov.mode in ("overlay", "persistent") and ov.source and ov.dest
        ]
        if not candidate_binds and not candidate_overlays:
            return []

        def _safe_resolve(p: Path) -> Path:
            try:
                return p.resolve()
            except OSError:
                return canonical_posix_path(p, abspath=True)

        protected_raw: list[Path] = [
            get_config_dir(),
            get_state_dir(),
            Path(f"/run/user/{os.getuid()}/bui"),
        ]
        env_rt = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        if env_rt and Path(env_rt).is_absolute():
            protected_raw.append(Path(env_rt) / "bui")
        try:
            protected_raw.append(Path(get_runtime_dir()) / "bui")
        except RuntimeDirError:
            pass
        try:
            protected_raw.append(Path.home() / ".local" / "bin")
        except RuntimeError:
            pass

        # Deduplicate (lexical, resolved) pairs for each protected host tree.
        protected_trees: list[tuple[Path, Path]] = []
        seen_trees: set[tuple[Path, Path]] = set()
        for raw_tree in protected_raw:
            t_lex = canonical_posix_path(raw_tree, abspath=True)
            t_res = _safe_resolve(raw_tree)
            key = (t_lex, t_res)
            if key not in seen_trees:
                seen_trees.add(key)
                protected_trees.append(key)

        already_masked: set[Path] = {
            canonical_posix_path(bd.dest if bd.dest is not None else bd.path, abspath=False)
            for bd in existing_post_binds
            if bd.empty_tmpfs
        }

        masks: list[BoundDirectory] = []

        def _collect_for_mapping(
            src_path: Path,
            dst_root: Path,
            *,
            is_readonly_bind: bool,
        ) -> None:
            src_lex = canonical_posix_path(src_path, abspath=True)
            src_res = _safe_resolve(src_path)
            src_exists = src_path.exists()
            for t_lex, t_res in protected_trees:
                rel: Path | None = None
                host_target: Path | None = None
                if is_within_path(t_lex, src_lex):
                    rel = t_lex.relative_to(src_lex)
                    host_target = t_lex
                elif is_within_path(t_res, src_res):
                    rel = t_res.relative_to(src_res)
                    host_target = t_res
                if rel is None or host_target is None:
                    continue

                mask_dest = canonical_posix_path(
                    dst_root if rel == Path(".") else dst_root / rel,
                    abspath=False,
                )
                if mask_dest in already_masked:
                    continue

                if src_exists and is_readonly_bind:
                    if not os.path.lexists(host_target):
                        # Target does not exist on this real read-only host bind; skipping
                        # avoids bwrap EROFS when creating a tmpfs mountpoint on an RO mount.
                        continue
                    if not host_target.is_dir():
                        already_masked.add(mask_dest)
                        masks.append(
                            BoundDirectory(
                                path=Path("/dev/null"),
                                dest=mask_dest,
                                readonly=True,
                                layer_after_overlays=True,
                                internal_system=True,
                            )
                        )
                        continue
                elif src_exists and os.path.lexists(host_target) and not host_target.is_dir():
                    already_masked.add(mask_dest)
                    masks.append(
                        BoundDirectory(
                            path=Path("/dev/null"),
                            dest=mask_dest,
                            readonly=True,
                            layer_after_overlays=True,
                            internal_system=True,
                        )
                    )
                    continue

                already_masked.add(mask_dest)
                masks.append(
                    BoundDirectory(
                        path=mask_dest,
                        dest=mask_dest,
                        readonly=True,
                        empty_tmpfs=True,
                        layer_after_overlays=True,
                        internal_system=True,
                    )
                )

        for bd in candidate_binds:
            dst_root = canonical_posix_path(bd.dest if bd.dest is not None else bd.path, abspath=False)
            _collect_for_mapping(bd.path, dst_root, is_readonly_bind=bd.readonly)

        for ov in candidate_overlays:
            _collect_for_mapping(
                Path(ov.source),
                canonical_posix_path(ov.dest, abspath=False),
                is_readonly_bind=False,
            )

        return masks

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

    def serialize_colored(
        self,
        file_map: dict[str, str] | None = None,
        runtime_bindings: RuntimeBindings | None = None,
    ) -> str:
        """Build the command with Rich color markup, rotating colors by group."""
        from bui.core.bwrap_display import format_colored_command

        return format_colored_command(
            self,
            file_map=file_map,
            runtime_bindings=runtime_bindings,
        )


def __getattr__(name: str) -> Any:
    """Lazily re-export display/summary symbols without importing ``rich`` at module load (#265)."""
    if name in {"BubblewrapSummarizer", "COLORS", "DEFAULT_COLOR", "format_colored_command"}:
        from bui.core import bwrap_display

        return getattr(bwrap_display, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
