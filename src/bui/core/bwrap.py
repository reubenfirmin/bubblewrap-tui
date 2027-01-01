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
        overlay_dests = [
            _canonical_posix_path(ov.dest)
            for ov in self.config.overlays
            if getattr(ov, "dest", None)
        ]

        # Auto-mask bui config/state/runtime trees and ~/.local/bin (plus intermediate
        # ancestor mountpoint anchors on RW binds so `mv ~/.config` / `mv ~/.local`
        # cannot defeat leaf masks via Linux vfs_rename, #346). Computed BEFORE
        # pre-bind promotion so any explicit user RO bind beneath an RW anchor is
        # automatically promoted to layer after the anchor.
        auto_masks = self._compute_protected_tree_auto_masks(
            existing_post_binds=post_binds,
            overlay_dests=overlay_dests,
        )
        if auto_masks:
            pre_binds = [*pre_binds, *(m for m in auto_masks if not m.layer_after_overlays)]
            post_binds = [*post_binds, *(m for m in auto_masks if m.layer_after_overlays)]

        post_non_empty_dests = [
            _bind_dest_path(bd)
            for bd in post_binds
            if not bd.empty_tmpfs
        ]
        post_rw_dests = [
            _bind_dest_path(bd)
            for bd in post_binds
            if not bd.readonly and not bd.empty_tmpfs
        ]
        shadowing_ancestors = [*post_non_empty_dests, *overlay_dests]
        if shadowing_ancestors:
            kept_pre: list[Any] = []
            for bd in pre_binds:
                d = _bind_dest_path(bd)
                if bd.readonly or bd.empty_tmpfs:
                    if any(d == p or p in d.parents for p in shadowing_ancestors):
                        post_binds.append(bd)
                        continue
                elif not bd.internal_system and post_rw_dests:
                    # Promote user pre-overlay remapped RW binds strictly beneath a post-overlay
                    # RW anchor (unless intentionally covered by an overlay) so anchors never
                    # shadow them (#346).
                    if any(p in d.parents for p in post_rw_dests) and not any(
                        d == ov or ov in d.parents for ov in overlay_dests
                    ):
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

        # Post-overlay protection binds (e.g. .git RO anchors, host $PATH, command executable,
        # and #346 protected-tree auto-masks + ancestor anchors) MUST come after overlays,
        # depth-sorted so nested guards always layer over shallower ancestors (#186, #188).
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
        overlay_dests: list[Path] | None = None,
    ) -> list[Any]:
        """Emit post-overlay RO empty_tmpfs masks + RW ancestor anchors over bui trees & ~/.local/bin (#346).

        Whenever an explicit non-internal bind or CoW overlay source covers
        ``$XDG_CONFIG_HOME/bui``, ``$XDG_STATE_HOME/bui``, ``$XDG_RUNTIME_DIR/bui``,
        or ``~/.local/bin`` (for example via an explicit ``$HOME`` or ``~/.config``
        bind, with or without a remapped ``dest``), layers an empty read-only tmpfs
        at the corresponding sandbox destination path AND anchors intermediate
        ancestor directories on RW host binds so parent-directory ``rename()``
        fails with ``EBUSY`` instead of bypassing the leaf masks.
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
            except (OSError, RuntimeError):
                return canonical_posix_path(p, abspath=True)

        def _collect_symlink_chain_paths(raw_path: Path, *, max_hops: int = 40) -> list[Path]:
            """Walk POSIX symlink resolution step-by-step, returning lexical, visited symlink-hop,
            and (when acyclic/readable) final resolved paths so multi-hop symlink chains inside an
            RW bind cannot be hijacked without lexically collapsing ``symlink/..`` or wiping parent
            directories on symlink loops (#346)."""
            start = canonical_posix_path(raw_path, abspath=True)
            visited: list[Path] = [start]
            seen: set[Path] = {start}

            def _record(p: Path) -> None:
                cp = canonical_posix_path(p, abspath=True)
                if cp not in seen:
                    seen.add(cp)
                    visited.append(cp)

            remaining: list[str] = list(start.parts[1:])
            cur = Path("/")
            hops = 0
            aborted = False
            while remaining:
                part = remaining.pop(0)
                if part in ("", "."):
                    continue
                if part == "..":
                    cur = cur.parent
                    continue
                nxt = cur / part
                if os.path.islink(nxt):
                    _record(nxt)
                    hops += 1
                    if hops > max_hops:
                        aborted = True
                        break
                    try:
                        link_target = os.readlink(nxt)
                    except OSError:
                        aborted = True
                        break
                    target_path = Path(link_target)
                    if target_path.is_absolute():
                        cur = Path("/")
                        new_parts = list(target_path.parts[1:])
                    else:
                        new_parts = list(target_path.parts)
                    remaining = new_parts + remaining
                else:
                    cur = nxt
            if not aborted:
                _record(cur)
            return visited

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

        # Collect every lexical, intermediate-symlink-hop, and final resolved path for
        # each protected host tree (preserving resolution order so symlink hops are guarded
        # before their final target is anchored/masked, #346).
        protected_chains: list[list[Path]] = []
        seen_chains: set[tuple[Path, ...]] = set()
        for raw_tree in protected_raw:
            chain = _collect_symlink_chain_paths(raw_tree)
            key = tuple(chain)
            if key not in seen_chains:
                seen_chains.add(key)
                protected_chains.append(chain)

        already_masked: set[Path] = {
            canonical_posix_path(bd.dest if bd.dest is not None else bd.path, abspath=False)
            for bd in self.config.bound_dirs
            if bd.empty_tmpfs
        }
        existing_non_rw_dests: set[Path] = {
            canonical_posix_path(bd.dest if bd.dest is not None else bd.path, abspath=False)
            for bd in self.config.bound_dirs
            if bd.readonly or bd.empty_tmpfs
        }
        explicit_rw_dests: list[Path] = [
            canonical_posix_path(bd.dest if bd.dest is not None else bd.path, abspath=False)
            for bd in self.config.bound_dirs
            if not bd.readonly and not bd.empty_tmpfs and not bd.device
        ]
        anchored_dests: set[tuple[Path, bool]] = {
            (
                canonical_posix_path(bd.dest if bd.dest is not None else bd.path, abspath=False),
                bool(bd.layer_after_overlays),
            )
            for bd in self.config.bound_dirs
            if not bd.readonly and not bd.empty_tmpfs
        }
        ro_parent_guards: set[tuple[Path, bool]] = set()
        ov_dest_list: list[Path] = list(overlay_dests or ())
        # Track auto-generated empty_tmpfs masks for missing host paths AND auto-generated
        # RW anchors so a later RO parent guard on an enclosing ancestor cleanly drops both
        # (preventing EROFS on missing targets AND preventing RW anchors from punching a
        # writable hole inside an RO parent guard, #346).
        auto_missing_host_masks: dict[Path, tuple[Path, bool]] = {}
        auto_rw_anchor_roots: dict[tuple[Path, bool], Path] = {}

        masks: list[BoundDirectory] = []

        def _is_under_any(p: Path, roots: list[Path] | set[Path]) -> bool:
            return any(p == r or r in p.parents for r in roots)

        def _is_covered_within_root(p: Path, root: Path, guards: set[Path]) -> bool:
            return any(
                (g == root or root in g.parents) and (p == g or g in p.parents)
                for g in guards
            )

        def _is_effectively_readonly(
            dest: Path,
            root: Path,
            *,
            is_readonly_bind: bool,
            bind_after_overlays: bool,
        ) -> bool:
            """Return True if ``dest`` is mounted read-only (via enclosing RO bind, explicit
            user RO subdir, or RO parent guard) without a deeper RW bind or overlay re-opening
            writes (#346)."""
            if is_readonly_bind:
                return True
            deepest_ro_depth = -1
            for g in existing_non_rw_dests:
                if (g == root or root in g.parents) and (dest == g or g in dest.parents):
                    deepest_ro_depth = max(deepest_ro_depth, len(g.parts))
            if deepest_ro_depth < 0:
                return False
            for rw_d in explicit_rw_dests:
                if (dest == rw_d or rw_d in dest.parents) and len(rw_d.parts) > deepest_ro_depth:
                    return False
            if not bind_after_overlays:
                for ov in ov_dest_list:
                    if (dest == ov or ov in dest.parents) and len(ov.parts) > deepest_ro_depth:
                        return False
            return True

        def _is_shadowed_by_deeper_remapped_bind(
            dest: Path,
            root: Path,
            host_base: Path,
            *,
            is_readonly_bind: bool,
            is_overlay: bool,
            bind_after_overlays: bool,
        ) -> bool:
            """Return True if a more-specific or higher-precedence explicit bind remaps
            ``dest`` (or an ancestor at/beneath ``root``) to a different host source, so this
            mapping's ``host_target`` is shadowed inside the sandbox (#346)."""
            for obd in candidate_binds:
                obd_dest = canonical_posix_path(
                    obd.dest if obd.dest is not None else obd.path, abspath=False
                )
                if not (dest == obd_dest or obd_dest in dest.parents):
                    continue
                if obd_dest == root:
                    # Same dest: an explicit RO bind overrides an RW bind (rank 1 > 0) and
                    # overrides a CoW overlay (promoted to post_binds by serialize_groups()).
                    if not obd.readonly:
                        continue
                    if is_readonly_bind and not is_overlay:
                        continue
                elif root in obd_dest.parents:
                    # Strictly deeper dest under root: RO binds always win (serialize_groups()
                    # promotes pre-overlay RO binds beneath post-overlay non-empty binds and
                    # overlays into post_binds); RW binds win unless shadowed by an overlay.
                    if not obd.readonly:
                        if is_overlay and not obd.layer_after_overlays:
                            continue
                        if (
                            bind_after_overlays
                            and not obd.layer_after_overlays
                            and _is_under_any(obd_dest, ov_dest_list)
                        ):
                            continue
                else:
                    continue
                rel_obd = Path(".") if obd_dest == root else obd_dest.relative_to(root)
                outer_at_obd = host_base if rel_obd == Path(".") else (host_base / rel_obd)
                if _safe_resolve(obd.path) != _safe_resolve(outer_at_obd):
                    return True
            return False

        def _is_shadowed_by_different_cow_overlay(
            dest: Path,
            root: Path,
            host_base: Path,
            *,
            is_overlay: bool,
            bind_after_overlays: bool,
        ) -> bool:
            """Return True if a CoW overlay from a different host source shadows ``dest``
            (that CoW overlay's own ``candidate_overlays`` pass masks its actual tree, #346)."""
            if bind_after_overlays:
                return False
            for cov in candidate_overlays:
                cov_dest = canonical_posix_path(cov.dest, abspath=False)
                if not (dest == cov_dest or cov_dest in dest.parents):
                    continue
                if is_overlay and root not in cov_dest.parents:
                    continue
                if cov_dest == root:
                    outer_at_cov = host_base
                elif root in cov_dest.parents:
                    outer_at_cov = host_base / cov_dest.relative_to(root)
                else:
                    if _safe_resolve(Path(cov.source) / root.relative_to(cov_dest)) != _safe_resolve(
                        host_base
                    ):
                        return True
                    continue
                if _safe_resolve(Path(cov.source)) != _safe_resolve(outer_at_cov):
                    return True
            return False

        def _emit_ro_parent_guard(
            parent_h: Path,
            parent_s: Path,
            *,
            layer_after_overlays: bool,
        ) -> None:
            """RO-bind the real parent directory of a symlinked protected path in the same phase
            as its enclosing RW bind so it cannot be unlinked without shadowing overlays,
            pre-overlay empty_tmpfs masks, or deeper remapped RW binds (#346)."""
            guard_key = (parent_s, layer_after_overlays)
            if guard_key in ro_parent_guards or _is_under_any(parent_s, already_masked):
                return
            if not layer_after_overlays and _is_under_any(parent_s, ov_dest_list):
                return
            # Never emit a competing --ro-bind over an explicit user RO bind at parent_s
            # (which is already read-only and may map a different host source, #346).
            if any(
                obd.readonly
                and canonical_posix_path(obd.dest if obd.dest is not None else obd.path, abspath=False)
                == parent_s
                for obd in candidate_binds
            ):
                return
            ro_parent_guards.add(guard_key)
            existing_non_rw_dests.add(parent_s)
            resolved_parent_h = _safe_resolve(parent_h) if os.path.islink(parent_h) else parent_h
            masks.append(
                BoundDirectory(
                    path=resolved_parent_h,
                    dest=None if resolved_parent_h == parent_s else parent_s,
                    readonly=True,
                    layer_after_overlays=layer_after_overlays,
                    internal_system=True,
                )
            )

        def _collect_for_mapping(
            src_path: Path,
            dst_root: Path,
            *,
            is_readonly_bind: bool,
            allow_rw_anchors: bool = False,
            bind_after_overlays: bool = False,
            is_overlay: bool = False,
        ) -> None:
            src_lex = canonical_posix_path(src_path, abspath=True)
            src_res = _safe_resolve(src_path)
            src_exists = src_path.exists()
            for chain in protected_chains:
                # Evaluate lexical path, every intermediate symlink hop, and final resolved
                # target against both src_lex and src_res (#346).
                candidates: list[tuple[Path, Path, Path]] = []
                seen_cands: set[tuple[Path, Path]] = set()
                for t_cand in chain:
                    for base in (src_lex, src_res):
                        if is_within_path(t_cand, base):
                            rel_c = t_cand.relative_to(base)
                            ck = (rel_c, t_cand)
                            if ck not in seen_cands:
                                seen_cands.add(ck)
                                candidates.append((rel_c, base, t_cand))

                for rel, host_base, host_target in candidates:
                    mask_dest = canonical_posix_path(
                        dst_root if rel == Path(".") else dst_root / rel,
                        abspath=False,
                    )

                    # Inspect intermediate ancestors BEFORE checking already_masked so
                    # narrower-bind-before-$HOME ordering or pre-existing leaf masks never
                    # skip parent mountpoint anchors, AND never mount a mask through a
                    # symlinked or non-directory ancestor on RO, RW, or CoW mounts (#346).
                    blocked_at_ancestor = False
                    if rel != Path(".") and len(rel.parts) > 1:
                        cur_rel = Path()
                        for part in rel.parts[:-1]:
                            prev_rel = cur_rel
                            cur_rel = cur_rel / part
                            anc_s = canonical_posix_path(dst_root / cur_rel, abspath=False)
                            anc_h = host_base / cur_rel
                            if _is_under_any(anc_s, already_masked):
                                blocked_at_ancestor = True
                                break
                            anc_covered_by_overlay = (
                                not bind_after_overlays and _is_under_any(anc_s, ov_dest_list)
                            )
                            if src_exists and os.path.islink(anc_h):
                                # Linux mount(2) dereferences symlinks (mounting onto or through
                                # a symlink crashes bwrap with ENOENT/EROFS/ENOTDIR). On RW mounts
                                # (unless covered by an overlay), RO-bind the symlink's real parent
                                # in the same phase so it cannot be unlinked/replaced; intermediate
                                # hops & resolved targets are guarded by their own chain entries (#346).
                                if (
                                    allow_rw_anchors
                                    and not is_readonly_bind
                                    and not anc_covered_by_overlay
                                ):
                                    parent_h = host_base if prev_rel == Path() else (host_base / prev_rel)
                                    parent_s = (
                                        dst_root
                                        if prev_rel == Path()
                                        else canonical_posix_path(dst_root / prev_rel, abspath=False)
                                    )
                                    _emit_ro_parent_guard(
                                        parent_h,
                                        parent_s,
                                        layer_after_overlays=bind_after_overlays,
                                    )
                                blocked_at_ancestor = True
                                break
                            if _is_shadowed_by_deeper_remapped_bind(
                                anc_s,
                                dst_root,
                                host_base,
                                is_readonly_bind=is_readonly_bind,
                                is_overlay=is_overlay,
                                bind_after_overlays=bind_after_overlays,
                            ):
                                # Stop at a real-dir remapped mountpoint (e.g. other_local -> ~/.local)
                                # before descending into shadowed host children such as a symlinked
                                # ~/.local/state (which would otherwise overmount other_local, #346).
                                blocked_at_ancestor = True
                                break
                            if src_exists and os.path.lexists(anc_h) and not os.path.isdir(anc_h):
                                # Existing regular file/FIFO/socket blocks child --tmpfs mounts
                                # (bwrap ENOTDIR) on RW, RO, and CoW mounts alike; mask with /dev/null
                                # on writable host mounts so sandboxed code cannot unlink & replace it (#346).
                                if (
                                    allow_rw_anchors
                                    and not is_readonly_bind
                                    and not anc_covered_by_overlay
                                    and not _is_effectively_readonly(
                                        anc_s,
                                        dst_root,
                                        is_readonly_bind=False,
                                        bind_after_overlays=bind_after_overlays,
                                    )
                                ):
                                    already_masked.add(anc_s)
                                    masks.append(
                                        BoundDirectory(
                                            path=Path("/dev/null"),
                                            dest=anc_s,
                                            readonly=True,
                                            layer_after_overlays=True,
                                            internal_system=True,
                                        )
                                    )
                                blocked_at_ancestor = True
                                break
                            if not (allow_rw_anchors and not is_readonly_bind):
                                continue
                            if anc_covered_by_overlay or _is_covered_within_root(
                                anc_s, dst_root, existing_non_rw_dests
                            ):
                                continue
                            if src_exists and not os.path.lexists(anc_h):
                                already_masked.add(anc_s)
                                auto_missing_host_masks[anc_s] = (dst_root, bind_after_overlays)
                                masks.append(
                                    BoundDirectory(
                                        path=anc_s,
                                        dest=anc_s,
                                        readonly=True,
                                        empty_tmpfs=True,
                                        layer_after_overlays=True,
                                        internal_system=True,
                                    )
                                )
                                blocked_at_ancestor = True
                                break
                            # Keep RW anchors in the same phase as the enclosing RW bind so
                            # pre-overlay RW anchors never shadow user overlays or deeper
                            # pre-overlay remapped RW binds (#346).
                            anchor_key = (anc_s, bind_after_overlays)
                            if anchor_key not in anchored_dests:
                                anchored_dests.add(anchor_key)
                                auto_rw_anchor_roots[anchor_key] = dst_root
                                masks.append(
                                    BoundDirectory(
                                        path=anc_h,
                                        dest=None if anc_h == anc_s else anc_s,
                                        readonly=False,
                                        layer_after_overlays=bind_after_overlays,
                                        internal_system=True,
                                    )
                                )
                    if blocked_at_ancestor:
                        continue

                    if _is_under_any(mask_dest, already_masked):
                        continue

                    if _is_shadowed_by_different_cow_overlay(
                        mask_dest,
                        dst_root,
                        host_base,
                        is_overlay=is_overlay,
                        bind_after_overlays=bind_after_overlays,
                    ):
                        continue

                    if _is_shadowed_by_deeper_remapped_bind(
                        mask_dest,
                        dst_root,
                        host_base,
                        is_readonly_bind=is_readonly_bind,
                        is_overlay=is_overlay,
                        bind_after_overlays=bind_after_overlays,
                    ):
                        continue

                    if src_exists and os.path.islink(host_target):
                        # Symlinked leaf/hop (e.g. ~/.config/bui -> ../link1 -> ~/dotfiles/bui):
                        # subsequent chain entries mask the resolved target; RO-bind the symlink's
                        # parent dir on RW mounts in the same phase so it cannot be unlinked/replaced,
                        # without mounting onto a symlink (#346).
                        if allow_rw_anchors and not is_readonly_bind and rel != Path("."):
                            parent_rel = rel.parent
                            parent_h = host_base if parent_rel == Path(".") else (host_base / parent_rel)
                            parent_s = (
                                dst_root
                                if parent_rel == Path(".")
                                else canonical_posix_path(dst_root / parent_rel, abspath=False)
                            )
                            if os.path.isdir(parent_h):
                                _emit_ro_parent_guard(
                                    parent_h,
                                    parent_s,
                                    layer_after_overlays=bind_after_overlays,
                                )
                        continue

                    eff_ro = _is_effectively_readonly(
                        mask_dest,
                        dst_root,
                        is_readonly_bind=is_readonly_bind,
                        bind_after_overlays=bind_after_overlays,
                    )
                    if src_exists and eff_ro:
                        if not os.path.lexists(host_target):
                            # Target does not exist beneath an effectively read-only mount (RO bind,
                            # explicit RO subdir, or RO parent guard); skipping avoids bwrap EROFS (#346).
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

                    if src_exists and not os.path.lexists(host_target):
                        auto_missing_host_masks[mask_dest] = (dst_root, bind_after_overlays)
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
            _collect_for_mapping(
                bd.path,
                dst_root,
                is_readonly_bind=bd.readonly,
                allow_rw_anchors=not bd.readonly,
                bind_after_overlays=bool(bd.layer_after_overlays),
            )

        for ov in candidate_overlays:
            _collect_for_mapping(
                Path(ov.source),
                canonical_posix_path(ov.dest, abspath=False),
                is_readonly_bind=False,
                allow_rw_anchors=False,
                bind_after_overlays=False,
                is_overlay=True,
            )

        # Drop any auto-generated RW anchor superseded by an RO parent guard (at the same
        # dest or an enclosing ancestor), AND drop any auto-generated empty_tmpfs mask for a
        # missing host path that ended up under an effectively read-only mount (#346).
        if ro_parent_guards or auto_missing_host_masks:
            filtered_masks: list[BoundDirectory] = []
            for m in masks:
                m_dest = canonical_posix_path(m.dest if m.dest is not None else m.path, abspath=False)
                m_after = bool(m.layer_after_overlays)
                if not m.readonly and not m.empty_tmpfs:
                    if (m_dest, m_after) in ro_parent_guards:
                        continue
                    anchor_root = auto_rw_anchor_roots.get((m_dest, m_after))
                    if anchor_root is not None and _is_effectively_readonly(
                        m_dest,
                        anchor_root,
                        is_readonly_bind=False,
                        bind_after_overlays=m_after,
                    ):
                        continue
                if m.empty_tmpfs and m_dest in auto_missing_host_masks:
                    m_root, m_mask_after = auto_missing_host_masks[m_dest]
                    if _is_effectively_readonly(
                        m_dest,
                        m_root,
                        is_readonly_bind=False,
                        bind_after_overlays=m_mask_after,
                    ):
                        continue
                filtered_masks.append(m)
            masks = filtered_masks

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
