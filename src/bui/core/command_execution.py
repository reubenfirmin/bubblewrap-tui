"""Sandbox session orchestration, runtime lifecycle, and cleanup."""

from __future__ import annotations

import contextlib
import copy
import os
import shlex
import shutil
import signal
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Sequence

from bui.core.fileutils import utc_now_iso
from bui.core.process_runner import (
    _run_detached,
    _run_with_pty,
    _run_without_pty,
    prepare_seccomp_fd,
    prepare_secrets_fd,
)
from bui.core.runtime_bindings import RuntimeBindings

if TYPE_CHECKING:
    from bui.core.model.sandbox_config import SandboxConfig
    from bui.core.runtime.registry import RunningInstance

__all__ = [
    "DetachSpec",
    "ExecutionOptions",
    "RuntimeBindings",
    "SandboxExecutionError",
    "_execute_direct",
    "execute_sandbox",
    "run_sandbox",
]


from bui.core.model.errors import BuiError


class SandboxExecutionError(BuiError):
    """Raised when sandbox execution fails before or during launch (#273)."""


@dataclass(frozen=True)
class DetachSpec:
    """Typed detached lifecycle, logging, and handoff metadata (#273)."""

    log_path: Path | None = None
    log_header: str | None = None
    log_details: tuple[str, ...] = ()
    crash_check_seconds: float = 0.0
    cleanup_paths: tuple[str, ...] = ()
    terminate_pids: tuple[int | str, ...] = ()
    git_snapshot_path: str | None = None
    git_snapshot_error: str | None = None
    on_cleanup_handoff: Callable[[], None] | None = None
    on_hold_fds_closed: Callable[[], None] | None = None
    require_detach_holder: bool = False

    def to_runner_kwargs(self) -> dict[str, Any]:
        """Serialize into ``_run_detached`` keyword arguments."""
        kw: dict[str, Any] = {}
        if self.log_path is not None:
            kw["log_path"] = self.log_path
        if self.log_header is not None:
            kw["log_header"] = self.log_header
        if self.log_details:
            kw["log_details"] = list(self.log_details)
        if self.crash_check_seconds > 0:
            kw["crash_check_seconds"] = self.crash_check_seconds
        if self.cleanup_paths:
            kw["cleanup_paths"] = self.cleanup_paths
        if self.terminate_pids:
            kw["terminate_pids"] = self.terminate_pids
        if self.git_snapshot_path is not None:
            kw["git_snapshot_path"] = self.git_snapshot_path
        if self.on_cleanup_handoff is not None:
            kw["on_cleanup_handoff"] = self.on_cleanup_handoff
        if self.on_hold_fds_closed is not None:
            kw["on_hold_fds_closed"] = self.on_hold_fds_closed
        if self.require_detach_holder:
            kw["require_detach_holder"] = True
        return kw

    @classmethod
    def coerce(
        cls,
        *,
        detach: bool = False,
        detach_spec: "DetachSpec | None" = None,
        legacy_kwargs: dict[str, Any] | None = None,
    ) -> "DetachSpec | None":
        """Normalize an optional ``DetachSpec`` (or legacy detach kwargs) into ``DetachSpec | None``."""
        if detach_spec is not None:
            if legacy_kwargs:
                unknown = ", ".join(sorted(legacy_kwargs))
                raise TypeError(f"Unexpected keyword argument(s): {unknown}")
            return detach_spec
        kw = dict(legacy_kwargs or {})
        allowed = {
            "log_path",
            "log_header",
            "log_details",
            "crash_check_seconds",
            "cleanup_paths",
            "terminate_pids",
            "git_snapshot_path",
            "on_cleanup_handoff",
            "on_hold_fds_closed",
            "require_detach_holder",
        }
        unknown = set(kw) - allowed
        if unknown:
            raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(unknown))}")
        if not detach and not kw:
            return None
        return cls(
            log_path=kw.get("log_path"),
            log_header=kw.get("log_header"),
            log_details=tuple(kw.get("log_details") or ()),
            crash_check_seconds=float(kw.get("crash_check_seconds", 0.0)),
            cleanup_paths=tuple(kw.get("cleanup_paths") or ()),
            terminate_pids=tuple(kw.get("terminate_pids") or ()),
            git_snapshot_path=kw.get("git_snapshot_path"),
            on_cleanup_handoff=kw.get("on_cleanup_handoff"),
            on_hold_fds_closed=kw.get("on_hold_fds_closed"),
            require_detach_holder=bool(kw.get("require_detach_holder", False)),
        )


@dataclass(frozen=True)
class ExecutionOptions:
    """Typed options for sandbox execution, decoupling CLI flags from core runners (#273)."""

    detach: bool = False
    use_pty: bool = True
    quiet: bool = False
    secrets_file: str | None = None
    secrets_payload: str | None = None
    secret_keys: tuple[str, ...] = ()
    log_path: Path | None = None
    compartment_base_dir: Path | None = None
    media_app_id: str | None = None
    on_registered: Callable[[], None] | None = None
    acquire_registration_lock: bool = True
    compact_header: bool = False
    no_secrets: bool = False
    requested_secret_names: tuple[str, ...] = ()
    has_custom_overrides: bool = False
    custom_override_reasons: tuple[str, ...] = ()
    policy_name: str = ""
    sanitize_output: bool = False


@dataclass
class _DesktopSessions:
    """Helper desktop sessions started alongside a sandbox instance."""

    dbus_session: Any = None
    wayland_sec_session: Any = None
    wayland_raw_fallback: bool = False
    display_mode: str = "none"
    media_mode: str = "none"
    pipewire_session: Any = None
    media_unavailable_reason: str = ""

    def handover_fds(self) -> tuple[int, ...]:
        """Transfer ownership of helper hold FDs to a detached child."""
        fds: list[int] = []
        if self.dbus_session is not None:
            hold_fd = self.dbus_session.detach_handover()
            if hold_fd is not None:
                fds.append(hold_fd)
        if self.wayland_sec_session is not None:
            wl_hold_fd = self.wayland_sec_session.detach_handover()
            if wl_hold_fd is not None:
                fds.append(wl_hold_fd)
        return tuple(fds)

    def handover_terminate_pids(self) -> tuple[int | str, ...]:
        """Transfer ownership of helper daemon PIDs (e.g. pw-container) to detach_holder."""
        from bui.core.runtime.detach_launcher import format_terminate_target

        pids: list[int | str] = []
        if self.pipewire_session is not None:
            pw_pid = self.pipewire_session.detach_handover()
            if pw_pid is not None:
                start = getattr(self.pipewire_session, "pid_starttime", None)
                if isinstance(start, int):
                    pids.append(format_terminate_target(int(pw_pid), start))
        return tuple(pids)

    def abort_handover(self, *, fds_closed_by_runner: bool = False) -> None:
        """Reclaim desktop helper ownership if detached launch failed before handoff (#262)."""
        for sess in (self.dbus_session, self.wayland_sec_session):
            if sess is not None:
                abort_fn = getattr(sess, "abort_detach_handover", None)
                if callable(abort_fn):
                    abort_fn(fd_closed=fds_closed_by_runner)
        if self.pipewire_session is not None:
            abort_fn = getattr(self.pipewire_session, "abort_detach_handover", None)
            if callable(abort_fn):
                abort_fn()

    def stop_all(self) -> None:
        """Stop every acquired desktop helper session exactly once (#262)."""
        dbus = self.dbus_session
        wayland = self.wayland_sec_session
        pipewire = self.pipewire_session
        self.dbus_session = None
        self.wayland_sec_session = None
        self.pipewire_session = None
        try:
            if dbus is not None:
                dbus.stop()
        finally:
            try:
                if wayland is not None:
                    wayland.stop()
            finally:
                if pipewire is not None:
                    pipewire.stop()


@dataclass
class _InstanceHandle:
    """Mutable container sharing the registered ``RunningInstance`` across callbacks."""

    instance: RunningInstance | None = None


def _extract_resource_limits(config: "SandboxConfig") -> dict[str, str]:
    """Extract configured systemd cgroup v2 resource limits from ``config``."""
    limits: dict[str, str] = {}
    proc = getattr(config, "process", None)
    if proc is None:
        return limits
    for field_name, prop_name in (
        ("tasks_max", "TasksMax"),
        ("memory_max", "MemoryMax"),
        ("cpu_quota", "CPUQuota"),
    ):
        val = (getattr(proc, field_name, "") or "").strip()
        if val:
            limits[prop_name] = val
    return limits


def _start_desktop_sessions(
    config: "SandboxConfig",
    sandbox_name: str | None,
    instance_id: str,
    bindings: RuntimeBindings,
    *,
    quiet: bool,
    media_app_id: str | None = None,
    sessions: _DesktopSessions | None = None,
) -> _DesktopSessions:
    """Start optional filtered D-Bus proxy and Wayland security-context sessions.

    Registers each acquired session on ``sessions`` immediately so any failure in
    a later setup step still tears down earlier sessions cleanly (#262).
    """
    if sessions is None:
        sessions = _DesktopSessions()

    # 1. Start filtered xdg-dbus-proxy when D-Bus is enabled (unless raw opt-in)
    if config.desktop.allow_dbus and not config.desktop.dbus_raw:
        from bui.core.desktop.dbus_proxy import DBusProxyError, DBusProxySession

        try:
            sessions.dbus_session = DBusProxySession.start(
                talk=config.desktop.dbus_talk,
                call=config.desktop.dbus_call,
                own=config.desktop.dbus_own,
                see=config.desktop.dbus_see,
                allow_file_chooser=config.desktop.allow_file_chooser,
            )
        except DBusProxyError as e:
            raise SandboxExecutionError(str(e)) from e

        bindings.dbus_proxy_socket = str(sessions.dbus_session.socket_path)
        bindings.dbus_sandbox_path = sessions.dbus_session.sandbox_socket_path

    # 2. Upgrade Wayland display access to wp_security_context_v1 when available;
    # enforce allow_x11=False unconditionally (#358), refuse Direct --share-net
    # under display isolation, and warn or fail closed on raw fallback.
    if config.desktop.allow_display:
        if (
            (config.desktop.require_wayland_security_context or not config.desktop.allow_x11)
            and config.network.share_net
            and not config.network_filter.requires_pasta()
        ):
            sessions.stop_all()
            raise SandboxExecutionError(
                "Direct host networking (--share-net) cannot be combined with isolated "
                "display access (require_wayland_security_context=true or allow_x11=false) "
                "because sharing the host network namespace exposes XWayland's abstract Unix "
                "socket (@/tmp/.X11-unix/X*). Use Filter/Audit networking (pasta) or Offline "
                "mode, or explicitly enable allow_x11=true with require_wayland_security_context=false."
            )

        from bui.core.desktop.wayland_security import WaylandSecurityContextSession
        from bui.core.detection import detect_display_server

        if media_app_id:
            app_id = f"bui.{media_app_id}"
        elif sandbox_name:
            app_id = f"bui.{sandbox_name}"
        else:
            app_id = f"bui.ephemeral.{instance_id}"
        disp_info = detect_display_server()

        if disp_info.type == "x11":
            if config.desktop.require_wayland_security_context:
                sessions.stop_all()
                raise SandboxExecutionError(
                    "Profile requires Wayland wp_security_context_v1, but only X11 was "
                    "detected. X11 provides no display isolation (sandboxed apps can keylog and "
                    "inject input across host windows). Set require_wayland_security_context=false "
                    "and allow_x11=true only if you explicitly accept raw X11 access."
                )
            if not config.desktop.allow_x11:
                sessions.stop_all()
                raise SandboxExecutionError(
                    "Display access is enabled with allow_x11=false, but only X11 was "
                    "detected. X11 provides no display isolation (sandboxed apps can keylog and "
                    "inject input across host windows). Set allow_x11=true only if you "
                    "explicitly accept raw X11 access."
                )

        x11_exposed = bool(config.desktop.allow_x11) and (
            disp_info.type == "x11"
            or (disp_info.type == "both" and config.desktop.prefer_wayland is False)
        )
        sessions.wayland_sec_session = WaylandSecurityContextSession.start(
            app_id=app_id,
            instance_id=instance_id,
        )
        if sessions.wayland_sec_session is not None:
            bindings.wayland_security_socket = str(sessions.wayland_sec_session.socket_path)
            bindings.wayland_sandbox_path = sessions.wayland_sec_session.sandbox_socket_path
            bindings.wayland_display_name = sessions.wayland_sec_session.sandbox_display_name
            sessions.display_mode = "wayland-sec+x11" if x11_exposed else "wayland-sec"
            if x11_exposed and not quiet:
                print(
                    "Warning: X11/XWayland is also exposed alongside Wayland wp_security_context_v1 "
                    "(no keylogging or input isolation against X11 apps).",
                    file=sys.stderr,
                )
        else:
            if disp_info.type in ("wayland", "both"):
                if config.desktop.require_wayland_security_context:
                    sessions.stop_all()
                    raise SandboxExecutionError(
                        "Profile requires Wayland wp_security_context_v1, but the compositor "
                        "does not support it (or setup failed). Refusing to fall back to the raw "
                        "host Wayland socket (set require_wayland_security_context=false only if "
                        "you explicitly accept raw display access)."
                    )
                sessions.wayland_raw_fallback = True
                sessions.display_mode = "wayland-raw+x11" if x11_exposed else "wayland-raw"
                if not quiet:
                    print(
                        "Warning: Wayland compositor lacks wp_security_context_v1; falling back to "
                        "raw host Wayland socket (set require_wayland_security_context=true to fail closed).",
                        file=sys.stderr,
                    )
            elif disp_info.type == "x11":
                sessions.display_mode = "x11"
                if not quiet:
                    print(
                        "Warning: Running GUI app on raw X11 — X11 provides NO display isolation "
                        "(sandboxed apps can keylog and inject input into host windows).",
                        file=sys.stderr,
                    )

    # 3. Mediated PipeWire SecurityContext media (#209, fail closed) or explicit raw PipeWire opt-in
    if config.desktop.allow_pipewire_raw and (
        config.desktop.allow_audio
        or config.desktop.allow_speaker
        or config.desktop.allow_camera
        or config.desktop.allow_mic
    ):
        sessions.media_mode = "raw"
        if not quiet:
            print(
                "Warning: Raw PipeWire (pipewire-0) socket access is enabled; sandboxed code has "
                "unrestricted host PipeWire graph, microphone, and webcam control.",
                file=sys.stderr,
            )
    elif config.desktop.wants_mediated_media or (
        config.desktop.allow_display and not config.desktop.allow_pipewire_raw
    ):
        from bui.core.desktop.pipewire_media import (
            MediaPermissions,
            PipeWireMediaError,
            PipeWireMediaSession,
            check_media_policy_status,
            seed_compartment_media_defaults,
        )

        media_status = check_media_policy_status()
        if media_status.ready:
            # Compartments use their unique stable media_id (#209); ephemeral launches use
            # 'ephemeral:<id>' (cannot collide with any compartment name/id because ':' is forbidden).
            app_id = media_app_id if media_app_id else (sandbox_name if sandbox_name else f"ephemeral:{instance_id}")
            try:
                sessions.pipewire_session = PipeWireMediaSession.start(
                    app_id=app_id,
                    instance_id=instance_id,
                )
            except PipeWireMediaError as e:
                sessions.media_mode = "muted"
                sessions.media_unavailable_reason = str(e)
                if not quiet and config.desktop.wants_mediated_media:
                    print(
                        f"Warning: Mediated PipeWire media unavailable (failing closed, muted): {e}",
                        file=sys.stderr,
                    )
            else:
                sessions.media_mode = "mediated"
                bindings.pipewire_security_socket = str(sessions.pipewire_session.socket_path)
                bindings.pipewire_sandbox_path = sessions.pipewire_session.sandbox_socket_path
                if sandbox_name:
                    seed_compartment_media_defaults(
                        app_id,
                        MediaPermissions(
                            speaker=config.desktop.allow_speaker,
                            camera=config.desktop.allow_camera,
                            mic=config.desktop.allow_mic,
                        ),
                    )
        else:
            sessions.media_mode = "muted"
            sessions.media_unavailable_reason = media_status.reason
            if not quiet and (
                config.desktop.allow_speaker
                or config.desktop.allow_camera
                or config.desktop.allow_mic
            ):
                print(
                    f"Warning: PipeWire media muted (failing closed): {media_status.reason}",
                    file=sys.stderr,
                )

    return sessions


def _resolve_effective_net_mode(config: "SandboxConfig") -> str:
    """Classify the effective runtime network mode for tracking and diagnostics.

    ``share_net=False`` strictly enforces offline (``--unshare-net``, no pasta)
    regardless of base profile ``network_mode`` (#196).
    """
    if not config.network.share_net:
        return "offline"
    nf = config.network_filter
    if nf.is_audit_mode():
        return "audit"
    if nf.is_filter_mode() and nf.requires_pasta():
        return "filter"
    return "full"


def _make_runtime_callbacks(
    config: "SandboxConfig",
    *,
    instance_id: str,
    sandbox_name: str | None,
    scope_unit: str | None,
    detach: bool,
    effective_net_mode: str,
    sessions: _DesktopSessions,
    net_control_socket_path: Path | None,
    vfiles_dir: str | None = None,
    on_registered: Callable[[], None] | None = None,
    no_secrets: bool = False,
    requested_secret_names: Sequence[str] = (),
    has_custom_overrides: bool = False,
    custom_override_reasons: Sequence[str] = (),
    policy_name: str = "",
    resource_limits: dict[str, str] | None = None,
) -> tuple[_InstanceHandle, Callable[[int], None], Callable[[dict[str, Any]], None]]:
    """Build ``on_spawn`` and ``on_bwrap_info`` callbacks for runtime registration."""
    from bui.core.runtime import (
        RunningInstance,
        RuntimeRegistrationError,
        find_scope_cgroup_path,
        register_running_instance,
        update_running_instance,
    )
    from bui.core.runtime.registry import read_pid_starttime

    handle = _InstanceHandle()

    def _on_spawn(pid: int) -> None:
        cgroup_path = find_scope_cgroup_path(scope_unit, pid=pid) if scope_unit else None
        inst = RunningInstance(
            instance_id=instance_id,
            compartment=sandbox_name,
            command=list(config.command),
            root_pid=pid,
            root_pid_starttime=read_pid_starttime(pid),
            systemd_unit=scope_unit,
            cgroup_path=str(cgroup_path) if cgroup_path else None,
            detached=detach,
            bound_dirs=[
                {"path": str(bd.path), "readonly": bd.readonly}
                for bd in config.bound_dirs
            ],
            network_mode=effective_net_mode,
            display_mode=sessions.display_mode,
            media_mode=sessions.media_mode,
            dbus_proxy_socket=(
                str(sessions.dbus_session.socket_path) if sessions.dbus_session else None
            ),
            net_control_socket=str(net_control_socket_path) if net_control_socket_path else None,
            vfiles_dir=vfiles_dir,
            no_secrets=bool(no_secrets),
            secret_names=list(requested_secret_names),
            has_custom_overrides=bool(has_custom_overrides),
            custom_override_reasons=list(custom_override_reasons),
            policy=policy_name,
            resource_limits=dict(resource_limits or {}),
            limits_enforced=(bool(scope_unit) or not bool(resource_limits)),
        )
        try:
            register_running_instance(inst)
        except OSError as e:
            raise RuntimeRegistrationError(
                f"Failed to register running instance {instance_id}: {e}"
            ) from e
        handle.instance = inst
        if on_registered is not None:
            on_registered()

    def _on_bwrap_info(info: dict[str, Any]) -> None:
        inst = handle.instance
        if inst is None or not info:
            return
        child_pid = info.get("child-pid")
        if isinstance(child_pid, int):
            inst.child_pid = child_pid
            inst.child_pid_starttime = read_pid_starttime(child_pid)
        ns: dict[str, int] = {}
        for key, short in (
            ("mnt-namespace", "mnt"),
            ("pid-namespace", "pid"),
            ("net-namespace", "net"),
            ("user-namespace", "user"),
        ):
            val = info.get(key)
            if isinstance(val, int):
                ns[short] = val
        if ns:
            inst.namespaces = ns
        try:
            update_running_instance(inst)
        except OSError:
            pass

    return handle, _on_spawn, _on_bwrap_info


def _build_detach_metadata(
    config: "SandboxConfig",
    sessions: _DesktopSessions,
    file_map: dict[str, str] | None,
    *,
    instance_id: str,
    sandbox_name: str | None,
    effective_net_mode: str,
    scope_unit: str | None,
    log_path: Path | None,
    resource_limits: dict[str, str] | None = None,
    extra_cleanup_paths: Sequence[str] = (),
    on_cleanup_handoff: Callable[[], None] | None = None,
    on_hold_fds_closed: Callable[[], None] | None = None,
    require_detach_holder: bool = False,
) -> DetachSpec:
    """Build typed :class:`DetachSpec` cleanup paths and launch-log metadata (#273)."""
    detach_cleanup: list[str] = list(extra_cleanup_paths)
    if sessions.dbus_session is not None:
        detach_cleanup.append(str(sessions.dbus_session.proxy_dir))
    if sessions.wayland_sec_session is not None:
        detach_cleanup.append(str(sessions.wayland_sec_session.socket_path))
    if sessions.pipewire_session is not None:
        detach_cleanup.append(str(sessions.pipewire_session.socket_path))
    terminate_pids = sessions.handover_terminate_pids()
    if file_map:
        for src in file_map.values():
            parent = Path(src).parent
            if parent.name.startswith("bui-vfiles-"):
                detach_cleanup.append(str(parent))

    snapshot = getattr(config, "git_protection_snapshot", None)
    git_snapshot_path: str | None = None
    git_snapshot_error: str | None = None
    git_snapshot_warning: str | None = None
    if snapshot is not None:
        from bui.core.git_protect import GitProtectionSnapshot, write_git_snapshot_file

        if isinstance(snapshot, GitProtectionSnapshot) and snapshot.rw_roots:
            try:
                snap_path = write_git_snapshot_file(snapshot)
                git_snapshot_path = str(snap_path)
                detach_cleanup.append(git_snapshot_path)
            except OSError as e:
                raise SandboxExecutionError(
                    f"Failed to write detached .git quarantine snapshot (refusing to launch unprotected): {e}"
                ) from e

    cleanup_paths = tuple(dict.fromkeys(detach_cleanup))

    log_header: str | None = None
    log_details: tuple[str, ...] = ()
    crash_check_seconds = 0.0
    if log_path is not None:
        display_state = (
            "wayland-sec"
            if sessions.wayland_sec_session is not None
            else (
                "wayland-raw-fallback"
                if sessions.wayland_raw_fallback
                else ("enabled" if config.desktop.allow_display else "off")
            )
        )
        dbus_state = (
            "raw"
            if (config.desktop.allow_dbus and config.desktop.dbus_raw)
            else ("proxy" if sessions.dbus_session is not None else "off")
        )
        media_state = (
            "pipewire-raw"
            if config.desktop.allow_pipewire_raw
            else (
                "pipewire-sec"
                if sessions.pipewire_session is not None
                else (
                    "muted-no-policy"
                    if config.desktop.wants_mediated_media
                    else "off"
                )
            )
        )
        log_header = (
            f"[{utc_now_iso()}] launch (id={instance_id}): {shlex.join(config.command)}"
        )
        details_list = [
            f"[bui] compartment={sandbox_name or '-'} net={effective_net_mode} "
            f"display={display_state} dbus={dbus_state} media={media_state} "
            f"opt_apps={'on' if config.process.bind_opt_apps else 'off'} "
            f"disable_userns={'on' if config.namespace.disable_userns else 'off'} "
            f"scope={scope_unit or 'none'}"
        ]
        if resource_limits and not scope_unit:
            limits_str = ", ".join(f"{k}={v}" for k, v in resource_limits.items())
            details_list.append(
                f"[bui] Warning: Resource limits ({limits_str}) are NOT enforced "
                "(no systemd --user session)"
            )
        if git_snapshot_warning:
            details_list.append(f"[bui] {git_snapshot_warning}")
        log_details = tuple(details_list)
        crash_check_seconds = 0.5

    return DetachSpec(
        log_path=log_path,
        log_header=log_header,
        log_details=log_details,
        crash_check_seconds=crash_check_seconds,
        cleanup_paths=cleanup_paths,
        terminate_pids=terminate_pids,
        git_snapshot_path=git_snapshot_path,
        git_snapshot_error=git_snapshot_error,
        on_cleanup_handoff=on_cleanup_handoff,
        on_hold_fds_closed=on_hold_fds_closed,
        require_detach_holder=require_detach_holder,
    )


def _cleanup_after_execution(
    *,
    instance_id: str,
    handle: _InstanceHandle | None,
    sessions: _DesktopSessions | None,
    file_map: dict[str, str] | None,
    detach: bool,
    exit_code: int,
    cleanup_handed_off: bool = False,
) -> None:
    """Tear down registry entries, desktop helper daemons, and temp virtual-file dirs."""
    from bui.core.runtime import unregister_running_instance

    if (not detach or exit_code != 0) and handle is not None and handle.instance is not None:
        try:
            unregister_running_instance(instance_id)
        except OSError:
            pass
    if sessions is not None:
        sessions.stop_all()
    if (not detach or not cleanup_handed_off) and file_map:
        from bui.core.primitives.fs_tree import safe_rmtree

        vfile_dirs = {
            Path(src).parent
            for src in file_map.values()
            if Path(src).parent.name.startswith("bui-vfiles-")
        }
        my_uid = os.getuid()
        for vdir in vfile_dirs:
            try:
                safe_rmtree(vdir, expected_uid=my_uid)
            except OSError:
                pass


def run_sandbox(
    config: "SandboxConfig",
    file_map: dict[str, str] | None,
    build_command_fn: Callable[["SandboxConfig", dict[str, str] | None], list[str]],
    sandbox_name: str | None,
    overlay_dirs: list[Path],
    *,
    options: ExecutionOptions | None = None,
) -> int:
    """Execute a sandboxed command, manage helper daemons/cleanup, and return exit code (#273)."""
    from bui.core.compartments.secrets import cleanup_scoped_secrets_file, is_scoped_secrets_path
    from bui.core.compartments.storage import compartment_lock, compartments_inventory_lock
    from bui.core.net import execute_with_audit, execute_with_pasta
    from bui.core.runtime import (
        RuntimeRegistrationError,
        has_systemd_user_session,
        make_scope_unit_name,
    )

    opts = options if options is not None else ExecutionOptions()
    detach = opts.detach
    use_pty = opts.use_pty
    quiet = opts.quiet
    secrets_file = opts.secrets_file
    secrets_payload = opts.secrets_payload
    secret_keys = list(opts.secret_keys) if opts.secret_keys else None
    log_path = opts.log_path
    compartment_base_dir = opts.compartment_base_dir
    media_app_id = opts.media_app_id
    on_registered = opts.on_registered
    compact_header = opts.compact_header
    should_acquire_lock = bool(opts.acquire_registration_lock)

    # Claim ownership of temporary scoped secrets copy BEFORE any setup work (#208).
    temp_secrets_cleanup: tuple[str, ...] = (
        (secrets_file,) if secrets_file and is_scoped_secrets_path(secrets_file) else ()
    )
    cleanup_handed_off = False
    hold_fds_closed = False
    instance_id = uuid.uuid4().hex[:8]
    # Allocate session bundle up front so every acquired desktop helper is registered
    # for cleanup immediately, even if a later setup step fails (#262).
    sessions = _DesktopSessions()
    handle: _InstanceHandle | None = None
    detach_spec: DetachSpec | None = None
    # Derive per-run config & process settings so the caller's SandboxConfig stays
    # completely unchanged throughout and after launch (#262).
    run_config = copy.copy(config)
    run_config.process = copy.copy(config.process)
    exit_code = 1
    local_lock_stack: contextlib.ExitStack | None = None

    def _release_local_lock() -> None:
        nonlocal local_lock_stack
        if local_lock_stack is not None:
            stack = local_lock_stack
            local_lock_stack = None
            stack.close()

    def _handle_registered() -> None:
        _release_local_lock()
        if on_registered is not None:
            on_registered()

    def _mark_cleanup_handed_off() -> None:
        nonlocal cleanup_handed_off
        cleanup_handed_off = True

    def _mark_hold_fds_closed() -> None:
        nonlocal hold_fds_closed
        hold_fds_closed = True

    try:
        # Serialize launch registration (including ephemeral launches, #314 / M-09)
        # against concurrent uninstalls and compartment reset/destroy/clone (#191)
        # using strict inventory -> per-compartment lock order.
        if should_acquire_lock:
            stack = contextlib.ExitStack()
            try:
                stack.enter_context(
                    compartments_inventory_lock(
                        base_dir=compartment_base_dir,
                        shared=True,
                    )
                )
                if sandbox_name:
                    stack.enter_context(
                        compartment_lock(
                            sandbox_name,
                            base_dir=compartment_base_dir,
                            shared=True,
                        )
                    )
            except BaseException:
                stack.close()
                raise
            local_lock_stack = stack

        if detach:
            run_config.process.die_with_parent = False

        bindings = RuntimeBindings()
        _start_desktop_sessions(
            run_config,
            sandbox_name,
            instance_id,
            bindings,
            quiet=quiet,
            media_app_id=media_app_id,
            sessions=sessions,
        )
        extra_pass_fds: tuple[int, ...] = sessions.handover_fds() if detach else ()

        if secrets_file:
            bindings.secrets_file = secrets_file
            bindings.secrets_keys = list(secret_keys or [])
        if secrets_payload is not None:
            bindings.secrets_payload = secrets_payload
            bindings.secrets_keys = list(secret_keys or [])

        effective_net_mode = _resolve_effective_net_mode(run_config)
        scope_unit = (
            make_scope_unit_name(sandbox_name, instance_id)
            if has_systemd_user_session()
            else None
        )

        net_control_socket_path: Path | None = None
        if effective_net_mode == "filter":
            from bui.core.net.control import get_net_control_socket_path

            net_control_socket_path = get_net_control_socket_path(instance_id)

        vfiles_dir: str | None = None
        if file_map:
            for src in file_map.values():
                parent = Path(src).parent
                if parent.name.startswith("bui-vfiles-"):
                    vfiles_dir = str(parent)
                    break

        resource_limits = _extract_resource_limits(run_config)
        handle, on_spawn, on_bwrap_info = _make_runtime_callbacks(
            run_config,
            instance_id=instance_id,
            sandbox_name=sandbox_name,
            scope_unit=scope_unit,
            detach=detach,
            effective_net_mode=effective_net_mode,
            sessions=sessions,
            net_control_socket_path=net_control_socket_path,
            vfiles_dir=vfiles_dir,
            on_registered=_handle_registered,
            no_secrets=opts.no_secrets,
            requested_secret_names=opts.requested_secret_names,
            has_custom_overrides=opts.has_custom_overrides,
            custom_override_reasons=opts.custom_override_reasons,
            policy_name=opts.policy_name,
            resource_limits=resource_limits,
        )

        if resource_limits and not scope_unit:
            limits_str = ", ".join(f"{k}={v}" for k, v in resource_limits.items())
            fallback_note = (
                " (applying best-effort RLIMIT_NPROC fallback for TasksMax)"
                if resource_limits.get("TasksMax")
                else ""
            )
            if quiet:
                print(
                    f"Warning: Resource limits ({limits_str}) are NOT enforced via cgroups because no "
                    f"systemd --user session is available on this host{fallback_note}.",
                    file=sys.stderr,
                )
            else:
                from bui.core.commandoutput import print_notice_box

                print_notice_box(
                    "Resource limits not enforced",
                    f"Configured cgroup limits ({limits_str}) are NOT enforced because no",
                    f"systemd --user session is available on this host{fallback_note}.",
                )

        if detach:
            detach_extra_cleanup = list(temp_secrets_cleanup)
            if net_control_socket_path is not None:
                from bui.core.net.port_forwarder import get_net_control_token_path

                detach_extra_cleanup.append(str(net_control_socket_path))
                detach_extra_cleanup.append(
                    str(get_net_control_token_path(net_control_socket_path))
                )
            detach_spec = _build_detach_metadata(
                run_config,
                sessions,
                file_map,
                instance_id=instance_id,
                sandbox_name=sandbox_name,
                effective_net_mode=effective_net_mode,
                scope_unit=scope_unit,
                log_path=log_path,
                resource_limits=resource_limits,
                extra_cleanup_paths=tuple(detach_extra_cleanup),
                on_cleanup_handoff=_mark_cleanup_handed_off,
                on_hold_fds_closed=_mark_hold_fds_closed if extra_pass_fds else None,
                require_detach_holder=bool(
                    extra_pass_fds
                    or sessions.pipewire_session is not None
                    or net_control_socket_path is not None
                ),
            )

        run_config.runtime_bindings = bindings

        # Foreground PTY mode allocates an isolated PTY via pty.fork(), which already
        # prevents TIOCSTI against the host terminal; omitting --new-session keeps job
        # control working for bash/zsh/fish.
        pty_isolated = use_pty and not opts.sanitize_output and not detach and effective_net_mode != "audit"
        if pty_isolated:
            run_config.process.new_session = False

        if effective_net_mode == "audit":
            exit_code = execute_with_audit(
                run_config,
                file_map,
                build_command_fn,
                sandbox_name if overlay_dirs else None,
                overlay_dirs,
                options=opts,
                detach_spec=detach_spec,
                extra_pass_fds=extra_pass_fds,
                scope_unit=scope_unit,
                resource_limits=resource_limits,
                on_spawn=on_spawn,
            )
        elif effective_net_mode == "filter":
            exit_code = execute_with_pasta(
                run_config,
                file_map,
                build_command_fn,
                sandbox_name if overlay_dirs else None,
                overlay_dirs,
                options=opts,
                detach_spec=detach_spec,
                extra_pass_fds=extra_pass_fds,
                scope_unit=scope_unit,
                resource_limits=resource_limits,
                on_spawn=on_spawn,
                net_control_socket=net_control_socket_path,
            )
        else:
            exit_code = _execute_direct(
                run_config,
                file_map,
                build_command_fn,
                sandbox_name,
                overlay_dirs,
                options=opts,
                detach_spec=detach_spec,
                extra_pass_fds=extra_pass_fds,
                scope_unit=scope_unit,
                resource_limits=resource_limits,
                on_spawn=on_spawn,
                use_info_fd=not scope_unit,
                on_info=None if scope_unit else on_bwrap_info,
            )
    finally:
        _release_local_lock()
        if detach and not cleanup_handed_off:
            sessions.abort_handover(fds_closed_by_runner=hold_fds_closed)
        pw_pid_owned_by_session = (
            getattr(sessions.pipewire_session, "pid", None)
            if sessions.pipewire_session is not None
            else None
        )
        _cleanup_after_execution(
            instance_id=instance_id,
            handle=handle,
            sessions=sessions,
            file_map=file_map,
            detach=detach,
            exit_code=exit_code,
            cleanup_handed_off=cleanup_handed_off,
        )
        if temp_secrets_cleanup and (not detach or not cleanup_handed_off):
            for sp in temp_secrets_cleanup:
                cleanup_scoped_secrets_file(sp)
        if detach and not cleanup_handed_off and detach_spec is not None:
            from bui.core.runtime.detach_launcher import (
                parse_terminate_target,
                terminate_verified_pid,
            )

            for raw_target in detach_spec.terminate_pids:
                try:
                    term_pid, expected_start = parse_terminate_target(raw_target)
                except ValueError:
                    continue
                if pw_pid_owned_by_session is not None and term_pid == pw_pid_owned_by_session:
                    # Already stopped exactly once via sessions.stop_all() above.
                    continue
                if expected_start is not None:
                    terminate_verified_pid(term_pid, expected_start)
            if detach_spec.git_snapshot_path is not None:
                try:
                    Path(detach_spec.git_snapshot_path).unlink(missing_ok=True)
                except OSError:
                    pass
        if not detach and getattr(config, "git_protection_snapshot", None) is not None:
            from bui.core.commandoutput import print_notice_box
            from bui.core.fileutils import sanitize_terminal_text
            from bui.core.git_protect import GitProtectionSnapshot, quarantine_new_git_entries

            snapshot = config.git_protection_snapshot
            if isinstance(snapshot, GitProtectionSnapshot):
                scan_diags: list[str] = []
                quarantined = quarantine_new_git_entries(snapshot, diagnostics=scan_diags)
                if quarantined:
                    lines: list[str] = [
                        "The sandbox created new .git entry/entries inside a read-write mount.",
                        "Renamed before returning to your shell so host git/IDE prompts cannot execute hooks or fsmonitor:",
                        "",
                    ]
                    for orig, q_path, notes in quarantined:
                        safe_notes = [sanitize_terminal_text(n) for n in notes]
                        suffix = f"  [{'; '.join(safe_notes)}]" if safe_notes else ""
                        lines.append(
                            f"  • {sanitize_terminal_text(str(orig))} -> "
                            f"{sanitize_terminal_text(q_path.name)}{suffix}"
                        )
                    lines.extend([
                        "",
                        "Inspect before restoring (e.g., `mv <quarantined> .git`) if you intentionally ran `git init`.",
                    ])
                    if scan_diags:
                        lines.extend(["", "Incomplete scan warning(s):"])
                        for diag in scan_diags:
                            lines.append(f"  • {sanitize_terminal_text(diag)}")
                    if quiet:
                        for orig, q_path, _ in quarantined:
                            print(
                                f"Warning: quarantined new .git entry created in sandbox: "
                                f"{sanitize_terminal_text(str(orig))} -> {sanitize_terminal_text(str(q_path))}",
                                file=sys.stderr,
                            )
                    else:
                        print_notice_box("Quarantined new .git created in sandbox", *lines)
                elif scan_diags and not quiet:
                    print_notice_box(
                        "Incomplete .git quarantine scan",
                        "Post-exit .git quarantine scan could not inspect every directory:",
                        "",
                        *(f"  • {sanitize_terminal_text(diag)}" for diag in scan_diags),
                    )

    return exit_code


def execute_sandbox(
    config: "SandboxConfig",
    file_map: dict[str, str] | None,
    build_command_fn: Callable[["SandboxConfig", dict[str, str] | None], list[str]],
    sandbox_name: str | None,
    overlay_dirs: list[Path],
    *,
    detach: bool = False,
    use_pty: bool = True,
    quiet: bool = False,
    secrets_file: str | None = None,
    secrets_payload: str | None = None,
    secret_keys: list[str] | None = None,
    log_path: Path | None = None,
    compartment_base_dir: Path | None = None,
    media_app_id: str | None = None,
    on_registered: Callable[[], None] | None = None,
    acquire_registration_lock: bool = True,
    compact_header: bool = False,
    no_secrets: bool = False,
    requested_secret_names: Sequence[str] | None = None,
    has_custom_overrides: bool = False,
    custom_override_reasons: Sequence[str] | None = None,
    policy_name: str = "",
    sanitize_output: bool = False,
) -> int:
    """Execute a sandbox and return its exit code (no ``sys.exit()`` in core, #273)."""
    return run_sandbox(
        config,
        file_map,
        build_command_fn,
        sandbox_name,
        overlay_dirs,
        options=ExecutionOptions(
            detach=detach,
            use_pty=use_pty and not sanitize_output,
            quiet=quiet,
            secrets_file=secrets_file,
            secrets_payload=secrets_payload,
            secret_keys=tuple(secret_keys or ()),
            log_path=log_path,
            compartment_base_dir=compartment_base_dir,
            media_app_id=media_app_id,
            on_registered=on_registered,
            acquire_registration_lock=acquire_registration_lock,
            compact_header=compact_header,
            no_secrets=no_secrets,
            requested_secret_names=tuple(requested_secret_names or ()),
            has_custom_overrides=has_custom_overrides,
            custom_override_reasons=tuple(custom_override_reasons or ()),
            policy_name=policy_name,
            sanitize_output=sanitize_output,
        ),
    )


def _execute_direct(
    config: "SandboxConfig",
    file_map: dict[str, str] | None,
    build_command_fn: Callable[["SandboxConfig", dict[str, str] | None], list[str]],
    sandbox_name: str | None,
    overlay_dirs: list[Path],
    *,
    options: ExecutionOptions | None = None,
    detach: bool = False,
    detach_spec: DetachSpec | None = None,
    use_pty: bool = True,
    quiet: bool = False,
    extra_pass_fds: tuple[int, ...] = (),
    scope_unit: str | None = None,
    resource_limits: dict[str, str] | None = None,
    secret_keys: list[str] | None = None,
    on_spawn: Callable[[int], None] | None = None,
    use_info_fd: bool = False,
    on_info: Callable[[dict[str, Any]], None] | None = None,
    compact_header: bool = False,
    sanitize_output: bool = False,
    **legacy_detach_kwargs: Any,
) -> int:
    """Execute directly without pasta (PTY, non-PTY, or detached via :class:`ExecutionOptions` / :class:`DetachSpec`)."""
    from bui.core.commandoutput import print_execution_header
    from bui.core.runtime.scope import (
        make_rlimit_nproc_preexec,
        prepare_info_fd,
        read_info_fd,
        wrap_with_systemd_scope,
    )

    if options is not None:
        detach = options.detach
        use_pty = options.use_pty
        quiet = options.quiet
        if secret_keys is None and options.secret_keys:
            secret_keys = list(options.secret_keys)
        compact_header = options.compact_header
        sanitize_output = options.sanitize_output
    if sanitize_output:
        use_pty = False

    eff_detach = DetachSpec.coerce(
        detach=detach,
        detach_spec=detach_spec,
        legacy_kwargs=legacy_detach_kwargs,
    )
    is_detached = eff_detach is not None

    cmd = build_command_fn(config, file_map)
    seccomp_fd: int | None = None
    secrets_fd: int | None = None
    info_r_fd: int | None = None
    info_w_fd: int | None = None
    child_pass_fds: tuple[int, ...] = ()

    try:
        cmd, seccomp_fd = prepare_seccomp_fd(cmd, file_map)
        bindings = getattr(config, "runtime_bindings", None)
        secrets_payload = getattr(bindings, "secrets_payload", None) if bindings else None
        cmd, secrets_fd = prepare_secrets_fd(cmd, secrets_payload=secrets_payload)

        if secrets_fd is not None:
            if is_detached:
                child_pass_fds = (*child_pass_fds, secrets_fd)
            else:
                extra_pass_fds = (*extra_pass_fds, secrets_fd)
        if use_info_fd and not scope_unit:
            cmd, info_r_fd, info_w_fd = prepare_info_fd(cmd)
            if info_w_fd is not None:
                if is_detached:
                    # Pass --info-fd directly to bwrap, NOT to detach_holder (which would hold it open)
                    child_pass_fds = (*child_pass_fds, info_w_fd)
                else:
                    extra_pass_fds = (*extra_pass_fds, info_w_fd)

        if scope_unit:
            cmd = wrap_with_systemd_scope(cmd, scope_unit, resource_limits=resource_limits)

        if not quiet and not is_detached:
            hdr_kwargs: dict[str, Any] = {
                "sandbox_name": sandbox_name if overlay_dirs else None,
                "overlay_dirs": overlay_dirs,
            }
            if scope_unit and resource_limits:
                hdr_kwargs["resource_limits"] = resource_limits
            if secret_keys:
                hdr_kwargs["secret_keys"] = secret_keys
            if compact_header:
                hdr_kwargs["compact"] = True
                hdr_kwargs["network_mode"] = _resolve_effective_net_mode(config)
            print_execution_header(cmd, **hdr_kwargs)

        def _combined_on_spawn(pid: int) -> None:
            nonlocal info_r_fd
            if on_spawn is not None:
                on_spawn(pid)
            if info_r_fd is not None:
                rfd = info_r_fd
                info_r_fd = None  # read_info_fd() takes ownership and closes rfd in finally
                info = read_info_fd(rfd)
                if on_info is not None and info:
                    on_info(info)

        effective_on_spawn = _combined_on_spawn if (on_spawn is not None or info_r_fd is not None) else None

        sys.stdout.flush()
        sys.stderr.flush()

        run_kwargs: dict[str, Any] = {}
        if extra_pass_fds:
            run_kwargs["extra_pass_fds"] = extra_pass_fds
        if effective_on_spawn is not None:
            run_kwargs["on_spawn"] = effective_on_spawn
        nproc_preexec = (
            make_rlimit_nproc_preexec(resource_limits)
            if (resource_limits and not scope_unit)
            else None
        )
        if nproc_preexec is not None:
            import inspect as _inspect

            target_runner = (
                _run_detached
                if eff_detach is not None
                else (_run_without_pty if not use_pty else _run_with_pty)
            )
            inspect_target = getattr(target_runner, "side_effect", None)
            if not callable(inspect_target):
                inspect_target = target_runner
            try:
                sig = _inspect.signature(inspect_target)
                if any(
                    p.kind == _inspect.Parameter.VAR_KEYWORD or p.name == "preexec_fn"
                    for p in sig.parameters.values()
                ):
                    run_kwargs["preexec_fn"] = nproc_preexec
            except (TypeError, ValueError):
                run_kwargs["preexec_fn"] = nproc_preexec

        # Snapshot (st_dev, st_ino) for pass-through FDs before handoff to _run_*, then clear
        # local ownership so we NEVER double-close FDs closed by _run_* while still closing
        # any FD left open if a runner fails before taking ownership (#314 / M-19).
        handed_seccomp_fd = seccomp_fd
        handed_identities: dict[int, tuple[int, int]] = {}
        for hfd in (seccomp_fd, secrets_fd, info_w_fd):
            if hfd is not None:
                try:
                    hst = os.fstat(hfd)
                    handed_identities[hfd] = (hst.st_dev, hst.st_ino)
                except OSError:
                    pass
        seccomp_fd = None
        secrets_fd = None
        info_w_fd = None

        try:
            if eff_detach is not None:
                if child_pass_fds:
                    run_kwargs["child_pass_fds"] = child_pass_fds
                run_kwargs.update(eff_detach.to_runner_kwargs())
                return _run_detached(cmd, handed_seccomp_fd, **run_kwargs)
            if not use_pty:
                if sanitize_output:
                    run_kwargs["sanitize_output"] = True
                return _run_without_pty(cmd, handed_seccomp_fd, **run_kwargs)
            return _run_with_pty(cmd, handed_seccomp_fd, **run_kwargs)
        except BaseException:
            for hfd, expected_id in handed_identities.items():
                try:
                    cur_st = os.fstat(hfd)
                except OSError:
                    continue
                if (cur_st.st_dev, cur_st.st_ino) == expected_id:
                    try:
                        os.close(hfd)
                    except OSError:
                        pass
            raise
    finally:
        for fd in (seccomp_fd, secrets_fd, info_r_fd, info_w_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
