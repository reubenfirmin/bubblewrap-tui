"""Sandbox session orchestration, runtime lifecycle, and cleanup."""

from __future__ import annotations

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
    "RuntimeBindings",
    "_execute_direct",
    "execute_sandbox",
]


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
        from bui.core.runtime.detach_holder import format_terminate_target

        pids: list[int | str] = []
        if self.pipewire_session is not None:
            pw_pid = self.pipewire_session.detach_handover()
            if pw_pid is not None:
                start = getattr(self.pipewire_session, "pid_starttime", None)
                if isinstance(start, int):
                    pids.append(format_terminate_target(int(pw_pid), start))
                else:
                    pids.append(pw_pid)
        return tuple(pids)

    def stop_all(self) -> None:
        if self.dbus_session is not None:
            self.dbus_session.stop()
        if self.wayland_sec_session is not None:
            self.wayland_sec_session.stop()
        if self.pipewire_session is not None:
            self.pipewire_session.stop()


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
) -> _DesktopSessions:
    """Start optional filtered D-Bus proxy and Wayland security-context sessions."""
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
            )
        except DBusProxyError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)

        bindings.dbus_proxy_socket = str(sessions.dbus_session.socket_path)
        bindings.dbus_sandbox_path = sessions.dbus_session.sandbox_socket_path

    # 2. Upgrade Wayland display access to wp_security_context_v1 when available;
    # warn on raw Wayland fallback or fail closed when require_wayland_security_context=True.
    if config.desktop.allow_display:
        from bui.core.desktop.wayland_security import WaylandSecurityContextSession
        from bui.core.detection import detect_display_server

        app_id = sandbox_name if sandbox_name else f"ephemeral:{instance_id}"
        disp_info = detect_display_server()
        x11_exposed = disp_info.type == "x11" or (
            disp_info.type == "both"
            and config.desktop.prefer_wayland is False
            and (not config.desktop.require_wayland_security_context or config.desktop.allow_x11)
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
                    print(
                        "Error: Profile requires Wayland wp_security_context_v1, but the compositor "
                        "does not support it (or setup failed). Refusing to fall back to the raw "
                        "host Wayland socket (set require_wayland_security_context=false only if "
                        "you explicitly accept raw display access).",
                        file=sys.stderr,
                    )
                    sys.exit(1)
                sessions.wayland_raw_fallback = True
                sessions.display_mode = "wayland-raw+x11" if x11_exposed else "wayland-raw"
                if not quiet:
                    print(
                        "Warning: Wayland compositor lacks wp_security_context_v1; falling back to "
                        "raw host Wayland socket (set require_wayland_security_context=true to fail closed).",
                        file=sys.stderr,
                    )
            elif disp_info.type == "x11":
                if config.desktop.require_wayland_security_context:
                    sessions.stop_all()
                    print(
                        "Error: Profile requires Wayland wp_security_context_v1, but only X11 was "
                        "detected. X11 provides no display isolation (sandboxed apps can keylog and "
                        "inject input across host windows). Set require_wayland_security_context=false "
                        "only if you explicitly accept raw X11 access.",
                        file=sys.stderr,
                    )
                    sys.exit(1)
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
    on_registered: Callable[[], None] | None = None,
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
) -> dict[str, Any]:
    """Build cleanup paths and launch-log metadata for detached execution."""
    meta: dict[str, Any] = {"detach": True}
    detach_cleanup: list[str] = list(extra_cleanup_paths)
    if sessions.dbus_session is not None:
        detach_cleanup.append(str(sessions.dbus_session.proxy_dir))
    if sessions.wayland_sec_session is not None:
        detach_cleanup.append(str(sessions.wayland_sec_session.socket_path))
    if sessions.pipewire_session is not None:
        detach_cleanup.append(str(sessions.pipewire_session.socket_path))
    terminate_pids = sessions.handover_terminate_pids()
    if terminate_pids:
        meta["terminate_pids"] = terminate_pids
    if file_map:
        for src in file_map.values():
            parent = Path(src).parent
            if parent.name.startswith("bui-vfiles-"):
                detach_cleanup.append(str(parent))

    snapshot = getattr(config, "git_protection_snapshot", None)
    git_snapshot_warning: str | None = None
    if snapshot is not None:
        from bui.core.git_protect import GitProtectionSnapshot, write_git_snapshot_file

        if isinstance(snapshot, GitProtectionSnapshot) and snapshot.rw_roots:
            try:
                snap_path = write_git_snapshot_file(snapshot)
                meta["git_snapshot_path"] = str(snap_path)
                detach_cleanup.append(str(snap_path))
            except OSError as e:
                git_snapshot_warning = (
                    f"Warning: could not write post-exit .git quarantine snapshot ({e}); "
                    "newly created .git entries will NOT be quarantined when this detached sandbox exits (#188)."
                )
                meta["git_snapshot_error"] = str(e)
                print(git_snapshot_warning, file=sys.stderr)

    if detach_cleanup:
        meta["cleanup_paths"] = tuple(dict.fromkeys(detach_cleanup))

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
        meta["log_path"] = log_path
        meta["log_header"] = (
            f"[{utc_now_iso()}] launch (id={instance_id}): {shlex.join(config.command)}"
        )
        log_details = [
            f"[bui] compartment={sandbox_name or '-'} net={effective_net_mode} "
            f"display={display_state} dbus={dbus_state} media={media_state} "
            f"opt_apps={'on' if config.process.bind_opt_apps else 'off'} "
            f"disable_userns={'on' if config.namespace.disable_userns else 'off'} "
            f"scope={scope_unit or 'none'}"
        ]
        if resource_limits and not scope_unit:
            limits_str = ", ".join(f"{k}={v}" for k, v in resource_limits.items())
            log_details.append(
                f"[bui] Warning: Resource limits ({limits_str}) are NOT enforced "
                "(no systemd --user session)"
            )
        if git_snapshot_warning:
            log_details.append(f"[bui] {git_snapshot_warning}")
        meta["log_details"] = log_details
        meta["crash_check_seconds"] = 0.5
    return meta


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
        vfile_dirs = {
            Path(src).parent
            for src in file_map.values()
            if Path(src).parent.name.startswith("bui-vfiles-")
        }
        for vdir in vfile_dirs:
            shutil.rmtree(vdir, ignore_errors=True)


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
    compact_header: bool = False,
) -> None:
    """Execute a sandboxed command, manage helper daemons, and handle cleanup."""
    from bui.core.compartments.secrets import cleanup_scoped_secrets_file, is_scoped_secrets_path
    from bui.core.compartments.storage import compartment_lock
    from bui.core.net import execute_with_audit, execute_with_pasta
    from bui.core.runtime import (
        RuntimeRegistrationError,
        has_systemd_user_session,
        make_scope_unit_name,
    )

    # Claim ownership of temporary scoped secrets copy BEFORE any setup work (#208).
    temp_secrets_cleanup: tuple[str, ...] = (
        (secrets_file,) if secrets_file and is_scoped_secrets_path(secrets_file) else ()
    )
    cleanup_handed_off = False
    instance_id = uuid.uuid4().hex[:8]
    sessions: _DesktopSessions | None = None
    handle: _InstanceHandle | None = None
    extra_kwargs: dict[str, Any] = {}
    prev_bindings = getattr(config, "runtime_bindings", None)
    prev_new_session = config.process.new_session
    exit_code = 1
    local_lock_cm: Any = None
    local_lock_held = False

    def _release_local_lock() -> None:
        nonlocal local_lock_cm, local_lock_held
        if local_lock_held and local_lock_cm is not None:
            local_lock_held = False
            cm = local_lock_cm
            local_lock_cm = None
            cm.__exit__(None, None, None)

    def _handle_registered() -> None:
        _release_local_lock()
        if on_registered is not None:
            on_registered()

    def _mark_cleanup_handed_off() -> None:
        nonlocal cleanup_handed_off
        cleanup_handed_off = True

    try:
        # If caller did not already hold a compartment lock (via on_registered),
        # serialize launch registration with reset/destroy/clone (#191).
        if sandbox_name and on_registered is None:
            local_lock_cm = compartment_lock(
                sandbox_name,
                base_dir=compartment_base_dir,
                shared=True,
            )
            local_lock_cm.__enter__()
            local_lock_held = True

        if detach:
            config.process.die_with_parent = False

        bindings = RuntimeBindings()
        sessions = _start_desktop_sessions(
            config,
            sandbox_name,
            instance_id,
            bindings,
            quiet=quiet,
            media_app_id=media_app_id,
        )
        extra_pass_fds: tuple[int, ...] = sessions.handover_fds() if detach else ()

        if secrets_file:
            bindings.secrets_file = secrets_file
            bindings.secrets_keys = list(secret_keys or [])
        if secrets_payload is not None:
            bindings.secrets_payload = secrets_payload
            bindings.secrets_keys = list(secret_keys or [])

        effective_net_mode = _resolve_effective_net_mode(config)
        scope_unit = (
            make_scope_unit_name(sandbox_name, instance_id)
            if has_systemd_user_session()
            else None
        )

        net_control_socket_path: Path | None = None
        if effective_net_mode == "filter":
            from bui.core.net.control import get_net_control_socket_path

            net_control_socket_path = get_net_control_socket_path(instance_id)

        handle, on_spawn, on_bwrap_info = _make_runtime_callbacks(
            config,
            instance_id=instance_id,
            sandbox_name=sandbox_name,
            scope_unit=scope_unit,
            detach=detach,
            effective_net_mode=effective_net_mode,
            sessions=sessions,
            net_control_socket_path=net_control_socket_path,
            on_registered=_handle_registered,
        )

        resource_limits = _extract_resource_limits(config)
        if resource_limits and not scope_unit:
            limits_str = ", ".join(f"{k}={v}" for k, v in resource_limits.items())
            if quiet:
                print(
                    f"Warning: Resource limits ({limits_str}) are NOT enforced because no "
                    "systemd --user session is available on this host.",
                    file=sys.stderr,
                )
            else:
                from bui.core.commandoutput import print_notice_box

                print_notice_box(
                    "Resource limits not enforced",
                    f"Configured limits ({limits_str}) are NOT enforced because no",
                    "systemd --user session is available on this host.",
                )
        extra_kwargs = {"on_spawn": on_spawn}
        if scope_unit:
            extra_kwargs["scope_unit"] = scope_unit
        if resource_limits:
            extra_kwargs["resource_limits"] = resource_limits
        if secret_keys:
            extra_kwargs["secret_keys"] = list(secret_keys)
        if detach:
            extra_kwargs.update(
                _build_detach_metadata(
                    config,
                    sessions,
                    file_map,
                    instance_id=instance_id,
                    sandbox_name=sandbox_name,
                    effective_net_mode=effective_net_mode,
                    scope_unit=scope_unit,
                    log_path=log_path,
                    resource_limits=resource_limits,
                    extra_cleanup_paths=temp_secrets_cleanup,
                )
            )
            # Diagnostic metadata stays on the dict for inspection, while stderr
            # and log_details carry the warning into dispatch without TypeError (#188).
            extra_kwargs.pop("git_snapshot_error", None)
            extra_kwargs["on_cleanup_handoff"] = _mark_cleanup_handed_off
        if not use_pty:
            extra_kwargs["use_pty"] = False
        if quiet:
            extra_kwargs["quiet"] = True
        if extra_pass_fds:
            extra_kwargs["extra_pass_fds"] = extra_pass_fds

        config.runtime_bindings = bindings

        # Foreground PTY mode allocates an isolated PTY via pty.fork(), which already
        # prevents TIOCSTI against the host terminal; omitting --new-session keeps job
        # control working for bash/zsh/fish.
        pty_isolated = use_pty and not detach and effective_net_mode != "audit"
        if pty_isolated:
            config.process.new_session = False

        if effective_net_mode == "audit":
            audit_allowed = {
                "detach",
                "quiet",
                "extra_pass_fds",
                "scope_unit",
                "resource_limits",
                "on_spawn",
                "log_path",
                "log_header",
                "log_details",
                "crash_check_seconds",
                "cleanup_paths",
                "terminate_pids",
                "git_snapshot_path",
                "on_cleanup_handoff",
                "compact_header",
            }
            if compact_header:
                extra_kwargs["compact_header"] = True
            audit_kwargs = {k: v for k, v in extra_kwargs.items() if k in audit_allowed}
            exit_code = execute_with_audit(
                config,
                file_map,
                build_command_fn,
                sandbox_name if overlay_dirs else None,
                overlay_dirs,
                **audit_kwargs,
            )
        elif effective_net_mode == "filter":
            pasta_kwargs = dict(extra_kwargs)
            if compact_header:
                pasta_kwargs["compact_header"] = True
            if net_control_socket_path is not None:
                pasta_kwargs["net_control_socket"] = net_control_socket_path
            exit_code = execute_with_pasta(
                config,
                file_map,
                build_command_fn,
                sandbox_name if overlay_dirs else None,
                overlay_dirs,
                **pasta_kwargs,
            )
        else:
            direct_kwargs = dict(extra_kwargs)
            if compact_header:
                direct_kwargs["compact_header"] = True
            if not scope_unit:
                direct_kwargs["use_info_fd"] = True
                direct_kwargs["on_info"] = on_bwrap_info
            exit_code = _execute_direct(
                config,
                file_map,
                build_command_fn,
                sandbox_name,
                overlay_dirs,
                **direct_kwargs,
            )
    except RuntimeRegistrationError as e:
        print(f"Error: {e}", file=sys.stderr)
        exit_code = 1
    finally:
        _release_local_lock()
        config.process.new_session = prev_new_session
        config.runtime_bindings = prev_bindings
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
        if detach and not cleanup_handed_off:
            from bui.core.runtime.detach_holder import (
                parse_terminate_target,
                terminate_verified_pid,
            )

            for raw_target in extra_kwargs.get("terminate_pids", ()):
                try:
                    term_pid, expected_start = parse_terminate_target(raw_target)
                except ValueError:
                    continue
                if expected_start is not None:
                    terminate_verified_pid(term_pid, expected_start)
                else:
                    try:
                        os.kill(term_pid, signal.SIGTERM)
                    except OSError:
                        pass
            git_snap = extra_kwargs.get("git_snapshot_path")
            if isinstance(git_snap, str):
                try:
                    Path(git_snap).unlink(missing_ok=True)
                except OSError:
                    pass
        if not detach and getattr(config, "git_protection_snapshot", None) is not None:
            from bui.core.commandoutput import print_notice_box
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
                        suffix = f"  [{'; '.join(notes)}]" if notes else ""
                        lines.append(f"  • {orig} -> {q_path.name}{suffix}")
                    lines.extend([
                        "",
                        "Inspect before restoring (e.g., `mv <quarantined> .git`) if you intentionally ran `git init`.",
                    ])
                    if scan_diags:
                        lines.extend(["", "Incomplete scan warning(s):"])
                        for diag in scan_diags:
                            lines.append(f"  • {diag}")
                    if quiet:
                        for orig, q_path, _ in quarantined:
                            print(
                                f"Warning: quarantined new .git entry created in sandbox: {orig} -> {q_path}",
                                file=sys.stderr,
                            )
                    else:
                        print_notice_box("Quarantined new .git created in sandbox", *lines)
                elif scan_diags and not quiet:
                    print_notice_box(
                        "Incomplete .git quarantine scan",
                        "Post-exit .git quarantine scan could not inspect every directory:",
                        "",
                        *(f"  • {diag}" for diag in scan_diags),
                    )

    sys.exit(exit_code)


def _execute_direct(
    config: "SandboxConfig",
    file_map: dict[str, str] | None,
    build_command_fn: Callable[["SandboxConfig", dict[str, str] | None], list[str]],
    sandbox_name: str | None,
    overlay_dirs: list[Path],
    *,
    detach: bool = False,
    use_pty: bool = True,
    quiet: bool = False,
    extra_pass_fds: tuple[int, ...] = (),
    scope_unit: str | None = None,
    resource_limits: dict[str, str] | None = None,
    secret_keys: list[str] | None = None,
    on_spawn: Callable[[int], None] | None = None,
    use_info_fd: bool = False,
    on_info: Callable[[dict[str, Any]], None] | None = None,
    log_path: Path | None = None,
    log_header: str | None = None,
    log_details: list[str] | tuple[str, ...] | None = None,
    crash_check_seconds: float = 0.0,
    cleanup_paths: tuple[str, ...] = (),
    terminate_pids: tuple[int | str, ...] = (),
    git_snapshot_path: str | None = None,
    on_cleanup_handoff: Callable[[], None] | None = None,
    compact_header: bool = False,
) -> int:
    """Execute directly without pasta (PTY, non-PTY, or detached)."""
    from bui.core.commandoutput import print_execution_header
    from bui.core.runtime.scope import prepare_info_fd, read_info_fd, wrap_with_systemd_scope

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
            if detach:
                child_pass_fds = (*child_pass_fds, secrets_fd)
            else:
                extra_pass_fds = (*extra_pass_fds, secrets_fd)
        if use_info_fd and not scope_unit:
            cmd, info_r_fd, info_w_fd = prepare_info_fd(cmd)
            if info_w_fd is not None:
                if detach:
                    # Pass --info-fd directly to bwrap, NOT to detach_holder (which would hold it open)
                    child_pass_fds = (*child_pass_fds, info_w_fd)
                else:
                    extra_pass_fds = (*extra_pass_fds, info_w_fd)

        if scope_unit:
            cmd = wrap_with_systemd_scope(cmd, scope_unit, resource_limits=resource_limits)

        if not quiet and not detach:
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
            print_execution_header(cmd, **hdr_kwargs)

        def _combined_on_spawn(pid: int) -> None:
            if on_spawn is not None:
                on_spawn(pid)
            if info_r_fd is not None:
                info = read_info_fd(info_r_fd)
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

        if detach:
            if child_pass_fds:
                run_kwargs["child_pass_fds"] = child_pass_fds
            if log_path is not None:
                run_kwargs["log_path"] = log_path
            if log_header is not None:
                run_kwargs["log_header"] = log_header
            if log_details:
                run_kwargs["log_details"] = list(log_details)
            if crash_check_seconds > 0:
                run_kwargs["crash_check_seconds"] = crash_check_seconds
            if cleanup_paths:
                run_kwargs["cleanup_paths"] = cleanup_paths
            if terminate_pids:
                run_kwargs["terminate_pids"] = terminate_pids
            if git_snapshot_path:
                run_kwargs["git_snapshot_path"] = git_snapshot_path
            if on_cleanup_handoff is not None:
                run_kwargs["on_cleanup_handoff"] = on_cleanup_handoff
            return _run_detached(cmd, seccomp_fd, **run_kwargs)
        if not use_pty:
            return _run_without_pty(cmd, seccomp_fd, **run_kwargs)
        return _run_with_pty(cmd, seccomp_fd, **run_kwargs)
    except BaseException:
        for fd in (seccomp_fd, secrets_fd, info_r_fd, info_w_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        raise
