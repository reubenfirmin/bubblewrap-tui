"""UIField definitions for Isolation (Namespaces) group."""

from bui.core.model.ui_field import UIField


unshare_pid = UIField(
    bool, True, "opt-unshare-pid",
    "Host processes",
    "Cannot see or signal host processes.",
    name="unshare_pid",
    bwrap_flag="--unshare-pid",
    summary="Cannot see or signal host processes",
)

unshare_ipc = UIField(
    bool, True, "opt-unshare-ipc",
    "Shared memory",
    "Gets own shared memory and semaphores, isolated from host.",
    name="unshare_ipc",
    bwrap_flag="--unshare-ipc",
    summary="Cannot access host shared memory or semaphores",
)

unshare_uts = UIField(
    bool, True, "opt-unshare-uts",
    "Isolate hostname",
    "Gets own hostname, cannot see or change host's.",
    name="unshare_uts",
    bwrap_flag="--unshare-uts",
    summary="Isolated hostname — cannot see or modify host's hostname",
)

unshare_cgroup = UIField(
    bool, True, "opt-unshare-cgroup",
    "Cgroups",
    "Sees only its own resource accounting, not host's.",
    name="unshare_cgroup",
    bwrap_flag="--unshare-cgroup",
    summary="Isolated cgroup view — sees only its own resource accounting",
)

disable_userns = UIField(
    bool, True, "opt-disable-userns",
    "Nested sandboxing",
    "Cannot create containers inside (Docker, Podman, Flatpak). Breaks apps with internal sandboxing (Chrome, Electron).",
    name="disable_userns",
    bwrap_flag="--disable-userns",
    summary="Cannot create nested containers — prevents namespace escape attacks",
)

enable_seccomp = UIField(
    bool, True, "opt-enable-seccomp",
    "Block dangerous syscalls",
    "Block kexec, reboot, module loading, swap. Safe for all software.",
    name="enable_seccomp",
    summary="Dangerous syscalls blocked (seccomp)",
)

seccomp_strict = UIField(
    bool, True, "opt-seccomp-strict",
    "Block exploit primitives",
    "Block io_uring, userfaultfd, perf_event_open. May break databases, profilers, and high-performance servers.",
    name="seccomp_strict",
    summary="Exploit primitives blocked — io_uring, userfaultfd, perf_event_open",
)
