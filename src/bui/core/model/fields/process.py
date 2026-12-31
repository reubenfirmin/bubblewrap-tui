"""UIField definitions for Process group."""

from bui.core.model.ui_field import UIField


def _validate_chdir(value: str) -> str:
    """Lazy import wrapper for validate_chdir to avoid circular imports."""
    from bui.core.validators import validate_chdir
    return validate_chdir(value)


def _validate_tasks_max(value: str) -> str | None:
    from bui.core.validators import validate_tasks_max
    return validate_tasks_max(value)


def _validate_memory_max(value: str) -> str | None:
    from bui.core.validators import validate_memory_max
    return validate_memory_max(value)


def _validate_cpu_quota(value: str) -> str | None:
    from bui.core.validators import validate_cpu_quota
    return validate_cpu_quota(value)


die_with_parent = UIField(
    bool, True, "opt-die-with-parent",
    "Kill with parent", "Dies when terminal closes",
    name="die_with_parent",
    bwrap_flag="--die-with-parent",
)

new_session = UIField(
    bool, True, "opt-new-session",
    "New session", "Prevents terminal escape attacks, but disables job control",
    name="new_session",
    bwrap_flag="--new-session",
)

as_pid_1 = UIField(
    bool, False, "opt-as-pid-1",
    "Run as PID 1", "Command runs as init process in PID namespace",
    name="as_pid_1",
    bwrap_flag="--as-pid-1",
)

chdir = UIField(
    str, "", "opt-chdir",
    "Working dir", "Directory to start in",
    name="chdir",
    bwrap_args=lambda v: ["--chdir", v] if v else [],
    value_transform=_validate_chdir,
)

bind_cwd = UIField(
    bool, False, "opt-bind-cwd",
    "Bind CWD (compartments)",
    "Automatically bind current working directory RW in compartments (skips $HOME and /)",
    name="bind_cwd",
)

bind_host_path = UIField(
    bool, False, "opt-bind-host-path",
    "Bind host $PATH tools (RO)",
    "Expose user-space host $PATH tool directories read-only (e.g. ~/.local/bin, ~/.npm-global/bin)",
    name="bind_host_path",
)

bind_opt_apps = UIField(
    bool, False, "opt-bind-opt-apps",
    "Bind /opt app bundles (RO)",
    "Auto-bind root-owned /opt/<app> directory read-only when launching /opt executables (e.g. Chrome)",
    name="bind_opt_apps",
)

protect_git = UIField(
    bool, True, "opt-protect-git",
    "Protect .git (read-only)",
    "Mount .git directories read-only on RW mounts to block host git config/hook/commondir traps (git status/diff work; in-sandbox git commit disabled)",
    name="protect_git",
)

tasks_max = UIField(
    str, "512", "opt-tasks-max",
    "Max tasks (cgroup)",
    "systemd TasksMax limit to prevent fork bombs (e.g., 512)",
    name="tasks_max",
    value_transform=_validate_tasks_max,
)

memory_max = UIField(
    str, "", "opt-memory-max",
    "Memory limit (cgroup)",
    "systemd MemoryMax cap (e.g., 8G, 4096M, 50%)",
    name="memory_max",
    value_transform=_validate_memory_max,
)

cpu_quota = UIField(
    str, "", "opt-cpu-quota",
    "CPU quota (cgroup)",
    "systemd CPUQuota cap (e.g., 200% for 2 cores)",
    name="cpu_quota",
    value_transform=_validate_cpu_quota,
)
