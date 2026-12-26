"""UIField definitions for Process group."""

from bui.core.model.ui_field import UIField


def _named(name: str, field: UIField) -> UIField:
    """Set the name attribute on a UIField and return it."""
    field.name = name
    return field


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


die_with_parent = _named("die_with_parent", UIField(
    bool, True, "opt-die-with-parent",
    "Kill with parent", "Dies when terminal closes",
    bwrap_flag="--die-with-parent",
))

new_session = _named("new_session", UIField(
    bool, True, "opt-new-session",
    "New session", "Prevents terminal escape attacks, but disables job control",
    bwrap_flag="--new-session",
))

as_pid_1 = _named("as_pid_1", UIField(
    bool, False, "opt-as-pid-1",
    "Run as PID 1", "Command runs as init process in PID namespace",
    bwrap_flag="--as-pid-1",
))

chdir = _named("chdir", UIField(
    str, "", "opt-chdir",
    "Working dir", "Directory to start in",
    bwrap_args=lambda v: ["--chdir", v] if v else [],
    value_transform=_validate_chdir,
))

bind_cwd = _named("bind_cwd", UIField(
    bool, True, "opt-bind-cwd",
    "Bind CWD (compartments)",
    "Automatically bind current working directory RW in compartments (skips $HOME and /)",
))

bind_host_path = _named("bind_host_path", UIField(
    bool, False, "opt-bind-host-path",
    "Bind host $PATH tools (RO)",
    "Expose user-space host $PATH tool directories read-only (e.g. ~/.local/bin, ~/.npm-global/bin)",
))

bind_opt_apps = _named("bind_opt_apps", UIField(
    bool, False, "opt-bind-opt-apps",
    "Bind /opt app bundles (RO)",
    "Auto-bind root-owned /opt/<app> directory read-only when launching /opt executables (e.g. Chrome)",
))

protect_git = _named("protect_git", UIField(
    bool, False, "opt-protect-git",
    "Protect .git/config & hooks",
    "Overlay .git/config and .git/hooks read-only on RW mounts to block host git hook traps",
))

tasks_max = _named("tasks_max", UIField(
    str, "", "opt-tasks-max",
    "Max tasks (cgroup)",
    "systemd TasksMax limit to prevent fork bombs (e.g., 512)",
    value_transform=_validate_tasks_max,
))

memory_max = _named("memory_max", UIField(
    str, "", "opt-memory-max",
    "Memory limit (cgroup)",
    "systemd MemoryMax cap (e.g., 8G, 4096M, 50%)",
    value_transform=_validate_memory_max,
))

cpu_quota = _named("cpu_quota", UIField(
    str, "", "opt-cpu-quota",
    "CPU quota (cgroup)",
    "systemd CPUQuota cap (e.g., 200% for 2 cores)",
    value_transform=_validate_cpu_quota,
))
