"""UIField definitions organized by domain.

This package contains all UIField definitions split by functional area.
"""

# Virtual Filesystems
from bui.core.model.fields.vfs import (
    dev_mode,
    mount_proc,
    mount_tmp,
    mount_shm,
    tmpfs_size,
)

# System Paths
from bui.core.model.fields.system_paths import (
    bind_usr,
    bind_bin,
    bind_lib,
    bind_lib64,
    bind_sbin,
    bind_etc,
)

# User Identity
from bui.core.model.fields.user import (
    unshare_user,
    synthetic_passwd,
    overlay_home,
    uid_field,
    gid_field,
    username_field,
)

# Isolation (Namespaces)
from bui.core.model.fields.isolation import (
    unshare_pid,
    unshare_ipc,
    unshare_uts,
    unshare_cgroup,
    disable_userns,
    enable_seccomp,
    seccomp_strict,
)

# Process
from bui.core.model.fields.process import (
    die_with_parent,
    new_session,
    as_pid_1,
    chdir,
    bind_cwd,
    bind_host_path,
    bind_opt_apps,
    protect_git,
    tasks_max,
    memory_max,
    cpu_quota,
)

# Network
from bui.core.model.fields.network import (
    share_net,
    bind_resolv_conf,
    bind_ssl_certs,
    network_mode,
    hostname_mode,
    hostname_hosts,
    ip_mode,
    ip_cidrs,
    expose_ports,
    host_ports,
)

# Desktop Integration
from bui.core.model.fields.desktop import (
    allow_dbus,
    dbus_raw,
    allow_file_chooser,
    allow_display,
    prefer_wayland,
    require_wayland_security_context,
    allow_x11,
    allow_gpu,
    allow_audio,
    allow_speaker,
    allow_camera,
    allow_mic,
    allow_pipewire_raw,
    bind_fonts,
    bind_user_config,
)

# Environment
from bui.core.model.fields.environment import (
    clear_env,
    custom_hostname,
)
