"""Seccomp syscall filtering via libseccomp Python bindings.

Seccomp (secure computing mode) filters syscalls at the kernel level,
reducing kernel attack surface by blocking dangerous syscalls like:
- kexec_load / reboot / module loading / clock & mount manipulation
- io_uring_* - many kernel CVEs (CVE-2022-29582, CVE-2023-2598, etc.)
- perf_event_open / userfaultfd / bpf / ptrace / keyctl - exploit & escape primitives
- ioctl(TIOCSTI / TIOCLINUX) - terminal keystroke injection
- exotic socket() families (AF_PACKET, AF_VSOCK, AF_TIPC, AF_CAN, AF_ALG, AF_RDS, AF_XDP)
- non-native/32-bit compat architectures via BADARCH -> KILL
"""

from __future__ import annotations


class SeccompError(Exception):
    """Raised when seccomp is enabled but libseccomp is unavailable or filter generation fails."""


# Safe to block - no legitimate use inside an unprivileged sandbox
BLOCKED_SYSCALLS_BASE = [
    # Kernel/system modification
    "kexec_load",
    "kexec_file_load",
    "reboot",
    "swapon",
    "swapoff",
    "acct",
    "syslog",
    "uselib",
    "lookup_dcookie",
    "name_to_handle_at",
    # Legacy x86 / LDT attack surface
    "modify_ldt",
    "vm86",
    "vm86old",
    # System clock modification
    "settimeofday",
    "clock_settime",
    "clock_adjtime",
    "adjtimex",
    # Module loading
    "init_module",
    "finit_module",
    "delete_module",
    # Mount & root-pivot syscalls (note: chroot is exempted only when disable_userns=False
    # so Chromium/Electron's internal namespace sandbox keeps working)
    "mount",
    "umount2",
    "pivot_root",
    "chroot",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "open_tree",
    "move_mount",
]

# Exploit primitives & cross-process/keyring syscalls
BLOCKED_SYSCALLS_STRICT = [
    # Kernel profiling/monitoring & eBPF (exploit primitives)
    "perf_event_open",
    "bpf",
    # Process inspection / cross-process memory access
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "kcmp",
    # Kernel session keyring (shared across user namespaces; container escape vector)
    "keyctl",
    "add_key",
    "request_key",
    # Secret memory & file-handle/monitoring primitives
    "memfd_secret",
    "fanotify_init",
    "open_by_handle_at",
    "userfaultfd",
    # io_uring (frequent kernel vulnerability surface)
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
]

# Combined list for backward compatibility
BLOCKED_SYSCALLS = BLOCKED_SYSCALLS_BASE + BLOCKED_SYSCALLS_STRICT

# Dangerous terminal ioctl request codes blocked on arg 1 of ioctl()
BLOCKED_IOCTL_REQUESTS: tuple[tuple[str, int], ...] = (
    ("TIOCSTI", 0x5412),
    ("TIOCLINUX", 0x541C),
)

# Exotic / high-attack-surface socket() address families blocked on arg 0 of socket()
BLOCKED_SOCKET_FAMILIES: tuple[tuple[str, int], ...] = (
    ("AF_PACKET", 17),
    ("AF_RDS", 21),
    ("AF_CAN", 29),
    ("AF_TIPC", 30),
    ("AF_ALG", 38),
    ("AF_VSOCK", 40),
    ("AF_XDP", 44),
)


def _get_seccomp_module():
    """Get the seccomp module (either pyseccomp or seccomp)."""
    # Try pyseccomp first (pure Python, available on PyPI)
    try:
        import pyseccomp
        return pyseccomp
    except ImportError:
        pass
    # Fall back to system seccomp (C extension)
    try:
        import seccomp
        return seccomp
    except ImportError:
        pass
    return None


def check_seccomp() -> bool:
    """Check if libseccomp Python bindings are available."""
    mod = _get_seccomp_module()
    return mod is not None and hasattr(mod, "SyscallFilter")


def get_seccomp_status() -> tuple[bool, str]:
    """Return (available, install_hint).

    Returns:
        Tuple of (is_available, installation_hint_message)
    """
    if check_seccomp():
        return True, ""

    return False, _get_install_hint()


def _get_install_hint() -> str:
    """Get distro-specific install command for seccomp Python bindings."""
    import shutil

    from bui.core.net.utils import detect_distro

    distro = detect_distro()

    instructions = {
        "fedora": "sudo dnf install python3-libseccomp",
        "rhel": "sudo dnf install python3-libseccomp",
        "centos": "sudo dnf install python3-libseccomp",
        "debian": "sudo apt install python3-libseccomp",
        "ubuntu": "sudo apt install python3-libseccomp",
        "arch": "sudo pacman -S python-seccomp",
        "manjaro": "sudo pacman -S python-seccomp",
        "opensuse": "sudo zypper install python3-seccomp",
        "opensuse-leap": "sudo zypper install python3-seccomp",
        "opensuse-tumbleweed": "sudo zypper install python3-seccomp",
        "alpine": "sudo apk add py3-libseccomp",
    }

    if distro in instructions:
        return instructions[distro]

    if shutil.which("apt"):
        return "sudo apt install python3-libseccomp"
    elif shutil.which("dnf"):
        return "sudo dnf install python3-libseccomp"
    elif shutil.which("pacman"):
        return "sudo pacman -S python-seccomp"

    return "pip install pyseccomp"


def build_seccomp_filter(
    blocked: list[str] | None = None,
    *,
    block_arg_filters: bool = True,
):
    """Build and return a configured ``SyscallFilter`` object, or None if unavailable."""
    seccomp = _get_seccomp_module()
    if seccomp is None:
        return None

    if blocked is None:
        blocked = BLOCKED_SYSCALLS

    # Create filter that allows native-architecture syscalls by default
    f = seccomp.SyscallFilter(seccomp.ALLOW)

    # Explicitly enforce BADARCH -> KILL so 32-bit/compat syscall ABIs cannot bypass rules
    if hasattr(seccomp, "Attr") and hasattr(seccomp.Attr, "ACT_BADARCH"):
        try:
            f.set_attr(seccomp.Attr.ACT_BADARCH, seccomp.KILL)
        except (OSError, ValueError, RuntimeError):
            pass

    # Block specific syscalls with EPERM
    for syscall_name in blocked:
        try:
            f.add_rule(seccomp.ERRNO(1), syscall_name)  # EPERM = 1
        except (OSError, ValueError):
            # OSError: syscall not found on this architecture
            # ValueError: invalid syscall name
            continue

    # Argument-filtered rules for terminal escape ioctls and exotic socket families
    if block_arg_filters and hasattr(seccomp, "Arg") and hasattr(seccomp, "EQ"):
        for _name, req_code in BLOCKED_IOCTL_REQUESTS:
            try:
                f.add_rule(seccomp.ERRNO(1), "ioctl", seccomp.Arg(1, seccomp.EQ, req_code))
            except (OSError, ValueError):
                continue
        for _name, family in BLOCKED_SOCKET_FAMILIES:
            try:
                f.add_rule(seccomp.ERRNO(1), "socket", seccomp.Arg(0, seccomp.EQ, family))
            except (OSError, ValueError):
                continue

    return f


def generate_seccomp_filter(blocked: list[str] | None = None) -> bytes | None:
    """Generate BPF filter bytes for bwrap --seccomp.

    Args:
        blocked: List of syscall names to block. Defaults to BLOCKED_SYSCALLS.

    Returns:
        BPF filter bytes suitable for bwrap --seccomp FD, or None if
        libseccomp is unavailable.
    """
    import os
    import tempfile

    f = build_seccomp_filter(blocked=blocked)
    if f is None:
        return None

    # Export as BPF program
    # pyseccomp requires a real file, not BytesIO
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp_path = tmp.name
            f.export_bpf(tmp)

        with open(tmp_path, "rb") as fp:
            return fp.read()
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def create_seccomp_filter_file(tmp_dir: str) -> str | None:
    """Create temp file with BPF filter, return path.

    Args:
        tmp_dir: Directory to create the filter file in.

    Returns:
        Path to the created BPF filter file, or None if libseccomp
        is unavailable.
    """
    from pathlib import Path

    bpf_data = generate_seccomp_filter()
    if bpf_data is None:
        return None

    filter_path = Path(tmp_dir) / "seccomp.bpf"
    filter_path.write_bytes(bpf_data)
    filter_path.chmod(0o444)  # Read-only

    return str(filter_path)
