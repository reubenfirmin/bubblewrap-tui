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

import logging
import platform

from bui.core.model.errors import BuiError

log = logging.getLogger(__name__)


class SeccompError(BuiError):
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
    # Legacy x86 / LDT / raw-port / console-revoke attack surface
    "modify_ldt",
    "vm86",
    "vm86old",
    "ioperm",
    "iopl",
    "vhangup",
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
    "mount_setattr",
    "umount",
    "umount2",
    "pivot_root",
    "chroot",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "open_tree",
    "open_tree_attr",
    "move_mount",
    "quotactl",
    "quotactl_fd",
]

# Exploit primitives & cross-process/keyring syscalls
BLOCKED_SYSCALLS_STRICT = [
    # Kernel profiling/monitoring & eBPF (exploit primitives)
    "perf_event_open",
    "bpf",
    # Process inspection / cross-process memory & FD access
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "process_madvise",
    "pidfd_getfd",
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

# Newer Linux >= 5.6 or arch-legacy syscalls that may legitimately return -1 from
# resolve_syscall() on older distro libseccomp builds or non-x86 architectures.
# When a known Linux unified syscall number exists for the host architecture,
# we install the numeric rule rather than skipping it (#353). Any add_rule()
# failure on a known syscall still fails closed with SeccompError.
_OPTIONAL_UNKNOWN_SYSCALLS = frozenset({
    "mount_setattr",
    "open_tree_attr",
    "quotactl_fd",
    "memfd_secret",
    "pidfd_getfd",
    "process_madvise",
    "vm86",
    "vm86old",
    "ioperm",
    "iopl",
    "modify_ldt",
    "uselib",
    "umount",
})

# Unified Linux >= 5.6 syscall numbers shared across x86_64, aarch64, and riscv64 (#353).
_UNIFIED_LINUX_SYSCALL_NUMBERS: dict[str, int] = {
    "pidfd_getfd": 438,
    "process_madvise": 440,
    "mount_setattr": 442,
    "quotactl_fd": 443,
    "memfd_secret": 447,
    "open_tree_attr": 467,
}

_OPTIONAL_SYSCALL_NUMERIC_FALLBACKS: dict[str, dict[str, int]] = {
    "x86_64": _UNIFIED_LINUX_SYSCALL_NUMBERS,
    "amd64": _UNIFIED_LINUX_SYSCALL_NUMBERS,
    "aarch64": _UNIFIED_LINUX_SYSCALL_NUMBERS,
    "arm64": _UNIFIED_LINUX_SYSCALL_NUMBERS,
    "riscv64": _UNIFIED_LINUX_SYSCALL_NUMBERS,
}

# x86-specific legacy syscalls legitimately absent on non-x86 architectures.
_X86_LEGACY_ONLY_SYSCALLS = frozenset({
    "vm86",
    "vm86old",
    "ioperm",
    "iopl",
    "modify_ldt",
    "uselib",
    "umount",
})

_MASK_32BIT = 0xFFFFFFFF
_SOCK_TYPE_MASK = 0xF
_PERSONALITY_QUERY = 0xFFFFFFFF

CLONE_NEWUSER = 0x10000000
USERNS_BLOCKED_SYSCALLS: tuple[str, ...] = ("unshare", "setns")

SOCK_STREAM = 1
SOCK_DGRAM = 2
SOCK_RAW = 3
SOCK_RDM = 4
SOCK_SEQPACKET = 5
SOCK_DCCP = 6
SOCK_PACKET = 10

# Allowlisted socket() / socketpair() types on AF_INET and AF_INET6 (#353).
# Blocks SOCK_RAW, SOCK_RDM, SOCK_SEQPACKET, SOCK_DCCP, SOCK_PACKET (10), etc.
ALLOWED_INET_SOCKET_TYPES: tuple[tuple[str, int], ...] = (
    ("SOCK_STREAM", SOCK_STREAM),
    ("SOCK_DGRAM", SOCK_DGRAM),
)

IPPROTO_IP = 0
IPPROTO_ICMP = 1
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_IPV6 = 41
IPPROTO_ICMPV6 = 58

# Allowlisted IP protocols on AF_INET and AF_INET6 (#353).
ALLOWED_INET_PROTOCOLS: tuple[tuple[str, int], ...] = (
    ("IPPROTO_IP", IPPROTO_IP),
    ("IPPROTO_ICMP", IPPROTO_ICMP),
    ("IPPROTO_TCP", IPPROTO_TCP),
    ("IPPROTO_UDP", IPPROTO_UDP),
    ("IPPROTO_ICMPV6", IPPROTO_ICMPV6),
)

# Legacy netfilter (ip_tables/ip6_tables/arp_tables/ebtables, CVE-2021-22555 class)
# and XFRM policy setsockopt() options blocked on AF_INET/AF_INET6 sockets (#319).
BLOCKED_SETSOCKOPT_OPTIONS: tuple[tuple[str, int, int], ...] = (
    ("IPT_SO_SET_REPLACE", IPPROTO_IP, 64),
    ("IPT_SO_SET_ADD_COUNTERS", IPPROTO_IP, 65),
    ("ARPT_SO_SET_REPLACE", IPPROTO_IP, 96),
    ("ARPT_SO_SET_ADD_COUNTERS", IPPROTO_IP, 97),
    ("EBT_SO_SET_ENTRIES", IPPROTO_IP, 128),
    ("EBT_SO_SET_COUNTERS", IPPROTO_IP, 129),
    ("IP_XFRM_POLICY", IPPROTO_IP, 17),
    ("IP6T_SO_SET_REPLACE", IPPROTO_IPV6, 64),
    ("IP6T_SO_SET_ADD_COUNTERS", IPPROTO_IPV6, 65),
    ("IPV6_XFRM_POLICY", IPPROTO_IPV6, 35),
)

# Legacy netfilter getsockopt() options blocked on AF_INET/AF_INET6 sockets (#353).
BLOCKED_GETSOCKOPT_OPTIONS: tuple[tuple[str, int, int], ...] = (
    ("IPT_SO_GET_INFO", IPPROTO_IP, 64),
    ("IPT_SO_GET_ENTRIES", IPPROTO_IP, 65),
    ("IPT_SO_GET_REVISION_MATCH", IPPROTO_IP, 66),
    ("IPT_SO_GET_REVISION_TARGET", IPPROTO_IP, 67),
    ("ARPT_SO_GET_INFO", IPPROTO_IP, 96),
    ("ARPT_SO_GET_ENTRIES", IPPROTO_IP, 97),
    ("ARPT_SO_GET_REVISION_TARGET", IPPROTO_IP, 99),
    ("EBT_SO_GET_INFO", IPPROTO_IP, 128),
    ("EBT_SO_GET_ENTRIES", IPPROTO_IP, 129),
    ("EBT_SO_GET_INIT_INFO", IPPROTO_IP, 130),
    ("EBT_SO_GET_INIT_ENTRIES", IPPROTO_IP, 131),
    ("IP6T_SO_GET_INFO", IPPROTO_IPV6, 64),
    ("IP6T_SO_GET_ENTRIES", IPPROTO_IPV6, 65),
    ("IP6T_SO_GET_REVISION_MATCH", IPPROTO_IPV6, 68),
    ("IP6T_SO_GET_REVISION_TARGET", IPPROTO_IPV6, 69),
)

# Dangerous terminal ioctl request codes blocked on arg 1 of ioctl()
BLOCKED_IOCTL_REQUESTS: tuple[tuple[str, int], ...] = (
    ("TIOCSTI", 0x5412),
    ("TIOCLINUX", 0x541C),
)

# Allowlisted socket() / socketpair() address families (#245).
# Enforced via allowlist-equivalent seccomp range rules covering the entire 64-bit
# argument space (blocking AF_UNSPEC, 3..9, 11..15, and all >= 17 including upper-32-bit
# CVE-2019-10063 register values).
AF_UNIX = 1
AF_INET = 2
AF_INET6 = 10
AF_NETLINK = 16
ALLOWED_SOCKET_FAMILIES: tuple[tuple[str, int], ...] = (
    ("AF_UNIX", AF_UNIX),
    ("AF_INET", AF_INET),
    ("AF_INET6", AF_INET6),
    ("AF_NETLINK", AF_NETLINK),
)

# Allowlisted AF_NETLINK protocols (#198, #215, #245); all others (1..14 and >= 16,
# including upper-32-bit register values) return EPERM even when nested userns is allowed.
ALLOWED_NETLINK_PROTOCOLS: tuple[tuple[str, int], ...] = (
    ("NETLINK_ROUTE", 0),
    ("NETLINK_KOBJECT_UEVENT", 15),
)

# Representative blocked socket() address families (retained for summary/test inspection;
# enforcement uses the complete allowlist above).
BLOCKED_SOCKET_FAMILIES: tuple[tuple[str, int], ...] = (
    ("AF_KEY", 15),
    ("AF_PACKET", 17),
    ("AF_RDS", 21),
    ("AF_CAN", 29),
    ("AF_TIPC", 30),
    ("AF_BLUETOOTH", 31),
    ("AF_ALG", 38),
    ("AF_NFC", 39),
    ("AF_VSOCK", 40),
    ("AF_KCM", 41),
    ("AF_QIPCRTR", 42),
    ("AF_SMC", 43),
    ("AF_XDP", 44),
    ("AF_MCTP", 45),
)

# Representative blocked AF_NETLINK protocols (retained for summary/test inspection;
# enforcement blocks all protocols except ALLOWED_NETLINK_PROTOCOLS).
BLOCKED_NETLINK_PROTOCOLS: tuple[tuple[str, int], ...] = (
    ("NETLINK_USERSOCK", 2),
    ("NETLINK_FIREWALL", 3),
    ("NETLINK_SOCK_DIAG", 4),
    ("NETLINK_NFLOG", 5),
    ("NETLINK_XFRM", 6),
    ("NETLINK_SELINUX", 7),
    ("NETLINK_ISCSI", 8),
    ("NETLINK_AUDIT", 9),
    ("NETLINK_FIB_LOOKUP", 10),
    ("NETLINK_CONNECTOR", 11),
    ("NETLINK_NETFILTER", 12),
    ("NETLINK_IP6_FW", 13),
    ("NETLINK_DNRTMSG", 14),
    ("NETLINK_GENERIC", 16),
    ("NETLINK_SCSITRANSPORT", 18),
    ("NETLINK_ECRYPTFS", 19),
    ("NETLINK_RDMA", 20),
    ("NETLINK_CRYPTO", 21),
    ("NETLINK_SMC", 22),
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

    from bui.core.primitives.distro import detect_distro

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


def _is_unknown_optional_syscall(seccomp, syscall_name: str) -> bool:
    """Return True only if ``syscall_name`` is explicitly optional and unknown to libseccomp."""
    if syscall_name not in _OPTIONAL_UNKNOWN_SYSCALLS:
        return False
    resolve = getattr(seccomp, "resolve_syscall", None)
    arch_cls = getattr(seccomp, "Arch", None)
    native_arch = getattr(arch_cls, "NATIVE", None) if arch_cls is not None else None
    if not callable(resolve) or native_arch is None:
        return False
    try:
        return resolve(native_arch, syscall_name) == -1
    except (OSError, ValueError, TypeError):
        return False


def _resolve_optional_syscall_fallback(syscall_name: str) -> int | None:
    """Return the native numeric syscall fallback for an optional syscall if known (#353)."""
    arch = platform.machine().lower()
    return _OPTIONAL_SYSCALL_NUMERIC_FALLBACKS.get(arch, {}).get(syscall_name)


def build_seccomp_filter(
    blocked: list[str] | None = None,
    *,
    block_arg_filters: bool = True,
    block_userns: bool = False,
):
    """Build and return a configured ``SyscallFilter`` object, or None if unavailable.

    Fails closed by raising ``SeccompError`` if ``ACT_BADARCH``, required
    syscalls, or 32-bit masked argument filters fail to install (#189, #353).
    """
    seccomp = _get_seccomp_module()
    if seccomp is None:
        return None

    if blocked is None:
        blocked = BLOCKED_SYSCALLS

    # Create filter that allows native-architecture syscalls by default
    f = seccomp.SyscallFilter(seccomp.ALLOW)

    # Explicitly enforce BADARCH -> KILL_PROCESS (falling back to KILL if older libseccomp)
    # so 32-bit/compat syscall ABIs terminate the whole process instead of one thread (#319).
    if not (hasattr(seccomp, "Attr") and hasattr(seccomp.Attr, "ACT_BADARCH")):
        raise SeccompError("libseccomp binding lacks Attr.ACT_BADARCH support.")
    badarch_action = getattr(seccomp, "KILL_PROCESS", seccomp.KILL)
    try:
        f.set_attr(seccomp.Attr.ACT_BADARCH, badarch_action)
    except (OSError, ValueError, RuntimeError) as e:
        raise SeccompError(f"Failed to set seccomp ACT_BADARCH: {e}") from e

    # Block specific syscalls with EPERM (fail closed on rule installation errors)
    for syscall_name in blocked:
        if _is_unknown_optional_syscall(seccomp, syscall_name):
            fallback_nr = _resolve_optional_syscall_fallback(syscall_name)
            if fallback_nr is not None:
                try:
                    f.add_rule(seccomp.ERRNO(1), fallback_nr)
                except (OSError, ValueError, RuntimeError) as e:
                    raise SeccompError(
                        f"Failed to install numeric seccomp fallback rule for "
                        f"'{syscall_name}' ({fallback_nr}): {e}"
                    ) from e
                continue
            arch = platform.machine().lower()
            if syscall_name not in _X86_LEGACY_ONLY_SYSCALLS or arch in (
                "x86_64",
                "amd64",
                "i386",
                "i686",
            ):
                log.warning(
                    "Skipping unknown optional seccomp syscall '%s' on %s (no numeric fallback)",
                    syscall_name,
                    platform.machine(),
                )
            continue
        try:
            f.add_rule(seccomp.ERRNO(1), syscall_name)  # EPERM = 1
        except (OSError, ValueError, RuntimeError) as e:
            raise SeccompError(
                f"Failed to install seccomp rule for syscall '{syscall_name}': {e}"
            ) from e

    # Defense-in-depth user-namespace blocking when disable_userns=True (#353).
    if block_userns:
        if not (hasattr(seccomp, "Arg") and hasattr(seccomp, "MASKED_EQ")):
            raise SeccompError("libseccomp binding lacks Arg/MASKED_EQ support for userns blocking.")
        for ns_syscall in USERNS_BLOCKED_SYSCALLS:
            try:
                f.add_rule(seccomp.ERRNO(1), ns_syscall)
            except (OSError, ValueError, RuntimeError) as e:
                raise SeccompError(
                    f"Failed to install seccomp rule for syscall '{ns_syscall}': {e}"
                ) from e
        try:
            f.add_rule(
                seccomp.ERRNO(1),
                "clone",
                seccomp.Arg(0, seccomp.MASKED_EQ, CLONE_NEWUSER, CLONE_NEWUSER),
            )
        except (OSError, ValueError, RuntimeError) as e:
            raise SeccompError(
                f"Failed to install seccomp clone(CLONE_NEWUSER) rule: {e}"
            ) from e

    # Argument-filtered rules using 32-bit MASKED_EQ so upper-32-bit register bits
    # cannot bypass kernel-truncated int/unsigned-int arguments (CVE-2019-10063 class).
    if block_arg_filters:
        if not (
            hasattr(seccomp, "Arg")
            and hasattr(seccomp, "MASKED_EQ")
            and hasattr(seccomp, "EQ")
            and hasattr(seccomp, "LT")
            and hasattr(seccomp, "GT")
            and hasattr(seccomp, "NE")
        ):
            raise SeccompError("libseccomp binding lacks Arg/MASKED_EQ/EQ/LT/GT/NE support.")

        for name, req_code in BLOCKED_IOCTL_REQUESTS:
            try:
                f.add_rule(
                    seccomp.ERRNO(1),
                    "ioctl",
                    seccomp.Arg(1, seccomp.MASKED_EQ, _MASK_32BIT, req_code),
                )
            except (OSError, ValueError, RuntimeError) as e:
                raise SeccompError(f"Failed to install seccomp ioctl({name}) rule: {e}") from e

        # Enforce strict allowlist on socket()/socketpair(): only AF_UNIX (1),
        # AF_INET (2), AF_INET6 (10), and AF_NETLINK (16) with protocol in
        # {NETLINK_ROUTE (0), NETLINK_KOBJECT_UEVENT (15)} are permitted (#245).
        # GT checks cover all values > max including upper-32-bit register values.
        allowed_inet_types = {num for _name, num in ALLOWED_INET_SOCKET_TYPES}
        allowed_inet_protos = {num for _name, num in ALLOWED_INET_PROTOCOLS}
        max_inet_proto = max(allowed_inet_protos)

        for syscall_name in ("socket", "socketpair"):
            try:
                f.add_rule(seccomp.ERRNO(1), syscall_name, seccomp.Arg(0, seccomp.LT, 1))
                for fam in (*range(3, 10), *range(11, 16)):
                    f.add_rule(seccomp.ERRNO(1), syscall_name, seccomp.Arg(0, seccomp.EQ, fam))
                f.add_rule(seccomp.ERRNO(1), syscall_name, seccomp.Arg(0, seccomp.GT, 16))
            except (OSError, ValueError, RuntimeError) as e:
                raise SeccompError(
                    f"Failed to install seccomp {syscall_name} family allowlist rules: {e}"
                ) from e

            try:
                for proto_num in range(1, 15):
                    f.add_rule(
                        seccomp.ERRNO(1),
                        syscall_name,
                        seccomp.Arg(0, seccomp.EQ, AF_NETLINK),
                        seccomp.Arg(2, seccomp.EQ, proto_num),
                    )
                f.add_rule(
                    seccomp.ERRNO(1),
                    syscall_name,
                    seccomp.Arg(0, seccomp.EQ, AF_NETLINK),
                    seccomp.Arg(2, seccomp.GT, 15),
                )
            except (OSError, ValueError, RuntimeError) as e:
                raise SeccompError(
                    f"Failed to install seccomp {syscall_name}(AF_NETLINK) protocol allowlist rules: {e}"
                ) from e

            # Allowlist only SOCK_STREAM (1) and SOCK_DGRAM (2) on AF_INET / AF_INET6
            # (blocking SOCK_RAW, SOCK_RDM, SOCK_SEQPACKET, SOCK_DCCP, SOCK_PACKET (10), etc.
            # while ignoring SOCK_NONBLOCK/SOCK_CLOEXEC flags and keeping AF_NETLINK SOCK_RAW
            # permitted for glibc getifaddrs(), #319, #353).
            try:
                for inet_fam in (AF_INET, AF_INET6):
                    for sock_type in range(16):
                        if sock_type in allowed_inet_types:
                            continue
                        f.add_rule(
                            seccomp.ERRNO(1),
                            syscall_name,
                            seccomp.Arg(0, seccomp.EQ, inet_fam),
                            seccomp.Arg(1, seccomp.MASKED_EQ, _SOCK_TYPE_MASK, sock_type),
                        )
            except (OSError, ValueError, RuntimeError) as e:
                raise SeccompError(
                    f"Failed to install seccomp {syscall_name}(AF_INET*) socket-type allowlist rules: {e}"
                ) from e

            # Allowlist only 0 / ICMP / TCP / UDP / ICMPV6 protocols on AF_INET / AF_INET6
            # (GT max also blocks upper-32-bit spoofed protocol values, #353).
            try:
                for inet_fam in (AF_INET, AF_INET6):
                    for proto_num in range(max_inet_proto):
                        if proto_num in allowed_inet_protos:
                            continue
                        f.add_rule(
                            seccomp.ERRNO(1),
                            syscall_name,
                            seccomp.Arg(0, seccomp.EQ, inet_fam),
                            seccomp.Arg(2, seccomp.EQ, proto_num),
                        )
                    f.add_rule(
                        seccomp.ERRNO(1),
                        syscall_name,
                        seccomp.Arg(0, seccomp.EQ, inet_fam),
                        seccomp.Arg(2, seccomp.GT, max_inet_proto),
                    )
            except (OSError, ValueError, RuntimeError) as e:
                raise SeccompError(
                    f"Failed to install seccomp {syscall_name}(AF_INET*) protocol allowlist rules: {e}"
                ) from e

        # Block legacy netfilter & XFRM setsockopt() table-replacement options (#319).
        for opt_label, level, optname in BLOCKED_SETSOCKOPT_OPTIONS:
            try:
                f.add_rule(
                    seccomp.ERRNO(1),
                    "setsockopt",
                    seccomp.Arg(1, seccomp.MASKED_EQ, _MASK_32BIT, level),
                    seccomp.Arg(2, seccomp.MASKED_EQ, _MASK_32BIT, optname),
                )
            except (OSError, ValueError, RuntimeError) as e:
                raise SeccompError(
                    f"Failed to install seccomp setsockopt({opt_label}) rule: {e}"
                ) from e

        # Block legacy netfilter getsockopt() table-inspection options (#353).
        for opt_label, level, optname in BLOCKED_GETSOCKOPT_OPTIONS:
            try:
                f.add_rule(
                    seccomp.ERRNO(1),
                    "getsockopt",
                    seccomp.Arg(1, seccomp.MASKED_EQ, _MASK_32BIT, level),
                    seccomp.Arg(2, seccomp.MASKED_EQ, _MASK_32BIT, optname),
                )
            except (OSError, ValueError, RuntimeError) as e:
                raise SeccompError(
                    f"Failed to install seccomp getsockopt({opt_label}) rule: {e}"
                ) from e

        # Block execution-domain changes (e.g. ADDR_NO_RANDOMIZE, READ_IMPLIES_EXEC,
        # PER_LINUX32) and upper-32-bit values while still allowing personality(0xffffffff) queries.
        try:
            f.add_rule(
                seccomp.ERRNO(1),
                "personality",
                seccomp.Arg(0, seccomp.NE, _PERSONALITY_QUERY),
            )
        except (OSError, ValueError, RuntimeError) as e:
            raise SeccompError(f"Failed to install seccomp personality rule: {e}") from e

    return f


def generate_seccomp_filter(
    blocked: list[str] | None = None,
    *,
    block_userns: bool = False,
) -> bytes | None:
    """Generate BPF filter bytes for bwrap --seccomp.

    Args:
        blocked: List of syscall names to block. Defaults to BLOCKED_SYSCALLS.
        block_userns: When True, also block ``unshare``, ``setns``, and
            ``clone(CLONE_NEWUSER)`` (#353).

    Returns:
        BPF filter bytes suitable for bwrap --seccomp FD, or None if
        libseccomp is unavailable.
    """
    import os
    import stat
    import tempfile

    from bui.core.net.secrets_handoff import get_private_helpers_dir

    f = build_seccomp_filter(blocked=blocked, block_userns=block_userns)
    if f is None:
        return None

    # Export as BPF program into private helpers dir (never shared /tmp, #372).
    # pyseccomp requires a real file, not BytesIO.
    helpers_dir = get_private_helpers_dir()
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=str(helpers_dir),
            prefix="bui-seccomp-",
            suffix=".bpf",
            delete=False,
        ) as tmp:
            tmp_path = tmp.name
            os.fchmod(tmp.fileno(), 0o600)
            f.export_bpf(tmp)

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(tmp_path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                raise SeccompError(f"Refusing untrusted seccomp temp file: {tmp_path}")
            chunks: list[bytes] = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)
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
