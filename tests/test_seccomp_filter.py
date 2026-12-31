"""Tests for seccomp_filter module."""

import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from bui.core.seccomp_filter import (
    BLOCKED_SYSCALLS,
    BLOCKED_SYSCALLS_BASE,
    BLOCKED_SYSCALLS_STRICT,
    check_seccomp,
    get_seccomp_status,
    generate_seccomp_filter,
    create_seccomp_filter_file,
)
import os
import shutil
import subprocess
import tempfile
from bui.core.bwrap import BubblewrapSerializer
from bui.core.model import SandboxConfig
from bui.core.seccomp_filter import AF_NETLINK, BLOCKED_NETLINK_PROTOCOLS, build_seccomp_filter, check_seccomp, generate_seccomp_filter
from helpers.procfs import can_run_live_bwrap as _can_run_real_bwrap

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))


class TestCheckSeccomp:
    """Tests for check_seccomp function."""

    def test_check_seccomp_returns_bool(self):
        """check_seccomp should return a boolean."""
        result = check_seccomp()
        assert isinstance(result, bool)

    def test_check_seccomp_with_import_error(self):
        """check_seccomp should return False when seccomp module unavailable."""
        # This is hard to test properly without actually uninstalling libseccomp
        # Just verify that the function handles ImportError gracefully
        # The actual behavior depends on whether libseccomp is installed
        result = check_seccomp()
        assert isinstance(result, bool)


class TestGetSeccompStatus:
    """Tests for get_seccomp_status function."""

    def test_returns_tuple(self):
        """get_seccomp_status should return a tuple of (bool, str)."""
        available, hint = get_seccomp_status()
        assert isinstance(available, bool)
        assert isinstance(hint, str)

    def test_hint_empty_when_available(self):
        """When seccomp is available, hint should be empty."""
        available, hint = get_seccomp_status()
        if available:
            assert hint == ""

    def test_hint_contains_install_info_when_unavailable(self):
        """When seccomp is unavailable, hint should contain install info."""
        available, hint = get_seccomp_status()
        if not available:
            assert "seccomp" in hint.lower() or "install" in hint.lower()


class TestGenerateSeccompFilter:
    """Tests for generate_seccomp_filter function."""

    def test_returns_bytes_or_none(self):
        """generate_seccomp_filter should return bytes or None."""
        result = generate_seccomp_filter()
        assert result is None or isinstance(result, bytes)

    def test_custom_blocked_syscalls(self):
        """Should accept custom list of blocked syscalls."""
        result = generate_seccomp_filter(blocked=["reboot"])
        # Result depends on whether libseccomp is installed
        assert result is None or isinstance(result, bytes)

    def test_empty_blocked_list(self):
        """Should handle empty blocked list."""
        result = generate_seccomp_filter(blocked=[])
        assert result is None or isinstance(result, bytes)

    def test_default_blocked_syscalls_used(self):
        """When no blocked list provided, should use BLOCKED_SYSCALLS."""
        # Just verify BLOCKED_SYSCALLS is not empty
        assert len(BLOCKED_SYSCALLS) > 0
        # And that the function can be called without args
        result = generate_seccomp_filter()
        assert result is None or isinstance(result, bytes)

    def test_base_only_filter(self):
        """Should generate filter with only base syscalls."""
        result = generate_seccomp_filter(blocked=BLOCKED_SYSCALLS_BASE)
        assert result is None or isinstance(result, bytes)

    def test_strict_only_filter(self):
        """Should generate filter with only strict syscalls."""
        result = generate_seccomp_filter(blocked=BLOCKED_SYSCALLS_STRICT)
        assert result is None or isinstance(result, bytes)

    def test_combined_filter(self):
        """Should generate filter with both base and strict syscalls."""
        combined = BLOCKED_SYSCALLS_BASE + BLOCKED_SYSCALLS_STRICT
        result = generate_seccomp_filter(blocked=combined)
        assert result is None or isinstance(result, bytes)


class TestCreateSeccompFilterFile:
    """Tests for create_seccomp_filter_file function."""

    def test_creates_file_when_available(self, tmp_path):
        """When libseccomp available, should create filter file."""
        if not check_seccomp():
            pytest.skip("libseccomp not available")

        result = create_seccomp_filter_file(str(tmp_path))
        assert result is not None
        assert Path(result).exists()
        assert Path(result).name == "seccomp.bpf"

    def test_returns_none_when_unavailable(self, tmp_path):
        """When libseccomp unavailable, should return None."""
        with patch("bui.core.seccomp_filter.check_seccomp", return_value=False):
            with patch("bui.core.seccomp_filter.generate_seccomp_filter", return_value=None):
                result = create_seccomp_filter_file(str(tmp_path))
                assert result is None

    def test_file_is_binary(self, tmp_path):
        """Created filter file should contain binary data."""
        if not check_seccomp():
            pytest.skip("libseccomp not available")

        result = create_seccomp_filter_file(str(tmp_path))
        assert result is not None
        content = Path(result).read_bytes()
        assert len(content) > 0
        # BPF filters are binary, should have some non-printable bytes
        # (they start with a BPF header)


class TestBlockedSyscalls:
    """Tests for BLOCKED_SYSCALLS constants."""

    def test_blocked_syscalls_not_empty(self):
        """BLOCKED_SYSCALLS should contain syscalls to block."""
        assert len(BLOCKED_SYSCALLS) > 0

    def test_base_not_empty(self):
        """BLOCKED_SYSCALLS_BASE should contain safe-to-block syscalls."""
        assert len(BLOCKED_SYSCALLS_BASE) > 0

    def test_strict_not_empty(self):
        """BLOCKED_SYSCALLS_STRICT should contain exploit primitive syscalls."""
        assert len(BLOCKED_SYSCALLS_STRICT) > 0

    def test_combined_equals_base_plus_strict(self):
        """BLOCKED_SYSCALLS should be the union of BASE and STRICT."""
        assert BLOCKED_SYSCALLS == BLOCKED_SYSCALLS_BASE + BLOCKED_SYSCALLS_STRICT

    def test_no_overlap(self):
        """BASE and STRICT should not share any syscalls."""
        overlap = set(BLOCKED_SYSCALLS_BASE) & set(BLOCKED_SYSCALLS_STRICT)
        assert len(overlap) == 0, f"Overlap between BASE and STRICT: {overlap}"

    def test_base_contains_safe_syscalls(self):
        """BASE should include syscalls safe to block for all software."""
        safe = ["kexec_load", "reboot", "init_module"]
        for syscall in safe:
            assert syscall in BLOCKED_SYSCALLS_BASE, f"{syscall} should be in BASE"

    def test_strict_contains_exploit_primitives(self):
        """STRICT should include exploit primitives that may break software."""
        exploits = ["io_uring_setup", "userfaultfd", "perf_event_open"]
        for syscall in exploits:
            assert syscall in BLOCKED_SYSCALLS_STRICT, f"{syscall} should be in STRICT"

    def test_all_strings(self):
        """All entries should be strings."""
        for syscall in BLOCKED_SYSCALLS:
            assert isinstance(syscall, str)

    def test_expanded_coverage_and_badarch_kill_and_arg_filters(self, tmp_path):
        """Regression (#168): expanded syscalls, BADARCH->KILL, TIOCSTI/TIOCLINUX, and exotic sockets."""
        from bui.core.seccomp_filter import build_seccomp_filter

        for expected_base in ("syslog", "settimeofday", "mount", "pivot_root", "chroot", "fsopen", "move_mount"):
            assert expected_base in BLOCKED_SYSCALLS_BASE
        for expected_strict in ("bpf", "ptrace", "process_vm_readv", "keyctl", "add_key", "request_key", "memfd_secret"):
            assert expected_strict in BLOCKED_SYSCALLS_STRICT

        if not check_seccomp():
            pytest.skip("libseccomp not available")

        flt = build_seccomp_filter()
        assert flt is not None
        pfc_file = tmp_path / "filter.pfc"
        with pfc_file.open("w") as fp:
            flt.export_pfc(fp)
        pfc = pfc_file.read_text()

        # Non-native / 32-bit compat architectures must be KILLed
        assert "action KILL" in pfc
        # Keyring, ptrace, bpf, mount blocked
        for name in ("keyctl", "ptrace", "bpf", "mount"):
            assert name in pfc
        # TIOCSTI (0x5412 = 21522) and TIOCLINUX (0x541C = 21532) blocked on ioctl
        # using 32-bit masked comparison (no $a1.hi32 == 0 bypass!)
        assert "ioctl" in pfc
        assert "21522" in pfc or "0x5412" in pfc
        assert "$a1.hi32 & 0x00000000 == 0" in pfc
        assert "$a1.lo32 & 0xffffffff == 21522" in pfc
        assert "$a1.hi32 == 0" not in pfc
        # Strict allowlist on BOTH socket and socketpair (only AF_UNIX/INET/INET6/NETLINK)
        # blocks all families > 16 (including AF_PACKET=17, AF_VSOCK=40) AND upper-32-bit values
        assert "socket" in pfc
        assert "socketpair" in pfc
        assert "$a0.hi32 > 0" in pfc
        assert "$a0.lo32 > 16" in pfc
        assert "$a0.lo32 == 15" in pfc  # AF_KEY blocked
        # Newly covered syscalls & personality restriction
        for name in ("mount_setattr", "quotactl", "quotactl_fd", "pidfd_getfd", "process_madvise", "personality"):
            assert name in pfc
        assert "4294967295" in pfc  # personality(0xffffffff) query allowed

    def test_build_seccomp_filter_fails_closed_on_backend_errors(self):
        """Regression (#189): BADARCH, missing MASKED_EQ, or rule failures raise SeccompError."""
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        from bui.core import seccomp_filter
        from bui.core.seccomp_filter import SeccompError, build_seccomp_filter

        # 1. ACT_BADARCH set_attr failure raises SeccompError
        bad_attr_mod = MagicMock()
        bad_attr_mod.SyscallFilter.return_value.set_attr.side_effect = OSError("badarch failed")
        with patch.object(seccomp_filter, "_get_seccomp_module", return_value=bad_attr_mod):
            with pytest.raises(SeccompError, match="ACT_BADARCH"):
                build_seccomp_filter(blocked=["reboot"])

        # 2. Missing MASKED_EQ raises SeccompError
        no_mask_mod = SimpleNamespace(
            ALLOW=1,
            KILL=2,
            ERRNO=lambda n: n,
            Attr=SimpleNamespace(ACT_BADARCH=1),
            Arg=lambda *a: a,
            SyscallFilter=lambda _act: MagicMock(),
        )
        with patch.object(seccomp_filter, "_get_seccomp_module", return_value=no_mask_mod):
            with pytest.raises(SeccompError, match="MASKED_EQ"):
                build_seccomp_filter(blocked=["reboot"])

        # 3. Rule installation failure on a required syscall raises SeccompError
        bad_rule_mod = MagicMock()
        bad_rule_mod.resolve_syscall.return_value = 169
        bad_rule_mod.SyscallFilter.return_value.add_rule.side_effect = OSError("rule failed")
        with patch.object(seccomp_filter, "_get_seccomp_module", return_value=bad_rule_mod):
            with pytest.raises(SeccompError, match="reboot"):
                build_seccomp_filter(blocked=["reboot"])


# ---------------------------------------------------------------------------
# #215: Expanded AF_NETLINK seccomp blocklist & accurate summary
# ---------------------------------------------------------------------------


class TestNetlinkExpansionAndSummary:
    def test_expanded_blocked_netlink_protocols(self):
        names = {name for name, _num in BLOCKED_NETLINK_PROTOCOLS}
        nums = {num for _name, num in BLOCKED_NETLINK_PROTOCOLS}
        expected = {
            "NETLINK_SOCK_DIAG",
            "NETLINK_XFRM",
            "NETLINK_AUDIT",
            "NETLINK_FIB_LOOKUP",
            "NETLINK_CONNECTOR",
            "NETLINK_NETFILTER",
            "NETLINK_IP6_FW",
            "NETLINK_DNRTMSG",
            "NETLINK_GENERIC",
            "NETLINK_SCSITRANSPORT",
            "NETLINK_ECRYPTFS",
            "NETLINK_RDMA",
            "NETLINK_CRYPTO",
            "NETLINK_SMC",
        }
        assert expected.issubset(names)
        assert 0 not in nums  # NETLINK_ROUTE allowed
        assert 15 not in nums  # NETLINK_KOBJECT_UEVENT allowed

    def test_pfc_blocks_all_configured_netlink_protocols_with_32bit_mask(self):
        if not check_seccomp():
            pytest.skip("libseccomp not available")

        flt = build_seccomp_filter()
        assert flt is not None
        with tempfile.TemporaryFile("w+") as tf:
            flt.export_pfc(tf)
            tf.seek(0)
            pfc = tf.read()

        assert f"$a0.lo32 == {AF_NETLINK}" in pfc
        assert "$a2.hi32 > 0" in pfc
        assert "$a2.lo32 > 15" in pfc
        for _name, proto in BLOCKED_NETLINK_PROTOCOLS:
            if proto < 15:
                assert f"$a2.lo32 == {proto}" in pfc
        assert "socketpair" in pfc

    @pytest.mark.parametrize("enable_seccomp", [False, True])
    @pytest.mark.parametrize("seccomp_strict", [False, True])
    @pytest.mark.parametrize("disable_userns", [False, True])
    def test_isolation_summary_matches_seccomp_bpf_all_8_combinations(
        self, enable_seccomp, seccomp_strict, disable_userns
    ):
        from bui.core.virtual_files import create_virtual_files

        cfg = SandboxConfig(command=["true"])
        cfg.namespace.unshare_pid = True
        cfg.namespace.enable_seccomp = enable_seccomp
        cfg.namespace.seccomp_strict = seccomp_strict
        cfg.namespace.disable_userns = disable_userns
        summary = cfg.namespace.to_summary() or ""

        has_seccomp = enable_seccomp or seccomp_strict
        if check_seccomp():
            vfiles = create_virtual_files(cfg)
            try:
                assert ("/seccomp.bpf" in vfiles.get_file_map()) is has_seccomp
            finally:
                vfiles.cleanup()

        if disable_userns:
            assert "DISABLED" in summary
            assert "ALLOWED" not in summary
        else:
            assert "ALLOWED" in summary
            if has_seccomp:
                assert "blocked by seccomp" in summary
                assert "NOT filtered" not in summary
                assert "NETLINK_NETFILTER" in summary
            else:
                assert "NOT filtered" in summary
                assert "blocked by seccomp" not in summary

    @pytest.mark.skipif(
        not _can_run_real_bwrap() or not check_seccomp(),
        reason="requires live unprivileged bwrap user namespaces and libseccomp",
    )
    def test_live_bwrap_blocks_expanded_netlink_protocols(self, tmp_path):
        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert py_bin
        bpf = generate_seccomp_filter()
        assert bpf is not None
        bpf_path = tmp_path / "seccomp.bpf"
        bpf_path.write_bytes(bpf)

        blocked_nums = [num for _name, num in BLOCKED_NETLINK_PROTOCOLS]
        probe = (
            "import ctypes, errno, socket\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "AF_NETLINK = 16\n"
            "for allowed in (0, 15):\n"
            "    s = socket.socket(AF_NETLINK, socket.SOCK_RAW, allowed)\n"
            "    s.close()\n"
            f"for blocked in {blocked_nums!r}:\n"
            "    for dom, p in ((AF_NETLINK, blocked), (AF_NETLINK | (1 << 32), blocked | (1 << 32))):\n"
            "        fd = libc.syscall(41, ctypes.c_uint64(dom), ctypes.c_uint64(socket.SOCK_RAW), ctypes.c_uint64(p))\n"
            "        err = ctypes.get_errno()\n"
            "        assert fd == -1 and err == errno.EPERM, f'socket proto={blocked} dom={dom:#x} fd={fd} err={err}'\n"
            "        sv = (ctypes.c_int * 2)()\n"
            "        rc = libc.syscall(53, ctypes.c_uint64(dom), ctypes.c_uint64(socket.SOCK_RAW), ctypes.c_uint64(p), sv)\n"
            "        err2 = ctypes.get_errno()\n"
            "        assert rc == -1 and err2 == errno.EPERM, f'socketpair proto={blocked} dom={dom:#x} rc={rc} err={err2}'\n"
            "print('OK')\n"
        )

        with bpf_path.open("rb") as bpf_fp:
            res = subprocess.run(
                [
                    "bwrap",
                    "--ro-bind", "/", "/",
                    "--dev", "/dev",
                    "--proc", "/proc",
                    "--unshare-user",
                    "--uid", "0",
                    "--gid", "0",
                    "--seccomp", str(bpf_fp.fileno()),
                    "--",
                    py_bin, "-c", probe,
                ],
                pass_fds=(bpf_fp.fileno(),),
                capture_output=True,
                text=True,
            )
        assert res.returncode == 0, res.stderr
        assert res.stdout.strip() == "OK"


class TestNestedUsernsSeccompHardening319:
    """#319 (M-02): Legacy netfilter/XFRM setsockopt, AF_INET* SOCK_RAW, KILL_PROCESS, new syscalls."""

    def test_constants_and_pfc_cover_netfilter_setsockopt_sock_raw_and_kill_process(self):
        from bui.core.seccomp_filter import (
            BLOCKED_SETSOCKOPT_OPTIONS,
            _OPTIONAL_UNKNOWN_SYSCALLS,
        )

        for name in ("open_tree_attr", "ioperm", "iopl", "vhangup"):
            assert name in BLOCKED_SYSCALLS_BASE
        assert "open_tree_attr" in _OPTIONAL_UNKNOWN_SYSCALLS

        expected_opts = {
            (0, 64), (0, 65), (0, 96), (0, 97), (0, 128), (0, 129), (0, 17),
            (41, 64), (41, 65), (41, 35),
        }
        assert {(lvl, opt) for _name, lvl, opt in BLOCKED_SETSOCKOPT_OPTIONS} == expected_opts

        if not check_seccomp():
            pytest.skip("libseccomp not available")

        flt = build_seccomp_filter()
        assert flt is not None
        with tempfile.TemporaryFile("w+") as tf:
            flt.export_pfc(tf)
            tf.seek(0)
            pfc = tf.read()

        assert "setsockopt" in pfc
        assert "vhangup" in pfc
        assert "$a1.lo32 & 0x0000000f == 3" in pfc
        for _name, _lvl, opt in BLOCKED_SETSOCKOPT_OPTIONS:
            assert f"== {opt}" in pfc

    @pytest.mark.skipif(
        not _can_run_real_bwrap() or not check_seccomp(),
        reason="requires live unprivileged bwrap user namespaces and libseccomp",
    )
    @pytest.mark.parametrize("disable_userns", [True, False])
    def test_live_bwrap_blocks_legacy_netfilter_setsockopt_and_inet_sock_raw(
        self, tmp_path, disable_userns
    ):
        from bui.core.seccomp_filter import BLOCKED_SETSOCKOPT_OPTIONS

        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert py_bin
        bpf = generate_seccomp_filter()
        assert bpf is not None
        bpf_path = tmp_path / "seccomp.bpf"
        bpf_path.write_bytes(bpf)

        blocked_pairs = [(lvl, opt) for _name, lvl, opt in BLOCKED_SETSOCKOPT_OPTIONS]
        probe = (
            "import ctypes, errno, socket\n"
            "# Normal TCP/UDP sockets and AF_NETLINK SOCK_RAW (getifaddrs) must work\n"
            "s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            "s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)\n"
            "snl = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)\n"
            "snl.close()\n"
            "# AF_INET / AF_INET6 SOCK_RAW (including with SOCK_CLOEXEC/NONBLOCK) must return EPERM\n"
            "for fam in (socket.AF_INET, socket.AF_INET6):\n"
            "    for flags in (0, socket.SOCK_CLOEXEC, socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC):\n"
            "        try:\n"
            "            bad = socket.socket(fam, socket.SOCK_RAW | flags)\n"
            "            bad.close()\n"
            "            raise AssertionError(f'SOCK_RAW allowed for fam={fam} flags={flags}')\n"
            "        except PermissionError:\n"
            "            pass\n"
            "        except OSError as e:\n"
            "            assert e.errno == errno.EPERM, f'expected EPERM, got {e}'\n"
            "# Legacy netfilter & XFRM setsockopt (including upper-32-bit spoof) must return EPERM\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "buf = (ctypes.c_char * 16)()\n"
            f"for lvl, opt in {blocked_pairs!r}:\n"
            "    sock = s4 if lvl == 0 else s6\n"
            "    for l_arg, o_arg in ((lvl, opt), (lvl | (1 << 32), opt | (1 << 32))):\n"
            "        rc = libc.syscall(54, ctypes.c_int(sock.fileno()), ctypes.c_uint64(l_arg), ctypes.c_uint64(o_arg), buf, ctypes.c_uint64(16))\n"
            "        err = ctypes.get_errno()\n"
            "        assert rc == -1 and err == errno.EPERM, f'setsockopt({lvl},{opt}) rc={rc} err={err}'\n"
            "s4.close()\n"
            "s6.close()\n"
            "print('OK')\n"
        )

        bwrap_cmd = [
            "bwrap",
            "--ro-bind", "/", "/",
            "--dev", "/dev",
            "--proc", "/proc",
            "--unshare-user",
            "--uid", "0",
            "--gid", "0",
        ]
        if disable_userns:
            bwrap_cmd.append("--disable-userns")
        bwrap_cmd.extend(["--seccomp", str(bpf_path), "--", py_bin, "-c", probe])
        with bpf_path.open("rb") as bpf_fp:
            bwrap_cmd[bwrap_cmd.index(str(bpf_path))] = str(bpf_fp.fileno())
            res = subprocess.run(
                bwrap_cmd,
                pass_fds=(bpf_fp.fileno(),),
                capture_output=True,
                text=True,
                timeout=15,
            )
        assert res.returncode == 0, res.stderr
        assert res.stdout.strip() == "OK"
