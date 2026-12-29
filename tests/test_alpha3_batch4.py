"""Regression and live tests for alpha3 security batch (#242, #243, #245, #248, #249, #256)."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from bui.core.bwrap import BubblewrapSerializer
from bui.core.compartments import create_compartment, destroy_compartment
from bui.core.desktop.entries import add_desktop_entry, parse_desktop_file
from bui.core.desktop.parser import (
    DesktopEntryError,
    quote_desktop_exec_arg,
    rewrite_desktop_exec,
)
from bui.core.desktop.shims import (
    SHIM_MARKER_PREFIX,
    ShimError,
    _parse_shim_metadata,
    add_shim,
    list_shims,
    render_shim_script,
    resolve_launcher_bin,
    resolve_target_binary,
)
from bui.core.detection import detect_display_server
from bui.core.model import BoundDirectory, OverlayConfig, SandboxConfig
from bui.core.profiles import ProfileValidationError, validate_config
from bui.core.runtime_bindings import RuntimeBindings
from bui.core.seccomp_filter import (
    ALLOWED_NETLINK_PROTOCOLS,
    ALLOWED_SOCKET_FAMILIES,
    check_seccomp,
    generate_seccomp_filter,
)


def _can_run_live_bwrap() -> bool:
    if os.environ.get("BUI_TEST_NETWORK") != "1":
        return False
    if not shutil.which("bwrap"):
        return False
    try:
        res = subprocess.run(
            ["bwrap", "--ro-bind", "/", "/", "--unshare-user", "--", "/bin/true"],
            capture_output=True,
            timeout=5,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class TestShimCommandInjectionAndLauncherPath:
    """#242 (Critical): CLI shim newline command injection + #256 absolute launcher."""

    def test_render_shim_script_rejects_newlines_and_control_chars(self, tmp_path):
        with pytest.raises(ShimError, match="control characters"):
            render_shim_script("dev", "/tmp/a\nid > /tmp/pwned\n#/tool")
        with pytest.raises(ShimError, match="control characters"):
            render_shim_script("dev", "/usr/bin/true", extra_binds=[Path("/tmp/a\nb")])
        with pytest.raises(ShimError, match="control characters"):
            render_shim_script("dev", "/usr/bin/true", extra_env=["FOO=bar\nbaz"])
        with pytest.raises(ShimError, match="control characters"):
            render_shim_script("dev", "/usr/bin/true", launcher_bin="/usr/bin/bui-launch\nid")

    def test_symlink_to_newline_target_is_rejected(self, tmp_path):
        comp_root = tmp_path / "compartments"
        bin_dir = tmp_path / "bin"
        create_compartment("work", policy="ai-cli", base_dir=comp_root)

        evil_dir = tmp_path / "dir\nid > pwned\n#"
        evil_dir.mkdir()
        evil_target = evil_dir / "tool"
        evil_target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        evil_target.chmod(0o755)

        benign_link = tmp_path / "tool"
        benign_link.symlink_to(evil_target)

        with pytest.raises(ShimError, match="control characters"):
            resolve_target_binary(str(benign_link))

        with pytest.raises(ShimError, match="control characters"):
            add_shim("work", str(benign_link), base_dir=comp_root, bin_dir=bin_dir)

    def test_malformed_shim_metadata_does_not_crash_listing_or_destroy(self, tmp_path):
        comp_root = tmp_path / "compartments"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        create_compartment("work", policy="ai-cli", base_dir=comp_root)

        malformed = bin_dir / "broken"
        malformed.write_text(
            f"#!/bin/sh\n{SHIM_MARKER_PREFIX} compartment=work target='unclosed\nid\n",
            encoding="utf-8",
        )
        malformed.chmod(0o755)

        assert _parse_shim_metadata(malformed) is None
        assert list_shims(bin_dir=bin_dir) == []
        destroy_compartment("work", base_dir=comp_root, bin_dir=bin_dir)

    def test_add_shim_embeds_resolved_absolute_launcher_path(self, tmp_path):
        comp_root = tmp_path / "compartments"
        bin_dir = tmp_path / "bin"
        fake_launcher = tmp_path / "opt" / "bui-launch"
        fake_launcher.parent.mkdir()
        fake_launcher.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_launcher.chmod(0o755)

        target_bin = tmp_path / "mytool"
        target_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        target_bin.chmod(0o755)

        create_compartment("work", policy="ai-cli", base_dir=comp_root)
        with patch("bui.core.desktop.shims.shutil.which", return_value=str(fake_launcher)):
            assert resolve_launcher_bin("bui-launch") == str(fake_launcher.resolve())
            shim = add_shim("work", str(target_bin), base_dir=comp_root, bin_dir=bin_dir)

        script = shim.path.read_text(encoding="utf-8")
        assert f"exec {shlex.quote(str(fake_launcher.resolve()))} work --" in script


class TestDesktopIniNewlineInjectionAndX11Scope:
    """#249 (Medium): .desktop INI newline injection + #256 X11 socket scoping."""

    def test_quote_and_rewrite_reject_newlines(self):
        with pytest.raises(DesktopEntryError, match="control/newline"):
            quote_desktop_exec_arg("ok\nExec=/bin/evil")
        with pytest.raises(DesktopEntryError, match="control/newline"):
            quote_desktop_exec_arg("ok\rExec=/bin/evil")
        with pytest.raises(DesktopEntryError, match="control/newline"):
            rewrite_desktop_exec(
                "/usr/bin/app",
                "work",
                extra_binds=[Path("/tmp/safe\nDBusActivatable=true")],
            )

    def test_add_desktop_entry_rejects_newline_in_source_path_and_binds(self, tmp_path):
        comp_root = tmp_path / "compartments"
        apps_dir = tmp_path / "apps"
        icons_dir = tmp_path / "icons"
        sys_apps = tmp_path / "sys-apps"
        sys_apps.mkdir()

        create_compartment("work", policy="browser", base_dir=comp_root)

        bad_desktop = sys_apps / "evil\nExec=id.desktop"
        bad_desktop.write_text(
            "[Desktop Entry]\nType=Application\nName=Evil\nExec=/usr/bin/true\n",
            encoding="utf-8",
        )
        with pytest.raises(DesktopEntryError, match="control/newline"):
            add_desktop_entry(
                "work",
                str(bad_desktop),
                base_dir=comp_root,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
            )

        good_desktop = sys_apps / "good.desktop"
        good_desktop.write_text(
            "[Desktop Entry]\nType=Application\nName=Good\nExec=/usr/bin/true\n",
            encoding="utf-8",
        )
        with pytest.raises(DesktopEntryError, match="control/newline"):
            add_desktop_entry(
                "work",
                str(good_desktop),
                extra_binds=[Path("/tmp/a\nExec=/bin/evil")],
                base_dir=comp_root,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
            )

        fake_launcher = tmp_path / "bui-launch"
        fake_launcher.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_launcher.chmod(0o755)
        with patch("bui.core.desktop.shims.shutil.which", return_value=str(fake_launcher)):
            created = add_desktop_entry(
                "work",
                str(good_desktop),
                base_dir=comp_root,
                applications_dir=apps_dir,
                icons_dir=icons_dir,
            )
        sections = parse_desktop_file(created.path)
        main = dict(sections[0][1])
        assert shlex.split(main["Exec"])[0] == str(fake_launcher.resolve())

    def test_detect_display_server_binds_only_single_x11_socket(self):
        with (
            patch.dict("os.environ", {"DISPLAY": ":2.0"}, clear=True),
            patch("bui.core.detection.get_runtime_dir", return_value=Path("/run/user/1000")),
            patch("bui.core.detection.Path.exists", return_value=True),
        ):
            info = detect_display_server()
        assert info.type == "x11"
        assert "/tmp/.X11-unix/X2" in info.paths
        assert "/tmp/.X11-unix" not in info.paths


class TestOverlayTraversalAndMountShadowing:
    """#243 (Medium): overlay.dest traversal + #248 (High): mount ordering shadowing."""

    @pytest.mark.parametrize("bad_dest", ["/..", "/.", "/a/../b", "relative/path", ""])
    def test_validate_config_rejects_traversal_overlay_dest(self, bad_dest):
        cfg = SandboxConfig(
            command=["true"],
            overlays=[OverlayConfig(source="", dest=bad_dest, mode="persistent")],
        )
        with pytest.raises(ProfileValidationError, match="invalid dest"):
            validate_config(cfg)

    def test_ro_and_empty_tmpfs_binds_under_overlay_emit_after_overlay(self, tmp_path):
        secret_dir = tmp_path / "secret"
        secret_dir.mkdir()
        cfg = SandboxConfig(
            command=["true"],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[
                BoundDirectory(path=secret_dir, dest=Path("/home/sandbox/ro"), readonly=True),
                BoundDirectory(
                    path=Path("/home/sandbox/masked"),
                    dest=Path("/home/sandbox/masked"),
                    empty_tmpfs=True,
                ),
            ],
        )
        args = BubblewrapSerializer(cfg).serialize()

        overlay_idx = None
        for idx in range(len(args) - 1):
            if args[idx] == "--tmpfs" and args[idx + 1] == "/home/sandbox":
                overlay_idx = idx
                break
        assert overlay_idx is not None

        ro_idx = args.index("/home/sandbox/ro")
        mask_idx = args.index("/home/sandbox/masked")
        assert ro_idx > overlay_idx
        assert mask_idx > overlay_idx

    def test_mediated_desktop_sockets_emit_after_user_binds_and_overlays(self, tmp_path):
        cfg = SandboxConfig(
            command=["true"],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[BoundDirectory(path=tmp_path, readonly=True)],
        )
        cfg.desktop.allow_dbus = True
        cfg.desktop.dbus_raw = False
        cfg.desktop.allow_display = True
        cfg.desktop.prefer_wayland = True

        bindings = RuntimeBindings(
            dbus_proxy_socket="/tmp/fake-dbus.sock",
            dbus_sandbox_path="/run/user/1000/bus",
            wayland_security_socket="/tmp/fake-wl.sock",
            wayland_sandbox_path="/run/user/1000/wayland-0",
            wayland_display_name="wayland-0",
            pipewire_security_socket="/tmp/fake-pw.sock",
            pipewire_sandbox_path="/run/user/1000/pipewire-0",
        )
        with patch("bui.core.detection.detect_display_server") as mock_disp:
            from bui.core.detection import DisplayServerInfo

            mock_disp.return_value = DisplayServerInfo(
                type="wayland",
                paths=["/run/user/1000/wayland-0"],
                env_vars=["WAYLAND_DISPLAY", "XDG_RUNTIME_DIR"],
            )
            args = BubblewrapSerializer(cfg).serialize(runtime_bindings=bindings)

        overlay_idx = args.index("/home/sandbox")
        bind_idx = args.index(str(tmp_path))
        dbus_idx = args.index("/tmp/fake-dbus.sock")
        wl_idx = args.index("/tmp/fake-wl.sock")
        pw_idx = args.index("/tmp/fake-pw.sock")
        assert min(dbus_idx, wl_idx, pw_idx) > max(overlay_idx, bind_idx)

    def test_validate_config_rejects_runtime_dir_bind_with_mediated_desktop(self):
        cfg = SandboxConfig(
            command=["true"],
            bound_dirs=[BoundDirectory(path=Path("/run/user/1000"), readonly=True)],
        )
        cfg.desktop.allow_dbus = True
        cfg.desktop.dbus_raw = False
        with patch("bui.core.detection.get_runtime_dir", return_value="/run/user/1000"):
            with pytest.raises(ProfileValidationError, match="raw host runtime sockets"):
                validate_config(cfg)


class TestLiveMountPrecedenceAndSeccompAllowlist:
    """Live bwrap verification for #248 mount precedence and #245 seccomp allowlist."""

    @pytest.mark.skipif(not _can_run_live_bwrap(), reason="requires BUI_TEST_NETWORK=1 and bwrap")
    def test_live_bwrap_ro_and_empty_tmpfs_survive_overlay_and_mediated_sockets_win(
        self, tmp_path
    ):
        ro_src = tmp_path / "ro-src"
        ro_src.mkdir()
        (ro_src / "file.txt").write_text("immutable", encoding="utf-8")

        fake_run = tmp_path / "fake-run"
        fake_run.mkdir()
        (fake_run / "bus").write_text("RAW_HOST_SOCKET", encoding="utf-8")
        mediated_sock = tmp_path / "mediated-bus"
        mediated_sock.write_text("MEDIATED_PROXY_SOCKET", encoding="utf-8")

        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert py_bin

        probe = (
            "from pathlib import Path\n"
            "assert Path('/home/sandbox/ro/file.txt').read_text() == 'immutable'\n"
            "try:\n"
            "    Path('/home/sandbox/ro/file.txt').write_text('pwn')\n"
            "    raise SystemExit('RO bind under overlay became writable!')\n"
            "except OSError:\n"
            "    pass\n"
            "assert list(Path('/home/sandbox/masked').iterdir()) == []\n"
            f"assert Path('{fake_run}/bus').read_text() == 'MEDIATED_PROXY_SOCKET'\n"
        )
        sys_binds = [
            BoundDirectory(path=Path(p), readonly=True)
            for p in ("/usr", "/bin", "/lib", "/lib64")
            if Path(p).exists()
        ]
        cfg = SandboxConfig(
            command=[py_bin, "-c", probe],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[
                *sys_binds,
                BoundDirectory(path=ro_src, dest=Path("/home/sandbox/ro"), readonly=True),
                BoundDirectory(
                    path=Path("/home/sandbox/masked"),
                    dest=Path("/home/sandbox/masked"),
                    empty_tmpfs=True,
                ),
                BoundDirectory(path=fake_run, dest=fake_run, readonly=True),
            ],
        )
        cfg.network.share_net = False
        cfg.desktop.allow_dbus = True
        cfg.desktop.dbus_raw = False
        bindings = RuntimeBindings(
            dbus_proxy_socket=str(mediated_sock),
            dbus_sandbox_path=f"{fake_run}/bus",
        )
        cmd = BubblewrapSerializer(cfg).serialize(runtime_bindings=bindings)
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        assert res.returncode == 0, f"stdout={res.stdout}\nstderr={res.stderr}"

    @pytest.mark.skipif(
        not _can_run_live_bwrap() or not check_seccomp(),
        reason="requires BUI_TEST_NETWORK=1, bwrap, and libseccomp",
    )
    def test_live_bwrap_seccomp_allowlist_blocks_unlisted_socket_and_netlink_families(
        self, tmp_path
    ):
        assert {num for _n, num in ALLOWED_SOCKET_FAMILIES} == {1, 2, 10, 16}
        assert {num for _n, num in ALLOWED_NETLINK_PROTOCOLS} == {0, 15}

        bpf = generate_seccomp_filter()
        assert bpf is not None
        bpf_path = tmp_path / "seccomp.bpf"
        bpf_path.write_bytes(bpf)

        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert py_bin

        probe = (
            "import ctypes, errno, os, socket\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "# Allowed families & netlink protocols still work\n"
            "for fam, typ, proto in ((1, 1, 0), (2, 1, 0), (10, 1, 0), (16, 2, 0), (16, 2, 15)):\n"
            "    s = socket.socket(fam, typ, proto)\n"
            "    s.close()\n"
            "# Previously unblocked exotic families must return EPERM on socket & socketpair\n"
            "for fam in (0, 3, 15, 17, 24, 26, 28, 31, 33, 39, 41, 42, 43, 45, (1 << 32) | 1, (1 << 32) | 16):\n"
            "    ctypes.set_errno(0)\n"
            "    fd = libc.socket(ctypes.c_ulong(fam), ctypes.c_int(2), ctypes.c_int(0))\n"
            "    err = ctypes.get_errno()\n"
            "    if fd >= 0:\n"
            "        os.close(fd)\n"
            "    assert fd == -1 and err == errno.EPERM, f'socket fam={fam:#x} fd={fd} err={err}'\n"
            "    sv = (ctypes.c_int * 2)(-1, -1)\n"
            "    ctypes.set_errno(0)\n"
            "    rc = libc.socketpair(ctypes.c_ulong(fam), ctypes.c_int(2), ctypes.c_int(0), sv)\n"
            "    err = ctypes.get_errno()\n"
            "    assert rc == -1 and err == errno.EPERM, f'socketpair fam={fam:#x} rc={rc} err={err}'\n"
            "# Previously unblocked netlink protocols must return EPERM\n"
            "for proto in (1, 2, 3, 5, 7, 8, 12, 16, 22, 31, (1 << 32) | 0, (1 << 32) | 15):\n"
            "    ctypes.set_errno(0)\n"
            "    fd = libc.socket(ctypes.c_int(16), ctypes.c_int(2), ctypes.c_ulong(proto))\n"
            "    err = ctypes.get_errno()\n"
            "    if fd >= 0:\n"
            "        os.close(fd)\n"
            "    assert fd == -1 and err == errno.EPERM, f'netlink proto={proto:#x} fd={fd} err={err}'\n"
        )
        with bpf_path.open("rb") as bpf_fp:
            cmd = [
                "bwrap",
                "--ro-bind", "/", "/",
                "--proc", "/proc",
                "--dev", "/dev",
                "--tmpfs", "/tmp",
                "--unshare-user",
                "--unshare-pid",
                "--unshare-net",
                "--cap-drop", "ALL",
                "--seccomp", str(bpf_fp.fileno()),
                "--",
                py_bin, "-c", probe,
            ]
            res = subprocess.run(
                cmd,
                pass_fds=(bpf_fp.fileno(),),
                capture_output=True,
                text=True,
                timeout=15,
            )
        assert res.returncode == 0, f"stdout={res.stdout}\nstderr={res.stderr}"
