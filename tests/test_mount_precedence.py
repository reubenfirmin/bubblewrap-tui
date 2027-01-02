"""Mount precedence, overlay canonicalization, and seccomp allowlist tests (#243, #245, #248)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from bui.core.bwrap import BubblewrapSerializer
from bui.core.compartments import create_compartment, destroy_compartment
from bui.core.model import BoundDirectory, OverlayConfig, SandboxConfig
from bui.core.profiles import ProfileValidationError, validate_config
from bui.core.runtime_bindings import RuntimeBindings
from bui.core.seccomp_filter import (
    ALLOWED_NETLINK_PROTOCOLS,
    ALLOWED_SOCKET_FAMILIES,
    check_seccomp,
    generate_seccomp_filter,
)
from helpers.procfs import can_run_live_bwrap as _can_run_live_bwrap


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
            with pytest.raises(ProfileValidationError, match="host runtime sockets"):
                validate_config(cfg)
            # Also rejected unconditionally when desktop mediation is OFF (#321)
            cfg.desktop.allow_dbus = False
            with pytest.raises(ProfileValidationError, match="host runtime sockets"):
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


class TestMountValidationAndCanonicalOverlays:
    """#248 & #243: Reject post-overlay /run binds with mediation and non-canonical overlay paths."""

    def test_post_overlay_and_remapped_runtime_dir_binds_rejected_with_mediation(self, tmp_path):
        # BoundDirectory.from_dict() with layer_after_overlays=True MUST still be rejected on /run
        bd_post = BoundDirectory.from_dict({
            "path": "/run",
            "readonly": True,
            "layer_after_overlays": True,
        })
        assert bd_post.internal_system is False
        cfg = SandboxConfig(command=["/bin/true"], bound_dirs=[bd_post])
        cfg.desktop.allow_dbus = True
        cfg.desktop.dbus_raw = False
        with pytest.raises(ProfileValidationError, match="host runtime sockets"):
            validate_config(cfg)

        # Remapped destination targeting /run/user/<uid> also rejected even with layer_after_overlays=True
        src_dir = tmp_path / "host_rt"
        src_dir.mkdir()
        bd_remap = BoundDirectory.from_dict({
            "path": str(src_dir),
            "dest": f"/run/user/{os.getuid()}",
            "readonly": True,
            "layer_after_overlays": True,
        })
        cfg2 = SandboxConfig(command=["/bin/true"], bound_dirs=[bd_remap])
        cfg2.desktop.allow_dbus = True
        cfg2.desktop.dbus_raw = False
        with pytest.raises(ProfileValidationError, match="host runtime sockets"):
            validate_config(cfg2)
        # And rejected on CLI-only policies without desktop mediation (#321)
        cfg2.desktop.allow_dbus = False
        with pytest.raises(ProfileValidationError, match="host runtime sockets"):
            validate_config(cfg2)

        # Even if saved JSON tries to sneak internal_system=True, from_dict ignores it
        bd_sneaky = BoundDirectory.from_dict({
            "path": "/run",
            "readonly": True,
            "layer_after_overlays": True,
            "internal_system": True,
        })
        assert bd_sneaky.internal_system is False

    @pytest.mark.parametrize("bad_dest", ["/alpha//beta", "/alpha/", "//alpha", "///alpha/beta/"])
    def test_non_canonical_overlay_dest_rejected(self, bad_dest):
        cfg = SandboxConfig(
            command=["/bin/true"],
            overlays=[OverlayConfig(source="", dest=bad_dest, mode="persistent")],
        )
        with pytest.raises(ProfileValidationError, match="non-canonical"):
            validate_config(cfg)

    def test_canonical_overlay_dest_accepted_and_root_rejected(self):
        cfg = SandboxConfig(
            command=["/bin/true"],
            overlays=[
                OverlayConfig(source="", dest="/alpha", mode="persistent"),
                OverlayConfig(source="", dest="/alpha/beta", mode="persistent"),
            ],
        )
        validate_config(cfg)

        cfg_root = SandboxConfig(
            command=["/bin/true"],
            overlays=[OverlayConfig(source="", dest="/", mode="persistent")],
        )
        with pytest.raises(ProfileValidationError, match="Blocked:"):
            validate_config(cfg_root)


class TestCanonicalBindDestMountOrder:
    """#248: Non-canonical bind destinations rejected by validate_config & normalized in bwrap ordering."""

    @pytest.mark.parametrize("bad_dest", ["//home/sandbox/ro", "/home/sandbox/../ro"])
    @pytest.mark.parametrize("empty_tmpfs", [False, True])
    def test_validate_config_rejects_noncanonical_bind_dest(self, tmp_path, bad_dest, empty_tmpfs):
        src = tmp_path / "src"
        src.mkdir()
        # BoundDirectory.__post_init__ rejects non-canonical / traversal dest immediately (#356)
        with pytest.raises(ValueError, match="dest"):
            BoundDirectory(
                path=src,
                dest=Path(bad_dest),
                readonly=True,
                empty_tmpfs=empty_tmpfs,
            )
        # Even if mutated post-construction, validate_config() also rejects it
        bd = BoundDirectory(
            path=src,
            dest=Path("/home/sandbox/ro"),
            readonly=True,
            empty_tmpfs=empty_tmpfs,
        )
        object.__setattr__(bd, "dest", Path(bad_dest))
        cfg = SandboxConfig(
            command=["/bin/true"],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[bd],
        )
        with pytest.raises(ProfileValidationError, match="dest"):
            validate_config(cfg)

    @pytest.mark.parametrize("bad_dest", ["//home/sandbox/ro", "/home/sandbox//ro", "/home/sandbox/ro/"])
    def test_from_dict_rejects_noncanonical_bind_dest(self, tmp_path, bad_dest):
        with pytest.raises(ValueError, match="non-canonical dest"):
            BoundDirectory.from_dict({"path": str(tmp_path), "dest": bad_dest, "readonly": True})

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1" or not shutil.which("bwrap"),
        reason="Set BUI_TEST_NETWORK=1 with bwrap to run live #248 double-slash mount order test",
    )
    def test_live_bwrap_double_slash_ro_and_empty_tmpfs_survive_overlay(self, tmp_path):
        ro_src = tmp_path / "ro_src"
        ro_src.mkdir()
        (ro_src / "marker.txt").write_text("VISIBLE_RO\n", encoding="utf-8")

        script = (
            "from pathlib import Path\n"
            "assert Path('/home/sandbox/ro/marker.txt').read_text() == 'VISIBLE_RO\\n'\n"
            "try:\n"
            "    Path('/home/sandbox/ro/escape.txt').write_text('x')\n"
            "    raise SystemExit(2)\n"
            "except OSError:\n"
            "    pass\n"
            "assert list(Path('/home/sandbox/secret').iterdir()) == []\n"
            "try:\n"
            "    Path('/home/sandbox/secret/nope.txt').write_text('x')\n"
            "    raise SystemExit(3)\n"
            "except OSError:\n"
            "    pass\n"
            "Path('/home/sandbox/ok.txt').write_text('ok')\n"
        )
        bd_ro = BoundDirectory(path=ro_src, dest=Path("/home/sandbox/ro"), readonly=True)
        object.__setattr__(bd_ro, "dest", Path("//home/sandbox/ro"))
        bd_sec = BoundDirectory(
            path=Path("/home/sandbox/secret"),
            dest=Path("/home/sandbox/secret"),
            readonly=True,
            empty_tmpfs=True,
        )
        object.__setattr__(bd_sec, "dest", Path("//home/sandbox/secret"))
        cfg = SandboxConfig(
            command=["/usr/bin/python3", "-c", script],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[bd_ro, bd_sec],
        )
        for sys_dir in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
            if Path(sys_dir).exists():
                cfg.bound_dirs.append(BoundDirectory(path=Path(sys_dir), readonly=True))
        cfg.network.share_net = False
        cfg.desktop.allow_dbus = False
        cfg.desktop.allow_display = False
        cfg.desktop.allow_audio = False

        # Defense-in-depth: even if non-canonical dest bypassed construction, serializer rejects/normalizes cleanly
        with pytest.raises(ValueError, match="non-canonical"):
            cfg.build_command()

        # With canonical dest, live bwrap enforces RO and empty_tmpfs survival over overlay
        object.__setattr__(bd_ro, "dest", Path("/home/sandbox/ro"))
        object.__setattr__(bd_sec, "dest", Path("/home/sandbox/secret"))
        res = subprocess.run(cfg.build_command(), text=True, capture_output=True, timeout=20)
        assert res.returncode == 0, res.stdout + res.stderr


class TestProtectedBuiTreeAutoMasking346:
    """#346 (F-04): Auto-mask bui config/state/runtime trees and ~/.local/bin under explicit binds."""

    def test_auto_masks_emitted_for_home_and_xdg_config_binds_including_remapped_dest(
        self, tmp_path, monkeypatch
    ):
        fake_home = tmp_path / "home"
        cfg_bui = fake_home / ".config" / "bui"
        state_bui = fake_home / ".local" / "state" / "bui"
        local_bin = fake_home / ".local" / "bin"
        rt_dir = fake_home / ".run"
        rt_bui = rt_dir / "bui"
        for d in (cfg_bui, state_bui, local_bin, rt_bui):
            d.mkdir(parents=True, mode=0o700)
        rt_dir.chmod(0o700)

        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_home / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(fake_home / ".local" / "state"))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))

        # 1. Explicit $HOME bind with remapped dest -> masks emitted at remapped dest paths
        cfg = SandboxConfig(
            command=["/bin/true"],
            overlays=[OverlayConfig(source="", dest="/host-home", mode="tmpfs")],
            bound_dirs=[
                BoundDirectory(path=fake_home, dest=Path("/host-home"), readonly=False),
            ],
        )
        args = BubblewrapSerializer(cfg).serialize()
        overlay_idx = args.index("/host-home")
        pairs = list(zip(args, args[1:]))
        for rel in (".config/bui", ".local/state/bui", ".local/bin", ".run/bui"):
            expected = f"/host-home/{rel}"
            assert ("--tmpfs", expected) in pairs
            assert ("--remount-ro", expected) in pairs
            assert args.index(expected) > overlay_idx

        # 2. Explicit ~/.config bind (remapped to /cfg) -> masks /cfg/bui
        cfg2 = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[
                BoundDirectory(path=fake_home / ".config", dest=Path("/cfg"), readonly=True),
            ],
        )
        args2 = BubblewrapSerializer(cfg2).serialize()
        pairs2 = list(zip(args2, args2[1:]))
        assert ("--tmpfs", "/cfg/bui") in pairs2
        assert ("--remount-ro", "/cfg/bui") in pairs2

    @pytest.mark.skipif(not _can_run_live_bwrap(), reason="requires BUI_TEST_NETWORK=1 and bwrap")
    @pytest.mark.parametrize("readonly", [True, False])
    def test_live_bwrap_home_bind_masks_bui_secrets_policies_and_local_bin_346(
        self, tmp_path, monkeypatch, readonly
    ):
        """Live (#346): RO and RW $HOME binds (including remapped dest) cannot read other
        compartments' secrets.env or modify ~/.config/bui/policies or ~/.local/bin shims."""
        fake_home = tmp_path / "home346"
        other_comp = fake_home / ".local" / "state" / "bui" / "compartments" / "other"
        policies_dir = fake_home / ".config" / "bui" / "policies"
        local_bin = fake_home / ".local" / "bin"
        other_comp.mkdir(parents=True)
        policies_dir.mkdir(parents=True)
        local_bin.mkdir(parents=True)

        secrets_file = other_comp / "secrets.env"
        secrets_file.write_text("SECRET_TOKEN=super-secret-value\n", encoding="utf-8")
        policy_file = policies_dir / "untrusted.json"
        policy_file.write_text('{"marker": "intact"}\n', encoding="utf-8")
        shim_file = local_bin / "myshim"
        shim_file.write_text("#!/bin/sh\necho real-shim\n", encoding="utf-8")
        normal_file = fake_home / "notes.txt"
        normal_file.write_text("hello-home\n", encoding="utf-8")

        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_home / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(fake_home / ".local" / "state"))

        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert py_bin

        probe = (
            "import errno, os\n"
            "from pathlib import Path\n"
            f"roots = [Path({str(fake_home)!r}), Path('/remapped-home')]\n"
            "for root in roots:\n"
            "    assert (root / 'notes.txt').read_text() == 'hello-home\\n'\n"
            "    # Other compartment secrets must be completely hidden (masked by empty RO tmpfs)\n"
            "    assert not (root / '.local/state/bui/compartments/other/secrets.env').exists()\n"
            "    assert list((root / '.local/state/bui').iterdir()) == []\n"
            "    # Policies and ~/.local/bin shims must be hidden AND unmodifiable\n"
            "    assert list((root / '.config/bui').iterdir()) == []\n"
            "    assert list((root / '.local/bin').iterdir()) == []\n"
            "    for target in (\n"
            "        root / '.config/bui/pwned.json',\n"
            "        root / '.local/state/bui/pwned',\n"
            "        root / '.local/bin/sudo',\n"
            "    ):\n"
            "        try:\n"
            "            target.write_text('pwn')\n"
            "            raise SystemExit(f'Writable masked path: {target}')\n"
            "        except OSError:\n"
            "            pass\n"
            "    # Intermediate ancestor dirs MUST be anchored so parent rename fails EBUSY/EROFS (#346)\n"
            "    for anc in (root / '.config', root / '.local', root / '.local/state'):\n"
            "        try:\n"
            "            os.rename(anc, anc.with_name(anc.name + '.moved'))\n"
            "            raise SystemExit(f'Parent rename bypassed auto-mask: {anc}')\n"
            "        except OSError as e:\n"
            "            assert e.errno in (errno.EBUSY, errno.EROFS, errno.EXDEV), (\n"
            "                f'Unexpected errno for {anc}: {e}'\n"
            "            )\n"
        )

        sys_binds = [
            BoundDirectory(path=Path(p), readonly=True)
            for p in ("/usr", "/bin", "/lib", "/lib64", "/sbin")
            if Path(p).exists()
        ]
        cfg = SandboxConfig(
            command=[py_bin, "-c", probe],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[
                *sys_binds,
                BoundDirectory(path=fake_home, readonly=readonly),
                BoundDirectory(path=fake_home, dest=Path("/remapped-home"), readonly=readonly),
            ],
        )
        cfg.network.share_net = False
        cfg.desktop.allow_dbus = False
        cfg.desktop.allow_display = False
        cfg.desktop.allow_audio = False

        res = subprocess.run(cfg.build_command(), capture_output=True, text=True, timeout=20)
        assert res.returncode == 0, f"stdout={res.stdout}\nstderr={res.stderr}"
        # Host files untouched
        assert secrets_file.read_text(encoding="utf-8") == "SECRET_TOKEN=super-secret-value\n"
        assert policy_file.read_text(encoding="utf-8") == '{"marker": "intact"}\n'
        assert shim_file.read_text(encoding="utf-8") == "#!/bin/sh\necho real-shim\n"

    @pytest.mark.skipif(not _can_run_live_bwrap(), reason="requires unprivileged bubblewrap user namespaces")
    def test_live_bwrap_home_auto_masks_preserve_nested_overlays_order_and_symlinks_346(
        self, tmp_path, monkeypatch
    ):
        """Live (#346): RW $HOME auto-mask anchors never shadow nested overlays/remapped RW binds,
        still anchor when narrower binds precede $HOME or layer_after_overlays=True, and handle
        symlinked leaf/ancestor protected trees without crashing bwrap or allowing unlink bypasses."""
        sys_binds = [
            BoundDirectory(path=Path(p), readonly=True)
            for p in ("/usr", "/bin", "/lib", "/lib64", "/sbin")
            if Path(p).exists()
        ]
        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert py_bin

        # Case 1: RW $HOME + nested tmpfs overlay under ~/.config/secret-app + remapped RW bind
        #         under ~/.config/custom + narrower ~/.local/bin BEFORE $HOME + pre-existing empty_tmpfs.
        home1 = tmp_path / "home1"
        (home1 / ".config" / "bui" / "policies").mkdir(parents=True)
        (home1 / ".config" / "secret-app").mkdir(parents=True)
        (home1 / ".config" / "custom").mkdir(parents=True)
        (home1 / ".local" / "bin").mkdir(parents=True)
        (home1 / ".local" / "state" / "bui").mkdir(parents=True)
        (home1 / ".config" / "bui" / "policies" / "p.json").write_text("secret", encoding="utf-8")
        (home1 / ".config" / "secret-app" / "host.txt").write_text("host-secret", encoding="utf-8")
        (home1 / ".config" / "custom" / "orig.txt").write_text("orig", encoding="utf-8")
        alt_custom = tmp_path / "alt-custom"
        alt_custom.mkdir()
        (alt_custom / "remapped.txt").write_text("remapped-ok", encoding="utf-8")

        monkeypatch.setenv("HOME", str(home1))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home1 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home1 / ".local" / "state"))

        probe1 = (
            "import errno, os\n"
            "from pathlib import Path\n"
            f"h = Path({str(home1)!r})\n"
            "# Nested tmpfs overlay under ~/.config/secret-app MUST NOT be shadowed by ~/.config anchor\n"
            "assert not (h / '.config/secret-app/host.txt').exists()\n"
            "(h / '.config/secret-app/in-tmpfs.txt').write_text('ephemeral')\n"
            "# Pre-overlay remapped RW bind under ~/.config/custom MUST NOT be shadowed\n"
            "assert (h / '.config/custom/remapped.txt').read_text() == 'remapped-ok'\n"
            "(h / '.config/custom/written.txt').write_text('yes')\n"
            "# Narrower ~/.local/bin BEFORE $HOME MUST STILL anchor ~/.local against rename\n"
            "for anc in (h / '.config', h / '.local', h / '.local/state'):\n"
            "    try:\n"
            "        os.rename(anc, anc.with_name(anc.name + '.mv'))\n"
            "        raise SystemExit(f'Rename bypassed anchor: {anc}')\n"
            "    except OSError as e:\n"
            "        assert e.errno in (errno.EBUSY, errno.EROFS, errno.EXDEV)\n"
            "assert list((h / '.config/bui').iterdir()) == []\n"
            "assert list((h / '.local/bin').iterdir()) == []\n"
        )
        cfg1 = SandboxConfig(
            command=[py_bin, "-c", probe1],
            overlays=[
                OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs"),
                OverlayConfig(source="", dest=str(home1 / ".config" / "secret-app"), mode="tmpfs"),
            ],
            bound_dirs=[
                *sys_binds,
                BoundDirectory(path=home1 / ".local" / "bin", readonly=False),
                BoundDirectory(path=home1, readonly=False),
                BoundDirectory(path=alt_custom, dest=home1 / ".config" / "custom", readonly=False),
                BoundDirectory(
                    path=home1 / ".config" / "bui",
                    dest=home1 / ".config" / "bui",
                    readonly=True,
                    empty_tmpfs=True,
                    layer_after_overlays=True,
                ),
            ],
        )
        cfg1.network.share_net = False
        cfg1.desktop.allow_dbus = False
        cfg1.desktop.allow_display = False
        cfg1.desktop.allow_audio = False
        res1 = subprocess.run(cfg1.build_command(), capture_output=True, text=True, timeout=20)
        assert res1.returncode == 0, f"case1 stdout={res1.stdout}\nstderr={res1.stderr}"
        assert not (home1 / ".config" / "secret-app" / "in-tmpfs.txt").exists()
        assert (alt_custom / "written.txt").read_text(encoding="utf-8") == "yes"

        # Case 2: Post-overlay RW $HOME bind (layer_after_overlays=True) over dest=$HOME tmpfs overlay
        probe2 = (
            "import errno, os\n"
            "from pathlib import Path\n"
            f"h = Path({str(home1)!r})\n"
            "for anc in (h / '.config', h / '.local'):\n"
            "    try:\n"
            "        os.rename(anc, anc.with_name(anc.name + '.mv'))\n"
            "        raise SystemExit(f'Post-overlay RW rename bypass: {anc}')\n"
            "    except OSError as e:\n"
            "        assert e.errno in (errno.EBUSY, errno.EROFS, errno.EXDEV)\n"
        )
        cfg2 = SandboxConfig(
            command=[py_bin, "-c", probe2],
            overlays=[OverlayConfig(source="", dest=str(home1), mode="tmpfs")],
            bound_dirs=[
                *sys_binds,
                BoundDirectory(path=home1, readonly=False, layer_after_overlays=True),
            ],
        )
        cfg2.network.share_net = False
        cfg2.desktop.allow_dbus = False
        cfg2.desktop.allow_display = False
        cfg2.desktop.allow_audio = False
        res2 = subprocess.run(cfg2.build_command(), capture_output=True, text=True, timeout=20)
        assert res2.returncode == 0, f"case2 stdout={res2.stdout}\nstderr={res2.stderr}"

        # Case 3: Symlinked leaf (~/.config/bui -> ~/dotfiles/bui) AND symlinked ancestor
        #         (~/.local/state -> ~/dotfiles/state), PLUS nested user tmpfs overlay,
        #         pre-overlay empty_tmpfs mask, and pre-overlay remapped RW bind under ~/.config/*
        #         MUST ALL remain intact (RO parent guard must NOT shadow them, #346 pass 3).
        home3 = tmp_path / "home3"
        (home3 / "dotfiles" / "bui" / "policies").mkdir(parents=True)
        (home3 / "dotfiles" / "bui" / "policies" / "p.json").write_text("secret", encoding="utf-8")
        (home3 / "dotfiles" / "state" / "bui").mkdir(parents=True)
        (home3 / "dotfiles" / "state" / "bui" / "secrets.env").write_text("K=V\n", encoding="utf-8")
        (home3 / ".config" / "secret-app").mkdir(parents=True)
        (home3 / ".config" / "secret-app" / "token.txt").write_text("HOST_OV_SECRET", encoding="utf-8")
        (home3 / ".config" / "secret-mask").mkdir(parents=True)
        (home3 / ".config" / "secret-mask" / "creds.txt").write_text("HOST_MASK_SECRET", encoding="utf-8")
        (home3 / ".config" / "remapped-rw").mkdir(parents=True)
        alt_rw3 = tmp_path / "alt_rw3"
        alt_rw3.mkdir()
        (alt_rw3 / "marker.txt").write_text("from-alt3", encoding="utf-8")
        (home3 / ".config" / "bui").symlink_to(home3 / "dotfiles" / "bui")
        (home3 / ".local" / "bin").mkdir(parents=True)
        (home3 / ".local" / "state").symlink_to(home3 / "dotfiles" / "state")
        (home3 / "notes.txt").write_text("ok", encoding="utf-8")

        monkeypatch.setenv("HOME", str(home3))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home3 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home3 / ".local" / "state"))

        probe3 = (
            "import errno, os\n"
            "from pathlib import Path\n"
            f"h = Path({str(home3)!r})\n"
            "# Resolved targets MUST be masked empty RO tmpfs\n"
            "assert list((h / 'dotfiles/bui').iterdir()) == []\n"
            "assert list((h / 'dotfiles/state/bui').iterdir()) == []\n"
            "assert list((h / '.config/bui').iterdir()) == []\n"
            "# Nested tmpfs overlay & pre-overlay empty_tmpfs mask under ~/.config MUST NOT be shadowed\n"
            "assert not (h / '.config/secret-app/token.txt').exists()\n"
            "assert list((h / '.config/secret-mask').iterdir()) == []\n"
            "# Pre-overlay remapped RW bind under ~/.config MUST remain writable\n"
            "assert (h / '.config/remapped-rw/marker.txt').read_text() == 'from-alt3'\n"
            "(h / '.config/remapped-rw/wrote.txt').write_text('ok3')\n"
            "# Unlinking symlinked leaf or symlinked ancestor MUST fail EROFS\n"
            "for sym in (h / '.config/bui', h / '.local/state'):\n"
            "    try:\n"
            "        os.unlink(sym)\n"
            "        raise SystemExit(f'Symlink unlinked: {sym}')\n"
            "    except OSError as e:\n"
            "        assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM)\n"
            "# Normal home file remains writable\n"
            "(h / 'notes.txt').write_text('updated')\n"
        )
        cfg3 = SandboxConfig(
            command=[py_bin, "-c", probe3],
            overlays=[
                OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs"),
                OverlayConfig(source="", dest=str(home3 / ".config" / "secret-app"), mode="tmpfs"),
            ],
            bound_dirs=[
                *sys_binds,
                BoundDirectory(path=home3, readonly=False),
                BoundDirectory(path=home3 / ".config" / "secret-mask", readonly=True, empty_tmpfs=True),
                BoundDirectory(path=alt_rw3, dest=home3 / ".config" / "remapped-rw", readonly=False),
            ],
        )
        cfg3.network.share_net = False
        cfg3.desktop.allow_dbus = False
        cfg3.desktop.allow_display = False
        cfg3.desktop.allow_audio = False
        res3 = subprocess.run(cfg3.build_command(), capture_output=True, text=True, timeout=20)
        assert res3.returncode == 0, f"case3 stdout={res3.stdout}\nstderr={res3.stderr}"
        assert (home3 / "notes.txt").read_text(encoding="utf-8") == "updated"
        assert (alt_rw3 / "wrote.txt").read_text(encoding="utf-8") == "ok3"

        # Case 4: Depth-1 symlinked ancestor (~/.config -> ~/dotfiles/config) MUST NOT crash bwrap
        #         with ENOTDIR/EINVAL, MUST mask ~/dotfiles/config/bui, MUST block unlink(~/.config),
        #         AND MUST NOT shadow user overlays (~/.ssh) or pre-overlay empty_tmpfs masks (~/.aws) (#346 pass 3).
        home4 = tmp_path / "home4"
        (home4 / "dotfiles" / "config" / "bui").mkdir(parents=True)
        (home4 / "dotfiles" / "config" / "bui" / "p.json").write_text("secret", encoding="utf-8")
        (home4 / ".ssh").mkdir(parents=True)
        (home4 / ".ssh" / "id_ed25519").write_text("HOST_SSH_KEY", encoding="utf-8")
        (home4 / ".aws").mkdir(parents=True)
        (home4 / ".aws" / "credentials").write_text("HOST_AWS_KEY", encoding="utf-8")
        (home4 / ".local" / "bin").mkdir(parents=True)
        (home4 / ".local" / "state" / "bui").mkdir(parents=True)
        (home4 / ".config").symlink_to(home4 / "dotfiles" / "config")

        monkeypatch.setenv("HOME", str(home4))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home4 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home4 / ".local" / "state"))

        probe4 = (
            "import errno, os\n"
            "from pathlib import Path\n"
            f"h = Path({str(home4)!r})\n"
            "assert list((h / 'dotfiles/config/bui').iterdir()) == []\n"
            "assert list((h / '.config/bui').iterdir()) == []\n"
            "assert not (h / '.ssh/id_ed25519').exists()\n"
            "assert list((h / '.aws').iterdir()) == []\n"
            "try:\n"
            "    os.unlink(h / '.config')\n"
            "    raise SystemExit('Depth-1 symlinked ancestor ~/.config was unlinked')\n"
            "except OSError as e:\n"
            "    assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM)\n"
        )
        cfg4 = SandboxConfig(
            command=[py_bin, "-c", probe4],
            overlays=[
                OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs"),
                OverlayConfig(source="", dest=str(home4 / ".ssh"), mode="tmpfs"),
            ],
            bound_dirs=[
                *sys_binds,
                BoundDirectory(path=home4, readonly=False),
                BoundDirectory(path=home4 / ".aws", readonly=True, empty_tmpfs=True),
            ],
        )
        cfg4.network.share_net = False
        cfg4.desktop.allow_dbus = False
        cfg4.desktop.allow_display = False
        cfg4.desktop.allow_audio = False
        res4 = subprocess.run(cfg4.build_command(), capture_output=True, text=True, timeout=20)
        assert res4.returncode == 0, f"case4 stdout={res4.stdout}\nstderr={res4.stderr}"

        # Case 5: Multi-hop symlink (~/.config/bui -> ../sub/link1 -> ../dotfiles/bui)
        #         MUST guard intermediate symlink hop (sub/link1 cannot be unlinked), keep $HOME
        #         writable, and mask final target ~/dotfiles/bui (#346 pass 3).
        home5 = tmp_path / "home5"
        (home5 / "dotfiles" / "bui").mkdir(parents=True)
        (home5 / "dotfiles" / "bui" / "policy.json").write_text("secret5", encoding="utf-8")
        (home5 / "sub").mkdir(parents=True)
        (home5 / "sub" / "link1").symlink_to("../dotfiles/bui")
        (home5 / ".config").mkdir(parents=True)
        (home5 / ".config" / "bui").symlink_to("../sub/link1")
        (home5 / ".local" / "bin").mkdir(parents=True)
        (home5 / ".local" / "state" / "bui").mkdir(parents=True)
        (home5 / "home-note.txt").write_text("orig5", encoding="utf-8")

        monkeypatch.setenv("HOME", str(home5))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home5 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home5 / ".local" / "state"))

        probe5 = (
            "import errno, os\n"
            "from pathlib import Path\n"
            f"h = Path({str(home5)!r})\n"
            "assert list((h / 'dotfiles/bui').iterdir()) == []\n"
            "assert list((h / '.config/bui').iterdir()) == []\n"
            "for sym in (h / '.config/bui', h / 'sub/link1'):\n"
            "    try:\n"
            "        os.unlink(sym)\n"
            "        raise SystemExit(f'Multi-hop symlink unlinked: {sym}')\n"
            "    except OSError as e:\n"
            "        assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM)\n"
            "(h / 'home-note.txt').write_text('updated5')\n"
        )
        cfg5 = SandboxConfig(
            command=[py_bin, "-c", probe5],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[*sys_binds, BoundDirectory(path=home5, readonly=False)],
        )
        cfg5.network.share_net = False
        cfg5.desktop.allow_dbus = False
        cfg5.desktop.allow_display = False
        cfg5.desktop.allow_audio = False
        res5 = subprocess.run(cfg5.build_command(), capture_output=True, text=True, timeout=20)
        assert res5.returncode == 0, f"case5 stdout={res5.stdout}\nstderr={res5.stderr}"
        assert (home5 / "home-note.txt").read_text(encoding="utf-8") == "updated5"

        # Case 6: Read-only $HOME with symlinked ancestor pointing OUTSIDE $HOME
        #         (~/.config -> /outside/config where /outside/config/bui exists on host)
        #         MUST NOT crash bwrap with EROFS/ENOENT (#346 pass 3).
        outside6 = tmp_path / "outside6" / "config"
        (outside6 / "bui").mkdir(parents=True)
        (outside6 / "bui" / "secret.json").write_text("ext", encoding="utf-8")
        home6 = tmp_path / "home6"
        home6.mkdir()
        (home6 / ".config").symlink_to(outside6)
        (home6 / ".local" / "bin").mkdir(parents=True)
        (home6 / ".local" / "state" / "bui").mkdir(parents=True)
        (home6 / "hello.txt").write_text("ro-home-ok", encoding="utf-8")

        monkeypatch.setenv("HOME", str(home6))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home6 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home6 / ".local" / "state"))

        probe6 = (
            "from pathlib import Path\n"
            f"h = Path({str(home6)!r})\n"
            "assert (h / 'hello.txt').read_text() == 'ro-home-ok'\n"
            "assert not (h / '.config/bui/secret.json').exists()\n"
        )
        cfg6 = SandboxConfig(
            command=[py_bin, "-c", probe6],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[*sys_binds, BoundDirectory(path=home6, readonly=True)],
        )
        cfg6.network.share_net = False
        cfg6.desktop.allow_dbus = False
        cfg6.desktop.allow_display = False
        cfg6.desktop.allow_audio = False
        res6 = subprocess.run(cfg6.build_command(), capture_output=True, text=True, timeout=20)
        assert res6.returncode == 0, f"case6 stdout={res6.stdout}\nstderr={res6.stderr}"

        # Case 7: Missing protected targets beneath RO parent guards & explicit user RO subdirs
        #         (a) ~/.config -> ~/dotfiles/config when ~/.local/bin, ~/.local/state/bui, and
        #             ~/dotfiles/config/bui do NOT exist yet; (b) dangling ~/.config -> ~/dangling_cfg;
        #         (c) RW $HOME + explicit user RO ~/.config when ~/.config/bui doesn't exist;
        #         (d) reverse order (~/.local -> ~/dotfiles/local while ~/.config/bui missing)
        #         MUST ALL launch cleanly without bwrap EROFS (#346 pass 4).
        home7a = tmp_path / "home7a"
        (home7a / "dotfiles" / "config").mkdir(parents=True)
        (home7a / ".config").symlink_to(home7a / "dotfiles" / "config")
        (home7a / "ok.txt").write_text("7a", encoding="utf-8")
        monkeypatch.setenv("HOME", str(home7a))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home7a / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home7a / ".local" / "state"))
        cfg7a = SandboxConfig(
            command=[py_bin, "-c", f"from pathlib import Path; assert (Path({str(home7a)!r}) / 'ok.txt').read_text() == '7a'"],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[*sys_binds, BoundDirectory(path=home7a, readonly=False)],
        )
        cfg7a.network.share_net = False
        cfg7a.desktop.allow_dbus = False
        cfg7a.desktop.allow_display = False
        cfg7a.desktop.allow_audio = False
        res7a = subprocess.run(cfg7a.build_command(), capture_output=True, text=True, timeout=20)
        assert res7a.returncode == 0, f"case7a stdout={res7a.stdout}\nstderr={res7a.stderr}"

        home7b = tmp_path / "home7b"
        home7b.mkdir()
        (home7b / ".config").symlink_to(home7b / "dangling_cfg")
        (home7b / "ok.txt").write_text("7b", encoding="utf-8")
        monkeypatch.setenv("HOME", str(home7b))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home7b / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home7b / ".local" / "state"))
        cfg7b = SandboxConfig(
            command=[py_bin, "-c", f"from pathlib import Path; assert (Path({str(home7b)!r}) / 'ok.txt').read_text() == '7b'"],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[*sys_binds, BoundDirectory(path=home7b, readonly=False)],
        )
        cfg7b.network.share_net = False
        cfg7b.desktop.allow_dbus = False
        cfg7b.desktop.allow_display = False
        cfg7b.desktop.allow_audio = False
        res7b = subprocess.run(cfg7b.build_command(), capture_output=True, text=True, timeout=20)
        assert res7b.returncode == 0, f"case7b stdout={res7b.stdout}\nstderr={res7b.stderr}"

        home7c = tmp_path / "home7c"
        (home7c / ".config").mkdir(parents=True)
        (home7c / ".config" / "app.ini").write_text("7c", encoding="utf-8")
        monkeypatch.setenv("HOME", str(home7c))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home7c / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home7c / ".local" / "state"))
        cfg7c = SandboxConfig(
            command=[py_bin, "-c", f"from pathlib import Path; assert (Path({str(home7c)!r}) / '.config/app.ini').read_text() == '7c'"],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[
                *sys_binds,
                BoundDirectory(path=home7c, readonly=False),
                BoundDirectory(path=home7c / ".config", readonly=True),
            ],
        )
        cfg7c.network.share_net = False
        cfg7c.desktop.allow_dbus = False
        cfg7c.desktop.allow_display = False
        cfg7c.desktop.allow_audio = False
        res7c = subprocess.run(cfg7c.build_command(), capture_output=True, text=True, timeout=20)
        assert res7c.returncode == 0, f"case7c stdout={res7c.stdout}\nstderr={res7c.stderr}"

        # Case 8: Symlink loops (~/.config -> .config and ~/.config/bui -> bui) MUST NOT wipe
        #         $HOME or ~/.config, AND symlink/.. traversal MUST mask true POSIX target only,
        #         AND CoW overlay with regular-file ~/.config MUST NOT crash with ENOTDIR (#346 pass 4).
        home8 = tmp_path / "home8"
        home8.mkdir()
        (home8 / ".config").symlink_to(".config")
        (home8 / "keep.txt").write_text("alive8", encoding="utf-8")
        monkeypatch.setenv("HOME", str(home8))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home8 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home8 / ".local" / "state"))
        cfg8 = SandboxConfig(
            command=[py_bin, "-c", f"from pathlib import Path; assert (Path({str(home8)!r}) / 'keep.txt').read_text() == 'alive8'"],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[*sys_binds, BoundDirectory(path=home8, readonly=False)],
        )
        cfg8.network.share_net = False
        cfg8.desktop.allow_dbus = False
        cfg8.desktop.allow_display = False
        cfg8.desktop.allow_audio = False
        res8 = subprocess.run(cfg8.build_command(), capture_output=True, text=True, timeout=20)
        assert res8.returncode == 0, f"case8 stdout={res8.stdout}\nstderr={res8.stderr}"

        home9 = tmp_path / "home9"
        (home9 / "a" / "real_bui").mkdir(parents=True)
        (home9 / "a" / "real_bui" / "user_data.txt").write_text("keep-unrelated", encoding="utf-8")
        (home9 / "other" / "nested").mkdir(parents=True)
        (home9 / "other" / "real_bui").mkdir(parents=True)
        (home9 / "other" / "real_bui" / "secret.json").write_text("TOP_SECRET", encoding="utf-8")
        (home9 / "a" / "link_dir").symlink_to("../other/nested")
        (home9 / ".config").mkdir(parents=True)
        (home9 / ".config" / "bui").symlink_to("../a/link_dir/../real_bui")
        (home9 / ".local" / "bin").mkdir(parents=True)
        (home9 / ".local" / "state" / "bui").mkdir(parents=True)
        monkeypatch.setenv("HOME", str(home9))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home9 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home9 / ".local" / "state"))
        probe9 = (
            "from pathlib import Path\n"
            f"h = Path({str(home9)!r})\n"
            "# True POSIX target ~/other/real_bui MUST be masked\n"
            "assert list((h / 'other/real_bui').iterdir()) == []\n"
            "assert list((h / '.config/bui').iterdir()) == []\n"
            "# Unrelated ~/a/real_bui MUST NOT be masked!\n"
            "assert (h / 'a/real_bui/user_data.txt').read_text() == 'keep-unrelated'\n"
        )
        cfg9 = SandboxConfig(
            command=[py_bin, "-c", probe9],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[*sys_binds, BoundDirectory(path=home9, readonly=False)],
        )
        cfg9.network.share_net = False
        cfg9.desktop.allow_dbus = False
        cfg9.desktop.allow_display = False
        cfg9.desktop.allow_audio = False
        res9 = subprocess.run(cfg9.build_command(), capture_output=True, text=True, timeout=20)
        assert res9.returncode == 0, f"case9 stdout={res9.stdout}\nstderr={res9.stderr}"

        home10 = tmp_path / "home10"
        home10.mkdir()
        (home10 / ".config").write_text("regular-file-not-dir", encoding="utf-8")
        (home10 / "hi.txt").write_text("cow-ok", encoding="utf-8")
        monkeypatch.setenv("HOME", str(home10))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home10 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home10 / ".local" / "state"))
        cfg10 = SandboxConfig(
            command=[py_bin, "-c", f"from pathlib import Path; assert (Path({str(home10)!r}) / 'hi.txt').read_text() == 'cow-ok'"],
            overlays=[
                OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs"),
                OverlayConfig(source=str(home10), dest=str(home10), mode="overlay"),
            ],
            bound_dirs=[*sys_binds],
        )
        cfg10.network.share_net = False
        cfg10.desktop.allow_dbus = False
        cfg10.desktop.allow_display = False
        cfg10.desktop.allow_audio = False
        res10 = subprocess.run(cfg10.build_command(), capture_output=True, text=True, timeout=20)
        assert res10.returncode == 0, f"case10 stdout={res10.stdout}\nstderr={res10.stderr}"

        # Case 11: Pre-overlay empty_tmpfs on ~/.config / ~/.local / ~/.local/state (when host
        #          bui dirs exist) AND remapped RO bind onto ~/.config (where other_cfg/bui does
        #          not exist while host ~/.config/bui exists) MUST launch cleanly without EROFS (#346 pass 5).
        home11 = tmp_path / "home11"
        (home11 / ".config" / "bui").mkdir(parents=True)
        (home11 / ".config" / "bui" / "secret.json").write_text("S11", encoding="utf-8")
        (home11 / ".local" / "bin").mkdir(parents=True)
        (home11 / ".local" / "state" / "bui").mkdir(parents=True)
        (home11 / "ok.txt").write_text("ok11", encoding="utf-8")
        other_cfg11 = tmp_path / "other_cfg11"
        other_cfg11.mkdir()
        (other_cfg11 / "custom.ini").write_text("from-other11", encoding="utf-8")

        monkeypatch.setenv("HOME", str(home11))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home11 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home11 / ".local" / "state"))

        # 11a: Pre-overlay empty_tmpfs on ~/.config and ~/.local alongside RW $HOME
        probe11a = (
            "from pathlib import Path\n"
            f"h = Path({str(home11)!r})\n"
            "assert (h / 'ok.txt').read_text() == 'ok11'\n"
            "assert list((h / '.config').iterdir()) == []\n"
            "assert list((h / '.local').iterdir()) == []\n"
        )
        cfg11a = SandboxConfig(
            command=[py_bin, "-c", probe11a],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[
                *sys_binds,
                BoundDirectory(path=home11, readonly=False),
                BoundDirectory(path=home11 / ".config", readonly=True, empty_tmpfs=True),
                BoundDirectory(path=home11 / ".local", readonly=True, empty_tmpfs=True),
            ],
        )
        cfg11a.network.share_net = False
        cfg11a.desktop.allow_dbus = False
        cfg11a.desktop.allow_display = False
        cfg11a.desktop.allow_audio = False
        res11a = subprocess.run(cfg11a.build_command(), capture_output=True, text=True, timeout=20)
        assert res11a.returncode == 0, f"case11a stdout={res11a.stdout}\nstderr={res11a.stderr}"

        # 11b: RW $HOME + remapped RO bind other_cfg11 -> ~/.config (where other_cfg11/bui is absent)
        probe11b = (
            "from pathlib import Path\n"
            f"h = Path({str(home11)!r})\n"
            "assert (h / '.config/custom.ini').read_text() == 'from-other11'\n"
            "assert not (h / '.config/bui').exists()\n"
        )
        cfg11b = SandboxConfig(
            command=[py_bin, "-c", probe11b],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[
                *sys_binds,
                BoundDirectory(path=home11, readonly=False),
                BoundDirectory(path=other_cfg11, dest=home11 / ".config", readonly=True),
            ],
        )
        cfg11b.network.share_net = False
        cfg11b.desktop.allow_dbus = False
        cfg11b.desktop.allow_display = False
        cfg11b.desktop.allow_audio = False
        res11b = subprocess.run(cfg11b.build_command(), capture_output=True, text=True, timeout=20)
        assert res11b.returncode == 0, f"case11b stdout={res11b.stdout}\nstderr={res11b.stderr}"

        # 11c: RW $HOME shadowed by CoW overlay from different source where other/.config is a
        #      regular file, AND RW $HOME + remapped RW bind where other_rw/bui is a regular file
        #      while host ~/.config/bui is a dir -> MUST NOT crash with ENOTDIR (#346).
        other_home11 = tmp_path / "other_home11"
        other_home11.mkdir()
        (other_home11 / ".config").write_text("file-in-cow-other", encoding="utf-8")
        cfg11c = SandboxConfig(
            command=[py_bin, "-c", f"from pathlib import Path; assert (Path({str(home11)!r})/'.config').read_text() == 'file-in-cow-other'"],
            overlays=[
                OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs"),
                OverlayConfig(source=str(other_home11), dest=str(home11), mode="overlay"),
            ],
            bound_dirs=[*sys_binds, BoundDirectory(path=home11, readonly=False)],
        )
        cfg11c.network.share_net = False
        cfg11c.desktop.allow_dbus = False
        cfg11c.desktop.allow_display = False
        cfg11c.desktop.allow_audio = False
        res11c = subprocess.run(cfg11c.build_command(), capture_output=True, text=True, timeout=20)
        assert res11c.returncode == 0, f"case11c stdout={res11c.stdout}\nstderr={res11c.stderr}"

        other_rw_cfg11 = tmp_path / "other_rw_cfg11"
        other_rw_cfg11.mkdir()
        (other_rw_cfg11 / "bui").write_text("regular-file-bui", encoding="utf-8")
        cfg11d = SandboxConfig(
            command=[py_bin, "-c", f"from pathlib import Path; assert (Path({str(home11)!r})/'.config/bui').read_text() == 'regular-file-bui'"],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[
                *sys_binds,
                BoundDirectory(path=home11, readonly=False),
                BoundDirectory(path=other_rw_cfg11, dest=home11 / ".config", readonly=False),
            ],
        )
        cfg11d.network.share_net = False
        cfg11d.desktop.allow_dbus = False
        cfg11d.desktop.allow_display = False
        cfg11d.desktop.allow_audio = False
        res11d = subprocess.run(cfg11d.build_command(), capture_output=True, text=True, timeout=20)
        assert res11d.returncode == 0, f"case11d stdout={res11d.stdout}\nstderr={res11d.stderr}"

        # 11e: RW $HOME + remapped RO other_local -> ~/.local when host ~/.local/state is a
        #      symlink -> ~/dotfiles/state AND host ~/.local/bin exists: MUST NOT overmount
        #      other_local with host ~/.local (host ~/.local/bin must NOT be exposed!) (#346 pass 6).
        home11e = tmp_path / "home11e"
        (home11e / "dotfiles" / "state" / "bui").mkdir(parents=True)
        (home11e / "dotfiles" / "state" / "bui" / "secret").write_text("S11E", encoding="utf-8")
        (home11e / ".local" / "bin").mkdir(parents=True)
        (home11e / ".local" / "bin" / "host_shim").write_text("HOST_SHIM", encoding="utf-8")
        (home11e / ".local" / "state").symlink_to(home11e / "dotfiles" / "state")
        (home11e / ".config" / "bui").mkdir(parents=True)
        other_local11e = tmp_path / "other_local11e"
        other_local11e.mkdir()
        (other_local11e / "marker.txt").write_text("from-other-local", encoding="utf-8")
        monkeypatch.setenv("HOME", str(home11e))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home11e / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home11e / ".local" / "state"))
        probe11e = (
            "from pathlib import Path\n"
            f"h = Path({str(home11e)!r})\n"
            "assert (h / '.local/marker.txt').read_text() == 'from-other-local'\n"
            "assert not (h / '.local/bin/host_shim').exists()\n"
            "assert list((h / 'dotfiles/state/bui').iterdir()) == []\n"
        )
        cfg11e = SandboxConfig(
            command=[py_bin, "-c", probe11e],
            overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
            bound_dirs=[
                *sys_binds,
                BoundDirectory(path=home11e, readonly=False),
                BoundDirectory(path=other_local11e, dest=home11e / ".local", readonly=True),
            ],
        )
        cfg11e.network.share_net = False
        cfg11e.desktop.allow_dbus = False
        cfg11e.desktop.allow_display = False
        cfg11e.desktop.allow_audio = False
        res11e = subprocess.run(cfg11e.build_command(), capture_output=True, text=True, timeout=20)
        assert res11e.returncode == 0, f"case11e stdout={res11e.stdout}\nstderr={res11e.stderr}"

        # 11f: Post-overlay RW/RO $HOME + pre-overlay remapped RO other_cfg -> ~/.config
        #      (where host ~/.config/bui exists and other_cfg/bui does not) AND same-depth CoW
        #      overlay ~/.config + remapped RO other_cfg -> ~/.config MUST launch cleanly (#346 pass 6).
        for label_11f, cfg11f in (
            (
                "post_rw_home",
                SandboxConfig(
                    command=[py_bin, "-c", f"from pathlib import Path; assert (Path({str(home11)!r})/'.config/custom.ini').read_text() == 'from-other11'"],
                    overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
                    bound_dirs=[
                        *sys_binds,
                        BoundDirectory(path=home11, readonly=False, layer_after_overlays=True),
                        BoundDirectory(path=other_cfg11, dest=home11 / ".config", readonly=True),
                    ],
                ),
            ),
            (
                "post_ro_home",
                SandboxConfig(
                    command=[py_bin, "-c", f"from pathlib import Path; assert (Path({str(home11)!r})/'.config/custom.ini').read_text() == 'from-other11'"],
                    overlays=[OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs")],
                    bound_dirs=[
                        *sys_binds,
                        BoundDirectory(path=home11, readonly=True, layer_after_overlays=True),
                        BoundDirectory(path=other_cfg11, dest=home11 / ".config", readonly=True),
                    ],
                ),
            ),
            (
                "same_depth_cow_config",
                SandboxConfig(
                    command=[py_bin, "-c", f"from pathlib import Path; assert (Path({str(home11)!r})/'.config/custom.ini').read_text() == 'from-other11'"],
                    overlays=[
                        OverlayConfig(source="", dest="/home/sandbox", mode="tmpfs"),
                        OverlayConfig(source=str(home11 / ".config"), dest=str(home11 / ".config"), mode="overlay"),
                    ],
                    bound_dirs=[
                        *sys_binds,
                        BoundDirectory(path=other_cfg11, dest=home11 / ".config", readonly=True),
                    ],
                ),
            ),
        ):
            monkeypatch.setenv("HOME", str(home11))
            monkeypatch.setenv("XDG_CONFIG_HOME", str(home11 / ".config"))
            monkeypatch.setenv("XDG_STATE_HOME", str(home11 / ".local" / "state"))
            cfg11f.network.share_net = False
            cfg11f.desktop.allow_dbus = False
            cfg11f.desktop.allow_display = False
            cfg11f.desktop.allow_audio = False
            res11f = subprocess.run(cfg11f.build_command(), capture_output=True, text=True, timeout=20)
            assert res11f.returncode == 0, f"case11f[{label_11f}] stdout={res11f.stdout}\nstderr={res11f.stderr}"

    def test_ro_parent_guard_phase_multihop_and_ro_symlink_ancestor_346(self, tmp_path, monkeypatch):
        """#346 (pass 3): unit verification of RO parent guard phase ordering, post-overlay RO
        shadowing promotion, multi-hop symlink chain parent guards, and RO symlinked ancestor skip."""
        from bui.core.bwrap import BubblewrapSerializer

        # 1. Symlinked leaf under pre-overlay RW $HOME emits RO parent guard in pre_binds
        #    (BEFORE overlays and deeper pre-overlay empty_tmpfs / remapped RW binds).
        home1 = tmp_path / "u_home1"
        (home1 / "dotfiles" / "bui").mkdir(parents=True)
        (home1 / ".config" / "secret-app").mkdir(parents=True)
        (home1 / ".config" / "secret-mask").mkdir(parents=True)
        (home1 / ".config" / "bui").symlink_to(home1 / "dotfiles" / "bui")
        (home1 / ".local" / "bin").mkdir(parents=True)
        (home1 / ".local" / "state" / "bui").mkdir(parents=True)
        alt_rw = tmp_path / "u_alt_rw"
        alt_rw.mkdir()

        monkeypatch.setenv("HOME", str(home1))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home1 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home1 / ".local" / "state"))

        cfg1 = SandboxConfig(
            command=["true"],
            overlays=[OverlayConfig(source="", dest=str(home1 / ".config" / "secret-app"), mode="tmpfs")],
            bound_dirs=[
                BoundDirectory(path=home1, readonly=False),
                BoundDirectory(path=home1 / ".config" / "secret-mask", readonly=True, empty_tmpfs=True),
                BoundDirectory(path=alt_rw, dest=home1 / ".config" / "remapped-rw", readonly=False),
            ],
        )
        groups1 = dict(BubblewrapSerializer(cfg1).serialize_groups()[0])
        pre1 = groups1.get("pre_binds", [])
        post1 = groups1.get("post_binds", [])
        assert str(home1 / ".config") in pre1
        # Must NOT emit --ro-bind ~/.config in post_binds (which would shadow overlay/masks)
        assert not any(
            post1[i : i + 3] == ["--ro-bind", str(home1 / ".config"), str(home1 / ".config")]
            for i in range(len(post1) - 2)
        )
        # In pre_binds, depth-4 RO ~/.config MUST precede depth-5 secret-mask and remapped-rw
        idx_cfg = pre1.index(str(home1 / ".config"))
        idx_mask = pre1.index(str(home1 / ".config" / "secret-mask"))
        idx_rw = pre1.index(str(home1 / ".config" / "remapped-rw"))
        assert idx_cfg < idx_mask
        assert idx_cfg < idx_rw

        # 2. Post-overlay RW $HOME with symlinked leaf promotes pre-overlay empty_tmpfs past post RO guard
        cfg1_post = SandboxConfig(
            command=["true"],
            bound_dirs=[
                BoundDirectory(path=home1, readonly=False, layer_after_overlays=True),
                BoundDirectory(path=home1 / ".config" / "secret-mask", readonly=True, empty_tmpfs=True),
            ],
        )
        groups1_post = dict(BubblewrapSerializer(cfg1_post).serialize_groups()[0])
        post1_p = groups1_post.get("post_binds", [])
        assert str(home1 / ".config") in post1_p
        assert str(home1 / ".config" / "secret-mask") in post1_p
        assert post1_p.index(str(home1 / ".config")) < post1_p.index(str(home1 / ".config" / "secret-mask"))

        # 3. Multi-hop symlink (~/.config/bui -> ../sub/link1 -> ../dotfiles/bui) guards sub/ too
        home2 = tmp_path / "u_home2"
        (home2 / "dotfiles" / "bui").mkdir(parents=True)
        (home2 / "sub").mkdir(parents=True)
        (home2 / "sub" / "link1").symlink_to("../dotfiles/bui")
        (home2 / ".config").mkdir(parents=True)
        (home2 / ".config" / "bui").symlink_to("../sub/link1")
        (home2 / ".local" / "bin").mkdir(parents=True)
        (home2 / ".local" / "state" / "bui").mkdir(parents=True)
        monkeypatch.setenv("HOME", str(home2))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home2 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home2 / ".local" / "state"))

        cfg2 = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=home2, readonly=False)])
        groups2 = dict(BubblewrapSerializer(cfg2).serialize_groups()[0])
        pre2 = groups2.get("pre_binds", [])
        post2 = groups2.get("post_binds", [])
        assert any(
            pre2[i : i + 3] == ["--ro-bind", str(home2 / "sub"), str(home2 / "sub")]
            for i in range(len(pre2) - 2)
        )
        assert str(home2 / "dotfiles" / "bui") in post2

        # 4. RO $HOME with symlinked ancestor pointing outside $HOME emits NO --tmpfs at ~/.config/bui
        outside = tmp_path / "u_outside" / "config"
        (outside / "bui").mkdir(parents=True)
        home3 = tmp_path / "u_home3"
        home3.mkdir()
        (home3 / ".config").symlink_to(outside)
        (home3 / ".local" / "bin").mkdir(parents=True)
        (home3 / ".local" / "state" / "bui").mkdir(parents=True)
        monkeypatch.setenv("HOME", str(home3))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home3 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home3 / ".local" / "state"))

        cfg3 = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=home3, readonly=True)])
        cmd3 = cfg3.build_command()
        assert str(home3 / ".config" / "bui") not in cmd3

        # 5. Reverse-order depth-1 symlink (~/.local -> ~/dotfiles/local while ~/.config exists
        #    and ~/.config/bui is missing) MUST drop BOTH the missing ~/.config/bui empty_tmpfs
        #    AND the auto-generated RW anchor on ~/.config once $HOME becomes RO (#346 pass 4).
        home4 = tmp_path / "u_home4"
        (home4 / ".config").mkdir(parents=True)
        (home4 / "dotfiles" / "local").mkdir(parents=True)
        (home4 / ".local").symlink_to(home4 / "dotfiles" / "local")
        monkeypatch.setenv("HOME", str(home4))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home4 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home4 / ".local" / "state"))
        cfg4 = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=home4, readonly=False)])
        groups4 = dict(BubblewrapSerializer(cfg4).serialize_groups()[0])
        pre4 = groups4.get("pre_binds", [])
        post4 = groups4.get("post_binds", [])
        assert not any(
            pre4[i : i + 3] == ["--bind", str(home4 / ".config"), str(home4 / ".config")]
            for i in range(len(pre4) - 2)
        )
        assert str(home4 / ".config") not in post4
        assert str(home4 / ".config" / "bui") not in post4

        # 6. Symlink loop (~/.config/bui -> bui) MUST NOT emit --tmpfs ~/.config or crash on RuntimeError
        home5 = tmp_path / "u_home5"
        (home5 / ".config").mkdir(parents=True)
        (home5 / ".config" / "bui").symlink_to("bui")
        monkeypatch.setenv("HOME", str(home5))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home5 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home5 / ".local" / "state"))
        cfg5 = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=home5, readonly=False)])
        groups5 = dict(BubblewrapSerializer(cfg5).serialize_groups()[0])
        post5 = groups5.get("post_binds", [])
        assert not any(
            post5[i : i + 2] == ["--tmpfs", str(home5 / ".config")]
            for i in range(len(post5) - 1)
        )
        assert not any(
            post5[i : i + 2] == ["--tmpfs", str(home5)]
            for i in range(len(post5) - 1)
        )

        # 7. symlink/.. traversal MUST NOT mask unrelated ~/a/real_bui; CoW regular-file ~/.config
        #    MUST NOT emit --tmpfs ~/.config/bui (#346 pass 4).
        home6 = tmp_path / "u_home6"
        (home6 / "a" / "real_bui").mkdir(parents=True)
        (home6 / "other" / "nested").mkdir(parents=True)
        (home6 / "other" / "real_bui").mkdir(parents=True)
        (home6 / "a" / "link_dir").symlink_to("../other/nested")
        (home6 / ".config").mkdir(parents=True)
        (home6 / ".config" / "bui").symlink_to("../a/link_dir/../real_bui")
        monkeypatch.setenv("HOME", str(home6))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home6 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home6 / ".local" / "state"))
        cfg6 = SandboxConfig(command=["true"], bound_dirs=[BoundDirectory(path=home6, readonly=False)])
        cmd6 = cfg6.build_command()
        assert str(home6 / "other" / "real_bui") in cmd6
        assert str(home6 / "a" / "real_bui") not in cmd6

        home7 = tmp_path / "u_home7"
        home7.mkdir()
        (home7 / ".config").write_text("file", encoding="utf-8")
        monkeypatch.setenv("HOME", str(home7))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home7 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home7 / ".local" / "state"))
        cfg7 = SandboxConfig(
            command=["true"],
            overlays=[OverlayConfig(source=str(home7), dest=str(home7), mode="overlay")],
        )
        cmd7 = cfg7.build_command()
        assert str(home7 / ".config" / "bui") not in cmd7

        # 8. Pre-overlay empty_tmpfs on ~/.config / ~/.local / ~/.local/state (under RW, RO, and
        #    CoW $HOME) AND remapped RO bind other_cfg -> ~/.config MUST NOT emit child --tmpfs
        #    masks onto the empty RO tmpfs or shadowed RO dir (#346 pass 5).
        home8 = tmp_path / "u_home8"
        (home8 / ".config" / "bui").mkdir(parents=True)
        (home8 / ".local" / "bin").mkdir(parents=True)
        (home8 / ".local" / "state" / "bui").mkdir(parents=True)
        other_cfg8 = tmp_path / "u_other_cfg8"
        other_cfg8.mkdir()
        monkeypatch.setenv("HOME", str(home8))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home8 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home8 / ".local" / "state"))

        for mode_label, cfg8 in (
            (
                "rw",
                SandboxConfig(
                    command=["true"],
                    bound_dirs=[
                        BoundDirectory(path=home8, readonly=False),
                        BoundDirectory(path=home8 / ".config", readonly=True, empty_tmpfs=True),
                        BoundDirectory(path=home8 / ".local" / "state", readonly=True, empty_tmpfs=True),
                    ],
                ),
            ),
            (
                "ro",
                SandboxConfig(
                    command=["true"],
                    bound_dirs=[
                        BoundDirectory(path=home8, readonly=True),
                        BoundDirectory(path=home8 / ".config", readonly=True, empty_tmpfs=True),
                        BoundDirectory(path=home8 / ".local", readonly=True, empty_tmpfs=True),
                    ],
                ),
            ),
            (
                "cow",
                SandboxConfig(
                    command=["true"],
                    overlays=[OverlayConfig(source=str(home8), dest=str(home8), mode="overlay")],
                    bound_dirs=[
                        BoundDirectory(path=home8 / ".config", readonly=True, empty_tmpfs=True),
                        BoundDirectory(path=home8 / ".local", readonly=True, empty_tmpfs=True),
                    ],
                ),
            ),
        ):
            cmd8 = cfg8.build_command()
            assert str(home8 / ".config" / "bui") not in cmd8, f"{mode_label} emitted ~/.config/bui"
            assert str(home8 / ".local" / "state" / "bui") not in cmd8, f"{mode_label} emitted ~/.local/state/bui"
            if mode_label == "rw":
                # Depth-2 empty_tmpfs ~/.local/state MUST still anchor ~/.local on RW $HOME
                assert str(home8 / ".local") in cmd8

        cfg8_remap = SandboxConfig(
            command=["true"],
            bound_dirs=[
                BoundDirectory(path=home8, readonly=False),
                BoundDirectory(path=other_cfg8, dest=home8 / ".config", readonly=True),
            ],
        )
        cmd8_remap = cfg8_remap.build_command()
        assert str(home8 / ".config" / "bui") not in cmd8_remap

        # 9. #346 pass 6 unit checks:
        # 9a. Remapped RO other_local -> ~/.local with symlinked host ~/.local/state MUST NOT
        #     emit --ro-bind ~/.local ~/.local (which would overmount other_local & expose ~/.local/bin)
        home9 = tmp_path / "u_home9"
        (home9 / "dotfiles" / "state" / "bui").mkdir(parents=True)
        (home9 / ".local" / "bin").mkdir(parents=True)
        (home9 / ".local" / "state").symlink_to(home9 / "dotfiles" / "state")
        (home9 / ".config" / "bui").mkdir(parents=True)
        other_local9 = tmp_path / "u_other_local9"
        other_local9.mkdir()
        monkeypatch.setenv("HOME", str(home9))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home9 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home9 / ".local" / "state"))
        cfg9a = SandboxConfig(
            command=["true"],
            bound_dirs=[
                BoundDirectory(path=home9, readonly=False),
                BoundDirectory(path=other_local9, dest=home9 / ".local", readonly=True),
            ],
        )
        cmd9a = cfg9a.build_command()
        assert not any(
            cmd9a[i : i + 3] == ["--ro-bind", str(home9 / ".local"), str(home9 / ".local")]
            for i in range(len(cmd9a) - 2)
        )
        assert str(home9 / "dotfiles" / "state" / "bui") in cmd9a

        # 9b. Post-overlay RW/RO $HOME + pre-overlay remapped RO other_cfg -> ~/.config AND
        #     same-depth CoW ~/.config + remapped RO other_cfg -> ~/.config MUST NOT emit ~/.config/bui
        monkeypatch.setenv("HOME", str(home8))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(home8 / ".config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(home8 / ".local" / "state"))
        for cfg9b in (
            SandboxConfig(
                command=["true"],
                bound_dirs=[
                    BoundDirectory(path=home8, readonly=False, layer_after_overlays=True),
                    BoundDirectory(path=other_cfg8, dest=home8 / ".config", readonly=True),
                ],
            ),
            SandboxConfig(
                command=["true"],
                bound_dirs=[
                    BoundDirectory(path=home8, readonly=True, layer_after_overlays=True),
                    BoundDirectory(path=other_cfg8, dest=home8 / ".config", readonly=True),
                ],
            ),
            SandboxConfig(
                command=["true"],
                overlays=[OverlayConfig(source=str(home8 / ".config"), dest=str(home8 / ".config"), mode="overlay")],
                bound_dirs=[BoundDirectory(path=other_cfg8, dest=home8 / ".config", readonly=True)],
            ),
        ):
            assert str(home8 / ".config" / "bui") not in cfg9b.build_command()

        # 9c. Leaf pre-overlay empty_tmpfs on ~/.config/bui STILL anchors ~/.config on RW $HOME
        cfg9c = SandboxConfig(
            command=["true"],
            bound_dirs=[
                BoundDirectory(path=home8, readonly=False),
                BoundDirectory(path=home8 / ".config" / "bui", readonly=True, empty_tmpfs=True),
            ],
        )
        groups9c = dict(BubblewrapSerializer(cfg9c).serialize_groups()[0])
        pre9c = groups9c.get("pre_binds", [])
        assert any(
            pre9c[i : i + 3] == ["--bind", str(home8 / ".config"), str(home8 / ".config")]
            for i in range(len(pre9c) - 2)
        )

        # 9d. When remapped RO other_cfg IS XDG_CONFIG_HOME (contains bui/) OR IS get_config_dir()
        #     itself, the protected bui tree IS STILL masked (#346 pass 6).
        alt_xdg_cfg = tmp_path / "u_alt_xdg_cfg"
        (alt_xdg_cfg / "bui").mkdir(parents=True)
        monkeypatch.setenv("XDG_CONFIG_HOME", str(alt_xdg_cfg))
        cfg9d = SandboxConfig(
            command=["true"],
            bound_dirs=[
                BoundDirectory(path=home8, readonly=False),
                BoundDirectory(path=alt_xdg_cfg, dest=home8 / ".config", readonly=True),
            ],
        )
        cmd9d = cfg9d.build_command()
        assert any(
            cmd9d[i : i + 2] == ["--tmpfs", str(home8 / ".config" / "bui")]
            for i in range(len(cmd9d) - 1)
        )
        cfg9d_direct = SandboxConfig(
            command=["true"],
            bound_dirs=[
                BoundDirectory(path=home8, readonly=False),
                BoundDirectory(path=alt_xdg_cfg / "bui", dest=home8 / ".config", readonly=True),
            ],
        )
        cmd9d_direct = cfg9d_direct.build_command()
        assert any(
            cmd9d_direct[i : i + 2] == ["--tmpfs", str(home8 / ".config")]
            for i in range(len(cmd9d_direct) - 1)
        )
