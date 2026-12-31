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
