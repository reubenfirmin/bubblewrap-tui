"""Regression tests for Alpha2 Batch 3 security fixes (#221, #223, #224)."""

from __future__ import annotations

import array
import os
import socket
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from rich.markup import render as render_markup
from rich.text import Text

from bui.core.bwrap import BubblewrapSerializer, BubblewrapSummarizer
from bui.core.compartments import apply_compartment_to_config, create_compartment, load_compartment
from bui.core.desktop import (
    DesktopEntryError,
    DesktopEntryInfo,
    add_desktop_entry,
    remove_desktop_entry,
)
from bui.core.model import BoundDirectory, OverlayConfig, SandboxConfig
from bui.core.net.control import NetControlClient, NetControlError
from bui.core.net.port_forwarder import _dial_via_net_socket
from bui.core.process_runner import _read_log_snippet
from bui.core.runtime.inspector import InstanceSnapshot, ProcessInfo
from bui.core.runtime.ports import inspect_instance_ports
from bui.core.runtime.registry import RunningInstance
from bui.core.validators import validate_hostname
from bui.manager.inspector_modals import SandboxAppPickerModal
from bui.manager.tabs.apps import AppsTab
from bui.manager.tabs.secrets import SecretsTab


def _open_fd_count() -> int:
    return len(os.listdir("/proc/self/fd"))


def _serve_once(
    sock_path: Path,
    payload_bytes: bytes,
    send_fds: list[int],
) -> tuple[threading.Thread, list[Exception]]:
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(1)
    errors: list[Exception] = []

    def _run() -> None:
        try:
            conn, _ = srv.accept()
            with conn:
                conn.recv(4096)
                ancdata = []
                if send_fds:
                    ancdata.append(
                        (socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", send_fds).tobytes())
                    )
                conn.sendmsg([payload_bytes], ancdata)
        except Exception as exc:
            errors.append(exc)
        finally:
            srv.close()

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return t, errors


def _write_host_desktop(apps_dir: Path, icons_dir: Path, app_id: str = "demo") -> tuple[Path, Path]:
    apps_dir.mkdir(parents=True, exist_ok=True)
    icons_dir.mkdir(parents=True, exist_ok=True)
    icon_file = icons_dir / f"{app_id}.svg"
    icon_file.write_text('<svg xmlns="http://www.w3.org/2000/svg"></svg>', encoding="utf-8")
    desktop_file = apps_dir / f"{app_id}.desktop"
    desktop_file.write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Demo App\n"
        "Comment=Demo comment\n"
        "Exec=/usr/bin/true %U\n"
        f"Icon={icon_file}\n",
        encoding="utf-8",
    )
    return desktop_file, icon_file


# =============================================================================
# #221: Shared CLOEXEC, leak-free SCM_RIGHTS socket receiver
# =============================================================================


class TestScmRightsHardening:
    def test_both_clients_return_non_inheritable_socket(self, tmp_path):
        for label in ("control", "forwarder"):
            sock_path = tmp_path / f"{label}.sock"
            a, b = socket.socketpair()
            try:
                t, errs = _serve_once(sock_path, b'{"ok": true}\n', [b.fileno()])
                if label == "control":
                    got = NetControlClient(sock_path).dial_port(8080, addr="127.0.0.1")
                else:
                    got = _dial_via_net_socket(sock_path, 8080, "127.0.0.1")
                with got:
                    assert got.get_inheritable() is False
                    got.sendall(b"ping")
                    assert a.recv(4) == b"ping"
                t.join(timeout=2.0)
                assert not errs
            finally:
                a.close()
                b.close()

    @pytest.mark.parametrize(
        ("label", "payload", "num_fds"),
        [
            ("malformed_json", b"{not-json\n", 1),
            ("truncated_no_newline", b'{"ok": true}', 1),
            ("error_response", b'{"ok": false, "error": "denied"}\n', 1),
            ("extra_fds", b'{"ok": true}\n', 2),
            ("zero_fds", b'{"ok": true}\n', 0),
        ],
    )
    def test_error_paths_reject_and_never_leak_fds(self, tmp_path, label, payload, num_fds):
        pairs = [socket.socketpair() for _ in range(num_fds)]
        try:
            send_fds = [b.fileno() for _a, b in pairs]
            for client_kind in ("control", "forwarder"):
                sock_path = tmp_path / f"{label}-{client_kind}.sock"
                baseline = _open_fd_count()
                t, errs = _serve_once(sock_path, payload, send_fds)
                if client_kind == "control":
                    with pytest.raises(NetControlError):
                        NetControlClient(sock_path).dial_port(8080, addr="127.0.0.1")
                else:
                    with pytest.raises(OSError):
                        _dial_via_net_socket(sock_path, 8080, "127.0.0.1")
                t.join(timeout=2.0)
                assert not errs
                assert _open_fd_count() == baseline
        finally:
            for a, b in pairs:
                a.close()
                b.close()

    def test_port_forwarder_remains_stdlib_only_under_isolated_mode(self):
        script = Path("src/bui/core/net/port_forwarder.py").resolve()
        res = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                (
                    "import importlib.util, sys; "
                    f"spec = importlib.util.spec_from_file_location('pf', {str(script)!r}); "
                    "mod = importlib.util.module_from_spec(spec); "
                    "sys.modules['pf'] = mod; "
                    "spec.loader.exec_module(mod); "
                    "assert hasattr(mod, 'recv_scm_rights_socket'); "
                    "assert not any(k == 'bui' or k.startswith('bui.') for k in sys.modules)"
                ),
            ],
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, res.stderr


# =============================================================================
# #223: Rich escaping, TCP/53 filter, O_NOFOLLOW log read, hostname derivation
# =============================================================================


class TestBatch3Polish:
    def test_bwrap_colored_output_escapes_rich_markup(self):
        evil = "/tmp/[red]evil[/red][/bold]"
        cfg = SandboxConfig(command=["echo", "[bold]hi[/bold]"])
        cfg.bound_dirs.append(BoundDirectory(path=Path(evil), readonly=True))
        cfg.overlays.append(OverlayConfig(source=evil, dest=evil, mode="persistent", write_dir=evil))

        colored = BubblewrapSerializer(cfg).serialize_colored()
        rendered_cmd = render_markup(colored)
        assert "[red]evil[/red]" in rendered_cmd.plain
        assert "[bold]hi[/bold]" in rendered_cmd.plain

        summary_colored = BubblewrapSummarizer(cfg).summarize_colored()
        rendered_sum = render_markup(summary_colored)
        assert "[red]evil[/red]" in rendered_sum.plain
        assert "[bold]hi[/bold]" in rendered_sum.plain

    def test_manager_tables_wrap_untrusted_strings_in_rich_text(self, tmp_path):
        evil = "[red]boom[/red]"

        # AppsTab.render_launchers()
        fake_table = MagicMock()
        fake_empty = MagicMock()
        apps_tab = AppsTab("alpha")
        apps_tab._fake_app = SimpleNamespace(
            applications_dir=tmp_path,
            bin_dir=tmp_path,
        )
        with (
            patch.object(AppsTab, "manager_app", property(lambda self: self._fake_app)),
            patch.object(
                apps_tab,
                "query_one",
                side_effect=lambda sel, *_a: fake_table if "table" in sel else fake_empty,
            ),
            patch(
                "bui.manager.tabs.apps.list_managed_desktop_entries",
                return_value=[SimpleNamespace(entry_id=evil, name=evil)],
            ),
            patch(
                "bui.manager.tabs.apps.list_shims",
                return_value=[SimpleNamespace(name=evil, target_binary=evil)],
            ),
        ):
            apps_tab.render_launchers()

        assert fake_table.add_row.call_count == 2
        for call in fake_table.add_row.call_args_list:
            assert isinstance(call.args[1], Text)
            assert isinstance(call.args[2], Text)
            assert call.args[1].plain == evil
            assert call.args[2].plain == evil

        # SandboxAppPickerModal._populate()
        modal_table = MagicMock()
        modal = SandboxAppPickerModal("alpha")
        modal._all_entries = [
            DesktopEntryInfo(
                desktop_id=evil,
                path=tmp_path / "x.desktop",
                name=evil,
                exec_line="/bin/true",
                comment=evil,
            )
        ]
        with patch.object(modal, "query_one", return_value=modal_table):
            modal._populate("")
        args = modal_table.add_row.call_args.args
        assert all(isinstance(a, Text) for a in args[:3])
        assert args[0].plain == evil
        assert args[2].plain == evil

        # SecretsTab.render_secrets()
        sec_table = MagicMock()
        sec_table.cursor_row = 0
        sec_tab = SecretsTab("alpha")
        sec_tab._fake_app = SimpleNamespace(base_dir=tmp_path)
        sec_tab._revealed = {"API_KEY"}
        with (
            patch.object(SecretsTab, "manager_app", property(lambda self: self._fake_app)),
            patch.object(sec_tab, "query_one", return_value=sec_table),
            patch("bui.manager.tabs.secrets.list_compartment_secret_keys", return_value=["API_KEY"]),
            patch("bui.manager.tabs.secrets.load_compartment_secrets", return_value={"API_KEY": evil}),
        ):
            sec_tab.render_secrets()
        sargs = sec_table.add_row.call_args.args
        assert isinstance(sargs[0], Text) and isinstance(sargs[1], Text)
        assert sargs[1].plain == evil

    def test_ports_filter_skips_internal_dns_on_udp_and_tcp_v4_and_v6(self, tmp_path):
        proc_root = tmp_path / "proc"
        pid = 1234
        net_dir = proc_root / str(pid) / "net"
        net_dir.mkdir(parents=True)
        (proc_root / "self" / "ns").mkdir(parents=True)
        (proc_root / str(pid) / "ns").mkdir(parents=True)
        (proc_root / "self" / "ns" / "net").symlink_to("net:[999]")
        (proc_root / str(pid) / "ns" / "net").symlink_to("net:[1234]")

        # Minimal /proc/<pid>/net/{tcp,udp,tcp6,udp6} rows
        header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        (net_dir / "tcp").write_text(
            header
            + "   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1001\n"
            + "   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1002\n",
            encoding="utf-8",
        )
        (net_dir / "udp").write_text(
            header
            + "   0: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 1003\n",
            encoding="utf-8",
        )
        (net_dir / "tcp6").write_text(
            header
            + "   0: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1004\n",
            encoding="utf-8",
        )
        (net_dir / "udp6").write_text(
            header
            + "   0: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 1005\n",
            encoding="utf-8",
        )

        inst = RunningInstance(
            instance_id="dns-filter",
            compartment="web",
            command=["true"],
            root_pid=pid,
            network_mode="filtered",
            net_control_socket=str(tmp_path / "net.sock"),
        )
        snap = InstanceSnapshot(
            instance=inst,
            status="running",
            process_tree="",
            memory_bytes=0,
            processes=[ProcessInfo(pid=pid, ppid=1, name="app", state="S", cmdline="app")],
        )
        ports = inspect_instance_ports(snap, include_udp=True, proc_root=proc_root)
        assert [(p.proto, p.address, p.port) for p in ports] == [("tcp", "127.0.0.1", 8080)]

    def test_read_log_snippet_refuses_symlinks(self, tmp_path):
        secret_file = tmp_path / "secret.txt"
        secret_file.write_text("TOP_SECRET\n", encoding="utf-8")
        link = tmp_path / "launch.log"
        link.symlink_to(secret_file)
        assert _read_log_snippet(link, 0) == ""

    @pytest.mark.parametrize(
        ("comp_name", "expected_prefix"),
        [
            ("my_app.v2", "my-app-v2"),
            ("foo_bar-", "foo-bar"),
            ("a" * 64, "a" * 63),
        ],
    )
    def test_apply_compartment_derives_valid_rfc1123_hostname(self, tmp_path, comp_name, expected_prefix):
        comp = create_compartment(comp_name, policy="ai-cli", color="blue", base_dir=tmp_path)
        cfg = SandboxConfig(command=["true"])
        cfg.hostname.unshare_uts = True
        cfg.hostname.custom_hostname = "sandbox"
        apply_compartment_to_config(cfg, comp, base_dir=tmp_path)
        derived = cfg.hostname.custom_hostname
        assert derived == expected_prefix
        assert validate_hostname(derived) == derived


# =============================================================================
# #224: Positive desktop entry ownership before icon/file mutation
# =============================================================================


class TestDesktopEntryOwnership:
    @pytest.mark.parametrize(
        "case",
        ["other_owner", "unowned", "malformed", "symlink", "unreadable"],
    )
    def test_add_desktop_entry_refuses_without_mutating_entry_or_icon(self, tmp_path, case):
        if case == "unreadable" and os.geteuid() == 0:
            pytest.skip("chmod 0000 is readable as root")

        comp_root = tmp_path / "compartments"
        host_apps = tmp_path / "host-apps"
        host_icons = tmp_path / "host-icons"
        user_apps = tmp_path / "user-apps"
        user_icons = tmp_path / "user-icons"
        create_compartment("alpha", policy="ai-cli", color="blue", base_dir=comp_root)
        _write_host_desktop(host_apps, host_icons, app_id="demo")

        user_apps.mkdir(parents=True)
        user_icons.mkdir(parents=True)
        entry_id = "bui-alpha-demo"
        dest_desktop = user_apps / f"{entry_id}.desktop"
        dest_icon = user_icons / f"{entry_id}.svg"
        orig_icon_bytes = b"<svg>ORIGINAL_ICON</svg>\n"
        dest_icon.write_bytes(orig_icon_bytes)

        target_file = tmp_path / "target.desktop"
        if case == "other_owner":
            dest_desktop.write_text(
                "[Desktop Entry]\nName=Foreign\nExec=/bin/true\nX-Bui-Compartment=beta\n",
                encoding="utf-8",
            )
        elif case == "unowned":
            dest_desktop.write_text(
                "[Desktop Entry]\nName=Unowned\nExec=/bin/true\n",
                encoding="utf-8",
            )
        elif case == "malformed":
            dest_desktop.write_text("[Other Section]\nFoo=Bar\n", encoding="utf-8")
        elif case == "symlink":
            target_file.write_text("[Desktop Entry]\nName=Target\nExec=/bin/true\n", encoding="utf-8")
            dest_desktop.symlink_to(target_file)
        elif case == "unreadable":
            dest_desktop.write_text(
                "[Desktop Entry]\nName=Locked\nExec=/bin/true\nX-Bui-Compartment=alpha\n",
                encoding="utf-8",
            )
            dest_desktop.chmod(0o000)

        try:
            orig_desktop_bytes = None if case in ("symlink", "unreadable") else dest_desktop.read_bytes()
            with pytest.raises(DesktopEntryError):
                add_desktop_entry(
                    "alpha",
                    "demo",
                    base_dir=comp_root,
                    applications_dir=user_apps,
                    icons_dir=user_icons,
                    search_dirs=[host_apps],
                )
            assert dest_icon.read_bytes() == orig_icon_bytes
            if case == "symlink":
                assert dest_desktop.is_symlink()
                assert target_file.read_text(encoding="utf-8").startswith("[Desktop Entry]")
            elif case == "unreadable":
                dest_desktop.chmod(0o644)
                assert "Locked" in dest_desktop.read_text(encoding="utf-8")
            else:
                assert dest_desktop.read_bytes() == orig_desktop_bytes
            assert load_compartment("alpha", base_dir=comp_root).launchers.desktop_entries == []
        finally:
            if case == "unreadable" and dest_desktop.exists():
                dest_desktop.chmod(0o644)

    def test_same_owner_update_succeeds_and_replaces_icon(self, tmp_path):
        comp_root = tmp_path / "compartments"
        host_apps = tmp_path / "host-apps"
        host_icons = tmp_path / "host-icons"
        user_apps = tmp_path / "user-apps"
        user_icons = tmp_path / "user-icons"
        create_compartment("alpha", policy="ai-cli", color="blue", base_dir=comp_root)
        _write_host_desktop(host_apps, host_icons, app_id="demo")

        first = add_desktop_entry(
            "alpha",
            "demo",
            custom_name="First",
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=user_icons,
            search_dirs=[host_apps],
        )
        second = add_desktop_entry(
            "alpha",
            "demo",
            custom_name="Second",
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=user_icons,
            search_dirs=[host_apps],
        )
        assert first.path == second.path
        assert "Name=Second" in second.path.read_text(encoding="utf-8")
        assert Path(second.icon_path).exists()
        assert (user_apps.stat().st_mode & 0o777) == 0o755
        assert (user_icons.stat().st_mode & 0o777) == 0o755

    @pytest.mark.parametrize("case", ["malformed", "unowned", "symlink", "wrong_owner"])
    def test_remove_desktop_entry_refuses_unsafe_targets(self, tmp_path, case):
        user_apps = tmp_path / "user-apps"
        user_icons = tmp_path / "user-icons"
        user_apps.mkdir()
        user_icons.mkdir()
        stem = "bui-alpha-demo"
        desktop = user_apps / f"{stem}.desktop"
        icon = user_icons / f"{stem}.svg"
        icon.write_bytes(b"<svg>KEEP</svg>\n")

        if case == "malformed":
            desktop.write_text("[Desktop Entry]\n", encoding="utf-8")
        elif case == "unowned":
            desktop.write_text("[Desktop Entry]\nName=Host\nExec=/bin/true\n", encoding="utf-8")
        elif case == "symlink":
            tgt = tmp_path / "real.desktop"
            tgt.write_text("[Desktop Entry]\nName=Real\nX-Bui-Compartment=alpha\n", encoding="utf-8")
            desktop.symlink_to(tgt)
        elif case == "wrong_owner":
            desktop.write_text(
                "[Desktop Entry]\nName=Beta\nExec=/bin/true\nX-Bui-Compartment=beta\n",
                encoding="utf-8",
            )

        with pytest.raises(DesktopEntryError):
            remove_desktop_entry(
                stem,
                expected_compartment="alpha",
                applications_dir=user_apps,
                icons_dir=user_icons,
            )
        assert icon.read_bytes() == b"<svg>KEEP</svg>\n"
        assert os.path.lexists(desktop)

    def test_remove_refuses_tampered_cross_compartment_icon_and_preserves_both(self, tmp_path):
        comp_root = tmp_path / "compartments"
        host_apps = tmp_path / "host-apps"
        host_icons = tmp_path / "host-icons"
        user_apps = tmp_path / "user-apps"
        user_icons = tmp_path / "user-icons"
        create_compartment("alpha", policy="ai-cli", color="blue", base_dir=comp_root)
        create_compartment("beta", policy="ai-cli", color="red", base_dir=comp_root)
        _write_host_desktop(host_apps, host_icons, app_id="demo")

        e1 = add_desktop_entry(
            "alpha", "demo", base_dir=comp_root, applications_dir=user_apps, icons_dir=user_icons, search_dirs=[host_apps]
        )
        e2 = add_desktop_entry(
            "beta", "demo", base_dir=comp_root, applications_dir=user_apps, icons_dir=user_icons, search_dirs=[host_apps]
        )
        # Tamper alpha's X-Bui-Icon to point at beta's cached SVG
        tampered = e1.path.read_text(encoding="utf-8").replace(
            f"X-Bui-Icon={e1.icon_path}",
            f"X-Bui-Icon={e2.icon_path}",
        )
        e1.path.write_text(tampered, encoding="utf-8")

        with pytest.raises(DesktopEntryError, match="unexpected X-Bui-Icon"):
            remove_desktop_entry(
                e1.entry_id,
                expected_compartment="alpha",
                base_dir=comp_root,
                applications_dir=user_apps,
                icons_dir=user_icons,
            )
        assert e1.path.exists()
        assert e2.path.exists()
        assert Path(e1.icon_path).exists()
        assert Path(e2.icon_path).exists()
        assert e1.path.name in load_compartment("alpha", base_dir=comp_root).launchers.desktop_entries
        assert e2.path.name in load_compartment("beta", base_dir=comp_root).launchers.desktop_entries

    def test_refuses_duplicate_conflicting_compartment_owner_keys(self, tmp_path):
        comp_root = tmp_path / "compartments"
        host_apps = tmp_path / "host-apps"
        host_icons = tmp_path / "host-icons"
        user_apps = tmp_path / "user-apps"
        user_icons = tmp_path / "user-icons"
        create_compartment("alpha", policy="ai-cli", color="blue", base_dir=comp_root)
        _write_host_desktop(host_apps, host_icons, app_id="demo")

        user_apps.mkdir()
        user_icons.mkdir()
        desktop = user_apps / "bui-alpha-demo.desktop"
        icon = user_icons / "bui-alpha-demo.svg"
        desktop.write_text(
            "[Desktop Entry]\n"
            "Name=Ambiguous\n"
            "Exec=/bin/true\n"
            "X-Bui-Compartment=beta\n"
            "X-Bui-Compartment=alpha\n",
            encoding="utf-8",
        )
        icon.write_bytes(b"<svg>KEEP</svg>\n")

        with pytest.raises(DesktopEntryError, match="multiple X-Bui-Compartment"):
            remove_desktop_entry(
                "bui-alpha-demo",
                expected_compartment="alpha",
                base_dir=comp_root,
                applications_dir=user_apps,
                icons_dir=user_icons,
            )
        with pytest.raises(DesktopEntryError, match="multiple X-Bui-Compartment"):
            add_desktop_entry(
                "alpha",
                "demo",
                base_dir=comp_root,
                applications_dir=user_apps,
                icons_dir=user_icons,
                search_dirs=[host_apps],
            )
        assert desktop.exists()
        assert icon.read_bytes() == b"<svg>KEEP</svg>\n"

    def test_refuses_duplicate_desktop_entry_sections_with_conflicting_owners(self, tmp_path):
        comp_root = tmp_path / "compartments"
        host_apps = tmp_path / "host-apps"
        host_icons = tmp_path / "host-icons"
        user_apps = tmp_path / "user-apps"
        user_icons = tmp_path / "user-icons"
        create_compartment("alpha", policy="ai-cli", color="blue", base_dir=comp_root)
        _write_host_desktop(host_apps, host_icons, app_id="demo")

        created = add_desktop_entry(
            "alpha",
            "demo",
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=user_icons,
            search_dirs=[host_apps],
        )
        # Append a second complete [Desktop Entry] section with a different owner
        ambiguous_bytes = created.path.read_bytes() + (
            b"\n[Desktop Entry]\n"
            b"Type=Application\n"
            b"Name=Shadow\n"
            b"Exec=/bin/true\n"
            b"X-Bui-Compartment=beta\n"
        )
        created.path.write_bytes(ambiguous_bytes)
        icon_bytes = Path(created.icon_path).read_bytes()
        meta_bytes = (comp_root / "alpha" / "compartment.json").read_bytes()

        with pytest.raises(DesktopEntryError, match="duplicate \\[Desktop Entry\\]"):
            add_desktop_entry(
                "alpha",
                "demo",
                custom_name="Overwrite",
                base_dir=comp_root,
                applications_dir=user_apps,
                icons_dir=user_icons,
                search_dirs=[host_apps],
            )
        assert created.path.read_bytes() == ambiguous_bytes
        assert Path(created.icon_path).read_bytes() == icon_bytes
        assert (comp_root / "alpha" / "compartment.json").read_bytes() == meta_bytes

        with pytest.raises(DesktopEntryError, match="duplicate \\[Desktop Entry\\]"):
            remove_desktop_entry(
                created.entry_id,
                expected_compartment="alpha",
                base_dir=comp_root,
                applications_dir=user_apps,
                icons_dir=user_icons,
            )
        assert created.path.read_bytes() == ambiguous_bytes
        assert Path(created.icon_path).read_bytes() == icon_bytes
        assert (comp_root / "alpha" / "compartment.json").read_bytes() == meta_bytes

    def test_destroy_compartment_preserves_ambiguous_and_foreign_desktop_entries(self, tmp_path):
        """Regression (#224): destroy_compartment() shares _verify_existing_desktop_ownership() and skips ambiguous/foreign entries."""
        from bui.core.compartments import destroy_compartment

        comp_root = tmp_path / "compartments"
        host_apps = tmp_path / "host-apps"
        host_icons = tmp_path / "host-icons"
        user_apps = tmp_path / "user-apps"
        user_icons = tmp_path / "user-icons"
        create_compartment("alpha", policy="ai-cli", color="blue", base_dir=comp_root)
        _write_host_desktop(host_apps, host_icons, app_id="demo")
        create_compartment("beta", policy="untrusted", base_dir=comp_root)

        ambig = add_desktop_entry(
            "alpha",
            "demo",
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=user_icons,
            search_dirs=[host_apps],
        )
        ambig_bytes = (
            ambig.path.read_text(encoding="utf-8")
            + "\n[Desktop Entry]\nX-Bui-Compartment=beta\n"
        )
        ambig.path.write_text(ambig_bytes, encoding="utf-8")
        ambig_icon_bytes = Path(ambig.icon_path).read_bytes()

        summary = destroy_compartment(
            "alpha",
            base_dir=comp_root,
            bin_dir=tmp_path / "bin",
            applications_dir=user_apps,
            icons_dir=user_icons,
            running_dir=tmp_path / "running",
        )
        assert summary["removed_desktop_entries"] == []
        assert summary["removed_icons"] == []
        assert any(str(ambig.path) in s for s in summary["skipped_desktop_entries"])
        assert ambig.path.read_text(encoding="utf-8") == ambig_bytes
        assert Path(ambig.icon_path).read_bytes() == ambig_icon_bytes

        # Valid single-owner entry for beta IS removed cleanly
        valid = add_desktop_entry(
            "beta",
            "demo",
            base_dir=comp_root,
            applications_dir=user_apps,
            icons_dir=user_icons,
            search_dirs=[host_apps],
        )
        summary_b = destroy_compartment(
            "beta",
            base_dir=comp_root,
            bin_dir=tmp_path / "bin",
            applications_dir=user_apps,
            icons_dir=user_icons,
            running_dir=tmp_path / "running",
        )
        assert str(valid.path) in summary_b["removed_desktop_entries"]
        assert str(valid.icon_path) in summary_b["removed_icons"]
        assert not valid.path.exists()
        assert not Path(valid.icon_path).exists()

    def test_apps_tab_passes_expected_compartment_on_remove(self, tmp_path):
        tab = AppsTab("alpha")
        tab._fake_app = SimpleNamespace(
            base_dir=tmp_path,
            applications_dir=tmp_path,
            icons_dir=tmp_path,
            bin_dir=tmp_path,
        )
        fake_table = MagicMock()
        fake_table.cursor_row = 0

        with (
            patch.object(AppsTab, "manager_app", property(lambda self: self._fake_app)),
            patch.object(tab, "query_one", return_value=fake_table),
            patch.object(tab, "post_message"),
            patch("bui.manager.tabs.apps.remove_desktop_entry") as mock_rm_desktop,
            patch("bui.manager.tabs.apps.remove_shim") as mock_rm_shim,
        ):
            tab.launcher_rows = [("desktop", "bui-alpha-demo")]
            tab._on_remove_launcher()
            assert mock_rm_desktop.call_args.kwargs["expected_compartment"] == "alpha"

            tab.launcher_rows = [("shim", "demo")]
            tab._on_remove_launcher()
            assert mock_rm_shim.call_args.kwargs["expected_compartment"] == "alpha"


class TestSiteClaimsAndArchCaptionRoundTrip:
    """#223: Site architecture caption stays qualified across tab round trips and install lists dated verified versions."""

    def test_arch_caption_round_trip_and_install_distro_versions(self):
        import re
        import shutil
        import subprocess

        repo_root = Path(__file__).resolve().parents[1]
        index_path = repo_root / "site" / "public" / "index.html"
        app_js_path = repo_root / "site" / "public" / "app.js"
        if not index_path.exists() or not app_js_path.exists():
            pytest.skip("gitignored site/ repo not present in this checkout")
        index_html = index_path.read_text(encoding="utf-8")
        app_js = app_js_path.read_text(encoding="utf-8")

        m = re.search(r'<figcaption id="arch-layer-caption">\s*(.*?)\s*</figcaption>', index_html, re.S)
        assert m is not None
        initial_caption = m.group(1)
        assert initial_caption.startswith("Filtered compartments")
        assert "Each compartment combines" not in app_js
        assert "archCaption.innerHTML" in app_js

        # Verify install section gives dated verified versions and separates untested targets
        assert "Verified as of December 2026" in index_html
        assert "Fedora 44" in index_html
        assert "Ubuntu 26.04 LTS" in index_html
        assert "ubuntu-26.04" in index_html
        assert "untested targets" in index_html
        assert "Tested on modern Linux distributions" not in index_html

        # Execute the pasta -> all tab click round trip in node when available
        node_bin = shutil.which("node")
        if node_bin:
            harness = f"""
const initial = {initial_caption!r};
let current = initial;
const caption = {{ get innerHTML() {{ return current; }}, set innerHTML(v) {{ current = v; }} }};
const src = require('fs').readFileSync({str(repo_root / 'site' / 'public' / 'app.js')!r}, 'utf8');
const start = src.indexOf('const coreSource =') !== -1 ? src.indexOf('const coreSource =') : src.indexOf('const LAYER_CAPTIONS =');
const end = src.indexOf('\\n  archTabs.forEach', start);
const snippet = src.slice(start, end);
const fn = new Function('archCaption', 'archSvg', 'archTabs', snippet + '; return {{ setArchLayer, LAYER_CAPTIONS }};');
const api = fn(caption, {{ removeAttribute() {{}}, setAttribute() {{}} }}, []);
api.setArchLayer('pasta');
const pastaText = caption.innerHTML;
api.setArchLayer('all');
const roundTripText = caption.innerHTML;
console.log(JSON.stringify({{ pastaText, roundTripText }}));
"""
            res = subprocess.run([node_bin, "-e", harness], capture_output=True, text=True, check=True)
            import json as _json

            out = _json.loads(res.stdout)
            assert "filtered and audit compartments" in out["pastaText"]
            assert out["roundTripText"].startswith("Filtered compartments")
            assert "Each compartment combines" not in out["roundTripText"]
            assert out["roundTripText"] == initial_caption
