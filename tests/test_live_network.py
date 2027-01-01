"""Opt-in offline isolation checks: BUI_TEST_NETWORK=1 uv run ... pytest this file.

Requires bubblewrap and rootless user/network namespaces. Only controlled
loopback and abstract Unix listeners are used; no DNS or internet is needed.
"""

import errno
import json
import os
import socket
import subprocess
import uuid

import pytest

from bui.core.command_execution import execute_sandbox
from bui.core.profiles import Profile
from bui.core.virtual_files import create_virtual_files


pytestmark = pytest.mark.skipif(
    os.environ.get("BUI_TEST_NETWORK") != "1",
    reason="Set BUI_TEST_NETWORK=1 to exercise real rootless network isolation",
)


@pytest.fixture(params=["ipv4", "ipv6", "abstract"])
def host_listener(request):
    family, address = {
        "ipv4": (socket.AF_INET, ("127.0.0.1", 0)),
        "ipv6": (socket.AF_INET6, ("::1", 0)),
        "abstract": (socket.AF_UNIX, "\0bui-network-test-" + uuid.uuid4().hex),
    }[request.param]
    try:
        listener = socket.socket(family, socket.SOCK_STREAM)
    except OSError as exc:
        if family == socket.AF_INET6 and exc.errno == errno.EAFNOSUPPORT:
            pytest.skip("Host does not support IPv6")
        raise
    with listener:
        try:
            listener.bind(address)
        except OSError as exc:
            if family == socket.AF_INET6 and exc.errno == errno.EADDRNOTAVAIL:
                pytest.skip("Host has no IPv6 loopback address")
            raise
        listener.listen(8)
        yield family, listener.getsockname()


@pytest.mark.parametrize("mode", ["off"])
def test_offline_profile_blocks_host_listeners(
    untrusted_config, tmp_path, monkeypatch, host_listener, mode,
):
    family, address = host_listener

    def host_control():
        with socket.socket(family, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(address)

    # A failed host service must never masquerade as successful isolation.
    host_control()
    config = untrusted_config
    config.overlays = []
    config.network.network_mode = mode
    config.network.ip_mode = "off"
    config.network.ip_cidrs = []
    config.network.bind_resolv_conf = False
    config.network.bind_ssl_certs = False

    def unexpected_pasta(*args, **kwargs):
        pytest.fail("A profile without active filters/audit must not launch pasta")

    monkeypatch.setattr("bui.core.net.execute_with_pasta", unexpected_pasta)
    monkeypatch.setattr("bui.core.net.execute_with_audit", unexpected_pasta)

    results = []

    def run_without_terminal(cmd, seccomp_fd=None, extra_pass_fds=(), on_spawn=None):
        # Exercise real dispatch, argument generation, virtual files and seccomp;
        # replace only terminal transport to bound execution time and capture output.
        pass_fds = tuple(
            fd for fd in ((seccomp_fd,) if seccomp_fd is not None else ()) + extra_pass_fds
            if fd is not None
        )
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=15,
                pass_fds=pass_fds,
            )
            results.append(result)
            return result.returncode
        finally:
            for fd in pass_fds:
                try:
                    os.close(fd)
                except OSError:
                    pass

    monkeypatch.setattr("bui.core.command_execution._run_with_pty", run_without_terminal)
    profile = Profile(tmp_path / "network.json")

    # Positive and negative controls run identical socket code through bwrap.
    # Both are saved/reloaded to cover direct profile execution as well as defaults.
    for share_net in (True, False):
        config.network.share_net = share_net
        config.command = ["python3", "-c", f'''
import socket
with socket.socket({int(family)}, socket.SOCK_STREAM) as client:
    client.settimeout(1)
    try:
        client.connect({address!r})
    except OSError:
        connected = False
    else:
        connected = True
assert connected == {share_net!r}, connected
print("CONNECTED" if connected else "ISOLATED", flush=True)
''']
        profile.save(config)
        loaded, warnings = profile.load(config.command)
        assert warnings == []
        assert ("Full access" if share_net else "Completely offline") in loaded.get_explanation()

        # Keep all generated files in pytest's disposable directory.
        rt_dir = tmp_path / "runtime"
        rt_dir.mkdir(mode=0o700, exist_ok=True)
        os.chmod(rt_dir, 0o700)
        with monkeypatch.context() as scoped:
            scoped.setenv("XDG_RUNTIME_DIR", str(rt_dir))
            scoped.setattr("tempfile.tempdir", str(tmp_path))
            vfiles = create_virtual_files(loaded)
        rc = execute_sandbox(
            loaded, vfiles.get_file_map(), lambda cfg, files: cfg.build_command(files),
            None, [],
        )
        result = results[-1]
        assert rc == 0, result.stdout + result.stderr
        assert ("CONNECTED" if share_net else "ISOLATED") in result.stdout

    host_control()


def test_pasta_scoped_auto_binds_after_host_port_released(tmp_path):
    """Host holds port -> pasta -t 127.0.0.1/<port>,auto launches cleanly -> host frees port -> sandbox binds -> host connects (#183)."""
    import shutil
    import sys
    import time
    from pathlib import Path

    from bui.core.model.network_filter import NetworkFilter, NetworkMode, PortForwarding
    from bui.core.net.pasta_args import generate_pasta_args, pasta_supports_scoped_auto

    if shutil.which("pasta") is None or not pasta_supports_scoped_auto():
        pytest.skip("pasta with port-scoped ',auto' not installed")

    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(4)
    port = blocker.getsockname()[1]

    trigger = tmp_path / "start_server"
    ready = tmp_path / "server_ready"
    server_code = f"""
import pathlib, socket, time
while not pathlib.Path({str(trigger)!r}).exists():
    time.sleep(0.05)
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", {port}))
srv.listen(4)
pathlib.Path({str(ready)!r}).write_text("ok")
conn, _ = srv.accept()
with conn:
    data = conn.recv(64)
    conn.sendall(b"echo:" + data)
srv.close()
"""
    nf = NetworkFilter(
        mode=NetworkMode.FILTER,
        port_forwarding=PortForwarding(expose_ports=[port]),
    )
    pasta_cmd = generate_pasta_args(nf, auto_expose=True) + [
        "--",
        "/bin/sh",
        "-c",
        'exec "$@"',
        "bui-port-test",
        str(Path(sys.executable).resolve()),
        "-c",
        server_code,
    ]
    proc = subprocess.Popen(pasta_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        # Pasta must stay alive while the host still holds the port
        time.sleep(0.5)
        assert proc.poll() is None, proc.stderr.read().decode()

        # Release the host blocker and start the sandbox listener
        blocker.close()
        trigger.write_text("go")

        deadline = time.monotonic() + 5.0
        while not ready.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert ready.exists()

        # Wait up to 4s for pasta's 1s scanner to bind 127.0.0.1:<port>
        reply = b""
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1.0) as client:
                    client.settimeout(1.0)
                    client.sendall(b"hello")
                    reply = client.recv(64)
                    if reply:
                        break
            except OSError:
                time.sleep(0.15)
        assert reply == b"echo:hello"
    finally:
        blocker.close()
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_live_pasta_foreground_pty_ctrl_c_preserves_control_server_and_dns_proxy_307(tmp_path):
    """Live regression (#307 / H-07): Ctrl-C on a foreground pasta+bwrap PTY must NOT kill
    control_server.py or dns_proxy_script.py, and `bui net cut` must remain functional."""
    import fcntl
    import pty
    import select
    import shutil
    import signal
    import termios
    import time
    from pathlib import Path

    from bui.core.model import BoundDirectory, SandboxConfig
    from bui.core.model.network_filter import FilterMode, HostnameFilter, NetworkFilter, NetworkMode
    from bui.core.net.control import NetControlClient
    from bui.core.net.dns_forward import read_dns_forwarding
    from bui.core.net.filtering import (
        build_pasta_bootstrap_cmd,
        create_launch_plan,
        validate_filtering_requirements,
    )
    from bui.core.net.pasta_args import generate_pasta_args

    if not shutil.which("pasta") or not shutil.which("bwrap") or not Path("/usr/bin/python3").exists():
        pytest.skip("pasta, bwrap, or /usr/bin/python3 unavailable")

    nf = NetworkFilter(
        mode=NetworkMode.FILTER,
        hostname_filter=HostnameFilter(mode=FilterMode.WHITELIST, hosts=["example.com"]),
    )
    iptables_path, ip6tables_path, is_multicall = validate_filtering_requirements(nf)
    dns_forwarding = read_dns_forwarding()

    work_dir = tmp_path / "pasta-ctrlc"
    work_dir.mkdir(mode=0o700)
    ctrl_sock = tmp_path / "live.net.sock"
    stop_flag = tmp_path / "stop_child"
    flag_dir = tmp_path / "flagdir"
    flag_dir.mkdir(mode=0o700)
    stop_flag = flag_dir / "stop"

    child_code = (
        "import pathlib, signal, time\n"
        "signal.signal(signal.SIGINT, lambda *_: print('BWRAP_CAUGHT_SIGINT', flush=True))\n"
        "print('BWRAP_READY', flush=True)\n"
        f"p = pathlib.Path({str(stop_flag)!r})\n"
        "end = time.monotonic() + 15.0\n"
        "while not p.exists() and time.monotonic() < end:\n"
        "    time.sleep(0.05)\n"
    )
    cfg = SandboxConfig(
        command=["/usr/bin/python3", "-c", child_code],
        bound_dirs=[
            *[BoundDirectory(path=Path(p), readonly=True) for p in ("/usr", "/bin", "/lib", "/lib64") if Path(p).exists()],
            BoundDirectory(path=flag_dir, readonly=True),
        ],
    )
    cfg.network.share_net = True
    cfg.network.network_mode = "filter"
    cfg.namespace.enable_seccomp = False
    cfg.namespace.disable_userns = False
    cfg.process.new_session = False  # Foreground PTY mode!

    bwrap_cmd = cfg.build_command()
    plan_path = create_launch_plan(
        nf,
        bwrap_cmd,
        iptables_path,
        ip6tables_path,
        is_multicall,
        tmp_path=work_dir,
        dns_forwarding=dns_forwarding,
        control_socket_path=ctrl_sock,
        restore_sigint=True,
    )
    pasta_cmd = generate_pasta_args(nf, dns_forwarding=dns_forwarding) + ["--", *build_pasta_bootstrap_cmd(plan_path)]

    master_fd, slave_fd = pty.openpty()

    def _attach_pty() -> None:
        os.setsid()
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
        signal.signal(signal.SIGINT, signal.SIG_IGN)

    proc = subprocess.Popen(
        pasta_cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        preexec_fn=_attach_pty,
        close_fds=True,
    )
    os.close(slave_fd)

    def _read_until(marker: bytes, timeout: float = 8.0) -> bytes:
        buf = b""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            r, _, _ = select.select([master_fd], [], [], 0.05)
            if r:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                if marker in buf:
                    return buf
        return buf

    try:
        out = _read_until(b"BWRAP_READY", timeout=8.0)
        assert b"BWRAP_READY" in out, f"bwrap sandbox did not start: {out!r}"

        deadline = time.monotonic() + 5.0
        while not ctrl_sock.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert ctrl_sock.exists(), "control socket did not appear"

        # Send real Ctrl-C over foreground PTY
        os.write(master_fd, b"\x03")
        out2 = _read_until(b"BWRAP_CAUGHT_SIGINT", timeout=5.0)
        assert b"BWRAP_CAUGHT_SIGINT" in out2, f"sandbox child did not catch SIGINT: {out2!r}"

        time.sleep(0.3)
        # Control server AND DNS proxy MUST still be alive and responsive!
        client = NetControlClient(ctrl_sock, timeout=3.0)
        status = client.status()
        assert status["ok"] is True
        assert status["dns"]["has_proxy"] is True

        # Live kill switch still engages cleanly after Ctrl-C
        cut = client.cut_network()
        assert cut["ok"] is True and cut["cut"] is True

        # DNS proxy still responds to SIGHUP reload (proving dns_proxy_script.py survived Ctrl-C!)
        reload_resp = client.allow_host("allowed.example.org")
        assert reload_resp["ok"] is True

        stop_flag.write_text("exit\n", encoding="utf-8")
        assert proc.wait(timeout=8.0) == 0
    finally:
        stop_flag.write_text("exit\n", encoding="utf-8")
        try:
            os.close(master_fd)
        except OSError:
            pass
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=3.0)


def test_live_bwrap_peer_rejected_by_control_server_and_port_forwarder_308(tmp_path):
    """Live regression (#308 / H-04): even if a socket path were bind-mounted into bwrap,
    both control_server.py (inside pasta) and port_forwarder.py (on host) reject bwrap peers
    while still accepting legitimate host clients."""
    import asyncio
    import shutil
    import sys
    import threading
    import time
    from pathlib import Path

    from bui.core.net.control import NetControlClient
    from bui.core.net.port_forwarder import HostPortForwarderServer
    from bui.core.net.port_forward_client import PortForwardClient

    if not shutil.which("pasta") or not shutil.which("bwrap") or not Path("/usr/bin/python3").exists():
        pytest.skip("pasta, bwrap, or /usr/bin/python3 unavailable")

    ctrl_script = Path("src/bui/core/net/control_server.py").resolve()
    ctrl_sock = tmp_path / "live308.net.sock"
    fwd_sock = tmp_path / "live308.fwd.sock"
    inner_res = tmp_path / "inner_result.txt"

    # 1. Host port_forwarder.py accepts host client, rejects bwrap client
    fwd_server = HostPortForwarderServer(
        control_socket=fwd_sock,
        net_socket=ctrl_sock,
        watch_pid=os.getpid(),
        exit_when_empty=False,
    )
    fwd_ready = threading.Event()

    def _run_fwd() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def _main() -> None:
            t = asyncio.create_task(fwd_server.serve())
            for _ in range(100):
                if fwd_sock.exists():
                    break
                await asyncio.sleep(0.02)
            fwd_ready.set()
            await t

        try:
            loop.run_until_complete(_main())
        finally:
            loop.close()

    # Create placeholder net_sock first so watch_loop doesn't exit immediately
    ctrl_sock.write_text("", encoding="utf-8")
    fwd_thread = threading.Thread(target=_run_fwd, daemon=True)
    fwd_thread.start()
    assert fwd_ready.wait(timeout=5.0)
    try:
        # Host client succeeds
        assert PortForwardClient(fwd_sock, timeout=2.0).request({"cmd": "status"})["ok"] is True

        # Sandboxed bwrap client is dropped without response
        bwrap_probe = (
            "import socket\n"
            f"s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "s.settimeout(2.0)\n"
            f"s.connect({str(fwd_sock)!r})\n"
            "try:\n"
            "    s.sendall(b'{\"cmd\":\"status\"}\\n')\n"
            "    data = s.recv(4096)\n"
            "except (ConnectionResetError, BrokenPipeError):\n"
            "    data = b''\n"
            "finally:\n"
            "    s.close()\n"
            "assert data == b'', f'Expected rejection, got {data!r}'\n"
        )
        res = subprocess.run(
            [
                "bwrap",
                "--ro-bind", "/usr", "/usr",
                "--symlink", "usr/lib64", "/lib64",
                "--symlink", "usr/lib", "/lib",
                "--symlink", "usr/bin", "/bin",
                "--bind", str(tmp_path), str(tmp_path),
                "--unshare-user", "--uid", "1000", "--gid", "1000",
                "--cap-drop", "ALL",
                "--", "/usr/bin/python3", "-c", bwrap_probe,
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert res.returncode == 0, res.stdout + res.stderr
    finally:
        try:
            PortForwardClient(fwd_sock, timeout=1.0).request({"cmd": "shutdown"})
        except Exception:
            pass
        fwd_thread.join(timeout=3.0)

    # 2. control_server.py inside pasta accepts host client, rejects inner bwrap child
    ctrl_sock.unlink(missing_ok=True)
    from bui.core.net.port_forwarder import get_net_control_token_path

    ctrl_token = "live-peer-test-token-64"
    ctrl_token_path = get_net_control_token_path(ctrl_sock)
    ctrl_token_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    ctrl_token_path.write_text(ctrl_token + "\n", encoding="utf-8")
    os.chmod(ctrl_token_path, 0o600)
    ctrl_init = tmp_path / "ctrl_init.json"
    ctrl_init.write_text(
        json.dumps({"auth_token": ctrl_token, "auth_token_file": str(ctrl_token_path)}),
        encoding="utf-8",
    )
    os.chmod(ctrl_init, 0o600)
    inner_probe_file = tmp_path / "inner_probe.py"
    inner_probe_file.write_text(
        "import pathlib, socket\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "s.settimeout(2.0)\n"
        f"s.connect({str(ctrl_sock)!r})\n"
        "try:\n"
        "    s.sendall(b'{\"cmd\":\"network.cut\"}\\n')\n"
        "    data = s.recv(4096)\n"
        "except (ConnectionResetError, BrokenPipeError):\n"
        "    data = b''\n"
        "finally:\n"
        "    s.close()\n"
        f"pathlib.Path({str(inner_res)!r}).write_text('REJECTED' if data == b'' else f'LEAKED:{{data!r}}')\n",
        encoding="utf-8",
    )
    wrap = tmp_path / "pasta_peer_wrap.sh"
    wrap.write_text(
        "#!/bin/sh\n"
        "set -e\n"
        f"{sys.executable} -I {ctrl_script} --socket {ctrl_sock} --init-state {ctrl_init} --watch-pid $$ --dry-run --daemon </dev/null >/dev/null 2>&1 &\n"
        f"while [ ! -S {ctrl_sock} ]; do sleep 0.02; done\n"
        f"bwrap --ro-bind /usr /usr --symlink usr/lib64 /lib64 --symlink usr/lib /lib --symlink usr/bin /bin "
        f"--bind {tmp_path} {tmp_path} --unshare-user --uid 1000 --gid 1000 --cap-drop ALL "
        f"-- /usr/bin/python3 {inner_probe_file}\n"
        "sleep 0.5\n",
        encoding="utf-8",
    )
    wrap.chmod(0o700)
    proc = subprocess.Popen(
        [
            "pasta", "--config-net", "--foreground", "--quiet",
            "-t", "none", "-u", "none", "-T", "none", "-U", "none",
            "--", "/bin/sh", str(wrap),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 6.0
        while not inner_res.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert inner_res.exists(), "inner bwrap probe did not finish"
        assert inner_res.read_text(encoding="utf-8") == "REJECTED"

        # Host client MUST still succeed and see cut == False (inner bwrap cut was rejected!)
        status = NetControlClient(ctrl_sock, timeout=2.0).status()
        assert status["ok"] is True
        assert status["cut"] is False
        out, err = proc.communicate(timeout=10)
        assert proc.returncode == 0, out + err
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=3.0)


def test_live_a14_filter_and_audit_controlled_endpoints(tmp_path, monkeypatch):
    """#316 A14: live observed controlled-endpoint access matrix for Filter and Audit independently.

    Verifies IPv4 & IPv6 sandbox loopback, host loopback isolation, bidirectional
    forwarding (Host->Sandbox expose_ports, Sandbox->Host host_ports), private/LAN &
    VPN CIDR blocking, Audit port-forward stripping, and retained pcap discovery.
    """
    import json
    import shutil
    import stat
    import sys
    import threading
    import time
    from pathlib import Path

    from bui.core.default_profiles import ensure_profiles_initialized
    from bui.core.net.pasta_exec import execute_with_audit, execute_with_pasta
    from bui.core.runtime.cleanup import plan_temp_cleanup
    from bui.core.virtual_files import create_virtual_files

    if not shutil.which("pasta") or not shutil.which("bwrap"):
        pytest.skip("requires pasta and bwrap")

    # Controlled host echo servers on IPv4 127.0.0.1 and IPv6 ::1
    stop_ev = threading.Event()
    host_servers: list[tuple[socket.socket, threading.Thread]] = []

    def _start_echo_server(family: int, bind_addr: tuple[str, int], reply: bytes) -> int:
        srv = socket.socket(family, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(bind_addr)
        srv.listen(8)
        srv.settimeout(0.2)
        port = srv.getsockname()[1]

        def _loop() -> None:
            while not stop_ev.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    conn.settimeout(1.0)
                    try:
                        conn.recv(64)
                        conn.sendall(reply)
                    except OSError:
                        pass

        t = threading.Thread(target=_loop, daemon=True)
        t.start()
        host_servers.append((srv, t))
        return port

    host_v4_port = _start_echo_server(socket.AF_INET, ("127.0.0.1", 0), b"HOST_V4_OK")
    host_v6_port: int | None = None
    try:
        host_v6_port = _start_echo_server(socket.AF_INET6, ("::1", 0), b"HOST_V6_OK")
    except OSError:
        host_v6_port = None

    # Find a free host port for Host->Sandbox expose_ports test
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_sock:
        probe_sock.bind(("127.0.0.1", 0))
        expose_port = probe_sock.getsockname()[1]

    profiles_dir = tmp_path / "policies"
    ensure_profiles_initialized(profiles_dir)
    rt_dir = tmp_path / "xdg-runtime"
    rt_dir.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))

    # Helper executed inside pasta's netns (with CAP_NET_ADMIN) to run the exact
    # unmodified bootstrap + bwrap command and capture kernel iptables/ip6tables
    # OUTPUT DROP packet counters immediately after exit (#316).
    counter_wrapper = tmp_path / "capture_fw_counters.py"
    counter_wrapper.write_text(
        """
import json, pathlib, shutil, subprocess, sys
out_path = pathlib.Path(sys.argv[1])
sep = sys.argv.index("--")
inner_cmd = sys.argv[sep + 1:]
proc = subprocess.run(inner_cmd)
def _run(cmd):
    if not cmd or not cmd[0]:
        return ""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=3.0)
        return r.stdout
    except Exception:
        return ""
ipt = shutil.which("iptables")
ip6t = shutil.which("ip6tables")
ip_bin = shutil.which("ip")
out_path.write_text(json.dumps({
    "v4_output": _run([ipt, "-L", "OUTPUT", "-n", "-v", "-x"]) if ipt else "",
    "v6_output": _run([ip6t, "-L", "OUTPUT", "-n", "-v", "-x"]) if ip6t else "",
    "v4_routes": _run([ip_bin, "-4", "route"]) if ip_bin else "",
    "v6_routes": _run([ip_bin, "-6", "route"]) if ip_bin else "",
}), encoding="utf-8")
raise SystemExit(proc.returncode)
""",
        encoding="utf-8",
    )

    def _parse_drop_counters(table_text: str) -> dict[str, int]:
        """Parse `iptables/ip6tables -L OUTPUT -n -v -x` -> {dest_cidr: packet_count} for DROP rules."""
        counts: dict[str, int] = {}
        for line in table_text.splitlines():
            parts = line.split()
            # IPv4: pkts bytes target prot opt in out source destination (9 fields)
            # IPv6: pkts bytes target prot in out source destination (8 fields)
            if len(parts) >= 8 and parts[0].isdigit() and parts[2] == "DROP":
                dest = parts[8] if len(parts) >= 9 else parts[7]
                if dest == "::1":
                    dest = "::1/128"
                counts[dest] = counts.get(dest, 0) + int(parts[0])
        return counts

    def _run_probe(
        *,
        mode: str,
        allow_loopback: bool,
        host_ports: list[int],
        expose_ports: list[int],
        extra_cidrs: list[str],
        tag: str,
        host_connect_expose: bool = False,
    ) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
        res_file = tmp_path / f"res-{tag}.json"
        fw_file = tmp_path / f"fw-{tag}.json"
        ready_file = tmp_path / f"ready-{tag}"
        done_file = tmp_path / f"done-{tag}"

        probe_script = f"""
import errno, json, pathlib, socket, threading, time

def tcp_probe(family, host, port, timeout=0.4, expect_reply=False):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        if expect_reply:
            s.sendall(b"PING")
            data = s.recv(64).decode("utf-8", errors="replace")
            return f"ALLOWED:{{data}}"
        return "ALLOWED"
    except TimeoutError:
        return "DROP_TIMEOUT"
    except OSError as e:
        if e.errno == errno.ETIMEDOUT:
            return "DROP_TIMEOUT"
        if e.errno == errno.ECONNREFUSED:
            return "REFUSED"
        if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
            return f"UNREACH:{{e.errno}}"
        return f"ERR:{{e.errno}}"
    finally:
        s.close()

def self_loopback_probe(family, addr):
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((addr, 0))
        srv.listen(2)
        p = srv.getsockname()[1]
    except OSError as e:
        srv.close()
        return f"BIND_ERR:{{e.errno}}"
    srv.settimeout(0.6)
    def _accept():
        try:
            c, _ = srv.accept()
            with c:
                c.recv(16)
                c.sendall(b"LO_OK")
        except OSError:
            pass
    t = threading.Thread(target=_accept, daemon=True)
    t.start()
    res = tcp_probe(family, addr, p, timeout=0.4, expect_reply=True)
    t.join(timeout=0.7)
    srv.close()
    return res

out = {{}}
out["sandbox_lo_v4"] = self_loopback_probe(socket.AF_INET, "127.0.0.1")
out["sandbox_lo_v6"] = self_loopback_probe(socket.AF_INET6, "::1")
out["host_v4"] = tcp_probe(socket.AF_INET, "127.0.0.1", {host_v4_port}, timeout=0.5, expect_reply=True)
if {bool(host_v6_port is not None)!r}:
    out["host_v6"] = tcp_probe(socket.AF_INET6, "::1", {host_v6_port or 1}, timeout=0.5, expect_reply=True)
out["lan_v4"] = tcp_probe(socket.AF_INET, "192.168.1.1", 80, timeout=0.35)
out["linklocal_v4"] = tcp_probe(socket.AF_INET, "169.254.169.254", 80, timeout=0.35)
out["vpn_cgnat_v4"] = tcp_probe(socket.AF_INET, "100.64.0.1", 80, timeout=0.35)
out["ula_v6"] = tcp_probe(socket.AF_INET6, "fc00::1", 80, timeout=0.35)
out["vpn_v6"] = tcp_probe(socket.AF_INET6, "2001:db8:42::1", 80, timeout=0.35)

if {bool(expose_ports)!r}:
    esrv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    esrv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    esrv.bind(("0.0.0.0", {expose_port}))
    esrv.listen(4)
    esrv.settimeout(0.2)
    pathlib.Path({str(ready_file)!r}).write_text("ready")
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and not pathlib.Path({str(done_file)!r}).exists():
        try:
            c, _ = esrv.accept()
            with c:
                c.recv(16)
                c.sendall(b"SANDBOX_OK")
        except TimeoutError:
            continue
        except OSError:
            break
    esrv.close()

pathlib.Path({str(res_file)!r}).write_text(json.dumps(out))
"""
        cfg, _ = Profile(profiles_dir / "untrusted.json").load(["/usr/bin/python3", "-c", probe_script])
        cfg.overlays = []
        from bui.core.model import BoundDirectory

        cfg.bound_dirs.append(BoundDirectory(path=tmp_path, readonly=False))
        cfg.network.share_net = True
        cfg.network.bind_resolv_conf = False
        cfg.network.network_mode = mode
        cfg.network.allow_loopback = allow_loopback
        cfg.network.host_ports = list(host_ports)
        cfg.network.expose_ports = list(expose_ports)
        if extra_cidrs:
            for c in extra_cidrs:
                if c not in cfg.network.ip_cidrs:
                    cfg.network.ip_cidrs.append(c)
        if mode == "audit":
            cfg.network.audit_pcap_path = None
        vfiles = create_virtual_files(cfg)
        host_meta: dict[str, object] = {}

        def _probe_exposed_from_host() -> None:
            deadline = time.monotonic() + 8.0
            while not ready_file.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            if not ready_file.exists():
                host_meta["host_to_sandbox"] = "NOT_READY"
                return
            # pasta -t 127.0.0.1/<port>,auto polls namespace listeners ~1s; retry briefly
            retry_until = time.monotonic() + (2.5 if mode == "filter" else 0.8)
            last_err = "BLOCKED:unknown"
            while time.monotonic() < retry_until:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.5)
                try:
                    s.connect(("127.0.0.1", expose_port))
                    s.sendall(b"PING")
                    reply = s.recv(64).decode("utf-8", errors="replace")
                    host_meta["host_to_sandbox"] = f"ALLOWED:{reply}"
                    s.close()
                    break
                except OSError as e:
                    last_err = f"BLOCKED:{e.errno}"
                    s.close()
                    time.sleep(0.1)
            else:
                host_meta["host_to_sandbox"] = last_err
            done_file.write_text("done")

        ht: threading.Thread | None = None
        if host_connect_expose:
            ht = threading.Thread(target=_probe_exposed_from_host, daemon=True)
            ht.start()
        try:
            def _wrap_scope_capture(cmd: list[str], *_a, **_kw) -> list[str]:
                from bui.core.net.filtering import resolve_pasta_python_executable

                sep_idx = cmd.index("--")
                py_bin = resolve_pasta_python_executable()
                return [
                    *cmd[: sep_idx + 1],
                    py_bin,
                    str(counter_wrapper),
                    str(fw_file),
                    "--",
                    *cmd[sep_idx + 1 :],
                ]

            with monkeypatch.context() as mp:
                mp.setattr("bui.core.net.pasta_exec._wrap_scope_if_needed", _wrap_scope_capture)
                if mode == "filter":
                    rc = execute_with_pasta(
                        cfg,
                        vfiles.get_file_map(),
                        lambda c, fm: c.build_command(fm),
                        sandbox_name=None,
                        overlay_dirs=[],
                        use_pty=False,
                        quiet=True,
                    )
                else:
                    rc = execute_with_audit(
                        cfg,
                        vfiles.get_file_map(),
                        lambda c, fm: c.build_command(fm),
                        sandbox_name=None,
                        overlay_dirs=[],
                        quiet=True,
                    )
            assert rc == 0, f"probe {tag} exited {rc}"
        finally:
            if ht is not None:
                done_file.write_text("done")
                ht.join(timeout=5.0)
            vfiles.cleanup()

        fw_raw = json.loads(fw_file.read_text(encoding="utf-8"))
        fw_info = {
            "v4_drops": _parse_drop_counters(fw_raw["v4_output"]),
            "v6_drops": _parse_drop_counters(fw_raw["v6_output"]),
            "v4_routes": fw_raw["v4_routes"],
            "v6_routes": fw_raw["v6_routes"],
        }
        return json.loads(res_file.read_text(encoding="utf-8")), host_meta, fw_info

    try:
        vpn_cidrs = ["100.64.0.0/10", "2001:db8:42::/48"]

        # 1. Filter (untrusted default: allow_loopback=False, no forwards)
        f_def, _, f_def_fw = _run_probe(
            mode="filter",
            allow_loopback=False,
            host_ports=[],
            expose_ports=[],
            extra_cidrs=vpn_cidrs,
            tag="filter-default",
        )
        # Sandbox & host loopback probes MUST be dropped by iptables/ip6tables (not merely refused/unrouted)
        assert f_def["sandbox_lo_v4"] == "DROP_TIMEOUT"
        assert f_def["sandbox_lo_v6"] == "DROP_TIMEOUT"
        assert f_def["host_v4"] == "DROP_TIMEOUT"
        if "host_v6" in f_def:
            assert f_def["host_v6"] == "DROP_TIMEOUT"
        assert f_def_fw["v4_drops"].get("127.0.0.0/8", 0) >= 2
        assert f_def_fw["v6_drops"].get("::1/128", 0) >= 1

        # Verify kernel iptables DROP rules & packet counters for LAN, link-local, and VPN CGNAT
        assert "192.168.0.0/16" in f_def_fw["v4_drops"]
        assert "169.254.0.0/16" in f_def_fw["v4_drops"]
        assert "100.64.0.0/10" in f_def_fw["v4_drops"]
        if "default " in str(f_def_fw["v4_routes"]):
            assert f_def["lan_v4"] == "DROP_TIMEOUT"
            assert f_def["linklocal_v4"] == "DROP_TIMEOUT"
            assert f_def["vpn_cgnat_v4"] == "DROP_TIMEOUT"
            assert f_def_fw["v4_drops"]["192.168.0.0/16"] >= 1
            assert f_def_fw["v4_drops"]["169.254.0.0/16"] >= 1
            assert f_def_fw["v4_drops"]["100.64.0.0/10"] >= 1
        else:
            assert not str(f_def["lan_v4"]).startswith("ALLOWED")
            assert not str(f_def["linklocal_v4"]).startswith("ALLOWED")
            assert not str(f_def["vpn_cgnat_v4"]).startswith("ALLOWED")

        # IPv6 ULA & VPN rules MUST be installed; assert exact DROP packet counters when IPv6 route exists
        assert "fc00::/7" in f_def_fw["v6_drops"]
        assert "2001:db8:42::/48" in f_def_fw["v6_drops"]
        if "default " in str(f_def_fw["v6_routes"]):
            assert f_def["ula_v6"] == "DROP_TIMEOUT"
            assert f_def["vpn_v6"] == "DROP_TIMEOUT"
            assert f_def_fw["v6_drops"]["fc00::/7"] >= 1
            assert f_def_fw["v6_drops"]["2001:db8:42::/48"] >= 1
        else:
            assert not str(f_def["ula_v6"]).startswith("ALLOWED")
            assert not str(f_def["vpn_v6"]).startswith("ALLOWED")

        # 2. Filter (allow_loopback=True + both forwarding directions — positive allow-case controls!)
        f_fwd, f_fwd_host, f_fwd_fw = _run_probe(
            mode="filter",
            allow_loopback=True,
            host_ports=[host_v4_port],
            expose_ports=[expose_port],
            extra_cidrs=vpn_cidrs,
            tag="filter-fwd",
            host_connect_expose=True,
        )
        assert f_fwd["sandbox_lo_v4"] == "ALLOWED:LO_OK"
        assert f_fwd["sandbox_lo_v6"] == "ALLOWED:LO_OK"
        assert f_fwd["host_v4"] == "ALLOWED:HOST_V4_OK"
        assert f_fwd_host["host_to_sandbox"] == "ALLOWED:SANDBOX_OK"
        if "default " in str(f_fwd_fw["v4_routes"]):
            assert f_fwd["lan_v4"] == "DROP_TIMEOUT"
            assert f_fwd["vpn_cgnat_v4"] == "DROP_TIMEOUT"
            assert f_fwd_fw["v4_drops"]["192.168.0.0/16"] >= 1
            assert f_fwd_fw["v4_drops"]["100.64.0.0/10"] >= 1

        # 3. Audit (allow_loopback=False + configured forwards MUST be stripped + capture retained)
        a_def, a_def_host, a_def_fw = _run_probe(
            mode="audit",
            allow_loopback=False,
            host_ports=[host_v4_port],
            expose_ports=[expose_port],
            extra_cidrs=[],
            tag="audit-default",
            host_connect_expose=True,
        )
        assert a_def["sandbox_lo_v4"] == "DROP_TIMEOUT"
        assert a_def["sandbox_lo_v6"] == "DROP_TIMEOUT"
        assert a_def["host_v4"] == "DROP_TIMEOUT"
        if "host_v6" in a_def:
            assert a_def["host_v6"] == "DROP_TIMEOUT"
        assert a_def_fw["v4_drops"].get("127.0.0.0/8", 0) >= 2
        assert a_def_fw["v6_drops"].get("::1/128", 0) >= 1
        assert str(a_def_host["host_to_sandbox"]).startswith("BLOCKED:")
        assert "192.168.0.0/16" in a_def_fw["v4_drops"]
        assert "169.254.0.0/16" in a_def_fw["v4_drops"]
        assert "fc00::/7" in a_def_fw["v6_drops"]
        if "default " in str(a_def_fw["v4_routes"]):
            assert a_def["lan_v4"] == "DROP_TIMEOUT"
            assert a_def["linklocal_v4"] == "DROP_TIMEOUT"
            assert a_def_fw["v4_drops"]["192.168.0.0/16"] >= 1
            assert a_def_fw["v4_drops"]["169.254.0.0/16"] >= 1
        else:
            assert not str(a_def["lan_v4"]).startswith("ALLOWED")
            assert not str(a_def["linklocal_v4"]).startswith("ALLOWED")
        if "default " in str(a_def_fw["v6_routes"]):
            assert a_def["ula_v6"] == "DROP_TIMEOUT"
            assert a_def_fw["v6_drops"]["fc00::/7"] >= 1
        else:
            assert not str(a_def["ula_v6"]).startswith("ALLOWED")

        # 4. Audit (allow_loopback=True -> sandbox loopback allowed, host services still unreachable)
        a_lo, _, _ = _run_probe(
            mode="audit",
            allow_loopback=True,
            host_ports=[],
            expose_ports=[],
            extra_cidrs=[],
            tag="audit-lo",
        )
        assert a_lo["sandbox_lo_v4"] == "ALLOWED:LO_OK"
        assert a_lo["sandbox_lo_v6"] == "ALLOWED:LO_OK"
        assert a_lo["host_v4"] == "REFUSED"

        # 5. Audit capture retained after exit in private helpers dir with mode 0600 and preserved by cleanup planner
        audit_pcaps = sorted((rt_dir / "bui" / "helpers").glob("bui-audit-*/audit.pcap"))
        assert len(audit_pcaps) >= 2
        for pcap in audit_pcaps:
            st = os.lstat(pcap)
            assert stat.S_ISREG(st.st_mode)
            assert stat.S_IMODE(st.st_mode) == 0o600
            assert pcap.read_bytes()[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4")

        plan = plan_temp_cleanup(
            tmp_dir=tmp_path / "empty-tmp",
            running_dir=rt_dir / "bui" / "running",
            extra_helper_dirs=(rt_dir / "bui" / "helpers",),
        )
        for pcap in audit_pcaps:
            assert pcap.parent in plan.audit_retained
            assert pcap.parent not in plan.to_remove
    finally:
        stop_ev.set()
        for srv, t in host_servers:
            try:
                srv.close()
            except OSError:
                pass
            t.join(timeout=2.0)


def test_live_pasta_enforces_unshare_pid_when_profile_disables_it_359(tmp_path, monkeypatch):
    """Live (#359 / F-17): Even with unshare_pid=False in profile, pasta forces --unshare-pid
    so the sandbox cannot see or signal control_server.py or dns_proxy_script.py while
    `bui net cut` remains functional."""
    import json
    import shutil
    import threading
    import time
    from pathlib import Path

    from bui.core.model import BoundDirectory, SandboxConfig
    from bui.core.net.control import NetControlClient
    from bui.core.net.pasta_exec import execute_with_pasta

    if not shutil.which("pasta") or not shutil.which("bwrap") or not Path("/usr/bin/python3").exists():
        pytest.skip("pasta, bwrap, or /usr/bin/python3 unavailable")

    rt_dir = tmp_path / "rt359"
    rt_dir.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))

    ctrl_sock = rt_dir / "bui" / "net359.sock"
    ready_file = tmp_path / "ready.json"
    stop_file = tmp_path / "stop.flag"
    out_file = tmp_path / "probe_out.json"

    probe = (
        "import json, os, time\n"
        "from pathlib import Path\n"
        "cmdlines = {}\n"
        "for entry in Path('/proc').iterdir():\n"
        "    if not entry.name.isdigit():\n"
        "        continue\n"
        "    try:\n"
        "        cmd = (entry / 'cmdline').read_bytes().replace(b'\\x00', b' ').decode('utf-8', 'replace').strip()\n"
        "    except OSError:\n"
        "        continue\n"
        "    cmdlines[int(entry.name)] = cmd\n"
        f"Path({str(ready_file)!r}).write_text(json.dumps({{'pid': os.getpid(), 'cmdlines': cmdlines}}))\n"
        f"stop_p = Path({str(stop_file)!r})\n"
        "deadline = time.monotonic() + 12.0\n"
        "while time.monotonic() < deadline and not stop_p.exists():\n"
        "    time.sleep(0.05)\n"
        "kill_results = {}\n"
        "if stop_p.exists():\n"
        "    try:\n"
        "        targets = json.loads(stop_p.read_text())\n"
        "    except Exception:\n"
        "        targets = []\n"
        "    for tpid in targets:\n"
        "        try:\n"
        "            os.kill(int(tpid), 0)\n"
        "            kill_results[str(tpid)] = 'SIGNALABLE'\n"
        "        except ProcessLookupError:\n"
        "            kill_results[str(tpid)] = 'ESRCH'\n"
        "        except PermissionError:\n"
        "            kill_results[str(tpid)] = 'EPERM'\n"
        f"Path({str(out_file)!r}).write_text(json.dumps({{'pid': os.getpid(), 'cmdlines': cmdlines, 'kill_results': kill_results}}))\n"
    )

    cfg = SandboxConfig(
        command=["/usr/bin/python3", "-c", probe],
        bound_dirs=[
            *(BoundDirectory(path=Path(p), readonly=True) for p in ("/usr", "/bin", "/lib", "/lib64", "/sbin") if Path(p).exists()),
            BoundDirectory(path=tmp_path, readonly=False),
        ],
    )
    # Deliberately disable unshare_pid in profile to verify pasta forces --unshare-pid (#359)
    cfg.namespace.unshare_pid = False
    cfg.namespace.enable_seccomp = False
    cfg.namespace.seccomp_strict = False
    cfg.network.share_net = True
    cfg.network.network_mode = "filter"
    cfg.network.hostname_mode = "whitelist"
    cfg.network.hostname_hosts = ["example.invalid"]
    cfg.network.bind_resolv_conf = False
    cfg.network.bind_ssl_certs = False
    cfg.desktop.allow_dbus = False
    cfg.desktop.allow_display = False
    cfg.desktop.allow_audio = False

    exec_rc: list[int] = []
    exec_err: list[BaseException] = []

    def _run() -> None:
        try:
            rc = execute_with_pasta(
                cfg,
                None,
                lambda c, fm: c.build_command(fm),
                use_pty=False,
                quiet=True,
                net_control_socket=ctrl_sock,
            )
            exec_rc.append(rc)
        except BaseException as exc:
            exec_err.append(exc)

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    try:
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline and not ready_file.exists():
            if not t.is_alive():
                break
            time.sleep(0.05)
        assert ready_file.exists(), f"sandbox did not start: err={exec_err} rc={exec_rc}"

        # Wait briefly for control server socket, then verify `bui net cut` works
        while time.monotonic() < deadline and not ctrl_sock.exists():
            time.sleep(0.05)
        assert ctrl_sock.exists(), "control_server.py socket missing"

        client = NetControlClient(ctrl_sock, timeout=3.0)
        status = client.status()
        assert status["ok"] is True
        assert status["dns"]["has_proxy"] is True

        # Find real host PIDs of control_server.py and dns_proxy_script.py in our pasta session
        infra_pids: list[int] = []
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                cmd = (entry / "cmdline").read_bytes().decode("utf-8", "replace")
            except OSError:
                continue
            if str(ctrl_sock) in cmd or (str(rt_dir) in cmd and "dns_proxy_script.py" in cmd):
                infra_pids.append(int(entry.name))
        assert infra_pids, "Expected live control_server.py / dns_proxy_script.py host PIDs"

        # Engage `bui net cut` while sandbox is running
        cut = client.cut_network()
        assert cut["ok"] is True and cut["cut"] is True

        stop_file.write_text(json.dumps(infra_pids), encoding="utf-8")
        t.join(timeout=10.0)
        assert not t.is_alive()
        assert not exec_err, f"execute_with_pasta raised: {exec_err}"
        assert exec_rc == [0]

        result = json.loads(out_file.read_text(encoding="utf-8"))
        # Sandbox must run inside its own PID namespace (only PID 1 bwrap + child python visible)
        assert result["pid"] <= 10
        assert len(result["cmdlines"]) <= 3
        all_cmds = " ".join(result["cmdlines"].values())
        assert "control_server.py" not in all_cmds
        assert "dns_proxy_script.py" not in all_cmds
        assert not any(
            cmd.split()[0].endswith("/pasta") or cmd.split()[0] == "pasta"
            for cmd in result["cmdlines"].values()
            if cmd.split()
        )
        # Attempting to signal host PIDs of control_server/dns_proxy must NOT reach them
        for pid_str, outcome in result["kill_results"].items():
            assert outcome == "ESRCH", f"PID {pid_str} unexpectedly reachable: {outcome}"
    finally:
        if not stop_file.exists():
            stop_file.write_text("[]", encoding="utf-8")
        t.join(timeout=5.0)


def test_live_pasta_block_host_severs_active_tcp_connection_via_dns_deny_370(tmp_path, monkeypatch):
    """#370: Live `block-host` in blacklist mode populates BUI_DNS_DENY and severs ALREADY-OPEN TCP flows."""
    import shutil
    import sys
    from pathlib import Path

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))

    from bui.core.model import BoundDirectory, SandboxConfig
    from bui.core.net.dns_forward import read_dns_forwarding
    from bui.core.net.filtering import (
        build_pasta_bootstrap_cmd,
        create_launch_plan,
        validate_filtering_requirements,
    )
    from bui.core.net.pasta_args import generate_pasta_args

    if not shutil.which("pasta") or not shutil.which("bwrap") or not shutil.which("ip"):
        pytest.skip("requires pasta, bwrap, and ip")

    target_ip = "93.184.216.34"
    echo_port = 19370
    host_resolv = tmp_path / "host-resolv.conf"
    host_resolv.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
    dns = read_dns_forwarding(host_resolv)

    connected_flag = tmp_path / "connected.flag"
    blocked_flag = tmp_path / "blocked.flag"
    result_file = tmp_path / "result370.json"

    # Sandbox client:
    # 1. Resolves evil.example -> 93.184.216.34 via local DNS proxy (recording it in _resolved_history)
    # 2. Opens persistent TCP connection to (resolved_ip, echo_port), sends PING1, verifies ECHO:PING1
    # 3. Signals host via connected_flag and waits for blocked_flag (after live block-host)
    # 4. Sends PING2 on the ALREADY-OPEN TCP socket -> MUST fail/timeout due to BUI_DNS_DENY!
    # 5. Verifies new TCP connect and new DNS lookup for evil.example also fail!
    sandbox_probe = f"""
import json, pathlib, socket, struct, time

resolver = next(
    line.split()[1]
    for line in pathlib.Path("/etc/resolv.conf").read_text().splitlines()
    if line.startswith("nameserver ")
)
query = struct.pack("!6H", 0x4242, 0x0100, 1, 0, 0, 0) + b"\\x04evil\\x07example\\x00" + struct.pack("!HH", 1, 1)

def dns_lookup():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        u.settimeout(3.0)
        u.sendto(query, (resolver, 53))
        resp, _ = u.recvfrom(4096)
    rcode = resp[3] & 0x0F
    ancount = struct.unpack("!H", resp[6:8])[0]
    ip = socket.inet_ntoa(resp[-4:]) if rcode == 0 and ancount > 0 else None
    return rcode, ip

rcode1, resolved_ip = dns_lookup()
assert rcode1 == 0 and resolved_ip == {target_ip!r}, (rcode1, resolved_ip)

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(3.0)
s.connect((resolved_ip, {echo_port}))
s.sendall(b"PING1\\n")
reply1 = s.recv(64).decode("utf-8", errors="replace").strip()
assert reply1 == "ECHO:PING1", f"unexpected reply1: {{reply1!r}}"

pathlib.Path({str(connected_flag)!r}).write_text("connected")
deadline = time.monotonic() + 15.0
while time.monotonic() < deadline and not pathlib.Path({str(blocked_flag)!r}).exists():
    time.sleep(0.05)
assert pathlib.Path({str(blocked_flag)!r}).exists(), "host never signaled blocked_flag"

# Already-open TCP connection MUST be severed by BUI_DNS_DENY (packets dropped -> timeout/error)
s.settimeout(0.8)
existing_flow_blocked = False
try:
    s.sendall(b"PING2\\n")
    data2 = s.recv(64)
    if not data2:
        existing_flow_blocked = True
except (TimeoutError, OSError):
    existing_flow_blocked = True
finally:
    s.close()

# New TCP connection to the same IP MUST also be blocked
new_conn_blocked = False
try:
    s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s2.settimeout(0.6)
    s2.connect((resolved_ip, {echo_port}))
    s2.close()
except (TimeoutError, OSError):
    new_conn_blocked = True

# New DNS lookup for evil.example MUST return NXDOMAIN
rcode2, ip2 = dns_lookup()
pathlib.Path({str(result_file)!r}).write_text(json.dumps({{
    "reply1": reply1,
    "existing_flow_blocked": existing_flow_blocked,
    "new_conn_blocked": new_conn_blocked,
    "rcode2": rcode2,
    "ip2": ip2,
}}))
"""

    cfg = SandboxConfig(
        command=["/usr/bin/python3", "-c", sandbox_probe],
        bound_dirs=[
            *(BoundDirectory(path=Path(p), readonly=True) for p in ("/usr", "/bin", "/lib", "/lib64", "/sbin") if Path(p).exists()),
            BoundDirectory(path=tmp_path, readonly=False),
        ],
    )
    cfg.namespace.enable_seccomp = False
    cfg.namespace.seccomp_strict = False
    cfg.network.share_net = True
    cfg.network.network_mode = "filter"
    cfg.network.ip_mode = "off"
    cfg.network.hostname_mode = "blacklist"
    cfg.network.hostname_hosts = []
    cfg.network.bind_resolv_conf = False
    cfg.network.bind_ssl_certs = False
    cfg.desktop.allow_dbus = False
    cfg.desktop.allow_display = False
    cfg.desktop.allow_audio = False

    nf = cfg.network_filter
    iptables, ip6tables, multicall = validate_filtering_requirements(nf)
    work_dir = tmp_path / "work370"
    work_dir.mkdir(mode=0o700)
    ctrl_sock = tmp_path / "ctrl370.sock"
    plan_path = create_launch_plan(
        nf,
        cfg.build_command(),
        iptables,
        ip6tables,
        multicall,
        work_dir,
        dns_forwarding=dns,
        control_socket_path=ctrl_sock,
    )
    inner_cmd = generate_pasta_args(nf, dns_forwarding=dns) + ["--", *build_pasta_bootstrap_cmd(plan_path)]

    # Orchestrator runs under unshare --map-user 1000 so SO_PEERCRED matches inner pasta's control_server
    orch_script = tmp_path / "orch370.py"
    orch_script.write_text(
        f"""
import json, pathlib, subprocess, sys, time
sys.path.insert(0, {str(Path(__file__).resolve().parents[1] / "src")!r})
from bui.core.net.control import NetControlClient

proc = subprocess.Popen({inner_cmd!r}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
try:
    deadline = time.monotonic() + 20.0
    conn_f = pathlib.Path({str(connected_flag)!r})
    while time.monotonic() < deadline and not conn_f.exists():
        if proc.poll() is not None:
            raise SystemExit(f"inner exited early ({{proc.returncode}}): {{proc.stderr.read()}}")
        time.sleep(0.05)
    assert conn_f.exists(), "sandbox never reached connected state"

    sock_p = pathlib.Path({str(ctrl_sock)!r})
    while time.monotonic() < deadline and not sock_p.exists():
        time.sleep(0.05)
    client = NetControlClient(sock_p, timeout=5.0)
    resp = client.block_host("evil.example")
    assert resp["ok"] is True, resp
    assert "evil.example" in resp["dns"]["hosts"], resp

    pathlib.Path({str(blocked_flag)!r}).write_text("blocked")
    out, err = proc.communicate(timeout=20.0)
    if proc.returncode != 0:
        raise SystemExit(f"inner failed ({{proc.returncode}}): {{out}} {{err}}")
finally:
    if proc.poll() is None:
        proc.kill()
        proc.wait(timeout=3.0)
""",
        encoding="utf-8",
    )

    # Outer harness inside disposable pasta netns:
    # 1. Assigns 93.184.216.34/32 to outer lo (isolated inside outer netns)
    # 2. Serves DNS (127.0.0.53:53 -> 93.184.216.34) and persistent line echo TCP on 93.184.216.34:19370
    # 3. Executes unshare --user --map-user 1000 --map-group 1000 -- python3 orch370.py
    outer_harness = tmp_path / "outer370.py"
    outer_harness.write_text(
        f"""
import socket, struct, subprocess, sys, threading

subprocess.run(["ip", "addr", "add", "{target_ip}/32", "dev", "lo"], check=True)

def dns_answer(query):
    header = query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
    record = b"\\xc0\\x0c" + struct.pack("!HHIH", 1, 1, 60, 4)
    return header + query[12:] + record + socket.inet_aton({target_ip!r})

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("127.0.0.53", 53))
def _dns_loop():
    while True:
        try:
            q, peer = udp.recvfrom(65535)
            udp.sendto(dns_answer(q), peer)
        except OSError:
            break

echo = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
echo.bind(({target_ip!r}, {echo_port}))
echo.listen(8)
def _handle_conn(conn):
    with conn:
        buf = b""
        while True:
            try:
                chunk = conn.recv(1024)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            while b"\\n" in buf:
                line, buf = buf.split(b"\\n", 1)
                conn.sendall(b"ECHO:" + line + b"\\n")

def _echo_loop():
    while True:
        try:
            c, _ = echo.accept()
            threading.Thread(target=_handle_conn, args=(c,), daemon=True).start()
        except OSError:
            break

threading.Thread(target=_dns_loop, daemon=True).start()
threading.Thread(target=_echo_loop, daemon=True).start()
try:
    rc = subprocess.run(
        ["unshare", "--user", "--map-user", "1000", "--map-group", "1000", "--",
         {str(Path(sys.executable).resolve())!r}, {str(orch_script)!r}],
        timeout=45,
    ).returncode
    sys.exit(rc)
finally:
    udp.close()
    echo.close()
""",
        encoding="utf-8",
    )

    outer = [
        "pasta", "--config-net", "--quiet",
        "-a", "192.0.2.2", "-n", "24", "-g", "192.0.2.1",
        "-a", "fd00:1::2", "-g", "fd00:1::1",
        "-t", "none", "-u", "none", "-T", "none", "-U", "none",
        "--", str(Path(sys.executable).resolve()), str(outer_harness),
    ]
    res = subprocess.run(outer, text=True, capture_output=True, timeout=60)
    assert res.returncode == 0, res.stdout + res.stderr
    assert result_file.is_file(), f"probe did not write result: {res.stdout} {res.stderr}"
    data = json.loads(result_file.read_text(encoding="utf-8"))
    assert data["reply1"] == "ECHO:PING1"
    assert data["existing_flow_blocked"] is True
    assert data["new_conn_blocked"] is True
    assert data["rcode2"] == 3 and data["ip2"] is None
