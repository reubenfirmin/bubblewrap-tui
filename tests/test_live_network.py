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
        with monkeypatch.context() as scoped:
            scoped.setattr("bui.core.virtual_files.tempfile.tempdir", str(tmp_path))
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

    # Avoid real systemd user scope dependency in isolated test runs
    monkeypatch.setattr("bui.core.net.pasta_exec._wrap_scope_if_needed", lambda cmd, *_a, **_kw: cmd)

    def _run_probe(
        *,
        mode: str,
        allow_loopback: bool,
        host_ports: list[int],
        expose_ports: list[int],
        extra_cidrs: list[str],
        tag: str,
        host_connect_expose: bool = False,
    ) -> tuple[dict[str, object], dict[str, object]]:
        res_file = tmp_path / f"res-{tag}.json"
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
    except OSError as e:
        return f"BLOCKED:{{e.errno}}"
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
out["vpn_ula_v6"] = tcp_probe(socket.AF_INET6, "fd12:3456:789a::1", 80, timeout=0.35)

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

        return json.loads(res_file.read_text(encoding="utf-8")), host_meta

    try:
        vpn_cidrs = ["100.64.0.0/10", "fd12:3456:789a::/48"]

        # 1. Filter (untrusted default: allow_loopback=False, no forwards)
        f_def, _ = _run_probe(
            mode="filter",
            allow_loopback=False,
            host_ports=[],
            expose_ports=[],
            extra_cidrs=vpn_cidrs,
            tag="filter-default",
        )
        assert f_def["sandbox_lo_v4"].startswith("BLOCKED:")
        assert f_def["sandbox_lo_v6"].startswith("BLOCKED:")
        assert f_def["host_v4"].startswith("BLOCKED:")
        if "host_v6" in f_def:
            assert f_def["host_v6"].startswith("BLOCKED:")
        assert f_def["lan_v4"].startswith("BLOCKED:")
        assert f_def["linklocal_v4"].startswith("BLOCKED:")
        assert f_def["vpn_cgnat_v4"].startswith("BLOCKED:")
        assert f_def["ula_v6"].startswith("BLOCKED:")
        assert f_def["vpn_ula_v6"].startswith("BLOCKED:")

        # 2. Filter (allow_loopback=True + both forwarding directions)
        f_fwd, f_fwd_host = _run_probe(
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
        assert f_fwd["lan_v4"].startswith("BLOCKED:")
        assert f_fwd["vpn_cgnat_v4"].startswith("BLOCKED:")

        # 3. Audit (allow_loopback=False + configured forwards MUST be stripped + capture retained)
        a_def, a_def_host = _run_probe(
            mode="audit",
            allow_loopback=False,
            host_ports=[host_v4_port],
            expose_ports=[expose_port],
            extra_cidrs=[],
            tag="audit-default",
            host_connect_expose=True,
        )
        assert a_def["sandbox_lo_v4"].startswith("BLOCKED:")
        assert a_def["sandbox_lo_v6"].startswith("BLOCKED:")
        assert a_def["host_v4"].startswith("BLOCKED:")
        if "host_v6" in a_def:
            assert a_def["host_v6"].startswith("BLOCKED:")
        assert a_def_host["host_to_sandbox"].startswith("BLOCKED:")
        assert a_def["lan_v4"].startswith("BLOCKED:")
        assert a_def["linklocal_v4"].startswith("BLOCKED:")
        assert a_def["ula_v6"].startswith("BLOCKED:")

        # 4. Audit (allow_loopback=True -> sandbox loopback allowed, host services still blocked)
        a_lo, _ = _run_probe(
            mode="audit",
            allow_loopback=True,
            host_ports=[],
            expose_ports=[],
            extra_cidrs=[],
            tag="audit-lo",
        )
        assert a_lo["sandbox_lo_v4"] == "ALLOWED:LO_OK"
        assert a_lo["sandbox_lo_v6"] == "ALLOWED:LO_OK"
        assert a_lo["host_v4"].startswith("BLOCKED:")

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
