"""Opt-in offline isolation checks: BUI_TEST_NETWORK=1 uv run ... pytest this file.

Requires bubblewrap and rootless user/network namespaces. Only controlled
loopback and abstract Unix listeners are used; no DNS or internet is needed.
"""

import errno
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
        with pytest.raises(SystemExit) as exc:
            execute_sandbox(
                loaded, vfiles.get_file_map(), lambda cfg, files: cfg.build_command(files),
                None, [],
            )
        result = results[-1]
        assert exc.value.code == 0, result.stdout + result.stderr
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
