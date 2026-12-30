"""Host-side client, typed results, and daemon spawner for live port forwarding (#271).

Separated from ``port_forwarder.py`` so the standalone ``python3 -I`` daemon
remains purely self-contained while host callers receive typed results.
"""

from __future__ import annotations

import json
import socket
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from bui.core.net import port_forwarder
from bui.core.net.port_forwarder import (
    AmbiguousPortSelectionError,
    PortForwardError,
    PortForwardNotFoundError,
)
from bui.core.primitives.proc import read_pid_starttime

if TYPE_CHECKING:
    from bui.core.runtime.registry import RunningInstance

__all__ = [
    "AmbiguousPortSelectionError",
    "PortForwardClient",
    "PortForwardError",
    "PortForwardNotFoundError",
    "PortForwardResult",
    "ensure_port_forwarder",
    "expose_instance_port",
    "expose_instance_port_result",
    "extract_incomplete_drain_details",
    "get_port_forward_socket_path",
    "list_instance_forwards",
    "stop_instance_forwarder",
    "suspend_instance_forwarder",
    "suspend_instance_forwarder_result",
    "unexpose_instance_port",
    "unexpose_instance_port_result",
]


@dataclass(frozen=True)
class PortForwardResult:
    """Typed response returned by ``PortForwardClient`` operations (#271)."""

    ok: bool
    forwards: tuple[dict[str, Any], ...] = ()
    forward: dict[str, Any] | None = None
    removed: tuple[dict[str, Any], ...] = ()
    suspended: bool = False
    net_cut: bool = False
    paused: bool = False
    incomplete: bool = False
    raw: dict[str, Any] | None = None

    @property
    def incomplete_details(self) -> tuple[str, ...]:
        return tuple(extract_incomplete_drain_details(self))

    @classmethod
    def from_response(cls, resp: dict[str, Any]) -> PortForwardResult:
        fwd = resp.get("forward")
        return cls(
            ok=bool(resp.get("ok", False)),
            forwards=tuple(dict(item) for item in resp.get("forwards", ()) if isinstance(item, dict)),
            forward=dict(fwd) if isinstance(fwd, dict) else None,
            removed=tuple(dict(item) for item in resp.get("removed", ()) if isinstance(item, dict)),
            suspended=bool(resp.get("suspended", False)),
            net_cut=bool(resp.get("net_cut", False)),
            paused=bool(resp.get("paused", False)),
            incomplete=bool(resp.get("incomplete", False)),
            raw=dict(resp),
        )


def extract_incomplete_drain_details(
    outcome: PortForwardResult | list[dict[str, Any]] | tuple[dict[str, Any], ...],
) -> list[str]:
    """Extract human-readable incomplete-drain details shared by CLI and Manager (#271, #281)."""
    details: list[str] = []
    if isinstance(outcome, PortForwardResult):
        entries = outcome.removed
        top_incomplete = outcome.incomplete
    else:
        entries = tuple(outcome)
        top_incomplete = False

    for entry in entries:
        if isinstance(entry, dict) and (entry.get("incomplete") or entry.get("drain_error")):
            details.append(str(entry.get("drain_error") or "active connections still draining"))

    if top_incomplete and not details:
        details.append("active connections still draining")
    return details


def get_port_forward_socket_path(
    instance_id: str,
    *,
    running_dir: Path | None = None,
) -> Path:
    """Return the host Unix socket path for an instance's live port forwarder."""
    from bui.core.runtime.registry import get_running_dir

    return get_running_dir(running_dir) / f"{instance_id}.fwd.sock"


class PortForwardClient:
    """JSON-line Unix socket client for an instance's live host port forwarder."""

    def __init__(self, socket_path: Path | str, *, timeout: float = 3.0) -> None:
        self.socket_path = Path(socket_path)
        self.timeout = timeout

    def request_result(self, payload: dict[str, Any]) -> PortForwardResult:
        """Send ``payload`` and return a typed ``PortForwardResult`` without side-effect mutation (#271)."""
        resp = self.request(payload)
        return PortForwardResult.from_response(resp)

    def request(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.socket_path.exists():
            raise PortForwardError(f"Port forwarder socket not found: {self.socket_path}")

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(str(self.socket_path))
            sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            data = b""
            while b"\n" not in data and len(data) < 262144:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        except OSError as e:
            raise PortForwardError(f"Failed to communicate with {self.socket_path}: {e}") from e
        finally:
            sock.close()

        line = data.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        if not line:
            raise PortForwardError("Empty response from port forwarder")
        try:
            resp = json.loads(line)
        except json.JSONDecodeError as e:
            raise PortForwardError(f"Invalid JSON response: {e}") from e

        if not resp.get("ok"):
            if resp.get("ambiguous"):
                raise AmbiguousPortSelectionError(
                    resp.get("error") or "Multiple active port forwards match"
                )
            raise PortForwardError(resp.get("error") or "Port forward command failed")
        return resp

    def status_result(self) -> PortForwardResult:
        return self.request_result({"cmd": "status"})

    def list_forwards(self) -> list[dict[str, Any]]:
        resp = self.request({"cmd": "list"})
        return list(resp.get("forwards", []))

    def expose_result(
        self,
        sandbox_port: int,
        *,
        host_port: int | None = None,
        host_addr: str = "127.0.0.1",
        sandbox_addr: str = "auto",
    ) -> PortForwardResult:
        return self.request_result({
            "cmd": "expose",
            "sandbox_port": int(sandbox_port),
            "host_port": int(host_port if host_port is not None else sandbox_port),
            "host_addr": host_addr,
            "sandbox_addr": sandbox_addr,
        })

    def expose(
        self,
        sandbox_port: int,
        *,
        host_port: int | None = None,
        host_addr: str = "127.0.0.1",
        sandbox_addr: str = "auto",
    ) -> dict[str, Any]:
        res = self.expose_result(
            sandbox_port,
            host_port=host_port,
            host_addr=host_addr,
            sandbox_addr=sandbox_addr,
        )
        return dict(res.forward or {})

    def unexpose_result(
        self,
        *,
        sandbox_port: int | None = None,
        host_port: int | None = None,
        host_addr: str | None = None,
    ) -> PortForwardResult:
        payload: dict[str, Any] = {"cmd": "unexpose"}
        if sandbox_port is not None:
            payload["sandbox_port"] = int(sandbox_port)
        if host_port is not None:
            payload["host_port"] = int(host_port)
        if host_addr is not None:
            payload["host_addr"] = host_addr
        try:
            return self.request_result(payload)
        except PortForwardError as exc:
            if "No matching active port forward found" in str(exc):
                raise PortForwardNotFoundError(str(exc)) from exc
            raise

    def unexpose(
        self,
        *,
        sandbox_port: int | None = None,
        host_port: int | None = None,
        host_addr: str | None = None,
    ) -> list[dict[str, Any]]:
        return list(
            self.unexpose_result(
                sandbox_port=sandbox_port,
                host_port=host_port,
                host_addr=host_addr,
            ).removed
        )

    def pause_result(self) -> PortForwardResult:
        return self.request_result({"cmd": "pause"})

    def resume_result(self) -> PortForwardResult:
        return self.request_result({"cmd": "resume"})

    def pause_forwards(self) -> dict[str, Any]:
        return self.request({"cmd": "pause"})

    def resume_forwards(self) -> dict[str, Any]:
        return self.request({"cmd": "resume"})

    def shutdown(self) -> None:
        self.request({"cmd": "shutdown"})


def ensure_port_forwarder(
    instance: "RunningInstance",
    *,
    running_dir: Path | None = None,
    startup_timeout: float = 3.0,
) -> PortForwardClient:
    """Connect to an instance's host port forwarder, spawning it detached on demand."""
    if not instance.net_control_socket:
        raise PortForwardError(
            f"Instance '{instance.instance_id}' does not have a live network control socket "
            "(live port forwarding requires pasta filter mode)."
        )
    net_sock = Path(instance.net_control_socket)
    if not net_sock.exists():
        raise PortForwardError(f"Network control socket not found: {net_sock}")

    fwd_sock = get_port_forward_socket_path(instance.instance_id, running_dir=running_dir)
    if fwd_sock.exists():
        client = PortForwardClient(fwd_sock, timeout=1.0)
        try:
            client.list_forwards()
            client.timeout = 3.0
            return client
        except PortForwardError:
            fwd_sock.unlink(missing_ok=True)

    watch_start = instance.root_pid_starttime
    if watch_start is None:
        watch_start = read_pid_starttime(instance.root_pid)
    daemon_script = Path(port_forwarder.__file__).resolve()
    cmd = [
        sys.executable,
        "-I",
        str(daemon_script),
        "--socket",
        str(fwd_sock),
        "--net-socket",
        str(net_sock),
        "--watch-pid",
        str(instance.root_pid),
    ]
    if watch_start is not None:
        cmd.extend(["--watch-pid-starttime", str(watch_start)])
    proc = port_forwarder.subprocess.Popen(
        cmd,
        stdin=port_forwarder.subprocess.DEVNULL,
        stdout=port_forwarder.subprocess.DEVNULL,
        stderr=port_forwarder.subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )

    deadline = time.monotonic() + startup_timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise PortForwardError(f"Port forwarder daemon exited prematurely (code {proc.returncode})")
        if fwd_sock.exists():
            client = PortForwardClient(fwd_sock, timeout=1.0)
            try:
                client.list_forwards()
                client.timeout = 3.0
                return client
            except PortForwardError:
                pass
        time.sleep(0.03)

    raise PortForwardError("Timed out waiting for host port forwarder daemon to start")


def list_instance_forwards(
    instance: "RunningInstance",
    *,
    running_dir: Path | None = None,
    timeout: float = 0.75,
) -> list[dict[str, Any]]:
    """Return active live host forwards for ``instance`` (fast no-op when inactive)."""
    fwd_sock = get_port_forward_socket_path(instance.instance_id, running_dir=running_dir)
    if not fwd_sock.exists():
        return []
    try:
        return PortForwardClient(fwd_sock, timeout=timeout).list_forwards()
    except PortForwardError:
        return []


def expose_instance_port_result(
    instance: "RunningInstance",
    sandbox_port: int,
    *,
    host_port: int | None = None,
    host_addr: str = "127.0.0.1",
    sandbox_addr: str = "auto",
    running_dir: Path | None = None,
) -> PortForwardResult:
    """Expose ``sandbox_port`` on the host live and return a typed :class:`PortForwardResult` (#271)."""
    client = ensure_port_forwarder(instance, running_dir=running_dir)
    return client.expose_result(
        sandbox_port,
        host_port=host_port,
        host_addr=host_addr,
        sandbox_addr=sandbox_addr,
    )


def expose_instance_port(
    instance: "RunningInstance",
    sandbox_port: int,
    *,
    host_port: int | None = None,
    host_addr: str = "127.0.0.1",
    sandbox_addr: str = "auto",
    running_dir: Path | None = None,
) -> dict[str, Any]:
    """Expose ``sandbox_port`` on the host live (compatibility wrapper returning the forward dict)."""
    res = expose_instance_port_result(
        instance,
        sandbox_port,
        host_port=host_port,
        host_addr=host_addr,
        sandbox_addr=sandbox_addr,
        running_dir=running_dir,
    )
    return dict(res.forward or {})


def unexpose_instance_port_result(
    instance: "RunningInstance",
    *,
    sandbox_port: int | None = None,
    host_port: int | None = None,
    host_addr: str | None = None,
    running_dir: Path | None = None,
) -> PortForwardResult:
    """Remove an active live host forward and return a typed :class:`PortForwardResult` (#271)."""
    fwd_sock = get_port_forward_socket_path(instance.instance_id, running_dir=running_dir)
    if not fwd_sock.exists():
        raise PortForwardNotFoundError("No active live port forwards for this instance")
    client = PortForwardClient(fwd_sock)
    return client.unexpose_result(
        sandbox_port=sandbox_port,
        host_port=host_port,
        host_addr=host_addr,
    )


def unexpose_instance_port(
    instance: "RunningInstance",
    *,
    sandbox_port: int | None = None,
    host_port: int | None = None,
    host_addr: str | None = None,
    running_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Remove an active live host forward (compatibility wrapper returning removed entries)."""
    return list(
        unexpose_instance_port_result(
            instance,
            sandbox_port=sandbox_port,
            host_port=host_port,
            host_addr=host_addr,
            running_dir=running_dir,
        ).removed
    )


def suspend_instance_forwarder_result(
    instance_id: str,
    *,
    paused: bool,
    running_dir: Path | None = None,
) -> PortForwardResult | None:
    """Pause or resume an instance's live port forwarder and return a typed result (#192, #231, #271)."""
    fwd_sock = get_port_forward_socket_path(instance_id, running_dir=running_dir)
    if not fwd_sock.exists():
        return None
    client = PortForwardClient(fwd_sock, timeout=3.0)
    if paused:
        return client.pause_result()
    return client.resume_result()


def suspend_instance_forwarder(
    instance_id: str,
    *,
    paused: bool,
    running_dir: Path | None = None,
) -> dict[str, Any] | None:
    """Pause or resume an instance's live port forwarder (compatibility wrapper)."""
    res = suspend_instance_forwarder_result(
        instance_id,
        paused=paused,
        running_dir=running_dir,
    )
    if res is None:
        return None
    return dict(res.raw) if res.raw is not None else {
        "ok": res.ok,
        "suspended": res.suspended,
        "incomplete": res.incomplete,
        "forwards": list(res.forwards),
    }


def stop_instance_forwarder(
    instance_id: str,
    *,
    running_dir: Path | None = None,
) -> None:
    """Best-effort shutdown of an instance's live port forwarder daemon."""
    fwd_sock = get_port_forward_socket_path(instance_id, running_dir=running_dir)
    if not fwd_sock.exists():
        return
    try:
        PortForwardClient(fwd_sock, timeout=0.5).shutdown()
    except PortForwardError:
        pass
    fwd_sock.unlink(missing_ok=True)
