"""Host-side client for live pasta network control sockets."""

from __future__ import annotations

import array
import json
import os
import socket
from pathlib import Path
from typing import Any

from bui.core.runtime.registry import RunningInstance, get_running_dir


class NetControlError(Exception):
    """Raised when communicating with a sandbox's live network controller fails."""


def is_status_partially_cut(status: dict[str, Any]) -> bool:
    """Return True when a single controller status reports a partial or unknown family cut (#192)."""
    if status.get("cut"):
        return False
    if status.get("partial_cut"):
        return True
    families = status.get("cut_families") or {}
    return isinstance(families, dict) and any(v in ("cut", "unknown") for v in families.values())


def get_net_control_socket_path(
    instance_id: str,
    *,
    running_dir: Path | None = None,
) -> Path:
    """Return the host Unix socket path for an instance's live network controller."""
    return get_running_dir(running_dir) / f"{instance_id}.net.sock"


class NetControlClient:
    """JSON-line Unix socket client for a running sandbox's live network controller."""

    def __init__(self, socket_path: Path | str, *, timeout: float = 3.0) -> None:
        self.socket_path = Path(socket_path)
        self.timeout = timeout

    def request(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Send a JSON request and return the parsed JSON response."""
        if not self.socket_path.exists():
            raise NetControlError(f"Network control socket not found: {self.socket_path}")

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
            raise NetControlError(f"Failed to communicate with {self.socket_path}: {e}") from e
        finally:
            sock.close()

        line = data.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        if not line:
            raise NetControlError("Empty response from network control server")
        try:
            resp = json.loads(line)
        except json.JSONDecodeError as e:
            raise NetControlError(f"Invalid JSON response: {e}") from e

        if not resp.get("ok"):
            raise NetControlError(resp.get("error") or "Network control command failed")
        return resp

    def status(self) -> dict[str, Any]:
        return self.request({"cmd": "status"})

    def status_with_log(
        self,
        *,
        limit: int = 200,
        since_ts: float = 0.0,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Fetch live firewall/DNS status and recent DNS log entries in one round-trip."""
        resp = self.request({
            "cmd": "status",
            "include_log": True,
            "limit": limit,
            "since_ts": since_ts,
        })
        entries = list(resp.pop("entries", []))
        return resp, entries

    def cut_network(self) -> dict[str, Any]:
        return self.request({"cmd": "network.cut"})

    def restore_network(self) -> dict[str, Any]:
        return self.request({"cmd": "network.restore"})

    def reconcile_policy(self) -> dict[str, Any]:
        return self.request({"cmd": "policy.reconcile"})

    def reload_firewall(self, ip_mode: str, ip_cidrs: list[str]) -> dict[str, Any]:
        return self.request({"cmd": "firewall.reload", "ip_mode": ip_mode, "ip_cidrs": list(ip_cidrs)})

    def reload_dns(
        self,
        mode: str,
        hosts: list[str],
        *,
        deny_hosts: list[str] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"cmd": "dns.reload", "mode": mode, "hosts": list(hosts)}
        if deny_hosts is not None:
            payload["deny_hosts"] = list(deny_hosts)
        return self.request(payload)

    def allow_host(self, host: str) -> dict[str, Any]:
        return self.request({"cmd": "dns.allow", "host": host})

    def block_host(self, host: str) -> dict[str, Any]:
        return self.request({"cmd": "dns.block", "host": host})

    def get_dns_log(self, *, limit: int = 100, since_ts: float = 0.0) -> list[dict[str, Any]]:
        resp = self.request({"cmd": "dns.log", "limit": limit, "since_ts": since_ts})
        return list(resp.get("entries", []))

    def dial_port(
        self,
        port: int,
        *,
        addr: str = "auto",
        proto: str = "tcp",
    ) -> socket.socket:
        """Request a connected sandbox-netns TCP socket FD via ``SCM_RIGHTS``."""
        if not self.socket_path.exists():
            raise NetControlError(f"Network control socket not found: {self.socket_path}")

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        fds = array.array("i")
        try:
            sock.connect(str(self.socket_path))
            payload = {"cmd": "port.dial", "addr": addr, "port": int(port), "proto": proto}
            sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            msg, ancdata, _flags, _addr = sock.recvmsg(
                65536,
                socket.CMSG_SPACE(fds.itemsize),
            )
            for cmsg_level, cmsg_type, cmsg_data in ancdata:
                if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                    usable = len(cmsg_data) - (len(cmsg_data) % fds.itemsize)
                    fds.frombytes(cmsg_data[:usable])
        except OSError as e:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise NetControlError(f"Failed to dial sandbox port via {self.socket_path}: {e}") from e
        finally:
            sock.close()

        line = msg.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        if not line:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise NetControlError("Empty response from network control server")
        try:
            resp = json.loads(line)
        except json.JSONDecodeError as e:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise NetControlError(f"Invalid JSON response: {e}") from e

        if not resp.get("ok"):
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise NetControlError(resp.get("error") or "Sandbox port dial failed")

        if not fds:
            raise NetControlError("Network control server did not return a socket FD")

        fd = fds[0]
        for extra_fd in fds[1:]:
            try:
                os.close(extra_fd)
            except OSError:
                pass
        return socket.socket(fileno=fd)


def connect_instance_net_control(instance: RunningInstance) -> NetControlClient:
    """Return a ``NetControlClient`` for ``instance`` or raise ``NetControlError``."""
    if not instance.net_control_socket:
        raise NetControlError(
            f"Instance '{instance.instance_id}' does not have a live network control socket "
            "(only available when pasta network filtering is active)."
        )
    return NetControlClient(instance.net_control_socket)
