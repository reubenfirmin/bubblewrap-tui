"""Network filtering utilities."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import shutil
import socket
from pathlib import Path

# Kernel-enforced SO_MARK (requires CAP_NET_ADMIN in pasta's userns) used by
# control_server.py when dialing sandbox listeners for live host port forwards.
PORT_FORWARD_MARK = 0x54


@dataclass(frozen=True)
class ExposePortSpec:
    """Normalized specification for exposing a sandbox port to the host."""

    sandbox_port: int
    host_port: int
    bind_addr: str = "127.0.0.1"

    def __post_init__(self) -> None:
        if not validate_port(self.sandbox_port):
            raise ValueError(f"Invalid sandbox port: {self.sandbox_port!r}")
        if not validate_port(self.host_port):
            raise ValueError(f"Invalid host port: {self.host_port!r}")
        ipaddress.ip_address(self.bind_addr)

    @property
    def is_ipv6(self) -> bool:
        return ":" in self.bind_addr

    def to_config_value(self) -> int | str:
        """Serialize compactly while staying backward-compatible with ``list[int]``."""
        if self.bind_addr == "127.0.0.1" and self.host_port == self.sandbox_port:
            return self.sandbox_port
        if self.bind_addr == "127.0.0.1":
            return f"{self.host_port}:{self.sandbox_port}"
        if self.is_ipv6:
            return f"[{self.bind_addr}]:{self.host_port}:{self.sandbox_port}"
        return f"{self.bind_addr}:{self.host_port}:{self.sandbox_port}"

    def to_pasta_spec(self) -> str:
        """Format as a ``pasta -t`` argument (``ADDR/HOST_PORT[:NS_PORT]``)."""
        if self.host_port == self.sandbox_port:
            return f"{self.bind_addr}/{self.host_port}"
        return f"{self.bind_addr}/{self.host_port}:{self.sandbox_port}"

    def host_label(self) -> str:
        """Human-readable ``host:port`` display string."""
        if self.is_ipv6:
            return f"[{self.bind_addr}]:{self.host_port}"
        return f"{self.bind_addr}:{self.host_port}"


def parse_expose_port_spec(raw: int | str | ExposePortSpec) -> ExposePortSpec:
    """Parse an exposed-port spec into an :class:`ExposePortSpec`.

    Supported formats:
    - ``8080`` or ``"8080"`` -> ``127.0.0.1:8080 -> sandbox:8080``
    - ``"18080:8080"`` -> ``127.0.0.1:18080 -> sandbox:8080``
    - ``"0.0.0.0:8080"`` -> ``0.0.0.0:8080 -> sandbox:8080``
    - ``"0.0.0.0:18080:8080"`` -> ``0.0.0.0:18080 -> sandbox:8080``
    - ``"[::1]:8080"`` or ``"[::1]:18080:8080"`` -> IPv6 host bind
    """
    if isinstance(raw, ExposePortSpec):
        return raw
    if isinstance(raw, bool):
        raise ValueError(f"Invalid port spec: {raw!r}")
    if isinstance(raw, int):
        return ExposePortSpec(sandbox_port=raw, host_port=raw, bind_addr="127.0.0.1")
    if not isinstance(raw, str):
        raise ValueError(f"Invalid port spec: {raw!r}")

    text = raw.strip()
    if not text:
        raise ValueError("Empty port spec")

    bind_addr = "127.0.0.1"
    rest = text

    if text.startswith("["):
        end_bracket = text.find("]")
        if end_bracket == -1 or end_bracket + 1 >= len(text) or text[end_bracket + 1] != ":":
            raise ValueError(f"Invalid IPv6 port spec: {raw!r}")
        bind_addr = str(ipaddress.ip_address(text[1:end_bracket]))
        rest = text[end_bracket + 2 :]
        parts = rest.split(":")
    else:
        parts = text.split(":")
        if len(parts) >= 2:
            try:
                bind_addr = str(ipaddress.ip_address(parts[0]))
                parts = parts[1:]
            except ValueError:
                pass

    if len(parts) == 1:
        if not validate_port(parts[0]):
            raise ValueError(f"Invalid port in spec: {raw!r}")
        p = int(parts[0])
        return ExposePortSpec(sandbox_port=p, host_port=p, bind_addr=bind_addr)
    if len(parts) == 2:
        if not validate_port(parts[0]) or not validate_port(parts[1]):
            raise ValueError(f"Invalid port mapping in spec: {raw!r}")
        return ExposePortSpec(
            sandbox_port=int(parts[1]),
            host_port=int(parts[0]),
            bind_addr=bind_addr,
        )

    raise ValueError(f"Invalid port spec: {raw!r}")


class HostnameResolutionError(Exception):
    """Raised when hostname resolution fails."""

    pass


def detect_distro() -> str | None:
    """Detect Linux distribution from /etc/os-release.

    Returns:
        Distribution ID (e.g., 'fedora', 'ubuntu', 'arch') or None if not detected.
    """
    os_release = Path("/etc/os-release")
    if not os_release.exists():
        return None

    try:
        content = os_release.read_text()
        for line in content.splitlines():
            if line.startswith("ID="):
                return line.split("=", 1)[1].strip().strip('"').lower()
    except OSError:
        pass
    return None


def resolve_hostname(host: str) -> tuple[list[str], list[str]]:
    """Resolve hostname to IPv4 and IPv6 addresses.

    Args:
        host: Hostname to resolve (e.g., 'github.com')

    Returns:
        Tuple of (ipv4_list, ipv6_list) with deduplicated addresses.
    """
    ipv4: list[str] = []
    ipv6: list[str] = []

    try:
        # Get all address info (both IPv4 and IPv6)
        results = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for family, _, _, _, sockaddr in results:
            ip = sockaddr[0]
            if family == socket.AF_INET:
                ipv4.append(ip)
            elif family == socket.AF_INET6:
                ipv6.append(ip)
    except socket.gaierror as e:
        raise HostnameResolutionError(f"Failed to resolve hostname '{host}': {e}")

    return (list(set(ipv4)), list(set(ipv6)))  # Dedupe


def get_www_variant(host: str) -> str | None:
    """Get the www variant of a hostname.

    Args:
        host: Hostname (e.g., 'github.com' or 'www.github.com')

    Returns:
        The www variant if host doesn't start with www.,
        the non-www variant if it does, or None if neither applies.
    """
    if host.startswith("www."):
        return host[4:]  # Strip www.
    elif "." in host and not host.startswith("www."):
        return f"www.{host}"  # Add www.
    return None


def is_ipv6(cidr: str) -> bool:
    """Check if CIDR is IPv6.

    Args:
        cidr: IP address or CIDR range string

    Returns:
        True if IPv6, False otherwise.
    """
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        return network.version == 6
    except ValueError:
        return False


def validate_cidr(cidr: str) -> bool:
    """Validate if string is a valid CIDR or IP address.

    Args:
        cidr: IP address or CIDR range string

    Returns:
        True if valid, False otherwise.
    """
    try:
        ipaddress.ip_network(cidr, strict=False)
        return True
    except ValueError:
        return False


def validate_port(port: int | str) -> bool:
    """Validate if port number is valid.

    Args:
        port: Port number (int or string)

    Returns:
        True if valid port (1-65535), False otherwise.
    """
    try:
        port_int = int(port)
        return 1 <= port_int <= 65535
    except (ValueError, TypeError):
        return False


def find_cap_drop_tool() -> tuple[str | None, str]:
    """Find a tool to drop capabilities (setpriv or capsh).

    Returns:
        Tuple of (tool_path, shell_command_template).
        shell_command_template contains {command} placeholder for the user command.
        Returns (None, "") if no suitable tool is found.
    """
    # Prefer setpriv (from util-linux, more common)
    setpriv_path = shutil.which("setpriv")
    if setpriv_path:
        # setpriv expects capability names without "cap_" prefix
        # setpriv --bounding-set=-net_admin -- command args
        return (setpriv_path, 'exec setpriv --bounding-set=-net_admin -- {command}')

    # Fall back to capsh (from libcap)
    capsh_path = shutil.which("capsh")
    if capsh_path:
        # capsh --drop=cap_net_admin -- -c 'exec "$@"' -- command args
        return (capsh_path, 'exec capsh --drop=cap_net_admin -- -c \'exec "$@"\' -- {command}')

    return (None, "")


def validate_ip_for_shell(ip: str) -> str | None:
    """Validate and sanitize an IP address/CIDR for shell use.

    Defense-in-depth: re-validate IPs before interpolating into shell commands.
    While socket.getaddrinfo() should return safe values, this provides an
    additional layer of protection against shell injection.

    Args:
        ip: IP address or CIDR string

    Returns:
        The validated IP/CIDR string, or None if invalid.
    """
    try:
        # Parse as network to handle both plain IPs and CIDR notation
        network = ipaddress.ip_network(ip, strict=False)
        # Return the normalized string representation
        return str(network)
    except ValueError:
        return None
