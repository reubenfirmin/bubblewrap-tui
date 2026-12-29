"""Typed runtime bindings injected into a sandbox invocation at launch time.

Separates ephemeral per-launch runtime resources (filtered D-Bus proxy socket,
Wayland wp_security_context_v1 socket, per-compartment secrets file) from
static virtual files (``/etc/passwd``, ``/etc/group``, ``/seccomp.bpf``).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class RuntimeBindings:
    """Ephemeral host-created sockets and helper paths mounted into a live sandbox."""

    dbus_proxy_socket: str | None = None
    dbus_sandbox_path: str | None = None
    wayland_security_socket: str | None = None
    wayland_sandbox_path: str | None = None
    wayland_display_name: str | None = None
    pipewire_security_socket: str | None = None
    pipewire_sandbox_path: str | None = None
    secrets_file: str | None = None
    secrets_payload: str | None = None
    secrets_keys: list[str] | None = None
