"""Shared port-forward selection and targeted compartment persistence (#292).

Used by both ``bui net unexpose`` (``bui.cli.net``) and the Compartment Manager
Inspector (``bui.manager.services``) so both entry points select and unpersist
the exact ``(bind_addr, host_port, sandbox_port)`` forward(s) without wiping
unrelated rules that happen to share a port number or use another bind address.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from bui.core.compartments import Compartment, update_compartment
from bui.core.net.port_forwarder import AmbiguousPortSelectionError, PortForwardError
from bui.core.net.utils import ExposePortSpec, parse_expose_port_spec

__all__ = [
    "AmbiguousPortSelectionError",
    "canonical_spec_key",
    "select_and_unpersist_saved_port",
    "select_specs_for_port",
    "specs_from_removed_forwards",
    "unpersist_expose_specs",
]


def _normalize_bind_addr(addr: str) -> str:
    raw = str(addr).strip()
    if not raw:
        return "127.0.0.1"
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return raw


def canonical_spec_key(spec: ExposePortSpec) -> tuple[str, int, int]:
    """Return canonical ``(bind_addr, host_port, sandbox_port)`` identity tuple."""
    return (_normalize_bind_addr(spec.bind_addr), int(spec.host_port), int(spec.sandbox_port))


def specs_from_removed_forwards(
    removed: Sequence[dict[str, Any]],
) -> list[ExposePortSpec]:
    """Build deduplicated ``ExposePortSpec`` entries from ``PortForwardResult.removed`` (#292)."""
    specs: list[ExposePortSpec] = []
    seen: set[tuple[str, int, int]] = set()
    for entry in removed:
        if not isinstance(entry, dict):
            continue
        raw_sp = entry.get("sandbox_port")
        raw_hp = entry.get("host_port")
        if raw_sp is None and raw_hp is None:
            continue
        sp = int(raw_sp if raw_sp is not None else raw_hp)
        hp = int(raw_hp if raw_hp is not None else sp)
        addr = _normalize_bind_addr(
            str(entry.get("host_addr") or entry.get("bind_addr") or "127.0.0.1")
        )
        spec = ExposePortSpec(sandbox_port=sp, host_port=hp, bind_addr=addr)
        key = canonical_spec_key(spec)
        if key not in seen:
            seen.add(key)
            specs.append(spec)
    return specs


def select_specs_for_port(
    specs: Sequence[ExposePortSpec],
    port: int,
) -> tuple[list[ExposePortSpec], bool]:
    """Select specs matching ``port``: prefer ``sandbox_port``; fall back to ``host_port`` only on a miss.

    Returns ``(matches, is_ambiguous)``. Deduplicates equivalent specs before
    checking ambiguity.
    """
    unique: list[ExposePortSpec] = []
    seen: set[tuple[str, int, int]] = set()
    for spec in specs:
        key = canonical_spec_key(spec)
        if key not in seen:
            seen.add(key)
            unique.append(
                ExposePortSpec(
                    sandbox_port=key[2],
                    host_port=key[1],
                    bind_addr=key[0],
                )
            )

    by_sandbox = [s for s in unique if s.sandbox_port == port]
    if by_sandbox:
        return by_sandbox, len(by_sandbox) > 1

    by_host = [s for s in unique if s.host_port == port]
    return by_host, len(by_host) > 1


def unpersist_expose_specs(
    compartment_name: str,
    specs: Sequence[ExposePortSpec],
    *,
    base_dir: Path | None = None,
    expected_media_id: str | None = None,
) -> tuple[Compartment, list[ExposePortSpec]]:
    """Remove only saved ``expose_ports`` matching exact ``(bind_addr, host_port, sandbox_port)`` tuples."""
    target_keys = {canonical_spec_key(s) for s in specs}
    removed_specs: list[ExposePortSpec] = []

    def _mutate(fresh: Compartment) -> None:
        if not target_keys:
            return
        kept: list[int | str] = []
        for existing in fresh.network.expose_ports:
            try:
                ex = parse_expose_port_spec(existing)
                if canonical_spec_key(ex) in target_keys:
                    removed_specs.append(ex)
                    continue
            except ValueError:
                pass
            kept.append(existing)
        if removed_specs:
            fresh.network.expose_ports = kept

    updated = update_compartment(
        compartment_name,
        _mutate,
        base_dir=base_dir,
        expected_media_id=expected_media_id,
    )
    return updated, removed_specs


def select_and_unpersist_saved_port(
    compartment_name: str,
    port: int,
    *,
    bind_addr: str | None = None,
    base_dir: Path | None = None,
    expected_media_id: str | None = None,
) -> tuple[Compartment, list[ExposePortSpec]]:
    """Unpersist one unambiguously selected saved port forward for ``port`` (#292).

    Prefers ``sandbox_port == port`` and falls back to ``host_port == port``
    only when no saved entry matches ``sandbox_port``. When ``bind_addr`` is
    supplied, only saved entries bound to that normalized address are eligible.
    Raises :class:`AmbiguousPortSelectionError` without modifying the
    compartment if multiple saved rules match.
    """
    removed_specs: list[ExposePortSpec] = []
    norm_bind = _normalize_bind_addr(bind_addr) if bind_addr is not None else None

    def _mutate(fresh: Compartment) -> None:
        parsed_entries: list[tuple[int | str, ExposePortSpec | None]] = []
        parsed_specs: list[ExposePortSpec] = []
        for existing in fresh.network.expose_ports:
            try:
                ex = parse_expose_port_spec(existing)
                parsed_entries.append((existing, ex))
                if norm_bind is None or _normalize_bind_addr(ex.bind_addr) == norm_bind:
                    parsed_specs.append(ex)
            except ValueError:
                parsed_entries.append((existing, None))

        matched, is_ambiguous = select_specs_for_port(parsed_specs, port)
        if is_ambiguous:
            labels = ", ".join(f"{s.host_label()} -> sandbox:{s.sandbox_port}" for s in matched)
            raise AmbiguousPortSelectionError(
                f"Multiple saved port forwards match port {port} in '{compartment_name}': {labels}. "
                "Remove the specific rule in the Inspector or compartment config."
            )
        if not matched:
            return

        target_key = canonical_spec_key(matched[0])
        kept: list[int | str] = []
        for existing, ex in parsed_entries:
            if ex is not None and canonical_spec_key(ex) == target_key:
                removed_specs.append(ex)
                continue
            kept.append(existing)
        if removed_specs:
            fresh.network.expose_ports = kept

    updated = update_compartment(
        compartment_name,
        _mutate,
        base_dir=base_dir,
        expected_media_id=expected_media_id,
    )
    return updated, removed_specs
