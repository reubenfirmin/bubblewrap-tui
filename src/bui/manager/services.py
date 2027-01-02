"""Headless Manager services, shared context, and thread-safe dashboard sampler (#281).

Zero ``textual`` imports: every operation here (network cut/restore, DNS fan-out
and consensus persistence, port expose/unexpose, pause/stop/destroy, PID kill,
and dashboard/inspector row sampling) is directly unit-testable without
rendering widgets.
"""

from __future__ import annotations

import signal
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from bui.core.compartments import (
    Compartment,
    CompartmentError,
    destroy_compartment,
    list_compartments,
    update_compartment,
)
from bui.core.desktop.pipewire_media import MediaPermissions
from bui.core.fileutils import dir_usage
from bui.core.net import (
    ExposePortSpec,
    NetControlError,
    PortForwardError,
    connect_instance_net_control,
    expose_instance_port,
    parse_expose_port_spec,
)
from bui.core.net.port_forward_client import (
    extract_incomplete_drain_details,
    unexpose_instance_port_result,
)
from bui.core.net.port_selection import (
    select_and_unpersist_saved_port,
    specs_from_removed_forwards,
    unpersist_expose_specs,
)
from bui.core.net.control import is_status_partially_cut
from bui.core.profiles import BUI_PROFILES_DIR
from bui.core.runtime import (
    CpuRateTracker,
    InstanceSnapshot,
    NetRateTracker,
    RuntimeControlError,
    inspect_all_running,
    kill_instance,
    kill_pid_in_instance,
    pause_instance,
    resume_instance,
)
from bui.manager.media_ui import read_media_snapshot
from bui.manager.models import CompartmentRowData, _NETWORK_MODE_RISK

if TYPE_CHECKING:
    from bui.manager.tabs.network_models import PortRow

__all__ = [
    "DashboardSampler",
    "InstanceActionOutcome",
    "ManagerContext",
    "ServiceResult",
    "apply_dns_rule",
    "destroy_compartment_with_instances",
    "expose_compartment_port",
    "kill_process_in_instance",
    "persist_dns_state",
    "persist_expose_spec",
    "stop_compartment_instances",
    "toggle_compartment_pause",
    "toggle_network_cut",
    "unexpose_compartment_port",
    "unpersist_port",
]


@dataclass(frozen=True)
class ManagerContext:
    """Immutable configuration context shared across Manager screens, tabs, and services."""

    base_dir: Path | None = None
    running_dir: Path | None = None
    proc_root: Path = Path("/proc")
    cgroup_root: Path = Path("/sys/fs/cgroup")
    profiles_dir: Path = BUI_PROFILES_DIR
    applications_dir: Path | None = None
    bin_dir: Path | None = None
    icons_dir: Path | None = None
    host_desktop_dirs: list[Path] | tuple[Path, ...] | None = None
    refresh_interval: float = 2.0

    @classmethod
    def from_app(cls, app: Any) -> ManagerContext:
        """Return ``app.ctx`` if present, else construct a context from legacy attributes."""
        existing = getattr(app, "ctx", None)
        if isinstance(existing, cls):
            return existing
        return cls(
            base_dir=getattr(app, "base_dir", None),
            running_dir=getattr(app, "running_dir", None),
            proc_root=getattr(app, "proc_root", Path("/proc")),
            cgroup_root=getattr(app, "cgroup_root", Path("/sys/fs/cgroup")),
            profiles_dir=getattr(app, "profiles_dir", BUI_PROFILES_DIR),
            applications_dir=getattr(app, "applications_dir", None),
            bin_dir=getattr(app, "bin_dir", None),
            icons_dir=getattr(app, "icons_dir", None),
            host_desktop_dirs=getattr(app, "host_desktop_dirs", None),
            refresh_interval=getattr(app, "refresh_interval", 2.0),
        )


@dataclass(frozen=True)
class InstanceActionOutcome:
    """Per-instance outcome for live compartment control operations (#311 / A13)."""

    instance_id: str
    status: str  # "pending" | "confirmed" | "failed" | "unmanaged"
    detail: str = ""
    dns_mode: str | None = None


@dataclass(frozen=True)
class ServiceResult:
    """Outcome of a headless Manager action."""

    ok: bool
    status_message: str
    restart_required: bool = False
    updated_compartment: Compartment | None = None
    live_changed: bool = False
    persisted: bool | None = None
    instance_outcomes: tuple[InstanceActionOutcome, ...] = ()


class DashboardSampler:
    """Thread-safe sampler owning CPU/net rate trackers and dashboard/inspector polling."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cpu_tracker = CpuRateTracker()
        self._net_tracker = NetRateTracker()
        self._disk_cache: dict[str, int] = {}
        self._generation: int = 0

    def begin_poll_generation(self) -> int:
        """Advance and return a monotonic generation ID for the latest dashboard poll (#281)."""
        with self._lock:
            self._generation += 1
            return self._generation

    def is_generation_current(self, generation: int) -> bool:
        """Return True if ``generation`` has not been superseded by a newer poll."""
        with self._lock:
            return generation >= self._generation

    @property
    def disk_cache(self) -> dict[str, int]:
        with self._lock:
            return dict(self._disk_cache)

    def set_disk_cache(self, usage: dict[str, int]) -> None:
        with self._lock:
            self._disk_cache = dict(usage)

    def apply_rates(self, snapshots: list[InstanceSnapshot]) -> None:
        with self._lock:
            self._cpu_tracker.apply_to_snapshots(snapshots)
            self._net_tracker.apply_to_snapshots(snapshots)

    def collect_disk_usage(self, ctx: ManagerContext) -> dict[str, int]:
        """Compute persistent home directory byte usage per compartment (thread-safe)."""
        usage: dict[str, int] = {}
        for comp in list_compartments(base_dir=ctx.base_dir):
            if comp.disposable:
                continue
            total_bytes, _file_count = dir_usage(comp.get_home_dir(ctx.base_dir))
            usage[comp.name] = total_bytes
        self.set_disk_cache(usage)
        return usage

    def seed_local_rows(
        self,
        ctx: ManagerContext,
    ) -> tuple[dict[str, CompartmentRowData], list[str]]:
        """Fast local-only row seed (compartment metadata only; zero sockets or /proc scans).

        Marks rows ``live_state='pending'`` until the first background live sample
        succeeds so running compartments are never misreported as stopped (#288).
        """
        compartments = list_compartments(base_dir=ctx.base_dir)
        disk_cache = self.disk_cache
        rows: dict[str, CompartmentRowData] = {}
        for c in compartments:
            rows[c.name] = CompartmentRowData(
                compartment=c,
                snapshots=[],
                live_state="pending",
                disk_bytes=None if c.disposable else disk_cache.get(c.name),
                media_unknown=True,
            )
        return rows, [c.name for c in compartments]

    def sample_compartment_snapshots(
        self,
        ctx: ManagerContext,
        compartment_name: str,
    ) -> list[InstanceSnapshot]:
        """Sample live snapshots for ``compartment_name`` and update shared rate trackers."""
        all_snaps = inspect_all_running(
            prune_stale=True,
            running_dir=ctx.running_dir,
            proc_root=ctx.proc_root,
            cgroup_root=ctx.cgroup_root,
        )
        self.apply_rates(all_snaps)
        return [s for s in all_snaps if s.instance.compartment == compartment_name]

    def collect_rows(
        self,
        ctx: ManagerContext,
        *,
        include_disk: bool = False,
        connect_fn: Callable[[Any], Any] | None = None,
        generation: int | None = None,
    ) -> tuple[dict[str, CompartmentRowData], list[str]] | None:
        """Collect compartments, live snapshots, network cut state, and media mixer state.

        When ``generation`` is provided, stale polls that have been superseded by a
        newer ``begin_poll_generation()`` call are rejected before mutating CPU/net
        rate trackers or the disk cache, returning ``None`` (#281).
        """
        connect = connect_fn if connect_fn is not None else connect_instance_net_control
        compartments = list_compartments(base_dir=ctx.base_dir)
        media_status, media_state, media_error = read_media_snapshot()
        snapshots = inspect_all_running(
            prune_stale=True,
            strict=True,
            running_dir=ctx.running_dir,
            proc_root=ctx.proc_root,
            cgroup_root=ctx.cgroup_root,
        )

        by_comp: dict[str, list[InstanceSnapshot]] = {}
        for snap in snapshots:
            key = snap.instance.compartment
            if key:
                by_comp.setdefault(key, []).append(snap)

        measured_disk: dict[str, int] | None = None
        if include_disk:
            measured_disk = {
                c.name: dir_usage(c.get_home_dir(ctx.base_dir))[0]
                for c in compartments
                if not c.disposable
            }

        # Group simultaneous instances by effective runtime configuration so divergent
        # launches of the same compartment appear as separate rows in the table (#364).
        def _variant_sig(comp: Compartment, snap: InstanceSnapshot) -> tuple[str, str, str, str]:
            inst = snap.instance
            eff_policy = (getattr(inst, "policy", "") or comp.policy).strip() or comp.policy
            eff_net = (getattr(inst, "network_mode", "filter") or "filter").strip().lower()
            eff_disp = (getattr(inst, "display_mode", "none") or "none").strip().lower()
            eff_media = (getattr(inst, "media_mode", "none") or "none").strip().lower()
            return (eff_policy, eff_net, eff_disp, eff_media)

        def _format_variant_label(
            comp: Compartment,
            sig: tuple[str, str, str, str],
            all_sigs: list[tuple[str, str, str, str]],
        ) -> str:
            eff_policy, eff_net, eff_disp, eff_media = sig
            parts: list[str] = []
            if len({s[0] for s in all_sigs}) > 1 or eff_policy != comp.policy:
                parts.append(eff_policy)
            if len({s[1] for s in all_sigs}) > 1:
                parts.append(eff_net)
            if len({s[2] for s in all_sigs}) > 1:
                parts.append(f"disp:{eff_disp}")
            if len({s[3] for s in all_sigs}) > 1:
                parts.append(f"media:{eff_media}")
            return ", ".join(parts) if parts else eff_net

        grouped_variants: dict[str, list[tuple[tuple[str, str, str, str], list[InstanceSnapshot]]]] = {}
        for c in compartments:
            snaps = by_comp.get(c.name, [])
            if not snaps:
                grouped_variants[c.name] = []
                continue
            by_sig: dict[tuple[str, str, str, str], list[InstanceSnapshot]] = {}
            for snap in snaps:
                by_sig.setdefault(_variant_sig(c, snap), []).append(snap)

            # Put the default-policy matching variant first, then highest-risk network modes.
            ordered_items = sorted(
                by_sig.items(),
                key=lambda kv: (
                    0 if kv[0][0] == c.policy else 1,
                    -_NETWORK_MODE_RISK.get(kv[0][1], 0) if len(by_sig) > 1 and kv[0][0] != c.policy else 0,
                    kv[0][1] == "full",
                    kv[0],
                ),
            )
            grouped_variants[c.name] = ordered_items

        # Perform all socket I/O before committing rate trackers or disk cache so a
        # delayed poll cannot corrupt shared rate state after a newer poll finishes (#281).
        def _probe_net_state(
            snaps: list[InstanceSnapshot],
        ) -> tuple[bool, int, int, int, bool, bool, int, str]:
            online_snaps = [
                s for s in snaps if getattr(s.instance, "network_mode", "filter") != "offline"
            ]
            net_cut_count = 0
            net_partial_count = 0
            net_policy_unresolved = False
            has_net_ctrl = False
            net_ctrl_err_count = 0
            net_ctrl_last_err = ""

            for snap in online_snaps:
                if snap.instance.net_control_socket:
                    try:
                        client = connect(snap.instance)
                        client.timeout = 0.25 if snap.status == "paused" else 0.35
                        st = client.status()
                        has_net_ctrl = True
                        if st.get("cut"):
                            net_cut_count += 1
                        elif is_status_partially_cut(st):
                            net_partial_count += 1
                        if st.get("policy_unresolved"):
                            net_policy_unresolved = True
                    except NetControlError as exc:
                        # Paused cgroups are frozen so controller timeouts are expected;
                        # surface unreachable/stale errors for non-paused running instances (#365).
                        if snap.status != "paused":
                            net_ctrl_err_count += 1
                            if not net_ctrl_last_err:
                                net_ctrl_last_err = str(exc) or type(exc).__name__
            net_total = len(online_snaps)
            net_cut = net_total > 0 and net_cut_count == net_total
            return (
                net_cut,
                net_cut_count,
                net_partial_count,
                net_total,
                net_policy_unresolved,
                has_net_ctrl,
                net_ctrl_err_count,
                net_ctrl_last_err,
            )

        net_states: dict[str, tuple[bool, int, int, int, bool, bool, int, str]] = {}
        row_specs: list[tuple[str, Compartment, list[InstanceSnapshot], str, bool]] = []
        for c in compartments:
            variants = grouped_variants[c.name]
            if not variants:
                row_specs.append((c.name, c, [], "", False))
                net_states[c.name] = (False, 0, 0, 0, False, False, 0, "")
            elif len(variants) == 1:
                _sig, v_snaps = variants[0]
                row_specs.append((c.name, c, v_snaps, "", False))
                net_states[c.name] = _probe_net_state(v_snaps)
            else:
                all_sigs = [sig for sig, _ in variants]
                for idx, (sig, v_snaps) in enumerate(variants):
                    label = _format_variant_label(c, sig, all_sigs)
                    if idx == 0:
                        rkey = c.name
                        secondary = False
                    else:
                        rkey = f"{c.name}::{':'.join(sig)}"
                        secondary = True
                    row_specs.append((rkey, c, v_snaps, label, secondary))
                    net_states[rkey] = _probe_net_state(v_snaps)

        with self._lock:
            if generation is not None and generation < self._generation:
                return None
            self._cpu_tracker.apply_to_snapshots(snapshots)
            self._net_tracker.apply_to_snapshots(snapshots)
            if measured_disk is not None:
                self._disk_cache = dict(measured_disk)
            disk_cache = dict(self._disk_cache)

        rows: dict[str, CompartmentRowData] = {}
        row_order: list[str] = []
        for rkey, c, v_snaps, v_label, is_secondary in row_specs:
            (
                net_cut,
                net_cut_count,
                net_partial_count,
                net_total,
                net_policy_unresolved,
                has_net_ctrl,
                net_ctrl_err_count,
                net_ctrl_last_err,
            ) = net_states[rkey]
            rows[rkey] = CompartmentRowData(
                compartment=c,
                snapshots=v_snaps,
                live_state="confirmed",
                net_cut=net_cut,
                net_cut_count=net_cut_count,
                net_partial_count=net_partial_count,
                net_total_count=net_total,
                net_policy_unresolved=net_policy_unresolved,
                has_net_control=has_net_ctrl,
                net_control_error_count=net_ctrl_err_count,
                net_control_error=net_ctrl_last_err,
                disk_bytes=(
                    None
                    if (c.disposable or is_secondary)
                    else disk_cache.get(c.name)
                ),
                media_ready=media_status.ready,
                media_unknown=media_error is not None,
                media_perms=(
                    media_state.compartment_perms(c.media_id)
                    if media_state is not None
                    else MediaPermissions()
                ),
                media_effective=(
                    media_state.effective(c.media_id)
                    if media_state is not None
                    else MediaPermissions()
                ),
                row_key=rkey,
                variant_label=v_label,
                is_secondary_variant=is_secondary,
            )
            row_order.append(rkey)
        return rows, row_order


def toggle_network_cut(
    compartment_name: str,
    snapshots: list[InstanceSnapshot],
    *,
    currently_cut: bool,
    connect_fn: Callable[[Any], Any] | None = None,
    no_controller_msg: str | None = None,
    noun: str = "network",
) -> ServiceResult:
    """Cut or restore live network egress across all controllable instances in a compartment."""
    connect = connect_fn if connect_fn is not None else connect_instance_net_control
    online_snaps = [
        s for s in snapshots if getattr(s.instance, "network_mode", "filter") != "offline"
    ]
    controllable = [s for s in online_snaps if s.instance.net_control_socket]
    unmanaged = max(0, len(online_snaps) - len(controllable))
    if not controllable:
        return ServiceResult(
            ok=False,
            status_message=(
                no_controller_msg
                if no_controller_msg is not None
                else f"No live network controller for '{compartment_name}' (requires running pasta filter)"
            ),
        )

    # On partial cut (currently_cut is False), target_cut=True cuts all remaining online instances (#192).
    target_cut = not currently_cut
    applied = 0
    failed = 0
    last_err = ""
    for snap in controllable:
        try:
            client = connect(snap.instance)
            if snap.status == "paused":
                client.timeout = 0.5
            if target_cut:
                client.cut_network()
            else:
                client.restore_network()
            applied += 1
        except NetControlError as e:
            failed += 1
            last_err = str(e)

    total = len(online_snaps) or len(controllable)
    verb = "Cut" if target_cut else "Restored"
    if applied == 0:
        return ServiceResult(
            ok=False,
            status_message=f"Error: {last_err or 'Failed to toggle network'}",
            live_changed=False,
        )
    if applied == total and failed == 0 and unmanaged == 0:
        return ServiceResult(
            ok=True,
            status_message=f"{verb} {noun} for '{compartment_name}' (all {total} running instance(s))",
            live_changed=True,
        )
    details: list[str] = []
    if unmanaged:
        details.append(f"{unmanaged} unmanaged")
    if failed:
        details.append(f"{failed} failed")
    return ServiceResult(
        ok=True,
        status_message=(
            f"Partial: {verb.lower()} {applied}/{total} running instance(s) "
            f"in '{compartment_name}' ({', '.join(details)})"
        ),
        live_changed=True,
    )


def persist_dns_state(
    compartment: Compartment,
    dns_state: dict[str, Any],
    *,
    ctx: ManagerContext,
) -> Compartment:
    """Persist consensus live DNS allow/deny rules into ``compartment.json``."""
    def _mutate(fresh: Compartment) -> None:
        fresh.network.hostname_mode = str(dns_state.get("mode", "off"))
        fresh.network.extra_hosts = [str(h) for h in dns_state.get("hosts", [])]
        fresh.network.deny_hosts = [str(h) for h in dns_state.get("deny_hosts", [])]
        fresh.network.replace_hosts = True

    return update_compartment(
        compartment.name,
        _mutate,
        base_dir=ctx.base_dir,
        expected_media_id=compartment.media_id,
    )


def apply_dns_rule(
    compartment: Compartment | None,
    snapshots: list[InstanceSnapshot],
    hostname: str,
    action: str,
    *,
    persist: bool,
    ctx: ManagerContext,
    connect_fn: Callable[[Any], Any] | None = None,
) -> ServiceResult:
    """Allow or block ``hostname`` across controllable instances, persisting only on full consensus."""
    connect = connect_fn if connect_fn is not None else connect_instance_net_control
    online_snaps = [
        s for s in snapshots if getattr(s.instance, "network_mode", "filter") != "offline"
    ]
    controllable = [s for s in snapshots if s.instance.net_control_socket]
    unmanaged = max(0, len(online_snaps) - len(controllable))
    if not controllable:
        return ServiceResult(
            ok=False,
            status_message="No active live network controller for this compartment",
        )
    if not hostname:
        return ServiceResult(ok=False, status_message="No DNS query selected")

    last_status: dict[str, Any] | None = None
    seen_dns_states: set[tuple[str, tuple[str, ...], tuple[str, ...]]] = set()
    applied = 0
    errors: list[str] = []
    outcomes: list[InstanceActionOutcome] = []
    verb = "Allowed" if action == "allow" else "Blocked"
    controllable_ids = {s.instance.instance_id for s in controllable}

    for snap in online_snaps:
        if snap.instance.instance_id not in controllable_ids:
            outcomes.append(
                InstanceActionOutcome(
                    instance_id=snap.instance.instance_id,
                    status="unmanaged",
                    detail="no live network controller",
                )
            )

    for snap in controllable:
        inst_id = snap.instance.instance_id
        try:
            client = connect(snap.instance)
            last_status = client.allow_host(hostname) if action == "allow" else client.block_host(hostname)
            dns_info = last_status.get("dns", {}) if isinstance(last_status, dict) else {}
            dns_mode = str(dns_info.get("mode", "off"))
            seen_dns_states.add((
                dns_mode,
                tuple(sorted(str(h) for h in dns_info.get("hosts", []))),
                tuple(sorted(str(h) for h in dns_info.get("deny_hosts", []))),
            ))
            applied += 1
            outcomes.append(
                InstanceActionOutcome(
                    instance_id=inst_id,
                    status="confirmed",
                    detail=f"{verb.lower()} '{hostname}'",
                    dns_mode=dns_mode,
                )
            )
        except NetControlError as e:
            err_text = str(e)
            errors.append(err_text)
            outcomes.append(
                InstanceActionOutcome(
                    instance_id=inst_id,
                    status="failed",
                    detail=err_text,
                )
            )

    outcomes_tuple = tuple(outcomes)
    total = len(online_snaps) or len(controllable)
    full_success = last_status is not None and applied == total and not errors and unmanaged == 0
    if last_status is None:
        failed_parts = [
            f"{o.instance_id}: {o.detail}" if o.detail else o.instance_id
            for o in outcomes_tuple
            if o.status == "failed"
        ]
        err_summary = "; ".join(failed_parts) if failed_parts else (errors[0] if errors else "Network control failed")
        return ServiceResult(
            ok=False,
            status_message=f"Error: {err_summary}",
            live_changed=False,
            persisted=False if persist else None,
            instance_outcomes=outcomes_tuple,
        )

    persisted: bool | None = False if persist else None
    persist_note = ""
    updated_comp = compartment
    dns_disagree = len(seen_dns_states) > 1
    if persist:
        if full_success and not dns_disagree and compartment is not None:
            try:
                updated_comp = persist_dns_state(
                    compartment, last_status.get("dns", {}), ctx=ctx
                )
                persisted = True
            except CompartmentError as e:
                return ServiceResult(
                    ok=False,
                    status_message=f"Live rule applied, but failed to persist: {e}",
                    updated_compartment=compartment,
                    live_changed=True,
                    persisted=False,
                    instance_outcomes=outcomes_tuple,
                )
        elif dns_disagree:
            persist_note = "; NOT persisted (running instances have differing DNS rules)"
        else:
            persist_note = "; NOT persisted (partial update)"

    if full_success and not dns_disagree:
        suffix = " (persisted)" if persisted else " (live)"
        return ServiceResult(
            ok=True,
            status_message=f"{verb} '{hostname}'{suffix}",
            updated_compartment=updated_comp,
            live_changed=True,
            persisted=persisted,
            instance_outcomes=outcomes_tuple,
        )
    if full_success and dns_disagree:
        return ServiceResult(
            ok=True,
            status_message=f"{verb} '{hostname}' on all {total} running instance(s){persist_note}",
            updated_compartment=updated_comp,
            live_changed=True,
            persisted=persisted,
            instance_outcomes=outcomes_tuple,
        )
    outcome_parts: list[str] = []
    confirmed_ids = [o.instance_id for o in outcomes_tuple if o.status == "confirmed"]
    failed_items = [
        f"{o.instance_id} ({o.detail})" if o.detail else o.instance_id
        for o in outcomes_tuple
        if o.status == "failed"
    ]
    unmanaged_ids = [o.instance_id for o in outcomes_tuple if o.status == "unmanaged"]
    if confirmed_ids:
        outcome_parts.append(f"confirmed: {', '.join(confirmed_ids)}")
    if failed_items:
        outcome_parts.append(f"failed: {', '.join(failed_items)}")
    if unmanaged_ids:
        outcome_parts.append(f"unmanaged: {', '.join(unmanaged_ids)}")
    return ServiceResult(
        ok=False,
        status_message=(
            f"Partial: {verb.lower()} '{hostname}' on {applied}/{total} running instance(s) "
            f"({'; '.join(outcome_parts)}{persist_note})"
        ),
        updated_compartment=updated_comp,
        live_changed=True,
        persisted=persisted,
        instance_outcomes=outcomes_tuple,
    )


def persist_expose_spec(
    compartment: Compartment,
    spec: ExposePortSpec,
    *,
    ctx: ManagerContext,
) -> Compartment:
    """Persist an ``ExposePortSpec`` into ``compartment.json`` (deduping overlapping specs)."""
    def _mutate(fresh: Compartment) -> None:
        cleaned: list[int | str] = []
        for existing in fresh.network.expose_ports:
            try:
                ex = parse_expose_port_spec(existing)
                if (ex.bind_addr == spec.bind_addr and ex.host_port == spec.host_port) or (
                    ex.sandbox_port == spec.sandbox_port and ex.bind_addr == spec.bind_addr
                ):
                    continue
            except ValueError:
                pass
            cleaned.append(existing)
        cleaned.append(spec.to_config_value())
        fresh.network.expose_ports = cleaned

    return update_compartment(
        compartment.name,
        _mutate,
        base_dir=ctx.base_dir,
        expected_media_id=compartment.media_id,
    )


def unpersist_port(
    compartment: Compartment,
    sandbox_port: int,
    *,
    host_port: int | None = None,
    bind_addr: str | None = None,
    specs: list[ExposePortSpec] | None = None,
    ctx: ManagerContext,
) -> tuple[Compartment, bool]:
    """Remove only the selected exposed port rule(s) from ``compartment.json`` (#292)."""
    if specs is not None:
        if not specs:
            return compartment, False
        updated, removed_specs = unpersist_expose_specs(
            compartment.name,
            specs,
            base_dir=ctx.base_dir,
            expected_media_id=compartment.media_id,
        )
        return updated, bool(removed_specs)

    if bind_addr is not None and host_port is not None:
        target = ExposePortSpec(
            sandbox_port=sandbox_port,
            host_port=host_port,
            bind_addr=bind_addr,
        )
        updated, removed_specs = unpersist_expose_specs(
            compartment.name,
            [target],
            base_dir=ctx.base_dir,
            expected_media_id=compartment.media_id,
        )
        return updated, bool(removed_specs)

    if host_port is not None:
        removed = False

        def _mutate(fresh: Compartment) -> None:
            nonlocal removed
            kept: list[int | str] = []
            for existing in fresh.network.expose_ports:
                try:
                    ex = parse_expose_port_spec(existing)
                    if ex.sandbox_port == sandbox_port and ex.host_port == host_port:
                        removed = True
                        continue
                except ValueError:
                    pass
                kept.append(existing)
            if removed:
                fresh.network.expose_ports = kept

        updated = update_compartment(
            compartment.name,
            _mutate,
            base_dir=ctx.base_dir,
            expected_media_id=compartment.media_id,
        )
        return updated, removed

    updated, removed_specs = select_and_unpersist_saved_port(
        compartment.name,
        sandbox_port,
        base_dir=ctx.base_dir,
        expected_media_id=compartment.media_id,
    )
    return updated, bool(removed_specs)


def expose_compartment_port(
    compartment: Compartment | None,
    snapshots: list[InstanceSnapshot],
    spec: ExposePortSpec,
    *,
    sandbox_addr: str = "auto",
    persist: bool = False,
    target_snap: InstanceSnapshot | None = None,
    ctx: ManagerContext,
) -> ServiceResult:
    """Expose a sandbox TCP port live and/or persist it to ``compartment.json``."""
    live_applied = False
    if target_snap is not None and target_snap.instance.net_control_socket and target_snap.status != "paused":
        try:
            fwd = expose_instance_port(
                target_snap.instance,
                spec.sandbox_port,
                host_port=spec.host_port,
                host_addr=spec.bind_addr,
                sandbox_addr=sandbox_addr,
                running_dir=ctx.running_dir,
            )
            live_applied = True
            host_label = str(fwd.get("host_label", spec.host_label()))
        except PortForwardError as e:
            return ServiceResult(
                ok=False,
                status_message=f"Error: {e}",
                updated_compartment=compartment,
                live_changed=False,
                persisted=False if persist else None,
            )
    else:
        host_label = spec.host_label()
        if not persist:
            return ServiceResult(
                ok=False,
                status_message=(
                    "No active pasta network controller — check 'Persist to compartment' to configure for next launch"
                ),
                updated_compartment=compartment,
                live_changed=False,
                persisted=None,
            )

    persisted: bool | None = False if persist else None
    updated_comp = compartment
    if persist and compartment is not None:
        try:
            updated_comp = persist_expose_spec(compartment, spec, ctx=ctx)
            persisted = True
        except CompartmentError as e:
            msg = (
                f"Port exposed live, but failed to persist: {e}"
                if live_applied
                else f"Error: Failed to persist port: {e}"
            )
            return ServiceResult(
                ok=False,
                status_message=msg,
                updated_compartment=compartment,
                live_changed=live_applied,
                persisted=False,
            )

    if live_applied:
        suffix = " (persisted)" if persisted else " (live)"
        return ServiceResult(
            ok=True,
            status_message=f"Exposed sandbox:{spec.sandbox_port} -> {host_label}{suffix}",
            updated_compartment=updated_comp,
            live_changed=True,
            persisted=persisted,
        )
    return ServiceResult(
        ok=True,
        status_message=f"Saved port exposure sandbox:{spec.sandbox_port} -> {host_label} to compartment",
        restart_required=bool(snapshots),
        updated_compartment=updated_comp,
        live_changed=False,
        persisted=persisted,
    )


def unexpose_compartment_port(
    compartment: Compartment | None,
    snapshots: list[InstanceSnapshot],
    *,
    row: PortRow,
    persist: bool = False,
    ctx: ManagerContext,
) -> ServiceResult:
    """Stop live port forwarding and/or remove persisted port configuration for ``row``."""
    updated_comp = compartment
    if row.live_forward is not None:
        snap = next((s for s in snapshots if s.instance.instance_id == row.instance_id), None)
        if snap is None:
            return ServiceResult(ok=False, status_message="Instance is no longer running", updated_compartment=compartment)
        selected_host_port = int(row.live_forward["host_port"])
        selected_host_addr = str(row.live_forward["host_addr"])
        try:
            unexpose_outcome = unexpose_instance_port_result(
                snap.instance,
                host_port=selected_host_port,
                host_addr=selected_host_addr,
                running_dir=ctx.running_dir,
            )
        except PortForwardError as e:
            return ServiceResult(
                ok=False,
                status_message=f"Error: {e}",
                updated_compartment=compartment,
                live_changed=False,
                persisted=False if persist else None,
            )

        drain_issues = extract_incomplete_drain_details(unexpose_outcome)
        removed_specs = specs_from_removed_forwards(unexpose_outcome.removed)
        if not removed_specs:
            removed_specs = [
                ExposePortSpec(
                    sandbox_port=row.sandbox_port,
                    host_port=selected_host_port,
                    bind_addr=selected_host_addr,
                )
            ]

        removed_persisted = False
        persisted_state: bool | None = False if persist else None
        if persist and compartment is not None:
            try:
                updated_comp, removed_persisted = unpersist_port(
                    compartment,
                    row.sandbox_port,
                    specs=removed_specs,
                    ctx=ctx,
                )
                persisted_state = True
            except CompartmentError as e:
                return ServiceResult(
                    ok=False,
                    status_message=f"Stopped live forward, but failed to update compartment: {e}",
                    updated_compartment=compartment,
                    live_changed=True,
                    persisted=False,
                )

        if drain_issues:
            detail = "; ".join(drain_issues)
            suffix = " (removed from compartment)" if removed_persisted else ""
            return ServiceResult(
                ok=False,
                status_message=(
                    f"Warning: unexposed port {row.sandbox_port}{suffix}, "
                    f"but relay drain is incomplete ({detail})"
                ),
                updated_compartment=updated_comp,
                live_changed=True,
                persisted=persisted_state,
            )

        suffix = " (removed from compartment)" if removed_persisted else " (live)"
        return ServiceResult(
            ok=True,
            status_message=f"Unexposed port {row.sandbox_port}{suffix}",
            updated_compartment=updated_comp,
            live_changed=True,
            persisted=persisted_state,
        )

    if row.static_spec is not None:
        if persist and compartment is not None:
            try:
                updated_comp, _ = unpersist_port(
                    compartment,
                    row.static_spec.sandbox_port,
                    specs=[row.static_spec],
                    ctx=ctx,
                )
            except CompartmentError as e:
                return ServiceResult(
                    ok=False,
                    status_message=f"Error: {e}",
                    updated_compartment=compartment,
                    live_changed=False,
                    persisted=False,
                )
            return ServiceResult(
                ok=True,
                status_message=(
                    f"Removed auto-forward port {row.sandbox_port} from compartment — "
                    "restart required to stop pasta auto-forwarding"
                ),
                restart_required=True,
                updated_compartment=updated_comp,
                live_changed=False,
                persisted=True,
            )
        return ServiceResult(
            ok=False,
            status_message=(
                f"Port {row.sandbox_port} is auto-forwarded by pasta from launch config — "
                "check 'Persist to compartment' and restart to remove"
            ),
            updated_compartment=compartment,
            live_changed=False,
            persisted=None,
        )

    if row.persisted_spec is not None and compartment is not None:
        try:
            updated_comp, _ = unpersist_port(
                compartment,
                row.persisted_spec.sandbox_port,
                specs=[row.persisted_spec],
                ctx=ctx,
            )
        except CompartmentError as e:
            return ServiceResult(
                ok=False,
                status_message=f"Error: {e}",
                updated_compartment=compartment,
                live_changed=False,
                persisted=False,
            )
        return ServiceResult(
            ok=True,
            status_message=f"Removed configured port {row.sandbox_port} from compartment",
            updated_compartment=updated_comp,
            live_changed=False,
            persisted=True,
        )

    return ServiceResult(
        ok=False,
        status_message=f"Port {row.sandbox_port} is not currently exposed to the host",
        updated_compartment=compartment,
    )


def toggle_compartment_pause(
    compartment_name: str,
    snapshots: list[InstanceSnapshot],
    *,
    currently_paused: bool,
    ctx: ManagerContext,
) -> ServiceResult:
    """Pause or resume all running instances of ``compartment_name``."""
    if not snapshots:
        return ServiceResult(ok=False, status_message=f"'{compartment_name}' is not running")
    try:
        if currently_paused:
            for snap in snapshots:
                resume_instance(
                    snap.instance,
                    running_dir=ctx.running_dir,
                    proc_root=ctx.proc_root,
                    cgroup_root=ctx.cgroup_root,
                )
            return ServiceResult(ok=True, status_message=f"Resumed '{compartment_name}'")
        for snap in snapshots:
            pause_instance(
                snap.instance,
                running_dir=ctx.running_dir,
                proc_root=ctx.proc_root,
                cgroup_root=ctx.cgroup_root,
            )
        return ServiceResult(ok=True, status_message=f"Paused '{compartment_name}'")
    except RuntimeControlError as e:
        return ServiceResult(ok=False, status_message=f"Error: {e}")


def stop_compartment_instances(
    compartment_name: str,
    snapshots: list[InstanceSnapshot],
    *,
    ctx: ManagerContext,
    kill_fn: Callable[..., Any] | None = None,
) -> ServiceResult:
    """Stop all running instances of ``compartment_name``."""
    killer = kill_fn if kill_fn is not None else kill_instance
    stopped = 0
    failures: list[str] = []
    for snap in snapshots:
        try:
            killer(
                snap.instance,
                running_dir=ctx.running_dir,
                proc_root=ctx.proc_root,
                cgroup_root=ctx.cgroup_root,
            )
            stopped += 1
        except (RuntimeControlError, OSError) as e:
            failures.append(f"{snap.instance.instance_id}: {e}")
    if failures:
        return ServiceResult(
            ok=False,
            status_message=f"Error stopping '{compartment_name}' ({stopped}/{len(snapshots)} stopped): {failures[0]}",
        )
    return ServiceResult(
        ok=True,
        status_message=f"Stopped '{compartment_name}' ({len(snapshots)} instance(s))",
    )


def destroy_compartment_with_instances(
    compartment_name: str,
    snapshots: list[InstanceSnapshot],
    *,
    ctx: ManagerContext,
    kill_fn: Callable[..., Any] | None = None,
) -> ServiceResult:
    """Kill all running instances and destroy ``compartment_name`` (fail-closed if kill fails)."""
    killer = kill_fn if kill_fn is not None else kill_instance
    for snap in snapshots:
        try:
            killer(
                snap.instance,
                running_dir=ctx.running_dir,
                proc_root=ctx.proc_root,
                cgroup_root=ctx.cgroup_root,
            )
        except (RuntimeControlError, OSError) as e:
            return ServiceResult(
                ok=False,
                status_message=(
                    f"Refused to destroy '{compartment_name}': "
                    f"failed to stop {snap.instance.instance_id}: {e}"
                ),
            )
    try:
        destroy_compartment(
            compartment_name,
            base_dir=ctx.base_dir,
            bin_dir=ctx.bin_dir,
            applications_dir=ctx.applications_dir,
            icons_dir=ctx.icons_dir,
            running_dir=ctx.running_dir,
        )
        return ServiceResult(ok=True, status_message=f"Destroyed compartment '{compartment_name}'")
    except CompartmentError as e:
        return ServiceResult(ok=False, status_message=f"Error: {e}")


def kill_process_in_instance(
    instance: Any,
    pid: int,
    *,
    sig: int = signal.SIGTERM,
    ctx: ManagerContext,
) -> ServiceResult:
    """Send ``sig`` to ``pid`` inside a verified running sandbox instance."""
    try:
        kill_pid_in_instance(
            instance,
            pid,
            sig=sig,
            proc_root=ctx.proc_root,
        )
        return ServiceResult(ok=True, status_message=f"Sent SIGTERM to PID {pid}")
    except RuntimeControlError as e:
        return ServiceResult(ok=False, status_message=f"Error: {e}")
