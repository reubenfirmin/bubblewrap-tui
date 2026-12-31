"""Two-phase crash-recovery journal and transactional CRUD/migration for compartment secrets (#236, #282)."""

from __future__ import annotations

from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from bui.core.compartments.model import (
    VALID_SECRETS_BACKENDS,
    Compartment,
    CompartmentError,
    CompartmentNotFoundError,
    CompartmentValidationError,
)
from bui.core.compartments.secrets.dbus_probe import detect_keyring_status
from bui.core.compartments.secrets.keyring_backend import (
    _ensure_keyring_unlocked,
    _keyring_clear,
    _keyring_lookup,
    _keyring_store,
    _load_keyring_secrets,
    purge_compartment_keyring_secrets,
)
from bui.core.compartments.secrets.plaintext_backend import (
    _load_plaintext_secrets,
    _save_plaintext_secrets,
    _write_secrets_atomic,
    get_secrets_path,
    validate_secret_key,
)
from bui.core.compartments.storage import (
    _load_compartment_unlocked,
    compartment_lock_if_unheld,
    compartments_inventory_lock,
    load_compartment,
)
from bui.core.fileutils import atomic_write_json


@dataclass
class SecretsRecoveryState:
    """Single source of truth for compartment keyring crash-recovery metadata (#282).

    Encapsulates the three recovery fields on ``Compartment``
    (``pending_keyring_purge``, ``pending_keyring_purge_keys``,
    ``pending_keyring_unresolved_keys``) so updates, backend migrations, and
    destructive teardown never independently re-merge them.
    """

    pending_purge: bool = False
    pending_purge_keys: list[str] = field(default_factory=list)
    unresolved_keys: list[str] = field(default_factory=list)

    @classmethod
    def from_compartment(cls, comp: Compartment) -> SecretsRecoveryState:
        return cls(
            pending_purge=bool(comp.pending_keyring_purge),
            pending_purge_keys=sorted(set(comp.pending_keyring_purge_keys)),
            unresolved_keys=sorted(set(comp.pending_keyring_unresolved_keys)),
        )

    def apply_to(self, comp: Compartment) -> None:
        comp.pending_keyring_purge = bool(self.pending_purge)
        comp.pending_keyring_purge_keys = sorted(set(self.pending_purge_keys))
        comp.pending_keyring_unresolved_keys = sorted(set(self.unresolved_keys))

    @classmethod
    def needs_destroy_purge(cls, comp: Compartment) -> bool:
        """Return True iff destroying ``comp`` must purge host keyring records first."""
        return bool(
            comp.secrets_backend == "keyring"
            or comp.secret_keys
            or comp.pending_keyring_purge
            or comp.pending_keyring_purge_keys
            or comp.pending_keyring_unresolved_keys
        )

    @classmethod
    def all_keys_to_purge(cls, comp: Compartment) -> list[str]:
        """Return the union of live, pending-purge, and unresolved keyring keys for ``comp``."""
        return sorted(
            set(comp.secret_keys)
            | set(comp.pending_keyring_purge_keys)
            | set(comp.pending_keyring_unresolved_keys)
        )

    def stale_pending_keys(self, retained_keys: Collection[str]) -> list[str]:
        return sorted(set(self.pending_purge_keys) - set(retained_keys))


def _check_expected_media_id(comp: Compartment, expected_media_id: str | None) -> None:
    if expected_media_id is not None and comp.media_id != expected_media_id:
        raise CompartmentError(
            f"Compartment '{comp.name}' was recreated or replaced; reload before editing secrets."
        )


def _persist_compartment_meta(comp: Compartment, *, base_dir: Path | None = None) -> None:
    try:
        atomic_write_json(comp.get_metadata_path(base_dir), comp.to_dict(), mode=0o600)
    except OSError as e:
        raise CompartmentError(
            f"Cannot persist compartment metadata for '{comp.name}': {e}"
        ) from e


def _commit_compartment_meta(
    comp: Compartment,
    *,
    base_dir: Path | None = None,
    label: str = "compartment metadata",
) -> None:
    """Persist compartment metadata, normalizing OSError to CompartmentError (#264)."""
    try:
        _persist_compartment_meta(comp, base_dir=base_dir)
    except OSError as e:
        raise CompartmentError(f"Cannot persist {label} for '{comp.name}': {e}") from e


def load_compartment_secrets(
    compartment_name: str,
    *,
    base_dir: Path | None = None,
    keys: Sequence[str] | None = None,
) -> dict[str, str]:
    """Load secrets for ``compartment_name`` from its configured backend under shared lock (#230)."""
    try:
        with compartment_lock_if_unheld(compartment_name, base_dir=base_dir, shared=True):
            comp = load_compartment(compartment_name, base_dir=base_dir)
            if comp.secrets_backend == "keyring":
                return _load_keyring_secrets(comp, keys=keys)
            stored = _load_plaintext_secrets(compartment_name, base_dir=base_dir)
            if keys is None:
                return stored
            missing = [k for k in keys if k not in stored]
            if missing:
                raise CompartmentValidationError(
                    f"Secret(s) not found in compartment '{compartment_name}': {', '.join(missing)}"
                )
            return {k: stored[k] for k in keys}
    except CompartmentNotFoundError:
        return {}


def list_compartment_secret_keys(
    compartment_name: str,
    *,
    base_dir: Path | None = None,
    read_only: bool = False,
) -> list[str]:
    """Return sorted secret key names for ``compartment_name`` without unlocking keyring (#230).

    When ``read_only=True``, reads metadata without creating ``.locks/`` or
    migrating legacy ``compartment.json`` files (used by tab completion, #261).
    """
    try:
        if read_only:
            comp, _ = _load_compartment_unlocked(
                compartment_name, base_dir=base_dir, migrate_media_id=False
            )
            if comp.secrets_backend == "keyring":
                return sorted(set(comp.secret_keys))
            return sorted(_load_plaintext_secrets(compartment_name, base_dir=base_dir))
        with compartment_lock_if_unheld(compartment_name, base_dir=base_dir, shared=True):
            comp = load_compartment(compartment_name, base_dir=base_dir)
            if comp.secrets_backend == "keyring":
                return sorted(set(comp.secret_keys))
            return sorted(_load_plaintext_secrets(compartment_name, base_dir=base_dir))
    except CompartmentNotFoundError:
        return []


def has_leftover_plaintext_secrets(
    compartment_name: str,
    *,
    base_dir: Path | None = None,
) -> bool:
    """Return True if ``compartment_name`` uses keyring backend yet a plaintext ``secrets.env`` remains."""
    try:
        with compartment_lock_if_unheld(compartment_name, base_dir=base_dir, shared=True):
            comp = load_compartment(compartment_name, base_dir=base_dir)
            return comp.secrets_backend == "keyring" and get_secrets_path(
                compartment_name, base_dir=base_dir
            ).exists()
    except CompartmentNotFoundError:
        return False


def update_compartment_secrets(
    compartment_name: str,
    mutator: Callable[[dict[str, str]], None],
    *,
    base_dir: Path | None = None,
    expected_media_id: str | None = None,
    resolve_keys: Sequence[str] = (),
) -> dict[str, str]:
    """Atomically load, mutate, and commit secrets under inventory + compartment locks (#230, #236, #374)."""
    with compartments_inventory_lock(base_dir=base_dir, shared=True):
        with compartment_lock_if_unheld(compartment_name, base_dir=base_dir):
            return _update_compartment_secrets_locked(
                compartment_name,
                mutator,
                base_dir=base_dir,
                expected_media_id=expected_media_id,
                resolve_keys=resolve_keys,
            )


def _update_compartment_secrets_locked(
    compartment_name: str,
    mutator: Callable[[dict[str, str]], None],
    *,
    base_dir: Path | None = None,
    expected_media_id: str | None = None,
    resolve_keys: Sequence[str] = (),
) -> dict[str, str]:
    if True:
        comp = load_compartment(compartment_name, base_dir=base_dir)
        _check_expected_media_id(comp, expected_media_id)

        if comp.secrets_backend == "keyring":
            before = _load_keyring_secrets(comp, allow_unresolved=True)
            secrets = dict(before)
            mutator(secrets)
            for k, v in list(secrets.items()):
                validate_secret_key(k)
                if "\x00" in v:
                    raise CompartmentValidationError("Secret value cannot contain NUL bytes")

            recovery = SecretsRecoveryState.from_compartment(comp)
            prior_pending = list(recovery.pending_purge_keys)
            prior_unresolved = set(recovery.unresolved_keys)
            explicit_resolve = set(resolve_keys)

            # Reconcile prior pending removals (not being actively set) BEFORE mutating or
            # committing any unrelated edit (and before the no-op early return) (#236).
            prior_stale = recovery.stale_pending_keys(secrets)
            if prior_stale:
                remaining_stale = list(prior_stale)
                try:
                    for k in prior_stale:
                        _keyring_clear(comp.media_id, k)
                        remaining_stale.remove(k)
                finally:
                    still_pending_pre = sorted(
                        (set(prior_pending) - set(prior_stale)) | set(remaining_stale)
                    )
                    recovery.pending_purge = bool(still_pending_pre)
                    recovery.pending_purge_keys = still_pending_pre
                    recovery.apply_to(comp)
                    try:
                        _persist_compartment_meta(comp, base_dir=base_dir)
                    except Exception:
                        pass
                prior_pending = list(comp.pending_keyring_purge_keys)

            changed_keys = [
                k
                for k in sorted(secrets)
                if before.get(k) != secrets[k] or (k in prior_unresolved and k in explicit_resolve)
            ]
            new_keys = [k for k in changed_keys if k not in before]
            removed_keys = [k for k in sorted(before) if k not in secrets]
            if not changed_keys and not removed_keys:
                return dict(secrets)

            rotated_keys = [k for k in changed_keys if k in before]
            if new_keys or rotated_keys:
                if new_keys:
                    recovery.pending_purge = True
                    recovery.pending_purge_keys = sorted(set(prior_pending) | set(new_keys))
                if rotated_keys:
                    recovery.unresolved_keys = sorted(prior_unresolved | set(rotated_keys))
                recovery.apply_to(comp)
                _commit_compartment_meta(
                    comp,
                    base_dir=base_dir,
                    label="keyring recovery metadata",
                )

            post_commit_clear = sorted(set(removed_keys) - set(secrets))
            attempted_writes: list[str] = []
            try:
                for k in changed_keys:
                    v = secrets[k]
                    attempted_writes.append(k)
                    _keyring_store(comp.media_id, comp.name, k, v)
                    readback = _keyring_lookup(comp.media_id, k)
                    if readback != v:
                        raise CompartmentError(
                            f"Keyring readback mismatch while saving secret '{k}'."
                        )

                if post_commit_clear:
                    _ensure_keyring_unlocked("remove compartment secret(s)")
                next_unresolved = sorted(
                    (prior_unresolved - set(changed_keys) - set(removed_keys)) & set(secrets)
                )
                comp.secret_keys = sorted(secrets)
                recovery.pending_purge = bool(post_commit_clear)
                recovery.pending_purge_keys = list(post_commit_clear)
                recovery.unresolved_keys = next_unresolved
                recovery.apply_to(comp)
                _commit_compartment_meta(comp, base_dir=base_dir)
            except BaseException as exc:
                comp.secret_keys = sorted(before)
                still_pending = set(prior_pending)
                unresolved_after = set(prior_unresolved)
                unconfirmed_rotations: list[str] = []
                for k in attempted_writes:
                    if k in before:
                        restored = False
                        try:
                            _keyring_store(comp.media_id, comp.name, k, before[k])
                            if _keyring_lookup(comp.media_id, k) == before[k]:
                                restored = True
                        except CompartmentError:
                            restored = False
                        if not restored:
                            unresolved_after.add(k)
                            unconfirmed_rotations.append(k)
                    else:
                        still_pending.add(k)
                        try:
                            _keyring_clear(comp.media_id, k)
                            still_pending.discard(k)
                        except CompartmentError:
                            pass
                recovery.pending_purge = bool(still_pending)
                recovery.pending_purge_keys = sorted(still_pending)
                recovery.unresolved_keys = sorted(unresolved_after & set(before))
                recovery.apply_to(comp)
                try:
                    _persist_compartment_meta(comp, base_dir=base_dir)
                except Exception:
                    pass
                if unconfirmed_rotations and isinstance(exc, CompartmentError):
                    raise CompartmentError(
                        f"{exc} Rollback of rotated secret(s) {', '.join(unconfirmed_rotations)} "
                        "could not be confirmed; flagged unresolved until explicitly re-set or removed."
                    ) from exc
                raise

            if post_commit_clear:
                remaining_clear = list(post_commit_clear)
                try:
                    for k in post_commit_clear:
                        _keyring_clear(comp.media_id, k)
                        remaining_clear.remove(k)
                finally:
                    recovery.pending_purge = bool(remaining_clear)
                    recovery.pending_purge_keys = list(remaining_clear)
                    recovery.apply_to(comp)
                    try:
                        _persist_compartment_meta(comp, base_dir=base_dir)
                    except Exception:
                        pass
            return dict(secrets)

        secrets = _load_plaintext_secrets(compartment_name, base_dir=base_dir)
        mutator(secrets)
        for k, v in list(secrets.items()):
            validate_secret_key(k)
            if "\x00" in v:
                raise CompartmentValidationError("Secret value cannot contain NUL bytes")
        _save_plaintext_secrets(compartment_name, secrets, base_dir=base_dir)
        return dict(secrets)


def set_compartment_secret(
    compartment_name: str,
    key: str,
    value: str,
    *,
    base_dir: Path | None = None,
    expected_media_id: str | None = None,
) -> Path | str:
    """Create or update a secret for an existing compartment."""
    valid_key = validate_secret_key(key)
    if "\x00" in value:
        raise CompartmentValidationError("Secret value cannot contain NUL bytes")

    def _mutate(secrets: dict[str, str]) -> None:
        secrets[valid_key] = value

    with compartments_inventory_lock(base_dir=base_dir, shared=True):
        with compartment_lock_if_unheld(compartment_name, base_dir=base_dir):
            update_compartment_secrets(
                compartment_name,
                _mutate,
                base_dir=base_dir,
                expected_media_id=expected_media_id,
                resolve_keys=(valid_key,),
            )
            comp = load_compartment(compartment_name, base_dir=base_dir)
            if comp.secrets_backend == "keyring":
                return f"keyring:{comp.media_id}/{valid_key}"
            return get_secrets_path(compartment_name, base_dir=base_dir)


def remove_compartment_secret(
    compartment_name: str,
    key: str,
    *,
    base_dir: Path | None = None,
    expected_media_id: str | None = None,
) -> bool:
    """Remove ``key`` from a compartment's secrets (or reconcile an outstanding keyring removal)."""
    valid_key = validate_secret_key(key)
    removed = False

    def _mutate(secrets: dict[str, str]) -> None:
        nonlocal removed
        if valid_key in secrets:
            del secrets[valid_key]
            removed = True

    with compartments_inventory_lock(base_dir=base_dir, shared=True):
        with compartment_lock_if_unheld(compartment_name, base_dir=base_dir):
            comp_before = load_compartment(compartment_name, base_dir=base_dir)
            _check_expected_media_id(comp_before, expected_media_id)
            was_pending = (
                comp_before.secrets_backend == "keyring"
                and comp_before.pending_keyring_purge
                and valid_key in comp_before.pending_keyring_purge_keys
            )
            update_compartment_secrets(
                compartment_name,
                _mutate,
                base_dir=base_dir,
                expected_media_id=expected_media_id,
                resolve_keys=(valid_key,),
            )
            return removed or was_pending


def migrate_compartment_secrets(
    compartment_name: str,
    target_backend: str,
    *,
    base_dir: Path | None = None,
    expected_media_id: str | None = None,
) -> list[str]:
    """Migrate a compartment's secrets between ``plaintext`` and ``keyring`` with readback (#236)."""
    if target_backend not in VALID_SECRETS_BACKENDS:
        raise CompartmentValidationError(
            f"Invalid target secrets backend {target_backend!r}: must be 'plaintext' or 'keyring'"
        )

    with compartments_inventory_lock(base_dir=base_dir, shared=True):
        with compartment_lock_if_unheld(compartment_name, base_dir=base_dir):
            return _migrate_compartment_secrets_locked(
                compartment_name,
                target_backend,
                base_dir=base_dir,
                expected_media_id=expected_media_id,
            )


def _migrate_compartment_secrets_locked(
    compartment_name: str,
    target_backend: str,
    *,
    base_dir: Path | None = None,
    expected_media_id: str | None = None,
) -> list[str]:
    if True:
        comp = load_compartment(compartment_name, base_dir=base_dir)
        _check_expected_media_id(comp, expected_media_id)
        recovery = SecretsRecoveryState.from_compartment(comp)
        source_backend = comp.secrets_backend
        if source_backend == target_backend:
            if target_backend == "keyring":
                plain_path = get_secrets_path(compartment_name, base_dir=base_dir)
                if plain_path.exists():
                    status = detect_keyring_status()
                    if not status.ready:
                        raise CompartmentError(
                            f"Cannot finish cleanup of leftover secrets.env: {status.reason}"
                        )
                    _load_keyring_secrets(comp)
                    plain_path.unlink(missing_ok=True)
            elif target_backend == "plaintext" and (
                recovery.pending_purge or recovery.pending_purge_keys or recovery.unresolved_keys
            ):
                status = detect_keyring_status()
                if not status.ready:
                    raise CompartmentError(
                        f"Cannot finish keyring purge for '{compartment_name}': {status.reason}"
                    )
                purge_compartment_keyring_secrets(
                    comp.media_id, SecretsRecoveryState.all_keys_to_purge(comp)
                )
                recovery.pending_purge = False
                recovery.pending_purge_keys = []
                recovery.unresolved_keys = []
                recovery.apply_to(comp)
                _commit_compartment_meta(comp, base_dir=base_dir)
            return list_compartment_secret_keys(compartment_name, base_dir=base_dir)

        if source_backend == "keyring":
            secrets = _load_keyring_secrets(comp)
        else:
            secrets = _load_plaintext_secrets(compartment_name, base_dir=base_dir)

        if target_backend == "keyring":
            status = detect_keyring_status()
            if not status.ready:
                raise CompartmentError(
                    f"Cannot migrate secrets to keyring: {status.reason}"
                )

            stale_pending = sorted(
                (set(recovery.stale_pending_keys(secrets)) | set(recovery.unresolved_keys))
                - set(secrets)
            )
            if recovery.pending_purge and not recovery.pending_purge_keys and not recovery.unresolved_keys:
                purge_compartment_keyring_secrets(comp.media_id, ())
            elif stale_pending:
                remaining_stale = list(stale_pending)
                for stale_key in stale_pending:
                    try:
                        _keyring_clear(comp.media_id, stale_key)
                    except CompartmentError:
                        recovery.pending_purge = True
                        recovery.pending_purge_keys = sorted(
                            set(remaining_stale) | set(secrets)
                        )
                        recovery.apply_to(comp)
                        _commit_compartment_meta(
                            comp,
                            base_dir=base_dir,
                            label="keyring recovery metadata",
                        )
                        raise
                    remaining_stale.remove(stale_key)

            pre_existing_pending = sorted(
                (set(recovery.pending_purge_keys) | set(recovery.unresolved_keys))
                - set(stale_pending)
            )
            if secrets:
                recovery.pending_purge = True
                recovery.pending_purge_keys = sorted(set(pre_existing_pending) | set(secrets))
                recovery.apply_to(comp)
                _commit_compartment_meta(
                    comp,
                    base_dir=base_dir,
                    label="keyring recovery metadata",
                )

            attempted_keys: list[str] = []
            try:
                for k in sorted(secrets):
                    attempted_keys.append(k)
                    _keyring_store(comp.media_id, comp.name, k, secrets[k])
                    if _keyring_lookup(comp.media_id, k) != secrets[k]:
                        raise CompartmentError(
                            f"Keyring readback verification failed for secret '{k}'; migration aborted."
                        )
                for k in sorted(secrets):
                    if _keyring_lookup(comp.media_id, k) != secrets[k]:
                        raise CompartmentError(
                            f"Final keyring verification failed for secret '{k}'; migration aborted."
                        )
                for stale_key in stale_pending:
                    if _keyring_lookup(comp.media_id, stale_key) is not None:
                        raise CompartmentError(
                            f"Stale keyring secret '{stale_key}' could not be verified removed; migration aborted."
                        )

                comp.secrets_backend = "keyring"
                comp.secret_keys = sorted(secrets)
                recovery.pending_purge = False
                recovery.pending_purge_keys = []
                recovery.unresolved_keys = []
                recovery.apply_to(comp)
                _commit_compartment_meta(comp, base_dir=base_dir)
            except BaseException:
                comp.secrets_backend = "plaintext"
                comp.secret_keys = []
                still_in_keyring = set(pre_existing_pending) | set(attempted_keys)
                for k in attempted_keys:
                    try:
                        _keyring_clear(comp.media_id, k)
                        if _keyring_lookup(comp.media_id, k) is None:
                            still_in_keyring.discard(k)
                    except CompartmentError:
                        pass
                recovery.pending_purge = bool(still_in_keyring)
                recovery.pending_purge_keys = sorted(still_in_keyring)
                recovery.apply_to(comp)
                try:
                    _persist_compartment_meta(comp, base_dir=base_dir)
                except Exception:
                    pass
                raise

            get_secrets_path(compartment_name, base_dir=base_dir).unlink(missing_ok=True)
            return list(comp.secret_keys)

        # target_backend == "plaintext"
        plain_path = get_secrets_path(compartment_name, base_dir=base_dir)
        had_existing_plain = plain_path.exists()
        prev_plain = plain_path.read_text(encoding="utf-8") if had_existing_plain else None
        try:
            _save_plaintext_secrets(compartment_name, secrets, base_dir=base_dir)
            readback = _load_plaintext_secrets(compartment_name, base_dir=base_dir)
            if readback != secrets:
                raise CompartmentError(
                    "Plaintext readback verification failed; migration aborted."
                )
        except BaseException:
            if had_existing_plain and prev_plain is not None:
                _write_secrets_atomic(plain_path, prev_plain)
            else:
                plain_path.unlink(missing_ok=True)
            raise

        old_keys = sorted(
            set(comp.secret_keys)
            | set(recovery.pending_purge_keys)
            | set(recovery.unresolved_keys)
        )
        old_media_id = comp.media_id
        prev_backend = comp.secrets_backend
        prev_secret_keys = list(comp.secret_keys)
        prev_pending_purge = recovery.pending_purge
        prev_pending_keys = list(recovery.pending_purge_keys)
        prev_unresolved = list(recovery.unresolved_keys)

        comp.secrets_backend = "plaintext"
        comp.secret_keys = []
        recovery.pending_purge = True
        recovery.pending_purge_keys = list(old_keys)
        recovery.apply_to(comp)
        try:
            _commit_compartment_meta(comp, base_dir=base_dir)
        except BaseException:
            # Roll back newly written secrets.env if metadata commit fails (#315 / L-01).
            comp.secrets_backend = prev_backend
            comp.secret_keys = prev_secret_keys
            recovery.pending_purge = prev_pending_purge
            recovery.pending_purge_keys = prev_pending_keys
            recovery.unresolved_keys = prev_unresolved
            recovery.apply_to(comp)
            if had_existing_plain and prev_plain is not None:
                try:
                    _write_secrets_atomic(plain_path, prev_plain)
                except OSError:
                    pass
            else:
                try:
                    plain_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise

        purge_compartment_keyring_secrets(old_media_id, old_keys)
        recovery.pending_purge = False
        recovery.pending_purge_keys = []
        recovery.unresolved_keys = []
        recovery.apply_to(comp)
        _commit_compartment_meta(comp, base_dir=base_dir)
        return sorted(secrets)
