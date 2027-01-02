"""Qubes-style compartment model, storage, and SandboxConfig projection (lazy PEP 562 barrel, #270)."""

from __future__ import annotations

import importlib
from typing import Any

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    # apply
    "apply_compartment_to_config": ("bui.core.compartments.apply", "apply_compartment_to_config"),
    # model
    "BUI_COMPARTMENTS_DIR": ("bui.core.compartments.model", "BUI_COMPARTMENTS_DIR"),
    "COMPARTMENT_COLORS": ("bui.core.compartments.model", "COMPARTMENT_COLORS"),
    "Compartment": ("bui.core.compartments.model", "Compartment"),
    "CompartmentError": ("bui.core.compartments.model", "CompartmentError"),
    "CompartmentExistsError": ("bui.core.compartments.model", "CompartmentExistsError"),
    "CompartmentNotFoundError": ("bui.core.compartments.model", "CompartmentNotFoundError"),
    "CompartmentValidationError": ("bui.core.compartments.model", "CompartmentValidationError"),
    "NetworkOverrides": ("bui.core.compartments.model", "NetworkOverrides"),
    "TrackedLaunchers": ("bui.core.compartments.model", "TrackedLaunchers"),
    "get_compartment_dir": ("bui.core.compartments.model", "get_compartment_dir"),
    "get_compartment_log_path": ("bui.core.compartments.model", "get_compartment_log_path"),
    "new_media_id": ("bui.core.compartments.model", "new_media_id"),
    "slugify_compartment_name": ("bui.core.compartments.model", "slugify_compartment_name"),
    "validate_compartment_color": ("bui.core.compartments.model", "validate_compartment_color"),
    "validate_compartment_name": ("bui.core.compartments.model", "validate_compartment_name"),
    "validate_media_id": ("bui.core.compartments.model", "validate_media_id"),
    # secrets
    "SANDBOX_SECRETS_MEMFD_SENTINEL": ("bui.core.compartments.secrets", "SANDBOX_SECRETS_MEMFD_SENTINEL"),
    "SANDBOX_SECRETS_PATH": ("bui.core.compartments.secrets", "SANDBOX_SECRETS_PATH"),
    "SECRETS_FILENAME": ("bui.core.compartments.secrets", "SECRETS_FILENAME"),
    "KeyringStatus": ("bui.core.compartments.secrets", "KeyringStatus"),
    "SecretsRecoveryState": ("bui.core.compartments.secrets", "SecretsRecoveryState"),
    "cleanup_scoped_secrets_file": ("bui.core.compartments.secrets", "cleanup_scoped_secrets_file"),
    "create_secrets_memfd": ("bui.core.compartments.secrets", "create_secrets_memfd"),
    "default_secrets_backend": ("bui.core.compartments.secrets", "default_secrets_backend"),
    "detect_keyring_status": ("bui.core.compartments.secrets", "detect_keyring_status"),
    "get_secrets_path": ("bui.core.compartments.secrets", "get_secrets_path"),
    "has_leftover_plaintext_secrets": ("bui.core.compartments.secrets", "has_leftover_plaintext_secrets"),
    "is_scoped_secrets_path": ("bui.core.compartments.secrets", "is_scoped_secrets_path"),
    "list_compartment_secret_keys": ("bui.core.compartments.secrets", "list_compartment_secret_keys"),
    "load_compartment_secrets": ("bui.core.compartments.secrets", "load_compartment_secrets"),
    "migrate_compartment_secrets": ("bui.core.compartments.secrets", "migrate_compartment_secrets"),
    "prepare_launch_secrets_payload": ("bui.core.compartments.secrets", "prepare_launch_secrets_payload"),
    "purge_compartment_keyring_secrets": ("bui.core.compartments.secrets", "purge_compartment_keyring_secrets"),
    "remove_compartment_secret": ("bui.core.compartments.secrets", "remove_compartment_secret"),
    "set_compartment_secret": ("bui.core.compartments.secrets", "set_compartment_secret"),
    "update_compartment_secrets": ("bui.core.compartments.secrets", "update_compartment_secrets"),
    "validate_secret_key": ("bui.core.compartments.secrets", "validate_secret_key"),
    "write_scoped_secrets_file": ("bui.core.compartments.secrets", "write_scoped_secrets_file"),
    # lifecycle
    "create_compartment": ("bui.core.compartments.lifecycle", "create_compartment"),
    "destroy_compartment": ("bui.core.compartments.lifecycle", "destroy_compartment"),
    # storage
    "clone_compartment": ("bui.core.compartments.storage", "clone_compartment"),
    "compartment_lock": ("bui.core.compartments.storage", "compartment_lock"),
    "list_compartments": ("bui.core.compartments.storage", "list_compartments"),
    "load_compartment": ("bui.core.compartments.storage", "load_compartment"),
    "reset_compartment": ("bui.core.compartments.storage", "reset_compartment"),
    "save_compartment": ("bui.core.compartments.storage", "save_compartment"),
    "update_compartment": ("bui.core.compartments.storage", "update_compartment"),
    # legacy fileutils aliases
    "_atomic_write_json": ("bui.core.fileutils", "atomic_write_json"),
    "_now_iso": ("bui.core.fileutils", "utc_now_iso"),
    "_safe_rmtree": ("bui.core.fileutils", "safe_rmtree"),
}

__all__ = sorted(_LAZY_EXPORTS)


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is not None:
        mod_name, attr_name = target
        val = getattr(importlib.import_module(mod_name), attr_name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
