"""Per-compartment secrets storage: Secret Service keyring and legacy ``secrets.env`` (#236, #282).

Decomposed into focused submodules behind this backwards-compatible facade:
- ``dbus_probe.py``: Secret Service D-Bus locked-state probing and ``SearchItems`` parsers.
- ``keyring_backend.py``: ``secret-tool`` CRUD and fail-closed purge operations.
- ``plaintext_backend.py``: ``secrets.env`` key validation and atomic POSIX I/O.
- ``journal.py``: ``SecretsRecoveryState`` and transactional update/migrate journal.
- ``delivery.py``: zero-disk ``memfd``/pipe launch payload preparation.
"""

from __future__ import annotations

import shutil  # noqa: F401 — preserved for facade monkeypatching
import subprocess  # noqa: F401 — preserved for facade monkeypatching

from bui.core.compartments.secrets.dbus_probe import (
    KEYRING_SERVICE_ATTR,
    KeyringStatus,
    _dbus_search_items,
    _has_session_bus,
    _is_locked_error,
    _parse_busctl_search_items,
    _parse_dbus_send_search_items,
    _parse_gdbus_search_items,
    _probe_secret_service_locked,
    detect_keyring_status,
)
from bui.core.compartments.secrets.delivery import (
    SANDBOX_SECRETS_MEMFD_SENTINEL,
    SANDBOX_SECRETS_PATH,
    cleanup_scoped_secrets_file,
    create_secrets_memfd,
    is_scoped_secrets_path,
    prepare_launch_secrets_payload,
    write_scoped_secrets_file,
)
from bui.core.compartments.secrets.journal import (
    SecretsRecoveryState,
    _check_expected_media_id,
    _commit_compartment_meta,
    _persist_compartment_meta,
    has_leftover_plaintext_secrets,
    list_compartment_secret_keys,
    load_compartment_secrets,
    migrate_compartment_secrets,
    remove_compartment_secret,
    set_compartment_secret,
    update_compartment_secrets,
)
from bui.core.compartments.secrets.keyring_backend import (
    MAX_KEYRING_SECRET_BYTES,
    _ensure_keyring_unlocked,
    _keyring_clear,
    _keyring_lookup,
    _keyring_store,
    _load_keyring_secrets,
    _require_secret_tool,
    purge_compartment_keyring_secrets,
)
from bui.core.compartments.secrets.plaintext_backend import (
    SECRETS_FILENAME,
    _load_plaintext_secrets,
    _parse_secrets_env,
    _save_plaintext_secrets,
    _serialize_secrets_env,
    _write_secrets_atomic,
    get_secrets_path,
    validate_secret_key,
)
from bui.core.fileutils import (  # noqa: F401 — preserved for facade monkeypatching
    atomic_write_json,
    write_file_atomic,
)

__all__ = [
    "KEYRING_SERVICE_ATTR",
    "KeyringStatus",
    "MAX_KEYRING_SECRET_BYTES",
    "SANDBOX_SECRETS_MEMFD_SENTINEL",
    "SANDBOX_SECRETS_PATH",
    "SECRETS_FILENAME",
    "SecretsRecoveryState",
    "cleanup_scoped_secrets_file",
    "create_secrets_memfd",
    "detect_keyring_status",
    "get_secrets_path",
    "has_leftover_plaintext_secrets",
    "is_scoped_secrets_path",
    "list_compartment_secret_keys",
    "load_compartment_secrets",
    "migrate_compartment_secrets",
    "prepare_launch_secrets_payload",
    "purge_compartment_keyring_secrets",
    "remove_compartment_secret",
    "set_compartment_secret",
    "update_compartment_secrets",
    "validate_secret_key",
    "write_scoped_secrets_file",
]
