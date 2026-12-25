"""Qubes-style compartment model, storage, and SandboxConfig projection."""

from bui.core.compartments.apply import apply_compartment_to_config
from bui.core.compartments.model import (
    BUI_COMPARTMENTS_DIR,
    COMPARTMENT_COLORS,
    Compartment,
    CompartmentError,
    CompartmentExistsError,
    CompartmentNotFoundError,
    CompartmentValidationError,
    NetworkOverrides,
    TrackedLaunchers,
    get_compartment_dir,
    validate_compartment_color,
    validate_compartment_name,
)
from bui.core.compartments.storage import (
    clone_compartment,
    create_compartment,
    destroy_compartment,
    list_compartments,
    load_compartment,
    reset_compartment,
    save_compartment,
)
from bui.core.fileutils import (
    atomic_write_json as _atomic_write_json,
    safe_rmtree as _safe_rmtree,
    utc_now_iso as _now_iso,
)

__all__ = [
    "BUI_COMPARTMENTS_DIR",
    "COMPARTMENT_COLORS",
    "Compartment",
    "CompartmentError",
    "CompartmentExistsError",
    "CompartmentNotFoundError",
    "CompartmentValidationError",
    "NetworkOverrides",
    "TrackedLaunchers",
    "_atomic_write_json",
    "_now_iso",
    "_safe_rmtree",
    "apply_compartment_to_config",
    "clone_compartment",
    "create_compartment",
    "destroy_compartment",
    "get_compartment_dir",
    "list_compartments",
    "load_compartment",
    "reset_compartment",
    "save_compartment",
    "validate_compartment_color",
    "validate_compartment_name",
]
