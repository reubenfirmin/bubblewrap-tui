"""UIField definitions for Environment group."""

from bui.core.model.ui_field import UIField


def _validate_hostname(value: str) -> str | None:
    """Lazy import wrapper for validate_hostname to avoid circular imports."""
    from bui.core.validators import validate_hostname
    return validate_hostname(value)


clear_env = UIField(
    bool, True, "toggle-clear-btn",
    "Clear environment", "Start with empty environment",
    name="clear_env",
    bwrap_flag="--clearenv",
)

custom_hostname = UIField(
    str, "", "opt-hostname",
    "Custom hostname", "Hostname inside the sandbox (1-63 chars, alphanumeric/hyphens)",
    name="custom_hostname",
    bwrap_args=lambda v: ["--hostname", v] if v else [],
    value_transform=_validate_hostname,
)
