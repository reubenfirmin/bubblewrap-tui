"""UIField definitions for User group."""

from bui.core.model.ui_field import UIField


def _validate_uid_gid(value: str) -> int | None:
    """Lazy import wrapper for validate_uid_gid to avoid circular imports."""
    from bui.core.validators import validate_uid_gid
    return validate_uid_gid(value)


def _validate_username(value: str) -> str | None:
    """Lazy import wrapper for validate_username to avoid circular imports."""
    from bui.core.validators import validate_username
    return validate_username(value)


unshare_user = UIField(
    bool, True, "opt-unshare-user",
    "Mask user identity", "Appear as different user inside sandbox",
    name="unshare_user",
    bwrap_flag="--unshare-user",
    summary="Isolated user IDs — sandbox sees different UID/GID than host",
)

# Virtual user options (shown when unshare_user is enabled)
# synthetic_passwd is in the model - controls passwd/group generation
synthetic_passwd = UIField(
    bool, True, "opt-synthetic-passwd",
    "Synthetic /etc/passwd", "Generate passwd/group for virtual user",
    name="synthetic_passwd",
)

# overlay_home is UI-only (like directory shortcuts) - adds/removes from overlays list
# Note: The label "Overlay home directory" is generic; the actual label is updated
# at runtime by _update_home_overlay_label() based on uid/username (e.g., "/root" or "/home/user")
overlay_home = UIField(
    bool, False, "opt-overlay-home",
    "Overlay home directory", "Ephemeral home directory",
    name="overlay_home",
)

# UID/GID/Username fields (Input fields with validation)
# Default to unprivileged 1000:1000 inside the sandbox user namespace
uid_field = UIField(
    int, 1000, "opt-uid",
    "UID", "User ID inside sandbox (1000 = unprivileged, 0 = root)",
    name="uid",
    value_transform=_validate_uid_gid,
)

gid_field = UIField(
    int, 1000, "opt-gid",
    "GID", "Group ID inside sandbox",
    name="gid",
    value_transform=_validate_uid_gid,
)

username_field = UIField(
    str, "", "opt-username",
    "Username", "Username inside sandbox",
    name="username",
    value_transform=_validate_username,
)
