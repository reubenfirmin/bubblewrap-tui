"""Dynamic folder sharing prototype & xdg-document-portal integration (T14).

Provides two restart-free sharing mechanisms:
1. ``xdg-document-portal`` detection and minimal ``xdg-dbus-proxy`` rules so
   desktop apps can request user-approved files/folders dynamically via the
   system FileChooser portal without restarting the sandbox.
2. ``SharedFolderBridge`` — a host-managed staging directory
   (``<compartment>/shared`` mounted at ``/home/sandbox/shared`` at launch)
   allowing the host operator to push/revoke individual files or folders into a
   running compartment without restarting Bubblewrap.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from bui.core.compartments import get_compartment_dir
from bui.core.detection import RuntimeDirError, get_runtime_dir

SANDBOX_SHARED_DIR = "/home/sandbox/shared"

DOCUMENT_PORTAL_DBUS_TALK: tuple[str, ...] = (
    "org.freedesktop.portal.Desktop",
    "org.freedesktop.portal.Documents",
)


class SharedFolderError(Exception):
    """Raised on invalid dynamic folder sharing operations."""


@dataclass(frozen=True)
class DocumentPortalStatus:
    """Host availability status for ``xdg-document-portal``."""

    available: bool
    mount_path: Path | None = None
    reason: str = ""


def detect_document_portal(runtime_dir: Path | None = None) -> DocumentPortalStatus:
    """Check whether ``xdg-document-portal`` FUSE mount (``$XDG_RUNTIME_DIR/doc``) is active."""
    try:
        rt = runtime_dir if runtime_dir is not None else get_runtime_dir()
    except RuntimeDirError as e:
        return DocumentPortalStatus(available=False, reason=str(e))

    doc_dir = rt / "doc"
    if not doc_dir.exists():
        return DocumentPortalStatus(
            available=False,
            mount_path=doc_dir,
            reason=f"{doc_dir} does not exist (xdg-desktop-portal / xdg-document-portal not running)",
        )
    if not doc_dir.is_dir():
        return DocumentPortalStatus(
            available=False,
            mount_path=doc_dir,
            reason=f"{doc_dir} is not a directory",
        )
    return DocumentPortalStatus(
        available=True,
        mount_path=doc_dir,
        reason="xdg-document-portal FUSE mount detected",
    )


def get_document_portal_dbus_rules() -> list[str]:
    """Return minimal ``xdg-dbus-proxy`` talk rules needed for dynamic portal file picking."""
    return list(DOCUMENT_PORTAL_DBUS_TALK)


def _validate_share_name(name: str) -> str:
    cleaned = name.strip()
    if not cleaned or "/" in cleaned or "\\" in cleaned or cleaned in (".", ".."):
        raise SharedFolderError(f"Invalid share entry name: {name!r}")
    return cleaned


class SharedFolderBridge:
    """Host-controlled staging directory mounted into a compartment at ``~/shared``.

    Allows pushing copies of host files/directories into a running compartment
    and revoking (removing) them later without restarting the sandbox. Copies
    never follow symlinks pointing outside the source tree and never expose
    the original host directory directly unless explicitly intended.
    """

    def __init__(self, compartment_name: str, *, base_dir: Path | None = None) -> None:
        self.compartment_name = compartment_name
        self.host_dir = get_compartment_dir(compartment_name, base_dir=base_dir) / "shared"

    def ensure_dir(self) -> Path:
        self.host_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        return self.host_dir

    def share_path(
        self,
        source: Path | str,
        *,
        name: str | None = None,
        readonly: bool = True,
    ) -> Path:
        """Stage a copy of host ``source`` file or directory inside ``~/shared/<name>``."""
        src = Path(source).expanduser().resolve()
        if not src.exists():
            raise SharedFolderError(f"Source path does not exist: {src}")

        entry_name = _validate_share_name(name or src.name)
        root = self.ensure_dir()
        dest = root / entry_name
        if dest.exists() or dest.is_symlink():
            raise SharedFolderError(f"Shared entry '{entry_name}' already exists; unshare it first")

        if src.is_dir():
            shutil.copytree(src, dest, symlinks=True)
            if readonly:
                self._chmod_readonly(dest)
        else:
            shutil.copy2(src, dest, follow_symlinks=False)
            if readonly:
                try:
                    os.chmod(dest, 0o444)
                except OSError:
                    pass
        return dest

    def unshare_path(self, name: str) -> bool:
        """Revoke (delete) a staged shared entry from ``~/shared/<name>``."""
        entry_name = _validate_share_name(name)
        target = self.host_dir / entry_name
        if not target.exists() and not target.is_symlink():
            return False
        if target.is_symlink() or target.is_file():
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
            target.unlink()
            return True

        # Make directories owner-writable before removing
        for root, dirs, files in os.walk(target, topdown=True, followlinks=False):
            rp = Path(root)
            try:
                os.chmod(rp, 0o700)
            except OSError:
                pass
            for f in files:
                fp = rp / f
                if not fp.is_symlink():
                    try:
                        os.chmod(fp, 0o600)
                    except OSError:
                        pass
            dirs[:] = [d for d in dirs if not (rp / d).is_symlink()]
        shutil.rmtree(target)
        return True

    def list_shared(self) -> list[str]:
        """List currently staged entries inside this compartment's shared bridge."""
        if not self.host_dir.exists():
            return []
        return sorted(p.name for p in self.host_dir.iterdir() if not p.name.startswith("."))

    @staticmethod
    def _chmod_readonly(root_dir: Path) -> None:
        for root, dirs, files in os.walk(root_dir, topdown=False, followlinks=False):
            rp = Path(root)
            for f in files:
                fp = rp / f
                if not fp.is_symlink():
                    try:
                        st = fp.lstat()
                        os.chmod(fp, st.st_mode & ~0o222)
                    except OSError:
                        pass
            try:
                st = rp.lstat()
                os.chmod(rp, st.st_mode & ~0o222)
            except OSError:
                pass
