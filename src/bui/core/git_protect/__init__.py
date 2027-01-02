"""Read-only protection for ``.git`` directories, configs, and hooks on RW mounts (#277).

When a git repository is mounted read-write into a sandbox, a compromised or
misbehaving tool can otherwise plant ``.git/commondir``, ``core.fsmonitor`` /
``core.sshCommand`` / ``core.pager`` in ``.git/config`` (or ``config.worktree``
/ ``[include]`` targets), or executable scripts in ``.git/hooks/``, which run
unsandboxed on the host the next time the user (or a shell prompt/IDE) runs
``git``.

Security invariants enforced across this subpackage:
1. **Mount ``.git`` itself read-only** (``--ro-bind repo/.git repo/.git``) with
   ``layer_after_overlays=True``.
2. **Anchor every intermediate ancestor directory** between an RW bind root and
   any nested ``.git`` / protected config file so ``vfs_rename()`` returns ``EBUSY``.
3. **Protect ``[include]`` / ``[includeIf]`` and ``gitdir:`` / ``commondir``
   targets inside RW mounts** and fail closed via ``GitProtectionError``.
4. **Quarantine newly created ``.git`` entries post-exit** using pinned
   ``O_DIRECTORY | O_NOFOLLOW`` descriptors.
"""

from __future__ import annotations

import os  # noqa: F401 — preserved for callers/tests patching bui.core.git_protect.os

from bui.core.git_protect.config_parser import (
    GitProtectionError,
    _MAX_INCLUDE_DEPTH,
    _MAX_SUBMODULE_DIRS,
    is_bare_git_dir,
    is_bare_git_dir_fd,
)
from bui.core.git_protect.protector import (
    _MAX_SCAN_DIRS,
    apply_git_protection,
)
from bui.core.git_protect.quarantine import (
    GitProtectionSnapshot,
    load_git_snapshot_file,
    quarantine_new_git_entries,
    write_git_snapshot_file,
)

__all__ = [
    "GitProtectionError",
    "GitProtectionSnapshot",
    "apply_git_protection",
    "is_bare_git_dir",
    "is_bare_git_dir_fd",
    "load_git_snapshot_file",
    "quarantine_new_git_entries",
    "write_git_snapshot_file",
]
