"""Protected Rapid Response runtime storage, separate from source code.

Root mode uses /var/lib/erislite/rapid_response. Existing directories are
validated, not silently chmodded or chowned. No environment override is
accepted for privileged storage. The optional root parameter is for tests.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Tuple

from erislite.response.rapid_response.undo_journal import _validate_ancestor_directories
from erislite.security.safe_io import open_private_dir

ROOT_STORAGE = Path("/var/lib/erislite/rapid_response")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _open_private_child(parent_fd: int, name: str) -> int:
    """Create or verify a private directory beneath a trusted parent fd."""
    created = False
    try:
        os.mkdir(name, mode=0o700, dir_fd=parent_fd)
        created = True
    except FileExistsError:
        pass

    # If the directory entry was newly created, synchronize it before use.
    if created:
        os.fsync(parent_fd)

    child_fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    try:
        info = os.fstat(child_fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError(
                f"Unsafe Rapid Response storage directory: {name} "
                "(requires private ownership and permissions)"
            )
    except BaseException:
        os.close(child_fd)
        raise
    return child_fd


def initialize_runtime_storage(root: Path = ROOT_STORAGE) -> Tuple[Path, Path]:
    """Initialize private logs and quarantine paths; refuse unsafe ancestors.

    The two-level root permits testing beneath a temporary trusted directory.
    Production root is fixed, so root execution cannot be redirected through
    an untrusted environment variable.
    """
    root = Path(root)
    if not root.is_absolute() or root.name in ("", ".", ".."):
        raise ValueError("Runtime storage root must be an absolute directory")

    anchor = root.parent.parent
    anchor_fd = open_private_dir(anchor, create=False)
    try:
        _validate_ancestor_directories(anchor_fd)
        vendor_fd = _open_private_child(anchor_fd, root.parent.name)
        try:
            runtime_fd = _open_private_child(vendor_fd, root.name)
            try:
                logs_fd = _open_private_child(runtime_fd, "logs")
                os.close(logs_fd)
                quarantine_fd = _open_private_child(runtime_fd, "quarantine")
                os.close(quarantine_fd)
                os.fsync(runtime_fd)
            finally:
                os.close(runtime_fd)
        finally:
            os.close(vendor_fd)
    finally:
        os.close(anchor_fd)

    return root / "logs", root / "quarantine"
