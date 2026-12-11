# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       runtime_storage.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      Unknown
# Last Updated: 2026-12-11
# Description:  Protected Rapid Response runtime storage, separate from source
#               code.
# ---------------------------------------------------------------------------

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

ROOT_STORAGE = Path("/var/lib/erislite/rapid_response")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _open_strict_directory(path: Path) -> int:
    """Open an absolute directory without following symlink components."""

    path = Path(path)

    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Protected storage requires an absolute, non-traversing path")

    current_fd = os.open("/", _DIR_FLAGS)

    try:
        for component in path.parts[1:]:
            next_fd = os.open(
                component,
                _DIR_FLAGS,
                dir_fd=current_fd,
            )
            os.close(current_fd)
            current_fd = next_fd

        return current_fd

    except BaseException:
        os.close(current_fd)
        raise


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


def _verify_directory_identity(path: Path, expected_fd: int) -> None:
    """Reject a directory whose path no longer identifies its opened inode."""

    current_fd = _open_strict_directory(path)

    try:
        expected = os.fstat(expected_fd)
        current = os.fstat(current_fd)

        if (expected.st_dev, expected.st_ino) != (
            current.st_dev,
            current.st_ino,
        ):
            raise ValueError(
                f"Rapid Response storage directory changed during initialization: {path}"
            )

    finally:
        os.close(current_fd)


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
    anchor_fd = _open_strict_directory(anchor)

    try:
        _validate_ancestor_directories(anchor_fd)
        vendor_fd = _open_private_child(anchor_fd, root.parent.name)

        try:
            runtime_fd = _open_private_child(vendor_fd, root.name)

            try:
                logs_fd = _open_private_child(runtime_fd, "logs")

                try:
                    quarantine_fd = _open_private_child(runtime_fd, "quarantine")

                    try:
                        os.fsync(runtime_fd)

                        _verify_directory_identity(anchor, anchor_fd)
                        _verify_directory_identity(root.parent, vendor_fd)
                        _verify_directory_identity(root, runtime_fd)
                        _verify_directory_identity(root / "logs", logs_fd)
                        _verify_directory_identity(root / "quarantine", quarantine_fd)

                    finally:
                        os.close(quarantine_fd)

                finally:
                    os.close(logs_fd)

            finally:
                os.close(runtime_fd)

        finally:
            os.close(vendor_fd)

    finally:
        os.close(anchor_fd)

    return root / "logs", root / "quarantine"
