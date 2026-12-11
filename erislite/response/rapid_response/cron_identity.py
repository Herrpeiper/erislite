# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       cron_identity.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2026-12-11
# Last Updated: 2026-12-11
# Description:  Shared cron source identity and integrity validation.
# ---------------------------------------------------------------------------

from __future__ import annotations

import hashlib
import os
import stat
from typing import Any, Dict, Tuple

from erislite.security.safe_io import UnsafePathError


def cron_source_identity(info: os.stat_result) -> Tuple[int, ...]:
    """Capture security-relevant metadata for a cron source file."""
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def capture_cron_identity(
    parent_fd: int,
    name: str,
    *,
    max_bytes: int,
) -> Dict[str, Any]:
    """Capture a bounded, verified cron source identity."""

    if not name or name in (".", "..") or "/" in name:
        raise UnsafePathError("Invalid cron source name")

    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer")

    initial = os.stat(
        name,
        dir_fd=parent_fd,
        follow_symlinks=False,
    )

    if not stat.S_ISREG(initial.st_mode):
        raise UnsafePathError(f"Not a regular cron source: {name}")

    if initial.st_nlink != 1:
        raise UnsafePathError(f"Unexpected hard-link count: {name}")

    if not initial.st_mode & stat.S_IWOTH:
        raise UnsafePathError(f"Cron source is no longer world-writable: {name}")

    if initial.st_size > max_bytes:
        raise UnsafePathError(f"Cron source exceeds size limit: {name}")

    fd = os.open(
        name,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
        dir_fd=parent_fd,
    )

    try:
        before = os.fstat(fd)
        expected = cron_source_identity(initial)

        if cron_source_identity(before) != expected:
            raise UnsafePathError(f"Cron source changed before acquisition: {name}")

        with os.fdopen(os.dup(fd), "rb") as file:
            content = file.read(max_bytes + 1)

        if len(content) > max_bytes:
            raise UnsafePathError(f"Cron source exceeds size limit: {name}")

        if len(content) != before.st_size:
            raise UnsafePathError(f"Cron source size changed: {name}")

        # Re-read from the same descriptor to detect changes
        # that may not be reflected in filesystem timestamps.
        os.lseek(fd, 0, os.SEEK_SET)

        with os.fdopen(os.dup(fd), "rb") as file:
            current = file.read(max_bytes + 1)

        if current != content:
            raise UnsafePathError(f"Cron source contents changed: {name}")

        after = os.fstat(fd)

        named = os.stat(
            name,
            dir_fd=parent_fd,
            follow_symlinks=False,
        )

        if cron_source_identity(after) != expected or cron_source_identity(named) != expected:
            raise UnsafePathError(f"Cron source identity changed: {name}")

        parent = os.fstat(parent_fd)

        return {
            "identity": list(expected),
            "sha256": hashlib.sha256(content).hexdigest(),
            "parent_identity": [
                parent.st_dev,
                parent.st_ino,
            ],
        }

    finally:
        os.close(fd)
