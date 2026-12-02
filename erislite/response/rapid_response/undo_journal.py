"""Durable, fail-closed replay protection for Rapid Response undo.

A response log is treated as immutable once recovery starts. A separate,
private sidecar records intent *before* each potentially state-changing undo.
Attempts are never retried automatically, even after failure or interruption.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import stat
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from erislite.security.safe_io import (
    open_private_dir,
    read_trusted_regular_bytes,
    write_private_bytes,
)

VERSION = 1
STATES = frozenset({"started", "succeeded", "requires_review"})
MAX_JOURNAL_BYTES = 4 * 1024 * 1024


def _write_undo_state(path: Path, state: dict) -> None:
    """Atomically persist an undo journal within the configured size limit."""

    payload = json.dumps(state, indent=2).encode("utf-8")

    if len(payload) > MAX_JOURNAL_BYTES:
        raise ValueError(f"Undo journal exceeds maximum size of {MAX_JOURNAL_BYTES} bytes")

    write_private_bytes(
        path,
        payload,
        mode=0o600,
    )


def journal_path(log_file: Path) -> Path:
    return log_file.with_name(f".{log_file.name}.undo-state.json")


def _trusted_regular_file(path: Path, *, private: bool) -> None:
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f"Refusing non-regular or hard-linked recovery file: {path}")
    if info.st_uid not in (0, os.geteuid()):
        raise ValueError(f"Unexpected owner for recovery file: {path}")
    forbidden = 0o077 if private else 0o022
    if info.st_mode & forbidden:
        raise ValueError(f"Unsafe permissions on recovery file: {path}")


def _validate_ancestor_directories(dir_fd: int) -> None:
    """Reject directories that another local user can replace or modify.

    Walk upward using directory descriptors so the check includes every
    ancestor, not only the recovery log directory. A root-owned sticky
    directory such as /tmp is permitted for isolated development tests;
    the owner of each child entry is protected by the sticky bit.
    """
    current_fd = os.dup(dir_fd)
    try:
        while True:
            info = os.fstat(current_fd)
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError("Recovery path contains a non-directory ancestor")

            trusted_owner = info.st_uid in (0, os.geteuid())
            if not trusted_owner:
                raise ValueError("Recovery path has an untrusted ancestor owner")

            # A root-run process must not trust directories controlled by
            # the invoking non-root user, even when they are mode 0700.
            if os.geteuid() == 0 and info.st_uid != 0:
                raise ValueError("Recovery path has an untrusted ancestor owner")

            writable = bool(info.st_mode & 0o022)
            root_sticky = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
            if writable and not root_sticky:
                raise ValueError("Recovery path contains a writable ancestor")

            parent_fd = os.open(
                "..",
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=current_fd,
            )
            parent_info = os.fstat(parent_fd)
            if (parent_info.st_dev, parent_info.st_ino) == (info.st_dev, info.st_ino):
                os.close(parent_fd)
                break
            os.close(current_fd)
            current_fd = parent_fd
    finally:
        os.close(current_fd)


@contextmanager
def exclusive_undo_lock(log_file: Path) -> Iterator[bool]:
    """Serialize recovery sessions using a stable, never-unlinked lock inode."""
    dir_fd = open_private_dir(log_file.parent, create=False)
    lock_fd = None
    try:
        _validate_ancestor_directories(dir_fd)

        name = f".{log_file.name}.undo.lock"
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
        created = False
        try:
            lock_fd = os.open(name, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dir_fd)
            created = True
        except FileExistsError:
            lock_fd = os.open(name, flags, dir_fd=dir_fd)

        info = os.fstat(lock_fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid not in (0, os.geteuid())
            or info.st_mode & 0o077
        ):
            raise ValueError("Recovery lock has unsafe type, owner, or permissions")

        if created:
            os.fsync(lock_fd)
            os.fsync(dir_fd)

        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("Another undo session is already running for this log") from exc

        # The caller needs to know whether this lock was just created.
        # An existing lock with a missing journal indicates lost recovery state.
        yield created
    finally:
        if lock_fd is not None:
            os.close(lock_fd)
        os.close(dir_fd)


def load_undo_state(log_file: Path, source_digest: str, *, new_lock: bool = False) -> dict:
    """Read recovery state, or initialize it durably for a new lock.

    The lock file is a persistent initialization marker. Missing state with
    an existing lock is ambiguous and requires manual reconciliation.
    """
    path = journal_path(log_file)
    try:
        _trusted_regular_file(path, private=True)
    except FileNotFoundError:
        if not new_lock:
            raise ValueError(
                "Undo journal missing for an existing recovery lock; "
                "inspect system state before attempting recovery"
            ) from None

        initial = {"version": VERSION, "source_sha256": source_digest, "attempts": {}}
        # The initial journal must be durable before any undo can run.
        # If publication is uncertain, propagate the error and refuse execution.
        _write_undo_state(path, initial)
        return initial

    if new_lock:
        raise ValueError(
            "Undo journal exists without its original recovery lock; "
            "inspect system state before attempting recovery"
        )

    source = read_trusted_regular_bytes(
        path,
        max_bytes=MAX_JOURNAL_BYTES,
        private=True,
    )
    state = json.loads(source)
    if not isinstance(state, dict) or type(state.get("version")) is not int:
        raise ValueError("Invalid undo journal schema")
    if state["version"] != VERSION or state.get("source_sha256") != source_digest:
        raise ValueError("Undo journal version or response-log digest mismatch")

    attempts = state.get("attempts")
    if not isinstance(attempts, dict):
        raise ValueError("Invalid undo journal attempts")

    for key, record in attempts.items():
        if (
            not isinstance(key, str)
            or not key.isascii()
            or not key.isdecimal()
            or str(int(key)) != key
            or not isinstance(record, dict)
            or record.get("status") not in STATES
            or not isinstance(record.get("action_sha256"), str)
            or len(record["action_sha256"]) != 64
            or any(char not in "0123456789abcdef" for char in record["action_sha256"])
        ):
            raise ValueError("Malformed undo journal attempt record")

    return state


def _entry_digest(entry: dict) -> str:
    canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_undo_state(log_file: Path, state: dict, index: int, entry: dict, status: str) -> dict:
    """Publish the next state durably; return it only after a confirmed write."""
    if status not in STATES or index < 0:
        raise ValueError("Invalid recovery transition")

    key = str(index)
    existing = state["attempts"].get(key)
    if status == "started":
        if existing is not None:
            raise ValueError("Undo already attempted; manual reconciliation required")
    elif existing is None or existing["status"] != "started":
        raise ValueError("Cannot finalize an undo without a persisted intent")

    digest = _entry_digest(entry)
    if existing is not None and existing["action_sha256"] != digest:
        raise ValueError("Undo entry changed after the recovery attempt")

    updated = {
        **state,
        "attempts": {
            **state["attempts"],
            key: {"status": status, "action_sha256": digest},
        },
    }
    _write_undo_state(journal_path(log_file), updated)
    return updated
