# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       reconciliation.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2026-12-14
# Last Updated: 2026-12-14
# Description:  Read-only quarantine recovery reconciliation.
# ---------------------------------------------------------------------------

"""Inspect quarantine recovery artifacts without modifying system state."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from erislite.response.rapid_response import utils
from erislite.response.rapid_response.runtime_storage import (
    _open_strict_directory,
    _verify_directory_identity,
)
from erislite.response.rapid_response.triage import CRON_DIRS
from erislite.response.rapid_response.undo_journal import (
    _validate_ancestor_directories,
)
from erislite.security.safe_io import UnsafePathError

MANIFEST_SUFFIX = ".recovery.json"
MAX_QUARANTINE_ENTRIES = 4096
MAX_MANIFEST_BYTES = 64 * 1024
MANIFEST_VERSION = 1

MANIFEST_STATES = frozenset(
    {
        "prepared",
        "contained",
        "aborted",
        "uncertain",
    }
)

REQUIRED_MANIFEST_FIELDS = frozenset(
    {
        "version",
        "status",
        "action",
        "created_at",
        "source",
        "backup",
        "mode",
        "uid",
        "gid",
        "sha256",
    }
)


@dataclass(frozen=True)
class RecoveryArtifact:
    """Metadata describing a discovered quarantine artifact."""

    name: str
    kind: str
    safe: bool
    reason: str = ""


def _inspect_artifact(
    directory_fd: int,
    name: str,
) -> RecoveryArtifact:
    """Inspect a directory entry without following symlinks."""

    kind = "manifest" if name.endswith(MANIFEST_SUFFIX) else "backup"

    if name.startswith("."):
        kind = "unrecognized"

    try:
        info = os.stat(
            name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )
    except OSError as exc:
        return RecoveryArtifact(
            name,
            kind,
            False,
            f"Cannot inspect artifact: {exc}",
        )

    if not stat.S_ISREG(info.st_mode):
        return RecoveryArtifact(
            name,
            kind,
            False,
            "Not a regular file",
        )

    if info.st_nlink != 1:
        return RecoveryArtifact(
            name,
            kind,
            False,
            "Unexpected hard-link count",
        )

    if info.st_uid != os.geteuid():
        return RecoveryArtifact(
            name,
            kind,
            False,
            "Unexpected artifact owner",
        )

    if info.st_mode & 0o077:
        return RecoveryArtifact(
            name,
            kind,
            False,
            "Unsafe artifact permissions",
        )

    limit = MAX_MANIFEST_BYTES if kind == "manifest" else utils.MAX_QUARANTINE_BACKUP_BYTES

    if info.st_size > limit:
        return RecoveryArtifact(
            name,
            kind,
            False,
            "Artifact exceeds size limit",
        )

    if kind == "unrecognized":
        return RecoveryArtifact(
            name,
            kind,
            False,
            "Unrecognized or temporary artifact",
        )

    return RecoveryArtifact(name, kind, True)


def _validate_quarantine_directory(directory_fd: int) -> None:
    """Validate ownership, permissions and directory ancestry."""

    _validate_ancestor_directories(directory_fd)

    info = os.fstat(directory_fd)

    if info.st_uid != os.geteuid():
        raise UnsafePathError("Unexpected quarantine directory owner")

    if info.st_mode & 0o077:
        raise UnsafePathError("Unsafe quarantine directory permissions")


def _discover_artifacts_fd(
    directory_fd: int,
) -> List[RecoveryArtifact]:
    """Enumerate artifacts using an existing directory descriptor."""

    artifacts: List[RecoveryArtifact] = []

    with os.scandir(directory_fd) as entries:
        for entry in entries:
            if len(artifacts) >= MAX_QUARANTINE_ENTRIES:
                raise UnsafePathError("Quarantine discovery exceeds entry limit")

            artifacts.append(
                _inspect_artifact(
                    directory_fd,
                    entry.name,
                )
            )

    return sorted(
        artifacts,
        key=lambda artifact: artifact.name,
    )


def discover_artifacts(
    directory: Optional[Path] = None,
) -> List[RecoveryArtifact]:
    """Enumerate existing quarantine artifacts without creating storage."""

    path = utils.QUARANTINE_DIR if directory is None else Path(directory)

    directory_fd = _open_strict_directory(path)

    try:
        _validate_quarantine_directory(directory_fd)

        artifacts = _discover_artifacts_fd(directory_fd)

        _verify_directory_identity(path, directory_fd)

        return artifacts

    finally:
        os.close(directory_fd)


def validate_manifest(
    metadata: Any,
    manifest_name: str,
    directory: Path,
) -> Dict[str, Any]:
    """Validate recovery metadata without accessing referenced paths."""

    directory = Path(directory)

    if not directory.is_absolute() or ".." in directory.parts:
        raise ValueError("Invalid quarantine directory")

    if not isinstance(metadata, dict):
        raise ValueError("Manifest must be a JSON object")

    missing = REQUIRED_MANIFEST_FIELDS - metadata.keys()

    if missing:
        raise ValueError(f"Missing manifest fields: {', '.join(sorted(missing))}")

    version = metadata["version"]

    if type(version) is not int or version != MANIFEST_VERSION:
        raise ValueError("Unsupported manifest version")

    status = metadata["status"]

    if not isinstance(status, str) or status not in MANIFEST_STATES:
        raise ValueError("Invalid manifest status")

    if metadata["action"] != "remove_cron":
        raise ValueError("Unsupported manifest action")

    created_at = metadata["created_at"]

    if not isinstance(created_at, str) or not created_at.strip():
        raise ValueError("Invalid manifest creation timestamp")

    if status != "prepared" or "updated_at" in metadata:
        updated_at = metadata.get("updated_at")

        if not isinstance(updated_at, str) or not updated_at.strip():
            raise ValueError("Invalid manifest update timestamp")

    if (
        not isinstance(manifest_name, str)
        or "\x00" in manifest_name
        or Path(manifest_name).name != manifest_name
        or manifest_name.startswith(".")
        or not manifest_name.endswith(MANIFEST_SUFFIX)
    ):
        raise ValueError("Invalid manifest filename")

    backup_name = manifest_name[: -len(MANIFEST_SUFFIX)]

    if not backup_name or backup_name in (".", "..") or backup_name.endswith(MANIFEST_SUFFIX):
        raise ValueError("Invalid backup filename")

    backup = metadata["backup"]

    if not isinstance(backup, str) or not backup or "\x00" in backup:
        raise ValueError("Invalid manifest backup path")

    expected_backup = directory / backup_name

    if backup != str(expected_backup):
        raise ValueError("Manifest backup path does not match artifact")

    source = metadata["source"]

    if not isinstance(source, str) or not source or "\x00" in source:
        raise ValueError("Invalid manifest source path")

    source_path = Path(source)

    if (
        not source_path.is_absolute()
        or ".." in source_path.parts
        or str(source_path) != source
        or str(source_path.parent) not in CRON_DIRS
    ):
        raise ValueError("Manifest source is outside permitted cron paths")

    mode = metadata["mode"]

    if type(mode) is not int or not 0 <= mode <= 0o7777:
        raise ValueError("Invalid manifest file mode")

    if not mode & stat.S_IWOTH:
        raise ValueError("Manifest source was not world-writable")

    for field in ("uid", "gid"):
        value = metadata[field]

        if type(value) is not int or not 0 <= value <= 0xFFFFFFFE:
            raise ValueError(f"Invalid manifest {field}")

    digest = metadata["sha256"]

    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or any(char not in "0123456789abcdef" for char in digest)
    ):
        raise ValueError("Invalid manifest SHA-256 digest")

    return dict(metadata)


def _read_artifact(
    directory_fd: int,
    name: str,
    max_bytes: int,
) -> bytes:
    """Read a bounded private artifact relative to a retained directory."""

    if (
        not isinstance(name, str)
        or not name
        or name in (".", "..")
        or "/" in name
        or "\x00" in name
    ):
        raise UnsafePathError("Invalid artifact filename")

    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError("Invalid artifact read limit")

    initial = os.stat(
        name,
        dir_fd=directory_fd,
        follow_symlinks=False,
    )

    if not stat.S_ISREG(initial.st_mode):
        raise UnsafePathError("Artifact is not a regular file")

    fd = os.open(
        name,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
        dir_fd=directory_fd,
    )

    try:
        before = os.fstat(fd)

        if not stat.S_ISREG(before.st_mode):
            raise UnsafePathError("Artifact is not a regular file")

        if before.st_nlink != 1:
            raise UnsafePathError("Unexpected artifact hard-link count")

        if before.st_uid != os.geteuid():
            raise UnsafePathError("Unexpected artifact owner")

        if before.st_mode & 0o077:
            raise UnsafePathError("Unsafe artifact permissions")

        if before.st_size > max_bytes:
            raise UnsafePathError("Artifact exceeds read limit")

        if _artifact_identity(initial) != _artifact_identity(before):
            raise UnsafePathError("Artifact changed before read")

        with os.fdopen(os.dup(fd), "rb") as file:
            content = file.read(max_bytes + 1)

        if len(content) > max_bytes:
            raise UnsafePathError("Artifact exceeds read limit")

        if len(content) != before.st_size:
            raise UnsafePathError("Artifact size changed during read")

        after = os.fstat(fd)

        named = os.stat(
            name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        expected = _artifact_identity(before)

        if _artifact_identity(after) != expected or _artifact_identity(named) != expected:
            raise UnsafePathError("Artifact changed during read")

        return content

    finally:
        os.close(fd)


def _artifact_identity(info: os.stat_result) -> tuple:
    """Capture metadata used to detect artifact substitution."""

    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_nlink,
        info.st_uid,
        info.st_gid,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _reject_duplicate_keys(pairs):
    """Reject ambiguous JSON objects containing duplicate keys."""

    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate manifest key: {key!r}")

        result[key] = value

    return result


def _reject_json_constant(value):
    """Reject non-standard JSON numeric constants."""

    raise ValueError(f"Invalid JSON constant: {value}")


def _load_manifest(
    directory_fd: int,
    manifest_name: str,
    directory: Path,
) -> Dict[str, Any]:
    """Read and validate an existing recovery manifest."""

    content = _read_artifact(
        directory_fd,
        manifest_name,
        MAX_MANIFEST_BYTES,
    )

    try:
        metadata = json.loads(
            content.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )

    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Invalid manifest JSON: {exc}") from exc

    return validate_manifest(
        metadata,
        manifest_name,
        directory,
    )


def _verify_backup(
    directory_fd: int,
    manifest_name: str,
    metadata: Dict[str, Any],
) -> bool:
    """Compare backup contents with the recorded SHA-256 digest."""

    if not manifest_name.endswith(MANIFEST_SUFFIX):
        raise ValueError("Invalid manifest filename")

    backup_name = manifest_name[: -len(MANIFEST_SUFFIX)]

    content = _read_artifact(
        directory_fd,
        backup_name,
        utils.MAX_QUARANTINE_BACKUP_BYTES,
    )

    return hashlib.sha256(content).hexdigest() == metadata["sha256"]


@dataclass(frozen=True)
class SourceState:
    """Observed state of the original cron source."""

    status: str
    reason: str = ""


def _inspect_source(source: str) -> SourceState:
    """Inspect the original cron entry without following symlinks."""

    if not isinstance(source, str) or not source or "\x00" in source:
        raise ValueError("Invalid cron source path")

    path = Path(source)

    if (
        not path.is_absolute()
        or ".." in path.parts
        or str(path) != source
        or str(path.parent) not in CRON_DIRS
    ):
        raise ValueError("Source is outside permitted cron paths")

    try:
        parent_fd = _open_strict_directory(path.parent)

    except (OSError, ValueError) as exc:
        return SourceState(
            "unverifiable",
            f"Cannot inspect source directory: {exc}",
        )

    try:
        try:
            info = os.stat(
                path.name,
                dir_fd=parent_fd,
                follow_symlinks=False,
            )

        except FileNotFoundError:
            result = SourceState("absent")

        else:
            if stat.S_ISLNK(info.st_mode):
                result = SourceState(
                    "unsafe",
                    "Source is a symbolic link",
                )

            elif not stat.S_ISREG(info.st_mode):
                result = SourceState(
                    "unsafe",
                    "Source is not a regular file",
                )

            elif info.st_nlink != 1:
                result = SourceState(
                    "unsafe",
                    "Unexpected source hard-link count",
                )

            else:
                result = SourceState("present")

        _verify_directory_identity(path.parent, parent_fd)

        return result

    except (OSError, ValueError) as exc:
        return SourceState(
            "unverifiable",
            f"Cannot verify source state: {exc}",
        )

    finally:
        os.close(parent_fd)


@dataclass(frozen=True)
class ReconciliationFinding:
    """Read-only assessment of a quarantine recovery operation."""

    artifact: str
    classification: str
    reason: str
    manifest_status: Optional[str] = None
    source: Optional[str] = None
    source_status: Optional[str] = None
    integrity_verified: bool = False
    requires_review: bool = True


def _classify_outcome(
    metadata: Dict[str, Any],
    source_state: SourceState,
) -> str:
    """Classify an operation after backup integrity verification."""

    status = metadata["status"]

    if source_state.status == "unverifiable":
        return "unverifiable"

    if source_state.status == "unsafe":
        return "state_mismatch"

    if status == "prepared":
        return "interrupted"

    if status == "uncertain":
        return "uncertain"

    if status == "aborted":
        return "aborted"

    if status == "contained":
        if source_state.status == "absent":
            return "consistent"

        return "state_mismatch"

    raise ValueError("Unsupported reconciliation state")


def _reconcile_manifest(
    directory_fd: int,
    manifest_name: str,
    directory: Path,
) -> ReconciliationFinding:
    """Inspect a recovery operation without performing recovery."""

    try:
        metadata = _load_manifest(
            directory_fd,
            manifest_name,
            directory,
        )

    except ValueError as exc:
        return ReconciliationFinding(
            artifact=manifest_name,
            classification="invalid_manifest",
            reason=str(exc),
        )

    except OSError as exc:
        return ReconciliationFinding(
            artifact=manifest_name,
            classification="unverifiable",
            reason=str(exc),
        )

    status = metadata["status"]
    source = metadata["source"]

    try:
        verified = _verify_backup(
            directory_fd,
            manifest_name,
            metadata,
        )

    except FileNotFoundError:
        return ReconciliationFinding(
            artifact=manifest_name,
            classification="missing_backup",
            reason="Referenced quarantine backup is missing",
            manifest_status=status,
            source=source,
        )

    except (OSError, ValueError) as exc:
        return ReconciliationFinding(
            artifact=manifest_name,
            classification="unverifiable",
            reason=f"Cannot verify backup: {exc}",
            manifest_status=status,
            source=source,
        )

    if not verified:
        return ReconciliationFinding(
            artifact=manifest_name,
            classification="integrity_mismatch",
            reason="Backup SHA-256 does not match manifest",
            manifest_status=status,
            source=source,
        )

    try:
        source_state = _inspect_source(source)

    except (OSError, ValueError) as exc:
        source_state = SourceState(
            "unverifiable",
            str(exc),
        )

    classification = _classify_outcome(
        metadata,
        source_state,
    )

    return ReconciliationFinding(
        artifact=manifest_name,
        classification=classification,
        reason=(
            source_state.reason or f"Manifest state: {status}; source state: {source_state.status}"
        ),
        manifest_status=status,
        source=source,
        source_status=source_state.status,
        integrity_verified=True,
        requires_review=True,
    )


def reconcile_quarantine(
    directory: Optional[Path] = None,
) -> List[ReconciliationFinding]:
    """Inspect quarantine operations without modifying recovery artifacts."""

    path = utils.QUARANTINE_DIR if directory is None else Path(directory)

    directory_fd = _open_strict_directory(path)

    try:
        _validate_quarantine_directory(directory_fd)

        initial_identity = _artifact_identity(os.fstat(directory_fd))

        artifacts = _discover_artifacts_fd(directory_fd)

        initial_names = {artifact.name for artifact in artifacts}

        initial_artifact_identities = _snapshot_artifact_identities(
            directory_fd,
            sorted(initial_names),
        )

        manifest_names = {artifact.name for artifact in artifacts if artifact.kind == "manifest"}

        findings: List[ReconciliationFinding] = []

        for artifact in artifacts:
            if not artifact.safe:
                findings.append(
                    ReconciliationFinding(
                        artifact=artifact.name,
                        classification="unsafe_artifact",
                        reason=artifact.reason,
                    )
                )

                continue

            if artifact.kind == "manifest":
                findings.append(
                    _reconcile_manifest(
                        directory_fd,
                        artifact.name,
                        path,
                    )
                )

                continue

            if artifact.kind == "backup":
                expected_manifest = artifact.name + MANIFEST_SUFFIX

                if expected_manifest not in manifest_names:
                    findings.append(
                        ReconciliationFinding(
                            artifact=artifact.name,
                            classification="orphaned_backup",
                            reason=("No corresponding recovery manifest was discovered"),
                        )
                    )

        # Verify that no entries were added or removed during inspection.
        current_names = set()

        with os.scandir(directory_fd) as entries:
            for entry in entries:
                if len(current_names) >= MAX_QUARANTINE_ENTRIES:
                    raise UnsafePathError("Quarantine directory exceeds entry limit")

                current_names.add(entry.name)

        if current_names != initial_names:
            raise UnsafePathError("Quarantine directory changed during reconciliation")

        current_artifact_identities = _snapshot_artifact_identities(
            directory_fd,
            sorted(current_names),
        )

        if current_artifact_identities != initial_artifact_identities:
            raise UnsafePathError("Quarantine artifacts changed during reconciliation")

        _validate_quarantine_directory(directory_fd)

        _verify_directory_identity(path, directory_fd)

        if _artifact_identity(os.fstat(directory_fd)) != initial_identity:
            raise UnsafePathError("Quarantine directory changed during reconciliation")

        return sorted(
            findings,
            key=lambda finding: finding.artifact,
        )

    finally:
        os.close(directory_fd)


def _snapshot_artifact_identities(
    directory_fd: int,
    names: Sequence[str],
) -> Dict[str, tuple]:
    """Capture artifact identities without following symlinks."""

    identities = {}

    for name in names:
        info = os.stat(
            name,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        identities[name] = _artifact_identity(info)

    return identities
