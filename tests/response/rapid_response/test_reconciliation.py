# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       test_reconciliation.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2026-12-14
# Last Updated: 2026-12-14
# Description:  Quarantine recovery reconciliation security tests.
# ---------------------------------------------------------------------------

from __future__ import annotations

import hashlib
import json
import os

import pytest

from erislite.response.rapid_response import reconciliation
from erislite.security.safe_io import UnsafePathError


@pytest.fixture
def quarantine(tmp_path):
    directory = tmp_path / "quarantine"
    directory.mkdir(mode=0o700)
    return directory


def test_discover_empty_quarantine(quarantine):
    assert reconciliation.discover_artifacts(quarantine) == []


def test_discover_missing_directory_does_not_create_it(tmp_path):
    directory = tmp_path / "missing"

    with pytest.raises(FileNotFoundError):
        reconciliation.discover_artifacts(directory)

    assert not directory.exists()


def test_discover_backup_and_manifest(quarantine):
    backup = quarantine / "job"
    manifest = quarantine / "job.recovery.json"

    backup.write_bytes(b"# cron job\n")
    backup.chmod(0o600)

    manifest.write_text("{}")
    manifest.chmod(0o600)

    artifacts = reconciliation.discover_artifacts(quarantine)

    assert len(artifacts) == 2

    assert artifacts[0].name == "job"
    assert artifacts[0].kind == "backup"
    assert artifacts[0].safe is True

    assert artifacts[1].name == "job.recovery.json"
    assert artifacts[1].kind == "manifest"
    assert artifacts[1].safe is True

    assert backup.read_bytes() == b"# cron job\n"
    assert manifest.read_text() == "{}"


@pytest.mark.parametrize(
    "condition",
    [
        "symlink",
        "hardlink",
        "directory",
        "fifo",
        "unsafe_permissions",
        "temporary_file",
    ],
)
def test_discover_unsafe_artifacts(
    quarantine,
    tmp_path,
    condition,
):
    artifact = quarantine / "job"

    target = tmp_path / "protected"
    target.write_bytes(b"protected content")
    target.chmod(0o600)

    if condition == "symlink":
        artifact.symlink_to(target)

    elif condition == "hardlink":
        os.link(target, artifact)

    elif condition == "directory":
        artifact.mkdir(mode=0o700)

    elif condition == "fifo":
        os.mkfifo(artifact, mode=0o600)

    elif condition == "unsafe_permissions":
        artifact.write_bytes(b"unsafe content")
        artifact.chmod(0o666)

    elif condition == "temporary_file":
        artifact = quarantine / ".job.tmp"
        artifact.write_bytes(b"temporary content")
        artifact.chmod(0o600)

    artifacts = reconciliation.discover_artifacts(quarantine)

    assert len(artifacts) == 1
    assert artifacts[0].safe is False
    assert artifacts[0].reason

    assert target.read_bytes() == b"protected content"


def test_discover_refuses_symlink_directory(
    quarantine,
    tmp_path,
):
    alias = tmp_path / "alias"
    alias.symlink_to(
        quarantine,
        target_is_directory=True,
    )

    with pytest.raises(OSError):
        reconciliation.discover_artifacts(alias)


def test_discover_refuses_public_directory(quarantine):
    quarantine.chmod(0o755)

    with pytest.raises((UnsafePathError, ValueError)):
        reconciliation.discover_artifacts(quarantine)


@pytest.mark.parametrize(
    "name,limit_name",
    [
        ("job", "backup"),
        ("job.recovery.json", "manifest"),
    ],
)
def test_discover_rejects_oversized_artifact(
    quarantine,
    monkeypatch,
    name,
    limit_name,
):
    if limit_name == "backup":
        monkeypatch.setattr(
            reconciliation.utils,
            "MAX_QUARANTINE_BACKUP_BYTES",
            8,
        )
    else:
        monkeypatch.setattr(
            reconciliation,
            "MAX_MANIFEST_BYTES",
            8,
        )

    artifact = quarantine / name
    artifact.write_bytes(b"123456789")
    artifact.chmod(0o600)

    artifacts = reconciliation.discover_artifacts(quarantine)

    assert len(artifacts) == 1
    assert artifacts[0].safe is False
    assert "size limit" in artifacts[0].reason


def test_discover_enforces_entry_limit(
    quarantine,
    monkeypatch,
):
    monkeypatch.setattr(
        reconciliation,
        "MAX_QUARANTINE_ENTRIES",
        2,
    )

    for index in range(3):
        artifact = quarantine / f"job-{index}"
        artifact.write_bytes(b"content")
        artifact.chmod(0o600)

    with pytest.raises(
        UnsafePathError,
        match="entry limit",
    ):
        reconciliation.discover_artifacts(quarantine)


@pytest.fixture
def valid_manifest(quarantine):
    return {
        "version": 1,
        "status": "prepared",
        "action": "remove_cron",
        "created_at": "2026-12-14 15:00:00",
        "source": "/etc/cron.d/job",
        "backup": str(quarantine / "job"),
        "mode": 0o666,
        "uid": 0,
        "gid": 0,
        "sha256": "a" * 64,
    }


@pytest.mark.parametrize(
    "status",
    ["prepared", "contained", "aborted", "uncertain"],
)
def test_validate_manifest_valid_states(
    quarantine,
    valid_manifest,
    status,
):
    valid_manifest["status"] = status

    if status != "prepared":
        valid_manifest["updated_at"] = "2026-12-14 15:01:00"

    result = reconciliation.validate_manifest(
        valid_manifest,
        "job.recovery.json",
        quarantine,
    )

    assert result == valid_manifest
    assert result is not valid_manifest


@pytest.mark.parametrize(
    "field,value",
    [
        ("version", True),
        ("version", 2),
        ("status", "restored"),
        ("status", []),
        ("action", "restore_file"),
        ("created_at", ""),
        ("source", "/etc/passwd"),
        ("source", "/etc/cron.d/../passwd"),
        ("source", "etc/cron.d/job"),
        ("source", "/etc/cron.d/subdirectory/job"),
        ("backup", "/etc/passwd"),
        ("backup", "../job"),
        ("mode", True),
        ("mode", -1),
        ("mode", 0o10000),
        ("mode", 0o644),
        ("uid", True),
        ("uid", -1),
        ("gid", -1),
        ("gid", 0xFFFFFFFF),
        ("sha256", ""),
        ("sha256", "g" * 64),
        ("sha256", "A" * 64),
    ],
)
def test_validate_manifest_invalid_fields(
    quarantine,
    valid_manifest,
    field,
    value,
):
    valid_manifest[field] = value

    with pytest.raises(ValueError):
        reconciliation.validate_manifest(
            valid_manifest,
            "job.recovery.json",
            quarantine,
        )


@pytest.mark.parametrize(
    "field",
    sorted(reconciliation.REQUIRED_MANIFEST_FIELDS),
)
def test_validate_manifest_missing_fields(
    quarantine,
    valid_manifest,
    field,
):
    del valid_manifest[field]

    with pytest.raises(ValueError, match="Missing manifest fields"):
        reconciliation.validate_manifest(
            valid_manifest,
            "job.recovery.json",
            quarantine,
        )


@pytest.mark.parametrize(
    "name",
    [
        "../job.recovery.json",
        "/tmp/job.recovery.json",
        ".recovery.json",
        ".hidden.recovery.json",
        "job",
        "job.recovery.json.recovery.json",
    ],
)
def test_validate_manifest_invalid_filename(
    quarantine,
    valid_manifest,
    name,
):
    with pytest.raises(ValueError):
        reconciliation.validate_manifest(
            valid_manifest,
            name,
            quarantine,
        )


@pytest.mark.parametrize(
    "status",
    ["contained", "aborted", "uncertain"],
)
def test_validate_manifest_requires_update_timestamp(
    quarantine,
    valid_manifest,
    status,
):
    valid_manifest["status"] = status

    with pytest.raises(ValueError, match="update timestamp"):
        reconciliation.validate_manifest(
            valid_manifest,
            "job.recovery.json",
            quarantine,
        )


@pytest.mark.parametrize("metadata", [None, [], "", 1, True])
def test_validate_manifest_requires_object(
    quarantine,
    metadata,
):
    with pytest.raises(ValueError, match="JSON object"):
        reconciliation.validate_manifest(
            metadata,
            "job.recovery.json",
            quarantine,
        )


def test_read_artifact_valid_file(quarantine):
    artifact = quarantine / "job"
    artifact.write_bytes(b"original content")
    artifact.chmod(0o600)

    fd = reconciliation._open_strict_directory(quarantine)

    try:
        assert reconciliation._read_artifact(fd, "job", 1024) == b"original content"

    finally:
        os.close(fd)


@pytest.mark.parametrize(
    "name",
    ["", ".", "..", "../job", "/etc/passwd", "job\x00"],
)
def test_read_artifact_rejects_invalid_names(
    quarantine,
    name,
):
    fd = reconciliation._open_strict_directory(quarantine)

    try:
        with pytest.raises(UnsafePathError):
            reconciliation._read_artifact(fd, name, 1024)

    finally:
        os.close(fd)


@pytest.mark.parametrize(
    "condition",
    [
        "symlink",
        "hardlink",
        "fifo",
        "unsafe_permissions",
        "oversized",
    ],
)
def test_read_artifact_rejects_unsafe_files(
    quarantine,
    tmp_path,
    condition,
):
    artifact = quarantine / "job"

    target = tmp_path / "protected"
    target.write_bytes(b"protected")
    target.chmod(0o600)

    if condition == "symlink":
        artifact.symlink_to(target)

    elif condition == "hardlink":
        os.link(target, artifact)

    elif condition == "fifo":
        os.mkfifo(artifact, mode=0o600)

    else:
        artifact.write_bytes(b"123456789")
        artifact.chmod(0o666 if condition == "unsafe_permissions" else 0o600)

    fd = reconciliation._open_strict_directory(quarantine)

    try:
        with pytest.raises(OSError):
            reconciliation._read_artifact(fd, "job", 8)

    finally:
        os.close(fd)

    assert target.read_bytes() == b"protected"


@pytest.mark.parametrize(
    "content",
    [
        b'{"version": 1, "version": 2}',
        b'{"value": NaN}',
        b'{"value": Infinity}',
        b'{"value": -Infinity}',
        b'{"version":',
        b"\xff\xfe",
    ],
)
def test_load_manifest_rejects_invalid_json(
    quarantine,
    content,
):
    manifest = quarantine / "job.recovery.json"
    manifest.write_bytes(content)
    manifest.chmod(0o600)

    fd = reconciliation._open_strict_directory(quarantine)

    try:
        with pytest.raises(ValueError, match="Invalid manifest JSON"):
            reconciliation._load_manifest(
                fd,
                manifest.name,
                quarantine,
            )

    finally:
        os.close(fd)


@pytest.mark.parametrize("modified", [False, True])
def test_verify_backup_digest(
    quarantine,
    valid_manifest,
    modified,
):
    original = b"original cron content"

    backup = quarantine / "job"
    backup.write_bytes(b"modified cron content" if modified else original)
    backup.chmod(0o600)

    valid_manifest["sha256"] = hashlib.sha256(original).hexdigest()

    manifest = quarantine / "job.recovery.json"
    manifest.write_text(json.dumps(valid_manifest))
    manifest.chmod(0o600)

    fd = reconciliation._open_strict_directory(quarantine)

    try:
        metadata = reconciliation._load_manifest(
            fd,
            manifest.name,
            quarantine,
        )

        assert reconciliation._verify_backup(
            fd,
            manifest.name,
            metadata,
        ) is (not modified)

    finally:
        os.close(fd)


@pytest.mark.parametrize(
    "condition,expected",
    [
        ("regular", "present"),
        ("missing", "absent"),
        ("symlink", "unsafe"),
        ("dangling_symlink", "unsafe"),
        ("hardlink", "unsafe"),
        ("directory", "unsafe"),
        ("fifo", "unsafe"),
    ],
)
def test_inspect_source_state(
    tmp_path,
    monkeypatch,
    condition,
    expected,
):
    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    monkeypatch.setattr(
        reconciliation,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    source = cron_dir / "job"

    target = tmp_path / "protected"
    target.write_bytes(b"protected content")

    if condition == "regular":
        source.write_bytes(b"# cron job\n")

    elif condition == "symlink":
        source.symlink_to(target)

    elif condition == "dangling_symlink":
        source.symlink_to(tmp_path / "missing")

    elif condition == "hardlink":
        os.link(target, source)

    elif condition == "directory":
        source.mkdir()

    elif condition == "fifo":
        os.mkfifo(source, mode=0o600)

    result = reconciliation._inspect_source(str(source))

    assert result.status == expected
    assert target.read_bytes() == b"protected content"

    if condition == "regular":
        assert source.read_bytes() == b"# cron job\n"

    elif condition == "missing":
        assert not source.exists()

    elif condition in ("symlink", "dangling_symlink"):
        assert source.is_symlink()


def test_inspect_source_missing_parent(
    tmp_path,
    monkeypatch,
):
    cron_dir = tmp_path / "missing"

    monkeypatch.setattr(
        reconciliation,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    result = reconciliation._inspect_source(str(cron_dir / "job"))

    assert result.status == "unverifiable"
    assert result.reason
    assert not cron_dir.exists()


def test_inspect_source_symlink_parent(
    tmp_path,
    monkeypatch,
):
    actual = tmp_path / "actual"
    actual.mkdir()

    cron_dir = tmp_path / "cron.d"
    cron_dir.symlink_to(actual, target_is_directory=True)

    monkeypatch.setattr(
        reconciliation,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    result = reconciliation._inspect_source(str(cron_dir / "job"))

    assert result.status == "unverifiable"
    assert result.reason


@pytest.mark.parametrize(
    "source",
    [
        "",
        "/etc/passwd",
        "/etc/cron.d/../passwd",
        "etc/cron.d/job",
        "/etc/cron.d/subdirectory/job",
        "/etc/cron.d/job\x00",
    ],
)
def test_inspect_source_rejects_invalid_paths(source):
    with pytest.raises(ValueError):
        reconciliation._inspect_source(source)


def test_inspect_source_detects_directory_replacement(
    tmp_path,
    monkeypatch,
):
    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir()

    source = cron_dir / "job"
    source.write_bytes(b"# cron job\n")

    monkeypatch.setattr(
        reconciliation,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    original_verify = reconciliation._verify_directory_identity

    def replace_directory(path, fd):
        path.rename(tmp_path / "original")
        path.mkdir()

        return original_verify(path, fd)

    monkeypatch.setattr(
        reconciliation,
        "_verify_directory_identity",
        replace_directory,
    )

    result = reconciliation._inspect_source(str(source))

    assert result.status == "unverifiable"
    assert result.reason

    assert (tmp_path / "original" / "job").read_bytes() == b"# cron job\n"

    assert not source.exists()


@pytest.mark.parametrize(
    "manifest_status,source_status,expected",
    [
        ("prepared", "present", "interrupted"),
        ("prepared", "absent", "interrupted"),
        ("contained", "absent", "consistent"),
        ("contained", "present", "state_mismatch"),
        ("aborted", "present", "aborted"),
        ("aborted", "absent", "aborted"),
        ("uncertain", "present", "uncertain"),
        ("uncertain", "absent", "uncertain"),
        ("prepared", "unsafe", "state_mismatch"),
        ("contained", "unsafe", "state_mismatch"),
        ("aborted", "unsafe", "state_mismatch"),
        ("uncertain", "unsafe", "state_mismatch"),
        ("prepared", "unverifiable", "unverifiable"),
        ("contained", "unverifiable", "unverifiable"),
        ("aborted", "unverifiable", "unverifiable"),
        ("uncertain", "unverifiable", "unverifiable"),
    ],
)
def test_classify_reconciliation_outcome(
    manifest_status,
    source_status,
    expected,
):
    metadata = {"status": manifest_status}

    source_state = reconciliation.SourceState(source_status)

    assert (
        reconciliation._classify_outcome(
            metadata,
            source_state,
        )
        == expected
    )


@pytest.mark.parametrize(
    "condition,expected",
    [
        ("consistent", "consistent"),
        ("missing_backup", "missing_backup"),
        ("corrupted_backup", "integrity_mismatch"),
        ("invalid_manifest", "invalid_manifest"),
        ("unsafe_backup", "unverifiable"),
        ("source_present", "state_mismatch"),
    ],
)
def test_reconcile_manifest(
    quarantine,
    tmp_path,
    monkeypatch,
    valid_manifest,
    condition,
    expected,
):
    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    monkeypatch.setattr(
        reconciliation,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    source = cron_dir / "job"
    backup = quarantine / "job"
    manifest = quarantine / "job.recovery.json"

    original = b"# original cron job\n"

    valid_manifest.update(
        {
            "source": str(source),
            "status": "contained",
            "updated_at": "2026-12-14 15:00:00",
            "sha256": hashlib.sha256(original).hexdigest(),
        }
    )

    if condition != "missing_backup":
        backup.write_bytes(b"corrupted" if condition == "corrupted_backup" else original)

        backup.chmod(0o666 if condition == "unsafe_backup" else 0o600)

    if condition == "source_present":
        source.write_bytes(original)

    if condition == "invalid_manifest":
        valid_manifest["version"] = 999

    manifest.write_text(json.dumps(valid_manifest))
    manifest.chmod(0o600)

    fd = reconciliation._open_strict_directory(quarantine)

    try:
        finding = reconciliation._reconcile_manifest(
            fd,
            manifest.name,
            quarantine,
        )

    finally:
        os.close(fd)

    assert finding.classification == expected
    assert finding.requires_review is True
    assert finding.integrity_verified is (condition in ("consistent", "source_present"))

    assert manifest.exists()

    if condition == "missing_backup":
        assert not backup.exists()
    else:
        assert backup.exists()

    if condition == "source_present":
        assert source.read_bytes() == original
    else:
        assert not source.exists()


def test_reconcile_empty_quarantine(quarantine):
    assert reconciliation.reconcile_quarantine(quarantine) == []


def test_reconcile_missing_directory(tmp_path):
    directory = tmp_path / "missing"

    with pytest.raises(FileNotFoundError):
        reconciliation.reconcile_quarantine(directory)

    assert not directory.exists()


def test_reconcile_orphaned_backup(quarantine):
    backup = quarantine / "orphan"

    backup.write_bytes(b"recovery evidence")
    backup.chmod(0o600)

    findings = reconciliation.reconcile_quarantine(quarantine)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.artifact == backup.name
    assert finding.classification == "orphaned_backup"
    assert finding.requires_review is True
    assert finding.integrity_verified is False

    assert backup.read_bytes() == b"recovery evidence"


def test_reconcile_unsafe_artifact(quarantine, tmp_path):
    target = tmp_path / "protected"
    target.write_bytes(b"protected content")

    artifact = quarantine / "unsafe"
    artifact.symlink_to(target)

    findings = reconciliation.reconcile_quarantine(quarantine)

    assert len(findings) == 1
    assert findings[0].classification == "unsafe_artifact"
    assert findings[0].requires_review is True

    assert artifact.is_symlink()
    assert target.read_bytes() == b"protected content"


def test_reconcile_mixed_directory(
    quarantine,
    tmp_path,
    monkeypatch,
    valid_manifest,
):
    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    monkeypatch.setattr(
        reconciliation,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    content = b"# original cron job\n"

    backup = quarantine / "job"
    backup.write_bytes(content)
    backup.chmod(0o600)

    valid_manifest.update(
        {
            "source": str(cron_dir / "job"),
            "status": "contained",
            "updated_at": "2026-12-14 15:00:00",
            "sha256": hashlib.sha256(content).hexdigest(),
        }
    )

    manifest = quarantine / "job.recovery.json"
    manifest.write_text(json.dumps(valid_manifest))
    manifest.chmod(0o600)

    orphan = quarantine / "orphan"
    orphan.write_bytes(b"orphaned evidence")
    orphan.chmod(0o600)

    invalid = quarantine / "invalid.recovery.json"
    invalid.write_text("{}")
    invalid.chmod(0o600)

    unsafe = quarantine / "unsafe"
    unsafe.write_bytes(b"unsafe permissions")
    unsafe.chmod(0o666)

    before = {item.name: item.read_bytes() for item in quarantine.iterdir()}

    findings = reconciliation.reconcile_quarantine(quarantine)

    classifications = {finding.artifact: finding.classification for finding in findings}

    assert classifications == {
        "job.recovery.json": "consistent",
        "orphan": "orphaned_backup",
        "invalid.recovery.json": "invalid_manifest",
        "unsafe": "unsafe_artifact",
    }

    assert all(finding.requires_review for finding in findings)

    after = {item.name: item.read_bytes() for item in quarantine.iterdir()}

    assert before == after
    assert not (cron_dir / "job").exists()


def test_reconcile_detects_directory_mutation(
    quarantine,
    monkeypatch,
):
    original_discover = reconciliation._discover_artifacts_fd

    def modified_discovery(directory_fd):
        artifacts = original_discover(directory_fd)

        new_artifact = quarantine / "concurrent"
        new_artifact.write_bytes(b"concurrent modification")
        new_artifact.chmod(0o600)

        return artifacts

    monkeypatch.setattr(
        reconciliation,
        "_discover_artifacts_fd",
        modified_discovery,
    )

    with pytest.raises(
        UnsafePathError,
        match="directory changed",
    ):
        reconciliation.reconcile_quarantine(quarantine)

    assert (quarantine / "concurrent").exists()


def test_reconcile_detects_directory_replacement(
    quarantine,
    tmp_path,
    monkeypatch,
):
    original_discover = reconciliation._discover_artifacts_fd

    def replaced_discovery(directory_fd):
        artifacts = original_discover(directory_fd)

        quarantine.rename(tmp_path / "original")
        quarantine.mkdir(mode=0o700)

        return artifacts

    monkeypatch.setattr(
        reconciliation,
        "_discover_artifacts_fd",
        replaced_discovery,
    )

    with pytest.raises((OSError, ValueError)):
        reconciliation.reconcile_quarantine(quarantine)

    assert (tmp_path / "original").is_dir()
    assert quarantine.is_dir()


@pytest.mark.parametrize(
    "replacement",
    ["regular", "symlink", "hardlink"],
)
def test_read_artifact_rejects_concurrent_replacement(
    quarantine,
    tmp_path,
    monkeypatch,
    replacement,
):
    """Reject artifact substitution between inspection and opening."""

    artifact = quarantine / "job"
    artifact.write_bytes(b"original recovery content")
    artifact.chmod(0o600)

    target = tmp_path / "protected"
    target.write_bytes(b"protected content")
    target.chmod(0o600)

    directory_fd = reconciliation._open_strict_directory(quarantine)

    original_open = os.open
    mutations = []

    def replacing_open(path, flags, *args, **kwargs):
        if path == artifact.name and kwargs.get("dir_fd") == directory_fd and not mutations:
            artifact.rename(quarantine / "original")

            if replacement == "regular":
                artifact.write_bytes(b"replacement content")
                artifact.chmod(0o600)

            elif replacement == "symlink":
                artifact.symlink_to(target)

            elif replacement == "hardlink":
                os.link(target, artifact)

            mutations.append(replacement)

        return original_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(
        reconciliation.os,
        "open",
        replacing_open,
    )

    try:
        with pytest.raises(OSError):
            reconciliation._read_artifact(
                directory_fd,
                artifact.name,
                1024,
            )

    finally:
        os.close(directory_fd)

    assert mutations == [replacement]

    assert (quarantine / "original").read_bytes() == b"original recovery content"

    assert target.read_bytes() == b"protected content"


def test_read_artifact_rejects_concurrent_content_change(
    quarantine,
    monkeypatch,
):
    """Reject an artifact modified while its descriptor is open."""

    artifact = quarantine / "job"

    original = b"original content"
    modified = b"modified content"

    assert len(original) == len(modified)

    artifact.write_bytes(original)
    artifact.chmod(0o600)

    original_fdopen = os.fdopen
    mutations = []

    class ModifyingReader:
        def __init__(self, file):
            self.file = file

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            self.file.close()

        def read(self, size=-1):
            content = self.file.read(size)

            if not mutations:
                artifact.write_bytes(modified)

                # Explicitly change mtime to avoid relying on
                # filesystem timestamp granularity.
                info = artifact.stat()

                os.utime(
                    artifact,
                    ns=(
                        info.st_atime_ns,
                        info.st_mtime_ns + 1_000_000_000,
                    ),
                )

                mutations.append("modified")

            return content

    def modifying_fdopen(fd, mode="r", *args, **kwargs):
        file = original_fdopen(fd, mode, *args, **kwargs)

        if mode == "rb":
            return ModifyingReader(file)

        return file

    monkeypatch.setattr(
        reconciliation.os,
        "fdopen",
        modifying_fdopen,
    )

    directory_fd = reconciliation._open_strict_directory(quarantine)

    try:
        with pytest.raises(
            UnsafePathError,
            match="changed during read",
        ):
            reconciliation._read_artifact(
                directory_fd,
                artifact.name,
                1024,
            )

    finally:
        os.close(directory_fd)

    assert mutations == ["modified"]
    assert artifact.read_bytes() == modified


@pytest.mark.parametrize("field", ["source", "backup"])
def test_validate_manifest_rejects_null_path(
    quarantine,
    valid_manifest,
    field,
):
    valid_manifest[field] += "\x00"

    with pytest.raises(ValueError):
        reconciliation.validate_manifest(
            valid_manifest,
            "job.recovery.json",
            quarantine,
        )


def test_validate_manifest_rejects_null_filename(
    quarantine,
    valid_manifest,
):
    with pytest.raises(ValueError):
        reconciliation.validate_manifest(
            valid_manifest,
            "job\x00.recovery.json",
            quarantine,
        )


@pytest.mark.parametrize(
    "artifact_kind",
    ["backup", "manifest"],
)
def test_reconcile_detects_cross_artifact_mutation(
    quarantine,
    tmp_path,
    monkeypatch,
    valid_manifest,
    artifact_kind,
):
    """Reject findings when artifacts change after verification."""

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    monkeypatch.setattr(
        reconciliation,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    content = b"# original cron job\n"

    backup = quarantine / "job"
    backup.write_bytes(content)
    backup.chmod(0o600)

    valid_manifest.update(
        {
            "source": str(cron_dir / "job"),
            "status": "contained",
            "updated_at": "2026-12-14 15:00:00",
            "sha256": hashlib.sha256(content).hexdigest(),
        }
    )

    manifest = quarantine / "job.recovery.json"
    manifest.write_text(json.dumps(valid_manifest))
    manifest.chmod(0o600)

    original_reconcile = reconciliation._reconcile_manifest

    def modified_reconcile(*args, **kwargs):
        finding = original_reconcile(*args, **kwargs)

        assert finding.classification == "consistent"

        artifact = backup if artifact_kind == "backup" else manifest

        info = artifact.stat()

        artifact.write_bytes(b"modified after inspection")

        os.utime(
            artifact,
            ns=(
                info.st_atime_ns,
                info.st_mtime_ns + 1_000_000_000,
            ),
        )

        return finding

    monkeypatch.setattr(
        reconciliation,
        "_reconcile_manifest",
        modified_reconcile,
    )

    with pytest.raises(
        UnsafePathError,
        match="artifacts changed",
    ):
        reconciliation.reconcile_quarantine(quarantine)

    assert not (cron_dir / "job").exists()
