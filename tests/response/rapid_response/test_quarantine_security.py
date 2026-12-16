"""Security regression tests for Rapid Response quarantine."""

import errno
import hashlib
import json
import os
from unittest.mock import Mock

import pytest

from erislite.response.rapid_response import actions, undo


@pytest.mark.parametrize(
    "condition",
    [
        "world_writable",
        "group_writable",
        "hardlinked",
        "oversized",
    ],
)
def test_restore_rejects_unsafe_quarantine_backup(tmp_path, monkeypatch, condition):
    """Reject unsafe backups before publishing a restored file."""

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    source = quarantine / "job.backup"
    destination = cron_dir / "job"

    content = b"# test cron job\n"

    if condition == "oversized":
        content = b"x" * (4 * 1024 * 1024 + 1)

    source.write_bytes(content)
    source.chmod(0o600)

    if condition == "world_writable":
        source.chmod(0o666)

    elif condition == "group_writable":
        source.chmod(0o660)

    elif condition == "hardlinked":
        os.link(source, quarantine / "second_link")

    monkeypatch.setattr(
        undo,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    monkeypatch.setattr(
        undo.utils,
        "QUARANTINE_DIR",
        quarantine,
    )

    entry = {
        "type": "remove_cron",
        "data": {"path": str(destination)},
        "undo": {
            "type": "restore_file",
            "source": str(source),
            "destination": str(destination),
            "mode": 0o644,
            "uid": os.geteuid(),
            "gid": os.getegid(),
            "sha256": hashlib.sha256(content).hexdigest(),
        },
    }

    publish = Mock()

    monkeypatch.setattr(
        undo,
        "_write_restored_cron_exclusive",
        publish,
    )

    success, detail = undo._restore_file(
        entry,
        entry["undo"],
    )

    assert success is False, detail
    publish.assert_not_called()
    assert not destination.exists()
    assert source.read_bytes() == content


@pytest.mark.parametrize("extra_bytes", [0, 1])
def test_quarantine_creation_size_boundary(tmp_path, monkeypatch, extra_bytes, cron_action_data):
    """Quarantine only files within the supported recovery limit."""

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    source = cron_dir / "job"

    content = b"x" * (4 * 1024 * 1024 + extra_bytes)

    source.write_bytes(content)
    source.chmod(0o666)

    monkeypatch.setattr(
        actions,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    monkeypatch.setattr(
        actions.utils,
        "QUARANTINE_DIR",
        quarantine,
    )

    log = []

    success = actions.execute_action(
        {
            "type": "remove_cron",
            "data": cron_action_data(source),
        },
        log,
    )

    if extra_bytes:
        assert success is False
        assert source.exists()
        assert source.read_bytes() == content
        assert list(quarantine.iterdir()) == []
        assert log[0]["undo"] is None
        assert log[0]["status"] == "failed"
        assert "size limit" in log[0]["result"].lower()

    else:
        assert success is True
        assert not source.exists()
        assert log[0]["status"] == "succeeded"

        backup = quarantine / os.path.basename(log[0]["undo"]["source"])

        assert backup.read_bytes() == content
        assert backup.stat().st_mode & 0o777 == 0o600
        assert log[0]["undo"]["sha256"] == (hashlib.sha256(content).hexdigest())


@pytest.mark.parametrize(
    "condition",
    [
        "content_modified",
        "permissions_modified",
        "source_replaced",
        "symlink_replacement",
        "source_deleted",
        "hardlink_added",
    ],
)
def test_quarantine_rejects_concurrent_source_changes(
    tmp_path,
    monkeypatch,
    condition,
    cron_action_data,
):
    """Refuse removal when the cron source changes during quarantine."""

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    source = cron_dir / "job"
    original = b"# original cron job\n"

    source.write_bytes(original)
    source.chmod(0o666)

    target = tmp_path / "protected"
    target.write_bytes(b"protected content\n")

    monkeypatch.setattr(
        actions,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    monkeypatch.setattr(
        actions.utils,
        "QUARANTINE_DIR",
        quarantine,
    )

    original_write = actions.write_private_json

    action_data = cron_action_data(source)

    def modify_source(path, data):
        result = original_write(path, data)

        if data["status"] != "prepared":
            return result

        if condition == "content_modified":
            source.write_bytes(b"# modified cron job\n")

        elif condition == "permissions_modified":
            source.chmod(0o644)

        elif condition == "source_replaced":
            source.rename(cron_dir / "original")
            source.write_bytes(b"# replacement cron job\n")

        elif condition == "symlink_replacement":
            source.unlink()
            source.symlink_to(target)

        elif condition == "source_deleted":
            source.unlink()

        elif condition == "hardlink_added":
            os.link(source, tmp_path / "second_link")

        return result

    monkeypatch.setattr(
        actions,
        "write_private_json",
        modify_source,
    )

    log = []

    success = actions.execute_action(
        {
            "type": "remove_cron",
            "data": action_data,
        },
        log,
    )

    assert success is False
    assert log[0]["status"] == "failed"
    assert log[0]["undo"] is None

    # Recovery artifacts must preserve the original contents.
    backups = [item for item in quarantine.iterdir() if not item.name.endswith(".recovery.json")]

    assert len(backups) == 1
    assert backups[0].read_bytes() == original

    manifests = list(quarantine.glob("*.recovery.json"))

    assert len(manifests) == 1

    manifest = json.loads(manifests[0].read_text(encoding="utf-8"))

    assert manifest["status"] == "aborted"
    assert manifest["updated_at"]
    assert manifest["source"] == str(source)
    assert manifest["backup"] == str(backups[0])
    assert manifest["sha256"] == hashlib.sha256(original).hexdigest()

    assert undo._is_undo_eligible(log[0]) is False

    # No unrelated file should be modified.
    assert target.read_bytes() == b"protected content\n"

    if condition == "source_deleted":
        assert not source.exists()

    elif condition == "symlink_replacement":
        assert source.is_symlink()
        assert source.resolve() == target

    elif condition == "source_replaced":
        assert source.read_bytes() == b"# replacement cron job\n"
        assert (cron_dir / "original").read_bytes() == original

    elif condition == "content_modified":
        assert source.read_bytes() == b"# modified cron job\n"

    elif condition == "permissions_modified":
        assert source.exists()
        assert source.stat().st_mode & 0o777 == 0o644

    elif condition == "hardlink_added":
        assert source.exists()
        assert source.stat().st_nlink == 2


def test_quarantine_rejects_parent_directory_replacement(
    tmp_path,
    monkeypatch,
    cron_action_data,
):
    """Refuse removal when the cron directory identity changes."""

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    displaced = tmp_path / "displaced_cron"

    source = cron_dir / "job"
    original = b"# original cron job\n"
    replacement = b"# replacement cron job\n"

    source.write_bytes(original)
    source.chmod(0o666)

    monkeypatch.setattr(
        actions,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    monkeypatch.setattr(
        actions.utils,
        "QUARANTINE_DIR",
        quarantine,
    )

    action_data = cron_action_data(source)

    original_write = actions.write_private_json

    def replace_parent(path, data):
        result = original_write(path, data)

        cron_dir.rename(displaced)
        cron_dir.mkdir(mode=0o700)
        source.write_bytes(replacement)

        return result

    monkeypatch.setattr(
        actions,
        "write_private_json",
        replace_parent,
    )

    log = []

    success = actions.execute_action(
        {
            "type": "remove_cron",
            "data": action_data,
        },
        log,
    )

    assert success is False
    assert log[0]["status"] == "failed"
    assert log[0]["undo"] is None

    # Neither the original nor replacement should be removed.
    assert (displaced / "job").read_bytes() == original
    assert source.read_bytes() == replacement

    backups = [item for item in quarantine.iterdir() if not item.name.endswith(".recovery.json")]

    assert len(backups) == 1
    assert backups[0].read_bytes() == original


@pytest.mark.parametrize(
    "condition",
    [
        "symlink",
        "directory",
        "fifo",
        "hardlink",
    ],
)
def test_quarantine_rejects_unsafe_source_type(
    tmp_path,
    monkeypatch,
    condition,
):
    """Reject unsupported source types before creating a backup."""

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    source = cron_dir / "job"

    target = tmp_path / "protected"
    target.write_bytes(b"protected content\n")

    if condition == "symlink":
        source.symlink_to(target)

    elif condition == "directory":
        source.mkdir()

    elif condition == "fifo":
        os.mkfifo(source)

    elif condition == "hardlink":
        os.link(target, source)

    monkeypatch.setattr(
        actions,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    monkeypatch.setattr(
        actions.utils,
        "QUARANTINE_DIR",
        quarantine,
    )

    info = source.lstat()
    parent = cron_dir.stat()

    action_data = {
        "path": str(source),
        "identity": list(actions._cron_source_identity(info)),
        "sha256": "0" * 64,
        "parent_identity": [
            parent.st_dev,
            parent.st_ino,
        ],
    }

    log = []

    success = actions.execute_action(
        {
            "type": "remove_cron",
            "data": action_data,
        },
        log,
    )

    assert success is False
    assert log[0]["status"] == "failed"
    assert log[0]["undo"] is None
    assert "missing or invalid" not in log[0]["result"].lower()

    assert os.path.lexists(source)
    assert target.read_bytes() == b"protected content\n"
    assert list(quarantine.iterdir()) == []


def test_quarantine_rejects_source_modified_during_read(
    tmp_path,
    monkeypatch,
    cron_action_data,
):
    """Reject a source modified while its contents are being acquired."""

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    source = cron_dir / "job"

    original = b"# original cron job\n"
    modified = b"# modified cron job\n"

    source.write_bytes(original)
    source.chmod(0o666)

    monkeypatch.setattr(
        actions,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    monkeypatch.setattr(
        actions.utils,
        "QUARANTINE_DIR",
        quarantine,
    )

    action_data = cron_action_data(source)

    original_fdopen = os.fdopen

    class ModifyingReader:
        def __init__(self, file):
            self.file = file

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            self.file.close()

        def read(self, size=-1):
            content = self.file.read(size)

            # Simulate a concurrent write before returning the data.
            source.write_bytes(modified)

            return content

    def modifying_fdopen(fd, mode, *args, **kwargs):
        file = original_fdopen(fd, mode, *args, **kwargs)

        if mode == "rb":
            return ModifyingReader(file)

        return file

    monkeypatch.setattr(
        actions.os,
        "fdopen",
        modifying_fdopen,
    )

    log = []

    success = actions.execute_action(
        {
            "type": "remove_cron",
            "data": action_data,
        },
        log,
    )

    assert success is False
    assert log[0]["status"] == "failed"
    assert log[0]["undo"] is None
    assert "changed" in log[0]["result"].lower()

    # Preserve the modified source.
    assert source.exists()
    assert source.read_bytes() == modified

    # Validation must fail before publishing recovery artifacts.
    assert list(quarantine.iterdir()) == []


@pytest.mark.parametrize(
    "phase",
    [
        "initial_read",
        "backup_publication",
        "manifest_publication",
        "unchanged",
    ],
)
def test_quarantine_content_integrity_with_stable_metadata(
    tmp_path,
    monkeypatch,
    phase,
    cron_action_data,
):
    """Verify content integrity independently of filesystem timestamps."""

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    source = cron_dir / "job"

    original = b"# original cron job\n"
    modified = b"# modified cron job\n"

    assert len(original) == len(modified)

    source.write_bytes(original)
    source.chmod(0o666)

    monkeypatch.setattr(
        actions,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    monkeypatch.setattr(
        actions.utils,
        "QUARANTINE_DIR",
        quarantine,
    )

    original_identity = actions._cron_source_identity

    # Hold modification and change timestamps constant while
    # preserving all other source identity attributes.
    def stable_identity(info):
        identity = original_identity(info)
        return identity[:-2] + (0, 0)

    monkeypatch.setattr(
        actions,
        "_cron_source_identity",
        stable_identity,
    )

    action_data = cron_action_data(source)

    original_fdopen = os.fdopen
    original_backup = actions.write_private_bytes
    original_manifest = actions.write_private_json

    mutations = []

    def modify_source():
        source.write_bytes(modified)
        mutations.append(phase)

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
                modify_source()

            return content

    def modifying_fdopen(fd, mode="r", *args, **kwargs):
        file = original_fdopen(fd, mode, *args, **kwargs)

        if mode == "rb":
            return ModifyingReader(file)

        return file

    def modifying_backup(path, *args, **kwargs):
        result = original_backup(path, *args, **kwargs)

        # Inject only during the initial backup publication.
        if not mutations and not str(path).endswith(".recovery.json"):
            modify_source()

        return result

    def modifying_manifest(path, data, *args, **kwargs):
        result = original_manifest(path, data, *args, **kwargs)

        if data["status"] == "prepared":
            modify_source()

        return result

    if phase == "initial_read":
        monkeypatch.setattr(
            actions.os,
            "fdopen",
            modifying_fdopen,
        )

    elif phase == "backup_publication":
        monkeypatch.setattr(
            actions,
            "write_private_bytes",
            modifying_backup,
        )

    elif phase == "manifest_publication":
        monkeypatch.setattr(
            actions,
            "write_private_json",
            modifying_manifest,
        )

    log = []

    success = actions.execute_action(
        {
            "type": "remove_cron",
            "data": action_data,
        },
        log,
    )

    backups = [item for item in quarantine.iterdir() if not item.name.endswith(".recovery.json")]

    if phase == "unchanged":
        assert mutations == []
        assert success is True
        assert not source.exists()
        assert log[0]["status"] == "succeeded"
        assert log[0]["undo"] is not None
        assert len(backups) == 1
        assert backups[0].read_bytes() == original
        return

    assert mutations == [phase]
    assert success is False
    assert log[0]["status"] == "failed"
    assert log[0]["undo"] is None
    assert "contents changed" in log[0]["result"].lower()

    assert source.exists()
    assert source.read_bytes() == modified

    if phase == "initial_read":
        assert list(quarantine.iterdir()) == []

    else:
        assert len(backups) == 1
        assert backups[0].read_bytes() == original


@pytest.mark.parametrize("sync_failure", [False, True])
def test_quarantine_removal_directory_durability(
    tmp_path,
    monkeypatch,
    cron_action_data,
    sync_failure,
):
    """Synchronize cron removal and preserve uncertain recovery evidence."""

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    source = cron_dir / "job"
    content = b"# test cron job\n"

    source.write_bytes(content)
    source.chmod(0o666)

    monkeypatch.setattr(
        actions,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    monkeypatch.setattr(
        actions.utils,
        "QUARANTINE_DIR",
        quarantine,
    )

    action_data = cron_action_data(source)

    parent_info = cron_dir.stat()
    parent_identity = (
        parent_info.st_dev,
        parent_info.st_ino,
    )

    real_fsync = os.fsync
    sync_attempts = []

    def controlled_fsync(fd):
        info = os.fstat(fd)

        if (info.st_dev, info.st_ino) == parent_identity:
            sync_attempts.append(not source.exists())

            if sync_failure:
                raise OSError(
                    errno.EIO,
                    "Simulated cron directory synchronization failure",
                )

        return real_fsync(fd)

    monkeypatch.setattr(
        actions.os,
        "fsync",
        controlled_fsync,
    )

    log = []

    success = actions.execute_action(
        {
            "type": "remove_cron",
            "data": action_data,
        },
        log,
    )

    assert len(log) == 1
    assert sync_attempts == [True]
    assert not source.exists()

    entry = log[0]
    recovery = entry["undo"]

    assert recovery is not None
    assert recovery["type"] == "restore_file"
    assert recovery["destination"] == str(source)
    assert recovery["sha256"] == hashlib.sha256(content).hexdigest()

    backup = quarantine / os.path.basename(recovery["source"])

    assert backup.exists()
    assert backup.read_bytes() == content

    manifest = backup.with_name(backup.name + ".recovery.json")

    assert manifest.exists()

    metadata = json.loads(manifest.read_text(encoding="utf-8"))

    assert metadata["source"] == str(source)
    assert metadata["backup"] == str(backup)
    assert metadata["sha256"] == recovery["sha256"]
    assert metadata["updated_at"]

    if sync_failure:
        assert success is False
        assert entry["status"] == "uncertain"
        assert metadata["status"] == "uncertain"
        assert "synchronization failed" in entry["result"]
        assert undo._is_undo_eligible(entry) is False

    else:
        assert success is True
        assert entry["status"] == "succeeded"
        assert metadata["status"] == "contained"
        assert undo._is_undo_eligible(entry) is True


def test_uncertain_cron_removal_refuses_automatic_undo(
    monkeypatch,
):
    """Require manual reconciliation after uncertain cron removal."""

    restore = Mock()

    monkeypatch.setattr(
        undo,
        "_restore_file",
        restore,
    )

    entry = {
        "type": "remove_cron",
        "status": "uncertain",
        "data": {
            "path": "/etc/cron.d/example",
        },
        "undo": {
            "type": "restore_file",
            "source": "/quarantine/example.backup",
            "destination": "/etc/cron.d/example",
        },
    }

    success, detail = undo._execute_undo(entry)

    assert success is False
    assert "not eligible" in detail.lower()
    restore.assert_not_called()


@pytest.mark.parametrize("publication_occurred", [False, True])
def test_quarantine_manifest_finalization_failure(
    tmp_path,
    monkeypatch,
    cron_action_data,
    publication_occurred,
):
    """Preserve recovery evidence when manifest finalization fails."""

    from erislite.security.safe_io import PublicationUncertainError

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    source = cron_dir / "job"
    content = b"# test cron job\n"

    source.write_bytes(content)
    source.chmod(0o666)

    monkeypatch.setattr(actions, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(actions.utils, "QUARANTINE_DIR", quarantine)

    original_write = actions.write_private_json
    observed_states = []

    def controlled_write(path, data, *args, **kwargs):
        status = data["status"]
        observed_states.append(status)

        if status == "prepared":
            assert source.exists()
            return original_write(path, data, *args, **kwargs)

        if status == "contained":
            assert not source.exists()

            if publication_occurred:
                original_write(path, data, *args, **kwargs)
                raise PublicationUncertainError("Simulated manifest publication uncertainty")

            raise OSError("Simulated manifest finalization failure")

        return original_write(path, data, *args, **kwargs)

    monkeypatch.setattr(
        actions,
        "write_private_json",
        controlled_write,
    )

    log = []

    success = actions.execute_action(
        {
            "type": "remove_cron",
            "data": cron_action_data(source),
        },
        log,
    )

    assert success is False
    assert not source.exists()
    assert observed_states == ["prepared", "contained"]

    entry = log[0]

    assert entry["status"] == "uncertain"
    assert entry["undo"] is not None
    assert "finalization failed" in entry["result"].lower()
    assert undo._is_undo_eligible(entry) is False

    backups = [item for item in quarantine.iterdir() if not item.name.endswith(".recovery.json")]

    manifests = list(quarantine.glob("*.recovery.json"))

    assert len(backups) == 1
    assert len(manifests) == 1
    assert backups[0].read_bytes() == content

    manifest = json.loads(manifests[0].read_text(encoding="utf-8"))

    expected_status = "contained" if publication_occurred else "prepared"

    assert manifest["status"] == expected_status
    assert manifest["sha256"] == hashlib.sha256(content).hexdigest()


@pytest.mark.parametrize("publication_occurred", [False, True])
def test_aborted_manifest_finalization_failure(
    tmp_path,
    monkeypatch,
    cron_action_data,
    publication_occurred,
):
    """Preserve recovery evidence after aborted manifest failure."""

    from erislite.security.safe_io import PublicationUncertainError

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    source = cron_dir / "job"

    original = b"# original cron job\n"
    modified = b"# modified cron job\n"

    source.write_bytes(original)
    source.chmod(0o666)

    monkeypatch.setattr(actions, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(actions.utils, "QUARANTINE_DIR", quarantine)

    original_write = actions.write_private_json
    observed_states = []

    def controlled_write(path, data, *args, **kwargs):
        status = data["status"]
        observed_states.append(status)

        if status == "prepared":
            result = original_write(path, data, *args, **kwargs)
            source.write_bytes(modified)
            return result

        if status == "aborted":
            if publication_occurred:
                original_write(path, data, *args, **kwargs)
                raise PublicationUncertainError(
                    "Simulated aborted manifest publication uncertainty"
                )

            raise OSError("Simulated aborted manifest write failure")

        return original_write(path, data, *args, **kwargs)

    monkeypatch.setattr(
        actions,
        "write_private_json",
        controlled_write,
    )

    log = []

    success = actions.execute_action(
        {
            "type": "remove_cron",
            "data": cron_action_data(source),
        },
        log,
    )

    assert success is False
    assert source.exists()
    assert source.read_bytes() == modified
    assert observed_states == ["prepared", "aborted"]

    assert len(log) == 1

    entry = log[0]

    assert entry["status"] == "failed"
    assert entry["undo"] is None
    assert "manifest finalization failed" in entry["result"].lower()
    assert "manual reconciliation" in entry["result"].lower()
    assert undo._is_undo_eligible(entry) is False

    manifests = list(quarantine.glob("*.recovery.json"))
    backups = [item for item in quarantine.iterdir() if not item.name.endswith(".recovery.json")]

    assert len(manifests) == 1
    assert len(backups) == 1
    assert backups[0].read_bytes() == original

    manifest = json.loads(manifests[0].read_text(encoding="utf-8"))

    expected_status = "aborted" if publication_occurred else "prepared"

    assert manifest["status"] == expected_status
    assert manifest["sha256"] == hashlib.sha256(original).hexdigest()


@pytest.mark.parametrize("artifact", ["backup", "manifest"])
@pytest.mark.parametrize("publication_occurred", [False, True])
def test_quarantine_initial_publication_failure(
    tmp_path,
    monkeypatch,
    cron_action_data,
    artifact,
    publication_occurred,
):
    """Refuse containment when recovery preparation is incomplete."""

    from erislite.security.safe_io import PublicationUncertainError

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    source = cron_dir / "job"
    content = b"# original cron job\n"

    source.write_bytes(content)
    source.chmod(0o666)

    monkeypatch.setattr(actions, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(actions.utils, "QUARANTINE_DIR", quarantine)

    original_backup = actions.write_private_bytes
    original_manifest = actions.write_private_json

    def controlled_backup(path, data, *args, **kwargs):
        if artifact != "backup":
            return original_backup(path, data, *args, **kwargs)

        if publication_occurred:
            original_backup(path, data, *args, **kwargs)
            raise PublicationUncertainError("Simulated backup publication uncertainty")

        raise OSError("Simulated backup publication failure")

    def controlled_manifest(path, data, *args, **kwargs):
        if artifact != "manifest":
            return original_manifest(path, data, *args, **kwargs)

        assert data["status"] == "prepared"

        if publication_occurred:
            original_manifest(path, data, *args, **kwargs)
            raise PublicationUncertainError("Simulated prepared manifest publication uncertainty")

        raise OSError("Simulated prepared manifest publication failure")

    monkeypatch.setattr(
        actions,
        "write_private_bytes",
        controlled_backup,
    )

    monkeypatch.setattr(
        actions,
        "write_private_json",
        controlled_manifest,
    )

    log = []

    success = actions.execute_action(
        {
            "type": "remove_cron",
            "data": cron_action_data(source),
        },
        log,
    )

    assert success is False
    assert source.exists()
    assert source.read_bytes() == content
    assert source.stat().st_mode & 0o777 == 0o666

    assert len(log) == 1

    entry = log[0]

    assert entry["status"] == "failed"
    assert entry["undo"] is None
    assert "publication" in entry["result"].lower()
    assert undo._is_undo_eligible(entry) is False

    backups = [item for item in quarantine.iterdir() if not item.name.endswith(".recovery.json")]

    manifests = list(quarantine.glob("*.recovery.json"))

    expected_backups = int(artifact == "manifest" or publication_occurred)

    expected_manifests = int(artifact == "manifest" and publication_occurred)

    assert len(backups) == expected_backups
    assert len(manifests) == expected_manifests

    for backup in backups:
        assert backup.read_bytes() == content

    for manifest in manifests:
        metadata = json.loads(manifest.read_text(encoding="utf-8"))

        assert metadata["status"] == "prepared"
        assert metadata["sha256"] == hashlib.sha256(content).hexdigest()


@pytest.mark.parametrize("publication_occurred", [False, True])
def test_quarantine_combined_sync_and_manifest_failure(
    tmp_path,
    monkeypatch,
    cron_action_data,
    publication_occurred,
):
    """Preserve recovery evidence when both durability operations fail."""

    from erislite.response.rapid_response import reconciliation
    from erislite.security.safe_io import PublicationUncertainError

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    source = cron_dir / "job"
    content = b"# original cron job\n"

    source.write_bytes(content)
    source.chmod(0o666)

    monkeypatch.setattr(actions, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(reconciliation, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(actions.utils, "QUARANTINE_DIR", quarantine)

    action_data = cron_action_data(source)

    parent_info = cron_dir.stat()
    parent_identity = (
        parent_info.st_dev,
        parent_info.st_ino,
    )

    original_fsync = os.fsync
    original_write = actions.write_private_json

    sync_attempts = []
    manifest_states = []

    def controlled_fsync(fd):
        info = os.fstat(fd)

        if (info.st_dev, info.st_ino) == parent_identity:
            sync_attempts.append(not source.exists())

            raise OSError(
                errno.EIO,
                "Simulated source directory sync failure",
            )

        return original_fsync(fd)

    def controlled_write(path, data, *args, **kwargs):
        status = data["status"]
        manifest_states.append(status)

        if status == "prepared":
            assert source.exists()
            return original_write(path, data, *args, **kwargs)

        if status == "uncertain":
            assert not source.exists()

            if publication_occurred:
                original_write(path, data, *args, **kwargs)

                raise PublicationUncertainError("Simulated manifest publication uncertainty")

            raise OSError("Simulated manifest update failure")

        pytest.fail(f"Unexpected manifest state: {status}")

    monkeypatch.setattr(
        actions.os,
        "fsync",
        controlled_fsync,
    )

    monkeypatch.setattr(
        actions,
        "write_private_json",
        controlled_write,
    )

    log = []

    success = actions.execute_action(
        {
            "type": "remove_cron",
            "data": action_data,
        },
        log,
    )

    assert success is False
    assert len(log) == 1
    assert not source.exists()
    assert sync_attempts == [True]
    assert manifest_states == ["prepared", "uncertain"]

    entry = log[0]

    assert entry["status"] == "uncertain"
    assert entry["undo"] is not None
    assert "synchronization failed" in entry["result"].lower()
    assert "manifest update also failed" in entry["result"].lower()
    assert "simulated source directory sync failure" in entry["result"].lower()

    expected_error = (
        "simulated manifest publication uncertainty"
        if publication_occurred
        else "simulated manifest update failure"
    )

    assert expected_error in entry["result"].lower()
    assert undo._is_undo_eligible(entry) is False

    recovery = entry["undo"]

    backup = quarantine / os.path.basename(recovery["source"])
    manifest = backup.with_name(backup.name + ".recovery.json")

    assert backup.exists()
    assert backup.read_bytes() == content
    assert recovery["destination"] == str(source)
    assert recovery["sha256"] == hashlib.sha256(content).hexdigest()

    assert manifest.exists()

    metadata = json.loads(manifest.read_text(encoding="utf-8"))

    expected_status = "uncertain" if publication_occurred else "prepared"

    assert metadata["status"] == expected_status
    assert metadata["sha256"] == recovery["sha256"]
    assert metadata["source"] == str(source)
    assert metadata["backup"] == str(backup)

    # Verify that read-only reconciliation reports the
    # observable state without authorizing restoration.
    findings = reconciliation.reconcile_quarantine(quarantine)

    assert len(findings) == 1

    finding = findings[0]

    expected_classification = "uncertain" if publication_occurred else "interrupted"

    assert finding.classification == expected_classification
    assert finding.manifest_status == expected_status
    assert finding.source_status == "absent"
    assert finding.integrity_verified is True
    assert finding.requires_review is True

    # Reconciliation must leave recovery evidence intact.
    assert not source.exists()
    assert backup.read_bytes() == content
    assert json.loads(manifest.read_text(encoding="utf-8")) == metadata


@pytest.mark.parametrize(
    "phase,expected_classification,source_present",
    [
        ("backup_published", "orphaned_backup", True),
        ("manifest_prepared", "interrupted", True),
        ("source_removed", "interrupted", False),
        ("directory_synchronized", "interrupted", False),
        ("manifest_contained", "consistent", False),
    ],
)
def test_quarantine_interruption_preserves_recovery_evidence(
    tmp_path,
    monkeypatch,
    cron_action_data,
    phase,
    expected_classification,
    source_present,
):
    """Preserve recovery evidence across interrupted containment."""

    from erislite.response.rapid_response import reconciliation

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    source = cron_dir / "job"
    content = b"# original cron job\n"

    source.write_bytes(content)
    source.chmod(0o666)

    monkeypatch.setattr(actions, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(reconciliation, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(actions.utils, "QUARANTINE_DIR", quarantine)

    action_data = cron_action_data(source)

    parent_info = cron_dir.stat()
    parent_identity = (
        parent_info.st_dev,
        parent_info.st_ino,
    )

    original_backup = actions.write_private_bytes
    original_manifest = actions.write_private_json
    original_fsync = os.fsync

    interruptions = []

    def interrupt(point):
        interruptions.append(point)
        raise KeyboardInterrupt(f"Simulated interruption: {point}")

    def controlled_backup(path, data, *args, **kwargs):
        result = original_backup(path, data, *args, **kwargs)

        if phase == "backup_published":
            interrupt(phase)

        return result

    def controlled_manifest(path, data, *args, **kwargs):
        result = original_manifest(path, data, *args, **kwargs)

        if phase == "manifest_prepared" and data["status"] == "prepared":
            interrupt(phase)

        if phase == "manifest_contained" and data["status"] == "contained":
            interrupt(phase)

        return result

    def controlled_fsync(fd):
        info = os.fstat(fd)

        is_source_directory = (
            info.st_dev,
            info.st_ino,
        ) == parent_identity

        if is_source_directory and phase == "source_removed":
            assert not source.exists()
            interrupt(phase)

        result = original_fsync(fd)

        if is_source_directory and phase == "directory_synchronized":
            assert not source.exists()
            interrupt(phase)

        return result

    monkeypatch.setattr(
        actions,
        "write_private_bytes",
        controlled_backup,
    )

    monkeypatch.setattr(
        actions,
        "write_private_json",
        controlled_manifest,
    )

    monkeypatch.setattr(
        actions.os,
        "fsync",
        controlled_fsync,
    )

    log = []

    with pytest.raises(
        KeyboardInterrupt,
        match="Simulated interruption",
    ):
        actions.execute_action(
            {
                "type": "remove_cron",
                "data": action_data,
            },
            log,
        )

    assert interruptions == [phase]

    # No completed action record should be published by the
    # dispatcher after an interrupted execution.
    assert log == []

    assert source.exists() is source_present

    if source_present:
        assert source.read_bytes() == content

    backups = [item for item in quarantine.iterdir() if not item.name.endswith(".recovery.json")]

    manifests = list(quarantine.glob("*.recovery.json"))

    assert len(backups) == 1
    assert backups[0].read_bytes() == content

    if phase == "backup_published":
        assert manifests == []

    else:
        assert len(manifests) == 1

        metadata = json.loads(manifests[0].read_text(encoding="utf-8"))

        expected_status = "contained" if phase == "manifest_contained" else "prepared"

        assert metadata["status"] == expected_status
        assert metadata["sha256"] == hashlib.sha256(content).hexdigest()
        assert metadata["source"] == str(source)
        assert metadata["backup"] == str(backups[0])

    # Inspect the artifacts left by the interrupted operation.
    before = {item.name: item.read_bytes() for item in quarantine.iterdir()}

    findings = reconciliation.reconcile_quarantine(quarantine)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.classification == expected_classification
    assert finding.requires_review is True
    assert finding.integrity_verified is (phase != "backup_published")

    if phase != "backup_published":
        assert finding.source_status == ("present" if source_present else "absent")

    after = {item.name: item.read_bytes() for item in quarantine.iterdir()}

    assert before == after
    assert source.exists() is source_present
