"""Security regression tests for Rapid Response quarantine."""

import hashlib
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
def test_quarantine_creation_size_boundary(tmp_path, monkeypatch, extra_bytes):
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
            "data": {"path": str(source)},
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

    else:
        assert success is True
        assert not source.exists()
        assert log[0]["status"] == "succeeded"

        backup = quarantine / os.path.basename(log[0]["undo"]["source"])

        assert backup.read_bytes() == content
        assert backup.stat().st_mode & 0o777 == 0o600
        assert log[0]["undo"]["sha256"] == (hashlib.sha256(content).hexdigest())
