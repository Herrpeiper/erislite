"""Abrupt process termination tests for Rapid Response quarantine."""

import hashlib
import json
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from erislite.response.rapid_response import reconciliation

REPO_ROOT = Path(__file__).resolve().parents[3]

CHILD_SCRIPT = """
import json
import os
import signal
import sys
from pathlib import Path

from erislite.response.rapid_response import actions

phase = sys.argv[1]
action_data = json.loads(sys.argv[2])
quarantine = Path(sys.argv[3])

source = Path(action_data["path"])
cron_dir = source.parent

actions.CRON_DIRS = (str(cron_dir),)
actions.utils.QUARANTINE_DIR = quarantine

parent_info = cron_dir.stat()

parent_identity = (
    parent_info.st_dev,
    parent_info.st_ino,
)

original_backup = actions.write_private_bytes
original_manifest = actions.write_private_json
original_fsync = os.fsync


def terminate(point):
    print(f"TERMINATION_POINT={point}", flush=True)

    # Terminate only this isolated test process.
    os.kill(os.getpid(), signal.SIGKILL)


def controlled_backup(path, data, *args, **kwargs):
    result = original_backup(path, data, *args, **kwargs)

    if phase == "backup_published":
        terminate(phase)

    return result


def controlled_manifest(path, data, *args, **kwargs):
    result = original_manifest(path, data, *args, **kwargs)

    if phase == "manifest_prepared" and data["status"] == "prepared":
        terminate(phase)

    if phase == "manifest_contained" and data["status"] == "contained":
        terminate(phase)

    return result


def controlled_fsync(fd):
    info = os.fstat(fd)

    is_source_directory = (
        info.st_dev,
        info.st_ino,
    ) == parent_identity

    if is_source_directory and phase == "source_removed":
        assert not source.exists()
        terminate(phase)

    result = original_fsync(fd)

    if is_source_directory and phase == "directory_synchronized":
        assert not source.exists()
        terminate(phase)

    return result


actions.write_private_bytes = controlled_backup
actions.write_private_json = controlled_manifest
actions.os.fsync = controlled_fsync

try:
    actions.execute_action(
        {
            "type": "remove_cron",
            "data": action_data,
        },
        [],
    )

    raise AssertionError("Expected termination point was not reached")

finally:
    print("PYTHON_CLEANUP_EXECUTED", flush=True)
"""


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="Requires Linux process termination semantics",
)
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
def test_quarantine_survives_abrupt_process_termination(
    tmp_path,
    monkeypatch,
    cron_action_data,
    phase,
    expected_classification,
    source_present,
):
    """Preserve recovery evidence after abrupt process termination."""

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    source = cron_dir / "job"
    content = b"# original cron job\n"

    source.write_bytes(content)
    source.chmod(0o666)

    action_data = cron_action_data(source)

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            CHILD_SCRIPT,
            phase,
            json.dumps(action_data),
            str(quarantine),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    # Confirm that the child was killed at the intended boundary,
    # rather than exiting normally or encountering an exception.
    assert result.returncode == -signal.SIGKILL, (
        f"Unexpected child exit: {result.returncode}\n"
        f"stdout: {result.stdout}\n"
        f"stderr: {result.stderr}"
    )

    assert f"TERMINATION_POINT={phase}" in result.stdout
    assert "PYTHON_CLEANUP_EXECUTED" not in result.stdout

    # Verify the surviving source state.
    assert source.exists() is source_present

    if source_present:
        assert source.read_bytes() == content
        assert source.stat().st_mode & 0o777 == 0o666

    # Verify preserved recovery artifacts.
    backups = [item for item in quarantine.iterdir() if not item.name.endswith(".recovery.json")]

    manifests = list(quarantine.glob("*.recovery.json"))

    assert len(backups) == 1

    backup = backups[0]

    assert backup.read_bytes() == content
    assert backup.stat().st_mode & 0o777 == 0o600

    if phase == "backup_published":
        assert manifests == []

    else:
        assert len(manifests) == 1

        metadata = json.loads(manifests[0].read_text(encoding="utf-8"))

        expected_status = "contained" if phase == "manifest_contained" else "prepared"

        assert metadata["status"] == expected_status
        assert metadata["sha256"] == hashlib.sha256(content).hexdigest()
        assert metadata["source"] == str(source)
        assert metadata["backup"] == str(backup)

    # Inspect recovery evidence from the surviving parent process.
    monkeypatch.setattr(
        reconciliation,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    before = {item.name: item.read_bytes() for item in quarantine.iterdir()}

    findings = reconciliation.reconcile_quarantine(quarantine)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.classification == expected_classification
    assert finding.requires_review is True
    assert finding.integrity_verified is (phase != "backup_published")

    if phase != "backup_published":
        assert finding.manifest_status == expected_status
        assert finding.source_status == ("present" if source_present else "absent")

    # Reconciliation must not modify or restore anything.
    after = {item.name: item.read_bytes() for item in quarantine.iterdir()}

    assert before == after
    assert source.exists() is source_present

    if source_present:
        assert source.read_bytes() == content
        assert source.stat().st_mode & 0o777 == 0o666
