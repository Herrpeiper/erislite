"""Regression tests for cron triage-to-execution identity binding."""

import hashlib
import os

import pytest

from erislite.response.rapid_response import actions, cron_identity, triage
from erislite.security.safe_io import UnsafePathError


@pytest.fixture
def cron_environment(tmp_path, monkeypatch):
    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    source = cron_dir / "job"
    source.write_bytes(b"# original cron job\n")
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

    return cron_dir, source, quarantine


def build_cron_action(cron_dir):
    findings, errors = triage.writable_crons([str(cron_dir)])

    assert errors == []
    assert len(findings) == 1

    plan = actions.build_action_plan(
        [],
        [],
        [],
        findings,
    )

    assert len(plan) == 1
    assert plan[0]["type"] == "remove_cron"

    return plan[0]


def test_cron_identity_preserved_through_action_plan(
    cron_environment,
):
    cron_dir, source, _ = cron_environment

    findings, errors = triage.writable_crons([str(cron_dir)])

    assert errors == []
    assert len(findings) == 1

    finding = findings[0]

    plan = actions.build_action_plan(
        [],
        [],
        [],
        findings,
    )

    data = plan[0]["data"]

    assert data["path"] == str(source)
    assert data["identity"] == finding["identity"]
    assert data["parent_identity"] == finding["parent_identity"]
    assert data["sha256"] == finding["sha256"]

    assert data["sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()

    # Action data must not retain mutable identity aliases.
    assert data["identity"] is not finding["identity"]
    assert data["parent_identity"] is not finding["parent_identity"]


def test_unchanged_triage_source_is_quarantined(
    cron_environment,
):
    cron_dir, source, quarantine = cron_environment

    original = source.read_bytes()
    action = build_cron_action(cron_dir)

    log = []

    assert actions.execute_action(action, log) is True

    assert not source.exists()
    assert log[0]["status"] == "succeeded"
    assert log[0]["undo"] is not None

    backups = [item for item in quarantine.iterdir() if not item.name.endswith(".recovery.json")]

    assert len(backups) == 1
    assert backups[0].read_bytes() == original


@pytest.mark.parametrize(
    "field",
    [
        "identity",
        "parent_identity",
        "sha256",
    ],
)
def test_missing_cron_identity_is_rejected(
    cron_environment,
    field,
):
    cron_dir, source, quarantine = cron_environment

    original = source.read_bytes()
    action = build_cron_action(cron_dir)

    del action["data"][field]

    log = []

    assert actions.execute_action(action, log) is False

    assert log[0]["status"] == "failed"
    assert log[0]["undo"] is None
    assert "missing or invalid" in log[0]["result"].lower()

    assert source.read_bytes() == original
    assert list(quarantine.iterdir()) == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("identity", []),
        ("identity", "invalid"),
        ("identity", [True] * 9),
        ("parent_identity", []),
        ("parent_identity", [True, False]),
        ("sha256", ""),
        ("sha256", "z" * 64),
        ("sha256", None),
    ],
)
def test_malformed_cron_identity_is_rejected(
    cron_environment,
    field,
    value,
):
    cron_dir, source, quarantine = cron_environment

    original = source.read_bytes()
    action = build_cron_action(cron_dir)

    action["data"][field] = value

    log = []

    assert actions.execute_action(action, log) is False

    assert log[0]["status"] == "failed"
    assert log[0]["undo"] is None
    assert "missing or invalid" in log[0]["result"].lower()

    assert source.read_bytes() == original
    assert list(quarantine.iterdir()) == []


@pytest.mark.parametrize(
    "condition",
    [
        "content_modified",
        "permissions_modified",
        "source_replaced",
        "hardlink_added",
        "source_deleted",
        "symlink_replacement",
    ],
)
def test_cron_source_changes_after_triage_are_rejected(
    cron_environment,
    condition,
):
    cron_dir, source, quarantine = cron_environment

    original = source.read_bytes()
    action = build_cron_action(cron_dir)

    target = cron_dir.parent / "protected"
    target.write_bytes(b"protected content\n")

    if condition == "content_modified":
        source.write_bytes(b"# modified cron job\n")

    elif condition == "permissions_modified":
        source.chmod(0o644)

    elif condition == "source_replaced":
        source.rename(cron_dir / "original")
        source.write_bytes(original)
        source.chmod(0o666)

    elif condition == "hardlink_added":
        (cron_dir.parent / "second_link").hardlink_to(source)

    elif condition == "source_deleted":
        source.unlink()

    elif condition == "symlink_replacement":
        source.unlink()
        source.symlink_to(target)

    log = []

    assert actions.execute_action(action, log) is False

    assert log[0]["status"] == "failed"
    assert log[0]["undo"] is None
    assert "missing or invalid" not in log[0]["result"].lower()

    # Stale actions must fail before publishing recovery artifacts.
    assert list(quarantine.iterdir()) == []

    assert target.read_bytes() == b"protected content\n"

    if condition == "source_deleted":
        assert not source.exists()

    elif condition == "symlink_replacement":
        assert source.is_symlink()
        assert source.resolve() == target

    elif condition == "source_replaced":
        assert source.read_bytes() == original
        assert (cron_dir / "original").read_bytes() == original

    elif condition == "content_modified":
        assert source.read_bytes() == b"# modified cron job\n"

    elif condition == "permissions_modified":
        assert source.read_bytes() == original
        assert source.stat().st_mode & 0o777 == 0o644

    elif condition == "hardlink_added":
        assert source.read_bytes() == original
        assert source.stat().st_nlink == 2


def test_cron_parent_replacement_after_triage_is_rejected(
    cron_environment,
):
    cron_dir, source, quarantine = cron_environment

    original = source.read_bytes()
    action = build_cron_action(cron_dir)

    displaced = cron_dir.parent / "displaced_cron"

    cron_dir.rename(displaced)
    cron_dir.mkdir(mode=0o700)

    source.write_bytes(original)
    source.chmod(0o666)

    log = []

    assert actions.execute_action(action, log) is False

    assert log[0]["status"] == "failed"
    assert log[0]["undo"] is None

    assert "parent directory changed since triage" in (log[0]["result"].lower())

    assert source.read_bytes() == original
    assert (displaced / "job").read_bytes() == original

    assert list(quarantine.iterdir()) == []


def test_cron_content_changed_after_triage_with_stable_metadata(
    cron_environment,
    monkeypatch,
):
    cron_dir, source, quarantine = cron_environment

    original = source.read_bytes()
    modified = b"# modified cron job\n"

    assert len(original) == len(modified)

    original_identity = cron_identity.cron_source_identity

    def stable_identity(info):
        identity = original_identity(info)
        return identity[:-2] + (0, 0)

    monkeypatch.setattr(
        cron_identity,
        "cron_source_identity",
        stable_identity,
    )

    monkeypatch.setattr(
        actions,
        "_cron_source_identity",
        stable_identity,
    )

    action = build_cron_action(cron_dir)

    source.write_bytes(modified)

    # Confirm metadata comparison alone cannot detect this change.
    assert list(stable_identity(source.stat())) == (action["data"]["identity"])

    log = []

    assert actions.execute_action(action, log) is False

    assert log[0]["status"] == "failed"
    assert log[0]["undo"] is None

    assert "contents changed since triage" in (log[0]["result"].lower())

    assert source.read_bytes() == modified
    assert list(quarantine.iterdir()) == []


def test_cron_identity_acquisition_failure_is_reported(
    cron_environment,
    monkeypatch,
):
    cron_dir, source, quarantine = cron_environment

    original = source.read_bytes()

    def fail_capture(*args, **kwargs):
        raise OSError("simulated identity acquisition failure")

    monkeypatch.setattr(
        triage,
        "capture_cron_identity",
        fail_capture,
    )

    findings, errors = triage.writable_crons([str(cron_dir)])

    assert findings == []
    assert len(errors) == 1

    assert str(source) in errors[0]
    assert "simulated identity acquisition failure" in errors[0]

    assert source.read_bytes() == original
    assert list(quarantine.iterdir()) == []

    assert (
        actions.build_action_plan(
            [],
            [],
            [],
            findings,
        )
        == []
    )


@pytest.mark.parametrize("mode", [0o600, 0o644, 0o664, 0o755])
def test_execution_rejects_non_world_writable_cron(
    tmp_path,
    mode,
):
    source = tmp_path / "cron-job"
    source.write_text("# test cron entry\n", encoding="utf-8")
    source.chmod(mode)

    with pytest.raises(
        UnsafePathError,
        match="not world-writable",
    ):
        actions._validate_cron_source(
            os.stat(source),
            str(source),
        )


def test_execution_accepts_world_writable_cron(tmp_path):
    source = tmp_path / "cron-job"
    source.write_text("# test cron entry\n", encoding="utf-8")
    source.chmod(0o666)

    actions._validate_cron_source(
        os.stat(source),
        str(source),
    )
