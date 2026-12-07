"""Security regression tests for recovery journal consistency."""

import hashlib
import json
from unittest.mock import Mock

import pytest

from erislite.response.rapid_response import undo, undo_journal


@pytest.mark.parametrize(
    "inconsistency",
    ["invalid_index", "digest_mismatch"],
)
def test_recovery_rejects_inconsistent_journal(tmp_path, monkeypatch, inconsistency):
    """Reject journal attempts that do not match source actions."""

    log = tmp_path / "rapid_response_test.json"

    entry = {
        "type": "test_action",
        "data": {},
    }

    payload = json.dumps({"actions": [entry]}).encode("utf-8")

    log.write_bytes(payload)
    log.chmod(0o600)

    digest = hashlib.sha256(payload).hexdigest()

    # Create a persistent lock and initialize the journal.
    with undo_journal.exclusive_undo_lock(log) as created:
        state = undo_journal.load_undo_state(
            log,
            digest,
            new_lock=created,
        )

        index = 0
        recorded_entry = entry

        if inconsistency == "invalid_index":
            index = 10

        elif inconsistency == "digest_mismatch":
            recorded_entry = {
                **entry,
                "data": {"changed": True},
            }

        undo_journal.record_undo_state(
            log,
            state,
            index,
            recorded_entry,
            "started",
        )

    journal = undo_journal.journal_path(log)
    original_journal = journal.read_bytes()

    eligibility = Mock(return_value=False)
    execute = Mock()

    monkeypatch.setattr(
        undo,
        "_is_undo_eligible",
        eligibility,
    )

    monkeypatch.setattr(
        undo,
        "_execute_undo",
        execute,
    )

    # Reopen the recovery session using the existing journal.
    with undo_journal.exclusive_undo_lock(log) as created:
        assert created is False

        undo._run_undo_locked(
            log,
            new_lock=created,
        )

    execute.assert_not_called()
    eligibility.assert_not_called()

    # Inconsistent recovery records must remain available
    # for manual investigation.
    assert journal.read_bytes() == original_journal


@pytest.mark.parametrize(
    "status",
    ["started", "succeeded", "requires_review"],
)
def test_recovery_accepts_consistent_journal(tmp_path, monkeypatch, status):
    """Accept valid journal records without replaying attempted actions."""

    log = tmp_path / "rapid_response_test.json"

    entry = {
        "type": "test_action",
        "data": {},
    }

    payload = json.dumps({"actions": [entry]}).encode("utf-8")

    log.write_bytes(payload)
    log.chmod(0o600)

    digest = hashlib.sha256(payload).hexdigest()

    with undo_journal.exclusive_undo_lock(log) as created:
        assert created is True

        state = undo_journal.load_undo_state(
            log,
            digest,
            new_lock=created,
        )

        state = undo_journal.record_undo_state(
            log,
            state,
            0,
            entry,
            "started",
        )

        if status != "started":
            state = undo_journal.record_undo_state(
                log,
                state,
                0,
                entry,
                status,
            )

    journal = undo_journal.journal_path(log)
    original_journal = journal.read_bytes()

    eligibility = Mock(return_value=True)
    execute = Mock()

    monkeypatch.setattr(
        undo,
        "_is_undo_eligible",
        eligibility,
    )

    monkeypatch.setattr(
        undo,
        "_execute_undo",
        execute,
    )

    with undo_journal.exclusive_undo_lock(log) as created:
        assert created is False

        loaded = undo_journal.load_undo_state(
            log,
            digest,
            new_lock=created,
        )

        assert loaded["attempts"]["0"]["status"] == status

        undo_journal.validate_undo_state_actions(
            loaded,
            [entry],
        )

        undo._run_undo_locked(
            log,
            new_lock=created,
        )

    eligibility.assert_called_with(entry)
    execute.assert_not_called()

    assert journal.read_bytes() == original_journal
