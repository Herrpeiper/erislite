"""Security regression tests for the Rapid Response undo journal."""

import json
import os

import pytest

from erislite.response.rapid_response import undo_journal
from erislite.security.safe_io import UnsafePathError


def test_journal_rejects_replacement_after_validation(monkeypatch, tmp_path):
    """A journal replacement must be checked on its opened descriptor."""

    log_file = tmp_path / "rapid_response_test.json"
    journal = undo_journal.journal_path(log_file)
    digest = "a" * 64

    state = {
        "version": 1,
        "source_sha256": digest,
        "attempts": {},
    }

    journal.write_text(json.dumps(state))
    journal.chmod(0o600)

    replacement = tmp_path / "replacement.json"
    replacement.write_text(json.dumps(state))
    replacement.chmod(0o644)

    original_check = undo_journal._trusted_regular_file
    swapped = False

    def swap_after_validation(path, *, private):
        nonlocal swapped

        original_check(path, private=private)

        if not swapped:
            swapped = True
            os.replace(replacement, path)

    monkeypatch.setattr(
        undo_journal,
        "_trusted_regular_file",
        swap_after_validation,
    )

    with pytest.raises((ValueError, UnsafePathError)):
        undo_journal.load_undo_state(
            log_file,
            digest,
            new_lock=False,
        )

    assert swapped


def test_journal_rejects_oversized_content(tmp_path):
    """An oversized journal must be rejected before JSON parsing."""

    log_file = tmp_path / "rapid_response_test.json"
    journal = undo_journal.journal_path(log_file)

    journal.write_bytes(b" " * (4 * 1024 * 1024 + 1))
    journal.chmod(0o600)

    with pytest.raises(
        UnsafePathError,
        match="exceeds read limit",
    ):
        undo_journal.load_undo_state(
            log_file,
            "a" * 64,
            new_lock=False,
        )


def test_undo_journal_rejects_duplicate_attempt(tmp_path):
    """A started recovery operation cannot be started again."""

    log_file = tmp_path / "rapid_response_test.json"
    entry = {"type": "lock_user", "undo": ["usermod", "-U", "testuser"]}

    state = {
        "version": 1,
        "source_sha256": "a" * 64,
        "attempts": {},
    }

    started = undo_journal.record_undo_state(log_file, state, 0, entry, "started")

    with pytest.raises(ValueError, match="already attempted"):
        undo_journal.record_undo_state(log_file, started, 0, entry, "started")


def test_undo_journal_rejects_changed_action(tmp_path):
    """An action cannot change between intent and finalization."""

    log_file = tmp_path / "rapid_response_test.json"

    original = {
        "type": "lock_user",
        "undo": ["usermod", "-U", "testuser"],
    }

    modified = {
        "type": "lock_user",
        "undo": ["usermod", "-U", "differentuser"],
    }

    state = {
        "version": 1,
        "source_sha256": "a" * 64,
        "attempts": {},
    }

    started = undo_journal.record_undo_state(log_file, state, 0, original, "started")

    with pytest.raises(ValueError, match="changed"):
        undo_journal.record_undo_state(log_file, started, 0, modified, "succeeded")


def test_undo_journal_rejects_oversized_write(tmp_path):
    """An oversized journal update must not be published."""

    log_file = tmp_path / "rapid_response_test.json"
    journal = undo_journal.journal_path(log_file)

    entry = {
        "type": "lock_user",
        "undo": ["usermod", "-U", "testuser"],
    }

    state = {
        "version": 1,
        "source_sha256": "a" * 64,
        "attempts": {
            str(index): {
                "status": "started",
                "action_sha256": "b" * 64,
            }
            for index in range(40_000)
        },
    }

    with pytest.raises(ValueError, match="exceeds"):
        undo_journal.record_undo_state(
            log_file,
            state,
            40_000,
            entry,
            "started",
        )

    assert not journal.exists()


def test_oversized_update_preserves_existing_journal(tmp_path):
    """Reject oversized updates without changing durable recovery state."""

    log_file = tmp_path / "rapid_response_test.json"
    journal = undo_journal.journal_path(log_file)

    original = {
        "version": 1,
        "source_sha256": "a" * 64,
        "attempts": {},
    }

    undo_journal._write_undo_state(journal, original)
    original_bytes = journal.read_bytes()

    oversized = {
        **original,
        "attempts": {
            str(index): {
                "status": "started",
                "action_sha256": "b" * 64,
            }
            for index in range(40_000)
        },
    }

    entry = {
        "type": "lock_user",
        "undo": ["usermod", "-U", "testuser"],
    }

    with pytest.raises(ValueError, match="exceeds"):
        undo_journal.record_undo_state(
            log_file,
            oversized,
            40_000,
            entry,
            "started",
        )

    assert journal.read_bytes() == original_bytes
