"""Non-root audit-log-to-recovery integration tests."""

import hashlib
import json
from unittest.mock import Mock

from erislite.response.rapid_response import undo, undo_journal, utils
from erislite.security.safe_io import write_private_json


def test_audit_log_discovery_recovery_and_replay_protection(monkeypatch, tmp_path):
    # Isolate the complete workflow from real response logs.
    monkeypatch.setattr(utils, "LOG_DIR", tmp_path)
    monkeypatch.setattr(undo, "LOG_DIR", tmp_path)

    # Generate a log path through the application helper.
    log_file = utils.log_path()
    assert log_file.parent == tmp_path
    assert log_file.name.startswith("rapid_response_")

    # Simulate an audit record from a completed response.
    record = {
        "timestamp": "2026-12-02 17:00:00",
        "actions": [
            {
                "type": "lock_user",
                "status": "succeeded",
                "data": {"username": "testuser"},
                "undo": ["usermod", "-U", "testuser"],
            }
        ],
    }

    write_private_json(log_file, record, mode=0o600)
    assert log_file.is_file()

    # Simulate the operator selecting the first log
    # and approving its recovery.
    monkeypatch.setattr(undo, "clear_screen", lambda: None)
    monkeypatch.setattr(undo, "pause_return", lambda: None)
    monkeypatch.setattr(undo.Prompt, "ask", lambda *args, **kwargs: "1")
    monkeypatch.setattr(undo.Confirm, "ask", lambda *args, **kwargs: True)

    # No real containment or recovery commands are executed.
    execute = Mock(return_value=(True, "Simulated recovery"))
    monkeypatch.setattr(undo, "_execute_undo", execute)

    # First recovery session.
    undo.select_and_undo()
    execute.assert_called_once()

    # Verify the durable recovery journal.
    journal = undo_journal.journal_path(log_file)
    assert journal.is_file()

    state = json.loads(journal.read_text())
    assert state["version"] == 1
    assert state["source_sha256"] == hashlib.sha256(log_file.read_bytes()).hexdigest()
    assert state["attempts"]["0"]["status"] == "succeeded"

    # Reopen the recovery menu and select the same log.
    undo.select_and_undo()

    # Previously completed recovery must not execute again.
    execute.assert_called_once()


def test_interrupted_recovery_blocks_replay(monkeypatch, tmp_path):
    """An interrupted undo must not execute again automatically."""
    import pytest

    monkeypatch.setattr(utils, "LOG_DIR", tmp_path)
    monkeypatch.setattr(undo, "LOG_DIR", tmp_path)

    log_file = utils.log_path()

    write_private_json(
        log_file,
        {
            "timestamp": "2026-12-02 17:00:00",
            "actions": [
                {
                    "type": "lock_user",
                    "status": "succeeded",
                    "data": {"username": "testuser"},
                    "undo": ["usermod", "-U", "testuser"],
                }
            ],
        },
        mode=0o600,
    )

    monkeypatch.setattr(undo, "clear_screen", lambda: None)
    monkeypatch.setattr(undo, "pause_return", lambda: None)
    monkeypatch.setattr(undo.Prompt, "ask", lambda *args, **kwargs: "1")
    monkeypatch.setattr(undo.Confirm, "ask", lambda *args, **kwargs: True)

    execute = Mock(side_effect=KeyboardInterrupt())
    monkeypatch.setattr(undo, "_execute_undo", execute)

    # Simulate interruption during the recovery operation.
    with pytest.raises(KeyboardInterrupt):
        undo.select_and_undo()

    execute.assert_called_once()

    # Intent should already be durable.
    journal = undo_journal.journal_path(log_file)
    state = json.loads(journal.read_text())

    assert state["attempts"]["0"]["status"] == "started"

    # Simulate restarting ErisLITE and reopening recovery.
    execute.reset_mock()
    execute.side_effect = None
    execute.return_value = (True, "Simulated recovery")

    undo.select_and_undo()

    # The interrupted operation must not replay.
    execute.assert_not_called()


def test_corrupted_journal_blocks_recovery_from_menu(monkeypatch, tmp_path):
    """Corrupted persistent recovery state must block further execution."""
    monkeypatch.setattr(utils, "LOG_DIR", tmp_path)
    monkeypatch.setattr(undo, "LOG_DIR", tmp_path)

    log_file = utils.log_path()
    write_private_json(
        log_file,
        {
            "timestamp": "2026-12-02 17:00:00",
            "actions": [
                {
                    "type": "lock_user",
                    "status": "succeeded",
                    "data": {"username": "testuser"},
                    "undo": ["usermod", "-U", "testuser"],
                }
            ],
        },
        mode=0o600,
    )

    monkeypatch.setattr(undo, "clear_screen", lambda: None)
    monkeypatch.setattr(undo, "pause_return", lambda: None)
    monkeypatch.setattr(undo.Prompt, "ask", lambda *args, **kwargs: "1")
    monkeypatch.setattr(undo.Confirm, "ask", lambda *args, **kwargs: True)

    execute = Mock(return_value=(True, "Simulated recovery"))
    monkeypatch.setattr(undo, "_execute_undo", execute)

    # Establish a legitimate recovery session and durable journal.
    undo.select_and_undo()
    execute.assert_called_once()

    journal = undo_journal.journal_path(log_file)
    assert journal.is_file()

    # Corrupt the existing journal while preserving its file permissions.
    journal.write_text('{"version": 1, "attempts": "corrupted"}')

    # A second recovery session must refuse execution.
    execute.reset_mock()
    printed = Mock()
    monkeypatch.setattr(undo.console, "print", printed)

    undo.select_and_undo()

    execute.assert_not_called()
    assert any(
        "Could not safely read recovery records" in str(call) for call in printed.call_args_list
    )
