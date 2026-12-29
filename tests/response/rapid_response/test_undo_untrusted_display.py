"""Undo must show untrusted recovery data literally, before and after it runs."""

import io
from contextlib import nullcontext

import pytest
from rich.console import Console

from erislite.response.rapid_response import undo

HOSTILE = "[conceal]job [/x] \x1b[2J"
SHOWN = "[conceal]job [/x] \\x1b[2J"


@pytest.fixture
def session(monkeypatch, tmp_path):
    """Run undo against one entry whose destination contains hostile text."""
    output = io.StringIO()
    log = tmp_path / "rapid_response_test.json"
    entry = {
        "type": "remove_cron",
        "undo": {"type": "restore_file", "source": "/q/copy", "destination": HOSTILE},
    }
    log.write_text(undo.json.dumps({"actions": [entry]}), encoding="utf-8")
    log.chmod(0o600)

    recorded = []

    def record(log_file, state, index, item, status):
        recorded.append(status)
        return state

    monkeypatch.setattr(undo, "console", Console(file=output, width=300))
    monkeypatch.setattr(undo, "clear_screen", lambda: None)
    monkeypatch.setattr(undo, "pause_return", lambda: None)
    monkeypatch.setattr(undo, "_is_undo_eligible", lambda item: True)
    monkeypatch.setattr(undo, "_execute_undo", lambda item: (True, ""))
    monkeypatch.setattr(undo.Confirm, "ask", lambda *args, **kwargs: True)
    monkeypatch.setattr(undo.undo_journal, "exclusive_undo_lock", lambda path: nullcontext(True))
    monkeypatch.setattr(
        undo.undo_journal, "load_undo_state", lambda *args, **kwargs: {"attempts": {}}
    )
    monkeypatch.setattr(undo.undo_journal, "validate_undo_state_actions", lambda *args: None)
    monkeypatch.setattr(undo.undo_journal, "record_undo_state", record)

    return log, output, recorded


def _raise(message):
    def fail(*args, **kwargs):
        raise OSError(message)

    return fail


def test_undo_shows_destination_before_confirming_and_after_running(session):
    log, output, recorded = session

    undo.run_undo(log)

    assert output.getvalue().count(SHOWN) == 2
    assert "Undone:" in output.getvalue()
    assert "\x1b" not in output.getvalue()
    assert recorded == ["started", "succeeded"]


def test_failed_undo_shows_detail_literally(monkeypatch, session):
    log, output, recorded = session
    monkeypatch.setattr(undo, "_execute_undo", lambda item: (False, f"detail {HOSTILE}"))

    undo.run_undo(log)

    assert f"detail {SHOWN}" in output.getvalue()
    assert "Remaining undo operations halted." in output.getvalue()
    assert recorded == ["started", "requires_review"]


@pytest.mark.parametrize(
    "target, expected",
    [
        ("_execute_undo", "Undo outcome requires review:"),
        ("undo_journal.record_undo_state", "Undo intent could not be persisted:"),
        ("undo_journal.load_undo_state", "Could not safely read recovery records:"),
        ("undo_journal.exclusive_undo_lock", "Refusing unsafe recovery session:"),
    ],
)
def test_undo_errors_are_shown_literally(monkeypatch, session, target, expected):
    log, output, _ = session
    owner, _, name = target.rpartition(".")
    monkeypatch.setattr(getattr(undo, owner) if owner else undo, name, _raise(HOSTILE))

    undo.run_undo(log)

    assert expected in output.getvalue()
    assert SHOWN in output.getvalue()


def test_untrusted_log_reason_is_shown_literally(monkeypatch, session):
    log, output, _ = session
    monkeypatch.setattr(undo, "_log_is_trusted", lambda path: (False, HOSTILE))

    undo.run_undo(log)

    assert SHOWN in output.getvalue()
