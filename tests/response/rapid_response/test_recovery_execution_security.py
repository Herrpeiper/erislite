"""Security regression tests for Rapid Response recovery execution."""

import os
from unittest.mock import Mock

import pytest

from erislite.response.rapid_response import undo


@pytest.mark.parametrize(
    "replacement",
    ["world_writable", "hardlinked"],
)
def test_recovery_rejects_log_replaced_after_validation(tmp_path, monkeypatch, replacement):
    """Validate the opened log rather than only its original path."""

    log = tmp_path / "rapid_response_test.json"
    log.write_text('{"actions": []}')
    log.chmod(0o600)

    original_check = undo._log_is_trusted
    replaced = False

    def replace_after_validation(path):
        nonlocal replaced

        result = original_check(path)

        if result[0] and not replaced:
            path.unlink()
            path.write_text('{"actions": []}')
            path.chmod(0o600)

            if replacement == "world_writable":
                path.chmod(0o666)

            elif replacement == "hardlinked":
                os.link(
                    path,
                    tmp_path / "second_link.json",
                )

            replaced = True

        return result

    monkeypatch.setattr(
        undo,
        "_log_is_trusted",
        replace_after_validation,
    )

    load_state = Mock(return_value={"attempts": {}})
    execute = Mock()

    monkeypatch.setattr(
        undo.undo_journal,
        "load_undo_state",
        load_state,
    )
    monkeypatch.setattr(undo, "_execute_undo", execute)

    undo._run_undo_locked(log, new_lock=True)

    assert replaced
    execute.assert_not_called()
    load_state.assert_not_called()


def test_recovery_rejects_oversized_response_log(tmp_path, monkeypatch):
    """Reject oversized logs before initializing recovery state."""

    log = tmp_path / "rapid_response_oversized.json"

    log.write_bytes(b'{"actions": []}' + b" " * (4 * 1024 * 1024))
    log.chmod(0o600)

    load_state = Mock(return_value={"attempts": {}})
    execute = Mock()

    monkeypatch.setattr(
        undo.undo_journal,
        "load_undo_state",
        load_state,
    )
    monkeypatch.setattr(undo, "_execute_undo", execute)

    undo._run_undo_locked(log, new_lock=True)

    execute.assert_not_called()
    load_state.assert_not_called()


@pytest.mark.parametrize("mode", [0o600, 0o644])
def test_recovery_accepts_trusted_response_log(tmp_path, monkeypatch, mode):
    """Preserve compatibility with legitimate response logs."""

    import hashlib

    log = tmp_path / "rapid_response_valid.json"
    payload = b'{"actions": []}'

    log.write_bytes(payload)
    log.chmod(mode)

    load_state = Mock(return_value={"attempts": {}})
    execute = Mock()

    monkeypatch.setattr(
        undo.undo_journal,
        "load_undo_state",
        load_state,
    )
    monkeypatch.setattr(undo, "_execute_undo", execute)

    undo._run_undo_locked(log, new_lock=True)

    load_state.assert_called_once_with(
        log,
        hashlib.sha256(payload).hexdigest(),
        new_lock=True,
    )
    execute.assert_not_called()


@pytest.mark.parametrize(
    ("extra_bytes", "accepted"),
    [(0, True), (1, False)],
)
def test_recovery_response_log_size_boundary(tmp_path, monkeypatch, extra_bytes, accepted):
    """Enforce the response log size limit precisely."""

    import hashlib

    log = tmp_path / "rapid_response_boundary.json"

    limit = undo.MAX_RESPONSE_LOG_BYTES
    document = b'{"actions": []}'

    payload = document + b" " * (limit + extra_bytes - len(document))

    log.write_bytes(payload)
    log.chmod(0o600)

    load_state = Mock(return_value={"attempts": {}})
    execute = Mock()

    monkeypatch.setattr(
        undo.undo_journal,
        "load_undo_state",
        load_state,
    )
    monkeypatch.setattr(undo, "_execute_undo", execute)

    undo._run_undo_locked(log, new_lock=True)

    if accepted:
        load_state.assert_called_once_with(
            log,
            hashlib.sha256(payload).hexdigest(),
            new_lock=True,
        )
    else:
        load_state.assert_not_called()

    execute.assert_not_called()
