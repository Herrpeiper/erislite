"""Security regression tests for Rapid Response recovery locks."""

import fcntl

import pytest

from erislite.response.rapid_response import undo_journal


@pytest.mark.parametrize(
    "replacement",
    ["lock", "directory"],
)
def test_recovery_lock_replacement_is_rejected(tmp_path, monkeypatch, replacement):
    """Reject recovery paths replaced during lock acquisition."""

    log_dir = tmp_path / "logs"
    log_dir.mkdir(mode=0o700)

    log = log_dir / "rapid_response_test.json"
    log.write_text('{"actions": []}')
    log.chmod(0o600)

    lock = log_dir / f".{log.name}.undo.lock"

    original_flock = fcntl.flock
    replaced = False
    entered = False

    def replacing_flock(fd, operation):
        nonlocal replaced

        result = original_flock(fd, operation)

        if not replaced:
            if replacement == "lock":
                displaced = lock.with_name("displaced.undo.lock")
                lock.rename(displaced)
                lock.touch(mode=0o600)

            elif replacement == "directory":
                displaced = tmp_path / "displaced_logs"
                log_dir.rename(displaced)
                log_dir.mkdir(mode=0o700)

            replaced = True

        return result

    monkeypatch.setattr(
        undo_journal.fcntl,
        "flock",
        replacing_flock,
    )

    with pytest.raises((OSError, ValueError)):
        with undo_journal.exclusive_undo_lock(log):
            entered = True

    assert replaced
    assert not entered


def test_recovery_lock_can_be_reacquired(tmp_path):
    """Preserve the persistent lock across recovery sessions."""

    log = tmp_path / "rapid_response_test.json"
    log.write_text('{"actions": []}')
    log.chmod(0o600)

    lock = tmp_path / f".{log.name}.undo.lock"

    with undo_journal.exclusive_undo_lock(log) as created:
        assert created is True
        original = lock.stat()

    assert lock.exists()

    with undo_journal.exclusive_undo_lock(log) as created:
        assert created is False
        current = lock.stat()

        assert (original.st_dev, original.st_ino) == (
            current.st_dev,
            current.st_ino,
        )


def test_concurrent_recovery_lock_is_rejected(tmp_path):
    """Reject a second recovery session while the lock is held."""

    log = tmp_path / "rapid_response_test.json"
    log.write_text('{"actions": []}')
    log.chmod(0o600)

    with undo_journal.exclusive_undo_lock(log):
        with pytest.raises(
            ValueError,
            match="Another undo session",
        ):
            with undo_journal.exclusive_undo_lock(log):
                pytest.fail("Concurrent recovery lock acquired")

    # The rejected acquisition must not invalidate the lock.
    with undo_journal.exclusive_undo_lock(log) as created:
        assert created is False


@pytest.mark.parametrize("mode", [0o644, 0o660, 0o666])
def test_recovery_lock_permission_change_is_rejected(tmp_path, monkeypatch, mode):
    """Reject permissions changed during lock acquisition."""

    log = tmp_path / "rapid_response_test.json"
    log.write_text('{"actions": []}')
    log.chmod(0o600)

    lock = tmp_path / f".{log.name}.undo.lock"

    original_flock = fcntl.flock
    changed = False

    def changing_flock(fd, operation):
        nonlocal changed

        result = original_flock(fd, operation)

        lock.chmod(mode)
        changed = True

        return result

    monkeypatch.setattr(
        undo_journal.fcntl,
        "flock",
        changing_flock,
    )

    with pytest.raises(
        ValueError,
        match="Recovery lock has unsafe",
    ):
        with undo_journal.exclusive_undo_lock(log):
            pytest.fail("Unsafe recovery lock accepted")

    assert changed
    assert lock.stat().st_mode & 0o777 == mode
