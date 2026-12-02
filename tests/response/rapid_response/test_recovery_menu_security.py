"""Security regression tests for Rapid Response log discovery."""

from unittest.mock import Mock

from erislite.response.rapid_response import undo


def test_recovery_menu_excludes_symlinked_logs(monkeypatch, tmp_path):
    """The recovery menu must not inspect symlinked log entries."""

    log_dir = tmp_path / "logs"
    log_dir.mkdir(mode=0o700)

    # Harmless test file outside the recovery directory.
    outside = tmp_path / "outside.json"
    outside.write_text('{"timestamp": "TEST ONLY"}')

    # A symlink that matches the recovery log filename pattern.
    link = log_dir / "rapid_response_20261202_test.json"
    link.symlink_to(outside)

    monkeypatch.setattr(undo, "LOG_DIR", log_dir)
    monkeypatch.setattr(undo, "clear_screen", lambda: None)
    monkeypatch.setattr(undo, "pause_return", lambda: None)

    prompt = Mock(return_value="0")
    monkeypatch.setattr(undo.Prompt, "ask", prompt)

    undo.select_and_undo()

    # An unsafe log must be excluded before presenting choices.
    prompt.assert_not_called()


def test_recovery_menu_rejects_log_swapped_after_validation(monkeypatch, tmp_path):
    """A file replaced after discovery must not supply menu metadata."""

    from io import StringIO

    from rich.console import Console

    log_dir = tmp_path / "logs"
    log_dir.mkdir(mode=0o700)

    log = log_dir / "rapid_response_20261202_swap.json"
    log.write_text('{"timestamp": "ORIGINAL"}')
    log.chmod(0o600)

    outside = tmp_path / "outside.json"
    outside.write_text('{"timestamp": "SWAPPED_TARGET"}')

    monkeypatch.setattr(undo, "LOG_DIR", log_dir)
    monkeypatch.setattr(undo, "clear_screen", lambda: None)
    monkeypatch.setattr(undo, "pause_return", lambda: None)
    monkeypatch.setattr(undo.Prompt, "ask", Mock(return_value="0"))

    output = StringIO()
    monkeypatch.setattr(
        undo,
        "console",
        Console(file=output, force_terminal=False, width=120),
    )

    original_check = undo._log_is_trusted
    swapped = False

    def swap_after_validation(path):
        nonlocal swapped

        result = original_check(path)

        if result[0] and not swapped:
            swapped = True
            path.unlink()
            path.symlink_to(outside)

        return result

    monkeypatch.setattr(
        undo,
        "_log_is_trusted",
        swap_after_validation,
    )

    undo.select_and_undo()

    assert swapped
    assert "SWAPPED_TARGET" not in output.getvalue()


def test_trusted_reader_accepts_private_regular_file(tmp_path):
    """A private regular file should remain readable."""
    from erislite.security.safe_io import read_trusted_regular_bytes

    path = tmp_path / "valid.json"
    path.write_bytes(b'{"timestamp": "VALID"}')
    path.chmod(0o600)

    result = read_trusted_regular_bytes(path, max_bytes=1024)

    assert result == b'{"timestamp": "VALID"}'


def test_trusted_reader_rejects_oversized_file(tmp_path):
    """Reject files exceeding the configured byte limit."""
    import pytest

    from erislite.security.safe_io import (
        UnsafePathError,
        read_trusted_regular_bytes,
    )

    path = tmp_path / "oversized.json"
    path.write_bytes(b"x" * 65)
    path.chmod(0o600)

    with pytest.raises(UnsafePathError):
        read_trusted_regular_bytes(path, max_bytes=64)


def test_trusted_reader_rejects_hardlinked_file(tmp_path):
    """Reject files with multiple hard links."""
    import os

    import pytest

    from erislite.security.safe_io import (
        UnsafePathError,
        read_trusted_regular_bytes,
    )

    path = tmp_path / "linked.json"
    path.write_bytes(b"{}")
    path.chmod(0o600)

    os.link(path, tmp_path / "second_link.json")

    with pytest.raises(UnsafePathError):
        read_trusted_regular_bytes(path, max_bytes=1024)


def test_trusted_reader_rejects_world_writable_file(tmp_path):
    """Reject files writable by other users."""
    import pytest

    from erislite.security.safe_io import (
        UnsafePathError,
        read_trusted_regular_bytes,
    )

    path = tmp_path / "unsafe.json"
    path.write_bytes(b"{}")
    path.chmod(0o666)

    with pytest.raises(UnsafePathError):
        read_trusted_regular_bytes(path, max_bytes=1024)
