"""Regression tests for Rapid Response utility functions."""

import re
from datetime import datetime

from erislite.response.rapid_response import utils


def test_log_path_uses_configured_directory(monkeypatch, tmp_path):
    monkeypatch.setattr(utils, "LOG_DIR", tmp_path)

    result = utils.log_path()

    assert result.parent == tmp_path


def test_log_path_has_expected_filename_format():
    result = utils.log_path()

    assert re.fullmatch(
        r"rapid_response_\d{8}_\d{6}_\d{6}_[0-9a-f]{32}\.json",
        result.name,
    )


def test_log_path_is_unique_with_identical_timestamps(monkeypatch):
    class FixedDatetime:
        @staticmethod
        def now():
            return datetime(2026, 11, 30, 19, 30, 0)

    monkeypatch.setattr(utils, "datetime", FixedDatetime)

    paths = {utils.log_path() for _ in range(100)}

    assert len(paths) == 100


def test_log_path_remains_compatible_with_undo_discovery(monkeypatch, tmp_path):
    monkeypatch.setattr(utils, "LOG_DIR", tmp_path)

    path = utils.log_path()
    path.touch()

    assert path in list(tmp_path.glob("rapid_response_*.json"))


def test_run_cmd_preserves_normal_failure(monkeypatch):
    import subprocess

    monkeypatch.setattr(
        utils,
        "run_command",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args=["test"],
            returncode=1,
            stdout="",
            stderr="Command failed",
        ),
    )

    assert utils.run_cmd(["test"]) == (1, "", "Command failed")


def test_run_cmd_timeout_reports_uncertain_outcome(monkeypatch):
    import subprocess

    import pytest

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(
            cmd=["test"],
            timeout=10,
        )

    monkeypatch.setattr(utils, "run_command", timeout)

    with pytest.raises(utils.CommandOutcomeUncertain, match="timed out"):
        utils.run_cmd(["test"])


def test_run_cmd_unexpected_exception_reports_uncertain_outcome(
    monkeypatch,
):
    import pytest

    def fail(*args, **kwargs):
        raise RuntimeError("Simulated execution failure")

    monkeypatch.setattr(utils, "run_command", fail)

    with pytest.raises(utils.CommandOutcomeUncertain):
        utils.run_cmd(["test"])


def test_run_cmd_success_preserves_tuple_interface(monkeypatch):
    import subprocess

    monkeypatch.setattr(
        utils,
        "run_command",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args=["test"],
            returncode=0,
            stdout=" success\n",
            stderr="",
        ),
    )

    assert utils.run_cmd(["test"]) == (0, "success", "")
