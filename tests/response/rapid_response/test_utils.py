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
