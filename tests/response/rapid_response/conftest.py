"""Shared fixtures for Rapid Response regression tests."""

import hashlib

import pytest

from erislite.response.rapid_response import actions


@pytest.fixture
def cron_action_data():
    """Construct cron action data from the current source identity."""

    def build(path):
        info = path.lstat()
        parent = path.parent.stat()

        return {
            "path": str(path),
            "identity": list(actions._cron_source_identity(info)),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "parent_identity": [
                parent.st_dev,
                parent.st_ino,
            ],
        }

    return build
