"""Security regression tests for competition response policy."""

from unittest.mock import Mock

import pytest

from erislite.response.rapid_response import actions
from erislite.response.rapid_response.policy import (
    ResponseMode,
    policy_allows_action,
)


@pytest.mark.parametrize(
    "action_type,expected",
    [
        ("block_ip", True),
        ("remove_cron", True),
        ("kill_process", False),
        ("lock_user", False),
        ("unknown_action", False),
        ("", False),
    ],
)
def test_competition_policy_allowlist(action_type, expected):
    """Permit only explicitly supported competition actions."""

    assert (
        policy_allows_action(
            action_type,
            ResponseMode.COMPETITION_SAFE,
        )
        is expected
    )


@pytest.mark.parametrize(
    "mode",
    [
        None,
        True,
        False,
        "standard",
        "competition_safe",
        "unknown",
    ],
)
def test_invalid_mode_refuses_authorization(mode):
    """Require a recognized execution mode."""

    assert policy_allows_action("block_ip", mode) is False


@pytest.mark.parametrize(
    "action_type",
    [
        "kill_process",
        "lock_user",
        "future_action",
    ],
)
def test_dispatcher_enforces_competition_policy(
    monkeypatch,
    action_type,
):
    """Refuse restricted actions before their handlers execute."""

    handler = Mock(return_value=True)

    monkeypatch.setitem(
        actions._HANDLERS,
        action_type,
        handler,
    )

    log = []

    success = actions.execute_action(
        {
            "type": action_type,
            "data": {},
        },
        log,
        mode=ResponseMode.COMPETITION_SAFE,
    )

    assert success is False

    handler.assert_not_called()

    assert len(log) == 1
    assert log[0]["status"] == "failed"
    assert log[0]["undo"] is None
    assert "response policy" in log[0]["result"].lower()


@pytest.mark.parametrize(
    "action_type",
    [
        "block_ip",
        "remove_cron",
    ],
)
def test_dispatcher_permits_competition_actions(
    monkeypatch,
    action_type,
):
    """Pass permitted actions to their existing handlers."""

    handler = Mock(return_value=True)

    monkeypatch.setitem(
        actions._HANDLERS,
        action_type,
        handler,
    )

    log = []

    success = actions.execute_action(
        {
            "type": action_type,
            "data": {},
        },
        log,
        mode=ResponseMode.COMPETITION_SAFE,
    )

    assert success is True

    handler.assert_called_once()

    assert len(log) == 1
    assert log[0]["status"] == "succeeded"


@pytest.mark.parametrize(
    "action_type",
    [
        "kill_process",
        "lock_user",
        "block_ip",
        "remove_cron",
    ],
)
def test_standard_dispatcher_preserves_existing_behavior(
    monkeypatch,
    action_type,
):
    """Preserve compatibility with standard response execution."""

    handler = Mock(return_value=True)

    monkeypatch.setitem(
        actions._HANDLERS,
        action_type,
        handler,
    )

    log = []

    success = actions.execute_action(
        {
            "type": action_type,
            "data": {},
        },
        log,
    )

    assert success is True
    handler.assert_called_once()
    assert log[0]["status"] == "succeeded"


def test_dispatcher_refuses_invalid_execution_mode(monkeypatch):
    """Reject invalid modes before invoking containment handlers."""

    handler = Mock(return_value=True)

    monkeypatch.setitem(
        actions._HANDLERS,
        "block_ip",
        handler,
    )

    log = []

    success = actions.execute_action(
        {
            "type": "block_ip",
            "data": {},
        },
        log,
        mode="invalid",
    )

    assert success is False

    handler.assert_not_called()

    assert len(log) == 1
    assert log[0]["status"] == "failed"
    assert log[0]["undo"] is None
