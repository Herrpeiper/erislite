# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       policy.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2026-12-16
# Last Updated: 2026-12-21
# Description:  Execution policy for Rapid Response containment actions.
# ---------------------------------------------------------------------------

"""Execution policy for Rapid Response containment actions."""

from enum import Enum


class ResponseMode(str, Enum):
    """Supported Rapid Response execution modes."""

    STANDARD = "standard"
    COMPETITION_SAFE = "competition_safe"


COMPETITION_ALLOWED_ACTIONS = frozenset(
    {
        "block_ip",
        "remove_cron",
    }
)


def policy_allows_action(
    action_type: str,
    mode: ResponseMode,
) -> bool:
    """Determine whether the selected policy permits an action."""

    if not isinstance(action_type, str) or not action_type:
        return False

    if mode is ResponseMode.STANDARD:
        # Standard mode retains the dispatcher's existing handler
        # registration and action-specific validation requirements.
        return True

    if mode is ResponseMode.COMPETITION_SAFE:
        return action_type in COMPETITION_ALLOWED_ACTIONS

    # An invalid or unrecognized mode must not authorize execution.
    return False
