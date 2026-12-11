# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       results.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2025-06-01
# Last Updated: 2026-12-11
# Description:  Shared structured result schema helpers.
# ---------------------------------------------------------------------------

"""
ErisLITE shared result schema helpers.
"""

from typing import Iterable, Optional

VALID_STATUSES = {
    "ok",
    "info",
    "review",
    "warning",
    "issue",
    "error",
    "unsupported",
}


def make_result(
    status: str,
    details: Optional[Iterable[str]] = None,
    tags: Optional[Iterable[str]] = None,
) -> dict:
    normalized_status = status.lower()

    if normalized_status not in VALID_STATUSES:
        raise ValueError(f"Invalid result status: {status}")

    return {
        "status": normalized_status,
        "details": list(details or []),
        "tags": list(tags or []),
    }


def validate_result(result: object) -> bool:
    if not isinstance(result, dict):
        return False

    if result.get("status") not in VALID_STATUSES:
        return False

    if not isinstance(result.get("details"), list):
        return False

    if not isinstance(result.get("tags"), list):
        return False

    return True
