# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       __init__.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      Unknown
# Last Updated: 2026-12-11
# Description:  Package initializer for Rapid Response and remediation
#               workflows.
# ---------------------------------------------------------------------------

from erislite.response.rapid_response.menu import (
    run_rapid_response,
    run_rapid_response_menu,
)

__all__ = [
    "run_rapid_response",
    "run_rapid_response_menu",
]
