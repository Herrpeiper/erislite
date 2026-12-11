# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       theme.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2025-06-01
# Last Updated: 2026-12-11
# Description:  Centralized terminal theme, status indicators, and presentation
#               constants.
# ---------------------------------------------------------------------------

"""
Centralized ErisLITE terminal presentation definitions.

Provides shared Rich styles, status indicators, security finding
presentation, inspection coverage indicators, and incident response
presentation constants.
"""

from rich.theme import Theme

# ---------------------------------------------------------------------------
# Terminal theme
# ---------------------------------------------------------------------------

ERISLITE_THEME = Theme(
    {
        # General
        "primary": "bold cyan",
        "secondary": "cyan",
        "muted": "grey62",
        "dim": "grey50",
        # General status
        "success": "green",
        "info": "cyan",
        "warning": "yellow",
        "danger": "red",
        "critical": "bold red",
        "error": "red",
        "unknown": "grey62",
        "unsupported": "grey62",
        # User interface
        "header": "bold cyan",
        "title": "bold white",
        "subtitle": "cyan",
        "menu.key": "bold cyan",
        "menu.text": "white",
        "table.header": "bold cyan",
        "table.border": "grey50",
        "section.header": "bold cyan",
        "prompt": "bold cyan",
        "highlight": "bold white",
        # Security findings
        "finding.ok": "green",
        "finding.info": "cyan",
        "finding.warning": "yellow",
        "finding.error": "red",
        "finding.critical": "bold red",
        "finding.unknown": "grey62",
        "finding.unsupported": "grey62",
        # Finding severity
        "severity.informational": "cyan",
        "severity.low": "blue",
        "severity.medium": "yellow",
        "severity.high": "red",
        "severity.critical": "bold red",
        # Inspection coverage
        "coverage.complete": "green",
        "coverage.partial": "yellow",
        "coverage.failed": "red",
        "coverage.skipped": "grey62",
        "coverage.unsupported": "grey62",
        "coverage.unknown": "grey62",
        # Evidence presentation
        "evidence.label": "bold cyan",
        "evidence.value": "white",
        "evidence.path": "cyan",
        "evidence.command": "magenta",
        # Rapid Response
        "response.pending": "yellow",
        "response.running": "cyan",
        "response.success": "green",
        "response.failed": "red",
        "response.blocked": "bold red",
        "response.cancelled": "grey62",
        "response.reverted": "bold cyan",
        "response.confirmation": "bold yellow",
        "response.destructive": "bold red",
        "response.audit": "cyan",
    }
)


# ---------------------------------------------------------------------------
# Unicode status indicators
# ---------------------------------------------------------------------------

STATUS_ICONS = {
    "ok": "✔",
    "info": "ℹ",
    "warning": "⚠",
    "error": "✖",
    "critical": "‼",
    "unsupported": "—",
    "unknown": "?",
    "pending": "…",
    "running": "▶",
    "blocked": "⊘",
    "cancelled": "—",
    "reverted": "↶",
    "skipped": "–",
    "partial": "◐",
}


# ---------------------------------------------------------------------------
# ASCII status indicators
# ---------------------------------------------------------------------------

ASCII_STATUS_ICONS = {
    "ok": "[+]",
    "info": "[i]",
    "warning": "[!]",
    "error": "[X]",
    "critical": "[!!]",
    "unsupported": "[-]",
    "unknown": "[?]",
    "pending": "[...]",
    "running": "[>]",
    "blocked": "[#]",
    "cancelled": "[-]",
    "reverted": "[<]",
    "skipped": "[-]",
    "partial": "[~]",
}


# ---------------------------------------------------------------------------
# Human-readable status labels
# ---------------------------------------------------------------------------

STATUS_LABELS = {
    "ok": "OK",
    "info": "INFO",
    "warning": "WARNING",
    "error": "ERROR",
    "critical": "CRITICAL",
    "unsupported": "UNSUPPORTED",
    "unknown": "UNKNOWN",
    "pending": "PENDING",
    "running": "RUNNING",
    "blocked": "BLOCKED",
    "cancelled": "CANCELLED",
    "reverted": "REVERTED",
    "skipped": "SKIPPED",
    "partial": "PARTIAL",
}


# ---------------------------------------------------------------------------
# Status-to-style mappings
# ---------------------------------------------------------------------------

STATUS_STYLES = {
    "ok": "finding.ok",
    "info": "finding.info",
    "warning": "finding.warning",
    "error": "finding.error",
    "critical": "finding.critical",
    "unsupported": "muted",
    "unknown": "muted",
    "pending": "response.pending",
    "running": "response.running",
    "blocked": "response.blocked",
    "cancelled": "response.cancelled",
    "reverted": "response.reverted",
    "skipped": "coverage.skipped",
    "partial": "coverage.partial",
}


# ---------------------------------------------------------------------------
# Status presentation helpers
# ---------------------------------------------------------------------------


def get_status_icon(status: str, *, ascii_only: bool = False) -> str:
    """Return the icon associated with a status."""

    icons = ASCII_STATUS_ICONS if ascii_only else STATUS_ICONS

    return icons.get(
        status.strip().lower(),
        icons["unknown"],
    )


def get_status_label(status: str) -> str:
    """Return the human-readable label associated with a status."""

    return STATUS_LABELS.get(
        status.strip().lower(),
        STATUS_LABELS["unknown"],
    )


def get_status_style(status: str) -> str:
    """Return the Rich style associated with a status."""

    return STATUS_STYLES.get(
        status.strip().lower(),
        STATUS_STYLES["unknown"],
    )
