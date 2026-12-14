# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       test_reconciliation_menu.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2026-12-14
# Last Updated: 2026-12-14
# Description:  Quarantine reconciliation operator security tests.
# ---------------------------------------------------------------------------

from __future__ import annotations

import pytest

from erislite.response.rapid_response import menu
from erislite.response.rapid_response.reconciliation import (
    ReconciliationFinding,
)


@pytest.fixture
def operator(monkeypatch):
    monkeypatch.setattr(menu, "get_os", lambda: "Linux")
    monkeypatch.setattr(menu.os, "geteuid", lambda: 0)
    monkeypatch.setattr(menu, "clear_screen", lambda: None)
    monkeypatch.setattr(menu, "_header", lambda *a: None)
    monkeypatch.setattr(menu, "pause_return", lambda: None)

    def forbidden(*args, **kwargs):
        pytest.fail("Reconciliation invoked a destructive or write operation")

    for name in (
        "execute_action",
        "select_and_undo",
        "write_private_json",
        "log_path",
    ):
        monkeypatch.setattr(menu, name, forbidden)

    monkeypatch.setattr(menu.Confirm, "ask", forbidden)


@pytest.mark.parametrize(
    "platform,euid",
    [
        ("Windows", 0),
        ("Darwin", 0),
        ("Linux", 1000),
    ],
)
def test_reconciliation_refuses_unsupported_operator(
    monkeypatch,
    operator,
    platform,
    euid,
):
    monkeypatch.setattr(menu, "get_os", lambda: platform)
    monkeypatch.setattr(menu.os, "geteuid", lambda: euid)

    def forbidden():
        pytest.fail("Unauthorized reconciliation was attempted")

    monkeypatch.setattr(
        menu,
        "reconcile_quarantine",
        forbidden,
    )

    menu.run_quarantine_reconciliation()


def test_reconciliation_empty_storage(
    monkeypatch,
    operator,
    capsys,
):
    monkeypatch.setattr(
        menu,
        "reconcile_quarantine",
        lambda: [],
    )

    menu.run_quarantine_reconciliation()

    output = capsys.readouterr().out

    assert "No quarantine artifacts discovered" in output


@pytest.mark.parametrize(
    "error",
    [
        FileNotFoundError("Missing storage"),
        PermissionError("Permission denied"),
        OSError("Unsafe artifact"),
        ValueError("Invalid directory"),
    ],
)
def test_reconciliation_handles_inspection_failure(
    monkeypatch,
    operator,
    capsys,
    error,
):
    def fail():
        raise error

    monkeypatch.setattr(
        menu,
        "reconcile_quarantine",
        fail,
    )

    menu.run_quarantine_reconciliation()

    output = " ".join(capsys.readouterr().out.lower().split())

    assert "inspection could not be completed" in output or "reconciliation failed" in output


def test_reconciliation_passes_findings_to_display(
    monkeypatch,
    operator,
):
    findings = [
        ReconciliationFinding(
            artifact="job.recovery.json",
            classification="consistent",
            reason="Backup digest matched",
            manifest_status="contained",
            source="/etc/cron.d/job",
            source_status="absent",
            integrity_verified=True,
        )
    ]

    displayed = []

    monkeypatch.setattr(
        menu,
        "reconcile_quarantine",
        lambda: findings,
    )

    monkeypatch.setattr(
        menu,
        "_show_reconciliation",
        lambda result: displayed.extend(result),
    )

    menu.run_quarantine_reconciliation()

    assert displayed == findings
    assert displayed[0].requires_review is True


@pytest.mark.parametrize(
    "value",
    [
        "[bold red]Injected[/]",
        "\x1b[31mInjected",
        "\x1b]0;Injected\x07",
        "job\nforged output",
        "job\rforged output",
        "job\tforged output",
        "job\u202eforged",
    ],
)
def test_reconciliation_text_is_literal(value):
    result = menu._reconciliation_text(value)

    assert result.spans == []
    assert all(char.isprintable() for char in result.plain)

    if value.isprintable():
        assert result.plain == value


def test_reconciliation_menu_option(
    monkeypatch,
    operator,
):
    choices = iter(["4", "0"])
    invoked = []

    monkeypatch.setattr(
        menu,
        "prompt_option",
        lambda: next(choices),
    )

    monkeypatch.setattr(
        menu,
        "run_quarantine_reconciliation",
        lambda: invoked.append("reconciliation"),
    )

    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected containment dispatch")

    monkeypatch.setattr(
        menu,
        "run_rapid_response",
        forbidden,
    )

    menu.run_rapid_response_menu()

    assert invoked == ["reconciliation"]
