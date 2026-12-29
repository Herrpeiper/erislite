"""Untrusted host data must never break or alter Rapid Response."""

import io

import pytest
from rich.console import Console
from rich.text import Text

import erislite.response.rapid_response.menu as menu
from erislite.response.rapid_response import actions
from erislite.ui.utils import safe_markup

HOSTILE_NAMES = ["[/x]", "[conceal]x", "\x1b[2Jx", "bad\udcffname"]


def _capture(monkeypatch, module):
    output = io.StringIO()
    monkeypatch.setattr(module, "console", Console(file=output, width=200))
    return output


def _hostile_process(name):
    return {"pid": 4242, "name": name, "exe": f"/tmp/{name}", "create_time": 100.0}


def _prepare_kill(monkeypatch, process):
    killed = []
    monkeypatch.setattr(actions, "_protected_pids", lambda: {0, 1})
    monkeypatch.setattr(actions, "process_identity", lambda pid: process)
    monkeypatch.setattr(actions, "_process_service_safety", lambda pid: (True, ""))
    monkeypatch.setattr(actions.os, "kill", lambda pid, sig: killed.append(pid))
    return killed


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_safe_markup_is_literal_and_printable(name):
    rendered = Text.from_markup(f"[red]{safe_markup(name)}[/]").plain

    assert rendered.isprintable()
    assert rendered.endswith(("[/x]", "[conceal]x", "[2Jx", "name"))


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_process_and_action_tables_show_hostile_names(monkeypatch, name):
    output = _capture(monkeypatch, menu)
    process = _hostile_process(name)

    menu._show_processes([process])
    menu._show_connections([{"laddr": "10.0.0.5:1", "raddr": "203.0.113.10:2", "proc": name}])
    menu._show_actions(actions.build_action_plan([process], [], [], []))

    shown = output.getvalue()

    assert "\x1b" not in shown
    assert shown.count(Text.from_markup(safe_markup(name)).plain) >= 4


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_kill_result_survives_hostile_name(monkeypatch, name):
    output = _capture(monkeypatch, actions)
    process = _hostile_process(name)
    killed = _prepare_kill(monkeypatch, process)
    log = []

    assert actions.execute_action({"type": "kill_process", "data": process}, log) is True
    assert killed == [4242]
    assert log[0]["status"] == "succeeded"
    assert log[0]["result"] == "Killed PID 4242"
    assert "Killed PID 4242" in output.getvalue()


def test_display_failure_does_not_change_action_outcome(monkeypatch):
    process = _hostile_process("x")
    killed = _prepare_kill(monkeypatch, process)
    log = []

    def broken_print(*args, **kwargs):
        raise OSError("terminal closed")

    monkeypatch.setattr(actions.console, "print", broken_print)

    assert actions.execute_action({"type": "kill_process", "data": process}, log) is True
    assert killed == [4242]
    assert log[0]["status"] == "succeeded"


def test_dry_run_completes_with_hostile_host_data(monkeypatch):
    output = _capture(monkeypatch, menu)
    monkeypatch.setattr(menu, "get_os", lambda: "Linux")
    monkeypatch.setattr(menu.os, "geteuid", lambda: 0)
    monkeypatch.setattr(menu, "clear_screen", lambda: None)
    monkeypatch.setattr(menu, "pause_return", lambda: None)
    monkeypatch.setattr(menu, "_establish_operator_identity", lambda dry_run: set())
    monkeypatch.setattr(menu, "suspicious_processes", lambda: [_hostile_process("[/x]")])
    monkeypatch.setattr(menu, "suspicious_connections", lambda **kwargs: ([], "error [/conn]"))
    monkeypatch.setattr(menu, "flagged_users", lambda: (["[/uid0]"], ["[/review]"], None))
    monkeypatch.setattr(
        menu,
        "writable_crons",
        lambda: (
            [
                {
                    "path": "/etc/cron.d/[conceal]job",
                    "identity": (),
                    "sha256": "",
                    "parent_identity": (),
                }
            ],
            ["error [/cron]"],
        ),
    )

    menu.run_rapid_response(dry_run=True)

    shown = output.getvalue()

    assert "Dry run complete" in shown

    for value in ("[/x]", "[/conn]", "[/uid0]", "[/review]", "[conceal]job", "[/cron]"):
        assert value in shown
