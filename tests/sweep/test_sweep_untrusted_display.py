"""Sweep, report and SOC screens must show hostile host data literally."""

import io
import json
import re

import pytest
from rich.console import Console

from erislite.sweep import soc_mode, threat_sweep, viewer
from erislite.ui.menus import security_menu

HOSTILE = "[/x][conceal]\x1b[2m"
SHOWN = "[/x][conceal]\\x1b[2m"

PROFILE = {"hostname": "test-host", "role": HOSTILE, "analyst_id": HOSTILE}
RESULTS = {"hosts": {"status": "warning", "details": [HOSTILE], "tags": [HOSTILE]}}
CHANGES = {
    "new": [f"hosts:{HOSTILE}"],
    "changed": [f"hosts:{HOSTILE}"],
    "persisting": [f"hosts:{HOSTILE}"],
    "resolved": [f"hosts:{HOSTILE}"],
}


def _capture(monkeypatch, module):
    output = io.StringIO()
    monkeypatch.setattr(module, "console", Console(file=output, width=400))
    monkeypatch.setattr(module, "clear_screen", lambda: None)
    monkeypatch.setattr(module, "pause_return", lambda: None)
    return output


def _assert_literal(output, count):
    shown = output.getvalue()

    assert "\x1b" not in shown
    assert shown.count(SHOWN) >= count


@pytest.fixture
def saved_sweep(monkeypatch, tmp_path):
    data = {
        "timestamp": "2026-12-29T12:00:00",
        "profile": HOSTILE,
        "results": RESULTS,
        "changes": CHANGES,
        "tags": [HOSTILE],
    }
    (tmp_path / "sweep_log_1.json").write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(viewer, "SWEEP_LOG_DIR", tmp_path)
    monkeypatch.setattr(viewer, "USER_SWEEP_LOG_DIR", tmp_path / "none")
    return data


def test_threat_sweep_results_are_literal(monkeypatch):
    output = _capture(monkeypatch, threat_sweep)

    threat_sweep._render_header(PROFILE, "standard")
    threat_sweep._display_results(
        RESULTS,
        "standard",
        PROFILE,
        CHANGES,
        comparison_available=True,
        intelligence_findings=[],
        intelligence_errors=[HOSTILE],
    )

    # role, analyst, detail, priority, four change rows, tag, intelligence error
    _assert_literal(output, 10)


def test_sweep_is_saved_when_display_crashes(monkeypatch):
    saved = []

    def broken_display(*args, **kwargs):
        raise RuntimeError("display failed")

    monkeypatch.setattr(threat_sweep, "SWEEP_CHECKS", {})
    monkeypatch.setattr(threat_sweep, "clear_screen", lambda: None)
    monkeypatch.setattr(threat_sweep, "pause_return", lambda: None)
    monkeypatch.setattr(
        threat_sweep,
        "run_listener_intelligence_check",
        lambda hostname: ({"status": "ok", "details": [], "tags": []}, [], None),
    )
    monkeypatch.setattr(threat_sweep, "_load_previous_comparable_sweep", lambda *args: None)
    monkeypatch.setattr(threat_sweep, "_display_results", broken_display)
    monkeypatch.setattr(threat_sweep, "_save_sweep", lambda *args: saved.append(args))

    with pytest.raises(RuntimeError, match="display failed"):
        threat_sweep.run_sweep({"hostname": "test-host", "role": "server"}, "quick")

    assert len(saved) == 1


def test_recent_sweeps_are_literal(monkeypatch, saved_sweep):
    output = _capture(monkeypatch, viewer)

    viewer.show_recent_sweeps()

    _assert_literal(output, 2)


def test_full_report_is_literal(monkeypatch, saved_sweep):
    output = _capture(monkeypatch, viewer)
    monkeypatch.setattr(viewer, "prompt_option", lambda: "1")

    viewer.view_full_report()

    # profile twice, tags, priority, four change rows, module detail
    _assert_literal(output, 9)


@pytest.mark.parametrize("choice", ["", "x", "-1", "2", "²"])
def test_full_report_rejects_invalid_selection(monkeypatch, choice):
    output = _capture(monkeypatch, viewer)
    log = {"timestamp": "now", "profile": "quick", "results": {}, "priorities": []}
    monkeypatch.setattr(viewer, "load_sweep_logs", lambda limit: [("now", log, "log.json")])
    monkeypatch.setattr(viewer, "prompt_option", lambda: choice)

    viewer.view_full_report()

    assert "Invalid selection." in output.getvalue()
    assert "Sweep Metadata" not in output.getvalue()


def test_last_sweep_panel_is_literal(monkeypatch, saved_sweep):
    output = _capture(monkeypatch, security_menu)

    security_menu._render_last_sweep(saved_sweep)

    _assert_literal(output, 2)


@pytest.mark.parametrize("choice, count", [("1", 4), ("2", 2), ("3", 1)])
def test_soc_mode_details_are_literal(monkeypatch, choice, count):
    output = _capture(monkeypatch, soc_mode)
    parsed = soc_mode.parse_logs([])

    for key in (
        "root_ssh_details",
        "su_to_root_details",
        "sudo_to_root_details",
        "sudo_root_session_details",
        "ssh_success_raw",
        "sudo_details",
    ):
        parsed[key] = [HOSTILE]

    monkeypatch.setattr(
        soc_mode,
        "collect_auth_logs",
        lambda: {"source": "journalctl", "available": True, "lines": []},
    )
    monkeypatch.setattr(soc_mode, "collect_warning_logs", lambda: [])
    monkeypatch.setattr(soc_mode, "parse_logs", lambda lines: parsed)
    monkeypatch.setattr(
        soc_mode,
        "get_current_privilege_state",
        lambda: {"euid": 0, "is_root": True, "sudo_user": HOSTILE, "elevated_via_sudo": True},
    )
    monkeypatch.setattr(soc_mode, "discount_current_sudo_session", lambda data, privilege: data)
    monkeypatch.setattr(
        soc_mode,
        "load_latest_sweep_summary",
        lambda: {
            "timestamp": "now",
            "profile": "quick",
            "risk_score": 1,
            "risk_max": 2,
            "risk_percent": 50,
            "new": [f"hosts:{HOSTILE}"],
            "persisting": [],
            "resolved": [],
        },
    )
    monkeypatch.setattr(soc_mode, "prompt_option", lambda: choice)

    soc_mode.interactive_soc_mode()

    # Two extra for the sudo user in the summary table and attention panel.
    _assert_literal(output, count + 2)


def test_soc_mode_keeps_brackets_in_an_ordinary_sudo_command(monkeypatch):
    command = "mar : USER=root ; COMMAND=/usr/bin/grep [a-z] /etc/hosts"
    rendered = soc_mode._detail_lines([command])

    output = _capture(monkeypatch, soc_mode)
    soc_mode.console.print("\n".join(rendered))

    assert re.sub(r"\s+", " ", output.getvalue()).strip() == command
