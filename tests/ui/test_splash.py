import io

import pytest
from rich.console import Console

from erislite.ui import splash


def test_firewall_display_uses_detected_backend(monkeypatch):
    monkeypatch.setattr(
        splash,
        "run_firewall_check",
        lambda silent=True: {
            "status": "ok",
            "details": ["UFW is active"],
            "tags": [],
        },
    )

    assert splash.get_firewall_display() == "UFW"


def test_firewall_display_handles_no_backend(monkeypatch):
    monkeypatch.setattr(
        splash,
        "run_firewall_check",
        lambda silent=True: {
            "status": "warning",
            "details": ["No supported active firewall was detected"],
            "tags": ["firewall_disabled"],
        },
    )

    assert splash.get_firewall_display() == "None detected"


def test_firewall_display_handles_nftables(monkeypatch):
    monkeypatch.setattr(
        splash,
        "run_firewall_check",
        lambda silent=True: {
            "status": "ok",
            "details": ["nftables ruleset detected"],
            "tags": [],
        },
    )

    assert splash.get_firewall_display() == "nftables"


def test_firewall_display_handles_inspection_failure(monkeypatch):
    monkeypatch.setattr(
        splash,
        "run_firewall_check",
        lambda silent=True: {
            "status": "error",
            "details": ["Firewall inspection commands failed"],
            "tags": ["firewall_check_failed"],
        },
    )

    assert splash.get_firewall_display() == "Unknown (inspection failed)"


def test_firewall_display_handles_unrecognized_status(monkeypatch):
    monkeypatch.setattr(
        splash,
        "run_firewall_check",
        lambda silent=True: {"status": "unexpected", "details": [], "tags": []},
    )

    assert splash.get_firewall_display() == "Unknown"


def _deny_firewall_check(monkeypatch):
    monkeypatch.setattr(
        splash,
        "run_firewall_check",
        lambda silent=True: {
            "status": "warning",
            "details": [
                "Firewall state could not be fully inspected due to insufficient permissions"
            ],
            "tags": ["firewall_permission_denied"],
        },
    )


def test_firewall_display_handles_permission_denied(monkeypatch, tmp_path):
    _deny_firewall_check(monkeypatch)
    monkeypatch.setattr(splash, "UFW_CONFIG", tmp_path / "missing.conf")

    assert splash.get_firewall_display() == "Unknown (permission denied)"


def test_firewall_display_reports_ufw_config_as_unverified(monkeypatch, tmp_path):
    config = tmp_path / "ufw.conf"
    config.write_text("# ENABLED=no\nENABLED=yes\n", encoding="utf-8")
    _deny_firewall_check(monkeypatch)
    monkeypatch.setattr(splash, "UFW_CONFIG", config)

    assert splash.get_firewall_display() == "UFW enabled in config (not verified)"


def test_firewall_display_does_not_treat_disabled_ufw_as_no_firewall(monkeypatch, tmp_path):
    config = tmp_path / "ufw.conf"
    config.write_text("# ENABLED=yes\nENABLED=no\n", encoding="utf-8")
    _deny_firewall_check(monkeypatch)
    monkeypatch.setattr(splash, "UFW_CONFIG", config)

    assert splash.get_firewall_display() == "Unknown (permission denied)"


@pytest.mark.parametrize("interactive", [True, False])
def test_splash_only_waits_for_enter_in_a_terminal(monkeypatch, interactive):
    """Piped input must reach the menu instead of being used up by the splash."""
    stdin = io.StringIO("\n9\n" if interactive else "9\n")
    stdin.isatty = lambda: interactive
    output = io.StringIO()

    monkeypatch.setattr(splash.sys, "stdin", stdin)
    monkeypatch.setattr(splash, "console", Console(file=output, width=100))
    monkeypatch.setattr(splash, "clear_screen", lambda: None)
    monkeypatch.setattr(splash, "get_firewall_display", lambda: "UFW")

    splash.show_splash({"hostname": "test-host"})

    assert "test-host" in output.getvalue()
    assert ("Press Enter to continue" in output.getvalue()) is interactive
    assert stdin.read() == "9\n"
