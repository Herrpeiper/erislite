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
