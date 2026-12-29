import io

from rich.console import Console

from erislite.config.settings import APP_VERSION
from erislite.ui.utils import profile_header


def _render(*args):
    output = io.StringIO()
    Console(file=output, width=200).print(profile_header(*args))
    return output.getvalue()


def test_profile_header_shows_hostile_profile_values_literally():
    profile = {"hostname": "[/h]", "role": "[conceal]r\x1b[2m", "analyst_id": "[/a]"}

    shown = _render(profile, "TEST PAGE", "[dim]Session:[/] extra")

    for value in ("[/h]", "[conceal]r\\x1b[2m", "[/a]", "TEST PAGE", "Session: extra", APP_VERSION):
        assert value in shown

    assert "\x1b" not in shown


def test_profile_header_handles_an_empty_profile():
    shown = _render({}, "TEST PAGE")

    assert "Host: unknown-host" in shown
    assert "Role: unknown-role" in shown
    assert "Analyst:" not in shown
