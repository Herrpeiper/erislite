from rich.panel import Panel

from erislite.ui import cli


def _run_menu(monkeypatch, choices, profile=None):
    events = []
    answers = iter(choices)

    monkeypatch.setattr(cli, "clear_screen", lambda: events.append("clear"))
    monkeypatch.setattr(cli, "get_analyst_id", lambda profile: None)
    monkeypatch.setattr(cli, "prompt_option", lambda: next(answers))
    monkeypatch.setattr(cli.help_menu, "show_help", lambda: events.append("help"))
    monkeypatch.setattr(cli.console, "print", lambda *args, **kwargs: events.extend(args))

    cli.launch_cli(profile or {"hostname": "test-host", "role": "workstation"})

    return events


def test_invalid_option_shows_once_after_redraw(monkeypatch):
    events = _run_menu(monkeypatch, ["x", "8", "9"])

    clears = [i for i, event in enumerate(events) if event == "clear"]
    errors = [i for i, event in enumerate(events) if "Invalid option" in str(event)]

    assert len(clears) == 3
    assert len(errors) == 1
    assert clears[1] < errors[0] < clears[2]


def test_menu_header_treats_profile_values_as_text(monkeypatch):
    role = "[/] ops [red]"
    events = _run_menu(monkeypatch, ["9"], {"hostname": "test-host", "role": role})

    header = next(event for event in events if isinstance(event, Panel))

    assert role in header.renderable.plain
