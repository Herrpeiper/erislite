from erislite.ui.menus import network_menu


def test_invalid_option_shows_after_redraw(monkeypatch):
    events = []
    answers = iter(["x", "0"])

    monkeypatch.setattr(network_menu, "clear_screen", lambda: events.append("clear"))
    monkeypatch.setattr(network_menu, "prompt_option", lambda: next(answers))
    monkeypatch.setattr(network_menu.console, "print", lambda *args, **kwargs: events.extend(args))

    network_menu.run({"hostname": "test-host", "role": "workstation"})

    clears = [i for i, event in enumerate(events) if event == "clear"]
    errors = [i for i, event in enumerate(events) if "Invalid option" in str(event)]

    assert len(clears) == 2
    assert len(errors) == 1
    assert errors[0] > clears[1]
