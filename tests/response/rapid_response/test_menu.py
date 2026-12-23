from unittest.mock import Mock

import pytest

import erislite.response.rapid_response.menu as menu
from erislite.response.rapid_response.menu import parse_action_selection


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("", []),
        ("0", []),
        ("none", []),
        ("all", [0, 1, 2, 3, 4]),
        ("1", [0]),
        ("1,3", [0, 2]),
        ("2-4", [1, 2, 3]),
        ("5, 1-2", [0, 1, 4]),
        ("1,1", [0]),
    ],
)
def test_parse_action_selection_valid(raw, expected):
    assert parse_action_selection(raw, 5) == expected


@pytest.mark.parametrize("raw", ["6", "0-2", "3-1", "a", "1;2", "1-2-3", "-1"])
def test_parse_action_selection_invalid(raw):
    assert parse_action_selection(raw, 5) is None


def _prepare_live_response(monkeypatch, tmp_path):
    actions = [
        {
            "type": "block_ip",
            "label": "First",
            "data": {"id": 1},
            "undo": None,
        },
        {
            "type": "block_ip",
            "label": "Second",
            "data": {"id": 2},
            "undo": None,
        },
    ]

    monkeypatch.setattr(menu, "get_os", lambda: "Linux")
    monkeypatch.setattr(menu.os, "geteuid", lambda: 0)
    monkeypatch.setattr(menu, "clear_screen", lambda: None)
    monkeypatch.setattr(menu, "_header", lambda *a: None)
    monkeypatch.setattr(menu, "pause_return", lambda: None)
    monkeypatch.setattr(menu, "suspicious_processes", lambda: [{}])
    monkeypatch.setattr(menu, "suspicious_connections", lambda **kwargs: ([], None))
    monkeypatch.setattr(menu, "flagged_users", lambda: ([], [], None))
    monkeypatch.setattr(menu, "writable_crons", lambda: ([], []))
    monkeypatch.setattr(menu, "build_action_plan", lambda *a: actions)
    monkeypatch.setattr(menu, "_show_processes", lambda *a: None)
    monkeypatch.setattr(menu, "_show_connections", lambda *a: None)
    monkeypatch.setattr(menu, "_show_actions", lambda *a: None)
    monkeypatch.setattr(menu, "_select_actions", lambda *a: actions)
    monkeypatch.setattr(menu.Confirm, "ask", lambda *a, **kw: True)
    monkeypatch.setattr(menu, "log_path", lambda: tmp_path / "audit.json")

    return actions


def test_initial_audit_failure_aborts(monkeypatch, tmp_path):
    _prepare_live_response(monkeypatch, tmp_path)

    execute = Mock()
    monkeypatch.setattr(menu, "execute_action", execute)

    def fail_write(*args):
        raise OSError("disk full")

    monkeypatch.setattr(menu, "_write_response_log", fail_write)

    menu.run_rapid_response()

    execute.assert_not_called()


def test_audit_failure_stops_remaining_actions(monkeypatch, tmp_path):
    _prepare_live_response(monkeypatch, tmp_path)

    execute = Mock(
        side_effect=lambda action, log, **kwargs: (
            log.append(
                {
                    "type": action["type"],
                    "status": "succeeded",
                }
            )
            or True
        )
    )
    monkeypatch.setattr(menu, "execute_action", execute)

    writes = Mock(side_effect=[None, None, OSError("disk full")])
    monkeypatch.setattr(menu, "_write_response_log", writes)

    menu.run_rapid_response()

    assert execute.call_count == 1
    assert writes.call_count == 3


def test_successful_audit_processes_all_actions(monkeypatch, tmp_path):
    _prepare_live_response(monkeypatch, tmp_path)

    execute = Mock(
        side_effect=lambda action, log, **kwargs: (
            log.append(
                {
                    "type": action["type"],
                    "status": "succeeded",
                }
            )
            or True
        )
    )
    monkeypatch.setattr(menu, "execute_action", execute)

    writes = Mock()
    monkeypatch.setattr(menu, "_write_response_log", writes)

    menu.run_rapid_response()

    assert execute.call_count == 2
    assert writes.call_count == 5


def test_pending_audit_failure_prevents_execution(monkeypatch, tmp_path):
    _prepare_live_response(monkeypatch, tmp_path)

    execute = Mock()
    monkeypatch.setattr(menu, "execute_action", execute)

    writes = Mock(side_effect=[None, OSError("cannot record intent")])
    monkeypatch.setattr(menu, "_write_response_log", writes)

    menu.run_rapid_response()

    execute.assert_not_called()
    assert writes.call_count == 2


def test_failed_completion_write_preserves_pending_record(monkeypatch, tmp_path):
    from copy import deepcopy

    _prepare_live_response(monkeypatch, tmp_path)

    execute = Mock(
        side_effect=lambda action, log, **kwargs: (
            log.append(
                {
                    "type": action["type"],
                    "result": "Applied",
                    "undo": ["example-undo"],
                    "status": "succeeded",
                }
            )
            or True
        )
    )
    monkeypatch.setattr(menu, "execute_action", execute)

    persisted = []

    def simulated_write(path, actions, success, failed, total, mode):
        if len(persisted) == 2:
            raise OSError("disk full")

        persisted.append(deepcopy(actions))

    monkeypatch.setattr(menu, "_write_response_log", simulated_write)

    menu.run_rapid_response()

    assert execute.call_count == 1
    assert len(persisted) == 2

    pending = persisted[-1][0]

    assert pending["status"] == "pending"
    assert pending["undo"] is None
    assert pending["type"] == "block_ip"


def test_summarize_actions_classifies_outcomes():
    entries = [
        {"status": "succeeded"},
        {"status": "failed"},
        {"status": "partial"},
        {"status": "uncertain"},
        {"status": "pending"},
    ]

    assert menu._summarize_actions(entries, 7) == {
        "success": 1,
        "failed": 1,
        "partial": 1,
        "uncertain": 1,
        "pending": 1,
        "not_executed": 2,
        "total": 7,
    }


def test_summarize_actions_unknown_status_is_uncertain():
    entries = [
        {},
        {"status": "unexpected"},
    ]

    summary = menu._summarize_actions(entries, 2)

    assert summary["uncertain"] == 2
    assert summary["success"] == 0


def test_uncertain_action_halts_remaining_containment(monkeypatch, tmp_path):
    import json

    _prepare_live_response(monkeypatch, tmp_path)

    def execute(action, log, **kwargs):
        log.append(
            {
                "type": action["type"],
                "status": "uncertain",
                "result": "Simulated command timeout",
                "undo": ["example-undo"],
            }
        )
        return False

    execution = Mock(side_effect=execute)
    monkeypatch.setattr(menu, "execute_action", execution)

    menu.run_rapid_response()

    assert execution.call_count == 1

    audit = json.loads((tmp_path / "audit.json").read_text())

    assert audit["summary"]["uncertain"] == 1
    assert audit["summary"]["not_executed"] == 1
    assert audit["summary"]["success"] == 0
    assert audit["actions"][0]["undo"] == ["example-undo"]


def test_partial_action_is_not_counted_as_success(monkeypatch, tmp_path):
    import json

    _prepare_live_response(monkeypatch, tmp_path)

    def execute(action, log, **kwargs):
        log.append(
            {
                "type": action["type"],
                "status": "partial",
                "result": "Incomplete containment",
                "undo": ["example-undo"],
            }
        )
        return True

    execution = Mock(side_effect=execute)
    monkeypatch.setattr(menu, "execute_action", execution)

    menu.run_rapid_response()

    assert execution.call_count == 2

    audit = json.loads((tmp_path / "audit.json").read_text())

    assert audit["summary"]["partial"] == 2
    assert audit["summary"]["success"] == 0
    assert audit["summary"]["failed"] == 0
    assert audit["summary"]["not_executed"] == 0


def test_missing_action_record_halts_containment(monkeypatch, tmp_path):
    import json

    _prepare_live_response(monkeypatch, tmp_path)

    execution = Mock(return_value=False)
    monkeypatch.setattr(menu, "execute_action", execution)

    menu.run_rapid_response()

    assert execution.call_count == 1

    audit = json.loads((tmp_path / "audit.json").read_text())

    assert audit["summary"]["uncertain"] == 1
    assert audit["summary"]["not_executed"] == 1
    assert audit["actions"][0]["status"] == "uncertain"
    assert audit["actions"][0]["undo"] is None


@pytest.mark.parametrize(
    "action_type,expected",
    [
        ("kill_process", "No automatic recovery"),
        ("block_ip", "Conditional firewall rule removal"),
        (
            "lock_user",
            "Password unlock only; sessions not restored",
        ),
        ("remove_cron", "Conditional verified file restore"),
        ("unknown_action", "Recovery unknown"),
    ],
)
@pytest.mark.parametrize("undo_data", [None, ["example-undo"]])
def test_action_recovery_label(action_type, expected, undo_data):
    """Describe potential recovery independently of planned undo data."""

    action = {
        "type": action_type,
        "undo": undo_data,
    }

    assert menu._action_recovery_label(action) == expected


def test_action_recovery_label_missing_type():
    """Do not imply recovery support for malformed actions."""

    assert menu._action_recovery_label({}) == "Recovery unknown"


@pytest.mark.parametrize(
    "raw",
    [
        "1,,2",
        "1,",
        ",1",
        ",",
        "1, ,2",
        "1 2",
        "1\t2",
        "¹",
        "²",
        "１",
        "١",
        "9" * 5000,
        "1-" + "9" * 5000,
    ],
)
def test_parse_action_selection_rejects_malformed_input(raw):
    """Reject ambiguous or unsupported action selections."""

    assert parse_action_selection(raw, 20) is None


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("1 - 3", [0, 1, 2]),
        (" 1 , 3 - 5 ", [0, 2, 3, 4]),
        ("01,003", [0, 2]),
        ("1-3,2-4", [0, 1, 2, 3]),
        ("ALL", [0, 1, 2, 3, 4]),
    ],
)
def test_parse_action_selection_preserves_valid_input(raw, expected):
    """Preserve supported explicit selection syntax."""

    assert parse_action_selection(raw, 5) == expected


@pytest.mark.parametrize(
    "count",
    [
        -1,
        None,
        True,
        "5",
        2.5,
    ],
)
def test_parse_action_selection_rejects_invalid_count(count):
    """Reject invalid action counts."""

    assert parse_action_selection("all", count) is None


@pytest.mark.parametrize("raw", ["", "none", "0", "all"])
def test_parse_action_selection_empty_plan(raw):
    """Allow cancellation when no actions are available."""

    assert parse_action_selection(raw, 0) == []


def test_parse_action_selection_rejects_unavailable_action():
    assert parse_action_selection("1", 0) is None


def test_selected_actions_displayed_before_confirmation(
    monkeypatch,
    tmp_path,
):
    actions = _prepare_live_response(monkeypatch, tmp_path)

    selected = [actions[1]]

    show = Mock()
    execute = Mock()
    writes = Mock()

    monkeypatch.setattr(menu, "_show_actions", show)
    monkeypatch.setattr(menu, "_select_actions", lambda *a: selected)
    monkeypatch.setattr(menu, "execute_action", execute)
    monkeypatch.setattr(menu, "_write_response_log", writes)

    def confirm(*args, **kwargs):
        assert show.call_count == 2

        assert show.call_args_list[0].args == (actions,)

        assert show.call_args_list[1].args == (
            selected,
            "Selected Actions",
            False,
        )

        assert kwargs["default"] is False

        execute.assert_not_called()
        writes.assert_not_called()

        return False

    monkeypatch.setattr(menu.Confirm, "ask", confirm)

    menu.run_rapid_response()

    execute.assert_not_called()
    writes.assert_not_called()


def test_empty_selection_does_not_request_confirmation(
    monkeypatch,
    tmp_path,
):
    _prepare_live_response(monkeypatch, tmp_path)

    confirm = Mock()
    execute = Mock()
    writes = Mock()

    monkeypatch.setattr(menu, "_select_actions", lambda *a: [])
    monkeypatch.setattr(menu.Confirm, "ask", confirm)
    monkeypatch.setattr(menu, "execute_action", execute)
    monkeypatch.setattr(menu, "_write_response_log", writes)

    menu.run_rapid_response()

    confirm.assert_not_called()
    execute.assert_not_called()
    writes.assert_not_called()


def test_dry_run_does_not_request_action_selection(
    monkeypatch,
    tmp_path,
):
    _prepare_live_response(monkeypatch, tmp_path)

    select = Mock()
    confirm = Mock()
    execute = Mock()
    writes = Mock()

    monkeypatch.setattr(menu, "_select_actions", select)
    monkeypatch.setattr(menu.Confirm, "ask", confirm)
    monkeypatch.setattr(menu, "execute_action", execute)
    monkeypatch.setattr(menu, "_write_response_log", writes)

    menu.run_rapid_response(dry_run=True)

    select.assert_not_called()
    confirm.assert_not_called()
    execute.assert_not_called()
    writes.assert_not_called()


@pytest.mark.parametrize(
    "action_type",
    ["block_ip", "remove_cron"],
)
def test_standard_actions_do_not_require_typed_confirmation(
    monkeypatch,
    action_type,
):
    prompt = Mock()
    monkeypatch.setattr(menu.Prompt, "ask", prompt)

    assert menu._confirm_disruptive_actions([{"type": action_type}]) is True

    prompt.assert_not_called()


@pytest.mark.parametrize(
    "action_type",
    ["kill_process", "lock_user"],
)
@pytest.mark.parametrize(
    "response,expected",
    [
        ("EXECUTE", True),
        ("execute", False),
        ("yes", False),
        ("", False),
        ("cancel", False),
    ],
)
def test_disruptive_action_requires_explicit_authorization(
    monkeypatch,
    action_type,
    response,
    expected,
):
    prompt = Mock(return_value=response)

    monkeypatch.setattr(menu.Prompt, "ask", prompt)

    assert menu._confirm_disruptive_actions([{"type": action_type}]) is expected

    prompt.assert_called_once()
    assert prompt.call_args.kwargs["default"] == ""


@pytest.mark.parametrize(
    "error",
    [
        KeyboardInterrupt(),
        EOFError(),
    ],
)
def test_disruptive_confirmation_handles_interruption(
    monkeypatch,
    error,
):
    prompt = Mock(side_effect=error)

    monkeypatch.setattr(menu.Prompt, "ask", prompt)

    assert menu._confirm_disruptive_actions([{"type": "kill_process"}]) is False


@pytest.mark.parametrize(
    "actions",
    [
        [],
        [{}],
        [{"type": "unknown_action"}],
        [
            {"type": "block_ip"},
            {"type": "unknown_action"},
        ],
    ],
)
def test_disruptive_confirmation_refuses_invalid_plan(
    monkeypatch,
    actions,
):
    prompt = Mock()

    monkeypatch.setattr(menu.Prompt, "ask", prompt)

    assert menu._confirm_disruptive_actions(actions) is False

    prompt.assert_not_called()


def test_mixed_plan_requires_typed_confirmation(monkeypatch):
    prompt = Mock(return_value="EXECUTE")

    monkeypatch.setattr(menu.Prompt, "ask", prompt)

    actions = [
        {"type": "block_ip"},
        {"type": "kill_process"},
        {"type": "remove_cron"},
        {"type": "lock_user"},
    ]

    assert menu._confirm_disruptive_actions(actions) is True

    prompt.assert_called_once()


def test_disruptive_refusal_prevents_entire_plan_execution(
    monkeypatch,
    tmp_path,
):
    actions = _prepare_live_response(monkeypatch, tmp_path)

    actions[1]["type"] = "kill_process"

    prompt = Mock(return_value="")
    execute = Mock()
    writes = Mock()

    monkeypatch.setattr(menu.Prompt, "ask", prompt)
    monkeypatch.setattr(menu, "execute_action", execute)
    monkeypatch.setattr(menu, "_write_response_log", writes)

    menu.run_rapid_response()

    prompt.assert_called_once()
    execute.assert_not_called()
    writes.assert_not_called()


@pytest.mark.parametrize("raw", ["all", "ALL", " all "])
def test_competition_selection_rejects_all(raw):
    """Refuse the blanket selection shortcut in competition mode."""

    assert (
        parse_action_selection(
            raw,
            5,
            allow_all=False,
        )
        is None
    )


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("1,3", [0, 2]),
        ("2-4", [1, 2, 3]),
        ("", []),
    ],
)
def test_competition_selection_allows_explicit_choices(raw, expected):
    """Preserve deliberate numerical selections and cancellation."""

    assert (
        parse_action_selection(
            raw,
            5,
            allow_all=False,
        )
        == expected
    )


def test_competition_selection_retries_after_all(monkeypatch):
    actions = [
        {"type": "block_ip"},
        {"type": "remove_cron"},
    ]

    prompt = Mock(side_effect=["all", "2"])

    monkeypatch.setattr(menu.Prompt, "ask", prompt)

    selected = menu._select_actions(
        actions,
        allow_all=False,
    )

    assert selected == [actions[1]]
    assert prompt.call_count == 2


def test_competition_live_workflow_enforces_policy(
    monkeypatch,
    tmp_path,
):
    """Verify filtering, dispatcher policy, and persistent audit records."""

    import json

    from erislite.response.rapid_response import actions as response_actions

    plan = _prepare_live_response(monkeypatch, tmp_path)

    plan[1]["type"] = "remove_cron"

    plan.extend(
        [
            {
                "type": "kill_process",
                "label": "Restricted process",
                "data": {"pid": 1234},
                "undo": None,
            },
            {
                "type": "lock_user",
                "label": "Restricted account",
                "data": {"username": "example"},
                "undo": None,
            },
        ]
    )

    permitted = plan[:2]
    restricted = plan[2:]

    handlers = {}

    for action in plan:
        handler = Mock(return_value=True)
        handlers[action["type"]] = handler

        monkeypatch.setitem(
            response_actions._HANDLERS,
            action["type"],
            handler,
        )

    show = Mock()
    select = Mock(side_effect=lambda available, allow_all: available)

    monkeypatch.setattr(menu, "_show_actions", show)
    monkeypatch.setattr(menu, "_select_actions", select)

    execute = Mock(wraps=menu.execute_action)
    monkeypatch.setattr(menu, "execute_action", execute)

    original_write = menu._write_response_log

    persisted = []

    def observe_write(path, entries, success, failed, total, mode):
        original_write(
            path,
            entries,
            success,
            failed,
            total,
            mode,
        )

        persisted.append(json.loads(path.read_text(encoding="utf-8")))

    monkeypatch.setattr(
        menu,
        "_write_response_log",
        observe_write,
    )

    menu.run_rapid_response(
        mode=menu.ResponseMode.COMPETITION_SAFE,
    )

    select.assert_called_once_with(permitted, False)

    assert show.call_args_list[0].args == (
        restricted,
        "Restricted by Competition Policy",
        False,
    )

    assert show.call_args_list[1].args == (permitted,)

    assert execute.call_count == 2

    for invocation in execute.call_args_list:
        assert invocation.kwargs["mode"] is menu.ResponseMode.COMPETITION_SAFE

    handlers["block_ip"].assert_called_once()
    handlers["remove_cron"].assert_called_once()

    handlers["kill_process"].assert_not_called()
    handlers["lock_user"].assert_not_called()

    # Initial audit, followed by intent and outcome for each action.
    assert len(persisted) == 5

    for audit in persisted:
        assert audit["mode"] == "live"
        assert audit["response_policy"] == "competition_safe"

    assert [audit["summary"]["pending"] for audit in persisted] == [0, 1, 0, 1, 0]

    final_audit = persisted[-1]

    assert final_audit["summary"]["success"] == 2
    assert final_audit["summary"]["failed"] == 0

    assert [entry["type"] for entry in final_audit["actions"]] == ["block_ip", "remove_cron"]


@pytest.mark.parametrize(
    "injection",
    ["restricted", "unproposed"],
)
def test_competition_refuses_invalid_selected_plan(
    monkeypatch,
    tmp_path,
    injection,
):
    """Refuse restricted or unproposed actions before audit initialization."""

    plan = _prepare_live_response(monkeypatch, tmp_path)

    plan[1]["type"] = "kill_process"

    if injection == "restricted":
        selected = [plan[1]]
    else:
        selected = [dict(plan[0])]

    execute = Mock()
    writes = Mock()
    confirm = Mock()

    monkeypatch.setattr(
        menu,
        "_select_actions",
        lambda *args: selected,
    )

    monkeypatch.setattr(menu, "execute_action", execute)
    monkeypatch.setattr(menu, "_write_response_log", writes)
    monkeypatch.setattr(menu.Confirm, "ask", confirm)

    menu.run_rapid_response(
        mode=menu.ResponseMode.COMPETITION_SAFE,
    )

    confirm.assert_not_called()
    execute.assert_not_called()
    writes.assert_not_called()


@pytest.mark.parametrize("dry_run", [True, False])
def test_competition_all_restricted_plan(
    monkeypatch,
    tmp_path,
    dry_run,
):
    """Do not offer execution when every proposed action is restricted."""

    plan = _prepare_live_response(monkeypatch, tmp_path)

    plan[0]["type"] = "kill_process"
    plan[1]["type"] = "lock_user"

    select = Mock()
    confirm = Mock()
    execute = Mock()
    writes = Mock()

    monkeypatch.setattr(menu, "_select_actions", select)
    monkeypatch.setattr(menu.Confirm, "ask", confirm)
    monkeypatch.setattr(menu, "execute_action", execute)
    monkeypatch.setattr(menu, "_write_response_log", writes)

    menu.run_rapid_response(
        dry_run=dry_run,
        mode=menu.ResponseMode.COMPETITION_SAFE,
    )

    select.assert_not_called()
    confirm.assert_not_called()
    execute.assert_not_called()
    writes.assert_not_called()


def test_competition_dry_run_is_read_only(
    monkeypatch,
    tmp_path,
):
    """Preview permitted actions without requesting execution."""

    plan = _prepare_live_response(monkeypatch, tmp_path)

    plan[1]["type"] = "kill_process"

    show = Mock()
    select = Mock()
    confirm = Mock()
    execute = Mock()
    writes = Mock()

    monkeypatch.setattr(menu, "_show_actions", show)
    monkeypatch.setattr(menu, "_select_actions", select)
    monkeypatch.setattr(menu.Confirm, "ask", confirm)
    monkeypatch.setattr(menu, "execute_action", execute)
    monkeypatch.setattr(menu, "_write_response_log", writes)

    menu.run_rapid_response(
        dry_run=True,
        mode=menu.ResponseMode.COMPETITION_SAFE,
    )

    assert show.call_args_list[0].args == (
        [plan[1]],
        "Restricted by Competition Policy",
        False,
    )

    assert show.call_args_list[1].args == ([plan[0]],)

    select.assert_not_called()
    confirm.assert_not_called()
    execute.assert_not_called()
    writes.assert_not_called()


@pytest.mark.parametrize(
    "choice,dry_run",
    [
        ("5", True),
        ("6", False),
    ],
)
def test_competition_menu_routes_selected_mode(
    monkeypatch,
    tmp_path,
    choice,
    dry_run,
):
    _prepare_live_response(monkeypatch, tmp_path)

    run = Mock()
    prompt = Mock(side_effect=[choice, "0"])

    monkeypatch.setattr(menu, "run_rapid_response", run)
    monkeypatch.setattr(menu, "prompt_option", prompt)

    menu.run_rapid_response_menu()

    run.assert_called_once_with(
        dry_run=dry_run,
        mode=menu.ResponseMode.COMPETITION_SAFE,
    )


@pytest.mark.parametrize("mode", [None, "competition_safe"])
def test_invalid_response_mode_aborts_before_triage(
    monkeypatch,
    tmp_path,
    mode,
):
    _prepare_live_response(monkeypatch, tmp_path)

    triage = Mock()
    execute = Mock()
    writes = Mock()

    monkeypatch.setattr(menu, "suspicious_processes", triage)
    monkeypatch.setattr(menu, "execute_action", execute)
    monkeypatch.setattr(menu, "_write_response_log", writes)

    menu.run_rapid_response(mode=mode)

    triage.assert_not_called()
    execute.assert_not_called()
    writes.assert_not_called()


def test_standard_live_menu_disabled_during_beta(
    monkeypatch,
    tmp_path,
):
    _prepare_live_response(monkeypatch, tmp_path)

    run = Mock()
    pause = Mock()

    monkeypatch.setattr(menu, "run_rapid_response", run)
    monkeypatch.setattr(menu, "pause_return", pause)
    monkeypatch.setattr(
        menu,
        "prompt_option",
        Mock(side_effect=["2", "0"]),
    )

    menu.run_rapid_response_menu()

    run.assert_not_called()
    pause.assert_called_once()
