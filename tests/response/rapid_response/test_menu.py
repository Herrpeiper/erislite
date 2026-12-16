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
            "type": "test",
            "label": "First",
            "data": {"id": 1},
            "undo": None,
        },
        {
            "type": "test",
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
    monkeypatch.setattr(menu, "suspicious_connections", lambda: ([], None))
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
        side_effect=lambda action, log: (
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
        side_effect=lambda action, log: (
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
        side_effect=lambda action, log: (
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

    def simulated_write(path, actions, success, failed, total):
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
    assert pending["type"] == "test"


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

    def execute(action, log):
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

    def execute(action, log):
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
