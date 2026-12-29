"""Scanner screens must show hostile host data literally and never crash on it."""

import importlib
import io
import stat
from types import SimpleNamespace

import pytest
from rich.console import Console

HOSTILE = "[/x][conceal]\x1b[2J"
SHOWN = "[/x][conceal]\\x1b[2J"

FINDING = {"kind": "finding", "location": HOSTILE, "reason": HOSTILE, "tag": "t", "line": HOSTILE}
ERROR = {"kind": "error", "location": HOSTILE, "reason": HOSTILE, "tag": "t", "line": ""}
CRON = {"type": "Cron", "path": HOSTILE, "owner": HOSTILE, "command": HOSTILE, "tags": ["t"]}
PROCESS = {
    "pid": 4242,
    "name": HOSTILE,
    "user": HOSTILE,
    "tags": [],
    "reasons": [HOSTILE],
    "cmdline": HOSTILE,
}
SSH_KEY = {
    "user": HOSTILE,
    "uid": 1000,
    "path": "/k",
    "line": 1,
    "key_type": HOSTILE,
    "fingerprint": HOSTILE,
    "comment": HOSTILE,
}
CONTAINER = {"name": HOSTILE, "id": "abc", "flags": [HOSTILE], "tags": []}

# module, scan function, patched data sources, minimum times the text must appear
CASES = {
    "processes": (
        "system.processes",
        "run_process_scan",
        {"scan_processes": ([PROCESS], [HOSTILE])},
        5,
    ),
    "processes_incomplete": (
        "system.processes",
        "run_process_scan",
        {"scan_processes": ([], [HOSTILE])},
        1,
    ),
    "suid": (
        "persistence.suid",
        "run_suid_scan",
        {"find_suid_sgid": [{"path": HOSTILE, "suid": True, "sgid": False}]},
        1,
    ),
    "world_writable_incomplete": (
        "persistence.world_writable",
        "run_world_writable_check",
        {"_walk_roots": (set(), [HOSTILE])},
        1,
    ),
    "backdoors": (
        "persistence.backdoors",
        "run_backdoor_check",
        {"scan_backdoors": [FINDING, ERROR]},
        5,
    ),
    "cron": (
        "persistence.cron",
        "run_cron_timer_scan",
        {
            "check_cron_jobs": [CRON],
            "check_user_crontabs": [{**CRON, "kind": "error"}],
            "check_systemd_timers": [],
        },
        4,
    ),
    "ssh_keys": (
        "accounts.ssh_keys",
        "run_ssh_key_check",
        {"find_authorized_keys": ([SSH_KEY], [{"path": HOSTILE, "reason": HOSTILE}])},
        6,
    ),
    "ssh_config": (
        "accounts.ssh_config",
        "run_ssh_config_check",
        {"parse_sshd_config": {"PermitRootLogin": HOSTILE}},
        1,
    ),
    "login_audit": (
        "accounts.login_audit",
        "run_login_audit",
        {
            "get_failed_logins": ([HOSTILE], HOSTILE),
            "get_recent_logins": ([HOSTILE], None),
            "get_uid0_shells": ([HOSTILE], None),
        },
        5,
    ),
    "listeners": (
        "network.listeners",
        "run_listener_scan",
        {
            "collect_listeners": SimpleNamespace(
                error=None, observations=[("tcp", HOSTILE, HOSTILE, [], False)]
            )
        },
        2,
    ),
    "hosts": (
        "network.hosts",
        "run_hosts_check",
        {
            "scan_hosts": (
                [{"lineno": 1, "ip": HOSTILE, "hostname": HOSTILE, "tags": [], "reasons": []}],
                [],
                [],
            )
        },
        2,
    ),
    "hosts_error": ("network.hosts", "run_hosts_check", {"scan_hosts": ([], [HOSTILE], [])}, 1),
    "docker": (
        "containers.docker",
        "run_docker_scan",
        {
            "get_running_containers": (["abc"], None),
            "inspect_container": {},
            "_analyze_container": CONTAINER,
        },
        2,
    ),
    "docker_error": (
        "containers.docker",
        "run_docker_scan",
        {"get_running_containers": ([], HOSTILE)},
        1,
    ),
    "kernel_modules": (
        "system.kernel_modules",
        "run_kernel_module_check",
        {
            "get_loaded_modules": ([(HOSTILE, "1", HOSTILE)], None),
            "get_module_path": (HOSTILE, None),
        },
        3,
    ),
    "kernel_modules_error": (
        "system.kernel_modules",
        "run_kernel_module_check",
        {"get_loaded_modules": ([], HOSTILE)},
        1,
    ),
}


def _prepare(monkeypatch, tmp_path, name):
    module = importlib.import_module(f"erislite.{name}")
    output = io.StringIO()

    monkeypatch.setattr(module, "console", Console(file=output, width=600))
    monkeypatch.setattr(module, "get_os", lambda: "Linux")
    monkeypatch.setattr(module, "clear_screen", lambda: None)
    monkeypatch.setattr(module, "pause_return", lambda: None)

    if hasattr(module, "KERNEL_LOG_DIR"):
        monkeypatch.setattr(module, "KERNEL_LOG_DIR", tmp_path)

    return module, output


def _assert_literal(shown, count):
    assert "\x1b" not in shown
    assert shown.count(SHOWN) >= count


@pytest.mark.parametrize("case", CASES)
def test_scanner_shows_hostile_data_literally(monkeypatch, tmp_path, case):
    name, scan, sources, count = CASES[case]
    module, output = _prepare(monkeypatch, tmp_path, name)

    for source, value in sources.items():
        monkeypatch.setattr(module, source, lambda *args, _value=value, **kwargs: _value)

    getattr(module, scan)()

    _assert_literal(output.getvalue(), count)


def test_world_writable_shows_hostile_path_literally(monkeypatch, tmp_path):
    module, output = _prepare(monkeypatch, tmp_path, "persistence.world_writable")
    monkeypatch.setattr(module, "_walk_roots", lambda roots: ({HOSTILE}, []))
    monkeypatch.setattr(
        module.os, "lstat", lambda path: SimpleNamespace(st_mode=stat.S_IFREG | 0o666)
    )

    module.run_world_writable_check()

    _assert_literal(output.getvalue(), 1)


def test_user_scan_shows_hostile_account_literally(monkeypatch, tmp_path):
    module, output = _prepare(monkeypatch, tmp_path, "accounts.users")
    account = SimpleNamespace(pw_name=HOSTILE, pw_uid=1500, pw_dir="/home/x", pw_shell=HOSTILE)
    monkeypatch.setattr(module, "_load_valid_shells", lambda: {"/bin/bash"})
    monkeypatch.setattr(module.pwd, "getpwall", lambda: [account])

    module.run_user_scan()

    _assert_literal(output.getvalue(), 2)


def test_login_audit_survives_hostile_ssh_username(monkeypatch, tmp_path):
    """The username in a failed SSH login is chosen by the remote client."""
    module, output = _prepare(monkeypatch, tmp_path, "accounts.login_audit")
    line = "Failed password for invalid user [/x] from 203.0.113.10 port 4242 ssh2"

    monkeypatch.setattr(
        module, "run_command", lambda command: SimpleNamespace(returncode=0, stdout=line)
    )

    module.run_login_audit()

    assert "invalid user [/x] from 203.0.113.10" in output.getvalue()
