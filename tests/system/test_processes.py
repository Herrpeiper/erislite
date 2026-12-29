from types import SimpleNamespace

import psutil
import pytest

from erislite.system import processes


@pytest.fixture(autouse=True)
def _user_process_flags(monkeypatch):
    """Keep fake PIDs from reading real processes on the test host."""
    monkeypatch.setattr(processes, "_read_process_flags", lambda pid: 0)


class FakeProcess:
    def __init__(
        self,
        *,
        pid=123,
        name="safeproc",
        uid=1000,
        exe="/usr/bin/safeproc",
        cmdline=None,
        ppid=1,
    ):
        self.info = {
            "pid": pid,
            "name": name,
            "uids": SimpleNamespace(real=uid),
            "cmdline": cmdline or [name],
            "ppid": ppid,
        }
        self.pid = pid
        self._exe = exe
        self._cmdline = cmdline or [name]

    def exe(self):
        return self._exe

    def cmdline(self):
        return self._cmdline

    def name(self):
        return self.info["name"]


def test_process_scan_clean(monkeypatch):
    fake = FakeProcess()

    monkeypatch.setattr(
        processes.psutil,
        "process_iter",
        lambda attrs: [fake],
    )
    monkeypatch.setattr(
        processes,
        "get_os",
        lambda: "Linux",
    )
    monkeypatch.setattr(
        processes.os.path,
        "exists",
        lambda path: True,
    )

    result = processes.run_process_scan(silent=True)

    assert result["status"] == "ok"
    assert result["details"] == []
    assert result["tags"] == []


def test_process_scan_enumeration_failure(monkeypatch):
    def fail_process_iter(attrs):
        raise OSError("process table unavailable")

    monkeypatch.setattr(
        processes.psutil,
        "process_iter",
        fail_process_iter,
    )
    monkeypatch.setattr(
        processes,
        "get_os",
        lambda: "Linux",
    )

    result = processes.run_process_scan(silent=True)

    assert result["status"] == "error"
    assert "process_scan_incomplete" in result["tags"]
    assert any("process table unavailable" in detail for detail in result["details"])


def test_process_scan_detects_suspicious_process(monkeypatch):
    fake = FakeProcess(
        name="linpeas",
        exe="/tmp/linpeas",
        cmdline=["/tmp/linpeas"],
    )

    monkeypatch.setattr(
        processes.psutil,
        "process_iter",
        lambda attrs: [fake],
    )
    monkeypatch.setattr(
        processes,
        "get_os",
        lambda: "Linux",
    )

    result = processes.run_process_scan(silent=True)

    assert result["status"] == "warning"
    assert "proc_known_bad" in result["tags"]


def test_process_scan_finding_with_collection_error(monkeypatch):
    fake = FakeProcess(
        name="linpeas",
        exe="/tmp/linpeas",
        cmdline=["/tmp/linpeas"],
    )

    monkeypatch.setattr(
        processes.psutil,
        "process_iter",
        lambda attrs: [fake],
    )
    monkeypatch.setattr(
        processes,
        "get_os",
        lambda: "Linux",
    )
    monkeypatch.setattr(
        processes,
        "_is_kernel_thread",
        lambda proc: (
            False,
            "inspection failed",
        ),
    )

    result = processes.run_process_scan(silent=True)

    assert result["status"] == "warning"
    assert "proc_known_bad" in result["tags"]
    assert "process_scan_incomplete" in result["tags"]


def test_is_deleted_ignores_no_such_process():
    class VanishedProcess:
        def exe(self):
            raise psutil.NoSuchProcess(pid=123)

    deleted, error = processes._is_deleted(VanishedProcess())

    assert deleted is False
    assert error is None


def test_is_kernel_thread_ignores_vanished_process(monkeypatch):
    def vanished(pid):
        raise FileNotFoundError(pid)

    monkeypatch.setattr(processes, "_read_process_flags", vanished)

    assert processes._is_kernel_thread(FakeProcess()) == (False, None)


@pytest.mark.parametrize("name", ["kworker/0:0", "fake) R 1 1 1 0 -1 2097152 (x"])
@pytest.mark.parametrize("flags", [0x00200040, 0x00400000])
def test_process_flags_ignore_hostile_names(monkeypatch, tmp_path, name, flags):
    monkeypatch.undo()
    stat_file = tmp_path / "stat"
    stat_file.write_text(f"123 ({name}) S 2 0 0 0 -1 {flags} 0 0", encoding="utf-8")
    monkeypatch.setattr(
        processes, "open", lambda path, *args, **kwargs: stat_file.open(), raising=False
    )

    is_kernel, error = processes._is_kernel_thread(FakeProcess(name=name))

    assert is_kernel is bool(flags & processes.PF_KTHREAD)
    assert error is None


class UnreadableProcess(FakeProcess):
    """A root-owned process viewed by a normal user."""

    def exe(self):
        raise psutil.AccessDenied(pid=self.pid)


def test_kernel_thread_is_not_a_finding_without_root(monkeypatch):
    fake = UnreadableProcess(name="kworker/0:0", uid=0)
    monkeypatch.setattr(processes.psutil, "process_iter", lambda attrs: [fake])
    monkeypatch.setattr(processes, "_read_process_flags", lambda pid: processes.PF_KTHREAD)

    assert processes.scan_processes() == ([], [])


def test_unreadable_root_process_is_a_collection_gap(monkeypatch):
    fake = UnreadableProcess(name="cupsd", uid=0)
    monkeypatch.setattr(processes.psutil, "process_iter", lambda attrs: [fake])

    flagged, errors = processes.scan_processes()

    assert flagged == []
    assert len(errors) == 1


def test_fake_kernel_thread_without_path_is_flagged(monkeypatch):
    fake = FakeProcess(name="kworker/9:9", uid=0, exe="")
    monkeypatch.setattr(processes.psutil, "process_iter", lambda attrs: [fake])

    flagged, _ = processes.scan_processes()

    assert flagged[0]["tags"] == ["proc_no_exe"]
