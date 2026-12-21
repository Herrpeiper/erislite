import hashlib

import pytest

from erislite.response.rapid_response import undo


def test_block_ip_undo_accepts_exact_iptables_command():
    entry = {
        "type": "block_ip",
        "data": {
            "remote_ip": "203.0.113.10",
            "firewall_backend": "iptables",
        },
    }

    args = [
        "iptables",
        "-D",
        "OUTPUT",
        "-d",
        "203.0.113.10",
        "-j",
        "DROP",
    ]

    assert (
        undo._validate_command_undo(
            entry,
            args,
        )
        is True
    )


def test_block_ip_undo_accepts_exact_ufw_command():
    entry = {
        "type": "block_ip",
        "data": {
            "remote_ip": "203.0.113.10",
            "firewall_backend": "ufw",
        },
    }

    args = [
        "ufw",
        "delete",
        "deny",
        "out",
        "to",
        "203.0.113.10",
    ]

    assert (
        undo._validate_command_undo(
            entry,
            args,
        )
        is True
    )


def test_block_ip_undo_accepts_exact_firewalld_command():
    entry = {
        "type": "block_ip",
        "data": {
            "remote_ip": "203.0.113.10",
            "firewall_backend": "firewalld",
        },
    }

    rule = 'rule family="ipv4" destination address="203.0.113.10" drop'

    args = [
        "firewall-cmd",
        f"--remove-rich-rule={rule}",
    ]

    assert (
        undo._validate_command_undo(
            entry,
            args,
        )
        is True
    )


def test_block_ip_undo_rejects_tampered_command():
    entry = {
        "type": "block_ip",
        "data": {
            "remote_ip": "203.0.113.10",
            "firewall_backend": "iptables",
        },
    }

    args = [
        "iptables",
        "-F",
    ]

    assert (
        undo._validate_command_undo(
            entry,
            args,
        )
        is False
    )


def test_block_ip_undo_rejects_missing_backend():
    entry = {
        "type": "block_ip",
        "data": {
            "remote_ip": "203.0.113.10",
        },
    }

    args = [
        "iptables",
        "-D",
        "OUTPUT",
        "-d",
        "203.0.113.10",
        "-j",
        "DROP",
    ]

    assert (
        undo._validate_command_undo(
            entry,
            args,
        )
        is False
    )


def test_block_ip_undo_rejects_unsupported_backend():
    entry = {
        "type": "block_ip",
        "data": {
            "remote_ip": "203.0.113.10",
            "firewall_backend": "nftables",
        },
    }

    args = [
        "nft",
        "delete",
        "rule",
    ]

    assert (
        undo._validate_command_undo(
            entry,
            args,
        )
        is False
    )


def _restore_entry(destination, source, mode=0o666):
    return {
        "type": "remove_cron",
        "data": {"path": str(destination)},
        "undo": {
            "type": "restore_file",
            "source": str(source),
            "destination": str(destination),
            "mode": mode,
            "uid": undo.os.geteuid(),
            "gid": undo.os.getegid(),
            "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        },
    }


def test_restore_file_restores_without_world_write(monkeypatch, tmp_path):
    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir()
    quarantine = tmp_path / "quarantine"
    quarantine.mkdir()
    saved = quarantine / "etc_cron.d_job.1"
    saved.write_text("job\n")
    saved.chmod(0o600)

    monkeypatch.setattr(undo, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(undo.utils, "QUARANTINE_DIR", quarantine)

    destination = cron_dir / "job"
    entry = _restore_entry(destination, saved)

    success, detail = undo._restore_file(entry, entry["undo"])

    assert success is True, detail
    assert destination.read_text() == "job\n"
    assert destination.stat().st_mode & 0o777 == 0o664


def test_restore_file_rejects_source_outside_quarantine(monkeypatch, tmp_path):
    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir()
    planted = tmp_path / "planted"
    planted.write_text("* * * * * root /tmp/evil\n")
    planted.chmod(0o600)

    monkeypatch.setattr(undo, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(undo.utils, "QUARANTINE_DIR", tmp_path / "quarantine")

    entry = _restore_entry(cron_dir / "job", planted)

    success, detail = undo._restore_file(entry, entry["undo"])

    assert success is False
    assert "quarantine" in detail


def test_restore_file_rejects_destination_outside_cron_dirs(monkeypatch, tmp_path):
    quarantine = tmp_path / "quarantine"
    quarantine.mkdir()
    saved = quarantine / "x"
    saved.write_text("x")
    saved.chmod(0o600)

    monkeypatch.setattr(undo, "CRON_DIRS", (str(tmp_path / "cron.d"),))
    monkeypatch.setattr(undo.utils, "QUARANTINE_DIR", quarantine)

    entry = _restore_entry(tmp_path / "etc" / "shadow", saved)

    success, detail = undo._restore_file(entry, entry["undo"])

    assert success is False
    assert "cron directory" in detail


def test_log_is_trusted_rejects_group_writable_log(tmp_path):
    log = tmp_path / "rapid_response_1.json"
    log.write_text("{}")
    log.chmod(0o664)

    trusted, reason = undo._log_is_trusted(log)

    assert trusted is False
    assert "writable by other users" in reason


def test_log_is_trusted_rejects_symlink(tmp_path):
    real = tmp_path / "real.json"
    real.write_text("{}")
    link = tmp_path / "rapid_response_1.json"
    link.symlink_to(real)

    trusted, _ = undo._log_is_trusted(link)

    assert trusted is False


def test_current_block_undo_commands_validate():
    for backend in ("ufw", "firewalld", "iptables", "nftables"):
        commands = undo.build_ip_block_commands("203.0.113.10", backend)
        entry = {
            "type": "block_ip",
            "data": {"remote_ip": "203.0.113.10", "firewall_backend": backend},
        }

        assert undo._validate_command_undo(entry, commands["undo"]) is True


def test_restore_file_rejects_corrupted_backup(monkeypatch, tmp_path):
    import hashlib

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir()

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir()

    saved = quarantine / "job.backup"
    saved.write_text("modified job\n")
    saved.chmod(0o600)

    destination = cron_dir / "job"

    monkeypatch.setattr(undo, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(undo.utils, "QUARANTINE_DIR", quarantine)

    entry = _restore_entry(destination, saved)

    entry["undo"]["sha256"] = hashlib.sha256(b"original job\n").hexdigest()

    success, detail = undo._restore_file(entry, entry["undo"])

    assert success is False
    assert "SHA-256 mismatch" in detail
    assert not destination.exists()


def test_restore_file_refuses_existing_destination(monkeypatch, tmp_path):
    import hashlib

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir()

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir()

    saved = quarantine / "job.backup"
    saved.write_text("quarantined job\n")
    saved.chmod(0o600)

    destination = cron_dir / "job"
    destination.write_text("replacement job\n")

    monkeypatch.setattr(undo, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(undo.utils, "QUARANTINE_DIR", quarantine)

    entry = _restore_entry(destination, saved)

    entry["undo"]["sha256"] = hashlib.sha256(b"quarantined job\n").hexdigest()

    success, detail = undo._restore_file(entry, entry["undo"])

    assert success is False
    assert "Refusing to overwrite" in detail
    assert destination.read_text() == "replacement job\n"


def test_restore_file_accepts_valid_sha256(monkeypatch, tmp_path):
    import hashlib

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir()

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir()

    saved = quarantine / "job.backup"
    saved.write_text("valid job\n")
    saved.chmod(0o600)

    destination = cron_dir / "job"

    monkeypatch.setattr(undo, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(undo.utils, "QUARANTINE_DIR", quarantine)

    entry = _restore_entry(destination, saved)

    entry["undo"]["sha256"] = hashlib.sha256(b"valid job\n").hexdigest()

    success, detail = undo._restore_file(entry, entry["undo"])

    assert success is True, detail
    assert destination.read_text() == "valid job\n"


def test_restore_file_staging_failure_preserves_destination(monkeypatch, tmp_path):
    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir()

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir()

    saved = quarantine / "job.backup"
    saved.write_text("original job\n")
    saved.chmod(0o600)

    destination = cron_dir / "job"

    monkeypatch.setattr(undo, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(undo.utils, "QUARANTINE_DIR", quarantine)

    def fail_ownership(*args, **kwargs):
        raise PermissionError("simulated ownership failure")

    monkeypatch.setattr(undo.os, "fchown", fail_ownership)

    entry = _restore_entry(destination, saved)

    success, detail = undo._restore_file(entry, entry["undo"])

    assert success is False
    assert "simulated ownership failure" in detail
    assert not destination.exists()
    assert list(cron_dir.iterdir()) == []


def test_restore_file_refuses_symlink_destination(monkeypatch, tmp_path):
    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir()

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir()

    saved = quarantine / "job.backup"
    saved.write_text("quarantined job\n")
    saved.chmod(0o600)

    target = tmp_path / "important"
    target.write_text("original content\n")

    destination = cron_dir / "job"
    destination.symlink_to(target)

    monkeypatch.setattr(undo, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(undo.utils, "QUARANTINE_DIR", quarantine)

    entry = _restore_entry(destination, saved)

    success, detail = undo._restore_file(entry, entry["undo"])

    assert success is False
    assert "Refusing to overwrite" in detail
    assert destination.is_symlink()
    assert target.read_text() == "original content\n"
    assert list(cron_dir.iterdir()) == [destination]


def test_restore_file_publication_failure_preserves_source(monkeypatch, tmp_path):
    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir()

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir()

    saved = quarantine / "job.backup"
    saved.write_text("original job\n")
    saved.chmod(0o600)

    destination = cron_dir / "job"

    monkeypatch.setattr(undo, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(undo.utils, "QUARANTINE_DIR", quarantine)

    def fail_publication(*args, **kwargs):
        raise OSError("simulated publication failure")

    monkeypatch.setattr(undo.os, "link", fail_publication)

    entry = _restore_entry(destination, saved)

    success, detail = undo._restore_file(entry, entry["undo"])

    assert success is False
    assert "simulated publication failure" in detail
    assert not destination.exists()
    assert saved.read_text() == "original job\n"
    assert list(cron_dir.iterdir()) == []


def test_restore_file_reports_post_publication_sync_failure(monkeypatch, tmp_path):
    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir()

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir()

    saved = quarantine / "job.backup"
    saved.write_text("restored job\n")
    saved.chmod(0o600)

    destination = cron_dir / "job"

    monkeypatch.setattr(undo, "CRON_DIRS", (str(cron_dir),))
    monkeypatch.setattr(
        undo.utils,
        "QUARANTINE_DIR",
        quarantine,
    )

    original_fsync = undo.os.fsync
    cron_stat = cron_dir.stat()

    def fail_destination_sync(fd):
        info = undo.os.fstat(fd)

        if info.st_dev == cron_stat.st_dev and info.st_ino == cron_stat.st_ino:
            raise OSError("simulated directory sync failure")

        return original_fsync(fd)

    monkeypatch.setattr(undo.os, "fsync", fail_destination_sync)

    entry = _restore_entry(destination, saved)

    success, detail = undo._restore_file(
        entry,
        entry["undo"],
    )

    assert success is False

    assert destination.exists()
    assert destination.read_text() == "restored job\n"

    assert saved.exists()

    assert "published" in detail.lower()
    assert "durability" in detail.lower()
    assert "unconfirmed" in detail.lower()

    assert list(cron_dir.iterdir()) == [destination]


def test_execute_undo_reports_uncertain_command_outcome(monkeypatch):
    from erislite.response.rapid_response import undo
    from erislite.response.rapid_response.utils import CommandOutcomeUncertain

    commands = []

    def run(command):
        commands.append(command)
        raise CommandOutcomeUncertain("Simulated undo timeout")

    monkeypatch.setattr(undo, "run_cmd", run)

    entry = {
        "type": "lock_user",
        "data": {"username": "testuser"},
        "undo": ["usermod", "-U", "testuser"],
        "status": "succeeded",
    }

    success, detail = undo._execute_undo(entry)

    assert success is False
    assert "Undo outcome uncertain" in detail
    assert "Inspect system state before retrying" in detail
    assert commands == [["usermod", "-U", "testuser"]]


def test_execute_undo_preserves_normal_command_failure(monkeypatch):
    from erislite.response.rapid_response import undo

    monkeypatch.setattr(
        undo,
        "run_cmd",
        lambda command: (1, "", "Simulated command failure"),
    )

    entry = {
        "type": "lock_user",
        "data": {"username": "testuser"},
        "undo": ["usermod", "-U", "testuser"],
        "status": "succeeded",
    }

    success, detail = undo._execute_undo(entry)

    assert success is False
    assert detail == "Simulated command failure"


def test_execute_undo_preserves_successful_command_behavior(monkeypatch):
    from erislite.response.rapid_response import undo

    monkeypatch.setattr(
        undo,
        "run_cmd",
        lambda command: (0, "", ""),
    )

    entry = {
        "type": "lock_user",
        "data": {"username": "testuser"},
        "undo": ["usermod", "-U", "testuser"],
        "status": "succeeded",
    }

    success, detail = undo._execute_undo(entry)

    assert success is True
    assert detail == "usermod -U testuser"


def test_undo_eligibility_by_action_status():
    from erislite.response.rapid_response import undo

    for status in ("succeeded", "partial"):
        assert undo._is_undo_eligible({"status": status, "undo": ["example"]})

    for status in (
        "pending",
        "failed",
        "uncertain",
        "unexpected",
        None,
    ):
        assert not undo._is_undo_eligible({"status": status, "undo": ["example"]})


def test_undo_eligibility_preserves_legacy_records():
    from erislite.response.rapid_response import undo

    assert undo._is_undo_eligible({"undo": ["example"]})


def test_undo_eligibility_requires_recovery_metadata():
    from erislite.response.rapid_response import undo

    assert not undo._is_undo_eligible({"status": "succeeded", "undo": None})


def test_execute_undo_refuses_uncertain_action(monkeypatch):
    from unittest.mock import Mock

    from erislite.response.rapid_response import undo

    run = Mock()
    monkeypatch.setattr(undo, "run_cmd", run)

    entry = {
        "type": "lock_user",
        "data": {"username": "testuser"},
        "undo": ["usermod", "-U", "testuser"],
        "status": "uncertain",
    }

    success, detail = undo._execute_undo(entry)

    assert success is False
    assert "not eligible" in detail
    run.assert_not_called()


def test_execute_undo_refuses_uncertain_file_restore(monkeypatch):
    from unittest.mock import Mock

    from erislite.response.rapid_response import undo

    restore = Mock()
    monkeypatch.setattr(undo, "_restore_file", restore)

    entry = {
        "type": "remove_cron",
        "status": "uncertain",
        "undo": {
            "type": "restore_file",
            "source": "example-backup",
            "destination": "example-destination",
        },
    }

    success, detail = undo._execute_undo(entry)

    assert success is False
    assert "not eligible" in detail
    restore.assert_not_called()


def test_run_undo_excludes_uncertain_actions(monkeypatch, tmp_path):
    import json
    from unittest.mock import Mock

    from erislite.response.rapid_response import undo

    path = tmp_path / "response.json"

    path.write_text(
        json.dumps(
            {
                "actions": [
                    {
                        "type": "lock_user",
                        "status": "uncertain",
                        "undo": ["usermod", "-U", "testuser"],
                    }
                ]
            }
        )
    )
    path.chmod(0o600)

    monkeypatch.setattr(undo, "clear_screen", lambda: None)
    monkeypatch.setattr(undo, "pause_return", lambda: None)

    execute = Mock()
    monkeypatch.setattr(undo, "_execute_undo", execute)

    undo.run_undo(path)

    execute.assert_not_called()


def test_run_undo_halts_after_failed_operation(monkeypatch, tmp_path):
    import json
    from unittest.mock import Mock

    from erislite.response.rapid_response import undo

    path = tmp_path / "response.json"

    path.write_text(
        json.dumps(
            {
                "actions": [
                    {
                        "type": "lock_user",
                        "status": "succeeded",
                        "undo": ["usermod", "-U", "firstuser"],
                    },
                    {
                        "type": "lock_user",
                        "status": "succeeded",
                        "undo": ["usermod", "-U", "seconduser"],
                    },
                ]
            }
        )
    )
    path.chmod(0o600)

    monkeypatch.setattr(undo, "clear_screen", lambda: None)
    monkeypatch.setattr(undo, "pause_return", lambda: None)
    monkeypatch.setattr(undo.Confirm, "ask", lambda *args, **kwargs: True)

    execute = Mock(return_value=(False, "Simulated undo failure"))
    monkeypatch.setattr(undo, "_execute_undo", execute)

    undo.run_undo(path)

    assert execute.call_count == 1


def test_run_undo_continues_after_success(monkeypatch, tmp_path):
    import json
    from unittest.mock import Mock

    from erislite.response.rapid_response import undo

    path = tmp_path / "response.json"

    path.write_text(
        json.dumps(
            {
                "actions": [
                    {
                        "type": "lock_user",
                        "status": "succeeded",
                        "undo": ["usermod", "-U", "firstuser"],
                    },
                    {
                        "type": "lock_user",
                        "status": "succeeded",
                        "undo": ["usermod", "-U", "seconduser"],
                    },
                ]
            }
        )
    )
    path.chmod(0o600)

    monkeypatch.setattr(undo, "clear_screen", lambda: None)
    monkeypatch.setattr(undo, "pause_return", lambda: None)
    monkeypatch.setattr(undo.Confirm, "ask", lambda *args, **kwargs: True)

    execute = Mock(return_value=(True, "Restored"))
    monkeypatch.setattr(undo, "_execute_undo", execute)

    undo.run_undo(path)

    assert execute.call_count == 2


def _prepare_replay_test(monkeypatch, tmp_path):
    import json

    from erislite.response.rapid_response import undo

    path = tmp_path / "response.json"
    path.write_text(
        json.dumps(
            {
                "actions": [
                    {
                        "type": "lock_user",
                        "status": "succeeded",
                        "data": {"username": "testuser"},
                        "undo": ["usermod", "-U", "testuser"],
                    }
                ]
            }
        )
    )
    path.chmod(0o600)

    monkeypatch.setattr(undo, "clear_screen", lambda: None)
    monkeypatch.setattr(undo, "pause_return", lambda: None)
    monkeypatch.setattr(
        undo.Confirm,
        "ask",
        lambda *args, **kwargs: True,
    )

    return path


def test_run_undo_does_not_replay_successful_operation(monkeypatch, tmp_path):
    from unittest.mock import Mock

    from erislite.response.rapid_response import undo

    path = _prepare_replay_test(monkeypatch, tmp_path)

    execute = Mock(return_value=(True, "Restored"))
    monkeypatch.setattr(undo, "_execute_undo", execute)

    undo.run_undo(path)
    undo.run_undo(path)

    assert execute.call_count == 1


def test_run_undo_does_not_retry_failed_operation(monkeypatch, tmp_path):
    from unittest.mock import Mock

    from erislite.response.rapid_response import undo

    path = _prepare_replay_test(monkeypatch, tmp_path)

    execute = Mock(return_value=(False, "Simulated failure"))
    monkeypatch.setattr(undo, "_execute_undo", execute)

    undo.run_undo(path)
    undo.run_undo(path)

    assert execute.call_count == 1


def test_run_undo_does_not_replay_after_interruption(monkeypatch, tmp_path):
    from unittest.mock import Mock

    import pytest

    from erislite.response.rapid_response import undo

    path = _prepare_replay_test(monkeypatch, tmp_path)

    execute = Mock(side_effect=KeyboardInterrupt())
    monkeypatch.setattr(undo, "_execute_undo", execute)

    with pytest.raises(KeyboardInterrupt):
        undo.run_undo(path)

    # Simulate restarting the recovery workflow.
    execute.reset_mock()
    execute.side_effect = None
    execute.return_value = (True, "Restored")

    undo.run_undo(path)

    execute.assert_not_called()


def test_undo_refuses_execution_when_intent_write_fails(monkeypatch, tmp_path):
    from unittest.mock import Mock

    from erislite.response.rapid_response import undo, undo_journal

    path = _prepare_replay_test(monkeypatch, tmp_path)

    execute = Mock(return_value=(True, "Restored"))
    monkeypatch.setattr(undo, "_execute_undo", execute)

    def fail_write(*args, **kwargs):
        raise OSError("Simulated journal write failure")

    monkeypatch.setattr(undo_journal, "record_undo_state", fail_write)

    undo.run_undo(path)

    execute.assert_not_called()


def test_undo_completion_write_failure_blocks_replay(monkeypatch, tmp_path):
    from unittest.mock import Mock

    from erislite.response.rapid_response import undo, undo_journal

    path = _prepare_replay_test(monkeypatch, tmp_path)

    execute = Mock(return_value=(True, "Restored"))
    monkeypatch.setattr(undo, "_execute_undo", execute)

    original = undo_journal.record_undo_state

    def fail_completion(log_file, state, index, entry, status):
        if status != "started":
            raise OSError("Simulated completion write failure")
        return original(log_file, state, index, entry, status)

    monkeypatch.setattr(undo_journal, "record_undo_state", fail_completion)

    undo.run_undo(path)
    undo.run_undo(path)

    assert execute.call_count == 1


def test_undo_refuses_corrupted_journal(monkeypatch, tmp_path):
    from unittest.mock import Mock

    from erislite.response.rapid_response import undo, undo_journal

    path = _prepare_replay_test(monkeypatch, tmp_path)

    journal = undo_journal.journal_path(path)
    journal.write_text('{"version": 1, "attempts": "invalid"}')
    journal.chmod(0o600)

    execute = Mock(return_value=(True, "Restored"))
    monkeypatch.setattr(undo, "_execute_undo", execute)

    undo.run_undo(path)

    execute.assert_not_called()


def test_concurrent_undo_lock_refuses_second_session(tmp_path):
    import pytest

    from erislite.response.rapid_response import undo_journal

    path = tmp_path / "response.json"

    with undo_journal.exclusive_undo_lock(path):
        with pytest.raises(ValueError, match="Another undo session"):
            with undo_journal.exclusive_undo_lock(path):
                pass


def test_deleted_undo_journal_does_not_allow_replay(monkeypatch, tmp_path):
    from unittest.mock import Mock

    from erislite.response.rapid_response import undo, undo_journal

    path = _prepare_replay_test(monkeypatch, tmp_path)

    execute = Mock(return_value=(True, "Restored"))
    monkeypatch.setattr(undo, "_execute_undo", execute)

    # First recovery succeeds and creates its journal.
    undo.run_undo(path)
    assert execute.call_count == 1

    journal = undo_journal.journal_path(path)
    assert journal.exists()

    # Simulate accidental deletion of the recovery journal.
    journal.unlink()

    # Reopening the original log must not replay the operation.
    undo.run_undo(path)

    assert execute.call_count == 1


def test_undo_lock_rejects_world_writable_ancestor(tmp_path):
    import pytest

    from erislite.response.rapid_response import undo_journal

    # Simulate an unsafe source or runtime directory.
    unsafe_parent = tmp_path / "unsafe_parent"
    unsafe_parent.mkdir()
    unsafe_parent.chmod(0o777)

    # The immediate log directory appears secure.
    log_dir = unsafe_parent / "rapid_response"
    log_dir.mkdir(mode=0o700)

    log_file = log_dir / "response.json"
    log_file.write_text("{}")
    log_file.chmod(0o600)

    # A secure immediate directory is not sufficient when
    # an ancestor can be replaced by another local user.
    with pytest.raises(ValueError, match="writable ancestor"):
        with undo_journal.exclusive_undo_lock(log_file):
            pass


@pytest.mark.parametrize("condition", ["missing", "null"])
def test_restore_file_rejects_missing_sha256(
    monkeypatch,
    tmp_path,
    condition,
):
    """Require manual reconciliation for digest-free backups."""

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    saved = quarantine / "job.backup"
    content = b"# legacy cron job\n"

    saved.write_bytes(content)
    saved.chmod(0o600)

    destination = cron_dir / "job"

    monkeypatch.setattr(
        undo,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    monkeypatch.setattr(
        undo.utils,
        "QUARANTINE_DIR",
        quarantine,
    )

    entry = _restore_entry(destination, saved)

    if condition == "missing":
        entry["undo"].pop("sha256")
    else:
        entry["undo"]["sha256"] = None

    success, detail = undo._restore_file(
        entry,
        entry["undo"],
    )

    assert success is False
    assert "missing backup sha-256" in detail.lower()
    assert "manual recovery" in detail.lower()
    assert not destination.exists()
    assert saved.read_bytes() == content


@pytest.mark.parametrize(
    "digest",
    [
        "",
        "invalid",
        "a" * 63,
        "a" * 65,
        "z" * 64,
        123,
        [],
    ],
)
def test_restore_file_rejects_malformed_sha256(
    monkeypatch,
    tmp_path,
    digest,
):
    """Reject malformed recovery integrity metadata."""

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    saved = quarantine / "job.backup"
    content = b"# test cron job\n"

    saved.write_bytes(content)
    saved.chmod(0o600)

    destination = cron_dir / "job"

    monkeypatch.setattr(
        undo,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    monkeypatch.setattr(
        undo.utils,
        "QUARANTINE_DIR",
        quarantine,
    )

    entry = _restore_entry(destination, saved)
    entry["undo"]["sha256"] = digest

    success, detail = undo._restore_file(
        entry,
        entry["undo"],
    )

    assert success is False
    assert "invalid backup sha-256" in detail.lower()
    assert not destination.exists()
    assert saved.read_bytes() == content


@pytest.mark.parametrize("include_digest", [False, True])
def test_restore_file_rejects_recovery_manifest(
    monkeypatch,
    tmp_path,
    include_digest,
):
    """Never treat recovery manifests as cron backup payloads."""

    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir(mode=0o700)

    quarantine = tmp_path / "quarantine"
    quarantine.mkdir(mode=0o700)

    manifest = quarantine / "job.backup.recovery.json"
    content = b'{"version": 1, "status": "prepared"}'

    manifest.write_bytes(content)
    manifest.chmod(0o600)

    destination = cron_dir / "job"

    monkeypatch.setattr(
        undo,
        "CRON_DIRS",
        (str(cron_dir),),
    )

    monkeypatch.setattr(
        undo.utils,
        "QUARANTINE_DIR",
        quarantine,
    )

    entry = _restore_entry(destination, manifest)

    if not include_digest:
        entry["undo"].pop("sha256")

    success, detail = undo._restore_file(
        entry,
        entry["undo"],
    )

    assert success is False
    assert "recovery manifest" in detail.lower()
    assert not destination.exists()
    assert manifest.read_bytes() == content


@pytest.mark.parametrize("raw", ["-1", "-0", "4", "1.0", "x", "١"])
def test_select_and_undo_rejects_out_of_range(monkeypatch, tmp_path, raw):
    from erislite.response.rapid_response import undo

    for name in ("a", "b", "c"):
        log = tmp_path / f"rapid_response_{name}.json"
        log.write_text("{}")
        log.chmod(0o600)

    called = []
    monkeypatch.setattr(undo, "LOG_DIR", tmp_path)
    monkeypatch.setattr(undo, "Prompt", type("P", (), {"ask": staticmethod(lambda *a, **k: raw)}))
    monkeypatch.setattr(undo, "run_undo", called.append)
    monkeypatch.setattr(undo, "pause_return", lambda: None)
    monkeypatch.setattr(undo, "clear_screen", lambda: None)

    undo.select_and_undo()

    assert called == []
