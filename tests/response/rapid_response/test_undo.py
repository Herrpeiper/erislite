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
        },
    }


def test_restore_file_restores_without_world_write(monkeypatch, tmp_path):
    cron_dir = tmp_path / "cron.d"
    cron_dir.mkdir()
    quarantine = tmp_path / "quarantine"
    quarantine.mkdir()
    saved = quarantine / "etc_cron.d_job.1"
    saved.write_text("job\n")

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
