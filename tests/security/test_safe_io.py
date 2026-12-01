import json
import os

import pytest

from erislite.security import safe_io


def test_write_private_json_creates_dirs_and_private_file(tmp_path):
    target = tmp_path / "a" / "b" / "log.json"

    safe_io.write_private_json(target, {"ok": True})

    assert json.loads(target.read_text()) == {"ok": True}
    assert target.stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "a").stat().st_mode & 0o777 == 0o700


def test_write_replaces_planted_symlink_instead_of_following_it(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("original")
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "out.json").symlink_to(victim)

    safe_io.write_private_text(logs / "out.json", "new")

    assert victim.read_text() == "original"
    assert not (logs / "out.json").is_symlink()
    assert (logs / "out.json").read_text() == "new"


def test_write_does_not_modify_hard_linked_inode(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("original")
    logs = tmp_path / "logs"
    logs.mkdir()
    os.link(victim, logs / "out.json")

    safe_io.write_private_text(logs / "out.json", "new")

    assert victim.read_text() == "original"


def test_untrusted_directory_symlink_is_refused(monkeypatch, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "logs").symlink_to(elsewhere)

    monkeypatch.setattr(safe_io, "_trusted_owner", lambda uid: False)

    with pytest.raises(safe_io.UnsafePathError):
        safe_io.write_private_text(tmp_path / "logs" / "out.txt", "x")

    assert list(elsewhere.iterdir()) == []


def test_trusted_directory_symlink_is_followed(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "logs").symlink_to(real)

    safe_io.write_private_text(tmp_path / "logs" / "out.txt", "x")

    assert (real / "out.txt").read_text() == "x"


def test_write_sets_requested_mode(tmp_path):
    target = tmp_path / "profile.json"

    safe_io.write_private_json(target, {}, mode=0o444)

    assert target.stat().st_mode & 0o777 == 0o444


def test_private_text_writer_only_writes_on_success(tmp_path):
    target = tmp_path / "report.txt"

    with pytest.raises(RuntimeError):
        with safe_io.private_text_writer(target) as file:
            file.write("partial")
            raise RuntimeError("boom")

    assert not target.exists()

    with safe_io.private_text_writer(target) as file:
        file.write("done")

    assert target.read_text() == "done"


def test_read_regular_bytes_refuses_symlink(tmp_path):
    real = tmp_path / "real"
    real.write_text("x")
    link = tmp_path / "link"
    link.symlink_to(real)

    with pytest.raises(OSError):
        safe_io.read_regular_bytes(link)


def test_write_private_bytes_syncs_file_and_directory(monkeypatch, tmp_path):
    import os
    import stat

    from erislite.security import safe_io

    target = tmp_path / "test.json"
    original_fsync = os.fsync
    synced = []

    def tracked_fsync(fd):
        synced.append(os.fstat(fd).st_mode)
        return original_fsync(fd)

    monkeypatch.setattr(safe_io.os, "fsync", tracked_fsync)

    result = safe_io.write_private_bytes(target, b"test content")

    assert result == target
    assert target.read_bytes() == b"test content"
    assert len(synced) == 2
    assert stat.S_ISREG(synced[0])
    assert stat.S_ISDIR(synced[1])


def test_write_private_bytes_reports_uncertain_publication(monkeypatch, tmp_path):
    import errno
    import os
    import stat

    import pytest

    from erislite.security import safe_io

    target = tmp_path / "test.json"
    target.write_bytes(b"original content")

    original_fsync = os.fsync

    def failing_fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "Directory synchronization failed")

        return original_fsync(fd)

    monkeypatch.setattr(safe_io.os, "fsync", failing_fsync)

    with pytest.raises(safe_io.PublicationUncertainError):
        safe_io.write_private_bytes(target, b"updated content")

    assert target.read_bytes() == b"updated content"
    assert not list(tmp_path.glob(".*.tmp"))


def test_write_private_bytes_preserves_original_on_sync_failure(monkeypatch, tmp_path):
    import errno
    import os
    import stat

    import pytest

    from erislite.security import safe_io

    target = tmp_path / "test.json"
    target.write_bytes(b"original content")

    original_fsync = os.fsync

    def failing_fsync(fd):
        if stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "File synchronization failed")

        return original_fsync(fd)

    monkeypatch.setattr(safe_io.os, "fsync", failing_fsync)

    with pytest.raises(OSError) as exc:
        safe_io.write_private_bytes(target, b"updated content")

    assert not isinstance(exc.value, safe_io.PublicationUncertainError)
    assert target.read_bytes() == b"original content"
    assert not list(tmp_path.glob(".*.tmp"))


def test_new_directory_hierarchy_is_synchronized(monkeypatch, tmp_path):
    import os
    import stat

    from erislite.security import safe_io

    target = tmp_path / "logs" / "response" / "audit.json"
    original_fsync = os.fsync
    synced = []

    def tracked_fsync(fd):
        synced.append(os.fstat(fd).st_mode)
        return original_fsync(fd)

    monkeypatch.setattr(safe_io.os, "fsync", tracked_fsync)

    safe_io.write_private_bytes(target, b"audit record")

    assert target.read_bytes() == b"audit record"
    assert len(synced) == 4
    assert stat.S_ISDIR(synced[0])
    assert stat.S_ISDIR(synced[1])
    assert stat.S_ISREG(synced[2])
    assert stat.S_ISDIR(synced[3])


def test_directory_sync_failure_aborts_file_write(monkeypatch, tmp_path):
    import errno
    import os
    import stat

    import pytest

    from erislite.security import safe_io

    directory = tmp_path / "new-directory"
    target = directory / "audit.json"
    original_fsync = os.fsync

    def failing_fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "Directory synchronization failed")

        return original_fsync(fd)

    monkeypatch.setattr(safe_io.os, "fsync", failing_fsync)

    with pytest.raises(safe_io.PublicationUncertainError):
        safe_io.write_private_bytes(target, b"audit record")

    assert directory.is_dir()
    assert not target.exists()
    assert not list(directory.iterdir())
