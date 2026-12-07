"""Protected Rapid Response storage regression tests."""

import os
import stat

import pytest

from erislite.response.rapid_response import runtime_storage, utils


def test_root_runtime_paths_are_outside_checkout():
    logs, quarantine = utils.runtime_paths(0)
    assert logs == runtime_storage.ROOT_STORAGE / "logs"
    assert quarantine == runtime_storage.ROOT_STORAGE / "quarantine"


def test_unprivileged_runtime_paths_remain_in_checkout():
    logs, quarantine = utils.runtime_paths(1000)
    assert logs == utils.REPO_ROOT / "data/logs/rapid_response"
    assert quarantine == utils.REPO_ROOT / "data/quarantine/rapid_response"


def test_initialize_private_storage(tmp_path):
    root = tmp_path / "erislite" / "rapid_response"
    logs, quarantine = runtime_storage.initialize_runtime_storage(root)
    for path in (root.parent, root, logs, quarantine):
        info = path.stat()
        assert stat.S_ISDIR(info.st_mode)
        assert stat.S_IMODE(info.st_mode) == 0o700
        assert info.st_uid == os.geteuid()
    # Reinitialization of a trusted tree is idempotent.
    assert runtime_storage.initialize_runtime_storage(root) == (logs, quarantine)


def test_existing_permissive_storage_is_rejected(tmp_path):
    root = tmp_path / "erislite" / "rapid_response"
    runtime_storage.initialize_runtime_storage(root)
    (root / "logs").chmod(0o755)
    with pytest.raises(ValueError, match="Unsafe Rapid Response storage"):
        runtime_storage.initialize_runtime_storage(root)
    assert stat.S_IMODE((root / "logs").stat().st_mode) == 0o755


def test_symlinked_runtime_directory_is_rejected(tmp_path):
    parent = tmp_path / "erislite"
    parent.mkdir(mode=0o700)
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    (parent / "rapid_response").symlink_to(target, target_is_directory=True)
    with pytest.raises(OSError):
        runtime_storage.initialize_runtime_storage(parent / "rapid_response")


def test_writable_ancestor_is_rejected(tmp_path):
    unsafe = tmp_path / "unsafe"
    unsafe.mkdir()
    unsafe.chmod(0o777)
    try:
        with pytest.raises(ValueError, match="writable ancestor"):
            runtime_storage.initialize_runtime_storage(unsafe / "erislite" / "rapid_response")
    finally:
        unsafe.chmod(0o700)


def test_existing_legacy_data_is_not_migrated(tmp_path):
    old = tmp_path / "legacy" / "rapid_response_1.json"
    old.parent.mkdir()
    old.write_text("legacy response")
    runtime_storage.initialize_runtime_storage(tmp_path / "erislite" / "rapid_response")
    assert old.read_text() == "legacy response"


def test_root_log_path_initializes_protected_storage(monkeypatch):
    calls = []
    monkeypatch.setattr(utils.os, "geteuid", lambda: 0)
    monkeypatch.setattr(utils, "LOG_DIR", runtime_storage.ROOT_STORAGE / "logs")
    monkeypatch.setattr(utils, "initialize_runtime_storage", lambda: calls.append(True))
    path = utils.log_path()
    assert path.parent == runtime_storage.ROOT_STORAGE / "logs"
    assert calls == [True]


def test_root_log_path_fails_closed_when_storage_initialization_fails(monkeypatch):
    monkeypatch.setattr(utils.os, "geteuid", lambda: 0)
    monkeypatch.setattr(utils, "LOG_DIR", runtime_storage.ROOT_STORAGE / "logs")

    def fail():
        raise OSError("Simulated storage initialization failure")

    monkeypatch.setattr(utils, "initialize_runtime_storage", fail)
    with pytest.raises(OSError, match="storage initialization failure"):
        utils.log_path()


def test_symlinked_storage_ancestor_is_rejected(tmp_path):
    """Protected runtime storage must not traverse symlinked ancestors."""

    target = tmp_path / "target"
    target.mkdir(mode=0o700)

    redirected = tmp_path / "redirected"
    redirected.symlink_to(target, target_is_directory=True)

    root = redirected / "erislite" / "rapid_response"

    with pytest.raises((OSError, ValueError)):
        runtime_storage.initialize_runtime_storage(root)

    assert not (target / "erislite").exists()


@pytest.mark.parametrize(
    "directory",
    [
        "vendor",
        "runtime",
        "logs",
        "quarantine",
    ],
)
@pytest.mark.parametrize("mode", [0o755, 0o770, 0o777])
def test_unsafe_storage_permissions_are_rejected(tmp_path, directory, mode):
    """Reject unsafe permissions throughout protected storage."""

    root = tmp_path / "erislite" / "rapid_response"
    logs, quarantine = runtime_storage.initialize_runtime_storage(root)

    paths = {
        "vendor": root.parent,
        "runtime": root,
        "logs": logs,
        "quarantine": quarantine,
    }

    target = paths[directory]
    target.chmod(mode)

    try:
        with pytest.raises(ValueError, match="Unsafe Rapid Response storage"):
            runtime_storage.initialize_runtime_storage(root)

        assert stat.S_IMODE(target.stat().st_mode) == mode

    finally:
        target.chmod(0o700)


@pytest.mark.parametrize(
    "directory",
    ["vendor", "runtime", "logs", "quarantine"],
)
def test_untrusted_storage_owner_is_rejected(tmp_path, monkeypatch, directory):
    """Reject directories owned by another user, even with mode 0700."""

    root = tmp_path / "erislite" / "rapid_response"
    logs, quarantine = runtime_storage.initialize_runtime_storage(root)

    paths = {
        "vendor": root.parent,
        "runtime": root,
        "logs": logs,
        "quarantine": quarantine,
    }

    target = paths[directory].stat()
    real_fstat = os.fstat
    untrusted_uid = os.geteuid() + 1

    def simulated_fstat(fd):
        info = real_fstat(fd)

        if (info.st_dev, info.st_ino) == (
            target.st_dev,
            target.st_ino,
        ):
            fields = list(info)
            fields[4] = untrusted_uid
            return os.stat_result(fields)

        return info

    monkeypatch.setattr(
        runtime_storage.os,
        "fstat",
        simulated_fstat,
    )

    with pytest.raises(ValueError, match="Unsafe Rapid Response storage"):
        runtime_storage.initialize_runtime_storage(root)


@pytest.mark.parametrize(
    "directory",
    ["vendor", "runtime", "logs", "quarantine"],
)
def test_storage_directory_replacement_is_rejected(tmp_path, monkeypatch, directory):
    """Reject protected directories replaced during initialization."""

    root = tmp_path / "erislite" / "rapid_response"
    logs, quarantine = runtime_storage.initialize_runtime_storage(root)

    paths = {
        "vendor": root.parent,
        "runtime": root,
        "logs": logs,
        "quarantine": quarantine,
    }

    target = paths[directory]
    displaced = target.with_name(f"displaced_{target.name}")
    original_open = runtime_storage._open_private_child
    replaced = False

    def replacing_open(parent_fd, name):
        nonlocal replaced

        fd = original_open(parent_fd, name)

        if name == target.name and not replaced:
            target.rename(displaced)
            target.mkdir(mode=0o700)
            replaced = True

        return fd

    monkeypatch.setattr(
        runtime_storage,
        "_open_private_child",
        replacing_open,
    )

    with pytest.raises(ValueError, match="storage directory changed"):
        runtime_storage.initialize_runtime_storage(root)

    assert replaced
    assert displaced.is_dir()


def test_storage_anchor_replacement_is_rejected(tmp_path, monkeypatch):
    """Reject replacement of the protected storage anchor."""

    anchor = tmp_path / "anchor"
    anchor.mkdir(mode=0o700)

    root = anchor / "erislite" / "rapid_response"
    runtime_storage.initialize_runtime_storage(root)

    displaced = tmp_path / "displaced_anchor"
    original_open = runtime_storage._open_private_child
    replaced = False

    def replacing_open(parent_fd, name):
        nonlocal replaced

        fd = original_open(parent_fd, name)

        if name == "erislite" and not replaced:
            anchor.rename(displaced)
            anchor.mkdir(mode=0o700)
            replaced = True

        return fd

    monkeypatch.setattr(
        runtime_storage,
        "_open_private_child",
        replacing_open,
    )

    with pytest.raises(ValueError, match="storage directory changed"):
        runtime_storage.initialize_runtime_storage(root)

    assert replaced
    assert displaced.is_dir()
    assert not (anchor / "erislite").exists()
