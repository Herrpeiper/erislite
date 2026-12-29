# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       actions.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2025-06-01
# Last Updated: 2026-12-21
# Description:  Rapid Response containment and remediation actions.
# ---------------------------------------------------------------------------

from __future__ import annotations

import hashlib
import os
import pwd
import secrets
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import psutil

from erislite.network.firewall import (
    build_ip_block_commands,
    canonical_ip,
    detect_firewall_backend,
)
from erislite.response.rapid_response import utils
from erislite.response.rapid_response.cron_identity import (
    cron_source_identity,
)
from erislite.response.rapid_response.policy import (
    ResponseMode,
    policy_allows_action,
)
from erislite.response.rapid_response.runtime_storage import (
    _open_strict_directory,
    _verify_directory_identity,
)
from erislite.response.rapid_response.triage import (
    CRON_DIRS,
    _login_uid_min,
    is_suspicious_process_name,
    operator_source_ips,
)
from erislite.response.rapid_response.utils import have, now, run_cmd
from erislite.security.safe_io import (
    UnsafePathError,
    write_private_bytes,
    write_private_json,
)
from erislite.ui.console import console
from erislite.ui.utils import safe_markup

PROTECTED_SHELLS = {
    "/usr/sbin/nologin",
    "/sbin/nologin",
    "/bin/false",
    "/usr/bin/false",
}

_OPERATOR_IP_OVERRIDE: Set[str] = set()
_OPERATOR_CONSOLE_CONFIRMED = False


def _report(message: str) -> None:
    """Show action status. A display failure must never change an action's outcome."""
    try:
        console.print(message)
    except Exception:
        # The outcome is already in the audit entry.
        pass


def set_operator_override(ips: Set[str], console_confirmed: bool) -> None:
    global _OPERATOR_IP_OVERRIDE, _OPERATOR_CONSOLE_CONFIRMED
    _OPERATOR_IP_OVERRIDE = {canonical_ip(ip) or ip for ip in ips}
    _OPERATOR_CONSOLE_CONFIRMED = console_confirmed


def clear_operator_override() -> None:
    set_operator_override(set(), False)


# ---------------------------------------------------------------------------
# Operator and process identity
# ---------------------------------------------------------------------------


def operator_identity() -> Tuple[Set[str], Set[int]]:
    """Return the usernames and UIDs of the person running ErisLITE.

    Under sudo, getuid() is 0, so the old check only ever protected root.
    SUDO_USER and SUDO_UID identify the real operator.
    """

    names: Set[str] = set()
    uids: Set[int] = {os.getuid()}

    sudo_uid = os.environ.get("SUDO_UID", "")

    if sudo_uid.isdigit():
        uids.add(int(sudo_uid))

    sudo_user = os.environ.get("SUDO_USER")

    if sudo_user:
        names.add(sudo_user)

    try:
        names.add(os.getlogin())
    except OSError:
        pass

    for uid in list(uids):
        try:
            names.add(pwd.getpwuid(uid).pw_name)
        except KeyError:
            continue

    return names, uids


def _protected_pids() -> Set[int]:
    pids = {0, 1, os.getpid()}

    try:
        pids.update(parent.pid for parent in psutil.Process().parents())
    except (psutil.Error, OSError):
        pass

    return pids


def process_identity(pid: int) -> Optional[Dict[str, Any]]:
    """Return name, exe and start time for a PID, or None if unavailable."""

    try:
        proc = psutil.Process(pid)
        return {
            "pid": pid,
            "name": proc.name(),
            "exe": proc.exe(),
            "create_time": proc.create_time(),
        }
    except (psutil.Error, OSError):
        return None


def _same_process(data: Dict[str, Any]) -> Tuple[bool, str]:
    """Confirm the PID still belongs to the process triage reported."""

    current = process_identity(data["pid"])

    if current is None:
        return False, "process is gone or cannot be inspected"

    expected_start = data.get("create_time")

    if expected_start is not None and abs(current["create_time"] - expected_start) > 0.01:
        return False, "PID now belongs to a different process"

    if data.get("exe") and current["exe"] != data["exe"]:
        return False, f"executable changed to {current['exe']}"

    return True, ""


def _read_process_cgroup(pid: int) -> str:
    """Read kernel cgroup membership for a process."""
    return Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8")


def _process_service_safety(pid: int) -> Tuple[bool, str]:
    """Allow only processes in identifiable non-service user sessions.

    Fail closed when cgroup ownership is unavailable or ambiguous.
    """
    try:
        content = _read_process_cgroup(pid)
    except (OSError, UnicodeError) as exc:
        return False, f"cannot inspect process cgroup: {exc}"

    paths = []

    for line in content.splitlines():
        parts = line.split(":", 2)

        if len(parts) != 3 or not parts[2].startswith("/"):
            return False, "invalid cgroup membership data"

        paths.append(parts[2])

    if not paths:
        return False, "no cgroup membership information"

    for path in paths:
        components = path.strip("/").split("/")

        if any(component.endswith(".service") for component in components):
            return False, f"process belongs to a managed service: {path}"

    # Only identifiable login sessions qualify for automatic
    # process containment. Unknown cgroup layouts require review.
    for path in paths:
        components = path.strip("/").split("/")

        if "user.slice" in components and any(
            component.startswith("session-")
            and component.endswith(".scope")
            and component[8:-6].isdigit()
            for component in components
        ):
            return True, ""

    return False, "process is not in a verified user session"


# ---------------------------------------------------------------------------
# Action plan
# ---------------------------------------------------------------------------


def build_action_plan(procs, conns, users, crons) -> List[Dict[str, Any]]:
    actions = []
    planned_pids = set()

    for proc in procs:
        planned_pids.add(proc["pid"])
        actions.append(
            {
                "type": "kill_process",
                "label": f"Kill PID {proc['pid']} ({proc['name']}) running from {proc['exe']}",
                "data": proc,
                "undo": None,
            }
        )

    for conn in conns:
        actions.append(
            {
                "type": "block_ip",
                "label": (
                    f"Block outbound to {conn['remote_ip']}: "
                    f"{conn.get('reason', 'suspicious connection')} "
                    f"(local {conn['laddr']})"
                ),
                "data": conn,
                "undo": None,
            }
        )

        pid = conn.get("pid")

        # A firewall block does not always end an established session, so
        # offer to end the shell or netcat process that holds it.
        if pid and pid not in planned_pids and is_suspicious_process_name(conn.get("proc", "")):
            identity = process_identity(pid)

            if identity is not None:
                planned_pids.add(pid)
                actions.append(
                    {
                        "type": "kill_process",
                        "label": (
                            f"Kill PID {pid} ({identity['name']}) holding the "
                            f"connection to {conn['remote_ip']}"
                        ),
                        "data": identity,
                        "undo": None,
                    }
                )

    for user in users:
        actions.append(
            {
                "type": "lock_user",
                "label": f"Lock UID 0 account: {user}",
                "data": {"username": user},
                "undo": ["usermod", "-U", user],
            }
        )

    for finding in crons:
        path = finding["path"]

        actions.append(
            {
                "type": "remove_cron",
                "label": f"Quarantine world-writable cron file: {path}",
                "data": {
                    "path": path,
                    "identity": list(finding["identity"]),
                    "sha256": finding["sha256"],
                    "parent_identity": list(finding["parent_identity"]),
                },
                "undo": None,
            }
        )

    return actions


# ---------------------------------------------------------------------------
# kill_process
# ---------------------------------------------------------------------------


def _kill_process(data: Dict[str, Any], entry: Dict[str, Any]) -> bool:
    pid = data["pid"]

    if pid in _protected_pids():
        entry["result"] = f"Refused: PID {pid} is ErisLITE, an ancestor of it, or init"
        _report(f"[red]Refused to kill PID {pid}: protected process[/]")
        return False

    same, reason = _same_process(data)

    if not same:
        entry["result"] = f"Skipped PID {pid}: {reason}"
        _report(f"[yellow]Skipped PID {pid}: {safe_markup(reason)}[/]")
        # A process that already exited is not a failure.
        return reason.startswith("process is gone")

    safe, reason = _process_service_safety(pid)

    if not safe:
        entry["result"] = f"Refused: PID {pid}: {reason}"
        _report(f"[red]Refused to kill PID {pid}: {safe_markup(reason)}[/]")
        return False

    try:
        os.kill(pid, 9)
    except ProcessLookupError:
        entry["result"] = f"PID {pid} already gone"
        _report(f"[yellow]PID {pid} already gone[/]")
        return True
    except OSError as exc:
        entry["result"] = f"Failed: {exc}"
        _report(f"[red]Failed to kill PID {pid}: {safe_markup(exc)}[/]")
        return False

    entry["result"] = f"Killed PID {pid}"
    _report(f"[green]Killed PID {pid} ({safe_markup(data.get('name', '?'))})[/]")
    return True


# ---------------------------------------------------------------------------
# block_ip
# ---------------------------------------------------------------------------


def _block_ip(data: Dict[str, Any], entry: Dict[str, Any]) -> bool:

    ip = canonical_ip(data["remote_ip"]) or data["remote_ip"]

    try:
        detected = {canonical_ip(addr) or addr for addr in operator_source_ips()}
    except (OSError, psutil.Error, RuntimeError) as exc:
        entry["result"] = f"Refused: operator SSH source inspection failed: {exc}"
        _report(f"[red]{safe_markup(entry['result'])}[/]")
        return False

    # Add any IPs the operator typed in before triage (tmux, screen, console).
    operator_ips = detected | _OPERATOR_IP_OVERRIDE

    if not operator_ips and not _OPERATOR_CONSOLE_CONFIRMED:
        entry["result"] = "Refused: operator SSH source could not be established"
        _report("[red]Refused IP block: operator network identity is unknown.[/]")
        return False

    if ip in operator_ips:
        entry["result"] = f"Refused: {ip} is the source of the operator's SSH session"
        _report(f"[red]Refused to block {safe_markup(ip)}: it is your own SSH session[/]")
        return False

    backend = detect_firewall_backend()

    if backend is None:
        entry["result"] = f"Failed: no supported active firewall detected for {ip}"
        _report(f"[red]No supported active firewall detected. Cannot block {safe_markup(ip)}[/]")
        return False

    commands = build_ip_block_commands(ip, backend)

    if commands is None:
        entry["result"] = (
            f"Failed: {backend} cannot safely block {ip} with the current configuration"
        )
        _report(
            f"[red]{safe_markup(backend)} is active, but Rapid Response cannot "
            f"safely create a block rule for {safe_markup(ip)}[/]"
        )
        return False

    entry["data"]["firewall_backend"] = backend

    for setup in commands.get("setup", []):
        rc, _, err = run_cmd(setup)

        if rc != 0:
            entry["result"] = f"Failed: {backend} setup failed: {err}"
            _report(
                f"[red]Failed to prepare {safe_markup(backend)} block table: {safe_markup(err)}[/]"
            )
            return False

    rc, _, err = run_cmd(commands["apply"])

    if rc != 0 and commands.get("fallback"):
        rc, _, err = run_cmd(commands["fallback"])

    if rc != 0:
        entry["result"] = f"Failed: {err}"
        _report(f"[red]Failed to block {safe_markup(ip)}: {safe_markup(err)}[/]")
        return False

    entry["undo"] = commands["undo"]
    entry["result"] = f"Blocked {ip} using {backend}"
    _report(f"[green]Blocked outbound to {safe_markup(ip)} using {safe_markup(backend)}[/]")

    note = commands.get("established_note")

    if note:
        entry["result"] += f". {note}"
        _report(f"[yellow]{safe_markup(note)}[/]")

    return True


# ---------------------------------------------------------------------------
# lock_user
# ---------------------------------------------------------------------------


def _service_account_safety(uid: int) -> Tuple[bool, str]:
    """Refuse containment when a UID owns a running service process.

    Preserve the existing special handling of UID 0 accounts.
    Fail closed when process ownership cannot be inspected.
    """
    if uid == 0:
        return True, ""

    try:
        for proc in psutil.process_iter(["pid", "uids"]):
            info = proc.info
            process_uids = info.get("uids")

            if process_uids is None:
                return False, "cannot establish process ownership"

            owned_uids = {
                process_uids.real,
                process_uids.effective,
                process_uids.saved,
            }

            if uid not in owned_uids:
                continue

            pid = info["pid"]

            try:
                content = _read_process_cgroup(pid)
            except (OSError, UnicodeError):
                return False, f"cannot inspect cgroup for PID {pid}"

            if not content.strip():
                return False, f"missing cgroup information for PID {pid}"

            for line in content.splitlines():
                parts = line.split(":", 2)

                if len(parts) != 3 or not parts[2].startswith("/"):
                    return False, f"invalid cgroup information for PID {pid}"

                components = parts[2].strip("/").split("/")

                for component in components:
                    if component.endswith(".service") and not component.startswith("user@"):
                        return (
                            False,
                            f"UID {uid} owns running service {component} (PID {pid})",
                        )

    except (psutil.Error, OSError) as exc:
        return False, f"process ownership inspection failed: {exc}"

    return True, ""


def _validate_lock_target(username: str) -> Tuple[bool, str]:
    if not username:
        return False, "username is empty"

    if username == "root":
        return False, "root account cannot be locked by Rapid Response"

    try:
        account = pwd.getpwnam(username)
    except KeyError:
        return False, f"user does not exist: {username}"

    operator_names, operator_uids = operator_identity()

    if username in operator_names or (account.pw_uid in operator_uids and account.pw_uid != 0):
        return False, "current ErisLITE operator cannot be locked"

    if account.pw_shell in PROTECTED_SHELLS:
        return False, f"{username} appears to be a service account"

    if 0 < account.pw_uid < _login_uid_min():
        return (
            False,
            f"{username} is a system account (UID {account.pw_uid})",
        )

    safe, reason = _service_account_safety(account.pw_uid)

    if not safe:
        return False, reason

    return True, ""


def _uid_is_shared(username: str, uid: int) -> bool:
    try:
        accounts = pwd.getpwall()
    except Exception:
        return True

    return any(other.pw_uid == uid and other.pw_name != username for other in accounts)


def _terminate_user_sessions(username: str) -> Tuple[bool, str]:
    """End a user's sessions.

    loginctl and pkill both act on the UID, not the name. For a UID 0 clone
    that would kill every root process, including ErisLITE, so accounts that
    share a UID with another account are never terminated this way.
    """

    try:
        uid = pwd.getpwnam(username).pw_uid
    except KeyError:
        return False, f"user does not exist: {username}"

    if uid == 0 or _uid_is_shared(username, uid):
        return False, (
            f"{username} shares UID {uid} with another account, so killing by user "
            f"would hit that account too. End its sessions by PID (w, who, loginctl list-sessions)"
        )

    err = ""

    if have("loginctl"):
        rc, _, err = run_cmd(["loginctl", "terminate-user", username])

        if rc == 0:
            return True, "sessions terminated with loginctl"

    if have("pkill"):
        rc, _, err = run_cmd(["pkill", "-KILL", "-u", username])

        if rc == 0:
            return True, "user processes terminated with pkill"

        return False, err or "pkill failed"

    return False, err or "no supported session termination command available"


def _password_lock_state(username: str) -> Tuple[Optional[str], str]:
    """Inspect password status without reading or logging password hashes."""

    if not have("passwd"):
        return None, "passwd utility unavailable"

    rc, output, _ = run_cmd(["passwd", "-S", username])

    if rc != 0:
        return None, "password status inspection failed"

    fields = output.split()

    if len(fields) < 2 or fields[0] != username:
        return None, "invalid password status response"

    status = fields[1]

    # shadow-utils prints P/L/NP. RHEL-family passwd prints PS/LK/NP.
    if status in ("P", "PS"):
        return "unlocked", ""

    if status in ("L", "LK"):
        return "locked", ""

    if status == "NP":
        return "passwordless", ""

    return None, "unrecognized password status"


def _lock_user(data: Dict[str, Any], entry: Dict[str, Any]) -> bool:
    username = data["username"]

    # Undo must not be available until a new password lock succeeds.
    entry["undo"] = None

    valid, reason = _validate_lock_target(username)

    if not valid:
        entry["result"] = f"Failed: {reason}"
        _report(f"[red]Cannot contain account {safe_markup(username)}: {safe_markup(reason)}[/]")
        return False

    state, reason = _password_lock_state(username)

    if state != "unlocked":
        if state == "locked":
            reason = "account password was already locked"
        elif state == "passwordless":
            reason = "account has no usable password to lock"

        entry["result"] = f"Refused: {reason}"
        _report(f"[yellow]Refused to lock {safe_markup(username)}: {safe_markup(reason)}[/]")
        return False

    if not have("usermod"):
        entry["result"] = "Failed: usermod not available"
        _report("[red]usermod not available.[/]")
        return False

    rc, _, err = run_cmd(["usermod", "-L", username])

    if rc != 0:
        entry["result"] = f"Failed to lock {username}: {err}"
        _report(f"[red]Failed to lock {safe_markup(username)}: {safe_markup(err)}[/]")
        return False

    # This account was initially unlocked, and our lock succeeded.
    entry["undo"] = ["usermod", "-U", username]

    terminated, detail = _terminate_user_sessions(username)

    if terminated:
        entry["result"] = f"Password authentication locked for {username}; {detail}"
        _report(
            "[green]Locked password authentication and terminated active sessions: "
            f"{safe_markup(username)}[/]"
        )
        return True

    entry["status"] = "partial"

    entry["result"] = (
        f"Password authentication locked for {username}; sessions not terminated: {detail}"
    )

    _report(
        f"[yellow]Locked password authentication for {safe_markup(username)}, "
        f"but active sessions were not terminated: {safe_markup(detail)}[/]"
    )
    _report("[yellow]Review SSH keys and other authentication methods for this account.[/]")

    return True


# ---------------------------------------------------------------------------
# remove_cron
# ---------------------------------------------------------------------------


def _is_cron_path(path: str) -> bool:
    parent = os.path.dirname(os.path.abspath(path))
    return parent in CRON_DIRS


def _cron_source_identity(info: os.stat_result) -> Tuple[int, ...]:
    """Return the shared cron source identity."""
    return cron_source_identity(info)


def _validate_cron_source(
    info: os.stat_result,
    path: str,
) -> None:
    """Reject unsupported or ineligible cron source files."""
    if not stat.S_ISREG(info.st_mode):
        raise UnsafePathError(f"Refusing non-regular cron source: {path}")

    if info.st_nlink != 1:
        raise UnsafePathError(f"Unexpected hard-link count for cron source: {path}")

    if not info.st_mode & stat.S_IWOTH:
        raise UnsafePathError(f"Cron source is not world-writable: {path}")

    if info.st_size > utils.MAX_QUARANTINE_BACKUP_BYTES:
        raise UnsafePathError(f"Cron source exceeds quarantine size limit: {path}")


def _verify_cron_source(
    source_fd: int,
    parent_fd: int,
    name: str,
    expected: os.stat_result,
) -> None:
    """Reject changes to the opened source or its directory entry."""
    current = os.fstat(source_fd)

    named = os.stat(
        name,
        dir_fd=parent_fd,
        follow_symlinks=False,
    )

    identity = _cron_source_identity(expected)

    if _cron_source_identity(current) != identity or _cron_source_identity(named) != identity:
        raise UnsafePathError(f"Cron source changed during quarantine: {name}")


def _verify_cron_content(
    source_fd: int,
    expected: bytes,
    path: str,
) -> None:
    """Reject changes to source contents even when metadata is unchanged."""

    os.lseek(source_fd, 0, os.SEEK_SET)

    with os.fdopen(os.dup(source_fd), "rb") as file:
        current = file.read(utils.MAX_QUARANTINE_BACKUP_BYTES + 1)

    if current != expected:
        raise UnsafePathError(f"Cron source contents changed during quarantine: {path}")


def _validate_cron_action_identity(
    data: Dict[str, Any],
) -> None:
    """Require a valid source identity captured during triage."""

    identity = data.get("identity")
    parent_identity = data.get("parent_identity")
    digest = data.get("sha256")

    if (
        not isinstance(identity, list)
        or len(identity) != 9
        or any(type(value) is not int for value in identity)
    ):
        raise UnsafePathError("Missing or invalid cron source identity")

    if (
        not isinstance(parent_identity, list)
        or len(parent_identity) != 2
        or any(type(value) is not int for value in parent_identity)
    ):
        raise UnsafePathError("Missing or invalid cron parent identity")

    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or any(char not in "0123456789abcdef" for char in digest)
    ):
        raise UnsafePathError("Missing or invalid cron source digest")


def _update_cron_manifest(
    manifest: Path,
    recovery: Dict[str, Any],
    status: str,
) -> None:
    """Persist the latest quarantine containment outcome."""

    if status not in ("contained", "aborted", "uncertain"):
        raise ValueError(f"Invalid quarantine manifest status: {status}")

    updated = {
        **recovery,
        "status": status,
        "updated_at": now(),
    }

    write_private_json(manifest, updated)


def _remove_cron(data: Dict[str, Any], entry: Dict[str, Any]) -> bool:
    path = data["path"]

    if not _is_cron_path(path):
        entry["result"] = f"Refused: {path} is not inside a cron directory"
        _report(f"[red]Refused to remove {safe_markup(path)}: not a cron directory entry[/]")
        return False

    parent_fd = None
    source_fd = None
    manifest_prepared = False
    source_removed = False

    try:
        _validate_cron_action_identity(data)

        source = Path(path)

        if not source.is_absolute() or ".." in source.parts:
            raise UnsafePathError(f"Invalid cron source path: {path}")

        parent_fd = _open_strict_directory(source.parent)

        parent_info = os.fstat(parent_fd)

        if [
            parent_info.st_dev,
            parent_info.st_ino,
        ] != data["parent_identity"]:
            raise UnsafePathError(f"Cron parent directory changed since triage: {path}")

        # Inspect the directory entry without following symlinks.
        initial = os.stat(
            source.name,
            dir_fd=parent_fd,
            follow_symlinks=False,
        )

        _validate_cron_source(initial, path)

        # Open the source relative to the retained parent descriptor.
        source_fd = os.open(
            source.name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=parent_fd,
        )

        info = os.fstat(source_fd)

        _validate_cron_source(info, path)

        if list(_cron_source_identity(info)) != data["identity"]:
            raise UnsafePathError(f"Cron source identity changed since triage: {path}")

        if _cron_source_identity(initial) != _cron_source_identity(info):
            raise UnsafePathError(f"Cron source changed before reading: {path}")

        # Keep the original descriptor open throughout quarantine.
        with os.fdopen(os.dup(source_fd), "rb") as file:
            content = file.read(utils.MAX_QUARANTINE_BACKUP_BYTES + 1)

        if len(content) > utils.MAX_QUARANTINE_BACKUP_BYTES:
            raise UnsafePathError(f"Cron source exceeds quarantine size limit: {path}")

        if len(content) != info.st_size:
            raise UnsafePathError(f"Cron source size changed during reading: {path}")

        _verify_cron_source(
            source_fd,
            parent_fd,
            source.name,
            info,
        )

        _verify_cron_content(source_fd, content, path)

        _verify_cron_source(
            source_fd,
            parent_fd,
            source.name,
            info,
        )

        digest = hashlib.sha256(content).hexdigest()

        if digest != data["sha256"]:
            raise UnsafePathError(f"Cron source contents changed since triage: {path}")

        quarantine = Path(utils.QUARANTINE_DIR) / (
            f"{path.strip('/').replace('/', '_')}.{secrets.token_hex(16)}"
        )

        manifest = quarantine.with_name(quarantine.name + ".recovery.json")

        recovery = {
            "version": 1,
            "status": "prepared",
            "action": "remove_cron",
            "created_at": now(),
            "source": path,
            "backup": str(quarantine),
            "mode": info.st_mode & 0o7777,
            "uid": info.st_uid,
            "gid": info.st_gid,
            "sha256": digest,
        }

        # Preserve the source and recovery metadata before removal.
        write_private_bytes(quarantine, content)
        write_private_json(manifest, recovery)
        manifest_prepared = True

        # Revalidate contents after recovery artifacts are published.
        _verify_cron_content(source_fd, content, path)

        # Reject parent directory replacement.
        _verify_directory_identity(source.parent, parent_fd)

        # Reject source substitution or metadata modification.
        _verify_cron_source(
            source_fd,
            parent_fd,
            source.name,
            info,
        )

        # Remove relative to the retained directory descriptor.
        # The final identity check and unlink are not atomic.
        os.unlink(source.name, dir_fd=parent_fd)
        source_removed = True

        # Preserve recovery metadata immediately after removal.
        entry["undo"] = {
            "type": "restore_file",
            "source": str(quarantine),
            "destination": path,
            "mode": info.st_mode & 0o7777,
            "uid": info.st_uid,
            "gid": info.st_gid,
            "sha256": digest,
        }

        # Persist the removal in the source directory.
        try:
            os.fsync(parent_fd)
        except OSError as exc:
            entry["status"] = "uncertain"
            entry["result"] = (
                f"Cron source removed at {path}, but directory "
                f"synchronization failed: {exc}. "
                f"Quarantined copy: {quarantine}; "
                f"recovery manifest: {manifest}. "
                "Inspect system state before attempting recovery."
            )

            try:
                _update_cron_manifest(
                    manifest,
                    recovery,
                    "uncertain",
                )
            except OSError as manifest_exc:
                entry["result"] += f" Manifest update also failed: {manifest_exc}."

            _report("[red]Cron removal durability uncertain. Manual reconciliation required.[/]")
            return False

        # Record confirmed containment in the recovery manifest.
        try:
            _update_cron_manifest(
                manifest,
                recovery,
                "contained",
            )
        except OSError as exc:
            entry["status"] = "uncertain"
            entry["result"] = (
                f"Cron source removed and directory synchronized at {path}, "
                f"but recovery manifest finalization failed: {exc}. "
                f"Quarantined copy: {quarantine}; "
                f"recovery manifest: {manifest}. "
                "Manual reconciliation required."
            )

            _report(
                "[red]Cron containment recorded incompletely. Manual reconciliation required.[/]"
            )
            return False

    except (OSError, ValueError) as exc:
        entry["result"] = f"Failed: {exc}"

        if source_removed:
            entry["status"] = "uncertain"
        elif manifest_prepared:
            try:
                _update_cron_manifest(manifest, recovery, "aborted")
            except OSError as manifest_exc:
                entry["result"] += (
                    f" Manifest finalization failed: {manifest_exc}."
                    " Manual reconciliation required."
                )

        _report(f"[red]Failed to remove {safe_markup(path)}: {safe_markup(exc)}[/]")
        return False

    finally:
        if source_fd is not None:
            os.close(source_fd)

        if parent_fd is not None:
            os.close(parent_fd)

    entry["result"] = (
        f"Removed {path} (quarantined copy: {quarantine}; recovery manifest: {manifest})"
    )

    _report(f"[green]Removed {safe_markup(path)} (quarantined copy: {safe_markup(quarantine)})[/]")

    return True


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------

_HANDLERS = {
    "kill_process": _kill_process,
    "block_ip": _block_ip,
    "lock_user": _lock_user,
    "remove_cron": _remove_cron,
}


def execute_action(
    action: Dict[str, Any],
    log: List[Dict],
    *,
    mode: ResponseMode = ResponseMode.STANDARD,
) -> bool:
    """Execute an authorized response action and preserve recovery metadata.

    The Boolean return value is retained for compatibility with existing
    callers. Structured execution status is recorded in the audit entry.
    """

    entry = {
        "time": now(),
        "type": action["type"],
        "data": action["data"],
        "result": None,
        "undo": None,
        "status": "pending",
    }

    # Enforce the selected response policy before invoking any handler.
    if not policy_allows_action(action["type"], mode):
        entry["status"] = "failed"
        entry["result"] = "Refused: action is not permitted by the selected response policy"

        _report("[bold red]Containment refused by response policy.[/]")

        log.append(entry)
        return False

    handler = _HANDLERS.get(action["type"])

    if handler is None:
        return False

    try:
        succeeded = handler(action["data"], entry)

    except Exception as exc:
        entry["status"] = "uncertain"
        entry["result"] = f"Execution outcome uncertain: {type(exc).__name__}: {exc}"

        _report(
            "[red]Action execution raised an exception. "
            "Verify system state before attempting recovery.[/]"
        )

        log.append(entry)
        return False

    # Preserve explicit outcome classifications assigned by handlers.
    if entry["status"] == "pending":
        if succeeded:
            entry["status"] = "succeeded"
        elif entry["undo"] is not None:
            entry["status"] = "partial"
        else:
            entry["status"] = "failed"

    log.append(entry)
    return succeeded
