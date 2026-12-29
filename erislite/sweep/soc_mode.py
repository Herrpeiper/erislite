# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       soc_mode.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2025-06-01
# Last Updated: 2026-12-11
# Description:  SOC Mode rolling snapshot and posture assessment.
# ---------------------------------------------------------------------------

import json
import os
import re
import subprocess
from collections import Counter
from datetime import datetime

from rich import box
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from erislite.config.settings import (
    APP_NAME,
    APP_VERSION,
    LAST_SWEEP_FILE,
    SOC_LOG_DIR,
)
from erislite.security.command_resolver import (
    CommandResolutionError,
    resolve_command,
)
from erislite.security.command_runner import run_command
from erislite.security.safe_io import write_private_json
from erislite.ui.console import console
from erislite.ui.utils import clear_screen, pause_return, prompt_option, safe_markup

WINDOW_MINUTES = 15
EXPORT_DIR = SOC_LOG_DIR
MAX_DETAIL = 5

# --- Regex (best-effort, stable across common sshd/sudo formats) ---
RE_SSH_FAIL = re.compile(r"Failed password for .* from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
RE_SSH_SUCCESS = re.compile(
    r"Accepted (password|publickey) for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
RE_SUDO_ROOT_TARGET = re.compile(r"\bUSER=root\b", re.IGNORECASE)
RE_SUDO_ROOT_SESSION = re.compile(
    r"pam_unix\(sudo(?::session)?\):.*" r"session opened for user root", re.IGNORECASE
)
RE_SU_ROOT_SESSION = re.compile(
    r"pam_unix\(su(?::session)?\):.*" r"session opened for user root", re.IGNORECASE
)

# --- Core Functions ---
# Note: All functions are designed to be best-effort and not fail if logs are missing or formats vary.
# The interactive_soc_mode() function is the main entry point for the SOC Mode feature, which can be called from the main menu.
# Logs are collected from journalctl (if available) and parsed for key security signals. The posture status is computed based on simple heuristics, and an interactive report is displayed to the user with options to view details or export a snapshot.


# Helper functions for command execution and availability checks
def _run_cmd(cmd):
    if not cmd:
        return 1, ""

    try:
        result = run_command(cmd)

        return result.returncode, result.stdout

    except CommandResolutionError:
        return 1, ""

    except subprocess.TimeoutExpired:
        return 1, ""

    except OSError:
        return 1, ""


def discount_current_sudo_session(parsed: dict, privilege: dict) -> dict:
    """
    Remove the current ErisLITE sudo invocation from SOC activity.

    A discount is only applied when the current SUDO_COMMAND can actually
    be matched to a collected sudo command log entry. This prevents SOC
    Mode from hiding unrelated sudo activity when the invoking event falls
    outside the observation window.

    Detail lists are updated alongside their counters.
    """
    normalized = dict(parsed)

    detail_keys = (
        "sudo_details",
        "sudo_to_root_details",
        "sudo_root_session_details",
    )

    for key in detail_keys:
        normalized[key] = list(parsed.get(key, []))

    if not privilege.get("elevated_via_sudo"):
        return normalized

    sudo_command = privilege.get("sudo_command")
    sudo_user = privilege.get("sudo_user")

    if not sudo_command:
        return normalized

    sudo_command = sudo_command.strip()

    # Find the current invocation in the retained sudo command details.
    matching_index = None

    for index in range(len(normalized["sudo_details"]) - 1, -1, -1):
        line = normalized["sudo_details"][index]

        if "COMMAND=" not in line:
            continue

        logged_command = line.split("COMMAND=", 1)[1].strip()

        if logged_command == sudo_command:
            matching_index = index
            break

    # If the current invocation is not present in the observation window,
    # do not discount anything.
    if matching_index is None:
        return normalized

    self_event = normalized["sudo_details"].pop(matching_index)

    normalized["sudo_events"] = max(
        0,
        normalized.get("sudo_events", 0) - 1,
    )

    # The same sudo command may also have been classified as targeting root.
    if self_event in normalized["sudo_to_root_details"]:
        normalized["sudo_to_root_details"].remove(self_event)
        normalized["sudo_to_root"] = max(
            0,
            normalized.get("sudo_to_root", 0) - 1,
        )

    # A sudo PAM root-session entry does not contain COMMAND=, so match the
    # invoking sudo user when possible and remove only one corresponding
    # session.
    if sudo_user:
        user_marker = f" by {sudo_user}(".lower()

        for index in range(
            len(normalized["sudo_root_session_details"]) - 1,
            -1,
            -1,
        ):
            line = normalized["sudo_root_session_details"][index]

            if user_marker in line.lower():
                normalized["sudo_root_session_details"].pop(index)
                normalized["sudo_root_sessions"] = max(
                    0,
                    normalized.get("sudo_root_sessions", 0) - 1,
                )
                break

    return normalized


def _have_cmd(name):
    try:
        resolve_command(name)
    except CommandResolutionError:
        return False

    return True


# Log collection functions
def collect_journal_logs():
    if not _have_cmd("journalctl"):
        return None

    since = f"{WINDOW_MINUTES} minutes ago"
    code, out = _run_cmd(["journalctl", "--since", since, "--no-pager"])
    if code != 0:
        return None

    if not out.strip():
        return []

    return out.splitlines()


# Collect warnings/errors for system posture context
def collect_warning_logs():
    """Warnings/errors help SOC posture without going 'too detailed'."""
    if not _have_cmd("journalctl"):
        return None

    since = f"{WINDOW_MINUTES} minutes ago"

    code, out = _run_cmd(
        [
            "journalctl",
            "--since",
            since,
            "-p",
            "warning..alert",
            "--no-pager",
        ]
    )

    if code != 0:
        return None

    if not out.strip():
        return []

    return out.splitlines()


def get_current_privilege_state():
    euid = os.geteuid()
    sudo_user = os.environ.get("SUDO_USER")
    sudo_command = os.environ.get("SUDO_COMMAND")

    return {
        "euid": euid,
        "is_root": euid == 0,
        "sudo_user": sudo_user,
        "sudo_command": sudo_command,
        "elevated_via_sudo": euid == 0 and bool(sudo_user),
    }


def collect_auth_logs():
    journal_logs = collect_journal_logs()

    if journal_logs is not None:
        return {
            "source": "journalctl",
            "available": True,
            "lines": journal_logs,
        }

    fallback_paths = (
        "/var/log/auth.log",
        "/var/log/secure",
    )

    for path in fallback_paths:
        if not os.path.isfile(path):
            continue

        try:
            with open(
                path,
                "r",
                encoding="utf-8",
                errors="replace",
            ) as file:
                lines = file.readlines()
        except OSError:
            continue

        return {
            "source": path,
            "available": True,
            "lines": lines[-1000:],
        }

    return {
        "source": "unavailable",
        "available": False,
        "lines": [],
    }


# Log parsing function
def parse_logs(lines):
    failed_ssh = 0
    failed_ips = Counter()

    ssh_success_entries = []  # (user, ip, rawline)
    root_ssh_success = 0
    root_ssh_details = []  # raw lines

    sudo_events = 0
    sudo_details = []
    sudo_to_root = 0
    sudo_to_root_details = []
    sudo_root_sessions = 0
    sudo_root_session_details = []

    su_to_root = 0
    su_to_root_details = []

    for line in lines:
        # SSH fail
        m = RE_SSH_FAIL.search(line)
        if m:
            failed_ssh += 1
            failed_ips[m.group("ip")] += 1

        # SSH success
        m = RE_SSH_SUCCESS.search(line)
        if m:
            user = m.group("user")
            ip = m.group("ip")
            ssh_success_entries.append((user, ip, line.strip()))
            if user == "root":
                root_ssh_success += 1
                root_ssh_details.append(line.strip())
                if len(root_ssh_details) > MAX_DETAIL:
                    root_ssh_details = root_ssh_details[-MAX_DETAIL:]

        # su -> root session opened
        # (common: "su: pam_unix(su:session): session opened for user root by <user>(uid=...)")
        if RE_SU_ROOT_SESSION.search(line):
            su_to_root += 1
            su_to_root_details.append(line.strip())

            if len(su_to_root_details) > MAX_DETAIL:
                su_to_root_details = su_to_root_details[-MAX_DETAIL:]

        # sudo command execution
        if "sudo" in line.lower() and "COMMAND=" in line:
            sudo_events += 1
            sudo_details.append(line.strip())

            if len(sudo_details) > MAX_DETAIL:
                sudo_details = sudo_details[-MAX_DETAIL:]

            if RE_SUDO_ROOT_TARGET.search(line):
                sudo_to_root += 1
                sudo_to_root_details.append(line.strip())

                if len(sudo_to_root_details) > MAX_DETAIL:
                    sudo_to_root_details = sudo_to_root_details[-MAX_DETAIL:]

        # sudo-created root session
        if RE_SUDO_ROOT_SESSION.search(line):
            sudo_root_sessions += 1
            sudo_root_session_details.append(line.strip())

            if len(sudo_root_session_details) > MAX_DETAIL:
                sudo_root_session_details = sudo_root_session_details[-MAX_DETAIL:]

    top_failed_ips = failed_ips.most_common(3)
    # keep only last MAX_DETAIL successes for display
    ssh_success_raw = [x[2] for x in ssh_success_entries[-MAX_DETAIL:]]

    return {
        "failed_ssh": failed_ssh,
        "failed_ips_top": top_failed_ips,
        "ssh_success_count": len(ssh_success_entries),
        "ssh_success_raw": ssh_success_raw,
        "root_ssh_success": root_ssh_success,
        "root_ssh_details": root_ssh_details,
        "sudo_events": sudo_events,
        "sudo_details": sudo_details,
        "sudo_to_root": sudo_to_root,
        "sudo_to_root_details": sudo_to_root_details,
        "sudo_root_sessions": sudo_root_sessions,
        "sudo_root_session_details": sudo_root_session_details,
        "su_to_root": su_to_root,
        "su_to_root_details": su_to_root_details,
    }


# Posture computation functions
def compute_status(parsed, warning_count):
    """
    SITREP posture:
    - ACTION REQUIRED: any root escalation signals (root ssh, su->root, sudo->root)
    - WATCH: moderate spikes
    - STABLE: otherwise
    """
    root_activity_total = (
        parsed["root_ssh_success"]
        + parsed["su_to_root"]
        + parsed["sudo_to_root"]
        + parsed["sudo_root_sessions"]
    )

    if root_activity_total > 0:
        return "ACTION REQUIRED"

    # WATCH thresholds (simple v1.1)
    if parsed["failed_ssh"] >= 10:
        return "WATCH"
    if parsed["sudo_events"] >= 5:
        return "WATCH"
    if warning_count >= 15:
        return "WATCH"

    return "STABLE"


# Score computation function
# The score is a simple heuristic to give a numeric sense of posture severity. It is not meant to be precise, but to reflect the general level of concern based on the signals detected. The status (STABLE/WATCH/ACTION REQUIRED) is more authoritative for decision-making, while the score provides additional context.
def compute_score(parsed, warning_count):
    """Keep score, but status is authoritative."""
    score = 0

    failed_ssh = parsed["failed_ssh"]
    sudo_events = parsed["sudo_events"]

    if 5 <= failed_ssh <= 10:
        score += 10
    elif 11 <= failed_ssh <= 25:
        score += 20
    elif failed_ssh > 25:
        score += 30

    if parsed["ssh_success_count"] >= 1:
        score += 5
    if parsed["ssh_success_count"] >= 3:
        score += 5

    # sudo is noisy; keep small impact
    if sudo_events >= 5:
        score += 10

    if warning_count >= 15:
        score += 10
    if warning_count >= 30:
        score += 10

    # root activity is critical
    root_activity_total = (
        parsed["root_ssh_success"]
        + parsed["su_to_root"]
        + parsed["sudo_to_root"]
        + parsed["sudo_root_sessions"]
    )

    if root_activity_total > 0:
        score = max(score, 85)

    return min(score, 100)


# Attention builder function
def build_attention(parsed, warning_count):
    items = []

    if parsed["root_ssh_success"] > 0:
        items.append(f"Root SSH login detected ({parsed['root_ssh_success']})")
    if parsed["su_to_root"] > 0:
        items.append(f"su → root sessions detected ({parsed['su_to_root']})")
    if parsed["sudo_to_root"] > 0:
        items.append(f"sudo → root executions detected ({parsed['sudo_to_root']})")
    if parsed["failed_ssh"] >= 10:
        items.append(f"SSH failure spike ({parsed['failed_ssh']})")
    if parsed["sudo_root_sessions"] > 0:
        items.append(f"sudo-created root sessions detected ({parsed['sudo_root_sessions']})")
    if parsed["sudo_events"] >= 5:
        items.append(f"High sudo activity ({parsed['sudo_events']})")
    if warning_count >= 15:
        items.append(f"Elevated system warnings ({warning_count})")

    return items


# Export function
def export_snapshot(snapshot):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(EXPORT_DIR, f"soc_snapshot_{ts}.json")
    write_private_json(path, snapshot)
    return path


def load_latest_sweep_summary():
    if not LAST_SWEEP_FILE.exists():
        return None

    try:
        with open(
            LAST_SWEEP_FILE,
            "r",
            encoding="utf-8",
        ) as file:
            data = json.load(file)
    except (OSError, json.JSONDecodeError):
        return None

    changes = data.get("changes", {})

    return {
        "timestamp": data.get("timestamp", "Unknown"),
        "profile": data.get("profile", "unknown"),
        "risk_score": data.get("risk_score"),
        "risk_max": data.get("risk_max"),
        "risk_percent": data.get("risk_percent"),
        "new": list(changes.get("new", [])),
        "persisting": list(changes.get("persisting", [])),
        "resolved": list(changes.get("resolved", [])),
    }


def _detail_lines(lines):
    """Show raw log lines literally. Users and remote hosts control parts of them."""
    return [safe_markup(line) for line in lines] or ["[dim]None[/]"]


# --- Main Interactive Function ---
# This function is the main entry point for the SOC Mode feature. It collects logs, parses them, computes the posture status and score, and displays an interactive report to the user. The user can view details about root activity and auth events, or export a snapshot of the current posture for later analysis.
def interactive_soc_mode():
    clear_screen()

    auth_source = collect_auth_logs()
    warn_logs = collect_warning_logs()

    warning_source_available = warn_logs is not None
    warning_count = len(warn_logs) if warn_logs is not None else 0

    event_source_available = auth_source["available"]
    event_source_name = auth_source["source"]

    if event_source_available:
        parsed = parse_logs(auth_source["lines"])
    else:
        parsed = parse_logs([])

    privilege = get_current_privilege_state()

    parsed = discount_current_sudo_session(
        parsed,
        privilege,
    )

    status = compute_status(parsed, warning_count)
    score = compute_score(parsed, warning_count)
    attention = build_attention(parsed, warning_count)

    if not event_source_available or not warning_source_available:
        if status == "STABLE":
            status = "WATCH"
    sweep_summary = load_latest_sweep_summary()

    if not event_source_available:
        attention.append(
            "Authentication event source unavailable; "
            "privilege-escalation event visibility is limited"
        )

    if not warning_source_available:
        attention.append(
            "Warning/error event source unavailable; system posture visibility is limited"
        )

    if privilege["elevated_via_sudo"]:
        attention.append(f"Current session elevated via sudo from {privilege['sudo_user']}")

    if sweep_summary and sweep_summary["new"]:
        attention.append(f"New Threat Sweep findings detected ({len(sweep_summary['new'])})")

        if status == "STABLE":
            status = "WATCH"

    status_color = {
        "STABLE": "green",
        "WATCH": "yellow",
        "ACTION REQUIRED": "red",
    }.get(status, "white")

    header = Panel(
        Text.from_markup(
            f"[dim]Window:[/] [white]Last {WINDOW_MINUTES} minutes[/]   "
            f"[dim]Timestamp:[/] [white]{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/]"
        ),
        title="[bold cyan]ERISLITE SOC MODE[/]",
        subtitle=f"[dim cyan]{APP_NAME} v{APP_VERSION}[/]",
        border_style="cyan",
        box=box.SQUARE,
        padding=(0, 1),
    )

    console.print(header)
    console.print()

    console.print(
        Panel.fit(
            f"[dim]Status:[/] [bold {status_color}]{status}[/]   "
            f"[dim]Score:[/] [bold {status_color}]{score}/100[/]",
            title="[bold cyan]SOC Posture[/]",
            border_style=status_color,
            box=box.ROUNDED,
        )
    )
    console.print()

    event_na = "N/A" if not event_source_available else None

    top_ips = (
        ", ".join(f"{ip} ({count})" for ip, count in parsed["failed_ips_top"])
        if parsed["failed_ips_top"]
        else "None"
    )

    warning_display = str(warning_count) if warning_source_available else "N/A"

    table = Table(
        title="[italic cyan]Activity Summary[/]",
        box=box.SIMPLE_HEAVY,
        header_style="bold cyan",
        show_edge=False,
        padding=(0, 1),
    )
    table.add_column("Section", style="cyan", no_wrap=True)
    table.add_column("Metric", style="white")
    table.add_column("Value", style="white")

    table.add_row(
        "AUTH",
        "Failed SSH",
        event_na or str(parsed["failed_ssh"]),
    )
    table.add_row(
        "AUTH",
        "Top Failed IPs",
        event_na or safe_markup(top_ips),
    )
    table.add_row(
        "AUTH",
        "SSH Success",
        event_na or str(parsed["ssh_success_count"]),
    )
    table.add_row(
        "AUTH",
        "Sudo Events",
        event_na or str(parsed["sudo_events"]),
    )
    table.add_row(
        "ROOT",
        "Root SSH",
        event_na or str(parsed["root_ssh_success"]),
    )
    table.add_row(
        "ROOT",
        "su → root",
        event_na or str(parsed["su_to_root"]),
    )
    table.add_row(
        "ROOT",
        "sudo → root",
        event_na or str(parsed["sudo_to_root"]),
    )
    table.add_row(
        "ROOT",
        "sudo root session",
        event_na or str(parsed["sudo_root_sessions"]),
    )
    table.add_row(
        "SYSTEM",
        "Warnings+",
        str(warning_display),
    )
    table.add_row(
        "SESSION",
        "Effective UID",
        str(privilege["euid"]),
    )
    table.add_row(
        "SESSION",
        "Running as Root",
        "Yes" if privilege["is_root"] else "No",
    )
    table.add_row(
        "SESSION",
        "Original User",
        safe_markup(privilege["sudo_user"] or "N/A"),
    )
    table.add_row(
        "SOURCE",
        "Auth Event Source",
        safe_markup(event_source_name),
    )
    table.add_row(
        "SOURCE",
        "Event Visibility",
        "Available" if warning_source_available else "Limited",
    )

    console.print(table)
    console.print()

    if sweep_summary:
        sweep_table = Table(
            title="[italic cyan]Latest Threat Sweep[/]",
            box=box.SIMPLE_HEAVY,
            header_style="bold cyan",
            show_edge=False,
            padding=(0, 1),
        )

        sweep_table.add_column(
            "Metric",
            style="cyan",
            no_wrap=True,
        )
        sweep_table.add_column(
            "Value",
            style="white",
        )

        risk_score = sweep_summary["risk_score"]
        risk_max = sweep_summary["risk_max"]
        risk_percent = sweep_summary["risk_percent"]

        if risk_score is not None and risk_max is not None and risk_percent is not None:
            risk_text = f"{risk_score}/{risk_max} ({risk_percent}%)"
        else:
            risk_text = "N/A"

        sweep_table.add_row(
            "Profile",
            safe_markup(str(sweep_summary["profile"]).capitalize()),
        )
        sweep_table.add_row(
            "Risk",
            safe_markup(risk_text),
        )
        sweep_table.add_row(
            "NEW",
            str(len(sweep_summary["new"])),
        )
        sweep_table.add_row(
            "PERSISTING",
            str(len(sweep_summary["persisting"])),
        )
        sweep_table.add_row(
            "RESOLVED",
            str(len(sweep_summary["resolved"])),
        )
        sweep_table.add_row(
            "Last Sweep",
            safe_markup(sweep_summary["timestamp"]),
        )

        console.print(sweep_table)
        console.print()

    if attention:
        attention_text = "\n".join(f"[yellow]•[/] {safe_markup(item)}" for item in attention)
        border = "yellow" if status != "ACTION REQUIRED" else "red"
    else:
        attention_text = "[dim]No immediate attention items.[/]"
        border = "grey37"

    console.print(
        Panel.fit(
            attention_text,
            title="[bold cyan]Attention[/]",
            border_style=border,
            box=box.ROUNDED,
        )
    )
    console.print()

    menu = Table(show_header=False, box=None, padding=(0, 1), collapse_padding=True)
    menu.add_column(no_wrap=True)
    menu.add_column()

    menu.add_row("[bold cyan]DETAILS[/]", "")
    menu.add_row("[cyan][1][/]", "View Root Details")
    menu.add_row("[cyan][2][/]", "View Auth Details")
    menu.add_row("[cyan][3][/]", "View New Sweep Findings")
    menu.add_row("[cyan][4][/]", "Export Snapshot")
    menu.add_row("", "")
    menu.add_row("[cyan][0][/]", "Back")

    console.print(menu)

    choice = prompt_option()

    if choice == "1":
        console.print()
        console.print(
            Panel(
                "\n".join(
                    ["[bold cyan]Root SSH[/]"]
                    + _detail_lines(parsed["root_ssh_details"])
                    + [""]
                    + ["[bold cyan]su → root[/]"]
                    + _detail_lines(parsed["su_to_root_details"])
                    + [""]
                    + ["[bold cyan]sudo → root[/]"]
                    + _detail_lines(parsed["sudo_to_root_details"])
                    + [""]
                    + ["[bold cyan]sudo root sessions[/]"]
                    + _detail_lines(parsed["sudo_root_session_details"])
                ),
                title="[bold cyan]Root Details[/]",
                border_style="cyan",
                box=box.ROUNDED,
            )
        )
        pause_return()

    elif choice == "2":
        console.print()
        console.print(
            Panel(
                "\n".join(
                    ["[bold cyan]Recent SSH Successes[/]"]
                    + _detail_lines(parsed["ssh_success_raw"])
                    + [""]
                    + ["[bold cyan]Recent sudo Events[/]"]
                    + _detail_lines(parsed["sudo_details"])
                ),
                title="[bold cyan]Auth Details[/]",
                border_style="cyan",
                box=box.ROUNDED,
            )
        )
        pause_return()

    elif choice == "3":
        console.print()

        if not sweep_summary:
            console.print(
                Panel(
                    "[dim]No saved Threat Sweep is available.[/]",
                    title="[bold cyan]New Sweep Findings[/]",
                    border_style="grey37",
                    box=box.ROUNDED,
                )
            )

        elif not sweep_summary["new"]:
            console.print(
                Panel(
                    "[green]No new findings since the previous comparable sweep.[/]",
                    title="[bold cyan]New Sweep Findings[/]",
                    border_style="green",
                    box=box.ROUNDED,
                )
            )

        else:
            findings_table = Table(
                title="[italic cyan]New Threat Sweep Findings[/]",
                box=box.SIMPLE_HEAVY,
                header_style="bold cyan",
                show_edge=False,
                padding=(0, 1),
            )

            findings_table.add_column(
                "#",
                style="cyan",
                justify="right",
                no_wrap=True,
            )
            findings_table.add_column(
                "Module",
                style="cyan",
                no_wrap=True,
            )
            findings_table.add_column(
                "Signal",
                style="white",
            )

            for index, signal in enumerate(
                sweep_summary["new"],
                start=1,
            ):
                module, _, finding = signal.partition(":")

                findings_table.add_row(
                    str(index),
                    safe_markup(module.replace("_", " ").title()),
                    safe_markup(finding or signal),
                )

            console.print(findings_table)

        pause_return()

    elif choice == "4":
        snapshot = {
            "timestamp": datetime.now().isoformat(),
            "window_minutes": WINDOW_MINUTES,
            "status": status,
            "score": score,
            "attention": attention,
            "privilege": privilege,
            "sweep": sweep_summary,
            "auth": {
                "failed_ssh": parsed["failed_ssh"],
                "failed_ips_top": parsed["failed_ips_top"],
                "ssh_success_count": parsed["ssh_success_count"],
                "ssh_success_recent": parsed["ssh_success_raw"],
                "sudo_events": parsed["sudo_events"],
            },
            "root_activity": {
                "root_ssh_success": parsed["root_ssh_success"],
                "su_to_root": parsed["su_to_root"],
                "sudo_to_root": parsed["sudo_to_root"],
                "sudo_root_sessions": parsed["sudo_root_sessions"],
            },
            "system": {
                "warning_count": (warning_count if warning_source_available else None),
                "warning_source_available": warning_source_available,
            },
            "event_source": {
                "source": event_source_name,
                "available": event_source_available,
            },
        }

        path = export_snapshot(snapshot)
        console.print(f"\n[green]Snapshot exported:[/] {safe_markup(path)}")
        pause_return()

    # choice "5" or anything else: return to menu
