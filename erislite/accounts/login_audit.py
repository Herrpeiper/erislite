# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       login_audit.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2025-06-01
# Last Updated: 2026-12-11
# Description:  Login and authentication audit: failed logins, root shells, and
#               recent login history.
# ---------------------------------------------------------------------------

import re
import subprocess
from typing import Optional, Tuple

from rich import box
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from erislite.config.settings import APP_NAME, APP_VERSION
from erislite.results import make_result
from erislite.security.command_resolver import CommandResolutionError
from erislite.security.command_runner import run_command
from erislite.ui.console import console
from erislite.ui.utils import clear_screen, get_os, pause_return, safe_markup

FAILED_LOGIN_THRESHOLD = 3
FAILED_LOGIN_PATTERN = re.compile(r"Failed password for.*? from .*? port \d+")

ROOT_SHELLS = {
    "/bin/bash",
    "/bin/sh",
    "/bin/dash",
    "/bin/zsh",
    "/usr/bin/bash",
    "/usr/bin/sh",
    "/usr/bin/zsh",
}


def _header() -> None:
    console.print(
        Panel(
            Text.from_markup(
                "[dim]Review authentication failures, recent logins, and privileged shells[/]"
            ),
            title="[bold cyan]LOGIN / AUTH AUDIT[/]",
            subtitle=f"[dim cyan]{APP_NAME} v{APP_VERSION}[/]",
            border_style="cyan",
            box=box.SQUARE,
            padding=(0, 1),
        )
    )
    console.print()


def get_failed_logins() -> Tuple[list[str], Optional[str]]:
    journal_output = ""

    try:
        result = run_command(
            ["journalctl", "--quiet", "-u", "ssh", "-n", "100"],
        )

        if result.returncode == 0:
            journal_output = result.stdout

    except (
        CommandResolutionError,
        subprocess.TimeoutExpired,
        OSError,
    ):
        pass

    matches = FAILED_LOGIN_PATTERN.findall(journal_output)
    if matches:
        return matches, None

    try:
        with open(
            "/var/log/auth.log",
            "r",
            encoding="utf-8",
            errors="ignore",
        ) as file:
            return FAILED_LOGIN_PATTERN.findall(file.read()), None

    except OSError as exc:
        if journal_output.strip():
            return [], None
        return [], f"Failed login data unavailable: {exc}"


def get_recent_logins() -> Tuple[list[str], Optional[str]]:
    try:
        result = run_command(
            ["last", "-n", "10"],
        )

        if result.returncode != 0:
            return [], "Recent login history command failed"

        entries = [
            line
            for line in result.stdout.strip().splitlines()
            if line and not line.startswith("wtmp begins")
        ]

        return entries, None

    except CommandResolutionError:
        return [], "Recent login history command unavailable"

    except subprocess.TimeoutExpired:
        return [], "Recent login history command timed out"

    except OSError as exc:
        return [], f"Recent login history unavailable: {exc}"


def get_uid0_shells() -> Tuple[list[str], Optional[str]]:
    try:
        result = run_command(
            [
                "ps",
                "-eo",
                "uid=,pid=,tty=,comm=,args=",
            ],
        )

        if result.returncode != 0:
            return [], "Process inspection command failed"

        shells = []

        for line in result.stdout.splitlines():
            parts = line.split(None, 4)

            if len(parts) < 5:
                continue

            uid, pid, tty, comm, args = parts

            if uid != "0":
                continue

            if tty in ("?", "-"):
                continue

            command = args.split()[0] if args else ""

            if command in ROOT_SHELLS:
                shells.append(f"PID {pid} — {tty} — {comm} — {args}")

        return shells, None

    except CommandResolutionError:
        return [], "Process inspection command unavailable"

    except subprocess.TimeoutExpired:
        return [], "Process inspection command timed out"

    except OSError as exc:
        return [], f"Process inspection failed: {exc}"


def run_login_audit(silent: bool = False) -> dict:
    if get_os() != "Linux":
        if not silent:
            clear_screen()
            _header()

            console.print(
                Panel.fit(
                    "[yellow]Login / Auth Audit is only supported on Linux.[/]",
                    border_style="yellow",
                    box=box.ROUNDED,
                )
            )

            pause_return()

        return make_result("unsupported")

    failed_logins, failed_error = get_failed_logins()
    recent_logins, recent_error = get_recent_logins()
    uid0_shells, shell_error = get_uid0_shells()

    collection_errors = [
        error
        for error in (
            failed_error,
            recent_error,
            shell_error,
        )
        if error
    ]

    results = make_result("ok")

    results.update(
        {
            "failed_logins": failed_logins,
            "recent_logins": recent_logins,
            "uid0_shells": uid0_shells,
            "collection_errors": collection_errors,
            "flagged": False,
            "issues": [],
        }
    )

    if len(results["failed_logins"]) > FAILED_LOGIN_THRESHOLD:
        results["flagged"] = True
        results["issues"].append(f"{len(results['failed_logins'])} failed login attempts detected")
        results["tags"].append("auth_failures")

    if results["uid0_shells"]:
        results["flagged"] = True
        results["issues"].append(f"{len(results['uid0_shells'])} root shell session(s) detected")
        results["tags"].append("uid0_shells")

    if collection_errors:
        results["flagged"] = True
        results["issues"].extend(collection_errors)

        if all(error is not None for error in (failed_error, recent_error, shell_error)):
            results["tags"].append("auth_audit_failed")
        else:
            results["tags"].append("auth_audit_incomplete")

    if results["flagged"]:
        results["status"] = "warning"
        results["details"] = results["issues"]
    else:
        results["details"] = ["No login anomalies detected."]

    if silent:
        return results

    clear_screen()
    _header()

    console.print(
        Panel.fit(
            f"[dim]Recent Logins:[/] [white]{len(results['recent_logins'])}[/]   "
            f"[dim]Failed Attempts:[/] "
            f"[{'yellow' if results['failed_logins'] else 'green'}]"
            f"{len(results['failed_logins'])}[/]   "
            f"[dim]Root Shells:[/] "
            f"[{'yellow' if results['uid0_shells'] else 'green'}]"
            f"{len(results['uid0_shells'])}[/]",
            title="[bold cyan]SUMMARY[/]",
            border_style="cyan",
            box=box.ROUNDED,
        )
    )
    console.print()

    if results["recent_logins"]:
        table = Table(
            title="[italic cyan]Recent Logins[/]",
            box=box.SIMPLE_HEAVY,
            header_style="bold cyan",
            show_edge=False,
            padding=(0, 1),
        )
        table.add_column("Entry", style="white")

        for line in results["recent_logins"]:
            table.add_row(safe_markup(line))

        console.print(table)
        console.print()

    else:
        console.print("[dim]No recent login entries found.[/]")
        console.print()

    if results["failed_logins"]:
        table = Table(
            title=f"[italic cyan]Failed Logins ({len(results['failed_logins'])})[/]",
            box=box.SIMPLE_HEAVY,
            header_style="bold cyan",
            show_edge=False,
            padding=(0, 1),
        )
        table.add_column("Attempt", style="white")

        for entry in results["failed_logins"][:10]:
            table.add_row(safe_markup(entry))

        console.print(table)
        console.print()

    if results["uid0_shells"]:
        table = Table(
            title=f"[italic cyan]Root Shell Sessions ({len(results['uid0_shells'])})[/]",
            box=box.SIMPLE_HEAVY,
            header_style="bold cyan",
            show_edge=False,
            padding=(0, 1),
        )
        table.add_column("Session", style="white")

        for entry in results["uid0_shells"]:
            table.add_row(safe_markup(entry))

        console.print(table)
        console.print()

    if results["collection_errors"]:
        console.print(
            Panel.fit(
                "\n".join(
                    f"[yellow]{safe_markup(error)}[/]" for error in results["collection_errors"]
                ),
                title="[bold yellow]COLLECTION WARNING[/]",
                border_style="yellow",
                box=box.ROUNDED,
            )
        )
        console.print()

    if results["flagged"]:
        console.print(
            Panel.fit(
                "\n".join(f"[yellow]{safe_markup(issue)}[/]" for issue in results["issues"])
                + "\n[dim]Review authentication activity and validate privileged sessions.[/]",
                title="[bold yellow]REVIEW REQUIRED[/]",
                border_style="yellow",
                box=box.ROUNDED,
            )
        )
    else:
        console.print(
            Panel.fit(
                "[green]No login anomalies detected.[/]\n"
                "[dim]Authentication activity is within the current heuristic thresholds.[/]",
                title="[bold green]STATUS: OK[/]",
                border_style="green",
                box=box.ROUNDED,
            )
        )

    pause_return()
    return results
