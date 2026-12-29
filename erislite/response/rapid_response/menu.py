# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       menu.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2025-06-01
# Last Updated: 2026-12-21
# Description:  Rapid Response menu and workflow entry point.
# ---------------------------------------------------------------------------

from __future__ import annotations

import os
from typing import Dict, List, Optional, Sequence, Set

from rich import box
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from erislite.config.settings import APP_NAME, APP_VERSION
from erislite.network.firewall import canonical_ip
from erislite.response.rapid_response.actions import (
    build_action_plan,
    clear_operator_override,
    execute_action,
    set_operator_override,
)
from erislite.response.rapid_response.policy import (
    ResponseMode,
    policy_allows_action,
)
from erislite.response.rapid_response.reconciliation import (
    ReconciliationFinding,
    reconcile_quarantine,
)
from erislite.response.rapid_response.triage import (
    flagged_users,
    operator_source_ips,
    suspicious_connections,
    suspicious_processes,
    writable_crons,
)
from erislite.response.rapid_response.undo import _format_undo, select_and_undo
from erislite.response.rapid_response.utils import log_path, now
from erislite.security.safe_io import write_private_json
from erislite.ui.console import console
from erislite.ui.utils import (
    clear_screen,
    get_os,
    pause_return,
    printable,
    prompt_option,
    safe_markup,
)


def _header(title: str, subtitle: str = "") -> None:
    console.print(
        Panel(
            Text.from_markup(subtitle or "[dim]Containment and response operations[/]"),
            title=f"[bold cyan]{title}[/]",
            subtitle=f"[dim cyan]{APP_NAME} v{APP_VERSION}[/]",
            border_style="cyan",
            box=box.SQUARE,
            padding=(0, 1),
        )
    )
    console.print()


def _show_processes(procs) -> None:
    if not procs:
        return

    table = Table(
        title=f"[italic cyan]Suspicious Processes ({len(procs)})[/]",
        box=box.SIMPLE_HEAVY,
        header_style="bold cyan",
        show_edge=False,
        padding=(0, 1),
    )
    table.add_column("PID", style="cyan", no_wrap=True)
    table.add_column("Name", style="white", no_wrap=True)
    table.add_column("Path", style="white")

    for proc in procs:
        table.add_row(str(proc["pid"]), safe_markup(proc["name"]), safe_markup(proc["exe"]))

    console.print(table)
    console.print()


def _show_connections(conns) -> None:
    if not conns:
        return

    table = Table(
        title=f"[italic cyan]Suspicious Connections ({len(conns)})[/]",
        box=box.SIMPLE_HEAVY,
        header_style="bold cyan",
        show_edge=False,
        padding=(0, 1),
    )
    table.add_column("Local", style="white")
    table.add_column("Remote", style="red")
    table.add_column("Process", style="cyan")

    for conn in conns:
        table.add_row(
            safe_markup(conn["laddr"]),
            safe_markup(conn["raddr"]),
            safe_markup(conn.get("proc", "unknown")),
        )

    console.print(table)
    console.print()


def _action_recovery_label(action: Dict) -> str:
    """Describe potential recovery before an action is executed."""

    labels = {
        "kill_process": "No automatic recovery",
        "block_ip": "Conditional firewall rule removal",
        "lock_user": "Password unlock only; sessions not restored",
        "remove_cron": "Conditional verified file restore",
    }

    return labels.get(
        action.get("type"),
        "Recovery unknown",
    )


def _show_actions(
    actions,
    title: str = "Proposed Actions",
    numbered: bool = True,
) -> None:
    table = Table(
        title=f"[italic cyan]{title} ({len(actions)})[/]",
        box=box.SIMPLE_HEAVY,
        header_style="bold cyan",
        show_edge=False,
        padding=(0, 1),
    )

    if numbered:
        table.add_column("#", style="cyan", justify="right")

    table.add_column("Action", style="white")
    table.add_column("Potential Recovery")

    for index, action in enumerate(actions, start=1):
        recovery = _action_recovery_label(action)

        if numbered:
            table.add_row(
                str(index),
                safe_markup(action["label"]),
                recovery,
            )
        else:
            table.add_row(
                safe_markup(action["label"]),
                recovery,
            )

    console.print(table)

    console.print(
        "[dim]Recovery availability depends on execution outcome, "
        "verified recovery records, and current system state.[/]"
    )

    console.print()


def parse_action_selection(
    raw: str,
    count: int,
    *,
    allow_all: bool = True,
) -> Optional[List[int]]:
    """Parse explicit action selections into zero-based indexes.

    Returns an empty list for no selection and None for invalid input.
    """

    if type(count) is not int or count < 0:
        return None

    raw = raw.strip().lower()

    if not raw or raw in {"0", "none", "n"}:
        return []

    if raw == "all":
        return list(range(count)) if allow_all else None

    if count == 0:
        return None

    selected = set()
    max_digits = len(str(count))

    for part in raw.split(","):
        bounds = [bound.strip() for bound in part.split("-")]

        if len(bounds) > 2:
            return None

        values = []

        for bound in bounds:
            if not bound.isascii() or not bound.isdecimal():
                return None

            normalized = bound.lstrip("0")

            if not normalized or len(normalized) > max_digits:
                return None

            value = int(normalized)

            if not 1 <= value <= count:
                return None

            values.append(value)

        start, end = values[0], values[-1]

        if start > end:
            return None

        selected.update(range(start - 1, end))

    return sorted(selected)


def _select_actions(
    actions: Sequence[Dict],
    allow_all: bool = True,
) -> List[Dict]:
    """Ask the operator to explicitly select containment actions."""

    instructions = (
        "(e.g. 1,3-5, 'all', or Enter for none)" if allow_all else "(e.g. 1,3-5 or Enter for none)"
    )

    while True:
        raw = Prompt.ask(
            f"[bold red]Actions to execute[/] [dim]{instructions}[/]",
            default="",
            show_default=False,
        )

        indexes = parse_action_selection(
            raw,
            len(actions),
            allow_all=allow_all,
        )

        if indexes is not None:
            return [actions[index] for index in indexes]

        console.print(f"[red]Invalid selection. Use numbers from 1 to {len(actions)}.[/]")


def _confirm_disruptive_actions(
    actions: Sequence[Dict],
) -> bool:
    """Require additional authorization for disruptive actions."""

    supported = (
        "kill_process",
        "block_ip",
        "lock_user",
        "remove_cron",
    )

    disruptive = (
        "kill_process",
        "lock_user",
    )

    if not actions:
        return False

    if any(action.get("type") not in supported for action in actions):
        console.print("[bold red]Unsupported action selected. Containment refused.[/]")
        return False

    high_impact = [action for action in actions if action["type"] in disruptive]

    if not high_impact:
        return True

    console.print(f"\n[bold yellow]HIGH-IMPACT ACTIONS ({len(high_impact)})[/]")

    console.print(
        "[yellow]Process termination and account locking may "
        "interrupt active services or user sessions.[/]"
    )

    console.print(
        "[yellow]Terminated processes and sessions cannot be "
        "automatically restored by Rapid Response.[/]"
    )

    try:
        response = Prompt.ask(
            "[bold red]Type EXECUTE to authorize the entire "
            "selected action plan, or Enter to cancel[/]",
            default="",
            show_default=False,
        )
    except (KeyboardInterrupt, EOFError):
        return False

    return response == "EXECUTE"


def _summarize_actions(actions_log, total):
    """Summarize structured action outcomes."""

    summary = {
        "success": 0,
        "failed": 0,
        "partial": 0,
        "uncertain": 0,
        "pending": 0,
        "not_executed": 0,
        "total": total,
    }

    status_map = {
        "succeeded": "success",
        "failed": "failed",
        "partial": "partial",
        "uncertain": "uncertain",
        "pending": "pending",
    }

    for entry in actions_log:
        status = entry.get("status", "uncertain")
        category = status_map.get(status, "uncertain")
        summary[category] += 1

    summary["not_executed"] = max(0, total - len(actions_log))

    return summary


def _write_response_log(
    path,
    actions_log,
    success,
    failed,
    total,
    mode: ResponseMode = ResponseMode.STANDARD,
) -> None:
    write_private_json(
        path,
        {
            "timestamp": now(),
            "mode": "live",
            "response_policy": mode.value,
            "summary": _summarize_actions(actions_log, total),
            "actions": actions_log,
        },
    )


def _establish_operator_identity(dry_run: bool) -> Optional[Set[str]]:
    """Return the IPs to protect from blocking, or None if the operator cancels.

    Raises RuntimeError when SSH inspection itself fails.
    """

    detected = {canonical_ip(ip) or ip for ip in operator_source_ips()}

    if detected:
        return detected

    console.print(
        "[yellow]No SSH session found in ErisLITE's process ancestry. "
        "This is normal inside tmux, screen or at the console.[/]"
    )

    if dry_run:
        console.print("[dim]A live run will ask for your source IP before blocking.[/]\n")
        return set()

    while True:
        raw = Prompt.ask(
            "[bold]Your source IP(s), comma-separated, 'console' if local, or Enter to cancel[/]",
            default="",
            show_default=False,
        ).strip()

        if not raw:
            return None

        if raw.lower() == "console":
            set_operator_override(set(), console_confirmed=True)
            return set()

        ips = {canonical_ip(part) for part in raw.split(",")}

        if None in ips:
            console.print("[red]One or more addresses are invalid.[/]")
            continue

        set_operator_override(ips, console_confirmed=False)
        return ips


def run_rapid_response(
    dry_run: bool = False,
    *,
    mode: ResponseMode = ResponseMode.STANDARD,
) -> None:
    """Run Rapid Response and never carry an operator IP override into the next run."""

    clear_operator_override()

    try:
        _run_rapid_response(dry_run, mode=mode)
    finally:
        clear_operator_override()


def _run_rapid_response(
    dry_run: bool = False,
    *,
    mode: ResponseMode = ResponseMode.STANDARD,
) -> None:
    if not isinstance(mode, ResponseMode):
        console.print("[bold red]Invalid response policy. Rapid Response refused.[/]")
        pause_return()
        return
    if get_os() != "Linux":
        console.print("[yellow]Rapid Response is only supported on Linux.[/]")
        pause_return()
        return

    if os.geteuid() != 0:
        console.print("[bold red]Rapid Response requires root privileges.[/]")
        console.print("[dim]Run ErisLITE with sudo to use this feature.[/]")
        pause_return()
        return

    clear_screen()
    _header("RAPID RESPONSE", "[dim]Triage and containment workflow[/]")

    if mode is ResponseMode.COMPETITION_SAFE:
        console.print(
            Panel.fit(
                "[bold cyan]COMPETITION SAFE MODE[/]\n"
                "Process termination and account locking are restricted.\n"
                "Explicit numerical action selection is required.",
                border_style="cyan",
                box=box.ROUNDED,
            )
        )

    if dry_run:
        console.print(
            Panel.fit(
                "[bold yellow]DRY RUN[/]   [dim]No system changes will be made.[/]",
                border_style="yellow",
                box=box.ROUNDED,
            )
        )
    else:
        console.print(
            Panel.fit(
                "[bold red]LIVE MODE[/]   [white]Containment actions will modify this system.[/]",
                border_style="red",
                box=box.ROUNDED,
            )
        )

    console.print()

    try:
        protected = _establish_operator_identity(dry_run)
    except RuntimeError as exc:
        conns, conn_error = [], f"Operator SSH inspection failed: {exc}"
    else:
        if protected is None:
            console.print("[yellow]Rapid Response cancelled.[/]")
            pause_return()
            return

        conns, conn_error = suspicious_connections(protected_ips=protected)

    console.print("[dim]Running triage scan...[/]")
    console.print()

    procs = suspicious_processes()
    users, review_users, user_error = flagged_users()
    crons, cron_errors = writable_crons()

    collection_errors = []

    if conn_error:
        collection_errors.append(conn_error)

    if user_error:
        collection_errors.append(user_error)

    collection_errors.extend(cron_errors)

    total = len(procs) + len(conns) + len(users) + len(crons)

    if total == 0 and review_users:
        console.print(
            "[yellow]No containment actions proposed. System accounts with an "
            f"interactive shell to review:[/] [white]{safe_markup(', '.join(review_users))}[/]\n"
        )

    if total == 0:
        if collection_errors:
            console.print("[yellow]Triage completed with collection errors.[/]")

            for error in collection_errors:
                console.print(f"  [yellow]•[/] {safe_markup(error)}")

            console.print()
            console.print(
                "[dim]No immediate threats were detected in the data that "
                "could be inspected, but visibility was incomplete.[/]"
            )

        else:
            console.print("[green]Triage complete — no immediate threats detected.[/]")
            console.print("[dim]Consider running a full Threat Sweep for deeper analysis.[/]")

        pause_return()
        return

    _show_processes(procs)
    _show_connections(conns)

    if users:
        console.print(f"[red]UID 0 Accounts:[/] [white]{safe_markup(', '.join(users))}[/]\n")

    if review_users:
        console.print(
            "[yellow]System accounts with an interactive shell (review only, "
            f"not offered for locking):[/] [white]{safe_markup(', '.join(review_users))}[/]\n"
        )

    if crons:
        console.print("[red]World-Writable Cron Files[/]")
        for finding in crons:
            console.print(f"  [yellow]{safe_markup(finding['path'])}[/]")
        console.print()

    if collection_errors:
        console.print("[yellow]Collection Issues[/]")

        for error in collection_errors:
            console.print(f"  [yellow]•[/] {safe_markup(error)}")

        console.print("[dim]Triage results may be incomplete.[/]")
        console.print()

    actions = build_action_plan(procs, conns, users, crons)

    if mode is ResponseMode.COMPETITION_SAFE:
        restricted = [
            action for action in actions if not policy_allows_action(action.get("type"), mode)
        ]

        actions = [action for action in actions if policy_allows_action(action.get("type"), mode)]

        if restricted:
            _show_actions(
                restricted,
                "Restricted by Competition Policy",
                False,
            )

    _show_actions(actions)

    if not actions:
        console.print(
            "[yellow]No containment actions available under the selected response policy.[/]"
        )
        pause_return()
        return

    if dry_run:
        console.print("[yellow]Dry run complete — no changes made.[/]")
        pause_return()
        return

    selected = _select_actions(
        actions,
        mode is ResponseMode.STANDARD,
    )

    if not selected:
        console.print("[yellow]No actions selected. Rapid Response cancelled.[/]")
        pause_return()
        return

    if any(
        not any(action is proposed for proposed in actions)
        or not policy_allows_action(action.get("type"), mode)
        for action in selected
    ):
        console.print(
            "[bold red]Selected action plan violates the response policy. Containment cancelled.[/]"
        )
        pause_return()
        return

    _show_actions(selected, "Selected Actions", False)

    if not Confirm.ask(
        f"[bold red]Execute {len(selected)} selected action(s)?[/] "
        "[white]This will modify the system.[/]",
        default=False,
    ):
        console.print("[yellow]Rapid Response cancelled.[/]")
        pause_return()
        return

    if not _confirm_disruptive_actions(selected):
        console.print(
            "[yellow]Rapid Response cancelled. Additional authorization was not granted.[/]"
        )
        pause_return()
        return

    console.print()
    console.print("[dim]Executing actions...[/]")
    console.print()

    action_log: List[Dict] = []
    success = 0
    failed = 0
    path = log_path()
    audit_failed = False
    uncertain_halt = False

    # Establish a persistent audit record before containment.
    try:
        _write_response_log(path, action_log, success, failed, len(selected), mode)
    except OSError as exc:
        console.print(
            "[bold red]Rapid Response aborted: could not initialize audit log "
            f"{safe_markup(path)}: {safe_markup(exc)}[/]"
        )
        console.print("[yellow]No containment actions were executed.[/]")
        pause_return()
        return

    for action in selected:
        pending = {
            "time": now(),
            "type": action["type"],
            "data": action["data"],
            "result": "Execution pending; verify system state",
            "undo": None,
            "status": "pending",
        }

        action_log.append(pending)

        try:
            _write_response_log(path, action_log, success, failed, len(selected), mode)
        except OSError as exc:
            action_log.pop()
            audit_failed = True
            console.print(f"[bold red]Could not record action intent: {safe_markup(exc)}[/]")
            console.print("[bold red]No further containment actions executed.[/]")
            break

        action_log.pop()

        previous_count = len(action_log)
        execute_action(action, action_log, mode=mode)

        # Every attempted action must produce an audit entry.
        if len(action_log) == previous_count:
            pending["status"] = "uncertain"
            pending["result"] = (
                "Action execution returned without an outcome record. Verify system state."
            )
            action_log.append(pending)

        entry = action_log[-1]

        status = entry.get("status")

        if status not in {
            "succeeded",
            "failed",
            "partial",
            "uncertain",
        }:
            status = "uncertain"
            entry["status"] = status

        if status == "succeeded":
            success += 1
        elif status == "failed":
            failed += 1

        try:
            _write_response_log(
                path,
                action_log,
                success,
                failed,
                len(selected),
                mode,
            )
        except OSError as exc:
            audit_failed = True
            console.print(f"[bold red]Audit logging failed: {safe_markup(exc)}[/]")
            console.print("[bold red]Halting remaining containment actions.[/]")
            break

        if status == "uncertain":
            uncertain_halt = True
            console.print("[bold red]Containment halted: action outcome uncertain.[/]")
            console.print("[yellow]Verify system state before continuing.[/]")
            break

    summary = _summarize_actions(action_log, len(selected))

    console.print()

    if audit_failed or uncertain_halt:
        console.print("[bold yellow]Containment halted.[/]")
    else:
        console.print("[bold]Execution complete.[/]")

    console.print(
        f"[green]{summary['success']} succeeded[/], "
        f"[red]{summary['failed']} failed[/], "
        f"[yellow]{summary['partial']} partial[/], "
        f"[bold red]{summary['uncertain']} uncertain[/]."
    )

    if summary["not_executed"]:
        console.print(f"[yellow]{summary['not_executed']} selected action(s) not executed.[/]")

    if audit_failed:
        console.print("[bold red]WARNING: Audit record may be incomplete.[/]")
        console.print(
            "[yellow]Review system state and recovery records before taking further action.[/]"
        )

        manual = [
            entry
            for entry in action_log
            if entry.get("undo") and entry.get("status") in {"succeeded", "partial"}
        ]

        if manual:
            console.print("[bold yellow]Record these. Undo cannot replay them from the log:[/]")

            for entry in manual:
                console.print(
                    f"  [yellow]•[/] {entry['type']}: {safe_markup(_format_undo(entry['undo']))}"
                )
    else:
        console.print(f"[dim]Log saved:[/] [white]{safe_markup(path)}[/]")

    if any(
        action.get("undo") and action.get("status") in {"succeeded", "partial"}
        for action in action_log
    ):
        console.print(
            "\n[dim]Reversible actions may be restored from Rapid Response → Undo Previous Run.[/]"
        )

    pause_return()


def _reconciliation_text(value: str) -> Text:
    """Render untrusted recovery metadata as literal, printable text."""

    return Text(printable(value))


def _show_reconciliation(
    findings: Sequence[ReconciliationFinding],
) -> None:
    """Display read-only quarantine reconciliation findings."""

    table = Table(
        title=f"Quarantine Reconciliation ({len(findings)})",
        box=box.SIMPLE_HEAVY,
        header_style="bold cyan",
        show_edge=False,
        padding=(0, 1),
    )

    table.add_column("Artifact")
    table.add_column("Classification")
    table.add_column("Manifest")
    table.add_column("Source")
    table.add_column("SHA-256")
    table.add_column("Details")

    for finding in findings:
        classification_style = {
            "consistent": "cyan",
            "aborted": "yellow",
            "interrupted": "yellow",
            "orphaned_backup": "yellow",
        }.get(finding.classification, "bold red")

        details = finding.reason

        if finding.source:
            details = f"{finding.source}: {details}"

        table.add_row(
            _reconciliation_text(finding.artifact),
            Text(
                finding.classification,
                style=classification_style,
            ),
            _reconciliation_text(finding.manifest_status or "Unknown"),
            _reconciliation_text(finding.source_status or "Unknown"),
            Text(
                "Matched" if finding.integrity_verified else "Not verified",
                style=("cyan" if finding.integrity_verified else "yellow"),
            ),
            _reconciliation_text(details),
        )

    console.print(table)
    console.print()

    review_count = sum(finding.requires_review for finding in findings)

    console.print(f"[yellow]{review_count} finding(s) require operator review.[/]")


def run_quarantine_reconciliation() -> None:
    """Inspect quarantine recovery artifacts without performing recovery."""

    if get_os() != "Linux":
        console.print("[yellow]Quarantine reconciliation is only supported on Linux.[/]")
        pause_return()
        return

    if os.geteuid() != 0:
        console.print("[bold red]Quarantine reconciliation requires root privileges.[/]")
        pause_return()
        return

    clear_screen()

    _header(
        "QUARANTINE RECONCILIATION",
        "[dim]Read-only recovery artifact inspection[/]",
    )

    console.print(
        Panel.fit(
            "[bold cyan]READ-ONLY[/]\n"
            "No containment or restoration actions are performed.\n"
            "Findings do not authorize automatic recovery.",
            border_style="cyan",
            box=box.ROUNDED,
        )
    )

    try:
        findings = reconcile_quarantine()

    except FileNotFoundError:
        console.print(
            "[yellow]Quarantine storage or a required path "
            "is missing. Inspection could not be completed.[/]"
        )

    except (OSError, ValueError) as exc:
        console.print("[bold red]Quarantine reconciliation failed.[/]")

        console.print(_reconciliation_text(str(exc)))

        console.print("[yellow]Verify storage and system state before attempting recovery.[/]")

    else:
        if findings:
            _show_reconciliation(findings)

        else:
            console.print("[cyan]No quarantine artifacts discovered.[/]")

        console.print(
            "[dim]Results are filesystem observations, "
            "not recovery authorization. Review the "
            "response audit log and undo journal separately.[/]"
        )

    pause_return()


def run_rapid_response_menu() -> None:
    while True:
        clear_screen()
        _header("RAPID RESPONSE")

        console.print(
            Panel.fit(
                "[bold red]CAUTION[/]\n"
                "[white]Rapid Response can modify system state.[/]\n"
                "[dim]Run Dry Run first to review proposed actions.[/]",
                border_style="red",
                box=box.ROUNDED,
            )
        )
        console.print()

        menu = Table(
            show_header=False,
            box=None,
            padding=(0, 1),
            collapse_padding=True,
        )
        menu.add_column(no_wrap=True)
        menu.add_column()
        menu.add_column()

        menu.add_row("[bold cyan]ACTIONS[/]", "", "")
        menu.add_row(
            "[cyan][1][/]",
            "Dry Run",
            "[dim]Scan and preview actions[/]",
        )
        menu.add_row(
            "[dim][2][/]",
            "[dim]Standard Live Run[/]",
            "[dim]Unavailable during the internal beta[/]",
        )
        menu.add_row(
            "[yellow][3][/]",
            "Undo Previous Run",
            "[dim]Reverse supported actions[/]",
        )
        menu.add_row(
            "[cyan][4][/]",
            "Reconcile Quarantine",
            "[dim]Inspect recovery artifacts (read-only)[/]",
        )
        menu.add_row(
            "[cyan][5][/]",
            "Competition Safe Dry Run",
            "[dim]Preview competition-permitted actions[/]",
        )

        menu.add_row(
            "[yellow][6][/]",
            "Competition Safe Live Run",
            "[dim]Execute restricted containment workflow[/]",
        )
        menu.add_row("", "", "")
        menu.add_row("[cyan][0][/]", "Back", "")

        console.print(menu)

        choice = prompt_option()

        if choice == "1":
            run_rapid_response(dry_run=True)
        elif choice == "2":
            console.print(
                "[yellow]Standard Live Mode is disabled during "
                "the internal beta. Use Competition Safe Live Run (6).[/]"
            )
            pause_return()
        elif choice == "3":
            select_and_undo()
        elif choice == "4":
            run_quarantine_reconciliation()
        elif choice == "5":
            run_rapid_response(
                dry_run=True,
                mode=ResponseMode.COMPETITION_SAFE,
            )
        elif choice == "6":
            run_rapid_response(
                dry_run=False,
                mode=ResponseMode.COMPETITION_SAFE,
            )
        elif choice == "0":
            break
