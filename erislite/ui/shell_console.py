# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       shell_console.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2025-06-01
# Last Updated: 2026-12-11
# Description:  Full system shell with a clean environment for analysts.
# ---------------------------------------------------------------------------

import os
import pwd
import subprocess
from typing import Optional

from rich import box
from rich.panel import Panel
from rich.table import Table

from erislite.config.settings import APP_NAME, APP_VERSION
from erislite.security.command_resolver import (
    CommandResolutionError,
    resolve_command,
)
from erislite.ui.console import console
from erislite.ui.utils import clear_screen, safe_markup

# Marks the session as ErisLITE's. bash shows # for root and $ for other users.
SHELL_PROMPT = r"[ErisLITE] \u@\h:\w\$ "


def resolve_user_shell() -> Optional[str]:
    """
    Resolve a trusted interactive shell.

    Environment variables and PATH-based shell discovery are intentionally
    not trusted because ErisLITE may be running on a compromised host.
    """
    for shell in ("bash", "sh"):
        try:
            return resolve_command(shell)
        except CommandResolutionError:
            continue

    return None


def effective_home() -> Optional[str]:
    """Return the home directory of the effective UID from the account database."""

    try:
        return pwd.getpwuid(os.geteuid()).pw_dir or None
    except (KeyError, OSError):
        return None


def build_shell_environment() -> dict[str, str]:
    """
    Build a minimal environment for the interactive shell.

    Only a small allowlist of terminal and locale-related variables is
    inherited from ErisLITE. Execution-sensitive and credential-bearing
    variables are intentionally excluded.
    """
    username = get_effective_username()

    env = {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "USER": username,
        "LOGNAME": username,
        # Without startup files, bash falls back to a 500-line limit and cuts
        # .bash_history down to it. That file can be evidence, so never load
        # or save it. Up-arrow recall still works inside the session.
        "HISTFILE": "",
        # Key bindings in ~/.inputrc can type and run commands.
        "INPUTRC": "/etc/inputrc",
        "PS1": SHELL_PROMPT,
    }

    # HOME comes from the account database, not the inherited environment.
    # Under sudo -E or a sudoers env_keep, HOME is still the invoking user's
    # home, so root tools would read and write files that user controls.
    home = effective_home()

    if home:
        env["HOME"] = home

    for name in (
        "LANG",
        "TERM",
        "COLORTERM",
        "TZ",
    ):
        value = os.environ.get(name)
        if value:
            env[name] = value

    for name, value in os.environ.items():
        if name.startswith("LC_"):
            env[name] = value

    return env


def build_shell_command(shell_path: str) -> list[str]:
    """
    Build a shell command that avoids user-controlled startup files
    where supported.
    """
    shell_name = os.path.basename(shell_path)

    if shell_name == "bash":
        return [
            shell_path,
            "--noprofile",
            "--norc",
        ]

    return [shell_path]


def get_privilege_label() -> str:
    if os.geteuid() == 0:
        return "[bold red]ROOT ACCESS[/]"

    return "[green]User Session[/]"


def get_effective_username() -> str:
    """Return the account name associated with the effective UID."""
    effective_uid = os.geteuid()

    try:
        return pwd.getpwuid(effective_uid).pw_name
    except (KeyError, OSError):
        return str(effective_uid)


def show_shell_header(
    profile: dict,
    shell_path: str,
) -> None:
    hostname = profile.get("hostname", "unknown-host")
    username = get_effective_username()

    details = Table(
        show_header=False,
        box=None,
        padding=(0, 1),
        collapse_padding=True,
    )
    details.add_column(style="dim", no_wrap=True)
    details.add_column(style="white")

    details.add_row("Host", safe_markup(hostname))
    details.add_row("User", safe_markup(username))
    details.add_row("Shell", shell_path)
    details.add_row("Privilege", get_privilege_label())
    details.add_row("Access", "Full system shell. ErisLITE does not restrict or log commands.")
    details.add_row("History", "Not saved. Your .bash_history is left untouched.")
    details.add_row(
        "Return",
        "Type [bold cyan]exit[/] or press [bold cyan]Ctrl+D[/]",
    )

    console.print(
        Panel(
            details,
            title=f"[bold cyan]{APP_NAME.upper()} SHELL CONSOLE[/]",
            subtitle=f"[dim cyan]{APP_NAME} v{APP_VERSION}[/]",
            border_style="cyan",
            box=box.SQUARE,
            padding=(0, 1),
        )
    )
    console.print()


def launch_shell_console(profile: dict) -> None:
    """
    Launch a trusted interactive shell with the current terminal attached.

    The shell inherits ErisLITE's current user, working directory, and
    privileges, but starts with a clean environment.
    Exiting the shell returns to ErisLITE.
    """
    clear_screen()

    shell_path = resolve_user_shell()

    if shell_path is None:
        console.print("[bold red]Unable to locate an executable system shell.[/]")
        console.input("\n[dim cyan][ENTER] Return to menu[/]")
        return

    show_shell_header(
        profile,
        shell_path,
    )

    try:
        shell_command = build_shell_command(shell_path)
        shell_environment = build_shell_environment()

        if os.path.basename(shell_path) != "bash":
            shell_environment["PS1"] = "[ErisLITE] $ " if os.geteuid() else "[ErisLITE] # "

        subprocess.run(
            shell_command,
            check=False,
            env=shell_environment,
        )
    except OSError as exc:
        console.print(
            f"\n[bold red]Unable to launch shell:[/] [white]{shell_path}[/]\n[dim]{safe_markup(exc)}[/]"
        )
        console.input("\n[dim cyan][ENTER] Return to menu[/]")
    except KeyboardInterrupt:
        console.print("\n[yellow]Shell console interrupted. Returning to ErisLITE.[/]")
