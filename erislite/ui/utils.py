# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       utils.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2025-06-01
# Last Updated: 2026-12-11
# Description:  Shared UI utilities for screen control, headers, prompts, and
#               platform detection.
# ---------------------------------------------------------------------------

import os
import platform
import subprocess
from typing import Optional

from rich import box
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Prompt
from rich.text import Text

from erislite.config.settings import (
    APP_NAME,
    APP_VERSION,
    DEFAULT_COMMAND_TIMEOUT,
)
from erislite.security.command_resolver import (
    CommandResolutionError,
    resolve_command,
)
from erislite.ui.console import console


def get_os() -> str:
    """
    Return Windows, Linux, or Other.
    """
    system = platform.system()

    if system == "Windows":
        return "Windows"

    if system == "Linux":
        return "Linux"

    return "Other"


def clear_screen() -> None:
    if get_os() == "Windows":
        os.system("cls")
        return

    try:
        subprocess.run(
            [resolve_command("clear")],
            check=False,
            timeout=DEFAULT_COMMAND_TIMEOUT,
        )
    except (CommandResolutionError, OSError):
        # Best-effort fallback if clear is unavailable.
        print("\033[2J\033[H", end="")


def show_header(
    title: str = "ERISLITE",
    description: Optional[str] = None,
) -> None:
    """
    Legacy-compatible shared header.

    Newer modules may define their own page-specific header,
    but older modules can continue calling show_header().
    """
    body = Text.from_markup(f"[dim]{description}[/]") if description else Text("")

    console.print(
        Panel(
            body,
            title=f"[bold cyan]{title}[/]",
            subtitle=f"[dim cyan]{APP_NAME} v{APP_VERSION}[/]",
            border_style="cyan",
            box=box.SQUARE,
            padding=(0, 1),
        )
    )

    console.print()


def printable(value: object) -> str:
    """Return text with control characters and invalid bytes shown as escapes."""
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in str(value))


def safe_markup(value: object) -> str:
    """Make untrusted host data safe to place inside Rich markup."""
    return escape(printable(value))


def profile_header(profile: dict, title: str, *extra: str) -> Panel:
    """Build the standard page header. Extra parts are trusted Rich markup."""
    parts = [
        f"[dim]Host:[/] [white]{safe_markup(profile.get('hostname', 'unknown-host'))}[/]",
        f"[dim]Role:[/] [white]{safe_markup(profile.get('role', 'unknown-role'))}[/]",
    ]

    analyst_id = get_analyst_id(profile)

    if analyst_id:
        parts.append(f"[dim]Analyst:[/] [white]{safe_markup(analyst_id)}[/]")

    return Panel(
        Text.from_markup("   ".join([*parts, *extra])),
        title=f"[bold cyan]{title}[/]",
        subtitle=f"[dim cyan]{APP_NAME} v{APP_VERSION}[/]",
        border_style="cyan",
        box=box.SQUARE,
        padding=(0, 1),
    )


def pause_return(centered: bool = False) -> None:
    """
    Pause before returning to the previous menu.

    `centered` is retained for compatibility with older callers,
    but the prompt now uses the standard ErisLITE layout.
    """
    console.input("\n[dim cyan][ENTER] Return to menu[/]")


def get_analyst_id(profile: dict) -> Optional[str]:
    value = profile.get("analyst_id")

    if value is None or value == 0:
        return None

    analyst_id = str(value).strip()

    if analyst_id.lower() in {"", "0", "none", "null", "n/a"}:
        return None

    return analyst_id


def prompt_option(message: str = "Select an option") -> str:
    """Display the standard ErisLITE cyan menu prompt."""
    return Prompt.ask(
        f"\n[cyan]{message}[/]",
        default="",
        show_default=False,
    ).strip()
