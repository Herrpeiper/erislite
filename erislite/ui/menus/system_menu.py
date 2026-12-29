# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       system_menu.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2025-06-01
# Last Updated: 2026-12-11
# Description:  System information menu.
# ---------------------------------------------------------------------------

from rich import box
from rich.table import Table

from erislite.system import info
from erislite.ui.console import console
from erislite.ui.utils import clear_screen, pause_return, profile_header


def run(profile: dict) -> None:
    clear_screen()

    console.print(profile_header(profile, "SYSTEM INFO"))
    console.print()

    try:
        os_name = info.get_os_info()
    except Exception:
        os_name = "Unavailable"

    try:
        kernel = info.get_kernel_version()
    except Exception:
        kernel = "Unavailable"

    try:
        uptime = info.get_uptime()
    except Exception:
        uptime = "Unavailable"

    try:
        users = info.get_logged_in_users()
    except Exception:
        users = "Unavailable"

    table = Table(
        title="[italic cyan]Host Summary[/]",
        box=box.SIMPLE_HEAVY,
        header_style="bold cyan",
        show_edge=False,
        padding=(0, 1),
    )

    table.add_column("Property", style="cyan", no_wrap=True, min_width=18)
    table.add_column("Value", style="white")

    table.add_row("Operating System", os_name)
    table.add_row("Kernel", kernel)
    table.add_row("Uptime", uptime)
    table.add_row("Logged-in Users", str(users))

    console.print(table)
    console.print()

    pause_return()
