# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       network_menu.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2025-06-01
# Last Updated: 2026-12-11
# Description:  Network tools menu.
# ---------------------------------------------------------------------------

from rich.table import Table

from erislite.network import tools
from erislite.ui.console import console
from erislite.ui.utils import clear_screen, profile_header, prompt_option


def build_menu() -> Table:
    table = Table(show_header=False, box=None, padding=(0, 1), collapse_padding=True)
    table.add_column(no_wrap=True)
    table.add_column()

    table.add_row("[bold cyan]ADDRESSING[/]", "")
    table.add_row("[cyan][1][/]", "Show IP Addresses")
    table.add_row("[cyan][2][/]", "Show Default Gateway")
    table.add_row("[cyan][3][/]", "Show DNS Servers")
    table.add_row("[cyan][4][/]", "Show External IP")

    table.add_row("", "")
    table.add_row("[bold cyan]DIAGNOSTICS[/]", "")
    table.add_row("[cyan][5][/]", "Ping Host")
    table.add_row("[cyan][6][/]", "Trace Route")

    table.add_row("", "")
    table.add_row("[bold cyan]CONNECTIONS[/]", "")
    table.add_row("[cyan][7][/]", "Show Active Connections")
    table.add_row("[cyan][8][/]", "WHOIS Lookup")

    table.add_row("", "")
    table.add_row("[cyan][0][/]", "Back")

    return table


def run(profile: dict) -> None:
    error = ""

    while True:
        clear_screen()

        console.print(profile_header(profile, "NETWORK TOOLS"))
        console.print()
        console.print(build_menu())

        if error:
            console.print(f"\n[red]{error}[/]")
            error = ""

        choice = prompt_option()

        if choice == "1":
            tools.show_ips()
        elif choice == "2":
            tools.show_gateway()
        elif choice == "3":
            tools.show_dns()
        elif choice == "4":
            tools.show_external_ip()
        elif choice == "5":
            tools.ping_host()
        elif choice == "6":
            tools.trace_route()
        elif choice == "7":
            tools.show_active_connections()
        elif choice == "8":
            tools.whois_lookup()
        elif choice == "0":
            break
        else:
            error = "Invalid option. Choose 0 to 8."
