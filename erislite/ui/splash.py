# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       splash.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2025-06-01
# Last Updated: 2026-12-11
# Description:  Startup splash screen with host profile and version
#               information.
# ---------------------------------------------------------------------------

import platform
import sys
from datetime import datetime
from pathlib import Path

from rich import box
from rich.console import Group
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from erislite.config.settings import APP_NAME, APP_VERSION
from erislite.network.firewall import run_firewall_check
from erislite.ui.console import console
from erislite.ui.utils import clear_screen, get_analyst_id
from erislite.version import BUILD_DATE

LOGO = [
    "███████ ██████  ██ ███████     ██      ██ ███████ ███████",
    "██      ██   ██ ██ ██          ██      ██    ██   ██",
    "█████   ██████  ██ ███████     ██      ██    ██   █████",
    "██      ██   ██ ██      ██     ██      ██    ██   ██",
    "███████ ██   ██ ██ ███████     ███████ ██    ██   ███████",
]


UFW_CONFIG = Path("/etc/ufw/ufw.conf")


def ufw_enabled_in_config() -> bool:
    """Return True if UFW is set to start at boot. Does not verify live rules."""
    try:
        lines = UFW_CONFIG.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return False

    enabled = False

    for line in lines:
        key, separator, value = line.partition("=")

        if separator and key.strip() == "ENABLED":
            value = value.split("#", 1)[0].strip().strip("\"'")
            enabled = value.lower() == "yes"

    return enabled


def get_firewall_display() -> str:
    result = run_firewall_check(silent=True)

    status = result.get("status")
    details = result.get("details", [])

    if status == "ok":
        detail = details[0] if details else ""

        labels = {
            "UFW is active": "UFW",
            "firewalld is active": "firewalld",
            "nftables ruleset detected": "nftables",
            "iptables ruleset detected": "iptables",
        }

        return labels.get(detail, "Active")

    if "firewall_permission_denied" in result.get("tags", []):
        if ufw_enabled_in_config():
            return "UFW enabled in config (not verified)"

        return "Unknown (permission denied)"

    if status == "error":
        return "Unknown (inspection failed)"

    # Match this to the status firewall.py returns for "no firewall found"
    if status == "warning":
        return "None detected"

    return "Unknown"


def get_kernel_version() -> str:
    return platform.release()


def get_uptime() -> str:
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as uptime_file:
            uptime_seconds = float(uptime_file.read().split()[0])

        hours = int(uptime_seconds // 3600)
        minutes = int((uptime_seconds % 3600) // 60)

        return f"{hours}h {minutes}m"

    except (OSError, ValueError, IndexError):
        return "Unknown"


def show_splash(profile: dict) -> None:
    analyst_id = get_analyst_id(profile)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    logo = APP_NAME if console.width < 63 else "\n".join(LOGO)
    logo_text = Text(logo, style="bold cyan")

    release = Text()
    release.append(f"v{APP_VERSION}", style="bold white")
    release.append(f" · Build {BUILD_DATE}", style="dim")

    details = Table.grid(padding=(0, 2))
    details.add_column(style="bold white", no_wrap=True)
    details.add_column()

    details.add_row("Hostname", Text(str(profile.get("hostname", "unknown-host"))))
    details.add_row("Role", Text(str(profile.get("role", "unknown-role"))))
    details.add_row("Segment", Text(str(profile.get("segment", "unknown-segment"))))

    if analyst_id:
        details.add_row("Analyst ID", Text(str(analyst_id)))

    details.add_row("Firewall", Text(get_firewall_display()))
    details.add_row("Kernel", Text(get_kernel_version()))
    details.add_row("Uptime", Text(get_uptime()))

    header = Panel(
        Group(logo_text, Text(), release),
        border_style="cyan",
        box=box.SQUARE,
        padding=(1, 2),
        expand=False,
    )

    system_profile = Group(
        Text("System Profile", style="bold cyan"),
        details,
        Text(),
        Text(f"Session started {now}", style="dim"),
    )

    clear_screen()
    console.print(header)
    console.print()
    console.print(Padding(system_profile, (0, 0, 0, 3)))

    # Piped input belongs to the menu, so only wait when a person is typing.
    if sys.stdin.isatty():
        console.print()
        console.input("   [dim]Press Enter to continue[/]")
