# Project: ErisLITE
# Module: utils.py
# Author: Liam Piper-Brandon
# Version: 1.5.0
# License: MIT
# Created: 2025-06-01
# Last Updated: 2026-10-14
# Description: Shared Rapid Response utility functions and runtime paths.

from __future__ import annotations

import secrets
import subprocess
from datetime import datetime
from pathlib import Path
from typing import List, Tuple

from erislite.security.command_resolver import (
    CommandResolutionError,
    resolve_command,
)
from erislite.security.command_runner import run_command

REPO_ROOT = Path(__file__).resolve().parents[3]
LOG_DIR = REPO_ROOT / "data" / "logs" / "rapid_response"

# Removed files are kept here, outside every cron directory, so cronie and
# run-parts never execute a backup copy.
QUARANTINE_DIR = REPO_ROOT / "data" / "quarantine" / "rapid_response"


class CommandOutcomeUncertain(RuntimeError):
    """Command execution ended without a confirmed system outcome."""


def have(cmd: str) -> bool:
    try:
        resolve_command(cmd)
    except CommandResolutionError:
        return False

    return True


def run_cmd(args: List[str], timeout: int = 10) -> Tuple[int, str, str]:
    """Execute a command while distinguishing uncertain execution outcomes."""

    if not args:
        return 1, "", "No command provided"

    try:
        result = run_command(
            args,
            timeout=timeout,
        )

        return (
            result.returncode,
            result.stdout.strip(),
            result.stderr.strip(),
        )

    except CommandResolutionError as exc:
        return 1, "", str(exc)

    except subprocess.TimeoutExpired as exc:
        raise CommandOutcomeUncertain(
            f"{args[0]} timed out after {timeout}s; system state requires verification"
        ) from exc

    except Exception as exc:
        raise CommandOutcomeUncertain(
            f"{args[0]} execution outcome uncertain: {type(exc).__name__}: {exc}"
        ) from exc


def now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log_path() -> Path:
    """Generate a collision-resistant path for a response audit log."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    identifier = secrets.token_hex(16)

    return LOG_DIR / f"rapid_response_{timestamp}_{identifier}.json"
