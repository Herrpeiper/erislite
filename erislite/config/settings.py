# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       settings.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      2025-06-01
# Last Updated: 2026-12-11
# Description:  Application-wide configuration, runtime defaults, security
#               settings, and path definitions.
# ---------------------------------------------------------------------------

"""
Centralized application configuration for ErisLITE.

Defines application metadata, filesystem paths, runtime defaults,
threat sweep profiles, and platform-specific settings.
"""

import os
import pwd
from pathlib import Path

from erislite.version import VERSION

# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------

APP_NAME = "ErisLITE"
APP_CODE = "EL"
APP_VERSION = VERSION

APP_DESCRIPTION = (
    "Linux security auditing, threat detection, incident triage, and rapid response toolkit"
)


# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------

SUPPORTED_PLATFORM = "Linux"
ROOT_UID = 0

DEFAULT_DIRECTORY_MODE = 0o700


# ---------------------------------------------------------------------------
# Project paths
# ---------------------------------------------------------------------------

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
PROJECT_ROOT = PACKAGE_ROOT.parent

DATA_DIR = PROJECT_ROOT / "data"


# ---------------------------------------------------------------------------
# Logging paths
# ---------------------------------------------------------------------------

LOG_DIR = DATA_DIR / "logs"

SNAPSHOT_LOG_DIR = LOG_DIR
SWEEP_LOG_DIR = LOG_DIR / "threat_sweeps"
SOC_LOG_DIR = LOG_DIR / "soc_mode"
NETWORK_LOG_DIR = LOG_DIR / "network_connections"
SECURITY_LOG_DIR = LOG_DIR


# ---------------------------------------------------------------------------
# Integrity paths
# ---------------------------------------------------------------------------

INTEGRITY_DIR = DATA_DIR / "integrity"
INTEGRITY_BASELINE_FILE = INTEGRITY_DIR / "baseline.json"


# ---------------------------------------------------------------------------
# User-specific paths
# ---------------------------------------------------------------------------


def _effective_home() -> Path:
    """Resolve the home directory of the effective runtime user.

    Use the system account database rather than trusting the HOME
    environment variable when running with elevated privileges.

    Raises:
        RuntimeError: If the effective user's home directory cannot
            be resolved safely.
    """

    effective_uid = os.geteuid()

    try:
        home = Path(pwd.getpwuid(effective_uid).pw_dir)
    except KeyError as exc:
        if effective_uid == ROOT_UID:
            raise RuntimeError("Unable to resolve the effective root home directory.") from exc

        home = Path.home()

    if not home.is_absolute():
        raise RuntimeError("Effective user home directory must be an absolute path.")

    return home


USER_DATA_DIR = _effective_home() / ".erislite"
USER_SWEEP_LOG_DIR = USER_DATA_DIR / "threat_sweeps"
LAST_SWEEP_FILE = USER_DATA_DIR / "last_sweep.json"


# ---------------------------------------------------------------------------
# Runtime defaults
# ---------------------------------------------------------------------------

DEFAULT_COMMAND_TIMEOUT = 10
DEFAULT_NETWORK_TIMEOUT = 3

MAX_DISPLAY_FINDINGS = 50
MAX_LOG_FINDINGS = 500


# ---------------------------------------------------------------------------
# Threat sweep defaults
# ---------------------------------------------------------------------------

DEFAULT_SWEEP_PROFILE = "standard"

SWEEP_PROFILES = {
    "quick": (
        "listeners",
        "users",
        "login",
    ),
    "standard": (
        "integrity",
        "listeners",
        "users",
        "login",
        "cve",
    ),
    "full": (
        "integrity",
        "listeners",
        "users",
        "kernel",
        "sshkeys",
        "worldwritable",
        "cron",
        "login",
        "sshconfig",
        "docker",
        "suid",
        "processes",
        "hosts",
        "backdoor",
        "cve",
    ),
}


# ---------------------------------------------------------------------------
# Runtime directory management
# ---------------------------------------------------------------------------


def ensure_runtime_directories() -> None:
    """Create required ErisLITE runtime directories.

    Newly created runtime directories request owner-only permissions.
    Existing directory permissions are left unchanged.

    Raises:
        OSError: If a required directory cannot be created.
    """

    runtime_directories = (
        DATA_DIR,
        LOG_DIR,
        SWEEP_LOG_DIR,
        SOC_LOG_DIR,
        NETWORK_LOG_DIR,
        INTEGRITY_DIR,
        USER_DATA_DIR,
    )

    for directory in runtime_directories:
        directory.mkdir(
            mode=DEFAULT_DIRECTORY_MODE,
            parents=True,
            exist_ok=True,
        )
