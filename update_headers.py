# ---------------------------------------------------------------------------
# Project:      ErisLITE
# Module:       update_headers.py
# Author:       Liam Piper-Brandon
# License:      MIT
# Created:      Unknown
# Last Updated: 2026-12-11
# Description:  Preview, apply, or check ErisLITE source headers without
#               importing the package.
# ---------------------------------------------------------------------------

"""Preview, apply, or check ErisLITE source headers without importing the package."""

import argparse
import ast
import datetime
import difflib
import io
import os
import re
import stat
import tempfile
import textwrap
import tokenize
from pathlib import Path

FILES = [
    (
        "main.py",
        "main.py",
        "ErisLITE entry point — verifies the runtime environment and launches the CLI.",
    ),
    # ---------------------------------------------------------------------
    # Accounts
    # ---------------------------------------------------------------------
    (
        "erislite/accounts/profile.py",
        "profile.py",
        "Manages user profile creation, locking, and migration.",
    ),
    (
        "erislite/accounts/login_audit.py",
        "login_audit.py",
        "Login and authentication audit: failed logins, root shells, and recent login history.",
    ),
    (
        "erislite/accounts/users.py",
        "users.py",
        "Suspicious user account scan: UID anomalies, shells, and account configuration.",
    ),
    (
        "erislite/accounts/ssh_keys.py",
        "ssh_keys.py",
        "SSH authorized_keys enumeration across user home directories.",
    ),
    (
        "erislite/accounts/ssh_config.py",
        "ssh_config.py",
        "sshd_config audit against the ErisLITE hardening baseline.",
    ),
    # ---------------------------------------------------------------------
    # Configuration
    # ---------------------------------------------------------------------
    (
        "erislite/config/settings.py",
        "settings.py",
        "Application-wide settings, runtime defaults, and path definitions.",
    ),
    (
        "erislite/config/theme.py",
        "theme.py",
        "Shared ErisLITE terminal theme and presentation constants.",
    ),
    # ---------------------------------------------------------------------
    # Containers
    # ---------------------------------------------------------------------
    (
        "erislite/containers/docker.py",
        "docker.py",
        "Docker security check: privileged containers and risky host exposure.",
    ),
    # ---------------------------------------------------------------------
    # Network
    # ---------------------------------------------------------------------
    (
        "erislite/network/scan.py",
        "scan.py",
        "Network listener scan and structured network discovery.",
    ),
    (
        "erislite/network/tools.py",
        "tools.py",
        "Network utilities: addressing, DNS, diagnostics, WHOIS, and connections.",
    ),
    (
        "erislite/network/ports.py",
        "ports.py",
        "TCP port scanner with service identification and reporting.",
    ),
    (
        "erislite/network/listeners.py",
        "listeners.py",
        "Heuristic network listener inspection and suspicious bind detection.",
    ),
    (
        "erislite/network/firewall.py",
        "firewall.py",
        "Firewall status inspection for UFW, firewalld, nftables, and iptables.",
    ),
    (
        "erislite/network/hosts.py",
        "hosts.py",
        "/etc/hosts inspection for suspicious redirects and tampering.",
    ),
    # ---------------------------------------------------------------------
    # Persistence
    # ---------------------------------------------------------------------
    (
        "erislite/persistence/cron.py",
        "cron.py",
        "Cron job and systemd timer inspection for suspicious scheduled tasks.",
    ),
    (
        "erislite/persistence/suid.py",
        "suid.py",
        "SUID/SGID binary scan for unexpected privileged executables.",
    ),
    (
        "erislite/persistence/backdoors.py",
        "backdoors.py",
        "Shell init, profile, and LD_PRELOAD persistence inspection.",
    ),
    (
        "erislite/persistence/world_writable.py",
        "world_writable.py",
        "World-writable file and directory inspection in critical filesystem paths.",
    ),
    # ---------------------------------------------------------------------
    # Response
    # ---------------------------------------------------------------------
    (
        "erislite/response/security_log.py",
        "security_log.py",
        "Security audit log writer for structured ErisLITE findings.",
    ),
    (
        "erislite/response/rapid_response/menu.py",
        "menu.py",
        "Rapid Response menu and workflow entry point.",
    ),
    (
        "erislite/response/rapid_response/triage.py",
        "triage.py",
        "Rapid Response triage and host assessment routines.",
    ),
    (
        "erislite/response/rapid_response/actions.py",
        "actions.py",
        "Rapid Response containment and remediation actions.",
    ),
    (
        "erislite/response/rapid_response/undo.py",
        "undo.py",
        "Rapid Response rollback and undo operations.",
    ),
    (
        "erislite/response/rapid_response/utils.py",
        "utils.py",
        "Shared Rapid Response utility functions and runtime paths.",
    ),
    (
        "erislite/response/guidance.py",
        "guidance.py",
        "Analyst response guidance for threat findings.",
    ),
    # ---------------------------------------------------------------------
    # Security
    # ---------------------------------------------------------------------
    (
        "erislite/security/command_resolver.py",
        "command_resolver.py",
        "Trusted command resolution and executable path validation.",
    ),
    (
        "erislite/security/import_guard.py",
        "import_guard.py",
        "Monitors and validates dynamic imports to prevent unauthorized code execution.",
    ),
    (
        "erislite/security/command_runner.py",
        "command_runner.py",
        "Shared command execution helper for ErisLITE modules.",
    ),
    (
        "erislite/security/install_check.py",
        "install_check.py",
        "Validates install-tree ownership and permissions before privileged use.",
    ),
    (
        "erislite/security/safe_io.py",
        "safe_io.py",
        "Symlink-safe private file writes for data ErisLITE creates as root.",
    ),
    # ---------------------------------------------------------------------
    # Deception
    # ---------------------------------------------------------------------
    (
        "erislite/deception/odyssey/config.py",
        "config.py",
        "Configuration and defaults for Odyssey Lite deception listeners.",
    ),
    (
        "erislite/deception/odyssey/events.py",
        "events.py",
        "Event model for Odyssey Lite deception listener activity.",
    ),
    (
        "erislite/deception/odyssey/listeners.py",
        "listeners.py",
        "TCP canary listeners for Odyssey Lite.",
    ),
    (
        "erislite/deception/odyssey/manager.py",
        "manager.py",
        "Lifecycle and event management for Odyssey Lite.",
    ),
    (
        "erislite/deception/odyssey/menu.py",
        "menu.py",
        "Interactive control and status interface for Odyssey Lite.",
    ),
    (
        "erislite/deception/odyssey/storage.py",
        "storage.py",
        "Persistent event storage for Odyssey Lite.",
    ),
    # ---------------------------------------------------------------------
    # Sweep
    # ---------------------------------------------------------------------
    (
        "erislite/sweep/snapshot.py",
        "snapshot.py",
        "Captures a system snapshot to a timestamped ErisLITE log.",
    ),
    (
        "erislite/sweep/threat_sweep.py",
        "threat_sweep.py",
        "Threat sweep orchestrator: runs selected modules, scores risk, and saves results.",
    ),
    (
        "erislite/sweep/viewer.py",
        "viewer.py",
        "Threat sweep log viewer for browsing and inspecting saved sweep results.",
    ),
    (
        "erislite/sweep/log_viewer.py",
        "log_viewer.py",
        "Snapshot log viewer for browsing and displaying saved snapshot logs.",
    ),
    (
        "erislite/sweep/soc_mode.py",
        "soc_mode.py",
        "SOC Mode rolling snapshot and posture assessment.",
    ),
    # ---------------------------------------------------------------------
    # System
    # ---------------------------------------------------------------------
    (
        "erislite/system/info.py",
        "info.py",
        "System information collection and display.",
    ),
    (
        "erislite/system/processes.py",
        "processes.py",
        "Process anomaly inspection for suspicious paths and execution context.",
    ),
    (
        "erislite/system/kernel_modules.py",
        "kernel_modules.py",
        "Kernel module inspection for known-bad names, untracked modules, and unusual paths.",
    ),
    (
        "erislite/system/integrity.py",
        "integrity.py",
        "SHA-256 file integrity baseline creation and change detection.",
    ),
    (
        "erislite/system/security_audit.py",
        "security_audit.py",
        "Snapshot-style host security posture assessment.",
    ),
    # ---------------------------------------------------------------------
    # Vulnerability
    # ---------------------------------------------------------------------
    (
        "erislite/vulnerability/cve_checker.py",
        "cve_checker.py",
        "Offline CVE version checking for installed software.",
    ),
    (
        "erislite/vulnerability/cve_tools.py",
        "cve_tools.py",
        "Offline CVE search and lookup against the local cache.",
    ),
    # ---------------------------------------------------------------------
    # UI
    # ---------------------------------------------------------------------
    (
        "erislite/ui/cli.py",
        "cli.py",
        "Main ErisLITE CLI menu loop.",
    ),
    (
        "erislite/ui/splash.py",
        "splash.py",
        "Startup splash screen with host profile and version information.",
    ),
    (
        "erislite/ui/utils.py",
        "utils.py",
        "Shared UI utilities for screen control, headers, prompts, and platform detection.",
    ),
    (
        "erislite/ui/console.py",
        "console.py",
        "Shared Rich console instance for ErisLITE terminal output.",
    ),
    (
        "erislite/ui/menus/security_menu.py",
        "security_menu.py",
        "Security tools menu with threat sweep and posture workflows.",
    ),
    (
        "erislite/ui/menus/help_menu.py",
        "help_menu.py",
        "Help and About interface.",
    ),
    (
        "erislite/ui/menus/system_menu.py",
        "system_menu.py",
        "System information menu.",
    ),
    (
        "erislite/ui/menus/network_menu.py",
        "network_menu.py",
        "Network tools menu.",
    ),
    (
        "erislite/ui/menus/cve_tools_menu.py",
        "cve_tools_menu.py",
        "CVE tools launcher menu.",
    ),
    (
        "erislite/ui/shell_console.py",
        "shell_console.py",
        "Full system shell with a clean environment for analysts.",
    ),
    # ---------------------------------------------------------------------
    # Version
    # ---------------------------------------------------------------------
    (
        "erislite/version.py",
        "version.py",
        "Single source of truth for ErisLITE version and build metadata.",
    ),
    # ---------------------------------------------------------------------
    # Shared Results
    # ---------------------------------------------------------------------
    (
        "erislite/results.py",
        "results.py",
        "Shared structured result schema helpers.",
    ),
]

DESCRIPTIONS = {path: description for path, _, description in FILES}

# ---------------------------------------------------------------------------
# Package initializer descriptions
# ---------------------------------------------------------------------------

DESCRIPTIONS.update(
    {
        "erislite/__init__.py": ("Root package initializer for ErisLITE."),
        "erislite/accounts/__init__.py": (
            "Package initializer for account and authentication inspection."
        ),
        "erislite/containers/__init__.py": (
            "Package initializer for container security inspection."
        ),
        "erislite/deception/__init__.py": (
            "Package initializer for deception and defensive monitoring."
        ),
        "erislite/deception/odyssey/__init__.py": (
            "Package initializer for Odyssey Lite deception capabilities."
        ),
        "erislite/intelligence/__init__.py": (
            "Package initializer for threat intelligence and evidence handling."
        ),
        "erislite/intelligence/adapters/__init__.py": (
            "Package initializer for structured intelligence adapters."
        ),
        "erislite/network/__init__.py": (
            "Package initializer for network discovery and security inspection."
        ),
        "erislite/persistence/__init__.py": (
            "Package initializer for persistence and privilege anomaly inspection."
        ),
        "erislite/response/__init__.py": (
            "Package initializer for incident response and analyst guidance."
        ),
        "erislite/response/rapid_response/__init__.py": (
            "Package initializer for Rapid Response and remediation workflows."
        ),
        "erislite/security/__init__.py": (
            "Package initializer for shared application security utilities."
        ),
        "erislite/sweep/__init__.py": (
            "Package initializer for threat sweeps and security monitoring."
        ),
        "erislite/system/__init__.py": (
            "Package initializer for host security and system inspection."
        ),
        "erislite/ui/__init__.py": (
            "Package initializer for the ErisLITE terminal user interface."
        ),
        "erislite/ui/menus/__init__.py": (
            "Package initializer for interactive command-line menus."
        ),
        "erislite/vulnerability/__init__.py": (
            "Package initializer for vulnerability assessment and CVE utilities."
        ),
    }
)


ROOT = Path(__file__).resolve().parent
RULE = "# " + "-" * 75
DEFAULT_AUTHOR = "Liam Piper-Brandon"
FIELDS = ("Project", "Module", "Author", "License", "Created", "Last Updated", "Description")
FIELD = re.compile(
    r"^# (Project|Module|Author|Version|License|Created|Last Updated|Description):\s*(.*?)\s*$"
)
SEPARATOR = re.compile(r"^#\s*-{10,}\s*$")
CODING = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*[-\w.]+")
CONTINUATION = re.compile(r"^# {2,}(\S.*)$")


def split_header(source):
    """Return preamble, recognized metadata, and untouched source body."""
    lines = source.splitlines(keepends=True)
    start = 0
    if lines and lines[0].startswith("#!"):
        start = 1
    # A coding declaration is valid on line two only after a comment/blank.
    for i in range(min(2, len(lines))):
        if CODING.match(lines[i]) and (
            i == 0 or not lines[0].strip() or lines[0].lstrip().startswith("#")
        ):
            start = max(start, i + 1)
    prefix = "".join(lines[:start])
    pos = start
    if pos < len(lines) and SEPARATOR.fullmatch(lines[pos].rstrip("\r\n")):
        pos += 1
    if pos >= len(lines) or not re.match(r"^# Project:\s*ErisLITE\s*$", lines[pos]):
        return prefix, {}, "".join(lines[start:])
    fields = {}
    last = None
    while pos < len(lines):
        line = lines[pos].rstrip("\r\n")
        match = FIELD.fullmatch(line)
        if match:
            last, value = match.groups()
            if last in fields:
                raise ValueError(f"Duplicate header field: {last}")
            fields[last] = value
        elif last == "Description" and (match := CONTINUATION.fullmatch(line)):
            fields[last] += " " + match.group(1)
        else:
            break
        pos += 1
    if pos < len(lines) and SEPARATOR.fullmatch(lines[pos].rstrip("\r\n")):
        pos += 1
    if pos < len(lines) and not lines[pos].strip():
        pos += 1
    return prefix, fields, "".join(lines[pos:])


def render_header(fields, newline):
    lines = [RULE]
    for key in FIELDS:
        prefix = f"# {key + ':':<14}"
        if key == "Description":
            lines.extend(
                textwrap.wrap(
                    fields[key],
                    width=79,
                    initial_indent=prefix,
                    subsequent_indent="# " + " " * 14,
                    break_long_words=False,
                    break_on_hyphens=False,
                )
            )
        else:
            lines.append(prefix + fields[key])
    lines.append(RULE)
    return newline.join(lines) + newline * 2


def propose(source, relative, today):
    """Generate a standardized header without altering executable code."""

    prefix, old, body = split_header(source)
    newline = "\r\n" if "\r\n" in source else "\n"

    if prefix and not prefix.endswith("\n"):
        prefix += newline

    description = old.get("Description") or DESCRIPTIONS.get(relative)

    if not description:
        doc = ast.get_docstring(ast.parse(source))
        if doc:
            description = " ".join(doc.split("\n\n", 1)[0].split())

    if not description:
        raise ValueError("Missing description; add a reviewed registry entry")

    # Assign default authorship while preserving named contributors.
    author = (old.get("Author") or "").strip()

    if not author or author.casefold() == "unknown":
        author = DEFAULT_AUTHOR

    # Preserve historical metadata where available.
    fields = {
        "Project": "ErisLITE",
        "Module": Path(relative).name,
        "Author": author,
        "License": old.get("License") or "MIT",
        "Created": old.get("Created") or "Unknown",
        "Last Updated": old.get("Last Updated") or today,
        "Description": " ".join(description.split()),
    }

    def assemble():
        """Render the header and preserve the source body."""

        header = render_header(fields, newline)

        # Header-only modules must not contain blank lines at EOF.
        if not body.strip():
            return prefix + header.rstrip("\r\n") + newline

        return prefix + header + body

    proposed = assemble()

    # Update the modification date only when content changes.
    if proposed != source:
        fields["Last Updated"] = today
        proposed = assemble()

    # Comments must not change Python syntax or the module docstring.
    if ast.dump(ast.parse(source)) != ast.dump(ast.parse(proposed)):
        raise ValueError("Header rewrite changed the Python AST")

    return proposed


def discover(root, include_tests):
    for name in ("main.py", "update_headers.py"):
        path = root / name
        if path.is_file() and not path.is_symlink():
            yield path
    for name in ("erislite", "tests") if include_tests else ("erislite",):
        base = root / name
        if not base.is_dir() or base.is_symlink():
            continue
        for directory, dirs, files in os.walk(base, followlinks=False):
            parent = Path(directory)
            dirs[:] = sorted(
                d
                for d in dirs
                if not d.startswith(".")
                and d not in {"__pycache__", "build", "dist", "venv", "node_modules"}
                and not (parent / d).is_symlink()
            )
            for name in sorted(files):
                path = parent / name
                if path.suffix == ".py" and path.is_file() and not path.is_symlink():
                    yield path


def atomic_write(path, original, updated):
    if path.is_symlink() or path.read_bytes() != original:
        raise ValueError("File changed since inspection")
    mode = stat.S_IMODE(path.stat().st_mode)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
            temp = Path(handle.name)
            handle.write(updated)
            os.fchmod(handle.fileno(), mode)
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--apply", action="store_true", help="Write proposed headers")
    modes.add_argument("--check", action="store_true", help="Exit nonzero for noncompliant headers")
    parser.add_argument("--include-tests", action="store_true")
    parser.add_argument("--diff", action="store_true", help="Show unified diffs")
    args = parser.parse_args()
    today = datetime.date.today().isoformat()
    changes = []
    issues = []
    unchanged = 0
    for path in discover(ROOT, args.include_tests):
        relative = path.relative_to(ROOT).as_posix()
        try:
            raw = path.read_bytes()
            encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
            source = raw.decode(encoding)
            updated = propose(source, relative, today)
            if updated == source:
                unchanged += 1
                continue
            changes.append((path, raw, updated.encode(encoding)))
            print(f"CHANGE {relative}")
            if args.diff:
                print(
                    "".join(
                        difflib.unified_diff(
                            source.splitlines(keepends=True),
                            updated.splitlines(keepends=True),
                            fromfile=relative,
                            tofile=relative,
                        )
                    ),
                    end="",
                )
        except (OSError, ValueError, SyntaxError, UnicodeError) as exc:
            issues.append(relative)
            print(f"REVIEW {relative}: {exc}")
    print(f"\n{len(changes)} proposed, {unchanged} unchanged, {len(issues)} need review")
    if args.apply:
        if issues:
            print("No changes written: resolve review items first.")
            return 1
        for path, raw, updated in changes:
            try:
                atomic_write(path, raw, updated)
            except (OSError, ValueError) as exc:
                print(f"Apply stopped at {path}: {exc}; earlier writes may have succeeded.")
                return 1
        print(f"Applied {len(changes)} header changes.")
    elif not args.check:
        print("Preview only; use --apply to write changes.")
    return int(bool(issues or (args.check and changes)))


if __name__ == "__main__":
    raise SystemExit(main())
