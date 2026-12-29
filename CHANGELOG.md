# Changelog

All notable changes to ErisLite are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and the project uses [Semantic Versioning](https://semver.org/).

---

## [1.7.0] - Unreleased

### Added

- Competition Safe Mode for Rapid Response. Live and dry runs only offer IP blocks and cron quarantine, the `all` selection is disabled, and the dispatcher refuses any other action type.
- Read-only quarantine reconciliation under **Rapid Response → [4] Reconcile Quarantine**. It checks recovery manifests, backup integrity, ownership and permissions without restoring anything.
- Typed `EXECUTE` authorization before process termination or account locking.
- Selected actions are shown again before final confirmation.
- Operator IP confirmation when no SSH session is found in ErisLITE's process ancestry, such as inside tmux, screen or at the console. Entered addresses are protected from blocking for that run only.
- Persistent undo journals with replay protection. Interrupted or uncertain undo operations require manual reconciliation.
- Recovery manifests for cron quarantine that track prepared, contained, aborted and uncertain states.
- The active response policy is recorded in every audit log.

### Changed

- When run as root, Rapid Response logs and quarantine are stored in `/var/lib/erislite/rapid_response` instead of the source tree.
- Process termination only applies to processes in an identified login session. Processes inside a systemd service are refused.
- Account locking refuses accounts that own a running service, and an already locked account is not locked again, so undo never unlocks an account that started locked.
- Containment halts after an uncertain action outcome or an audit write failure. The remaining actions are counted as not executed.
- Cron quarantine is bound to the file identity, parent directory and SHA-256 captured during triage, and refuses files that changed since.
- Audit log names include microseconds and a random identifier.
- CI coverage threshold raised to 58%.
- The splash screen has a compact layout, waits for Enter in an interactive terminal and no longer shows quotes.
- Without root, the splash shows `UFW enabled in config (not verified)` when UFW is set to start at boot but the live rules cannot be read. An unrecognized firewall result shows `Unknown` instead of `None detected`.
- Shell Console is described as a full system shell. It was labeled as restricted, but it never limited commands. Its prompt now starts with `[ErisLITE]`.
- Shell Console no longer reads or saves shell history, so commands typed there are not kept after it closes.
- The main menu, submenus, Posture Snapshot and Threat Sweep share one page header.

### Fixed

- Account locking on RHEL-family hosts, where `passwd -S` reports `PS` and `LK` instead of `P` and `L`.
- Undo log selection accepted negative numbers and could select a different log than the one shown.
- IP blocking was refused for every action when ErisLITE ran inside tmux, screen or at the console.
- Undo commands for completed actions are printed when the final audit write fails, so they can be reversed by hand.
- Python 3.9 hard-link handling in the test suite.
- Opening Shell Console could cut the user's `.bash_history` to 500 lines, which could destroy evidence on a host under investigation.
- Process Anomaly Scan reported kernel threads as findings when run without root. Kernel threads are now identified by their kernel flag.
- Root processes that cannot be inspected without root are reported as collection warnings, not findings.
- Threat Sweep results were lost if the results screen failed to display.
- View Full Report crashed when the selection was empty or invalid.
- The main menu and Network Tools cleared the `Invalid option` message before it could be read.
- Ctrl+D or closed input at the splash screen or main menu ended with a traceback.

### Security

- Rapid Response storage directories are opened component by component without following symlinks, and must be owned by the running user with private permissions.
- Undo journals and response logs are size-bounded and must be trusted regular files with a single link.
- Quarantine restoration verifies the backup's SHA-256 digest, publishes the restored file exclusively and removes world-write permission.
- Quarantine backups are limited to 4 MiB during both creation and restoration.
- Quarantine records without a valid digest are refused.
- Host data is shown as literal text in the security scanners, Threat Sweep, sweep reports, SOC Mode, Rapid Response, undo, Posture Snapshot and snapshot logs. Text in square brackets could crash these screens or hide part of a finding. A remote client could trigger the crash in Login / Auth Logs by choosing the username in a failed SSH login.
- Control characters in host data are shown as escape codes in the scanners, Threat Sweep, sweep reports, SOC Mode, Rapid Response and undo.
- A display failure during a Rapid Response action can no longer change that action's recorded outcome.
- Shell Console no longer loads key bindings from `~/.inputrc`, which could type and run commands.

### Upgrade notes

- The Shell Console history bug affects every release from 1.3.0 through 1.7.0-beta.1. Do not open Shell Console on those versions if you need the host's `.bash_history`.
- 1.7.0-beta.2 is the first version with the Shell Console, display and process scan fixes above. They are not in 1.7.0-beta.1.
- Process Anomaly Scan reports fewer findings without root. A shorter list after upgrading does not mean the host changed.
- Response logs from 1.6 and earlier remain in `data/logs/rapid_response` and are not offered for automatic undo. Review them and reverse those actions manually.
- Cron files quarantined by 1.6 or earlier have no recovery digest and cannot be restored by Undo. Restore them by hand from `data/quarantine/rapid_response`.

---

## [1.6.0] - 2026-11-09

### Added

- Structured intelligence findings and evidence for network listeners, with numbered finding details and sensitivity-aware JSON export helpers.
- Threat Sweep inspection coverage and score comparability metadata in saved reports.

### Changed

- Threat Sweep separates confirmed findings from collection failures and reports when earlier results cannot be compared at equivalent coverage.
- File Integrity reports newly discovered files, expected absences and unavailable paths separately. Confirmed copies appear in structured sweep results.

### Fixed

- File Integrity scans use the same baseline data that passed validation. Baseline creation requires at least one readable hash, and unknown profiles are rejected.
- An unrelated directory collection error no longer masks a confirmed deletion. Inaccessible copy-scan locations are reported as incomplete coverage.
- The login audit checks `/var/log/auth.log` when the SSH journal has no failed-password matches.
- Historical sweep logs have unique names, and logs saved in the same second are ordered by modification time.

### Security

- Integrity baseline validation checks JSON structure, profile membership and SHA-256 records before comparison. File hashing refuses symlinks and avoids blocking on FIFOs.

---

## [1.5.0] - 2026-10-14

### Added

- Shared command execution layer for hardened external command handling
- Shared result helpers and standardized module result contracts across Threat Sweep
- Privileged install-tree validation before root execution
- Symlink-safe private file I/O for logs, quarantine data, and other root-written runtime files
- Rapid Response per-action selection for live containment
- Rapid Response quarantine and restoration workflow for world-writable cron files
- Reverse-shell-aware Python connection detection while preserving normal Python network traffic
- Threat Sweep module isolation so individual collection failures no longer abort the full sweep
- CI coverage enforcement with a minimum project coverage threshold
- CI pull-request coverage for development branches

### Changed

- Rapid Response now validates process identity before termination to reduce PID reuse risk
- Rapid Response protects ErisLITE, init, ancestor processes, the current operator, and the operator's SSH source from unsafe containment actions
- Rapid Response firewall blocking now uses backend-specific outbound rules for UFW, firewalld, nftables, iptables, and ip6tables
- nftables containment uses dedicated ErisLITE IPv4 and IPv6 block sets and supports repeat executions against an existing ErisLITE ruleset
- Cron containment now moves suspicious files into a private quarantine outside cron execution paths
- Cron rollback restores the original file while removing world-write permission
- Threat Sweep scoring now reflects only checks that successfully ran
- Threat Sweep change tracking more accurately distinguishes NEW, CHANGED, PERSISTING, and RESOLVED findings
- CVE data handling now uses an operator-supplied local cache instead of implying automatic downloads
- Root-written runtime directories and files now use restrictive ownership and permissions
- README installation guidance now documents the recommended root-controlled virtual environment deployment
- Repository headers and release metadata updated for v1.5.0

### Fixed

- Corrected Baron Samedit vulnerable version boundaries for sudo 1.8.x and 1.9.x
- Prevented normal Python processes with ordinary private-network connections from being misclassified as reverse shells
- Prevented Rapid Response from blocking the source address of the active SSH operator session
- Prevented UID 0 clone containment from terminating every process sharing UID 0
- Corrected nftables repeat-run failures caused by existing ErisLITE tables, chains, and sets
- Prevented unsafe cron restore paths and untrusted rollback metadata from being executed
- Corrected Threat Sweep change detection when findings are replaced by unrelated tags
- Improved handling of partial collection failures so unavailable inspection is not reported as a clean result
- Corrected install ownership tests so results do not depend on the user running the test suite

### Security

- Added symlink-safe path traversal and atomic private writes using `O_NOFOLLOW`
- Root-written files are created privately before final permissions and ownership are applied
- Rapid Response rollback only executes commands that match actions ErisLITE itself generated
- Rapid Response response logs must be trusted regular files and cannot be group- or world-writable
- Cron quarantine and restore paths are constrained to approved runtime and cron directories
- Process containment verifies process start time and executable identity before sending a kill signal
- Privileged startup warns or refuses unsafe installation ownership and permissions unless explicitly overridden

---

## [1.4.2] - 2026-10-01

### Fixed

- Python 3.9 compatibility regression guard expanded to cover the full ErisLITE package
- Splash firewall status now distinguishes unavailable inspection from an inactive firewall state
- SOC Mode sudo-session discounting now only removes the current ErisLITE invocation when it is present in the collected audit window
- SOC Mode detail lists now remain synchronized with discounted activity counts

### Added

- Regression coverage for Python 3.9 annotation compatibility
- Regression coverage for firewall inspection edge cases
- Regression coverage for SOC Mode sudo discount matching and unrelated sudo activity preservation

---

## [1.4.1] - 2026-10-01

### Fixed

- Threat Sweep risk summaries now use the active profile's actual maximum score and percentage instead of a hardcoded total
- SOC Mode no longer counts the invoking `sudo` session as suspicious privilege activity
- CVE version matches are reported as `REVIEW` instead of `OK` while remaining non-scoring informational findings
- Startup firewall status now reflects live firewall detection instead of stale profile metadata
- Unset Analyst IDs are hidden across the UI, and legacy `analyst_id: 0` profiles migrate cleanly to `null`
- Last Sweep status now shows the age of the most recent Threat Sweep
- Analyst ID regression coverage now includes empty, legacy and placeholder values

### Changed

- Standard menu prompts now use a shared cyan `prompt_option()` helper for consistent UI behavior
- Menu tests were updated to patch the shared prompt helper instead of Rich's `Prompt.ask()` directly
- Application version metadata and source headers updated for v1.4.1

---

## [1.4.0] - 2026-10-01

### Added

- Odyssey Lite deception module with TCP canary listeners on ports 2121, 2222, 2323, 3389 and 8080
- Odyssey Lite control menu under **Security Tools → [21] Odyssey Lite** with start and stop control, listener status and recent events
- Persistent JSONL logging of canary connection events
- Regression tests for Odyssey Lite lifecycle, Python 3.9 compatibility and canary self-detection
- Tests that lock Security Tools menu numbering and dispatch targets
- Odyssey Lite duplicate suppression: repeat connections from the same source to the same canary within 5 seconds are recorded as a single `repeat_summary` log entry with a count and first and last times seen, instead of one event each
- Tests run with the Odyssey event log redirected to a temporary directory, so the suite never writes into the working tree
- Odyssey Lite status panel shows failed ports, suppressed repeats, event handling errors and event log failures

### Changed

- Listener Check labels ports held by ErisLITE's own running canaries as `ErisLITE Canary` and excludes them from the suspicious listener count, so Threat Sweep does not raise risk for its own decoys
- Command resolver tests no longer depend on an `ip` binary being installed on the test host
- Odyssey Lite starts every canary it can bind and reports unavailable ports instead of stopping all listeners when one port is taken
- Odyssey Lite keeps at most 1,000 events in memory and tracks at most 4,096 sources for duplicate suppression. Tracked sources expire when their window closes
- A failing event callback no longer stops its canary listener. Failures are counted and shown in the status panel
- Odyssey event logs are created with private permissions (`0700` directory, `0600` files) and rotate at 5 MB with three backups

### Security

- Odyssey event logging refuses symlinked log files and directories
- Odyssey event logging verifies the log directory is owned by the running user and performs every write, rename and delete through a verified directory descriptor, so swapping the path mid-write has no effect
- Odyssey event logging refuses hard-linked, non-regular or foreign-owned log files
- Log rotation only renames and deletes files and never changes permissions, so a log swapped for a symlink mid-rotation cannot redirect a `chmod` performed as root

---

## [1.3.0] - 2026-09-26

### Added

- Restricted Shell Console for analyst command execution inside the ErisLITE CLI
- Trusted command resolver with protection against poisoned `PATH` entries and unsafe executable resolution
- Import guard checks for module shadowing and unexpected import locations
- Profile-specific File Integrity baselines for `critical`, `system`, and `user` scopes
- File Integrity tracking for expected-absent paths, incomplete collection, unreadable files, and broken symbolic links
- Expanded hardening test coverage for:
  - command resolution
  - import security
  - execution environment behavior
  - Docker inspection
  - firewall handling
  - kernel modules
  - listeners and network scanning
  - login auditing
  - cron persistence
  - process inspection
  - File Integrity
  - Rapid Response actions and rollback
  - Shell Console behavior

### Changed

- Hardened external command execution across security modules to reduce reliance on untrusted `PATH` resolution
- File Integrity now keeps independent baselines per scan profile instead of a single shared baseline
- File Integrity now distinguishes security findings from incomplete inspection and avoids reporting unavailable data as clean
- File Integrity system scope was narrowed to higher-value operating-system paths to reduce excessive scan volume
- Security Audit now uses hardened structured collection paths and clearer host/posture reporting
- Login, SSH key, cron, process, Docker, kernel-module, listener, network, and world-writable checks were hardened against missing tools, permission failures, and partial collection
- Rapid Response IP blocking now selects the detected firewall backend instead of assuming iptables
- Rapid Response rollback records command arguments structurally instead of reconstructing commands from fragile string splitting
- Source headers, build metadata, and module descriptions updated for the 1.3.0 release

### Fixed

- Prevented poisoned or attacker-controlled command paths from being trusted by hardened command execution paths
- Prevented incomplete File Integrity scans from being reported as successful clean scans
- Corrected optional missing integrity targets so they can remain expected-absent without permanently forcing an incomplete result
- Added explicit handling for broken symbolic links during integrity inspection
- Corrected several hardening edge cases involving unavailable commands, collection failures, and permission errors
- Restored formatting and compatibility required for the Python 3.9–3.13 CI matrix

---

## [1.2.0] - 2026-09-11

### Added

- GitHub Actions CI workflow covering Python 3.9 through 3.13
- Ruff linting and pytest configuration through `pyproject.toml`
- Shared structured result helpers in `erislite/results.py`
- Threat Sweep change detection for new, persisting, and resolved findings
- Analyst priority queue based on actionable module findings and risk weight
- Analyst response guidance with:
  - severity classification
  - investigation commands
  - response recommendations
- Guidance coverage for:
  - UID 0 clone accounts
  - suspicious network listeners
  - weak SSH configuration
  - unauthorized SSH keys
  - suspicious cron entries
  - firewall failures and inactive states
  - suspicious processes
  - `/etc/hosts` redirects
  - `LD_PRELOAD` persistence
- Live privilege-state reporting in SOC Mode
- New Threat Sweep findings view in SOC Mode
- Automated tests for result contracts, sweep profiles, guidance, and firewall detection

### Changed

- Threat Sweep reports now display response guidance beneath applicable module findings
- Recent sweep history now displays every loaded sweep instead of only the final entry
- Firewall inspection now:
  - distinguishes permission failures from command failures
  - compares firewalld states exactly
  - inspects nftables and iptables independently
  - detects meaningful iptables rules and restrictive policies
  - avoids fallback warnings after finding an active firewall
- Threat tag descriptions now cover all tags with analyst response guidance
- Application version and source headers updated to 1.2.0

### Fixed

- Corrected firewalld `inactive` being misclassified as `active`
- Corrected non-root firewall inspection being reported as an empty ruleset
- Removed duplicated module panels from full Threat Sweep reports
- Removed duplicated change-table construction in the full report viewer
- Prevented an undefined priority queue when a historical sweep contains no tags
- Restored Python 3.9 compatibility in the v1.2 refactor

---

## [1.1.0] - 2026-09-02

### Added
- New domain-based `erislite/` package structure replacing the legacy top-level `core/`, `tools/`, and `ui/` layout
- `erislite.config` package for centralized application settings, paths, logging, and theme configuration
- Centralized runtime path definitions for:
  - threat sweep logs
  - SOC Mode logs
  - network connection logs
  - integrity baselines
  - user runtime data
- Historical Threat Sweep logging under `data/logs/threat_sweeps/`
- Threat Sweep report viewer with:
  - recent sweep history
  - full per-module reports
  - profile metadata
  - normalized risk score display
  - threat tag summaries
- Structured detection reasons and status summaries across security modules
- Shared ErisLITE console instance for consistent Rich terminal rendering

### Changed
- Refactored application modules into domain packages:
  - `erislite.accounts`
  - `erislite.containers`
  - `erislite.network`
  - `erislite.persistence`
  - `erislite.response`
  - `erislite.sweep`
  - `erislite.system`
  - `erislite.ui`
  - `erislite.vulnerability`
- Rapid Response split from a single large module into:
  - `menu.py`
  - `triage.py`
  - `actions.py`
  - `undo.py`
  - `utils.py`
- Redesigned terminal UI across the application with a consistent cyan ErisLITE visual language
- Replaced legacy centered tables, emoji-heavy status output, and magenta styling with compact Rich panels and tables
- Standardized global return prompt to `[ENTER] Return to menu`
- `erislite/version.py` is now the single source of truth for application version metadata
- `erislite.config.settings.APP_VERSION` now derives from `erislite.version.VERSION`
- Threat Sweep profiles are now centralized in `erislite.config.settings.SWEEP_PROFILES`
- Threat Sweep risk scoring now preserves the full weighted score instead of capping the raw score at 100
- Sweep logs now store:
  - raw risk score
  - maximum possible score
  - percentage rating
  - profile
  - hostname
  - tags
  - per-module results
- File Integrity baseline metadata now records monitored, recorded, and unavailable files
- SSH Key Check now treats normal user authorized keys as informational and flags only unusual placement or key formats
- SSH key display now uses SHA-256 fingerprints instead of truncated raw public keys
- SSH Config Audit now distinguishes explicit secure, insecure, and unset directives
- SUID/SGID Scan now reports known-safe and review-required privileged binaries separately
- World-Writable Check now focuses filtered scans on persistence- and execution-sensitive paths
- Cron / Timer Check now parses system crontabs, user crontabs, periodic scripts, and systemd timers according to their actual formats
- Hosts Tamper Check now uses IP-aware analysis for private, loopback, and duplicate mappings
- Backdoor Detection now separates persistence findings from collection/read errors
- Docker Security Check now distinguishes unavailable Docker inspection from a valid zero-container result
- Kernel Module Check now reports unavailable `lsmod` support instead of treating an empty collection as clean

### Fixed
- Threat Sweep log writer and viewer now use the same directory, filename convention, and result schema
- SUID/SGID result is correctly included in Threat Sweep scoring
- Kernel module inspection no longer reports a false clean result when `lsmod` is unavailable
- File Integrity no longer treats an incomplete-but-accounted-for baseline as tampered
- Fixed File Integrity baseline modification-time false positives
- World-Writable Scan no longer produces thousands of low-value findings from broad `/opt` trees such as Conda installations
- SUID/SGID known-safe baseline expanded for common Linux privileged helpers
- Cron scanner no longer flags legitimate `apt-config` use of `eval` as encoded execution
- Cron parser now handles the username field in `/etc/crontab` and `/etc/cron.d/*`
- Periodic cron directories are now scanned as executable scripts rather than crontab syntax
- SSH Config silent mode and interactive mode now use consistent findings
- Root shell detection now requires an actual terminal session rather than flagging non-interactive shell wrappers
- Process anomaly scan no longer treats ordinary privileged shell/interpreter wrappers as automatically suspicious
- Listener detection no longer treats high-numbered ports alone as suspicious
- User anomaly detection no longer flags normal non-login service accounts for missing home directories or shells
- `/etc/hosts` loopback mappings are no longer automatically treated as malicious
- Docker CLI or daemon unavailability no longer appears as a clean Docker result
- Empty Threat Sweep report panels now display `No issues detected.` instead of rendering blank

### Removed
- Legacy runtime dependencies on the old `core/`, `tools/`, and top-level `ui/` package structure
- Duplicate hardcoded application version strings
- Duplicate Threat Sweep profile definitions
- Hardcoded ErisLITE runtime paths spread across individual modules
- Legacy Rapid Response monolithic implementation
- Environment-specific or overly broad heuristics that generated excessive false positives

---

## [1.0.0] - 2026-04-05

### Added
- `tools/backdoor_check.py` — shell init files, profile.d, LD_PRELOAD persistence indicators
- `tools/hosts_check.py` — /etc/hosts entries that redirect critical domains or look malicious
- `tools/process_check.py` — root processes from suspicious paths, deleted executables, bad tool names
- `tools/rapid_response.py` — triage scan with dry-run and live containment modes
- `infra/systemd/erislite-agent.service` — systemd unit file for running ErisLITE as a managed service

### Changed
- `tools/suid_check.py` — whitelist expanded to cover common legitimate SUID/SGID binaries; findings now include per-binary path and reason
- `core/version.py` — version bumped to 1.0.0
- README updated for stable release

### Fixed
- `tools/suid_check.py` — silent mode now returns full binary list in `details` instead of a count string
- Status badge updated from `beta` to `stable`

---

## [0.6.0] - 2026-03-29

### Added
- `core/version.py` — single source of truth for version string and build date; imported by `splash.py` and `help_menu.py`
- `known_users` field in `user_profile.json` — snapshot user recognition driven by profile instead of hardcoded names

### Fixed
- `tools/snapshot.py` — removed hardcoded personal username whitelist (`{"mar", "admin", "erislite"}`); whitelist now populated from `profile["known_users"]`; fixed cut-off module docstring
- `core/user_profile.py` — `print()` replaced with `console.print()` so Rich markup renders correctly on profile creation
- `tools/suid_check.py` — expanded filesystem walk exclusions to match `world_writable_check.py` (`/snap`, `/var/lib/docker`, `/run`, etc.); prunes dirs in-place to avoid slow scans
- `tools/threat_sweep.py` — `suid` result now correctly wired into the `results` dict so SUID findings contribute to the risk score; `quick` sweep profile expanded from listeners-only to include `users` and `login`
- `core/cve_tools.py` — actionable guidance printed when cache is missing or empty
- `ui/cli.py` — main menu uses `Prompt.ask()` instead of bare `input()` for consistent UX
- `ui/splash.py`, `ui/menus/help_menu.py` — version strings pulled from `core.version` instead of hardcoded literals
- `tools/security_log.py` — `list[str]` type hint replaced with `List[str]` for Python 3.9 compatibility
- `data/integrity/baseline.json`, `config/user_profile.json` — removed from repository; added to `.gitignore`
- `.gitignore` — added rules for `data/integrity/`, `data/logs/`, `data/cve/`, `.erislite/`, `user_profile.json`

### Changed
- `ui/menus/security_menu.py` — replaced `Table(box=None)` menu layout with `console.print()` lines using fixed key-column width for consistent alignment; removed emojis that rendered as broken glyphs; removed redundant label annotations; hotkey bar separated from rule characters to prevent terminal strikethrough rendering artefact
- `tools/threat_sweep.py` — `quick` profile description updated to reflect expanded checks; sweep submenu labels updated

---

## [0.5.0] - 2025-07-04

### Added
- Suspicious User Scan tool to detect UID 0 clones and hidden accounts
- SSH Key Enumeration tool for auditing user `authorized_keys`
- World-Writable File Scan with filtered and full modes
- Kernel Module Inspection tool to flag unsigned or unexpected modules
- Cron & Timer Inspection:
  - Parsed `/etc/cron*` and `/var/spool/cron`
  - Per-user `crontab -l` scans
  - Heuristic tagging (e.g., reverse shell, payload delivery)
- Login/Auth Log Check:
  - Failed login attempt detection
  - UID 0 shell detection
  - Recent login summary

### Enhanced
- Integrated all tools into Threat Sweep system with risk scoring
- Color-coded sweep summary with status indicators and threat insights

### Notes
- All tools compatible with `silent=True` mode for non-interactive sweep use
- All output routed through Rich-based display for readability

---

## [0.4.0] - 2025-06-21

### Added
- Threat Sweep module now returns structured `status`, `details`, and `tags`
- Threat Insight Panel introduced with plain-English analyst descriptions
- Tags added to all major modules (integrity, users, kernel, listeners, etc.)
- Color-coded risk scoring system with a score out of 100
- Exported logs now include hostname, role, sweep profile, risk score, and tagged results

### Improved
- Profile-based threat detection fully supported (`quick`, `standard`, `full`)
- Friendly summary table with emoji indicators and status legend
- Log output is standardized and easy to parse for later tooling

### Compatibility
- Works in fully silent sweep mode or interactive CLI mode

---

## [0.3.0] - 2025-06-21

### Added
- SSH Key Enumeration tool
- World-Writable File & Directory Scanner
- Kernel Module Inspection utility
- Cron Job and systemd Timer anomaly checker
- Integrated all above tools into Threat Sweep (Full profile)
- Color-coded status tags and summary panel for sweep results
- Submenu navigation in Threat Sweep profile selector
- Auto-generating `user_profile.json` if missing
- File lock on user profile for tamper protection

### Changed
- Reorganized `security_menu.py` for clarity and scalability
- Modularized long import lines in `security_menu.py` and `threat_sweep.py`
- Cleaned up scan output to reduce noise (especially in sweep mode)

---

## [0.2.0] - 2025-06-16

### Added
- Threat Sweep module with `quick`, `standard`, and `full` profiles
- File Integrity Monitor and baseline mode
- Suspicious Listener Check
- Hidden/Suspicious User Account Scan
- Full Security Audit command combining major checks

### Changed
- Polished visual formatting using `rich` tables and headers
- Added loading banners and better context in CLI menus

---

## [0.1.0] - 2025-06-02

### Added
- Core CLI menu structure
- System info and snapshot
- Port viewer
- WHOIS & DNS tools
- Log viewer with basic pagination
- Profile-based CLI identity system

---

## [0.0.9] - Pre-Alpha Internal Preview

### Added
- Initial CLI prototype
- Early splash screen and user config loading
