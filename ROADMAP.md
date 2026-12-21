# ErisLITE Roadmap

> Project: ErisLITE — Linux Security Monitoring and Triage Toolkit
> Current published baseline: v1.6.0
> Next planned release: v1.7.0 — Competition Readiness
> Roadmap started: November 23, 2026
> Last updated: December 21, 2026
> Status: M4 — Competition rehearsal; live validation and M2 operational acceptance pending.
> Development branch: `dev/v1.7`
> Recorded development checkpoint: `9fe5fc34099aa805dd72453dacba0a43bf280635`

## Mission

Prepare ErisLITE for dependable, practical use by a defensive Blue Team in the 2027 NCAE Cyber Games without expanding the core detection feature set. Prioritize accurate findings, safe operation, reliable deployment, clear analyst workflows, and reproducible testing.

**Release principle:** Stability and service preservation take precedence over additional features.

## Version strategy

| Release | Focus | Status |
| --- | --- | --- |
| v1.6.0 | Unified findings/evidence, coverage-aware assessment, integrity validation, export improvements | Published baseline |
| **v1.7.0** | **Competition hardening, reliability, deployment, and validation** | **In development — M4 rehearsal; live validation pending** |
| v1.8.0 | Detection expansion informed by testing and competition gaps | Deferred |
| v1.9.0 | Broader workflow and operational improvements | Tentative |

## v1.7.0 scope

### In scope

- Correct defects in existing checks, scoring, and reporting.
- Harden Rapid Response, audit logging, rollback behavior, and privilege boundaries.
- Improve detection quality, especially false-positive handling and incomplete scan visibility.
- Validate supported deployment and runtime environments, including offline operation.
- Improve operator instructions and evidence handoff using existing reporting capabilities.
- Add only narrowly scoped competition aids that reuse existing systems, subject to review:
  - **Competition sweep preset:** a deliberate selection of existing checks.
  - **Competition safe mode:** guardrails around potentially disruptive response actions.

### Out of scope / deferred

- Entirely new detection subsystems without a demonstrated critical competition gap.
- Major UI redesign or replacement of the existing CLI.
- Distributed controller, cloud dependencies, or new integrations.
- Broad automation or autonomous remediation.
- Major architectural rewrites unless required to resolve a release blocker.

## Workstreams and priorities

| ID | Priority | Workstream | Deliverable | Exit criteria | Progress |
| --- | --- | --- | --- | --- | --- |
| EL-COMP-001 | P0 | Safe response | Competition-aware safeguards for live actions | Explicit action selection and confirmation; service-impact guardrails tested | Operator safeguards, Competition Safe Mode, RHEL account locking, undo selection bounds and operator IP confirmation implemented; privileged validation pending |
| EL-COMP-002 | P0 | Audit durability | Stop subsequent live actions after unrecoverable response log failure | Fault-injection tests verify failure behavior and preserved records | Automated durability, recovery journal safeguards, and response-policy audit persistence validated; operational validation and residual hardening pending |
| EL-COMP-003 | P0 | Quarantine recovery | Harden cron quarantine and restore sequencing | Interrupted/failed operations tested; restoration evidence verified | Automated quarantine, reconciliation, compound failure, exception interruption, and SIGKILL testing validated; privileged rehearsal and residual race assessment pending |
| EL-COMP-004 | P1 | Sweep workflow | Competition-focused profile using existing checks | Profile scope documented; test coverage and results validated | Pending validation and implementation |
| EL-COMP-005 | P1 | Deception safety | Preflight checks for optional Odyssey listeners | No silent port conflicts; operator explicitly opts in | Pending validation and implementation |
| EL-COMP-006 | P1 | Findings accuracy | Validate severity, coverage, and prioritization | Seeded test cases have expected findings; failed scans are visible | Pending dedicated scenario validation |
| EL-COMP-007 | P1 | Deployment | Document and test clean/offline installation | Repeatable installation and launch on selected Linux targets | Pending |
| EL-COMP-008 | P1 | Regression testing | Strengthen tests around critical security and response paths | CI passes; critical negative and error paths covered | In progress — 1,329 local tests passed, 83 skipped; 60.73% coverage; Python 3.9–3.13 CI verified December 21; operational validation pending |
| EL-COMP-009 | P2 | Operator handoff | Quick-start guide and concise reporting workflow | Teammate can deploy, inspect, and export evidence in rehearsal | Pending |
| EL-COMP-010 | P2 | Performance | Benchmark quick/competition/full sweeps | Timing and resource usage recorded; bottlenecks triaged | Pending |

> P0 = release-blocking safety/reliability. P1 = required readiness improvements. P2 = useful enhancements if schedule permits.
>
> Automated exit criteria met means the recorded automated evidence addresses the stated criterion for tested cases; it does not imply live validation, full workstream closure, or release readiness. Pending means no completion evidence was established in this update, not necessarily that no prior work exists.

## Workstream implementation evidence

### EL-COMP-001 — Safe response (P0)

- [x] Explicit action selection and confirmation implemented.
- [x] Protected process, managed service, system account, operator SSH, and shared UID safeguards implemented with relevant unit tests.
- [x] Confirmed recovery metadata retained on partial execution and unexpected exceptions.
- [x] Structured action outcomes and explicit status precedence implemented.
- [x] Simulated firewall and account command timeout handling tested.
- [x] Containment halts after an uncertain outcome; remaining actions are counted.
- [x] Uncertain, pending, failed, and unrecognized action statuses excluded from automatic undo when status is present.
- [x] Undo workflow halts after a reported failure; automated workflow tests added.
- [x] Persistent undo state and replay protection implemented and tested for completed, interrupted, and indeterminate operations.
- [x] Response-log structure, journal schema, action indices, and action digest consistency validated for tested cases.
- [x] Correct proposed-action recovery labels.
- [x] Harden malformed and ambiguous action-selection parsing.
- [x] Display selected actions before final confirmation.
- [x] Require additional typed authorization for process termination and account locking.
- [x] Implement Competition Safe Mode using a dispatcher-enforced action allowlist.
- [x] Refuse process termination and account locking under the competition policy.
- [x] Disable the `all` selection shortcut under the competition policy.
- [x] Validate restricted-action presentation, cancellation, invalid plan refusal, and menu routing.
- [x] Review undo selection bounds; reject negative, out-of-range and non-ASCII selections.
- [x] Accept RHEL-family `passwd -S` status codes (`PS`, `LK`) for account locking.
- [x] Confirm operator source IP when no SSH session is detected (tmux, screen, console).
- [x] Print undo commands for completed actions when the final audit write fails.
- [ ] Complete final critical service and privilege-boundary review.
- [ ] Verify backend-specific mutation outcomes and service preservation in isolated Linux environments.

### EL-COMP-002 — Audit durability (P0)

- [x] Initialize audit record and persist pending intent before containment.
- [x] Halt subsequent actions on audit-write failure; fault-injection coverage includes failed initialization, intent writes, and completion writes.
- [x] Synchronize file contents and published parent directory entries.
- [x] Synchronize newly created directory entries during path creation.
- [x] Distinguish post-publication synchronization uncertainty from ordinary pre-publication failure for file writes.
- [x] Generate collision-resistant audit paths using microsecond timestamps and random identifiers.
- [x] Record structured execution summaries, including partial, uncertain, pending, and not-executed counts.
- [x] Persist undo intent and outcomes; require manual reconciliation of interrupted or indeterminate recovery.
- [x] Persist the active response policy in initial, pending, and completed audit records.
- [ ] Review publication-uncertainty handling across callers, including directory creation and retry behavior.
- [ ] Review exclusive initial log creation and concurrent filesystem/path ownership protections.
- [ ] Validate audit persistence and recovery after interruption on isolated systems.

### EL-COMP-003 — Quarantine recovery (P0)

- [x] Unique quarantine backups implemented.
- [x] Recovery metadata written before source removal; backup and manifest failure paths tested.
- [x] Mandatory SHA-256 digest verification for quarantine restoration.
- [x] Legacy quarantine recovery records without valid digests refused.
- [x] Original ownership and mode metadata recorded; world-write permission removed during restoration.
- [x] Stage restored content before exclusive publication; existing destination and symlink refusal tested.
- [x] Report restoration publication uncertainty; simulated failure tests added.
- [x] Shared secure I/O durability improvements applied to recovery records.
- [x] Validate quarantine backup ownership, permissions, hard-link count, and bounded reads.
- [x] Enforce a shared 4 MiB limit during quarantine creation and restoration.
- [x] Verify oversized cron sources remain untouched when quarantine is refused.
- [x] Bind cron containment actions to source identity, parent-directory identity, and SHA-256 captured during triage.
- [x] Independently verify world-writable cron eligibility during containment.
- [x] Revalidate source identity and contents before removal.
- [x] Synchronize source-directory removal and preserve recovery metadata when durability is uncertain.
- [x] Implement prepared, contained, aborted, and uncertain recovery manifest states.
- [x] Validate initial and final recovery artifact publication failure paths.
- [x] Implement read-only quarantine reconciliation.
- [x] Validate manifest structure, permitted paths, artifact ownership, permissions, and backup integrity.
- [x] Detect tested directory mutations, artifact substitution, and cross-artifact modifications.
- [x] Integrate reconciliation into the Rapid Response operator menu.
- [x] Keep reconciliation independent of automatic undo authorization.
- [x] Validate combined source-directory synchronization and manifest update failures.
- [x] Validate five simulated containment interruption boundaries.
- [x] Validate five abrupt process termination boundaries using isolated subprocesses and SIGKILL.
- [ ] Validate interrupted containment, restoration, and recovery evidence in isolated Linux environments.
- [ ] Assess and document residual filesystem race conditions.
- [ ] Complete operational acceptance review.

Deferred consistency enhancements:

- Filename-to-source association validation.
- Automated correlation between recovery manifests, response audit logs, and undo journals.

These deferrals do not grant additional recovery authorization.

### Known containment limitations (v1.7.0)

Identified during the December 17 audit. Recorded for rehearsal validation and v1.7.1 or v1.8.0 triage.

- Process termination is refused for any process inside a systemd service cgroup. Reverse shells started by cron (`cron.service`) or a compromised web server (`apache2.service`, `php-fpm.service`) cannot be terminated by Rapid Response.
- Cron containment only targets world-writable files in `/etc/cron.d` and the periodic directories. Root-owned persistence files, `/etc/crontab` and user crontabs in `/var/spool/cron` are not offered.
- Cron containment removes the file rather than removing the world-write bit, and the operator does not see file contents before quarantine.
- Locking a UID 0 clone locks the password only. SSH keys still work, and sessions are not terminated, because termination by UID would affect root.
- Competition Safe Mode is opt-in. Standard Live Run remains next to it in the menu.

### EL-COMP-008 — Regression testing (P1)

- [x] Record initial local regression baseline (863 passed, 78 skipped).
- [x] Add 39 regression tests during the November 30 session.
- [x] Exercise filesystem synchronization failure, partial execution, command timeouts, audit persistence, outcome reporting, and undo restrictions using automated tests.
- [x] Run full local regression suite (902 passed, 78 skipped) and Ruff lint checks.
- [x] Confirm formatting at the December 7 development checkpoint (179 files already formatted).
- [x] Establish December 14 starting regression baseline of 1,022 passing tests.
- [x] Add 183 passing regression cases during the December 14 development session.
- [x] Validate 139 quarantine reconciliation engine tests.
- [x] Validate 17 reconciliation operator integration tests.
- [x] Validate all 476 Rapid Response tests.
- [x] Run full local regression suite: 1,205 passed, 82 skipped, zero failures.
- [x] Pass Ruff lint checks and formatting validation across 185 files.
- [x] Add 113 passing regression cases during the December 16 development session.
- [x] Validate 589 Rapid Response tests, including 105 operator menu tests.
- [x] Validate 22 competition policy tests and 17 competition workflow regression cases.
- [x] Run full local regression suite: 1,318 passed, 83 skipped, zero failures.
- [x] Pass Ruff linting and formatting validation across 188 files.
- [x] Verify successful CI jobs for Python 3.9, 3.10, 3.11, 3.12, and 3.13.
- [x] Record measured statement coverage of 60.77% from the Python 3.9 CI job.
- [x] Add 11 regression cases during the December 21 session (passwd status formats, undo selection bounds, operator IP prompt).
- [x] Run full local regression suite: 1,329 passed, 83 skipped, zero failures; 60.73% coverage.
- [x] Raise the CI coverage gate from 43% to 58%.
- [x] Pass Ruff linting and formatting validation across 193 files.
- [x] Verify successful CI jobs for Python 3.9 through 3.13 on December 21.
- [ ] Review measured coverage and identify remaining critical negative/error paths.
- [ ] Complete isolated-system integration and operational validation.

## Schedule and milestones

| Window | Milestone | Expected output | Progress |
| --- | --- | --- | --- |
| Nov 23–29, 2026 | M1 — Baseline audit and test inventory | Source audit, issue list, reproducible test baseline | Largely complete; measured coverage and baseline audit linkage outstanding |
| Nov 30–Dec 13, 2026 | M2 — Critical hardening | P0 issues addressed and regression tests added | **Implementation checkpoint reached** — automated quarantine and operator safeguards validated; operational acceptance pending |
| Dec 14–20, 2026 | M3 — Integration and deployment validation | Candidate build, install/launch checks, operator documentation | In progress — Competition Safe Mode implemented; deployment, remaining safety review, and M2 acceptance requirements outstanding |
| **Dec 21–27, 2026** | **M4 — Competition rehearsal** | **Testable candidate on isolated Linux hosts, scenario findings, benchmark records** | Pending |
| After rehearsal, before competition | M5 — Release and NCAE submission | Public tagged build, disclosed custom resources, staff approval request | Pending |
| After competition | M6 — Retrospective (secondary milestone) | Lessons learned, false-positive and operational findings, v1.8 backlog | Pending |

Dates are planning targets, not confirmed competition deadlines. The Christmas-week rehearsal target remains unchanged.

### Proposed next development sequence (M2)

| ID | Task | Status |
| --- | --- | --- |
| D3-01 | Recovery log discovery and metadata validation | Complete |
| D3-02 | Trusted and bounded undo journals | Complete |
| D3-03A | Protected storage traversal | Complete |
| D3-03B | Storage ownership and permissions | Complete |
| D3-03C | Runtime directory identity | Complete |
| D3-03D.1 | Recovery execution security | Complete |
| D3-03D.2 | Recovery lock and journal consistency | Complete |
| D3-03D.3A | Trusted quarantine backup restoration | Automated validation passed |
| D3-03D.3B | Shared quarantine size enforcement | Automated validation passed |
| D3-03D.3C | Original-file identity and concurrent modification checks | Automated validation passed |
| D3-03D.4 | Independent containment eligibility enforcement | Automated validation passed |
| D3-03D.5 | Durable quarantine removal | Automated validation passed |
| D3-03D.6 | Mandatory recovery digest enforcement | Automated validation passed |
| D3-03D.7A | Recovery manifest lifecycle | Automated validation passed |
| D3-03D.7B | Read-only quarantine reconciliation | Automated validation passed |
| D3-03D.8A | Compound failure and simulated interruption testing | Automated validation passed |
| D3-03D.8B | Abrupt process termination testing | Automated validation passed |
| D3-03D.8C | Live interruption and recovery testing | Pending |
| D3-03E | Privileged Linux integration | Pending |
| D3-04A | Operator selection and authorization safeguards | Automated validation passed |
| D3-04B | Competition Safe Mode | Automated validation passed |
| D3-04C | Remaining critical service and privilege-boundary review | Pending |
| D3-04D | Post-audit safety defect fixes | Automated validation passed |
| D4 | Release preparation and validation | Pending |

### Remaining planning windows

- Dec 14–16: Establish automated quarantine and operator-safety checkpoints.
- Dec 17: Review remaining critical service, privilege-boundary, audit, and recovery risks.
- Dec 18: Review and implement the competition Threat Sweep preset if justified.
- Dec 19: Deployment documentation, packaging, and offline operation validation.
- Dec 20: Candidate preparation and final pre-rehearsal regression testing.
- Dec 21: Post-audit safety fixes, CI verification, changelog and headers.
- Dec 21–27: Competition rehearsal.

**Feature freeze:** Major Rapid Response feature development is
frozen at the December 16 implementation checkpoint. Further
changes are limited to safety defects, operational validation,
documentation, and rehearsal findings.

Dates remain planning targets. P0 defects take precedence over schedule and feature additions. M3 preparation may overlap with outstanding M2 acceptance work.

## Development evidence log

### November 30, 2026 — M2 checkpoint

Development on the Legion laptop used Python 3.10.12 and Ruff 0.16.7. The starting and ending Git commits were `825d269` and `8d101ac`, respectively. All three commits below were pushed to `origin/dev/v1.7`; the maintainer reported a clean working tree and matching local and remote-tracking HEADs.

| Commit | Description | Workstreams |
| --- | --- | --- |
| [`4538c89`](https://github.com/Herrpeiper/erislite/commit/4538c89) | Harden secure file publication and directory durability | EL-COMP-002/003/008 |
| [`751b825`](https://github.com/Herrpeiper/erislite/commit/751b825) | Generate collision-resistant Rapid Response audit log paths | EL-COMP-002/008 |
| [`8d101ac`](https://github.com/Herrpeiper/erislite/commit/8d101ac) | Harden Rapid Response transaction outcomes and recovery safety | EL-COMP-001/002/008 |

[GitHub comparison: 825d269...8d101ac](https://github.com/Herrpeiper/erislite/compare/825d269...8d101ac)

| Metric | Start | End |
| --- | ---: | ---: |
| Full local regression tests passed | 863 | 902 |
| Tests skipped | 78 | 78 |
| Secure I/O tests | 8 | 13 |
| Rapid Response tests | 141 | 175 (derived from targeted runs and added tests) |
| Test failures | 0 | 0 |
| Ruff lint violations | 0 | 0 |

Full suite runtime at the end of the session: 20.59 seconds. Skips were reported by `tests/test_python39_compat.py:65` for modules without PEP 604 annotations; this is not evidence of execution under Python 3.9.

**Evidence boundaries:** Test results are maintainer-reported local results, not independent CI verification. The final supplied formatting report showed one file needing formatting; the post-correction formatting output was not recorded. Simulated timeouts and synchronization failures do not establish live firewall behavior or actual crash durability. Collision-resistant filenames do not enforce exclusive creation. Recovery replay protection and persistent undo outcome tracking remain open. Historical logs without a status remain eligible under existing undo validation rules; this compatibility path requires further review.

### December 7, 2026 — M2 checkpoint

Development continued in GitHub Codespaces using Python 3.14.2
on `dev/v1.7`.

Recorded development checkpoint: [`d90a413`](https://github.com/Herrpeiper/erislite/commit/d90a41366f94e0a499227499b8ecd6dbc83a869e).

#### Implementation evidence

- Durable undo journals and persistent replay protection.
- Trusted and bounded recovery log and journal reads.
- Protected runtime storage traversal, ownership, permissions,
  and directory identity validation.
- Recovery lock identity and journal/action consistency checks.
- Trusted quarantine backup validation.
- Shared 4 MiB quarantine creation and restoration limit.
- Bounded regular-file reads and nonblocking file opening.
- Explicit test fixture permissions for recovery tests.

#### December 7 commits

| Commit | Description |
| --- | --- |
| [`5601c6d`](https://github.com/Herrpeiper/erislite/commit/5601c6d) | Harden runtime storage traversal and directory identity |
| [`ce5dfb0`](https://github.com/Herrpeiper/erislite/commit/ce5dfb0) | Harden recovery execution and journal consistency |
| [`d90a413`](https://github.com/Herrpeiper/erislite/commit/d90a413) | Enforce trusted and bounded quarantine backups |

#### Validation results

| Metric | Start | End |
| --- | ---: | ---: |
| Full regression tests passed | 937 | 984 |
| Tests skipped | 80 | 80 |
| Test failures | 0 | 0 |
| Ruff lint violations | 0 | 0 |

- New passing tests during session: 47.
- Final targeted quarantine/action/undo suite: 107 passed.
- Final full regression runtime: 19.32 seconds.
- Formatting validation: 179 files already formatted.
- D3-03 major work packages completed: 5 of 9.

**Evidence boundaries:** Local automated test results are
maintainer-reported. Privileged integration, CI matrix verification,
measured coverage, original-file identity verification, concurrent
modification detection, and direct restoration boundary tests remain
outstanding. Historical backups exceeding the new restoration limit
require manual review. Automated tests do not establish actual crash
durability or live service preservation.

**Next development checkpoint:** D3-03D.3C.

### December 14, 2026 — M2 checkpoint

Development continued in GitHub Codespaces on `dev/v1.7`.

Recorded development checkpoint:
[`9e4fec2`](https://github.com/Herrpeiper/erislite/commit/9e4fec2).

#### Implementation evidence

- Independent cron containment eligibility enforcement.
- Source-directory synchronization following quarantine removal.
- Preservation of recovery metadata when removal durability is uncertain.
- Mandatory SHA-256 verification for quarantine restoration.
- Recovery manifest lifecycle supporting prepared, contained, aborted, and uncertain states.
- Fault-injection testing for initial and final recovery artifact publication failures.
- Read-only quarantine artifact discovery and reconciliation.
- Strict manifest schema and path validation.
- Descriptor-relative recovery artifact reads.
- Backup integrity verification and original source-state inspection.
- Directory and cross-artifact consistency checks.
- Structured reconciliation findings and operator menu integration.
- Terminal control-character handling for displayed recovery metadata.
- Continued separation between reconciliation and automatic undo authorization.

#### December 14 commits

| Commit | Description | Workstreams |
| --- | --- | --- |
| [`aa18f72`](https://github.com/Herrpeiper/erislite/commit/aa18f72) | Enforce cron eligibility and durable quarantine removal | EL-COMP-001/003/008 |
| [`6e09ee2`](https://github.com/Herrpeiper/erislite/commit/6e09ee2) | Require verified quarantine recovery digests | EL-COMP-003/008 |
| [`91a5310`](https://github.com/Herrpeiper/erislite/commit/91a5310) | Track quarantine recovery manifest lifecycle | EL-COMP-002/003/008 |
| [`9e4fec2`](https://github.com/Herrpeiper/erislite/commit/9e4fec2) | Add read-only quarantine reconciliation | EL-COMP-003/008/009 |

All four commits were pushed to `origin/dev/v1.7`.
The maintainer confirmed matching local and remote-tracking HEADs.

#### Validation results

| Metric | Start | End |
| --- | ---: | ---: |
| Full regression tests passed | 1,022 | 1,205 |
| Tests skipped | 81 | 82 |
| Test failures | 0 | 0 |
| Ruff lint violations | 0 | 0 |

- New passing regression cases during session: 183.
- Regression suite growth: approximately 17.9%.
- Final Rapid Response suite: 476 passed.
- Reconciliation engine: 139 passed.
- Reconciliation operator integration: 17 passed.
- Final full regression runtime: 19.79 seconds.
- Formatting validation: 185 files already formatted.
- Development commits pushed: 4.
- Final reconciliation commit: 4 files changed, 2,399 insertions.

#### Evidence boundaries

Results are maintainer-reported local automated test results, not independent CI verification.

Simulated filesystem synchronization failures, publication uncertainty, and concurrent modifications do not establish actual crash durability or atomic filesystem consistency.

A matching backup digest establishes consistency with the recorded digest, not cryptographic authenticity of the manifest.

Reconciliation findings do not authorize automatic restoration. Existing response audit and undo-journal restrictions remain authoritative.

Filename-to-source binding and automated audit correlation remain deferred. Combined synchronization and manifest failure testing, privileged Linux integration, measured coverage, CI matrix verification, and operational acceptance remain outstanding.

Protected runtime directory permission warnings were reported by Git. No outstanding changes were reported in the accessible working tree.

**Next development checkpoint:** D3-03D.8 — Live interruption and recovery testing.

### December 16, 2026 — M2/M3 implementation checkpoint

Development continued in GitHub Codespaces using Python 3.14.2
on `dev/v1.7`.

Recorded development checkpoint:
[`05cac53`](https://github.com/Herrpeiper/erislite/commit/05cac5360dbf85080d612b79c3a4666a033d47ca).

#### Implementation evidence

- Combined source-directory synchronization and recovery manifest
  update failure testing.
- Simulated interruption testing at five quarantine boundaries.
- Actual subprocess termination using SIGKILL at five quarantine
  boundaries.
- Preservation and read-only inspection of surviving recovery
  evidence.
- Accurate proposed-action recovery classifications.
- Strict malformed and ambiguous action-selection rejection.
- Selected-action preview before final authorization.
- Additional typed authorization for process termination and
  account locking.
- Refusal of unsupported action types and invalid selected plans.
- Competition Safe Mode with dispatcher-level action restrictions.
- Competition-specific live and dry-run menu entries.
- Persistent response-policy identification throughout audit
  initialization, intent recording, and completed outcomes.

#### December 16 commits

| Commit | Description | Workstreams |
| --- | --- | --- |
| [b424dc2](https://github.com/Herrpeiper/erislite/commit/b424dc2) | Validate quarantine interruption and compound failures | EL-COMP-003/008 |
| [51578ae](https://github.com/Herrpeiper/erislite/commit/51578ae) | Validate quarantine recovery after abrupt termination | EL-COMP-003/008 |
| [b72881a](https://github.com/Herrpeiper/erislite/commit/b72881a) | Strengthen operator selection and confirmation safeguards | EL-COMP-001/008 |
| [b19bec6](https://github.com/Herrpeiper/erislite/commit/b19bec6) | Require explicit authorization for disruptive actions | EL-COMP-001/008 |
| [05cac53](https://github.com/Herrpeiper/erislite/commit/05cac53) | Implement competition safe mode | EL-COMP-001/002/008 |

#### Validation results

| Metric | Start | End |
| --- | ---: | ---: |
| Full local regression tests passed | 1,205 | 1,318 |
| Tests skipped | 82 | 83 |
| Rapid Response tests | 476 | 589 |
| Operator menu tests | 26 | 105 |
| Test failures | 0 | 0 |
| Ruff lint violations | 0 | 0 |
| Formatted files | 185 | 188 |

- New passing regression cases: 113.
- Full regression suite growth: approximately 9.4%.
- Rapid Response regression growth: approximately 23.7%.
- Final local full-suite runtime: 21.98 seconds.
- Competition Safe Mode regression cases: 39.

#### Independently verified CI evidence

[GitHub Actions CI run #224](https://github.com/Herrpeiper/erislite/actions/runs/49924359733)
completed successfully against the recorded checkpoint.

| Environment | Result |
| --- | --- |
| Python 3.9 | Passed |
| Python 3.10 | Passed |
| Python 3.11 | Passed |
| Python 3.12 | Passed |
| Python 3.13 | Passed |

The Python 3.9.25 job reported 1,318 passing tests, 83 skips,
and 60.77% overall statement coverage. Quarantine reconciliation
reported 94% statement coverage.

#### Evidence boundaries

Local regression results are maintainer-reported. CI status and
the Python 3.9 coverage results were independently inspected
through GitHub.

Actual process termination testing does not establish power-loss
durability or kernel-crash recovery.

Competition Safe Mode permits firewall blocking and cron quarantine
while restricting process termination and account locking.
Permitted action types can still affect services.

The policy is an operational restriction, not a privilege-isolation
boundary. Standard mode remains available, and privileged callers
can invoke action handlers directly.

The competition workflow tests use mocked containment handlers.
Live firewall behavior, service preservation, privileged recovery,
and complete operational acceptance remain outstanding.

Protected runtime directory permission warnings remain reported.

**Next development checkpoint:** D3-04C — Final critical service
and privilege-boundary review, followed by M3 deployment validation.


### December 21, 2026 — M3/M4 checkpoint

Development continued in GitHub Codespaces using Python 3.14.2
on `dev/v1.7`.

Recorded development checkpoint:
[`9fe5fc3`](https://github.com/Herrpeiper/erislite/commit/9fe5fc34099aa805dd72453dacba0a43bf280635).

#### Implementation evidence

- External code audit of `dev/v1.7` on December 17 identified four
  defects and five containment limitations.
- RHEL-family `passwd -S` status codes accepted for account locking.
- Undo log selection rejects negative and out-of-range input.
- Operator source IP confirmation when no SSH session is detected,
  with a per-run override cleared after every run.
- Undo commands printed when the final audit write fails.
- Notice for response logs left in the 1.6 legacy directory.
- CI coverage gate raised to 58%.
- CHANGELOG entry for v1.7.0 and header updates.

#### December 21 commits

| Commit | Description | Workstreams |
| --- | --- | --- |
| [bc66365](https://github.com/Herrpeiper/erislite/commit/bc66365) | RHEL passwd parsing, undo selection bounds, operator IP confirmation | EL-COMP-001/002/008 |
| [ba35ed6](https://github.com/Herrpeiper/erislite/commit/ba35ed6) | Add 1.7.0 changelog entry | EL-COMP-009 |
| [9fe5fc3](https://github.com/Herrpeiper/erislite/commit/9fe5fc3) | Update headers for 1.7.0 fixes | — |

#### Validation results

| Metric | Start | End |
| --- | ---: | ---: |
| Full local regression tests passed | 1,318 | 1,329 |
| Tests skipped | 83 | 83 |
| Test failures | 0 | 0 |
| Ruff lint violations | 0 | 0 |
| Formatted files | 188 | 193 |
| Local statement coverage | — | 60.73% |
| CI coverage gate | 43% | 58% |

- Final local full-suite runtime: 21.37 seconds.
- CI passed on Python 3.9, 3.10, 3.11, 3.12 and 3.13.

#### Evidence boundaries

Local results are maintainer-reported and ran on Python 3.14.2,
outside the CI matrix. CI pass status was confirmed by the
maintainer; per-job coverage was not recorded.

The RHEL `passwd` fix is validated against recorded output formats,
not a live RHEL host. The operator IP prompt is validated with
mocked input; live tmux and console behavior remains untested.

Containment limitations recorded above are documented, not resolved.

**Next development checkpoint:** M4 rehearsal on isolated Rocky and
Debian hosts.

## Release acceptance criteria

The v1.7.0 candidate is ready for competition submission when all required criteria below are met:

- [ ] P0 issues are closed with regression evidence. — In progress.
- [ ] Existing quick, standard, and full sweep profiles remain functional. — Dedicated profile validation pending.
- [ ] Any new competition preset is tested and documented. — Pending if introduced.
- [ ] Scan failures and permission gaps are reported as incomplete coverage, not clean security results. — Dedicated scenario validation pending.
- [ ] Live containment safeguards and audit failures are validated using isolated test systems. — Automated fault-injection evidence recorded; live validation pending.
- [ ] Restore/undo paths are tested where supported; irreversible actions are clearly identified. — Automated recovery safeguards and proposed-action recovery labels validated; live recovery validation pending.
- [ ] CI passes across the maintained Python matrix. — Verified for the December 21 checkpoint; repeat for the final candidate.
- [ ] Clean installation and offline execution are tested on selected Linux distributions. — Pending.
- [ ] Findings can be reviewed and exported without exposing unintended sensitive information. — Validation pending.
- [ ] The team completes at least one timed defensive rehearsal without unintended service disruption. — Pending.
- [ ] Documentation reflects shipped behavior, supported environments, and known limitations. — CHANGELOG and known containment limitations recorded; README and operator guide pending.
- [ ] Public release contents and the exact submission commit/tag are recorded. — Development checkpoint recorded; release and submission tag pending.

## NCAE custom-resource approval gate

The published NCAE guidance discussed for this project requires custom tools and materials to be publicly accessible and disclosed for staff approval **at least one week before the competition date**. The applicable event date and any current rule revisions must be confirmed before setting the actual submission deadline.

- Resources: <https://gitlab.com/c2-games/blueteam-resources>
- Capture the public repository URL and specific approved version/tag.
- Submit requested documentation and materials through the method specified by competition staff.
- Preserve approval correspondence and avoid unapproved competition-build changes after the approval gate.
- Confirm the individual and team eligibility requirements separately.

No submission or approval is established by this update.

## Validation approach

1. **Static checks:** compilation, linting, formatting, dependency and configuration review.
2. **Automated tests:** unit and integration tests, especially failure injection, timeouts, privileges, and audit persistence.
3. **Clean environment:** install and launch on disposable Linux VMs without assuming internet access.
4. **Seeded scenarios:** test unauthorized accounts, suspicious SSH keys, persistence, unusual listeners, altered integrity targets, and blocked/partial inspections.
5. **Operational rehearsal:** timed triage, evidence handoff, explicit authorization for containment, and service-health monitoring.
6. **Post-test review:** categorize detections, missed signals, false positives, resource impact, and operator confusion.

## Risks and dependencies

| Risk | Mitigation |
| --- | --- |
| Remediation disrupts scored services | Default to observation and dry-run; require deliberate live-action approvals |
| Root-only checks fail under restricted privilege | Report coverage explicitly and document required access |
| False positives overwhelm the analyst | Use scenario-based validation and actionable ranking |
| Integrity checks lack a trusted initial baseline | Document baseline creation and limitations on already-compromised hosts |
| Offline competition network lacks dependencies | Validate installed dependencies and offline startup in advance |
| Scope creep threatens Christmas testing | Freeze major feature development for v1.7.0 |
| NCAE approval timing or rules differ | Recheck current guidance and obtain staff confirmation |
| Stale or interrupted undo replays a privileged change | Persistent recovery state and replay protection implemented; live state verification and operational validation pending |
| Audit publication or filesystem durability remains uncertain | Halt affected workflows and preserve evidence; automated storage and lock protections advanced, privileged validation pending |
| Containment refuses common red team process and persistence patterns | Limitations documented; validate during rehearsal and triage for v1.7.1 or v1.8.0 |

## Development and release workflow

- Development and review occur on an appropriate v1.7 development branch.
- Proposed changes must include a problem statement, implementation scope, and validation evidence.
- Git operations—including branch creation, commits, merges, tags, and pushes—remain under the maintainer's control.
- Do not mark a milestone complete solely because code was written; attach evidence from tests or a rehearsal.
- Record deferrals and lessons learned for v1.8.0 rather than silently expanding v1.7.0.

## First session checklist

- [ ] Confirm the working branch and commit match the audited v1.6.0 baseline. — Current development branch and checkpoint verified; original audited baseline linkage not established in this update.
- [x] Run the existing full test suite and capture measured coverage. — 60.77% in Python 3.9 CI (December 16); 60.73% locally (December 21).
- [x] Review Rapid Response audit-write failure behavior (EL-COMP-002).
- [x] Define acceptance tests for interruption-safe cron quarantine (EL-COMP-003). — Backup/manifest failure and restore publication failure tests recorded; live interruption tests remain pending.
- [ ] Select the smallest P0 fix for the first v1.7 pull request. — P0 fixes selected and committed; first PR selection/status not verified.

---

_Last updated: December 21, 2026. This roadmap is a working plan and should be revised as tests uncover new evidence. No release or competition approval is implied by the development checkpoint._