# ErisLITE Roadmap

> Project: ErisLITE — Linux Security Monitoring and Triage Toolkit  
> Current published baseline: v1.6.0  
> Next planned release: v1.7.0 — Competition Readiness  
> Roadmap started: November 23, 2026  
> Last updated: November 30, 2026  
> Status: M2 — Critical hardening in progress; release acceptance pending.  
> Development branch: `dev/v1.7`  
> Recorded development checkpoint: `8d101acb4e2a4afc66465a82f5d158e4ef847541`

## Mission

Prepare ErisLITE for dependable, practical use by a defensive Blue Team in the 2027 NCAE Cyber Games without expanding the core detection feature set. Prioritize accurate findings, safe operation, reliable deployment, clear analyst workflows, and reproducible testing.

**Release principle:** Stability and service preservation take precedence over additional features.

## Version strategy

| Release | Focus | Status |
| --- | --- | --- |
| v1.6.0 | Unified findings/evidence, coverage-aware assessment, integrity validation, export improvements | Published baseline |
| **v1.7.0** | **Competition hardening, reliability, deployment, and validation** | **In development — M2** |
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
| EL-COMP-001 | P0 | Safe response | Competition-aware safeguards for live actions | Explicit action selection and confirmation; service-impact guardrails tested | In progress — automated safeguards advanced; live validation and replay protection pending |
| EL-COMP-002 | P0 | Audit durability | Stop subsequent live actions after unrecoverable response log failure | Fault-injection tests verify failure behavior and preserved records | Automated exit criteria met for tested cases; operational validation and residual hardening pending |
| EL-COMP-003 | P0 | Quarantine recovery | Harden cron quarantine and restore sequencing | Interrupted/failed operations tested; restoration evidence verified | In progress — recovery sequencing and failure tests implemented; interruption rehearsal pending |
| EL-COMP-004 | P1 | Sweep workflow | Competition-focused profile using existing checks | Profile scope documented; test coverage and results validated | Pending validation and implementation |
| EL-COMP-005 | P1 | Deception safety | Preflight checks for optional Odyssey listeners | No silent port conflicts; operator explicitly opts in | Pending validation and implementation |
| EL-COMP-006 | P1 | Findings accuracy | Validate severity, coverage, and prioritization | Seeded test cases have expected findings; failed scans are visible | Pending dedicated scenario validation |
| EL-COMP-007 | P1 | Deployment | Document and test clean/offline installation | Repeatable installation and launch on selected Linux targets | Pending |
| EL-COMP-008 | P1 | Regression testing | Strengthen tests around critical security and response paths | CI passes; critical negative and error paths covered | In progress — 902 local tests passed; CI matrix verification pending |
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
- [ ] Prevent unintended replay of completed or indeterminate undo operations through persistent recovery state and appropriate state verification.
- [ ] Validate undo log structure and reject malformed records safely.
- [ ] Correct undo selection bounds and action reversibility labels.
- [ ] Verify backend-specific mutation outcomes and service preservation in isolated Linux environments.

### EL-COMP-002 — Audit durability (P0)

- [x] Initialize audit record and persist pending intent before containment.
- [x] Halt subsequent actions on audit-write failure; fault-injection coverage includes failed initialization, intent writes, and completion writes.
- [x] Synchronize file contents and published parent directory entries.
- [x] Synchronize newly created directory entries during path creation.
- [x] Distinguish post-publication synchronization uncertainty from ordinary pre-publication failure for file writes.
- [x] Generate collision-resistant audit paths using microsecond timestamps and random identifiers.
- [x] Record structured execution summaries, including partial, uncertain, pending, and not-executed counts.
- [ ] Persist undo intent and outcomes; reconcile interrupted recovery before permitting retries.
- [ ] Review publication-uncertainty handling across callers, including directory creation and retry behavior.
- [ ] Review exclusive initial log creation and concurrent filesystem/path ownership protections.
- [ ] Validate audit persistence and recovery after interruption on isolated systems.

### EL-COMP-003 — Quarantine recovery (P0)

- [x] Unique quarantine backups implemented.
- [x] Recovery metadata written before source removal; backup and manifest failure paths tested.
- [x] SHA-256 verification implemented for recovery records containing a digest.
- [x] Original ownership and mode metadata recorded; world-write permission removed during restoration.
- [x] Stage restored content before exclusive publication; existing destination and symlink refusal tested.
- [x] Report restoration publication uncertainty; simulated failure tests added.
- [x] Shared secure I/O durability improvements applied to recovery records.
- [ ] Verify cron file identity and containment preconditions immediately before removal; assess remaining race conditions.
- [ ] Review legacy recovery records lacking digests and recovery manifest reconciliation.
- [ ] Validate interrupted containment, restoration, and recovery evidence in isolated Linux environments.

### EL-COMP-008 — Regression testing (P1)

- [x] Record initial local regression baseline (863 passed, 78 skipped).
- [x] Add 39 regression tests during the November 30 session.
- [x] Exercise filesystem synchronization failure, partial execution, command timeouts, audit persistence, outcome reporting, and undo restrictions using automated tests.
- [x] Run full local regression suite (902 passed, 78 skipped) and Ruff lint checks.
- [ ] Confirm final formatting check at the published development checkpoint (last supplied formatting report identified one file requiring formatting).
- [ ] Verify CI results across the maintained Python matrix; record any unsupported environments or skips.
- [ ] Measure coverage and identify remaining critical negative/error paths.
- [ ] Complete isolated-system integration and operational validation.

## Schedule and milestones

| Window | Milestone | Expected output | Progress |
| --- | --- | --- | --- |
| Nov 23–29, 2026 | M1 — Baseline audit and test inventory | Source audit, issue list, reproducible test baseline | Largely complete; measured coverage and baseline audit linkage outstanding |
| Nov 30–Dec 13, 2026 | M2 — Critical hardening | P0 issues addressed and regression tests added | **In progress** — secure persistence and response outcome hardening advanced |
| Dec 14–20, 2026 | M3 — Integration and deployment validation | Candidate build, install/launch checks, operator documentation | Pending |
| **Dec 21–27, 2026** | **M4 — Competition rehearsal** | **Testable candidate on isolated Linux hosts, scenario findings, benchmark records** | Pending |
| After rehearsal, before competition | M5 — Release and NCAE submission | Public tagged build, disclosed custom resources, staff approval request | Pending |
| After competition | M6 — Retrospective (secondary milestone) | Lessons learned, false-positive and operational findings, v1.8 backlog | Pending |

Dates are planning targets, not confirmed competition deadlines. The Christmas-week rehearsal target remains unchanged.

### Proposed next development sequence (M2)

| Target window | Tasks | Workstreams |
| --- | --- | --- |
| Dec 1 | Undo replay protection, persistent undo state, malformed record validation | EL-COMP-001/002 |
| Dec 2 | Cron identity verification and interrupted recovery review | EL-COMP-003 |
| Dec 3 | Undo selection bounds, reversibility display, remaining operator safeguards | EL-COMP-001 |
| Dec 4 | Begin isolated Linux VM validation and review outstanding P0 issues | EL-COMP-001/002/003/008 |
| Dec 5–13 | Resolve remaining P0 defects, verify CI, and review readiness for M3 | EL-COMP-001/002/003/008 |

This sequence is a proposed working plan, not a commitment to close all issues by a particular day. P0 findings take precedence over feature additions.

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

## Release acceptance criteria

The v1.7.0 candidate is ready for competition submission when all required criteria below are met:

- [ ] P0 issues are closed with regression evidence. — In progress.
- [ ] Existing quick, standard, and full sweep profiles remain functional. — Dedicated profile validation pending.
- [ ] Any new competition preset is tested and documented. — Pending if introduced.
- [ ] Scan failures and permission gaps are reported as incomplete coverage, not clean security results. — Dedicated scenario validation pending.
- [ ] Live containment safeguards and audit failures are validated using isolated test systems. — Automated fault-injection evidence recorded; live validation pending.
- [ ] Restore/undo paths are tested where supported; irreversible actions are clearly identified. — Automated tests advanced; replay protection and display correction pending.
- [ ] CI passes across the maintained Python matrix. — Not yet verified for this checkpoint.
- [ ] Clean installation and offline execution are tested on selected Linux distributions. — Pending.
- [ ] Findings can be reviewed and exported without exposing unintended sensitive information. — Validation pending.
- [ ] The team completes at least one timed defensive rehearsal without unintended service disruption. — Pending.
- [ ] Documentation reflects shipped behavior, supported environments, and known limitations. — Pending.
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
| Stale or interrupted undo replays a privileged change | Persist recovery state, validate current state, and require review of uncertain operations (pending) |
| Audit publication or filesystem durability remains uncertain | Halt affected workflows, preserve evidence, and validate recovery and concurrent path protections (partially implemented) |

## Development and release workflow

- Development and review occur on an appropriate v1.7 development branch.
- Proposed changes must include a problem statement, implementation scope, and validation evidence.
- Git operations—including branch creation, commits, merges, tags, and pushes—remain under the maintainer's control.
- Do not mark a milestone complete solely because code was written; attach evidence from tests or a rehearsal.
- Record deferrals and lessons learned for v1.8.0 rather than silently expanding v1.7.0.

## First session checklist

- [ ] Confirm the working branch and commit match the audited v1.6.0 baseline. — Current development branch and checkpoint verified; original audited baseline linkage not established in this update.
- [ ] Run the existing full test suite and capture measured coverage. — Suite executed; measured coverage pending.
- [x] Review Rapid Response audit-write failure behavior (EL-COMP-002).
- [x] Define acceptance tests for interruption-safe cron quarantine (EL-COMP-003). — Backup/manifest failure and restore publication failure tests recorded; live interruption tests remain pending.
- [ ] Select the smallest P0 fix for the first v1.7 pull request. — P0 fixes selected and committed; first PR selection/status not verified.

---

_Last updated: November 30, 2026. This roadmap is a working plan and should be revised as tests uncover new evidence. No release or competition approval is implied by the development checkpoint._