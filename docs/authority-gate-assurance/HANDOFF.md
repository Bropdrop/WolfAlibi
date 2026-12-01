# Authority gate assurance — continuation checkpoint

Updated: 2026-12-01. Status: IMPLEMENTED; FINAL_COMMITTED_QUALIFICATION_PENDING.

## Owner's requested outcome

Detect missing, broken or bypassable authority gates before protected actions.
If an incident occurs, identify the earliest evidenced authority failure and
follow its effects: the identity and permission used, the gate's decision,
the resource touched, the operation actually observed, and any observed
destination. Damage accounting is downstream of authority failure diagnosis.
Sensitive reads and disclosure are protected effects, as are writes and sends.

The Canadian government's reported AI-enabled intrusion is motivation for this
threat class. Its technical entry point and attack chain have not been published;
this work is not a reproduction or investigation of government infrastructure.

## Authorization and scope

The owner authorized building these upgrades and continuously preserving source,
tests and handoffs in the repositories on 2026-12-01. Existing no-merge and
production-release holds remain. Work uses new review branches and owned local
lab resources. No external target scanning, live credentials, API spending,
production deployment, signing ceremony or package submission is part of this
milestone. Existing research/publication branches remain immutable.

## Repository identities

- WolfTrap base: `7962c3a77b3e94145ec99063c142d860e6389bb2`.
- WolfAlibi base: `c27556440b348fd8584fda4deaeacca0edb93004` (Shirudo human-002).
- Both working branches: `research/authority-gate-assurance-v1`.
- WolfTrap: bounded readiness and evidence review; CLI reports exact diagnostic
  boundaries, denied attempts, observed mismatches and missing evidence.
- WolfAlibi: additive readiness and durable signed diagnostic events around the
  existing target-local counter gate; preserve all existing authority checks.
- Wolftrax remains a future consumer of the casefile. Its draft UI is not being
  presented as an already connected runtime sensor.

## Required semantics

1. An attempted unauthorized action that is denied is a working gate.
2. A declared readiness manifest is an assertion, not authenticated host proof.
3. A signed statement authenticates its signer, not truthful or complete sensing.
4. Policy, current authority and indispensable evidence failures stop new effects.
5. A committed exact retry returns its historical receipt, never a second effect.
6. Missing observations remain unresolved; they do not prove zero effects.
7. Correlation and first observed mismatch are not proof of human attribution or
   the ultimate root cause. Scope expansion across tool hops must be explicit.
8. Local counters can have transactional effect/consumption/receipt semantics;
   arbitrary remote APIs do not inherit exactly-once guarantees.
9. The first implementation qualifies a bounded local laboratory path. Actual
   human approval, independent administrative custody, hardware identity,
   whole-store rollback resistance and universal agent confinement remain open.

## Work in progress

- [x] Implement native WolfAlibi diagnostic audit/readiness/export.
- [x] Implement WolfTrap readiness and authority-trace review commands.
- [x] Publish the exact shared event contracts and supported diagnostics.
- [x] Test real gate allow/deny/recovery and adverse audit controls.
- [x] Test malformed/forged/missing evidence and diagnostic classification.
- [x] Run cross-repository export/import against the actual local gate.
- [x] Complete independent code review and fix findings.
- [ ] Commit test results, limitations and next-step instructions; push branches.
- [ ] Open draft review PRs without merging or releasing.

## How a new window resumes

Fetch both branch heads. Read this file and the same path in WolfAlibi, then
`CONTRACT.md`, implementation notes and the recorded qualification result.
Check git status and source revisions before continuing. Do not infer completed
work from this planning checkpoint; subsequent commits update the checklist.
Use the newest committed handoff and inspect uncommitted work before editing.

## Next work after this bounded milestone

Connect independently authenticated identity/host/application/network collectors;
support real protected reads and data destinations; connect Wolftrax; measure
coverage and sensor loss; independently qualify the actual human ceremony and
custody boundaries. Reuse established sensors rather than claim that supplied
normalized JSON proves an intrusion or authentic source identity.

## Implementation checkpoint

Native focused suite: 60 passed (39 inherited gate tests and 21 new assurance
tests). Detector focused suite: 27 new tests passed; 54 related authority/trace
tests, 25 scanner-boundary tests and two existing CLI tests also passed.
Development cross-repository run passed 16 checks using the real local counter
with fabricated upstream evidence. These are prepublication working-tree
results; exact committed-source verification follows.

Read REVIEW.md for the repaired lost-commit-acknowledgement defect and the
remaining audit-only suffix rollback limitation. Some inherited Unix-socket
tests are blocked by this local execution environment; retain that distinction
when reporting full-suite results.
