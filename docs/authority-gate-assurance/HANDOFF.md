# Authority gate assurance — continuation checkpoint

Updated: 2026-12-01. Status: IMPLEMENTED_AND_QUALIFIED_FOR_BOUNDED_LAB_SCOPE.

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

## Completed milestone

- [x] Implement native WolfAlibi diagnostic audit/readiness/export.
- [x] Implement WolfTrap readiness and authority-trace review commands.
- [x] Publish the exact shared event contracts and supported diagnostics.
- [x] Test real gate allow/deny/recovery and adverse audit controls.
- [x] Test malformed/forged/missing evidence and diagnostic classification.
- [x] Run cross-repository export/import against the actual local gate.
- [x] Complete separate AI code review and fix findings; human review remains open.
- [x] Preserve code, test evidence, limitations and continuation instructions in both branches.
- [x] Open draft review PRs: WolfTrap #58 and WolfAlibi #53; neither merged nor released.

## How a new window resumes

Fetch both branch heads. Read this file and the same path in WolfAlibi, then
`CONTRACT.md`, implementation notes and the recorded qualification result.
Check git status and source revisions before continuing. Read QUALIFICATION.md
and NEXT.md, which preserve the completed checks and next implementation.
Use the newest committed handoff and inspect uncommitted work before editing.

Draft review links:

- https://github.com/Bropdrop/WolfTrap/pull/58
- https://github.com/Bropdrop/WolfAlibi/pull/53

Qualified runtime source: WolfTrap `dc14b92bb18f40eb7750f1e099402d37438cc603`;
WolfAlibi `55d7cbd65a6d5ad9b245d37d1f5376e9aac5789b`. Subsequent
documentation/evidence checkpoints preserve those runtime bytes. Fetch the
actual current branch heads; do not assume the last tested commit is HEAD.

## Next work after this bounded milestone

The next implementation is specified in NEXT.md: qualify exclusive mediation
of one counter resource and preserve authenticated checkpoints outside the
gate's writable state. Test direct-access prevention, rollback detection,
witness loss and first evidenced authority/effect disagreement. Separate UIDs
alone do not establish independent administrative custody.

Then add protected reads and controlled sends, authenticated identity/host/
application/network collectors and a Wolftrax consumer. Measure coverage and
sensor loss. Independently qualify the actual human ceremony and new-source
TPM/custody boundaries. Supplied JSON never proves authentic telemetry by itself.

## Final qualification checkpoint

- WolfTrap: 408 local tests, zero failures/errors/skips. Both hosted
  qualification workflows passed, including full 408-test regression runs.
- WolfAlibi: 330 tests passed on each of Python 3.11 and 3.12 in hosted CI,
  zero failures/errors/skips. Both synthetic CLI demonstrations passed.
- Cross-repository: 16/16 checks passed using the actual local counter and
  explicitly fabricated signed upstream test assertions. Both source trees
  were clean and stable; source hashes and public evidence are retained.
- Hosted integration found and repaired an inherited v1-only oracle check.
  Supported versions 1/2 now preserve independent read-only SQL observation;
  six regressions keep unknown versions and inconsistent state rejected.

Read QUALIFICATION.md and QUALIFICATION.json for exact sources, CI links,
counts, chronology and evidence paths. The local socket restriction was
resolved for this qualification by successful hosted socket/terminal tests.
Scripted terminal tests are not a real human approval ceremony.

Read REVIEW.md for the repaired lost-commit-acknowledgement defect and the
remaining audit-only suffix rollback limitation. Current protection covers
one local counter effect. Live intrusion sensors, authenticated caller
identity, protected reads/sends, external custody, actual human approval,
new-source genuine TPM qualification and production release remain open.
