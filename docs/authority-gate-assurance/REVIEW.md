# Focused implementation review

Date: 2026-12-01. This was a separate AI review and local fault reproduction,
not an external human security approval or production qualification.

## Repaired: lost database commit acknowledgement

The first audit wrapper treated an execution exception as evidence of rollback.
The reviewer forced SQLite commit to complete and then raise an acknowledgement
error. Independent SQL showed one committed effect, but the initial diagnostic
wrapper added a contradictory denial and made later audit validation fail.

The repaired path reconciles the durable operation and terminal audit state
before writing a denial. A retained commit returns its original receipt as
`ALREADY_COMMITTED`. An unreconcilable outcome is `OUTCOME_UNRESOLVED`, mapped to
`AMBIGUOUS` by the transport. The reviewer reran the exact fault: one effect,
no contradictory denial, working historical status and safe later retry.
Targeted regression tests retain both the resolved and unresolved cases.

## Repaired: diagnostic consistency gaps

The reviewer tested a real native export, then deliberately changed records and
recomputed their local hash chain. The detector now checks recovery bindings,
immutable policy hash, backward observed time, repeated recovery and strict
checkpoint numeric types. These controls catch semantic inconsistencies even
when the supplied hashes are internally consistent. Historical recovery after
policy revocation remains valid; current generation and original effect
generation are not incorrectly required to be equal.

## Demonstrated limitation: audit-only suffix rollback

A local administrator can delete a retry's final attempt/recovery records and
restore the local audit head to the earlier retained hash without changing the
counter or original effect receipt. The shorter journal is locally consistent.
The reviewer reproduced a head regression from sequence 6 to sequence 4, and
the local readiness check still passed its bounded prerequisites. No signing
key was required to perform that database alteration.

An independently retained prior checkpoint would reveal this regression.
The current local journal does not provide that external custody. Thus neither
signatures nor a complete-local-export flag establishes complete historical
capture, immutable storage or protection from the administrator.

## Retained boundaries

- One real local SQLite counter action; upstream attestation evidence in unit
  and cross-repository tests is fabricated and explicitly labeled.
- Owner/verifier/target keys are checked; actual caller process or human
  identity is not captured.
- Denied attempts are working-gate observations. Missing outcomes remain unknown.
- WolfTrap reviews imported record consistency and declared route inventory;
  it performs no live host inspection or Ed25519 authentication.
- Native audit writes and new effects share a transaction. Audit capacity can
  block new execute attempts; historical status remains the recovery path.
- External witness/custody, real-human ceremony, KVM requalification of the new
  source, full host confinement and production release remain outstanding.

No unresolved blocker remained in the reviewer's focused probes after the
repairs. That result does not claim exhaustive review or authorize release.

## Repaired: inherited human-oracle version compatibility

Hosted integration at WolfAlibi `3e945b89d69ca9a11db55d48bb7a0306c741e464`
ran 324 tests and exposed 20 errors because the independent human-handoff
counter oracle accepted only journal version 1. The new gate adds audit tables
at version 2 while retaining the same counter/operations projection.

Commit `55d7cbd65a6d5ad9b245d37d1f5376e9aac5789b` explicitly accepts those
two versions and still rejects unknown versions and other application IDs.
The observer retains direct read-only, query-only SQL and imports no Gate or
audit interpretation. No Gate runtime code was changed by this repair.
Six regression tests check both versions, unchanged database bytes, unknown
versions, the application identity, interpretation independence and counter
mismatch rejection. A separate AI reviewer reran all six and found no blocker.
Final hosted results are recorded in QUALIFICATION.md.
