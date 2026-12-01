# Authority gate assurance contract

Status: bounded v1 implementation; qualification in progress. This is a local
laboratory counter protocol and an offline evidence reviewer, not a general
intrusion detector or a production deployment qualification.

The workflow has two complementary boundaries:

- WolfAlibi enforces current signed authority at its existing laboratory target
  and records durable, signed attempt/decision/effect/recovery diagnostics.
- WolfTrap reviews declared route readiness and bounded retained event evidence.
  Imported assertions do not authorize effects or prove authenticated origin.

Each operation must remain distinguishable as requested, denied, committed,
recovered after a lost reply, or unresolved. Reports identify evidence references
and the exact observed boundary mismatch, with explicit coverage gaps.

## Native events and export

Native events use `wolf.authority-gate.event.v1`, wrapped by the existing
`wolfalibi.signed-record.v1` envelope (`schema`, `payload`, `signature`). The
target signs events with its enrolled Ed25519 key. Event fields are:

| Group | Fields |
| --- | --- |
| Identity and chain | `event_id`, `attempt_id`, `source`, `gate_instance_id`, `target_id`, `sequence`, `previous_event_sha256` |
| Observation | `observed_at_ms`, `stage`, `outcome`, `reason_code` |
| Bound request | `operation_id`, `request_sha256`, `grant_sha256`, `policy_sha256`, `policy_generation` |
| Effect | `effect` is null or `{name, counter_before, counter_after, receipt_sha256}` |
| Limits | `assurance: LAB_COUNTER_ONLY`, `current_authorization: false` |

The supported stage/outcome pairs are `ENROLLMENT/ENROLLED`,
`ATTEMPT/REQUESTED`, `DECISION/ALLOWED`, `DECISION/DENIED`,
`EFFECT/COMMITTED`, and `RECOVERY/ALREADY_COMMITTED`. Attempts have separate
identities even when they refer to the same idempotent operation.

`wolf.authority-gate.trace.v1` contains exactly `schema`, `producer`,
`gate_public_key`, `events`, `anchor`, and `checkpoint`. The producer is
`wolfalibi.shirudo`. The anchor records first/last sequence and predecessor/head
hashes, the observed local journal head and event count, and a local completeness
declaration. The target-signed checkpoint binds the same anchor plus gate,
target, policy and enrollment context. Legacy enrollment explicitly records
preexisting effects and makes no assertion of prior diagnostic coverage.

Hashing uses sorted-key, ASCII JSON with compact separators and no nonfinite
numbers, matching `shirudo_adapter.model.canonical_json`. Preserve original
evidence bytes. A digest supplied beside its own untrusted input is not a trust
anchor. Normalization must not invent grants, observations or completeness.

## Native enforcement and diagnostic meaning

New native stores require audit enrollment. Existing stores need an explicit
owner-local enrollment for new operations; preserved historical receipts remain
historical records. Audit integrity and capacity are mandatory prerequisites
for new protected effects. Effect, consumed authority, receipt and effect audit
records use the existing target transaction. An exception after a commit must
be reconciled with durable state; uncertainty cannot become a denial claim.

The target policy hash is fixed for this enrolled gate. Revocation can advance
the observed policy generation while an exact retry legitimately returns an
older receipt. The recovery event is not a new grant or a second effect.

Only `increment_counter` by one is implemented. Actual caller process/human
identity is not captured by this event format. Gate/key identity cannot be
substituted for caller attribution. The local journal shares one administrator
and rollback domain with the target. A dishonest signer, whole-store rollback,
or deletion of a non-effect audit suffix together with rollback of its local
head can escape local consistency checks. An independently retained checkpoint
is needed to expose such a historical regression. Unobserved routes, TPM
evidence and actual human approval are outside the new local qualification.

## Offline review and readiness declarations

WolfTrap validates a bounded native export and diagnoses recorded authority
mismatches, request splicing, duplicate effects, inconsistent recovery, missing
events and incomplete coverage. Its standard-library reviewer does not verify
Ed25519 signatures or authenticate a supplied public key. It records
`UNVERIFIED_IMPORT`, `signature_verification: NOT_PERFORMED`, and
`current_authorization: false` on every report. Independent verification must
use a key obtained outside the imported file. Partial exports remain
`INCONCLUSIVE`; their individual supported findings are retained.

The separate `wolf.authority-readiness/v1` manifest contains exactly `schema`,
`inventory_complete`, and `paths`. Each path contains `path_id`, `gate_id`,
`gate_mode`, `effect_observer`, `revocation`, and `replay`. This checks a declared
inventory. Even an internally consistent manifest cannot establish actual host
coverage or confer permission to start an agent. The best result is
`NO_RECORDED_GAP`, not authenticated readiness.

## Cross-repository reproduction

From a reviewed WolfTrap checkout with the matching WolfAlibi checkout and its
existing pinned dependencies available:

```sh
python qualification/authority_gate_assurance/cross_repo.py \
  --wolfalibi-source /absolute/path/to/WolfAlibi \
  --output-dir /absolute/path/to/new-result-directory
```

The driver uses explicitly fabricated signed upstream evidence from the existing
test fixture, executes the actual native counter gate, reads SQLite state
independently of Gate.status(), verifies event signatures under a locally
retained pre-operation key, and imports the resulting trace into WolfTrap.
It preserves outcomes, public records, source hashes and an artifact manifest.
It performs no model calls, network traffic, real-data processing or human
approval. Local SQL observation under the same administrator is not independent
administrative custody. Exact qualification results are recorded separately.
