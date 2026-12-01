# Native authority gate assurance implementation

## Scope and result

This upgrade instruments the existing `shirudo_adapter.action_gate.Gate`.
Its protected effect remains one local SQLite `increment_counter` operation
with delta 1. The existing signed owner grant, independently pinned verifier
assessment, final target-local authority checks, durable grant consumption
and signed historical effect receipt remain in force.

New gate states require a bounded signed diagnostic journal. The gate refuses
a new effect when its required policy, state, clock or diagnostic integrity
cannot be established. Diagnostic evidence for a committed effect shares
the same SQLite transaction as the effect, consumption and original receipt.

This is a laboratory source change. The new unit tests use the real Gate and
SQLite counter with explicitly fabricated, signed upstream test assertions.
They do not qualify fresh genuine TPM evidence, an actual human ceremony,
independent administration, arbitrary-agent confinement or production use.
Historical qualification of the parent revision does not qualify this source.

## Public Python API

```python
from shirudo_adapter.action_gate import Gate

gate = Gate("/absolute/path/to/owner-private-state")
readiness = gate.readiness()
trace = gate.export_authority_trace(after_sequence=0, limit=256)
```

`readiness()` reports `READY_FOR_LAB_REQUEST` only after checking the current
immutable trust configuration, private file identity and permissions, the
existing signed operation/counter journal, the diagnostic chain, current
clock, active policy and room for the next attempted operation. Its result
is a point-in-time local observation. It is never a grant or a promise that a
later request will be accepted. Execution repeats its necessary checks.

Readiness explicitly reports:

- `scope: LAB_COUNTER_ONLY`
- `current_authorization: false`
- `caller_identity: NOT_CAPTURED`
- `all_effect_paths: NOT_ESTABLISHED`
- `independent_custody: NOT_ESTABLISHED`
- `production: BLOCKED`

The owner grant authenticates its signing authority. It does not establish
the identity of the process that submitted it. This change adds no socket
peer identity or complete effect-path inventory.

If the initial state cannot be opened, `Gate(...)` raises the existing
bounded `AdapterError`. If a previously opened state becomes invalid,
`readiness()` returns `BLOCKED` with the reason code. Neither case silently
creates or repairs missing state.

## Execution and error ordering

An admitted `execute()` call proceeds through these stages:

1. Freeze a bounded request. Retain no raw request, grant, transcript or
   assessment in the diagnostic export. Malformed admitted bodies still
   produce an attempt with safe identifiers/digests where available.
2. Commit one signed `ATTEMPT` in its own durable transaction.
3. Begin the existing target effect transaction and validate the exact
   operation, owner grant, verifier assessment, current policy, revocation,
   freshness and one-use constraints.
4. Stage the original effect, consumed authority and historical receipt.
   Append signed `DECISION/ALLOWED` and `EFFECT/COMMITTED` diagnostics in that
   same transaction. Recheck clock, current authority and expiry after the
   required diagnostic signing and inserts, immediately before commit.
5. Commit the complete transaction. Return the original signed receipt.

An exact committed retry produces `RECOVERY/ALREADY_COMMITTED` and returns
the same receipt without another increment. This historical recovery still
works after the original grant expires or the grant/policy is revoked. The
new retry's attempt ID is distinct; the request digest and original receipt
remain the same. Policy revocation can therefore make a recovery event's
current generation differ from the original effect's generation.

When execution raises an error, the gate reopens and validates the retained
state before classifying the outcome. A lost SQLite commit acknowledgment
can occur after a successful commit. If the retained terminal event and
operation establish that commit, the gate returns `ALREADY_COMMITTED` with
the original receipt and does not append a false denial. If the outcome
cannot be safely reconciled, it raises `OUTCOME_UNRESOLVED`; the socket
transport returns `AMBIGUOUS` and directs recovery to the original operation.

Only when the valid retained attempt establishes no new effect for that
attempt does the gate append `DECISION/DENIED`. If subsequent denial
persistence fails, the original error states that the denial audit is
unavailable. A process termination can leave an unresolved `ATTEMPT` with no
terminal diagnostic. Absence of a terminal record is not a clean result.

Another concurrent attempt may have committed the same logical operation.
Diagnostic conclusions attach to the unique attempt ID; they do not infer
that the logical operation never happened elsewhere.

## Persistence, capacity and recovery

The existing SQLite application identity is unchanged. New states use
`user_version=2` and add `authority_audit_state` and
`authority_audit_events`. The latter stores signed envelopes, their canonical
SHA-256 digests, sequence numbers, attempt IDs and operation IDs. Every event
binds the preceding envelope's digest. The signed enrollment binds the
preexisting committed-operation baseline.

Validation checks signatures under the preexisting target key, contiguous
sequence and hash links, event/column agreement, attempt/outcome ordering,
exact request/grant/policy/target bindings, and agreement between each new
effect event and its original counter receipt. Every post-enrollment
committed counter operation must have its mandatory effect diagnostic.

The journal is bounded at **16,384 events**. It is never silently rotated,
truncated or overwritten. Admission needs room for the attempt plus the two
possible positive events. Concurrent admission can exhaust later capacity;
required write failure rolls back the prospective effect. This bound is an
availability tradeoff, not a denial-of-service qualification.

When the journal is full, `execute()` requests, including retries requiring
new diagnostics, can return `AUDIT_CAPACITY`. **Historical `status()` remains
available for receipt recovery while the state is otherwise valid.** Audit
capacity does not erase a committed receipt. Retention, archival and a
separately reviewed enrollment replacement procedure are future work; this
upgrade provides no automatic reset.

## Explicit enrollment of older state

An authentic v1 gate journal remains readable for historical status.
New `prepare()` and `execute()` operations require explicit owner-local
enrollment; an old journal is not silently given a fabricated event history.

```python
gate = Gate("/absolute/path/to/existing-v1-state")
result = gate.enroll_authority_audit()
```

Enrollment validates the existing gate state and records a signed
`LEGACY_STATE` baseline: preexisting committed-operation count, counter and
operation digest. The first audit event records enrollment only. Earlier
attempts and denials remain unrecorded. Calling enrollment on an already
enrolled state fails with `AUDIT_ALREADY_ENROLLED` and preserves its history.

An administrator with control of the state and signing key remains trusted.
Explicit enrollment is not an independently witnessed migration ceremony.

## Owner-local CLI

These commands operate on the existing private state and require its owner
permissions. They are not added to the network/socket RPC surface.

```sh
python -m shirudo_adapter.action_gate_cli readiness --state /absolute/private/state
python -m shirudo_adapter.action_gate_cli audit-export --state /absolute/private/state --limit 256
python -m shirudo_adapter.action_gate_cli audit-export --state /absolute/private/state --after-sequence 256 --limit 256
python -m shirudo_adapter.action_gate_cli audit-enroll --state /absolute/private/legacy-state
```

RPC operations remain `prepare`, `execute` and `status`. Admitted malformed
execution bodies reach the gate's diagnostic admission. Invalid framing,
oversized frames, outer dispatch errors, rejected socket connections and
activity that bypasses this Gate are outside its capture boundary.

## Export contract

`export_authority_trace()` emits `wolf.authority-gate.trace.v1`, at most 256
events per call. The export contains:

- `producer: wolfalibi.shirudo` and the gate's public key;
- target-signed `wolf.authority-gate.event.v1` records;
- an interval anchor with first/last sequence, preceding/last event digest,
  the current local journal head, event count and interval completeness;
- a target-signed `wolf.authority-gate.checkpoint.v1` binding that anchor,
  gate/target/policy context and enrollment summary.

An event includes `event_id`, unique `attempt_id` where applicable, gate and
target identifiers, sequence and previous-event digest, the target's clock
observation, optional operation/request/grant digests, policy digest and
generation, stage, outcome, reason code and optional counter-effect summary.
The counter summary binds its original signed receipt by digest. Every event
states `current_authorization: false`.

Hashing uses SHA-256 over ASCII JSON with sorted keys, `ensure_ascii=True`,
compact `(',', ':')` separators, no non-finite values and no trailing newline.
The hash link covers the entire signed envelope, not merely its payload.

`anchor.complete=true` means that the returned page contains the entire
currently retained **local** audit interval starting at enrollment. It does
not assert global event completeness, no missing bypass activity, truthful
signing, independent custody, or known historical activity before enrollment.
Later pages are marked incomplete even when they reach the current head.
The companion WolfTrap inspector bounds an import to 1,024 events. A partial
journal/page remains `INCONCLUSIVE`; neither its per-import limit nor this
exporter's 256-event pagination supplies a complete long-history verdict.

An empty page at the head has `first_sequence=after_sequence+1`,
`last_sequence=after_sequence`, zero events, and equal previous/head digests.
No initialized full trace is empty: enrollment is its first event.

A public key bundled with an export does not establish authenticity. A
reviewer must authenticate and retain the expected key and relevant head
through separate custody. A signature authenticates the signer's claim; it
does not establish truth or completeness. Hash/digest metadata can itself be
sensitive and is not a substitute for access control or a retention policy.

## Explicit limits and negative evidence

The target key, database, audit head, enrollment and wall clock share one
administrator and rollback domain. Restoring the complete journal to an
authentic older snapshot can pass all local checks. Likewise, removal of a
terminal denial/recovery suffix together with restoration of its matching
local head can conceal that suffix when no surviving effect ledger forces
its presence. An independently retained newer head is necessary to detect
these restorations. This implementation does not supply that custody.

The tests preserve the whole-store rollback limitation as an expected
observation: the restored state can again report local readiness while a
separately retained newer checkpoint reveals that history was lost. Local
readiness must not be promoted to rollback resistance.

This upgrade does not implement protected document reads, canary egress,
downstream delegation, host/network capture, all-route mediation, hardware
identity, general time-of-check/time-of-use elimination, power-loss
qualification or automatic containment. The existing runtime's counter is
the sole protected effect. Logs do not prove an actor's intent or identity.

## Qualification commands

```sh
python -m unittest tests.test_authority_assurance tests.test_action_gate -v
python -m unittest tests.test_action_gate_cli -v
```

The focused native suite checks actual Gate admission, SQLite effects,
original receipt recovery, mandatory audit failure, clock expiry after
signing, policy revocation races, forged and malformed requests, tampered or
missing records, bounded exports, legacy enrollment, capacity and the
documented rollback limitation. It includes a lost-commit-acknowledgment
regression and an unreconcilable post-commit fault that must remain ambiguous.

The current execution environment refuses Unix-domain socket creation with
`EPERM`. The inherited socket suite was attempted and remains blocked here;
no tests were rewritten or skipped to turn that environment limitation into
a pass. The final hosted Python 3.11 and 3.12 suites each passed all 330 tests,
including socket and scripted terminal tests. This resolves the supported-host
replay requirement for the synthetic suite, not the actual human/TPM ceremony.
Exact source and cross-repository results are in QUALIFICATION.md.
