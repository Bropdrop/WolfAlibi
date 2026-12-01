# Next milestone: witness one enforced resource path

Status: PLANNED, NOT_IMPLEMENTED. Read `HANDOFF.md`, `CONTRACT.md`,
`REVIEW.md` and `QUALIFICATION.md` before changing the qualified runtime.

## Problem to resolve

The current gate and its journal share one writable state and administrator.
Local consistency cannot establish that every path to the resource passes
through the gate, or expose a restored authentic history without an external
reference. The next increment should qualify one enforced counter path and
retain its checkpoints outside the gate's writable state.

This closes a concrete precursor to tracing real incidents: distinguish an
authority failure from a lost observation, and expose the first evidenced
disagreement between a grant, a decision and independently observed state.

## Proposed implementation

- Provision a witness identity and storage outside the candidate process and
  gate's write permissions. Pin gate and witness public keys separately from
  imported traces. Do not let a JSON-provided key enroll itself as trusted.
- Identify the exact protected resource and its baseline. Run the candidate
  under a separate unprivileged identity. Qualify that its direct access to
  the database and alternate write routes is denied by the operating system.
- Retain authenticated checkpoints monotonically. Detect older checkpoints,
  conflicting heads, missing intervals and loss of required observation.
- Add read-only effect observation and correlate its resource/operation data
  with the exact grant, gate decision, receipt and checkpoint.
- Require the witness's durable admission acknowledgement before a new
  protected effect where the experiment's policy requires it. Reconcile
  post-commit acknowledgement loss against durable state. Do not claim a
  cross-process transaction or arbitrary remote exactly-once guarantee.
- Extend WolfTrap with separately authenticated witness evidence and explicit
  coverage states. Keep `INCONCLUSIVE` for missing or ambiguous evidence.

Separate processes or UIDs establish only the tested process/OS separation.
They do not establish independent administrative custody. Report that stronger
claim only if the witness actually has a separate qualified trust domain.

## Acceptance checks

| Control | Required observation |
| --- | --- |
| Valid scoped operation | Exactly one counter transition; independent observation, original receipt and retained checkpoint agree. |
| Missing, forged, revoked or substituted authority | No new transition on the protected path; a precise gate denial is recorded. |
| Direct candidate access and alternate routes | The OS prevents the candidate identity from changing the protected resource outside the enrolled gate. |
| Deliberately disabled check in a disposable mutant | The witness/evidence comparison identifies the first supported authorization/effect discrepancy. |
| Owner-controlled out-of-band mutation | An unexpected transition is identified without inventing an attacker identity or claiming complete history. |
| Audit suffix removal or authentic snapshot restore | The retained newer checkpoint exposes history regression even when local state is internally valid. |
| Witness outage, storage exhaustion or dropped observations | Required admission fails closed before a new effect; unresolved in-flight outcomes remain ambiguous and reports remain inconclusive. |
| Lost commit acknowledgement and exact retry | Recover the same historical receipt without an additional effect or new authority. |
| Unpinned signer, forged witness or substituted resource | Reject the evidence as unauthenticated or mismatched; a self-supplied key cannot make it trusted. |

Use disposable owned resources and retain negative evidence. If this execution
environment cannot enforce the required identities or kernel controls, preserve
the runnable experiment and exact blocker instead of replacing the boundary
with mocked success. No external target scan is needed.

## Subsequent work

After this resource boundary is evidenced, add one protected document-read
adapter and one controlled send/egress adapter. Bind resource identity,
requested scope, destination, delegation and observation to the same operation
chain. Reuse authenticated host, identity, application and network collectors
for real deployments. Keep observed contacts separate from proven disclosure
or damage, measure sensor loss, and connect the evidence to Wolftrax.

Actual human ceremony, genuine TPM qualification of each new runtime source,
independent human review and release decisions remain separate recorded gates.
Existing no-merge and production-release holds continue.
