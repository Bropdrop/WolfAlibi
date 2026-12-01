# Authority gate assurance contract

Status: interface being implemented. The final contract will record exact fields
and commands after cross-repository qualification.

The workflow has two complementary boundaries:

- WolfAlibi enforces current signed authority at its existing laboratory target
  and records durable, signed attempt/decision/effect/recovery diagnostics.
- WolfTrap reviews declared route readiness and bounded retained event evidence.
  Imported assertions do not authorize effects or prove authenticated origin.

Each operation must remain distinguishable as requested, denied, committed,
recovered after a lost reply, or unresolved. Reports identify evidence references
and the exact observed boundary mismatch, with explicit coverage gaps.

Native event name: `wolf.authority-gate.event.v1`, wrapped by the existing
`wolfalibi.signed-record.v1` envelope. Export and normalized review formats will
be pinned here before qualification. Preserve the original evidence bytes;
normalization must not invent grants, observations or completeness.
