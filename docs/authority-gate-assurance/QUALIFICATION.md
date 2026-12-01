# Authority gate assurance qualification

Date: 2026-12-01. Result: **PASS_BOUNDED_LOCAL_AND_HOSTED**.

This record qualifies one laboratory counter path and an offline evidence
reviewer. It does not qualify a production intrusion detection deployment,
an actual human ceremony, genuine TPM evidence on the new source, independent
administrative custody, or complete mediation of a host's resources.

## Tested source

| Repository | Qualified source commit | Source tree |
| --- | --- | --- |
| WolfTrap | `dc14b92bb18f40eb7750f1e099402d37438cc603` | `46533a576554ebccd5a20f1dd4d8f8730280247e` |
| WolfAlibi | `55d7cbd65a6d5ad9b245d37d1f5376e9aac5789b` | `1e3c9124fab0582fcb19532dc94f1756d3b35e7c` |

Both source checkouts were clean for the final cross-repository run. Its
`qualification.json` records these commit/tree identities and SHA-256 hashes
of the exercised runtime and fixture source files. The subsequent preservation
checkpoint changes documentation and retained evidence only. These results
must not be carried forward to later runtime changes without verification.

The WolfAlibi hosted workflow checked out GitHub's PR merge commit
`3b90b5b5052e88328e74a0dadaaa2ad2f22e7fb6`. Its Git tree was independently
fetched and equals the qualified WolfAlibi source tree above. WolfTrap's
independent public qualification checked out its head commit directly.

## Results

| Check | Result | Evidence |
| --- | --- | --- |
| WolfTrap complete local regression suite | 408 run; 0 failures, errors or skips | Retained local log and JSON summary |
| WolfTrap hosted Stage 5.3 regression/evidence workflow | Success; 408 tests and retained preceding-stage checks | [Run 46710322641](https://github.com/Bropdrop/WolfTrap/actions/runs/46710322641) |
| WolfTrap independent public offline qualification | Success; 408 tests, dependency/source/evidence checks and existing synthetic qualifications | [Run 46710322644](https://github.com/Bropdrop/WolfTrap/actions/runs/46710322644) |
| WolfAlibi hosted Python 3.11 | 330 run; 0 failures, errors or skips; synthetic CLI demonstration passed | [Run 46711224522](https://github.com/Bropdrop/WolfAlibi/actions/runs/46711224522) |
| WolfAlibi hosted Python 3.12 | 330 run; 0 failures, errors or skips; synthetic CLI demonstration passed | Same run, separate matrix job |
| Cross-repository native gate export and WolfTrap review | 16/16 checks passed | Public trace, independent local SQL observations, negative controls and source identities retained |
| Separate AI implementation review | Findings repaired and fault probes rerun | `REVIEW.md`; this is not independent human approval |

The original focused WolfAlibi suite passed 60 tests at
`3e945b89d69ca9a11db55d48bb7a0306c741e464`. Its log is retained as chronology.
The oracle compatibility follow-up changed no Gate runtime code; the final
330-test hosted suites include those focused tests plus the six new oracle
regressions. Counts above overlap and must not be added as distinct coverage.

The local environment refused inherited Unix-domain socket operations with
`EPERM`. The hosted suites exercised the socket and scripted terminal tests
successfully. Scripted terminal approval is still not an actual human approval
ceremony, and orchestration unit tests are not a genuine TPM lab run.

## What the 16 cross-repository checks establish

The runner imports the actual WolfAlibi Gate and uses disposable SQLite state.
Upstream owner/verifier assertions are explicitly fabricated signed test
fixtures. Independent SQL queries observe the local counter outside Gate
interpretation, but remain under the same administrative custody.

The run observes:

1. Bounded readiness with no current authorization and an initial zero counter.
2. A forged owner signature rejected before any counter effect.
3. One valid local commit, with its original signed receipt.
4. An exact retry after expiry and grant revocation recovering that same receipt
   without another effect; a new revoked operation is denied.
5. Historical receipt recovery surviving policy revocation.
6. Every exported event and checkpoint signature verifying under a local test
   key retained before execution, separately from the importer's claims.
7. The native trace reviewed consistently, distinguishing two denials, one
   commit and two recoveries, while retaining `UNVERIFIED_IMPORT` in WolfTrap.
8. A removed event producing an inconclusive result.
9. An owner-local out-of-band counter alteration blocking subsequent readiness
   because state no longer agrees with the effect ledger.
10. A declared missing gate flagged by the preflight inventory reviewer.
11. Stable source identities before and after the run.

The detailed artifact contains 16 individual assertions for these grouped
observations. The out-of-band alteration demonstrates detection of a state
mismatch; it does not demonstrate prevention of administrator bypass.

## Failure chronology and corrections

The first full hosted WolfAlibi run at `3e945b8` exposed 20 errors in each
324-test matrix job: the inherited independent human-handoff oracle accepted
only version 1 of the action journal. [The failed run remains available](https://github.com/Bropdrop/WolfAlibi/actions/runs/46710326254).

The repair explicitly accepts action-journal versions 1 and 2, whose projected
counter/operation tables are identical. It preserves unknown-version and wrong
application rejection, read-only SQL, state invariants and separation from Gate
interpretation. Six regression tests were added. Both final hosted matrix jobs
passed after this repair. No failing gate or oracle test was disabled.

Earlier review also exposed an ambiguous commit acknowledgement that could
produce a false denial, and several trace consistency gaps. Their fixes and
regression probes are recorded in `REVIEW.md`.

## Retained evidence and reproduction

Canonical public evidence lives in the WolfTrap research branch:

- [Cross-repository artifacts](https://github.com/Bropdrop/WolfTrap/tree/research/authority-gate-assurance-v1/docs/authority-gate-assurance/evidence/cross-repository)
- [Local unit test logs and summaries](https://github.com/Bropdrop/WolfTrap/tree/research/authority-gate-assurance-v1/docs/authority-gate-assurance/evidence/local-unit-tests)
- [Hosted log excerpts](https://github.com/Bropdrop/WolfTrap/tree/research/authority-gate-assurance-v1/docs/authority-gate-assurance/evidence/hosted-summary)

Each artifact directory contains `SHA256SUMS`. `QUALIFICATION.json` records
source identities, CI jobs, the initial failure and explicit qualification
limits. Retained traces contain public lab keys, signatures, identifiers and
digests; disposable private state is not included.

With reviewed local checkouts of both repositories, reproduce the integration
from the WolfTrap checkout, choosing a new output directory:

```sh
python qualification/authority_gate_assurance/cross_repo.py \
  --wolfalibi-source /absolute/path/to/WolfAlibi \
  --output-dir /absolute/path/to/new-authority-result
```

Run the native full suite on a host that permits the existing socket/terminal
tests with `python -m unittest discover -s tests -v` in WolfAlibi. Run the
WolfTrap suite with `PYTHONPATH=src python -m unittest discover -s tests -v`.
Use each repository's declared dependencies and reviewed source. These are
reproduction instructions, not instructions to repeat optional tests before
moving to the next milestone.

## Qualification boundary

The native gate is still the local `increment_counter` path. This milestone
adds readiness checks, mandatory signed diagnostic records and offline
failure localization. It does not add protected document reads, outbound
transfers, host/network sensors, authenticated caller attribution, complete
path discovery, or a connected Wolftrax incident display.

WolfTrap checks imported consistency and supplied inventory declarations;
it does not authenticate the import's signature or producer. A public key
inside the same trace is not a trust root. Native signatures are verified
separately in the integration test under the retained local fixture key.

The gate, clock, audit head and state share an administrator and rollback
domain. Deleting an audit-only suffix and restoring its earlier local head,
or restoring a complete authentic snapshot, can remain locally consistent.
An externally retained checkpoint and qualified mediation boundary are the
next milestone in `NEXT.md`. Production release remains blocked.
