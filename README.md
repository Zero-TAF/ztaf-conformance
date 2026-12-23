# ztaf-conformance

The must-fail fixture runner and **ztaf-audit**: a deployment bundle in, a grade card out. Wave 5 also provides executable conformance fixtures for the reference runtime's AVA assurance boundary.

| Field | Value |
|---|---|
| Authority | Reference — normative conformance clauses (ZT-CC): [ztaf-spec](https://github.com/Zero-TAF/ztaf-spec); grade scheme: ADR-ZTAF-0005 |
| Tier | T5 (assurance) |
| Wave | W5 |
| Version | 0.2.0 |
| Status | Active |
| Licence | MIT |

## What this repository owns

- `ztaf_conformance/audit.py` — the audit engine: nine checks over a deployment bundle (policy + claims + fixtures + decision-record evidence export, and (when AVA references are present) assessment registry export), each bound to a ZT-CC clause; grade cards per decision class; cross-plane AVA linkage audit (A10 / ZT-NM-EVD-8); **grade honesty is the spine** — claimed above evidenced is a failure, not a reporting choice (ASM-3).
- `ztaf_conformance/fixtures.py` — the must-fail set (ASM-5): mandate golden vectors, evidence tamper cases, forbidden policy configurations and runtime AVA assurance fixtures. A single MUST-FAIL VIOLATION fails the set.
- `ztaf_conformance/runtime_ava.py` — end-to-end AVA fixtures against `ztaf-reference-harness.DecisionPoint` and the `ztaf-evidence.AssessmentRegistry`: positive immutable-reference binding plus fail-closed controls for missing registry, stale currency, component-version mismatch and hash substitution.
- `ztaf_conformance/audit.py` — A10 verifies that each AVA reference embedded in the decision-record chain resolves to the exact ID/hash/state/currency/component snapshot in a separately exported AVA registry; missing or inconsistent cross-plane evidence fails audit. Historical references are integrity-checked without treating later supersession as retroactive invalidation.
- `ztaf_conformance/cli.py` — `ztaf-audit audit --bundle b.json` and `ztaf-audit fixtures`.
- `tests/` — audit, fixture-runner, grade-honesty and runtime AVA conformance tests.

## AVA conformance boundary

The fixtures verify that a required AVA gate executes after mandate verification and grade sufficiency but before action evaluation, credential issuance and execution. A successful path must record the exact AVA ID and canonical hash with component references, assessment state and currency. Negative controls must deny before the executor is called.

These fixtures do not score vulnerabilities, reinterpret OWASP AIVSS/CVSS results, derive Tough Grades from assessment results, or make AVA a source of authority. The harness consumes source-native assessment evidence; the conformance suite verifies the runtime's handling of that evidence.

## What this repository does not own

- Normative clauses — [ztaf-spec](https://github.com/Zero-TAF/ztaf-spec); the runtime being audited — [ztaf-reference-harness](https://github.com/Zero-TAF/ztaf-reference-harness); the AVA registry — [ztaf-evidence](https://github.com/Zero-TAF/ztaf-evidence); behavioural metrics — [ztaf-evaluation](https://github.com/Zero-TAF/ztaf-evaluation).
- Certification itself: no scheme here certifies anyone; TG-4's third-party attestation is a human process (see `docs/certification-process.md`).

## Running

Run from the Zero-TAF workspace root with the sibling repositories checked out:

```bash
python -m ztaf_conformance.cli fixtures
python -m ztaf_conformance.cli audit --bundle bundle.json
```

Bundle shape: see `tests/test_conformance.py::good_bundle` — it is the Wave 4 harness demo output plus claims and fixture fields. The runtime AVA fixtures require `ztaf-reference-harness`, `ztaf-evidence` and `ztaf-mandate` alongside this repository.
