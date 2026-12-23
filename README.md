# ztaf-conformance

The must-fail fixture runner and **ztaf-audit**: a deployment bundle in, a grade card out. Wave 5 provides executable conformance fixtures for the reference runtime's AVA assurance and assessor-provenance boundaries.

| Field | Value |
|---|---|
| Authority | Reference — normative conformance clauses (ZT-CC): [ztaf-spec](https://github.com/Zero-TAF/ztaf-spec); grade scheme: ADR-ZTAF-0005 |
| Tier | T5 (assurance) |
| Wave | W5 |
| Version | 0.3.0 |
| Status | Active |
| Licence | MIT |

## What this repository owns

- `ztaf_conformance/audit.py` — audit engine for deployment bundles, grade honesty and cross-plane evidence linkage.
- `ztaf_conformance/fixtures.py` — must-fail fixture runner (ASM-5), including mandate, evidence, policy, runtime AVA and historical provenance controls.
- `ztaf_conformance/runtime_ava.py` — end-to-end AVA fixtures against the reference `DecisionPoint` and `AssessmentRegistry`.
- `ztaf_conformance/runtime_provenance.py` — signed assessor provenance and historical issuer-trust fixtures against the actual reference runtime, trust store and append-only trust ledger.
- `tests/` — audit, fixture-runner, grade-honesty, AVA and historical-trust conformance tests.

## AVA and provenance conformance boundary

The runtime fixtures verify that AVA admission and signed assessor-provenance verification occur before action evaluation, credential issuance and execution. A successful decision record binds the exact AVA ID/hash and a separate provenance reference.

Historical-trust conformance adds a further chain:

`AVA snapshot → signed assessor attestation → issuer trust snapshot → trust-ledger entry → runtime admission → immutable decision record → independent audit`

A11 / ZT-NM-EVD-9 verifies the decision record's embedded historical trust fingerprint, snapshot identifier, ledger-entry hash, observation assertion, issuer/key identity and scope against an independently supplied, integrity-verified trust-ledger export. It verifies the historical snapshot as recorded; it does not require the key to remain active in the current trust store. A later revocation blocks new runtime admission but does not rewrite the earlier decision record.

The audit verifies the trust-ledger linkage and the recorded historical trust configuration. It does **not** re-verify the original Ed25519 signature because the runtime decision record retains an attestation-envelope hash, not the complete signed envelope. The ledger's `observed_at` remains a caller assertion, not a trusted timestamp.

These fixtures do not score vulnerabilities, reinterpret OWASP AIVSS/CVSS results, derive Tough Grades from assessment results, or make AVA/provenance a source of authority or an automatic permit/deny rule. The operator's separately configured policy remains authoritative.

## What this repository does not own

- Normative clauses — [ztaf-spec](https://github.com/Zero-TAF/ztaf-spec); runtime — [ztaf-reference-harness](https://github.com/Zero-TAF/ztaf-reference-harness); AVA registry and trust ledger — [ztaf-evidence](https://github.com/Zero-TAF/ztaf-evidence); behavioural metrics — [ztaf-evaluation](https://github.com/Zero-TAF/ztaf-evaluation).
- Certification itself: no scheme here certifies anyone; TG-4 third-party attestation remains a human process (see `docs/certification-process.md`).

## Running

Run from the Zero-TAF workspace root with sibling repositories checked out:

```bash
python -m ztaf_conformance.cli fixtures
python -m ztaf_conformance.cli audit --bundle bundle.json
```

Bundle shape: see `tests/test_conformance.py::good_bundle`. Historical trust audits additionally require `trust_configuration_ledger_export` whenever decision records carry historical provenance references.
