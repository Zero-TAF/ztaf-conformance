# ztaf-conformance

The must-fail fixture runner and **ztaf-audit**: a deployment bundle in, a grade card out. Wave 5 provides executable conformance fixtures for AVA/provenance assurance, evidence anchoring, durable recovery and operational retention adapter boundaries.

| Field | Value |
|---|---|
| Authority | Reference — normative conformance clauses (ZT-CC): [ztaf-spec](https://github.com/Zero-TAF/ztaf-spec); grade scheme: ADR-ZTAF-0005 |
| Tier | T5 (assurance) |
| Wave | W5 |
| Version | 0.7.0 |
| Status | Active |
| Licence | MIT |

## What this repository owns

- `ztaf_conformance/audit.py` — audit engine for deployment bundles, grade honesty and cross-plane evidence linkage, including independent Ed25519 re-verification of retained signed AVA attestations (A12 / ZT-NM-EVD-10) and provider-verified registry anchoring (A13 / ZT-NM-EVD-11), and durable evidence recovery with external checkpoint comparison (A14 / ZT-NM-EVD-12).
- `docs/operational-retention-adapter-audit.md` — A15 independent verification of provider-backed immutable retention, read-back, replica and latest-checkpoint receipts.
- `docs/durable-evidence-recovery-audit.md` — A14 checkpoint requirements, rollback semantics and the limits of the independent recovery audit.
- `ztaf_conformance/fixtures.py` — must-fail fixture runner (ASM-5), including mandate, evidence, policy, runtime AVA and historical provenance controls.
- `ztaf_conformance/runtime_ava.py` — end-to-end AVA fixtures against the reference `DecisionPoint` and `AssessmentRegistry`.
- `ztaf_conformance/runtime_provenance.py` — signed assessor provenance and historical issuer-trust fixtures against the actual reference runtime, trust store and append-only trust ledger.
- `tests/` — audit, fixture-runner, grade-honesty, AVA, historical-trust, independent signed-attestation and external anchoring verification A14 durable recovery/checkpoint tests, and A15 provider-receipt/operational retention tests.

## AVA and provenance conformance boundary

The runtime fixtures verify that AVA admission and signed assessor-provenance verification occur before action evaluation, credential issuance and execution. A successful decision record binds the exact AVA ID/hash and a separate provenance reference.

Historical-trust conformance adds a further chain:

`AVA snapshot → signed assessor attestation → issuer trust snapshot → trust-ledger entry → runtime admission → immutable decision record → independent audit`

A11 / ZT-NM-EVD-9 verifies the decision record's embedded historical trust fingerprint, snapshot identifier, ledger-entry hash, observation assertion, issuer/key identity and scope against an independently supplied, integrity-verified trust-ledger export. A12 / ZT-NM-EVD-10 resolves the complete signed envelope by its exact `attestation_hash` from a separately supplied, integrity-verified attestation registry, then independently verifies its Ed25519 signature against the exact AVA snapshot and historical issuer-trust snapshot. It verifies the historical snapshot as recorded; it does not require the key to remain active in the current trust store. A later revocation blocks new runtime admission but does not rewrite the earlier decision record.

The audit verifies the trust-ledger linkage and reproduces the original Ed25519 signature verification using the separately retained signed envelope. It uses the recorded historical trust snapshot, not the current trust store. The ledger's `observed_at` remains a caller assertion, not a trusted timestamp.

These fixtures do not score vulnerabilities, reinterpret OWASP AIVSS/CVSS results, derive Tough Grades from assessment results, or make AVA/provenance a source of authority or an automatic permit/deny rule. The operator's separately configured policy remains authoritative.

## What this repository does not own

- Normative clauses — [ztaf-spec](https://github.com/Zero-TAF/ztaf-spec); runtime — [ztaf-reference-harness](https://github.com/Zero-TAF/ztaf-reference-harness); AVA registry and trust ledger — [ztaf-evidence](https://github.com/Zero-TAF/ztaf-evidence); behavioural metrics — [ztaf-evaluation](https://github.com/Zero-TAF/ztaf-evaluation).
- Certification itself: no scheme here certifies anyone; TG-4 third-party attestation remains a human process (see `docs/certification-process.md`).

## Running

Run from the Zero-TAF workspace root with sibling repositories checked out:

```bash
python -m ztaf_conformance.cli fixtures
python -m ztaf_conformance.cli audit --bundle bundle.json --retention-checkpoint-hash zt-sha256:<latest-package-hash>
```

Bundle shape: see `tests/test_conformance.py::good_bundle`. Decision records carrying any `ava_provenance` references require `attestation_registry_export`; historical-trust-bound references additionally require `trust_configuration_ledger_export` for independent Ed25519 re-verification. A13 anchoring audits require the three registry exports, canonical manifest, receipt ledger and a configured provider verifier mapping. A14 recovery audits additionally require the latest package hash supplied independently with `--retention-checkpoint-hash`. A15 is exposed through the Python `audit()` API with provider-specific storage, replica and checkpoint verifier mappings; it deliberately fails closed when a retention operation record is supplied without those verifiers.
