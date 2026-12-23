# Independent AVA Attestation Audit

**CR-ZTAF-023 reference implementation.** A12 / ZT-NM-EVD-10 independently reproduces signed assessor-provenance verification for historical-trust-bound decision records.

## Required evidence exports

- `evidence_export`: hash-chained decision records carrying AVA provenance and `attestation_hash` references;
- `assessment_registry_export`: exact immutable AVA snapshots;
- `trust_configuration_ledger_export`: integrity-verified historical issuer-trust snapshots;
- `attestation_registry_export`: complete signed envelopes, content-addressed and hash-chained.

## Verification sequence

1. Verify the attestation registry export and exact artifact hash resolution.
2. Verify the AVA registry and resolve the exact AVA ID/hash.
3. Verify the trust ledger and resolve the exact trust fingerprint, snapshot ID and ledger-entry hash.
4. Compare envelope AVA, issuer, key and scope identity with the decision record.
5. Reconstruct the issuer trust configuration from the historical snapshot and call the same cryptographic verifier independently.
6. Fail A12 for missing, ambiguous, substituted, malformed, altered or cryptographically invalid artifacts.

The audit intentionally uses the historical snapshot even if the current trust store has since revoked the key. Historical validity is not current trust or permission for a new action.

## Assurance limits

A12 verifies the signature and its exact evidence bindings. It does not prove the assessor's real-world identity, organisational authority, the truth of the assessment, or trusted signing time. The registry and trust ledger are reference in-memory structures; production retention, authentication, timestamping and external anchoring remain deployment responsibilities.