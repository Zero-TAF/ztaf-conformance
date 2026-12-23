# Independent Evidence Registry Anchoring Audit

**CR-ZTAF-024 reference implementation.** A13 / ZT-NM-EVD-11 verifies that a canonical manifest binds the exact AVA, attestation and issuer-trust registry exports, and that retained external receipts are independently rechecked by a configured provider adapter.

## Bundle inputs

- `assessment_registry_export`
- `attestation_registry_export`
- `trust_configuration_ledger_export`
- `evidence_anchor_manifest`
- `anchor_receipt_ledger_export`

The auditor rebuilds the manifest from the supplied registry exports, verifies the receipt-ledger hash chain, checks that each receipt names the manifest hash, and invokes the configured provider verifier selected by `provider_id`. A missing provider verifier or failed proof is a conformance failure.

## Provider verifier contract

The audit function accepts `receipt_verifiers`, a mapping from provider identifier to a callable. The callable receives a defensive copy of the receipt evidence and returns `(True, None)` only after verifying the provider's authenticated statement identity, manifest digest, inclusion/registration proof and timestamp policy. A generic receipt hash or a ledger field stating `verified` is not sufficient.

## Time and retention boundary

The audit does not treat manifest creation time or trust-ledger observation time as trusted time. Provider adapters must validate authenticated service time under an explicit freshness policy. The reference implementation does not implement a concrete SCITT or RFC 3161 protocol adapter.

The manifest and receipt ledger are in-memory reference structures. Durable object storage, replication, WORM/object-lock controls, recovery, provider availability and long-term receipt validation remain deployment responsibilities. External anchoring does not replace retention of the full exports.
