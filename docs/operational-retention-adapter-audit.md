# Operational Retention Adapter Audit

**A15 / ZT-NM-EVD-13.** A15 verifies a CR-026 `retention_operation_record` against the exact `evidence_retention_package` in the deployment bundle.

The caller supplies three provider-specific verifier maps to `audit()`:
- `storage_receipt_verifiers`, keyed by storage provider ID;
- `replica_receipt_verifiers`, keyed by storage provider ID;
- `checkpoint_verifiers`, keyed by independent checkpoint provider ID.

A15 verifies the operation-record hash, package hash binding, primary read-back hash, declared replica hashes, provider receipt signatures/bindings and independent checkpoint receipt. The configured verifiers must enforce the provider trust policy and validate the semantic claims in each receipt, not merely accept a well-formed receipt object.

A15 fails closed if the operation record is supplied without the exact package, a required provider verifier is missing, a receipt fails, or the record is altered. The audit does not contact providers at audit time. The operational runner performs the live write/read-back/replica/checkpoint operations; the audit independently verifies the retained operation evidence and provider receipts.

The CLI does not load arbitrary executable provider verifier plugins. A15 is currently exposed through the Python API so callers must explicitly inject trusted verifier implementations. The reference tests use fixture providers and test receipts only; they are not evidence of production cloud-provider conformance.
