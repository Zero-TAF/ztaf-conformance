# Durable Evidence Recovery Audit

**A14 / ZT-NM-EVD-12.** The audit engine verifies a supplied `evidence_retention_package` using the registry-specific verifiers in `ztaf-evidence`. A package presented for A14 must also be accompanied by `retention_checkpoint_hash`, supplied separately to `audit(...)` from the deployment's independently protected latest-checkpoint source.

A14 fails when:
- the package is missing while a checkpoint is supplied;
- the package is supplied without an independent checkpoint;
- package or per-artifact hashes do not match;
- an included registry export fails its own integrity verification; or
- the package hash differs from the independently supplied latest checkpoint.

The checkpoint value is deliberately not taken from the package itself. A14 verifies equality to the supplied checkpoint but does not query a transparency service, prove that the checkpoint source is authoritative, or certify storage immutability, object-lock, replication, read-after-write or availability. Those are deployment adapter and operational assurance responsibilities.

A self-consistent older package remains a valid historical snapshot. It fails the current-state A14 check only when the independent latest checkpoint identifies a different package hash.
