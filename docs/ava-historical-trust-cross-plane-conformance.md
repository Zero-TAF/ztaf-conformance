# AVA historical issuer-trust cross-plane conformance

**Change:** CR-ZTAF-021  
**Audit control:** A11 / ZT-NM-EVD-9

## Purpose

Prove that the historical issuer-trust configuration used to admit a signed AVA assessor attestation is bound to the resulting runtime decision record and can be independently checked after the issuer key is subsequently revoked.

## Conformance path

1. Register an issuer Ed25519 public key in the explicit trust store.
2. Append the active trust configuration to the append-only trust ledger.
3. Sign an attestation bound to the exact AVA identifier and canonical artifact hash.
4. Execute the reference decision path with historical trust binding required by operator policy.
5. Confirm the decision record embeds the AVA provenance reference, trust configuration fingerprint, snapshot ID, ledger entry hash and observation assertion.
6. Revoke the key and append a distinct trust snapshot.
7. Confirm a new runtime admission is denied while the earlier decision record retains its original trust reference.
8. Independently audit the earlier record against the complete trust-ledger export.

## A11 audit requirements

A11 verifies ledger integrity, exact fingerprint resolution, snapshot ID, ledger-entry hash, observation assertion, historical verification status, AVA ID/hash association, issuer/key identity, active status in the historical snapshot and authorised assessment scope.

A11 does not test whether the key is active now. That is a runtime admission concern. Nor does it claim to re-verify the Ed25519 signature: the current decision record stores the attestation-envelope hash and provenance outcomes, not the signed envelope itself. Signature verification is exercised by the live runtime fixture.

## Negative controls

- Missing trust ledger at runtime.
- Tampered ledger history at runtime and audit.
- Trust fingerprint that resolves to no ledger snapshot.
- Missing ledger export during independent audit.
- Substituted snapshot identifier in a decision record.
- Later key revocation followed by a new admission attempt.

## Boundary

The ledger is an integrity-protected record of trust configuration snapshots, not an external trusted timestamping or issuer-identity service. Durable storage, secure administration, authenticated ledger distribution and external anchoring remain deployment responsibilities. A11 is evidence conformance; it does not alter mandate, grade, AVA scoring or runtime authority semantics.
