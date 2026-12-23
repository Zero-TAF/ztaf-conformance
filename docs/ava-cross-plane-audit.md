# AVA Cross-Plane Audit (CR-ZTAF-015)

## Purpose

The audit plane independently verifies that AVA references embedded in decision records resolve to the exact immutable assessment snapshots retained by the evidence plane. This closes the cross-plane evidence path:

`AVA intake → immutable assessment registry → runtime AVA gate → decision record → independent audit`.

## Bundle contract

A deployment bundle continues to carry `evidence_export` for the append-only decision-record chain. When any decision record contains `vulnerability_assessments`, the bundle MUST also carry `assessment_registry_export`, using the export envelope defined by `ztaf-evidence/schemas/ava-registry-export.schema.json`.

The audit:

1. verifies the assessment registry export's artifact hashes, count, last hash and Merkle root;
2. resolves each decision-record AVA reference by exact `ava_id`;
3. compares the decision-record `ava_hash` with the immutable artifact hash;
4. compares assessment state and currency status;
5. verifies that recorded component references are a non-empty subset of the AVA's affected component references; and
6. where the policy declares `vulnerability_assurance.required_components`, verifies that the record binds the component references covered by that AVA and policy version.

Any missing registry export, missing artifact, hash mismatch, state/currency mismatch, component mismatch or invalid registry head fails audit check **A10 / ZT-NM-EVD-8**.

## Temporal semantics

Audit validates the snapshot that a historical decision actually referenced. It does not require that snapshot to remain the registry's currently active assessment. A later AVA supersession or withdrawal does not retroactively invalidate the rooted identity of an earlier decision record. It may trigger re-validation of continued use under the applicable policy and reassessment signals; it does not rewrite historical evidence.

## Separation of concerns

- The AVA remains assessment evidence, not authority or a permission decision.
- The audit verifies linkage and integrity; it does not recalculate or reinterpret OWASP AIVSS or CVSS.
- It does not derive Tough Grades, local vulnerability severity, or Agentic Effect Class from AVA data.
- The registry and decision-record exports remain separate evidence classes with separate integrity heads.
- The reference implementation provides integrity verification, not production assessor authentication, signature validation, durable storage, or source-truth determination.

## Result

The audit report includes `ava_assurance.references_checked` and `ava_assurance.registry_export_verified`. A10 failures contribute to the overall audit verdict and are reported alongside the existing conformance failures.
