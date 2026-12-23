"""The ztaf-audit engine: a deployment bundle in, a grade card out."""
from __future__ import annotations

import copy

from ztaf_evidence.store import EvidenceStore
from ztaf_evidence.assessments import AssessmentRegistry, validate_ava
from ztaf_evidence.provenance import TrustConfigurationLedger, IssuerTrustStore, verify_attestation
from ztaf_evidence.attestations import AttestationRegistry
from ztaf_evidence.anchoring import AnchorReceiptLedger, EvidenceAnchorManifest
from ztaf_evidence.retention import EvidenceRetentionPackage
from ztaf_evidence.storage import RetentionAdapterConformance
from ztaf_mandate.constraints import grade_rank

BUNDLE_VERSION = "0.1.0"

CHECKS = [
    ("A1", "ZT-CC-1", "decision classes declared"),
    ("A2", "ZT-CC-4", "class specificity: tool, operation, min_grade, bounds or escalation"),
    ("A3", "ZT-CC-6", "configuration honesty: agent cannot mutate policy"),
    ("A4", "ZT-CC-7", "grade-sufficiency check enabled"),
    ("A5", "ZT-CC-9", "deny-by-default egress/capability posture declared"),
    ("A6", "ZT-CC-11", "evidence chain verifies (append-only, hash-linked)"),
    ("A7", "ZT-CC-12", "independent verification: export head reproduces; receipts at TG-3+"),
    ("A8", "ZT-CC-13", "grade honesty: claimed <= evidenced; grade fixtures passed"),
    ("A9", "ZT-CC-14", "fail-closed wiring declared"),
    ("A10", "ZT-NM-EVD-8", "decision-record AVA references resolve to immutable registry snapshots"),
    ("A11", "ZT-NM-EVD-9", "decision-record provenance resolves to exact historical issuer-trust snapshots"),
    ("A12", "ZT-NM-EVD-10", "signed AVA attestation artifacts independently re-verify against exact historical evidence"),
    ("A13", "ZT-NM-EVD-11", "registry manifests and external anchor receipts verify independently"),
    ("A14", "ZT-NM-EVD-12", "durable evidence package restores with exact hashes and latest external checkpoint"),
    ("A15", "ZT-NM-EVD-13", "provider-backed immutable storage, read-back, replicas and independent latest checkpoint verify"),
]


def _verify_ava_linkage(evidence_export: dict | None, assessment_export: dict | None,
                        policy: dict) -> tuple[list[str], int]:
    """Verify AVA references against an independently exported registry.

    Historical records are checked for identity and integrity, not current admissibility.
    """
    failures: list[str] = []
    records = evidence_export.get("records", []) if evidence_export else []
    references = []
    for index, record in enumerate(records):
        if "vulnerability_assessments" not in record:
            continue
        refs = record.get("vulnerability_assessments")
        if not isinstance(refs, list):
            failures.append(f"record {index}: vulnerability_assessments is not an array")
            continue
        for reference in refs:
            references.append((index, record, reference))
    if not references and assessment_export is None:
        return failures, 0
    if assessment_export is None:
        failures.append("decision records contain AVA references but no assessment_registry_export was supplied")
        return failures, len(references)
    try:
        registry_ok, reason = AssessmentRegistry.verify_export(assessment_export)
    except Exception as exc:
        registry_ok, reason = False, f"registry export could not be verified: {exc}"
    if not registry_ok:
        failures.append(f"assessment registry export fails integrity verification: {reason}")
        return failures, len(references)
    artifacts = assessment_export.get("assessments", [])
    try:
        for artifact in artifacts:
            validate_ava(artifact)
    except Exception as exc:
        failures.append(f"assessment registry contains an invalid AVA artifact: {exc}")
        return failures, len(references)
    by_id = {item.get("ava_id"): item for item in artifacts if isinstance(item, dict)}
    classes = {item.get("id"): item for item in policy.get("decision_classes", [])
               if isinstance(item, dict)}
    for record_index, record, reference in references:
        if not isinstance(reference, dict):
            failures.append(f"record {record_index}: AVA reference is not an object")
            continue
        ava_id = reference.get("ava_id")
        artifact = by_id.get(ava_id)
        if artifact is None:
            failures.append(f"record {record_index}: AVA {ava_id!r} is absent from the registry export")
            continue
        if reference.get("ava_hash") != artifact.get("artifact_hash"):
            failures.append(f"record {record_index}: AVA {ava_id} hash does not match registry snapshot")
        if reference.get("assessment_state") != artifact.get("assessment_state"):
            failures.append(f"record {record_index}: AVA {ava_id} assessment_state does not match snapshot")
        currency = artifact.get("currency", {}).get("status") if isinstance(artifact.get("currency"), dict) else None
        if reference.get("currency_status") != currency:
            failures.append(f"record {record_index}: AVA {ava_id} currency_status does not match snapshot")
        artifact_components = {
            item.get("component_ref") for item in artifact.get("affected_components", [])
            if isinstance(item, dict) and isinstance(item.get("component_ref"), str)
        }
        bound_components = reference.get("component_refs")
        if not isinstance(bound_components, list) or not bound_components:
            failures.append(f"record {record_index}: AVA {ava_id} has no component_refs")
        elif not all(isinstance(item, str) for item in bound_components) or not set(bound_components).issubset(artifact_components):
            failures.append(f"record {record_index}: AVA {ava_id} component_refs exceed affected components")
        decision_class = classes.get(record.get("decision_class"), {})
        assurance = decision_class.get("vulnerability_assurance", {})
        required = assurance.get("required_components", []) if isinstance(assurance, dict) else []
        if required:
            artifact_bindings = {
                (component.get("component_ref"), component.get("version"))
                for component in artifact.get("affected_components", []) if isinstance(component, dict)
            }
            expected = {item.get("component_ref") for item in required
                        if isinstance(item, dict) and (item.get("component_ref"), item.get("version")) in artifact_bindings}
            if not expected:
                failures.append(f"record {record_index}: AVA {ava_id} does not cover any policy-required component/version")
            elif not isinstance(bound_components, list) or not all(isinstance(item, str) for item in bound_components) or set(bound_components) != expected:
                failures.append(f"record {record_index}: AVA {ava_id} component_refs do not match policy-bound components")
    return failures, len(references)


def _verify_historical_trust_linkage(evidence_export: dict | None,
                                     trust_export: dict | None,
                                     policy: dict) -> tuple[list[str], int]:
    """Verify embedded provenance references against exact immutable trust-ledger entries.

    This check validates historical identity and snapshot integrity. It does not
    re-evaluate present-day trust or claim to re-verify a signature without the
    original attestation envelope.
    """
    failures: list[str] = []
    records = evidence_export.get("records", []) if evidence_export else []
    references = []
    classes = {item.get("id"): item for item in policy.get("decision_classes", [])
               if isinstance(item, dict)}
    for index, record in enumerate(records):
        decision_class = classes.get(record.get("decision_class"), {})
        config = decision_class.get("provenance_assurance", {})
        history_required = isinstance(config, dict) and config.get("required", False) and config.get(
            "require_historical_trust_binding", False)
        ava_refs = record.get("vulnerability_assessments", [])
        provenance_refs = record.get("ava_provenance", [])
        if (history_required and ava_refs and not provenance_refs
                and record.get("rule_applied") not in {"POL-AVA-FAIL", "POL-AVA-PROVENANCE-FAIL", "POL-AVA-TRUST-HISTORY-FAIL"}):
            failures.append(f"record {index}: required historical provenance references are absent")
        if provenance_refs is None:
            continue
        if not isinstance(provenance_refs, list):
            failures.append(f"record {index}: ava_provenance is not an array")
            continue
        for reference in provenance_refs:
            if not isinstance(reference, dict):
                failures.append(f"record {index}: AVA provenance reference is not an object")
                continue
            if reference.get("historical_verification_status") == "verified_under_recorded_trust":
                references.append((index, ava_refs, reference))
            elif history_required:
                failures.append(f"record {index}: required historical trust binding is absent from an AVA provenance reference")

    if not references and trust_export is None:
        return failures, 0
    if references and trust_export is None:
        failures.append("decision records contain historical trust references but no trust_configuration_ledger_export was supplied")
        return failures, len(references)
    try:
        valid, reason = TrustConfigurationLedger.verify_export(trust_export)
    except Exception as exc:
        valid, reason = False, f"trust ledger verification raised: {exc}"
    if not valid:
        failures.append(f"trust configuration ledger fails integrity verification: {reason}")
        return failures, len(references)

    entries = trust_export.get("entries", [])
    for record_index, ava_refs, reference in references:
        if not isinstance(reference, dict):
            failures.append(f"record {record_index}: AVA provenance reference is not an object")
            continue
        ava_match = [item for item in ava_refs if isinstance(item, dict)
                     and item.get("ava_id") == reference.get("ava_id")
                     and item.get("ava_hash") == reference.get("ava_hash")]
        if len(ava_match) != 1:
            failures.append(f"record {record_index}: provenance AVA identity does not resolve uniquely to its AVA reference")
        matches = [entry for entry in entries
                   if entry.get("snapshot_hash") == reference.get("trust_configuration_hash")]
        if len(matches) != 1:
            failures.append(f"record {record_index}: trust configuration fingerprint does not resolve to exactly one ledger snapshot")
            continue
        entry = matches[0]
        expected = {
            "trust_snapshot_id": entry.get("snapshot_id"),
            "trust_ledger_entry_hash": entry.get("entry_hash"),
            "trust_snapshot_observed_at": entry.get("observed_at"),
        }
        for field, value in expected.items():
            if reference.get(field) != value:
                failures.append(f"record {record_index}: {field} does not match historical ledger entry")
        if reference.get("historical_verification_status") != "verified_under_recorded_trust":
            failures.append(f"record {record_index}: historical verification status is not verified")
        expected_statuses = {
            "provenance_status": "verified",
            "snapshot_binding": "verified",
            "signature_verification": "verified",
            "issuer_trust": "trusted",
            "scope_authorisation": "authorised",
        }
        for field, value in expected_statuses.items():
            if reference.get(field) != value:
                failures.append(f"record {record_index}: {field} is not {value}")
        snapshot = entry.get("snapshot", {})
        keys = snapshot.get("keys", []) if isinstance(snapshot, dict) else []
        key_matches = [key for key in keys if isinstance(key, dict)
                       and key.get("key_id") == reference.get("key_id")
                       and key.get("issuer_id") == reference.get("issuer_id")]
        if len(key_matches) != 1:
            failures.append(f"record {record_index}: issuer/key identity does not resolve in historical trust snapshot")
        else:
            key = key_matches[0]
            if key.get("status") != "active":
                failures.append(f"record {record_index}: historical trust snapshot did not mark issuer key active")
            if reference.get("assessment_scope") not in key.get("authorised_scopes", []):
                failures.append(f"record {record_index}: assessment scope was not authorised by historical trust snapshot")
    return failures, len(references)



def _verify_attestation_artifacts(evidence_export: dict | None,
                                  assessment_export: dict | None,
                                  trust_export: dict | None,
                                  attestation_export: dict | None) -> tuple[list[str], int]:
    """Resolve every retained envelope; re-verify signatures when historical trust is bound."""
    failures: list[str] = []
    references = []
    records = evidence_export.get("records", []) if evidence_export else []
    for record_index, record in enumerate(records):
        refs = record.get("ava_provenance", [])
        if not isinstance(refs, list):
            continue
        for reference in refs:
            if isinstance(reference, dict):
                references.append((record_index, reference))
    if not references:
        return failures, 0
    if attestation_export is None:
        failures.append("decision records contain signed AVA provenance but no attestation_registry_export was supplied")
        return failures, len(references)
    try:
        valid, reason = AttestationRegistry.verify_export(attestation_export)
    except Exception as exc:
        valid, reason = False, f"attestation registry verification raised: {exc}"
    if not valid:
        failures.append(f"attestation artifact registry fails integrity verification: {reason}")
        return failures, len(references)
    if assessment_export is None:
        failures.append("signed AVA provenance requires assessment_registry_export")
        return failures, len(references)
    try:
        ava_valid, ava_reason = AssessmentRegistry.verify_export(assessment_export)
    except Exception as exc:
        ava_valid, ava_reason = False, f"assessment registry verification raised: {exc}"
    if not ava_valid:
        failures.append(f"assessment registry fails integrity verification for attestation audit: {ava_reason}")
        return failures, len(references)
    try:
        assessment_registry = AssessmentRegistry()
        for artifact in assessment_export.get("assessments", []):
            assessment_registry.submit(artifact)
    except Exception as exc:
        failures.append(f"assessment registry could not be reconstructed: {exc}")
        return failures, len(references)
    artifacts = attestation_export.get("artifacts", [])
    trust_entries = []
    trust_valid = False
    trust_reason = None
    for record_index, reference in references:
        digest = reference.get("attestation_hash")
        matches = [item for item in artifacts if item.get("attestation_hash") == digest]
        if len(matches) != 1:
            failures.append(f"record {record_index}: attestation hash does not resolve to exactly one retained envelope")
            continue
        envelope = matches[0].get("attestation")
        if not isinstance(envelope, dict):
            failures.append(f"record {record_index}: retained attestation envelope is malformed")
            continue
        expected_fields = {
            "ava_id": reference.get("ava_id"), "ava_hash": reference.get("ava_hash"),
            "issuer_id": reference.get("issuer_id"), "key_id": reference.get("key_id"),
            "assessment_scope": reference.get("assessment_scope"),
        }
        if any(envelope.get(field) != value for field, value in expected_fields.items()):
            failures.append(f"record {record_index}: retained envelope identity does not match decision provenance reference")
            continue
        ava = assessment_registry.get(reference.get("ava_id"))
        if ava is None or ava.get("artifact_hash") != reference.get("ava_hash"):
            failures.append(f"record {record_index}: exact AVA snapshot for attestation is absent or mismatched")
            continue
        if reference.get("historical_verification_status") != "verified_under_recorded_trust":
            continue
        if trust_export is None:
            failures.append(f"record {record_index}: historical provenance has no trust_configuration_ledger_export")
            continue
        if not trust_valid:
            try:
                trust_valid, trust_reason = TrustConfigurationLedger.verify_export(trust_export)
            except Exception as exc:
                trust_valid, trust_reason = False, f"trust ledger verification raised: {exc}"
            if not trust_valid:
                failures.append(f"trust configuration ledger fails integrity verification for attestation audit: {trust_reason}")
                continue
            trust_entries = trust_export.get("entries", [])
        trust_matches = [entry for entry in trust_entries
                         if entry.get("snapshot_hash") == reference.get("trust_configuration_hash")
                         and entry.get("snapshot_id") == reference.get("trust_snapshot_id")
                         and entry.get("entry_hash") == reference.get("trust_ledger_entry_hash")]
        if len(trust_matches) != 1:
            failures.append(f"record {record_index}: attestation cannot resolve its exact historical trust snapshot")
            continue
        snapshot = trust_matches[0].get("snapshot", {})
        trust_store = IssuerTrustStore()
        try:
            for key in snapshot.get("keys", []):
                trust_store.register_key(
                    key_id=key["key_id"], issuer_id=key["issuer_id"],
                    public_key=key["public_key"], valid_from=key["valid_from"],
                    valid_until=key["valid_until"], authorised_scopes=key["authorised_scopes"],
                    status=key["status"],
                )
            result = verify_attestation(assessment_registry, trust_store, envelope)
        except Exception as exc:
            failures.append(f"record {record_index}: independent Ed25519 provenance verification failed: {exc}")
            continue
        if result.get("trust_configuration_hash") != reference.get("trust_configuration_hash"):
            failures.append(f"record {record_index}: independently verified trust fingerprint differs from decision record")
        if result.get("ava_hash") != reference.get("ava_hash"):
            failures.append(f"record {record_index}: independently verified AVA hash differs from decision record")
    return failures, len(references)


def _verify_external_anchoring(bundle: dict, receipt_verifiers: dict | None) -> tuple[list[str], int]:
    failures: list[str] = []
    manifest = bundle.get("evidence_anchor_manifest")
    receipt_export = bundle.get("anchor_receipt_ledger_export")
    if manifest is None and receipt_export is None:
        return failures, 0
    assessment = bundle.get("assessment_registry_export")
    attestation = bundle.get("attestation_registry_export")
    trust = bundle.get("trust_configuration_ledger_export")
    if manifest is None or assessment is None or attestation is None or trust is None:
        failures.append("anchoring requires evidence_anchor_manifest and all three registry exports")
        return failures, 0
    valid, reason = EvidenceAnchorManifest.verify(
        manifest, assessment_registry_export=assessment,
        attestation_registry_export=attestation,
        trust_configuration_ledger_export=trust)
    if not valid:
        failures.append(f"evidence anchor manifest verification failed: {reason}")
        return failures, 0
    if receipt_export is None:
        failures.append("evidence anchor manifest has no anchor_receipt_ledger_export")
        return failures, 0
    try:
        valid, reason = AnchorReceiptLedger.verify_export(receipt_export)
    except Exception as exc:
        valid, reason = False, f"receipt ledger verification raised: {exc}"
    if not valid:
        failures.append(f"anchor receipt ledger integrity verification failed: {reason}")
        return failures, 0
    entries = receipt_export.get("entries", [])
    if not entries:
        failures.append("anchor receipt ledger contains no external receipt")
        return failures, 0
    verifiers = receipt_verifiers or {}
    for index, entry in enumerate(entries):
        if entry.get("manifest_hash") != manifest.get("manifest_hash"):
            failures.append(f"anchor receipt {index} does not bind the supplied evidence manifest")
            continue
        verifier = verifiers.get(entry.get("provider_id"))
        if not callable(verifier):
            failures.append(f"anchor receipt {index} has no configured provider-specific verifier")
            continue
        evidence = {key: entry[key] for key in
                    ("manifest_hash", "provider_id", "statement_ref", "receipt", "receipt_hash")}
        try:
            verified, detail = verifier(copy.deepcopy(evidence))
        except Exception as exc:
            verified, detail = False, f"provider verifier raised: {exc}"
        if verified is not True:
            failures.append(f"anchor receipt {index} provider verification failed: {detail or 'unspecified failure'}")
    return failures, len(entries)



def _verify_retention_package(bundle: dict, checkpoint_hash: str | None) -> tuple[list[str], int]:
    package = bundle.get("evidence_retention_package")
    if package is None and checkpoint_hash is None:
        return [], 0
    if package is None:
        return ["retention checkpoint supplied without an evidence_retention_package"], 0
    if checkpoint_hash is None:
        return ["retention package supplied without an independently obtained latest checkpoint hash"], 0
    try:
        valid, reason = EvidenceRetentionPackage.verify(
            package, expected_package_hash=checkpoint_hash
        )
    except Exception as exc:
        valid, reason = False, f"retention verification raised: {exc}"
    if not valid:
        return [f"evidence retention recovery verification failed: {reason}"], 0
    return [], len(package.get("artifacts", {}))
}



def _verify_retention_operations(bundle: dict, storage_receipt_verifiers: dict | None,
                                 replica_receipt_verifiers: dict | None,
                                 checkpoint_verifiers: dict | None) -> tuple[list[str], bool]:
    record = bundle.get("retention_operation_record")
    if record is None:
        if any(value is not None for value in (
            storage_receipt_verifiers, replica_receipt_verifiers, checkpoint_verifiers
        )):
            return ["provider verifiers supplied without a retention_operation_record"], False
        return [], False
    package = bundle.get("evidence_retention_package")
    if package is None:
        return ["retention_operation_record supplied without evidence_retention_package"], False
    minimum_replicas = bundle.get("retention_minimum_replicas")
    if not isinstance(minimum_replicas, int) or isinstance(minimum_replicas, bool) or minimum_replicas < 0:
        return ["retention_minimum_replicas must be explicitly declared as a non-negative integer"], False
    try:
        valid, reason = RetentionAdapterConformance.verify_record(
            record=record, package=package,
            storage_receipt_verifiers=storage_receipt_verifiers or {},
            replica_receipt_verifiers=replica_receipt_verifiers or {},
            checkpoint_verifiers=checkpoint_verifiers or {},
            minimum_replicas=minimum_replicas,
        )
    except Exception as exc:
        valid, reason = False, f"verification raised: {exc}"
    return ([] if valid else [f"operational retention verification failed: {reason}"], valid)


def audit(bundle: dict, *, receipt_verifiers: dict | None = None, retention_checkpoint_hash: str | None = None, storage_receipt_verifiers: dict | None = None, replica_receipt_verifiers: dict | None = None, checkpoint_verifiers: dict | None = None) -> dict:
    if bundle.get("zt_bundle_version") != BUNDLE_VERSION:
        raise ValueError(f"bundle version must be {BUNDLE_VERSION}")
    policy = bundle["policy"]
    claims = bundle.get("claims", {})
    fixtures = bundle.get("fixtures_passed", {})
    export = bundle.get("evidence_export")
    failures: list[dict] = []
    warnings: list[str] = []
    cards: list[dict] = []

    classes = {c["id"]: c for c in policy.get("decision_classes", [])}
    if not classes:
        failures.append({"audit": "A1", "clause": "ZT-CC-1", "detail": "no decision classes declared"})
    for cid, c in classes.items():
        specific = all(c.get(k) for k in ("tool", "operation")) and c.get("min_grade") and (c.get("parameter_bounds") or c.get("escalation"))
        if not specific:
            failures.append({"audit": "A2", "clause": "ZT-CC-4", "detail": f"class {cid} not specific"})
    if policy.get("agent_can_mutate_policy", False):
        failures.append({"audit": "A3", "clause": "ZT-CC-6", "detail": "agent_can_mutate_policy is true"})
    if not policy.get("grade_sufficiency_enabled", False):
        failures.append({"audit": "A4", "clause": "ZT-CC-7", "detail": "grade sufficiency disabled"})
    if not (policy.get("fail_closed_wiring") and policy.get("deny_by_default")):
        failures.append({"audit": "A9", "clause": "ZT-CC-14", "detail": "fail-closed wiring incomplete"})
    if not policy.get("deny_by_default"):
        failures.append({"audit": "A5", "clause": "ZT-CC-9", "detail": "not deny-by-default"})

    head_ok = False
    receipts_seen = 0
    if export:
        head_ok, reason = EvidenceStore.verify_export(export)
        if not head_ok:
            failures.append({"audit": "A6", "clause": "ZT-CC-11", "detail": f"evidence chain fails: {reason}"})
        records = export.get("records", [])
        receipts_seen = sum(1 for r in records if r.get("transparency"))
        top_claim = max((grade_rank(g) for g in claims.values()), default=0)
        if top_claim >= grade_rank("TG-3") and receipts_seen == 0:
            failures.append({"audit": "A7", "clause": "ZT-CC-12", "detail": "TG-3+ claimed but no transparency receipts in records"})
    else:
        warnings.append("no evidence export in bundle: A6/A7 not checkable (report as unproven)")

    ava_failures, ava_references_checked = _verify_ava_linkage(export, bundle.get("assessment_registry_export"), policy)
    for detail in ava_failures:
        failures.append({"audit": "A10", "clause": "ZT-NM-EVD-8", "detail": detail})
    trust_failures, trust_references_checked = _verify_historical_trust_linkage(
        export, bundle.get("trust_configuration_ledger_export"), policy
    )
    for detail in trust_failures:
        failures.append({"audit": "A11", "clause": "ZT-NM-EVD-9", "detail": detail})

    attestation_failures, attestation_references_checked = _verify_attestation_artifacts(
        export, bundle.get("assessment_registry_export"),
        bundle.get("trust_configuration_ledger_export"),
        bundle.get("attestation_registry_export"),
    )
    for detail in attestation_failures:
        failures.append({"audit": "A12", "clause": "ZT-NM-EVD-10", "detail": detail})

    anchor_failures, anchor_receipts_checked = _verify_external_anchoring(bundle, receipt_verifiers)
    for detail in anchor_failures:
        failures.append({"audit": "A13", "clause": "ZT-NM-EVD-11", "detail": detail})

    retention_failures, retention_artifacts_checked = _verify_retention_package(
        bundle, retention_checkpoint_hash
    )
    for detail in retention_failures:
        failures.append({"audit": "A14", "clause": "ZT-NM-EVD-12", "detail": detail})

    operation_failures, retention_operation_verified = _verify_retention_operations(
        bundle, storage_receipt_verifiers, replica_receipt_verifiers, checkpoint_verifiers
    )
    for detail in operation_failures:
        failures.append({"audit": "A15", "clause": "ZT-NM-EVD-13", "detail": detail})

    register = policy.get("grade_register", {})
    for cid, claimed in claims.items():
        evidenced = register.get(cid)
        class_fail = []
        if evidenced is None:
            class_fail.append("no evidenced grade in register")
        elif grade_rank(claimed) > grade_rank(evidenced):
            class_fail.append(f"claimed {claimed} > evidenced {evidenced}")
        needed = grade_rank(claimed)
        for grade, passed in fixtures.items():
            if grade_rank(grade) <= needed and not passed:
                class_fail.append(f"grade-{grade} must-fail fixtures not passed")
        if class_fail:
            failures.append({"audit": "A8", "clause": "ZT-CC-13", "detail": f"class {cid}: " + "; ".join(class_fail)})
        cards.append({"decision_class": cid, "claimed": claimed, "evidenced": evidenced,
                      "verdict": "pass" if not class_fail else "fail", "failing": class_fail})

    if fixtures.get("TG-2") and "certified" not in bundle.get("fixture_provenance", "certified"):
        warnings.append("fixture provenance: programmes self-passing fixtures below TG-3 should self-assess one grade lower until ztaf-conformance certifies the set (ASM-5)")
    verdict = "pass" if not failures else "fail"
    return {
        "zt_audit_version": "0.1.0", "deployment": bundle.get("deployment", {}),
        "verdict": verdict, "grade_cards": cards, "failures": failures, "warnings": warnings,
        "checks_run": [{"audit": a, "clause": c, "check": d,
                        "result": ("not_applicable" if a == "A15"
                                   and bundle.get("retention_operation_record") is None
                                   and not any((storage_receipt_verifiers, replica_receipt_verifiers, checkpoint_verifiers))
                                   else _result(a, failures))}
                       for a, c, d in CHECKS],
        "evidence": {"records": len(export.get("records", [])) if export else 0,
                     "head_verified": head_ok, "receipts": receipts_seen},
        "ava_assurance": {"references_checked": ava_references_checked,
                          "registry_export_verified": (bundle.get("assessment_registry_export") is not None
                                                       and not any(f["audit"] == "A10" for f in failures))},
        "provenance_assurance": {"historical_trust_references_checked": trust_references_checked,
                                 "trust_ledger_export_verified": (bundle.get("trust_configuration_ledger_export") is not None
                                                                  and not any(f["audit"] == "A11" for f in failures)),
                                 "attestation_artifacts_checked": attestation_references_checked,
                                 "attestation_registry_export_verified": (bundle.get("attestation_registry_export") is not None
                                                                          and not any(f["audit"] == "A12" for f in failures))},
        "operational_retention": {"status": ("verified" if retention_operation_verified else
                                                   "failed" if any(f["audit"] == "A15" for f in failures)
                                                   else "not_assessed"),
                                  "operation_record_verified": retention_operation_verified,
                                  "replicas_verified": (len(bundle.get("retention_operation_record", {}).get("replicas", [])) if retention_operation_verified else 0),
                                  "provider_receipt_verification_configured": bool(storage_receipt_verifiers and replica_receipt_verifiers and checkpoint_verifiers)},
        "durable_retention": {"artifacts_checked": retention_artifacts_checked,
                              "package_verified": (bundle.get("evidence_retention_package") is not None
                                                   and not any(f["audit"] == "A14" for f in failures)),
                              "independent_checkpoint_supplied": retention_checkpoint_hash is not None},
        "external_anchoring": {"receipts_checked": anchor_receipts_checked,
                               "manifest_verified": (bundle.get("evidence_anchor_manifest") is not None
                                                     and not any(f["audit"] == "A13" for f in failures)),
                               "receipt_ledger_verified": (bundle.get("anchor_receipt_ledger_export") is not None
                                                           and not any(f["audit"] == "A13" for f in failures))},
        "claim": "Claims beyond evidence are conformance failures, not reporting choices (ASM-3).",
    }


def _result(audit_id: str, failures: list[dict]) -> str:
    return "fail" if any(f["audit"] == audit_id for f in failures) else "pass"


def render(report: dict) -> str:
    lines = []
    dep = report.get("deployment", {})
    lines.append(f"ztaf-audit — {dep.get('name', 'deployment')} ({dep.get('topology', 'topology undeclared')})")
    lines.append(f"verdict: {report['verdict'].upper()}")
    for card in report["grade_cards"]:
        lines.append(f"  {card['decision_class']}: claimed {card['claimed']} / evidenced {card['evidenced']} -> {card['verdict']}"
                     + (f"  [{'; '.join(card['failing'])}]" if card["failing"] else ""))
    for failure in report["failures"]:
        lines.append(f"  FAIL {failure['audit']} {failure['clause']}: {failure['detail']}")
    for warning in report["warnings"]:
        lines.append(f"  note {warning}")
    ev = report["evidence"]
    lines.append(f"evidence: {ev['records']} records, head {'verified' if ev['head_verified'] else 'NOT verified'}, {ev['receipts']} anchored")
    lines.append(report["claim"])
    return "\n".join(lines)
