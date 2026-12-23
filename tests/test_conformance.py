"""Conformance audit + fixture runner tests (run from repo root)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for sibling in ("ztaf-mandate", "ztaf-evidence", "ztaf-reference-harness"):
    p = ROOT.parent / sibling
    if p.exists():
        sys.path.insert(0, str(p))
sys.path.insert(0, str(ROOT))

from ztaf_conformance.audit import audit, render  # noqa: E402
from ztaf_conformance.fixtures import run_all  # noqa: E402
from ztaf_evidence.store import EvidenceStore  # noqa: E402
from ztaf_evidence.assessments import AssessmentRegistry  # noqa: E402
from ztaf_evidence.attestations import AttestationRegistry, attestation_content_hash  # noqa: E402


def good_policy():
    return {
        "zt_policy_version": "0.1.0",
        "decision_classes": [{
            "id": "refund-agent-42.payments-api.refund", "tool": "payments-api",
            "operation": "refund", "min_grade": "TG-2",
            "parameter_bounds": [{"field": "amount", "op": "max", "bound": 500}],
            "escalation": {"field": "amount", "op": "max", "bound": 200},
            "vulnerability_assurance": {"required": True, "required_components": [
                {"component_ref": "urn:zt:agent:refund-agent-42", "version": "1.0.0"}]},
        }],
        "grade_register": {"refund-agent-42.payments-api.refund": "TG-2"},
        "deny_by_default": True, "agent_can_mutate_policy": False,
        "grade_sufficiency_enabled": True, "fail_closed_wiring": True,
    }


def make_export():
    store = EvidenceStore()
    for i, decision in enumerate(("permit", "escalate", "deny"), 1):
        rec = {"zt_record_version": "0.1.0", "record_id": f"rec-{i}",
               "timestamp": "2026-11-24T00:00:00Z", "task_identity": f"task-{i}",
               "mandate_id": "ZT-MND-A", "mandate_hash": "zt-sha256:" + "ab" * 32,
               "decision_class": "refund-agent-42.payments-api.refund",
               "action": {"tool": "payments-api", "operation": "refund",
                          "parameters_hash": "zt-sha256:" + "cd" * 32},
               "rule_applied": "POL-1", "decision": decision,
               "required_grade": "TG-2", "evidenced_grade": "TG-2"}
        if decision == "escalate":
            rec["evidence_bundle_hash"] = "zt-sha256:" + "bd" * 32
        store.append(rec)
    return store.export()


def good_bundle(**over):
    bundle = {
        "zt_bundle_version": "0.1.0",
        "deployment": {"name": "refund-desk-demo", "topology": "T1-harness-embedded"},
        "policy": good_policy(),
        "claims": {"refund-agent-42.payments-api.refund": "TG-2"},
        "fixtures_passed": {"TG-2": True},
        "fixture_provenance": "certified",
        "evidence_export": make_export(),
    }
    bundle.update(over)
    return bundle


class TestAudit(unittest.TestCase):
    def test_compliant_bundle_passes_at_tg2(self):
        report = audit(good_bundle())
        self.assertEqual(report["verdict"], "pass", json.dumps(report["failures"], indent=2))
        self.assertEqual(report["grade_cards"][0]["verdict"], "pass")

    def test_grade_inflation_fails_cc13(self):
        report = audit(good_bundle(claims={"refund-agent-42.payments-api.refund": "TG-3"}))
        self.assertEqual(report["verdict"], "fail")
        self.assertTrue(any(f["clause"] == "ZT-CC-13" for f in report["failures"]))

    def test_tg3_claim_without_receipts_fails_cc12(self):
        report = audit(good_bundle(
            claims={"refund-agent-42.payments-api.refund": "TG-3"},
            policy={**good_policy(), "grade_register":
                    {"refund-agent-42.payments-api.refund": "TG-3"}}))
        self.assertTrue(any(f["clause"] == "ZT-CC-12" for f in report["failures"]))

    def test_unpassed_fixtures_fail_cc13(self):
        report = audit(good_bundle(fixtures_passed={"TG-2": False}))
        self.assertEqual(report["verdict"], "fail")
        self.assertTrue(any(f["clause"] == "ZT-CC-13" for f in report["failures"]))

    def test_tampered_evidence_fails_cc11(self):
        bundle = good_bundle()
        bundle["evidence_export"]["records"][0]["decision"] = "approve"
        report = audit(bundle)
        self.assertTrue(any(f["clause"] == "ZT-CC-11" for f in report["failures"]))

    def test_render_is_human_readable(self):
        text = render(audit(good_bundle()))
        self.assertIn("verdict: PASS", text)
        self.assertIn("Claims beyond evidence", text)


def make_ava_registry_export():
    artifact = {
        "zt_ava_version": "0.1.0", "ava_id": "AVA-AUDIT-001",
        "lifecycle_status": "active", "assessment_state": "complete",
        "vulnerability": {"vulnerability_id": "VULN-AUDIT-001",
                          "description": "Audit linkage fixture.",
                          "exploit_path": {"description": "Untrusted input reaches a privileged action."}},
        "affected_components": [{"component_ref": "urn:zt:agent:refund-agent-42",
                                 "component_type": "agent", "version": "1.0.0"}],
        "method_assessments": [{"method_id": "OWASP-AIVSS", "method_version": "1.0",
                                "source_reference": "https://owasp.org/www-project-ai-vulnerability-scoring-system/",
                                "source_result": {"status": "assessed", "score": "source-native"}}],
        "evidence": [{"evidence_id": "EVD-AUDIT-001", "description": "Fixture evidence."}],
        "assessor": {"assessor_id": "audit-fixture", "organisation": "Zero-TAF"},
        "assessed_at": "2026-11-24T00:00:00Z",
        "currency": {"status": "current", "basis": "Audit fixture."},
        "mitigations": [],
        "residual_exposure": {"statement": "Residual exposure retained.", "basis": "Fixture."},
        "reassessment_triggers": ["component version changes"],
    }
    registry = AssessmentRegistry()
    registry.submit(artifact)
    return registry.export()


def make_ava_linked_evidence(ava_export=None, **reference_overrides):
    ava_export = ava_export or make_ava_registry_export()
    artifact = ava_export["assessments"][0]
    reference = {
        "ava_id": artifact["ava_id"], "ava_hash": artifact["artifact_hash"],
        "component_refs": ["urn:zt:agent:refund-agent-42"],
        "assessment_state": artifact["assessment_state"],
        "currency_status": artifact["currency"]["status"],
    }
    reference.update(reference_overrides)
    store = EvidenceStore()
    record = {"zt_record_version": "0.1.0", "record_id": "rec-ava-1",
              "timestamp": "2026-11-24T00:00:00Z", "task_identity": "task-ava",
              "mandate_id": "ZT-MND-A", "mandate_hash": "zt-sha256:" + "ab" * 32,
              "decision_class": "refund-agent-42.payments-api.refund",
              "action": {"tool": "payments-api", "operation": "refund",
                         "parameters_hash": "zt-sha256:" + "cd" * 32},
              "rule_applied": "POL-AVA", "decision": "permit",
              "required_grade": "TG-2", "evidenced_grade": "TG-2",
              "vulnerability_assessments": [reference]}
    store.append(record)
    return store.export(), ava_export


class TestMustFailFixtures(unittest.TestCase):
    def test_full_set_passes_and_detects(self):
        report = run_all(make_export)
        self.assertEqual(report["verdict"], "pass", json.dumps(report, indent=2))
        self.assertGreaterEqual(report["counts"]["total"], 14)

    def test_must_fail_actually_fails_when_broken(self):
        # Sanity: if the tamper runner were handed a verifier that always
        # says ok, the fixtures MUST fail — this is the FIND-0001 lesson in
        # miniature.
        from ztaf_evidence.store import EvidenceStore as ES

        class BlindStore(ES):
            @staticmethod
            def verify_export(exported):  # noqa: N802
                return True, None

        original = ES.verify_export
        ES.verify_export = BlindStore.verify_export
        try:
            report = run_all(make_export)
            self.assertEqual(report["verdict"], "fail")
            self.assertGreater(report["counts"]["violations"], 0)
        finally:
            ES.verify_export = original


class TestAVACrossPlaneAudit(unittest.TestCase):
    def test_exact_registry_snapshot_linkage_passes(self):
        evidence, assessments = make_ava_linked_evidence()
        report = audit(good_bundle(evidence_export=evidence, assessment_registry_export=assessments))
        self.assertFalse([f for f in report["failures"] if f["audit"] == "A10"], json.dumps(report, indent=2))
        self.assertEqual(report["ava_assurance"]["references_checked"], 1)
        self.assertTrue(report["ava_assurance"]["registry_export_verified"])

    def test_missing_registry_export_fails_when_record_references_ava(self):
        evidence, _ = make_ava_linked_evidence()
        report = audit(good_bundle(evidence_export=evidence))
        self.assertTrue(any(f["audit"] == "A10" for f in report["failures"]))

    def test_substituted_hash_fails_cross_plane_linkage(self):
        evidence, assessments = make_ava_linked_evidence(ava_hash="zt-sha256:" + "00" * 32)
        report = audit(good_bundle(evidence_export=evidence, assessment_registry_export=assessments))
        self.assertTrue(any("hash does not match" in f["detail"] for f in report["failures"] if f["audit"] == "A10"))

    def test_state_substitution_fails_cross_plane_linkage(self):
        evidence, assessments = make_ava_linked_evidence(assessment_state="provisional")
        report = audit(good_bundle(evidence_export=evidence, assessment_registry_export=assessments))
        self.assertTrue(any("assessment_state" in f["detail"] for f in report["failures"] if f["audit"] == "A10"))

    def test_currency_substitution_fails_cross_plane_linkage(self):
        evidence, assessments = make_ava_linked_evidence(currency_status="stale")
        report = audit(good_bundle(evidence_export=evidence, assessment_registry_export=assessments))
        self.assertTrue(any("currency_status" in f["detail"] for f in report["failures"] if f["audit"] == "A10"))

    def test_registry_artifact_without_policy_component_version_fails(self):
        evidence, assessments = make_ava_linked_evidence()
        artifact = assessments["assessments"][0]
        artifact["affected_components"][0]["version"] = "2.0.0"
        from ztaf_evidence.assessments import ava_content_hash
        artifact["artifact_hash"] = ava_content_hash(artifact)
        from ztaf_evidence.assessments import merkle_root
        import hashlib
        digest = bytes.fromhex(artifact["artifact_hash"].split(":", 1)[1])
        assessments["head"]["last_artifact_hash"] = artifact["artifact_hash"]
        assessments["head"]["merkle_root"] = "zt-sha256:" + merkle_root([digest]).hex()
        report = audit(good_bundle(evidence_export=evidence, assessment_registry_export=assessments))
        self.assertTrue(any("does not cover any policy-required" in f["detail"] for f in report["failures"] if f["audit"] == "A10"))

    def test_tampered_registry_export_fails_cross_plane_linkage(self):
        evidence, assessments = make_ava_linked_evidence()
        assessments["assessments"][0]["vulnerability"]["description"] = "tampered"
        report = audit(good_bundle(evidence_export=evidence, assessment_registry_export=assessments))
        self.assertTrue(any("registry export fails" in f["detail"] for f in report["failures"] if f["audit"] == "A10"))

class TestRuntimeAVAConformance(unittest.TestCase):
    def test_runtime_ava_fixture_set_passes(self):
        from ztaf_conformance.runtime_ava import run_runtime_ava_fixtures
        results = run_runtime_ava_fixtures()
        self.assertEqual(len(results), 5)
        self.assertTrue(all(item["result"] == "ok" for item in results), json.dumps(results, indent=2))

    def test_full_fixture_runner_includes_runtime_ava_cases(self):
        report = run_all(make_export)
        ids = {item["fixture"] for item in report["results"]}
        self.assertTrue({"AVA-RT-1", "AVA-RT-2", "AVA-RT-3", "AVA-RT-4", "AVA-RT-5"}.issubset(ids))
        self.assertEqual(report["verdict"], "pass", json.dumps(report, indent=2))



class TestHistoricalTrustConformance(unittest.TestCase):
    def _attestation_export(self, envelope):
        registry = AttestationRegistry()
        registry.submit(envelope)
        return registry.export()

    def _scenario_bundle(self):
        from ztaf_conformance.runtime_provenance import build_revoked_history_scenario
        from ztaf_conformance.audit import audit
        scenario = build_revoked_history_scenario()
        bundle = good_bundle(
            evidence_export=scenario["store"].export(),
            assessment_registry_export=scenario["registry"].export(),
            trust_configuration_ledger_export=scenario["ledger"].export(),
            attestation_registry_export=self._attestation_export(scenario["attestation"]),
        )
        bundle["policy"]["decision_classes"][0]["provenance_assurance"] = {
            "required": True, "require_historical_trust_binding": True,
            "accepted_issuer_ids": ["issuer-conformance-01"],
            "required_assessment_scope": "agentic-vulnerability-assessment",
        }
        return scenario, bundle, audit

    def test_runtime_history_survives_later_revocation_and_audits(self):
        scenario, bundle, audit_fn = self._scenario_bundle()
        report = audit_fn(bundle)
        self.assertEqual(scenario["first_result"].verdict, "permit")
        self.assertEqual(scenario["second_result"].verdict, "deny")
        self.assertEqual(report["verdict"], "pass", json.dumps(report["failures"], indent=2))
        self.assertEqual(report["provenance_assurance"]["historical_trust_references_checked"], 1)
        self.assertTrue(report["provenance_assurance"]["trust_ledger_export_verified"])

    def test_missing_trust_ledger_fails_audit(self):
        _, bundle, audit_fn = self._scenario_bundle()
        bundle.pop("trust_configuration_ledger_export")
        report = audit_fn(bundle)
        self.assertTrue(any(item["audit"] == "A11" for item in report["failures"]))

    def test_tampered_trust_ledger_fails_audit(self):
        _, bundle, audit_fn = self._scenario_bundle()
        bundle["trust_configuration_ledger_export"]["entries"][0]["reason"] = "tampered"
        report = audit_fn(bundle)
        self.assertTrue(any(item["audit"] == "A11" for item in report["failures"]))

    def test_substituted_historical_snapshot_reference_fails_audit(self):
        _, bundle, audit_fn = self._scenario_bundle()
        bundle["evidence_export"]["records"][0]["ava_provenance"][0]["trust_snapshot_id"] = "trust-substituted"
        report = audit_fn(bundle)
        self.assertTrue(any("trust_snapshot_id" in item["detail"] for item in report["failures"]
                            if item["audit"] == "A11"))

    def test_historical_audit_does_not_require_current_key_to_remain_active(self):
        scenario, bundle, audit_fn = self._scenario_bundle()
        current = scenario["trust"].export()
        self.assertEqual(current["keys"][0]["status"], "revoked")
        report = audit_fn(bundle)
        self.assertEqual(report["verdict"], "pass", json.dumps(report["failures"], indent=2))


    def test_signed_envelope_is_independently_reverified_under_historical_trust(self):
        scenario, bundle, audit_fn = self._scenario_bundle()
        report = audit_fn(bundle)
        self.assertEqual(report["verdict"], "pass", json.dumps(report["failures"], indent=2))
        self.assertEqual(report["provenance_assurance"]["attestation_artifacts_checked"], 1)
        self.assertTrue(report["provenance_assurance"]["attestation_registry_export_verified"])
        self.assertEqual(scenario["trust"].export()["keys"][0]["status"], "revoked")

    def test_optional_historical_binding_does_not_fail_a11(self):
        scenario, bundle, audit_fn = self._scenario_bundle()
        record = dict(scenario["store"].export()["records"][0])
        reference = dict(record["ava_provenance"][0])
        for field in ("historical_verification_status", "trust_configuration_hash",
                      "trust_snapshot_id", "trust_ledger_entry_hash", "trust_snapshot_observed_at"):
            reference.pop(field, None)
        record["ava_provenance"] = [reference]
        record.pop("record_hash", None)
        record.pop("previous_record_hash", None)
        store = EvidenceStore()
        store.append(record)
        bundle["evidence_export"] = store.export()
        bundle.pop("trust_configuration_ledger_export")
        bundle["policy"]["decision_classes"][0]["provenance_assurance"]["require_historical_trust_binding"] = False
        report = audit_fn(bundle)
        self.assertFalse([item for item in report["failures"] if item["audit"] == "A11"])
        self.assertFalse([item for item in report["failures"] if item["audit"] == "A12"])

    def test_missing_attestation_artifact_registry_fails_evd10(self):
        _, bundle, audit_fn = self._scenario_bundle()
        bundle.pop("attestation_registry_export")
        report = audit_fn(bundle)
        self.assertTrue(any(item["audit"] == "A12" for item in report["failures"]))

    def test_tampered_attestation_registry_fails_integrity(self):
        _, bundle, audit_fn = self._scenario_bundle()
        bundle["attestation_registry_export"]["artifacts"][0]["attestation"]["issuer_id"] = "substituted"
        report = audit_fn(bundle)
        self.assertTrue(any(item["audit"] == "A12" and "integrity" in item["detail"]
                            for item in report["failures"]))

    def test_invalid_signature_fails_even_when_registry_and_decision_hashes_are_consistent(self):
        scenario, bundle, audit_fn = self._scenario_bundle()
        changed = dict(scenario["attestation"])
        changed["signature"] = "A" * 86 + "=="
        registry = AttestationRegistry()
        registry.submit(changed)
        record = dict(scenario["store"].export()["records"][0])
        record["ava_provenance"] = [dict(record["ava_provenance"][0],
                                           attestation_hash=attestation_content_hash(changed))]
        record.pop("record_hash", None)
        record.pop("previous_record_hash", None)
        replacement_store = EvidenceStore()
        replacement_store.append(record)
        bundle["evidence_export"] = replacement_store.export()
        bundle["attestation_registry_export"] = registry.export()
        report = audit_fn(bundle)
        self.assertTrue(any(item["audit"] == "A12" and "signature verification failed" in item["detail"]
                            for item in report["failures"]))

    def test_envelope_substitution_does_not_resolve_by_original_hash(self):
        _, bundle, audit_fn = self._scenario_bundle()
        registry = AttestationRegistry()
        substituted = dict(bundle["attestation_registry_export"]["artifacts"][0]["attestation"])
        substituted["issuer_id"] = "different-issuer"
        registry.submit(substituted)
        bundle["attestation_registry_export"] = registry.export()
        report = audit_fn(bundle)
        self.assertTrue(any(item["audit"] == "A12" and "does not resolve" in item["detail"]
                            for item in report["failures"]))

    def test_runtime_historical_trust_fixture_set_passes(self):
        from ztaf_conformance.runtime_provenance import run_runtime_provenance_fixtures
        results = run_runtime_provenance_fixtures()
        self.assertEqual(len(results), 5)
        self.assertTrue(all(item["result"] == "ok" for item in results), json.dumps(results, indent=2))

    def test_full_fixture_runner_includes_historical_trust_cases(self):
        report = run_all(make_export)
        ids = {item["fixture"] for item in report["results"]}
        self.assertTrue({f"AVA-PT-{n}" for n in range(1, 6)}.issubset(ids))
        self.assertEqual(report["verdict"], "pass", json.dumps(report, indent=2))


if __name__ == "__main__":
    unittest.main()
