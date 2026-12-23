import json
import unittest

from ztaf_conformance.audit import audit
from ztaf_evidence.retention import EvidenceRetentionPackage
from ztaf_evidence.store import EvidenceStore
from ztaf_evidence.assessments import AssessmentRegistry
from ztaf_evidence.attestations import AttestationRegistry
from ztaf_evidence.provenance import TrustConfigurationLedger
from ztaf_evidence.anchoring import AnchorReceiptLedger


def good_bundle(**overrides):
    value = {
        "zt_bundle_version": "0.1.0",
        "deployment": {"name": "retention-fixture", "topology": "reference"},
        "policy": {
            "agent_can_mutate_policy": False,
            "grade_sufficiency_enabled": True,
            "deny_by_default": True,
            "fail_closed_wiring": True,
            "decision_classes": [{
                "id": "retention-fixture.action", "tool": "fixture-api",
                "operation": "read", "min_grade": "TG-2",
                "parameter_bounds": {"max_items": 10},
            }],
            "grade_register": {"retention-fixture.action": "TG-2"},
        },
        "claims": {"retention-fixture.action": "TG-2"},
        "fixtures_passed": {"TG-2": True},
        "fixture_provenance": "certified",
        "evidence_export": EvidenceStore().export(),
    }
    value.update(overrides)
    return value


def make_retention_package():
    return EvidenceRetentionPackage.build({
        "evidence_store": EvidenceStore().export(),
        "assessment_registry": AssessmentRegistry().export(),
        "attestation_registry": AttestationRegistry().export(),
        "trust_configuration_ledger": TrustConfigurationLedger().export(),
        "anchor_receipt_ledger": AnchorReceiptLedger().export(),
    }, created_at="2026-12-23T00:00:00Z")


class TestDurableRetentionAudit(unittest.TestCase):
    def test_package_passes_with_exact_external_latest_checkpoint(self):
        package = make_retention_package()
        bundle = good_bundle(evidence_retention_package=package)
        report = audit(bundle, retention_checkpoint_hash=package["package_hash"])
        self.assertFalse([f for f in report["failures"] if f["audit"] == "A14"],
                         json.dumps(report["failures"], indent=2))
        self.assertTrue(report["durable_retention"]["package_verified"])
        self.assertEqual(report["durable_retention"]["artifacts_checked"], 5)

    def test_package_without_independent_checkpoint_fails_closed(self):
        package = make_retention_package()
        report = audit(good_bundle(evidence_retention_package=package))
        self.assertTrue(any(f["audit"] == "A14" for f in report["failures"]))

    def test_rollback_or_substitution_against_latest_checkpoint_fails(self):
        older = make_retention_package()
        newer = EvidenceRetentionPackage.build({
            **older["artifacts"],
        }, created_at="2026-12-23T00:01:00Z")
        report = audit(good_bundle(evidence_retention_package=older),
                       retention_checkpoint_hash=newer["package_hash"])
        self.assertTrue(any("latest checkpoint" in f["detail"]
                            for f in report["failures"] if f["audit"] == "A14"))

    def test_tampered_package_fails_independent_audit(self):
        package = make_retention_package()
        package["artifacts"]["evidence_store"]["head"]["record_count"] = 2
        report = audit(good_bundle(evidence_retention_package=package),
                       retention_checkpoint_hash=package["package_hash"])
        self.assertTrue(any(f["audit"] == "A14" for f in report["failures"]))


if __name__ == "__main__":
    unittest.main()
