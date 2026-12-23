"""Independent conformance checks for external evidence anchoring."""
import unittest

from ztaf_conformance.audit import _verify_external_anchoring
from ztaf_evidence.anchoring import AnchorReceiptLedger, EvidenceAnchorManifest
from ztaf_evidence.assessments import AssessmentRegistry
from ztaf_evidence.attestations import AttestationRegistry
from ztaf_evidence.provenance import TrustConfigurationLedger


def valid_bundle():
    assessment = AssessmentRegistry().export()
    attestation = AttestationRegistry().export()
    trust = TrustConfigurationLedger().export()
    manifest = EvidenceAnchorManifest.build(
        assessment_registry_export=assessment,
        attestation_registry_export=attestation,
        trust_configuration_ledger_export=trust,
        created_at="2026-12-23T10:00:00Z",
    )
    ledger = AnchorReceiptLedger()
    ledger.append(
        manifest_hash=manifest["manifest_hash"], provider_id="independent.example",
        statement_ref="statement-001", receipt={"proof": "opaque-proof"},
        verifier=lambda _: (True, None),
    )
    return {
        "assessment_registry_export": assessment,
        "attestation_registry_export": attestation,
        "trust_configuration_ledger_export": trust,
        "evidence_anchor_manifest": manifest,
        "anchor_receipt_ledger_export": ledger.export(),
    }


class TestExternalAnchoringAudit(unittest.TestCase):
    def test_manifest_and_receipt_reverify_with_provider_adapter(self):
        bundle = valid_bundle()
        failures, checked = _verify_external_anchoring(
            bundle, {"independent.example": lambda evidence: (evidence["receipt"]["proof"] == "opaque-proof", None)}
        )
        self.assertEqual(failures, [])
        self.assertEqual(checked, 1)

    def test_missing_provider_verifier_fails_closed(self):
        failures, _ = _verify_external_anchoring(valid_bundle(), {})
        self.assertTrue(any("no configured provider-specific verifier" in item for item in failures))

    def test_substituted_manifest_export_fails(self):
        bundle = valid_bundle()
        bundle["attestation_registry_export"]["head"]["artifact_count"] = 7
        failures, _ = _verify_external_anchoring(bundle, {"independent.example": lambda _: (True, None)})
        self.assertTrue(any("manifest verification failed" in item for item in failures))

    def test_receipt_cannot_be_replayed_for_another_manifest(self):
        bundle = valid_bundle()
        bundle["evidence_anchor_manifest"]["manifest_hash"] = "zt-sha256:" + "ff" * 32
        failures, _ = _verify_external_anchoring(bundle, {"independent.example": lambda _: (True, None)})
        self.assertTrue(any("manifest verification failed" in item for item in failures))


if __name__ == "__main__":
    unittest.main()
