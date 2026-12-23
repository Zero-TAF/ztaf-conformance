import unittest

from ztaf_conformance.audit import audit
from ztaf_evidence.assessments import AssessmentRegistry
from ztaf_evidence.attestations import AttestationRegistry
from ztaf_evidence.anchoring import AnchorReceiptLedger
from ztaf_evidence.provenance import TrustConfigurationLedger
from ztaf_evidence.retention import EvidenceRetentionPackage
from ztaf_evidence.storage import RetentionAdapterConformance
from ztaf_evidence.store import EvidenceStore


def accept_receipt(evidence):
    return evidence.get("receipt", {}).get("proof") == "valid", "invalid provider proof"


class FakeStorage:
    provider_id = "fixture-storage"

    def __init__(self, payload):
        self.payload = payload

    def put_immutable(self, *, object_key, payload, retention_until):
        self.payload = payload
        return "fixture://primary/object-version-1"

    def read_object(self, *, object_ref):
        return self.payload

    def retention_evidence(self, *, object_ref):
        return {"proof": "valid", "mode": "COMPLIANCE_WORM"}

    def list_replicas(self, *, object_ref):
        return [{"replica_ref": "fixture://replica-1/version-1",
                 "receipt": {"proof": "valid"}}]

    def read_replica(self, *, replica_ref):
        return self.payload


class FakeCheckpoint:
    provider_id = "fixture-checkpoint"

    def __init__(self, package_hash):
        self.package_hash = package_hash

    def get_latest_checkpoint(self, *, scope):
        return {"scope": scope, "package_hash": self.package_hash,
                "sequence": 3, "receipt": {"proof": "valid"}}


def make_bundle():
    package = EvidenceRetentionPackage.build({
        "evidence_store": EvidenceStore().export(),
        "assessment_registry": AssessmentRegistry().export(),
        "attestation_registry": AttestationRegistry().export(),
        "trust_configuration_ledger": TrustConfigurationLedger().export(),
        "anchor_receipt_ledger": AnchorReceiptLedger().export(),
    }, created_at="2026-12-23T00:00:00Z")
    bundle = {
        "zt_bundle_version": "0.1.0",
        "deployment": {"name": "retention-adapter-fixture", "topology": "reference"},
        "policy": {
            "agent_can_mutate_policy": False, "grade_sufficiency_enabled": True,
            "deny_by_default": True, "fail_closed_wiring": True,
            "decision_classes": [{"id": "fixture.action", "tool": "fixture-api",
                                  "operation": "read", "min_grade": "TG-2",
                                  "parameter_bounds": {"limit": 1}}],
            "grade_register": {"fixture.action": "TG-2"},
        },
        "claims": {"fixture.action": "TG-2"},
        "fixtures_passed": {"TG-2": True},
        "fixture_provenance": "certified",
        "evidence_export": EvidenceStore().export(),
        "evidence_retention_package": package,
        "retention_minimum_replicas": 1,
    }
    return bundle, package


def make_operation(bundle, package):
    return RetentionAdapterConformance.execute(
        storage=FakeStorage(b""), checkpoint_provider=FakeCheckpoint(package["package_hash"]),
        package=package, object_key="fixture/evidence.json",
        retention_until="2030-01-01T00:00:00Z", checkpoint_scope="deployment/fixture",
        minimum_replicas=1, storage_receipt_verifier=accept_receipt,
        replica_receipt_verifier=accept_receipt, checkpoint_verifier=accept_receipt,
    )


class TestOperationalRetentionAudit(unittest.TestCase):
    def test_absent_retention_claim_is_not_reported_as_conformant(self):
        bundle, _package = make_bundle()
        bundle.pop("evidence_retention_package")
        bundle.pop("retention_minimum_replicas")
        report = audit(bundle)
        check = next(item for item in report["checks_run"] if item["audit"] == "A15")
        self.assertEqual(check["result"], "not_applicable")
        self.assertEqual(report["operational_retention"]["status"], "not_assessed")

    def test_a15_passes_with_verified_provider_receipts(self):
        bundle, package = make_bundle()
        bundle["retention_operation_record"] = make_operation(bundle, package)
        report = audit(
            bundle,
            storage_receipt_verifiers={"fixture-storage": accept_receipt},
            replica_receipt_verifiers={"fixture-storage": accept_receipt},
            checkpoint_verifiers={"fixture-checkpoint": accept_receipt},
        )
        failures = [f for f in report["failures"] if f["audit"] == "A15"]
        self.assertEqual(failures, [])
        self.assertTrue(report["operational_retention"]["operation_record_verified"])
        self.assertEqual(report["operational_retention"]["replicas_verified"], 1)

    def test_a15_fails_closed_when_provider_verifier_missing(self):
        bundle, package = make_bundle()
        bundle["retention_operation_record"] = make_operation(bundle, package)
        report = audit(bundle)
        self.assertTrue(any(f["audit"] == "A15" for f in report["failures"]))

    def test_a15_rejects_tampered_operation_record(self):
        bundle, package = make_bundle()
        bundle["retention_operation_record"] = make_operation(bundle, package)
        bundle["retention_operation_record"]["object_ref"] = "fixture://attacker/replaced"
        report = audit(
            bundle,
            storage_receipt_verifiers={"fixture-storage": accept_receipt},
            replica_receipt_verifiers={"fixture-storage": accept_receipt},
            checkpoint_verifiers={"fixture-checkpoint": accept_receipt},
        )
        self.assertTrue(any("operation record hash mismatch" in f["detail"]
                            for f in report["failures"] if f["audit"] == "A15"))

    def test_a15_rejects_invalid_provider_receipt(self):
        bundle, package = make_bundle()
        bundle["retention_operation_record"] = make_operation(bundle, package)
        def reject(_evidence):
            return False, "signature invalid"
        report = audit(
            bundle,
            storage_receipt_verifiers={"fixture-storage": reject},
            replica_receipt_verifiers={"fixture-storage": accept_receipt},
            checkpoint_verifiers={"fixture-checkpoint": accept_receipt},
        )
        self.assertTrue(any(f["audit"] == "A15" for f in report["failures"]))


if __name__ == "__main__":
    unittest.main()
