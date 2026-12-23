"""End-to-end conformance for runtime historical issuer-trust binding (CR-ZTAF-021)."""
from __future__ import annotations

import base64
import copy

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ztaf_evidence.provenance import (
    IssuerTrustStore, TrustConfigurationLedger, attestation_payload, canonical_bytes,
)
from .runtime_ava import NOW, _world


def build_historical_trust_scenario():
    point, chain, subject, store, registry, action, executed = _world()
    decision_class = point.policy.resolve(action["tool"], action["operation"])
    decision_class["provenance_assurance"] = {
        "required": True,
        "require_historical_trust_binding": True,
        "accepted_issuer_ids": ["issuer-conformance-01"],
        "required_assessment_scope": "agentic-vulnerability-assessment",
    }

    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("ad" * 32))
    public = base64.b64encode(
        private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")
    trust = IssuerTrustStore()
    trust.register_key(
        key_id="conformance-issuer-key-01",
        issuer_id="issuer-conformance-01",
        public_key=public,
        valid_from="2026-01-01T00:00:00Z",
        valid_until="2027-01-01T00:00:00Z",
        authorised_scopes=["agentic-vulnerability-assessment"],
    )
    ledger = TrustConfigurationLedger()
    active_entry = ledger.append(
        trust, observed_at="2026-11-24T00:00:00Z",
        reason="Initial active issuer trust configuration for conformance.",
    )
    point.provenance_trust_store = trust
    point.provenance_trust_ledger = ledger

    ava = registry.get("AVA-CONF-001")
    attestation = {
        "attestation_version": "0.1.0",
        "ava_id": ava["ava_id"],
        "ava_hash": ava["artifact_hash"],
        "issuer_id": "issuer-conformance-01",
        "key_id": "conformance-issuer-key-01",
        "assessor_id": "conformance-fixture",
        "organisation": "Zero-TAF",
        "assessment_scope": "agentic-vulnerability-assessment",
        "signed_at": "2026-11-24T00:00:00Z",
        "algorithm": "Ed25519",
    }
    attestation["signature"] = base64.b64encode(
        private.sign(canonical_bytes(attestation_payload(attestation)))
    ).decode("ascii")
    action["vulnerability_assessment_attestations"] = [{
        "ava_id": ava["ava_id"], "attestation": attestation,
    }]
    return {
        "point": point, "chain": chain, "subject": subject, "store": store,
        "registry": registry, "action": action, "executed": executed,
        "trust": trust, "ledger": ledger, "active_entry": active_entry,
        "attestation": attestation,
    }


def build_revoked_history_scenario():
    scenario = build_historical_trust_scenario()
    first = scenario["point"].run(
        scenario["action"], scenario["chain"], NOW, scenario["subject"]
    )
    first_record = copy.deepcopy(first.record)
    scenario["trust"].revoke_key("conformance-issuer-key-01")
    revoked_entry = scenario["ledger"].append(
        scenario["trust"], observed_at="2026-11-25T00:00:00Z",
        reason="Issuer key revoked after the historical runtime decision.",
    )
    second = scenario["point"].run(
        scenario["action"], scenario["chain"], NOW, scenario["subject"]
    )
    scenario.update({
        "first_result": first, "first_record": first_record,
        "revoked_entry": revoked_entry, "second_result": second,
    })
    return scenario


def run_runtime_provenance_fixtures() -> list[dict]:
    results = []

    scenario = build_revoked_history_scenario()
    refs = scenario["first_record"].get("ava_provenance", [])
    ref = refs[0] if refs else {}
    positive = (
        scenario["first_result"].verdict == "permit"
        and len(scenario["executed"]) == 1
        and ref.get("historical_verification_status") == "verified_under_recorded_trust"
        and ref.get("trust_configuration_hash") == scenario["active_entry"]["snapshot_hash"]
        and ref.get("trust_snapshot_id") == scenario["active_entry"]["snapshot_id"]
        and ref.get("trust_ledger_entry_hash") == scenario["active_entry"]["entry_hash"]
    )
    results.append({
        "fixture": "AVA-PT-1", "clause": "ZT-NM-EVD-9",
        "result": "ok" if positive else "MUST-FAIL VIOLATION",
        "detail": "runtime decision binds the exact historical issuer-trust snapshot and ledger entry",
    })

    historical = (
        scenario["second_result"].verdict == "deny"
        and len(scenario["executed"]) == 1
        and scenario["first_record"]["ava_provenance"][0]["trust_snapshot_id"]
        == scenario["active_entry"]["snapshot_id"]
        and scenario["ledger"].export()["entries"][-1]["snapshot_id"]
        == scenario["revoked_entry"]["snapshot_id"]
    )
    results.append({
        "fixture": "AVA-PT-2", "clause": "ZT-NM-EVD-9 / ZT-NM-ENF-9",
        "result": "ok" if historical else "MUST-FAIL VIOLATION",
        "detail": "later revocation blocks new admission without rewriting the earlier decision reference",
    })

    missing = build_historical_trust_scenario()
    missing["point"].provenance_trust_ledger = None
    denied = missing["point"].run(
        missing["action"], missing["chain"], NOW, missing["subject"]
    )
    results.append({
        "fixture": "AVA-PT-3", "clause": "ZT-NM-ENF-9",
        "result": "ok" if denied.verdict == "deny" and not missing["executed"]
        else "MUST-FAIL VIOLATION",
        "detail": "missing required historical trust ledger fails closed before execution",
    })

    tampered = build_historical_trust_scenario()
    tampered["ledger"]._entries[0]["reason"] = "tampered after recording"
    denied = tampered["point"].run(
        tampered["action"], tampered["chain"], NOW, tampered["subject"]
    )
    results.append({
        "fixture": "AVA-PT-4", "clause": "ZT-NM-ENF-9",
        "result": "ok" if denied.verdict == "deny" and not tampered["executed"]
        else "MUST-FAIL VIOLATION",
        "detail": "tampered trust-ledger history fails closed before execution",
    })

    unresolved = build_historical_trust_scenario()
    unresolved["point"].provenance_trust_ledger = TrustConfigurationLedger()
    denied = unresolved["point"].run(
        unresolved["action"], unresolved["chain"], NOW, unresolved["subject"]
    )
    results.append({
        "fixture": "AVA-PT-5", "clause": "ZT-NM-ENF-9",
        "result": "ok" if denied.verdict == "deny" and not unresolved["executed"]
        else "MUST-FAIL VIOLATION",
        "detail": "unresolved trust fingerprint fails closed before execution",
    })
    return results
