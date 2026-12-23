"""End-to-end AVA runtime conformance fixtures (CR-ZTAF-014).

These fixtures exercise the public DecisionPoint path against the reference
assessment registry. They are not mocks of resolve_assessments: each case
runs mandate verification, grade sufficiency, AVA resolution, decision
recording and (for the positive case) the executor.
"""
from __future__ import annotations

import copy
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for sibling in ("ztaf-mandate", "ztaf-evidence", "ztaf-reference-harness"):
    candidate = ROOT.parent / sibling
    if candidate.exists():
        sys.path.insert(0, str(candidate))

from ztaf_evidence.assessments import AssessmentRegistry, ava_content_hash
from ztaf_evidence.store import EvidenceStore
from ztaf_mandate.keys import DictKeyProvider, generate_key
from ztaf_mandate.mandate import mint
from ztaf_harness.ao import bootstrap, card_to_policy_fragment, load_discovery_card, load_profile, profile_to_subject
from ztaf_harness.loop import DecisionPoint
from ztaf_harness.policy import PolicyEngine

NOW = datetime.fromisoformat("2026-11-24T00:00:00+00:00")
KID = "ztaf-conformance-ava-fixture-root"
COMPONENT = "urn:zt:agent:refund-agent-42"
VERSION = "1.0.0"


def _ava(**overrides):
    artifact = {
        "zt_ava_version": "0.1.0",
        "ava_id": "AVA-CONF-001",
        "lifecycle_status": "active",
        "assessment_state": "complete",
        "vulnerability": {
            "vulnerability_id": "VULN-CONF-001",
            "description": "A representative agentic workflow vulnerability.",
            "exploit_path": {"description": "Untrusted input influences a privileged tool invocation."},
        },
        "affected_components": [{
            "component_ref": COMPONENT, "component_type": "agent", "version": VERSION,
        }],
        "method_assessments": [{
            "method_id": "OWASP-AIVSS", "method_version": "1.0",
            "source_reference": "https://owasp.org/www-project-ai-vulnerability-scoring-system/",
            "source_result": {"status": "assessed", "score": "source-native"},
        }],
        "evidence": [{"evidence_id": "EVD-CONF-001", "description": "Fixture evidence."}],
        "assessor": {"assessor_id": "conformance-fixture", "organisation": "Zero-TAF"},
        "assessed_at": "2026-11-24T00:00:00Z",
        "currency": {"status": "current", "basis": "Conformance fixture snapshot."},
        "mitigations": [],
        "residual_exposure": {"statement": "Residual exposure retained.", "basis": "Fixture only."},
        "reassessment_triggers": ["component version changes"],
    }
    for key, value in overrides.items():
        artifact[key] = value
    return artifact


def _world():
    private, public = generate_key(bytes.fromhex("ac" * 32))
    keys = DictKeyProvider({KID: public})
    root = mint(private, {
        "zt_mandate_version": "0.1.0",
        "mandate_id": "ZT-MND-CONFORMANCE-AVA",
        "mandate_version": 1,
        "issuer": "conformance-operations",
        "issuer_key_id": KID,
        "subject": "payments-desk",
        "originator": "Zero-TAF conformance fixture",
        "outcomes": ["issue customer refunds within policy"],
        "constraints": [
            {"type": "outcome-scope", "value": ["issue customer refunds within policy"]},
            {"type": "resource-scope", "value": ["payments-api"]},
            {"type": "budget", "value": {"unit": "EUR", "amount": 5000}},
            {"type": "parameter-bound", "value": {"field": "amount", "op": "max", "bound": 500}},
        ],
        "escalation": {"threshold": "single refund above EUR 200", "channel": "oversight"},
        "validity": {"not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z"},
        "required_grade": "TG-2",
        "revocation": {"method": "status-list", "endpoint": "file:conformance"},
    })
    card = load_discovery_card(ROOT.parent / "ztaf-reference-harness" / "examples" / "card.json")
    profile = load_profile(ROOT.parent / "ztaf-reference-harness" / "examples" / "profile.json")
    boot = bootstrap(card, profile, private, KID, root, NOW)
    classes, register = card_to_policy_fragment(card, default_shadow=False)
    for decision_class in classes:
        decision_class["vulnerability_assurance"] = {
            "required": True,
            "required_components": [{"component_ref": COMPONENT, "version": VERSION}],
            "accepted_assessment_states": ["complete"],
            "accepted_currency_statuses": ["current"],
            "require_verified_mitigations": False,
        }
    policy = PolicyEngine({
        "zt_policy_version": "0.1.0",
        "decision_classes": classes,
        "grade_register": {key: "TG-2" for key in register},
        "deny_by_default": True,
        "agent_can_mutate_policy": False,
        "grade_sufficiency_enabled": True,
        "fail_closed_wiring": True,
    })
    registry = AssessmentRegistry()
    submitted = registry.submit(_ava())
    store = EvidenceStore()
    executed = []
    point = DecisionPoint(policy, keys, lambda mandate_id: False, store,
                          executor=lambda action, credential: executed.append(action) or {"executed": True},
                          assessment_registry=registry)
    action = {
        "tool": "payments-api", "operation": "refund",
        "parameters": {"amount": 100},
        "components": [{"component_ref": COMPONENT, "version": VERSION}],
        "vulnerability_assessments": [{
            "ava_id": submitted["ava_id"], "artifact_hash": submitted["artifact_hash"],
        }],
    }
    return point, [root, boot["mandate"]], profile_to_subject(profile), store, registry, action, executed


def run_runtime_ava_fixtures() -> list[dict]:
    results = []

    # Positive control: AVA resolves, permit is recorded with its immutable reference.
    point, chain, subject, store, registry, action, executed = _world()
    result = point.run(action, chain, NOW, subject)
    records = store.export()["records"]
    valid = (result.verdict == "permit" and len(executed) == 1 and len(records) == 1
             and records[0].get("vulnerability_assessments", [{}])[0].get("ava_hash")
             == registry.get("AVA-CONF-001")["artifact_hash"])
    results.append({"fixture": "AVA-RT-1", "clause": "ZT-NM-ENF-9 / ZT-NM-EVD-8",
                    "result": "ok" if valid else "MUST-FAIL VIOLATION",
                    "detail": "valid current AVA permits only after immutable AVA reference is recorded"})

    # Missing registry: required assurance must deny before execution.
    point, chain, subject, store, registry, action, executed = _world()
    point.assessment_registry = None
    result = point.run(action, chain, NOW, subject)
    valid = result.verdict == "deny" and not executed and result.record and result.record["rule_applied"] == "POL-AVA-FAIL"
    results.append({"fixture": "AVA-RT-2", "clause": "ZT-NM-ENF-9",
                    "result": "ok" if valid else "MUST-FAIL VIOLATION",
                    "detail": "missing assessment registry fails closed before execution"})

    # Stale currency: default operator policy accepts only current.
    point, chain, subject, store, registry, action, executed = _world()
    stale = _ava(currency={"status": "stale", "basis": "fixture stale state"})
    registry = AssessmentRegistry()
    stale = registry.submit(stale)
    point.assessment_registry = registry
    action["vulnerability_assessments"] = [{"ava_id": stale["ava_id"], "artifact_hash": stale["artifact_hash"]}]
    result = point.run(action, chain, NOW, subject)
    valid = result.verdict == "deny" and not executed
    results.append({"fixture": "AVA-RT-3", "clause": "ZT-NM-ENF-9",
                    "result": "ok" if valid else "MUST-FAIL VIOLATION",
                    "detail": "stale AVA currency is rejected by default policy"})

    # Component/version mismatch: assessment cannot stand in for another release.
    point, chain, subject, store, registry, action, executed = _world()
    action["components"] = [{"component_ref": COMPONENT, "version": "2.0.0"}]
    result = point.run(action, chain, NOW, subject)
    valid = result.verdict == "deny" and not executed
    results.append({"fixture": "AVA-RT-4", "clause": "ZT-NM-ENF-9",
                    "result": "ok" if valid else "MUST-FAIL VIOLATION",
                    "detail": "action component version mismatch fails closed"})

    # Hash substitution: caller cannot bind a different AVA snapshot.
    point, chain, subject, store, registry, action, executed = _world()
    action["vulnerability_assessments"][0]["artifact_hash"] = "zt-sha256:" + "00" * 32
    result = point.run(action, chain, NOW, subject)
    valid = result.verdict == "deny" and not executed
    results.append({"fixture": "AVA-RT-5", "clause": "ZT-NM-EVD-8",
                    "result": "ok" if valid else "MUST-FAIL VIOLATION",
                    "detail": "substituted AVA hash fails integrity binding"})

    return results
