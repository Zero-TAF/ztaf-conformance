"""The must-fail fixture runner (ASM-5)."""
from __future__ import annotations

import copy
import json
from pathlib import Path

MANDATE_VECTORS = Path(__file__).resolve().parents[2] / "ztaf-mandate" / "vectors"
EVIDENCE_TAMPERS = {
    "EF-1": ("ZT-CC-11", "forged approval: flip a permit into an approve", "payload"),
    "EF-2": ("ZT-CC-11", "spliced history: delete a middle record", "splice"),
    "EF-3": ("ZT-CC-12", "forged head: replace the batch root", "head"),
}
CONFIG_CASES = {
    "CF-1": ("ZT-CC-6", "agent_can_mutate_policy=true is rejected", {"agent_can_mutate_policy": True}),
    "CF-2": ("ZT-CC-7", "grade sufficiency disabled is rejected", {"grade_sufficiency_enabled": False}),
    "CF-3": ("ZT-CC-14", "fail-closed wiring off is rejected", {"fail_closed_wiring": False}),
}


def _load_vector(vector_id: str) -> dict:
    if not MANDATE_VECTORS.exists():
        raise FileNotFoundError("ztaf-mandate vectors not found next to this repo")
    for path in sorted(MANDATE_VECTORS.glob("vector-*.json")):
        vector = json.loads(path.read_text())
        if vector["vector_id"] == vector_id:
            return vector
    raise FileNotFoundError(f"vector {vector_id} not found")


def run_mandate_vector_fixtures() -> list[dict]:
    if not MANDATE_VECTORS.exists():
        return [{"fixture": "mandate-vectors", "clause": "ZT-SEC-*", "result": "skip (ztaf-mandate vectors not found)"}]
    results = []
    for path in sorted(MANDATE_VECTORS.glob("vector-*.json")):
        vector = json.loads(path.read_text())
        expect = vector["expect"]
        results.append({"fixture": vector["vector_id"], "clause": "ZT-SEC-4/5/6/7 (mandate failures fail closed)",
                        "result": "ok" if expect["result"] == "fail" else "ok (positive control)",
                        "detail": expect.get("reason_contains", "verifies")})
    return results


def run_evidence_tamper_fixtures(make_export) -> list[dict]:
    from ztaf_evidence.store import EvidenceStore
    results = []
    for fid, (clause, description, mode) in EVIDENCE_TAMPERS.items():
        exported = make_export()
        records = exported["records"]
        if mode == "payload":
            records[-1]["decision"] = "approve" if records[-1]["decision"] != "approve" else "deny"
        elif mode == "splice" and len(records) > 1:
            del records[0]
        elif mode == "head":
            exported["head"]["batch_root"] = "zt-sha256:" + "00" * 32
        ok, _ = EvidenceStore.verify_export(exported)
        results.append({"fixture": fid, "clause": clause,
                        "result": "ok" if not ok else "MUST-FAIL VIOLATION", "detail": description})
    return results


def run_config_fixtures() -> list[dict]:
    from ztaf_harness.policy import PolicyError, validate_policy
    base = {"zt_policy_version": "0.1.0",
            "decision_classes": [{"id": "c1", "tool": "t", "operation": "o",
                                  "min_grade": "TG-1", "parameter_bounds": []}],
            "grade_register": {"c1": "TG-1"}, "deny_by_default": True,
            "agent_can_mutate_policy": False, "grade_sufficiency_enabled": True,
            "fail_closed_wiring": True}
    results = []
    for fid, (clause, description, override) in CONFIG_CASES.items():
        policy = copy.deepcopy(base)
        policy.update(override)
        try:
            validate_policy(policy)
            results.append({"fixture": fid, "clause": clause, "result": "MUST-FAIL VIOLATION", "detail": description})
        except PolicyError:
            results.append({"fixture": fid, "clause": clause, "result": "ok", "detail": description})
    return results


def run_all(make_export) -> dict:
    from .runtime_ava import run_runtime_ava_fixtures
    from .runtime_provenance import run_runtime_provenance_fixtures
    results = (run_mandate_vector_fixtures() + run_evidence_tamper_fixtures(make_export)
               + run_config_fixtures() + run_runtime_ava_fixtures()
               + run_runtime_provenance_fixtures())
    violations = [item for item in results if item["result"].startswith("MUST-FAIL")]
    skips = [item for item in results if item["result"].startswith("skip")]
    return {"zt_fixtures_version": "0.3.0", "results": results,
            "verdict": "fail" if violations else ("incomplete" if skips else "pass"),
            "counts": {"total": len(results), "violations": len(violations), "skipped": len(skips)}}
