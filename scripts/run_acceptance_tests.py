"""AAYVIR T1-T10 Acceptance Demonstration Runner and Evidence Capture Script.

Executes all 10 industry specification acceptance criteria in sequence, captures
evidence records, and saves structured results to reports/acceptance_evidence.json.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
import sys

from fastapi.testclient import TestClient

from aayvir.adaptive.mtd import AliasMapper
from aayvir.adaptive.scenarios import profiles
from aayvir.api.main import (
    app,
    get_alias_mapper,
    get_incident_repository,
    get_lifecycle_repository,
    get_model_router,
)
from aayvir.core.safety import emergency_stop_manager
from aayvir.ml.inference import FamilyModelRouter, load_active_versions
from aayvir.storage.database import make_engine
from aayvir.storage.incidents import IncidentRepository
from aayvir.storage.lifecycle import LifecycleRepository

DDOS_FLOW_FEATURES = {
    "duration_seconds": 119.893441,
    "source_packets": 309629.0,
    "destination_packets": 0.0,
    "source_bytes": 9908128.0,
    "destination_bytes": 0.0,
    "packets_per_second": 2582.534936,
    "bytes_per_second": 82641.11796,
}


def run_demonstrations(report_path: Path = Path("reports/acceptance_evidence.json")) -> dict:
    print("=" * 70)
    print("AAYVIR T1-T10 Acceptance Demonstration Runner")
    print("Mode: Simulation-Only | Loopback-Only | Host-Only Virtual Lab Boundary")
    print("=" * 70)

    engine = make_engine("sqlite://")
    incidents = IncidentRepository(engine)
    lifecycle = LifecycleRepository(engine)
    incidents.initialize()
    lifecycle.initialize()

    router = FamilyModelRouter(load_active_versions())
    mapper = AliasMapper("trusted-hidden-core", alias_prefix="ext-")

    app.dependency_overrides[get_model_router] = lambda: router
    app.dependency_overrides[get_incident_repository] = lambda: incidents
    app.dependency_overrides[get_lifecycle_repository] = lambda: lifecycle
    app.dependency_overrides[get_alias_mapper] = lambda: mapper

    if emergency_stop_manager.is_engaged():
        raise RuntimeError("Emergency stop engaged")

    client = TestClient(app)
    results = {}

    try:
        # T1: Known-Family Detection
        print("\n[T1] Running Known-Family Detection Demonstration...")
        t1_resp = client.post("/api/analyze", json={"features": DDOS_FLOW_FEATURES, "asset_criticality": 100})
        t1_data = t1_resp.json()
        assert t1_resp.status_code == 200 and t1_data["family"] == "ddos"
        results["T1"] = {
            "title": "Known-family detection",
            "status": "PASSED",
            "family": t1_data["family"],
            "confidence": t1_data["confidence"],
            "severity": t1_data["severity"],
            "incident_id": t1_data["incident_id"],
        }
        print(f" -> PASSED: Detected {t1_data['family']} with {t1_data['confidence']:.2f} confidence, severity={t1_data['severity']}")

        # T2: High-Severity Control Selection
        print("\n[T2] Running High-Severity Control Selection Demonstration...")
        assert t1_data["policy_id"] == "PB-THREAT-HIGH"
        results["T2"] = {
            "title": "High-severity control action selection",
            "status": "PASSED",
            "policy_id": t1_data["policy_id"],
            "actions": t1_data["actions"],
        }
        print(f" -> PASSED: Policy {t1_data['policy_id']} selected with actions: {t1_data['actions']}")

        # T3: Unique Bounded Scenario & Lab Boundary
        print("\n[T3] Running Scenario Generation & Boundary Enforcement Demonstration...")
        t3_resp = client.post(
            "/api/scenarios/run",
            json={
                "family": "ddos",
                "base_features": DDOS_FLOW_FEATURES,
                "target": "127.0.0.1",
                "duration_seconds": 10,
                "variation_ratio": 0.1,
                "seed": 42,
            },
        )
        assert t3_resp.status_code == 200
        t3_bad = client.post(
            "/api/scenarios/run",
            json={"family": "ddos", "base_features": DDOS_FLOW_FEATURES, "target": "8.8.8.8"},
        )
        assert t3_bad.status_code == 422
        t3_data = t3_resp.json()
        results["T3"] = {
            "title": "Unique bounded scenario published only to lab",
            "status": "PASSED",
            "scenario_id": t3_data["scenario"]["scenario_id"],
            "target": t3_data["scenario"]["target"],
            "external_rejection_code": t3_bad.status_code,
        }
        print(f" -> PASSED: Scenario {t3_data['scenario']['scenario_id']} bounded; external target rejected with HTTP 422")

        # T4: Successful Prevention Outcome
        print("\n[T4] Running Successful Prevention Outcome Demonstration...")
        t4_resp = client.post(
            "/api/scenarios/run",
            json={
                "family": "ddos",
                "base_features": DDOS_FLOW_FEATURES,
                "asset_criticality": 100,
                "force_simulated_bypass": False,
            },
        )
        assert t4_resp.status_code == 200
        t4_data = t4_resp.json()["incident"]
        assert t4_data["outcome"] == "blocked"
        results["T4"] = {
            "title": "Successful prevention shows blocked/contained outcome",
            "status": "PASSED",
            "outcome": t4_data["outcome"],
            "policy_id": t4_data["policy_id"],
            "timestamp": t4_data["created_at"],
            "control_actions_applied": len(t4_data["control_actions"]),
        }
        print(f" -> PASSED: Outcome={t4_data['outcome']} by policy {t4_data['policy_id']}")

        # T5: Controlled Bypass Evidence
        print("\n[T5] Running Controlled Bypass Demonstration...")
        t5_resp = client.post(
            "/api/scenarios/run",
            json={
                "family": "ddos",
                "base_features": DDOS_FLOW_FEATURES,
                "asset_criticality": 100,
                "force_simulated_bypass": True,
            },
        )
        assert t5_resp.status_code == 200
        t5_data = t5_resp.json()
        assert t5_data["incident"]["outcome"] == "bypassed"
        results["T5"] = {
            "title": "Controlled bypass shows bypass outcome and captured evidence",
            "status": "PASSED",
            "outcome": t5_data["incident"]["outcome"],
            "case_id": t5_data["learning"]["case"]["case_id"],
        }
        print(f" -> PASSED: Forced bypass captured; Learning case {t5_data['learning']['case']['case_id']} created")

        # T6: Bypass Weakness Classification & Learning Case
        print("\n[T6] Running Weakness Classification & Candidate Recommendation Demonstration...")
        t6_case = t5_data["learning"]["case"]
        t6_cand = t5_data["learning"]["candidate"]
        results["T6"] = {
            "title": "Bypass automatically creates weakness classification and learning case",
            "status": "PASSED",
            "weakness": t6_case["weakness"],
            "candidate_policy": t6_cand["proposed_policy_id"],
            "candidate_status": t6_cand["status"],
            "proposed_actions": t6_cand["actions"],
        }
        print(f" -> PASSED: Classified weakness={t6_case['weakness']}, proposed candidate={t6_cand['proposed_policy_id']} ({t6_cand['status']})")

        # T7: Candidate Policy Validation & History
        print("\n[T7] Running Automated Candidate Policy Validation & History Demonstration...")
        case_id = t6_case["case_id"]
        t7_val = client.post(f"/api/learning-cases/{case_id}/validate-automated")
        assert t7_val.status_code == 200
        t7_data = t7_val.json()
        assert t7_data["validation"]["status"] == "passed"
        comparison = t7_data["validation"]["comparison"]
        assert comparison["baseline"]["core_reached"] and not comparison["candidate"]["core_reached"]
        assert comparison["baseline"]["unavailable"] == comparison["candidate"]["unavailable"]
        assert comparison["baseline_actions"] != comparison["candidate_actions"]
        assert comparison["blocked_cases_tested"] >= 2 and not comparison["regressions"]
        assert set(comparison["benign_outcomes"]) == {"observed"}
        results["T7"] = {
            "comparison": comparison,
            "title": "Candidate validation shows evidence, benign regression and preserves versions",
            "status": "PASSED",
            "validation_status": t7_data["validation"]["status"],
            "bypass_retest_blocked": t7_data["validation"]["bypass_retest_blocked"],
            "benign_cases_tested": t7_data["validation"]["benign_cases_tested"],
            "benign_false_positives": t7_data["validation"]["benign_false_positives"],
        }
        print(f" -> PASSED: Automated replay blocked bypass; tested {t7_data['validation']['benign_cases_tested']} benign cases with 0 false positives")

        # T8: Policy Activation, Retest & Rollback
        print("\n[T8] Running Policy Activation, Bypass Retest & Rollback Demonstration...")
        scenario_id = t5_data["scenario"]["scenario_id"]
        t8_act = client.post(
            f"/api/learning-cases/{case_id}/activate",
            json={"operator": "acceptance_analyst", "confirmation": "ACTIVATE_SIMULATED_POLICY"},
        )
        assert t8_act.status_code == 200
        active_policy = t8_act.json()

        # Replay bypass scenario
        t8_replay = client.post(
            f"/api/scenarios/{scenario_id}/replay",
            json={"asset_criticality": 100, "force_simulated_bypass": False},
        )
        assert t8_replay.status_code == 200
        replayed_incident = t8_replay.json()["incident"]
        assert replayed_incident["outcome"] == "blocked"
        assert replayed_incident["observation"]["unavailable"] == comparison["baseline"]["unavailable"]
        assert not replayed_incident["observation"]["core_reached"]
        assert replayed_incident["policy_id"] == active_policy["id"]

        # Rollback
        t8_roll = client.post(
            f"/api/policies/{active_policy['id']}/rollback",
            json={"operator": "acceptance_analyst", "confirmation": "ROLLBACK_SIMULATED_POLICY"},
        )
        assert t8_roll.status_code == 200
        results["T8"] = {
            "title": "Approved policy retests bypass and records rollback",
            "status": "PASSED",
            "activated_policy": active_policy["id"],
            "replayed_outcome": replayed_incident["outcome"],
            "rollback_status": t8_roll.json()["status"],
        }
        print(f" -> PASSED: Activated policy {active_policy['id']} contained the retested scenario; rollback restored baseline")

        # T9: MTD Rotation & Hidden Identity
        print("\n[T9] Running Moving Target Defense (MTD) Rotation Demonstration...")
        t9_resp = client.post(
            "/api/scenarios/run",
            json={"family": "ddos", "base_features": DDOS_FLOW_FEATURES, "asset_criticality": 100},
        )
        assert t9_resp.status_code == 200
        t9_data = t9_resp.json()
        rotation = t9_data["mtd_rotation"]
        assert rotation is not None and rotation["old_alias"] != rotation["new_alias"]
        assert "trusted-hidden-core" not in str(t9_data)
        assert mapper.resolve_for_trusted_service(rotation["new_alias"]) == "trusted-hidden-core"
        assert client.get("/api/mtd/service/" + rotation["old_alias"]).status_code == 404
        assert client.get("/api/mtd/service/" + rotation["new_alias"]).json()["available"]
        results["T9"] = {
            "title": "MTD rotates external alias, preserves hidden stable identity and service continuity",
            "status": "PASSED",
            "old_alias": rotation["old_alias"],
            "new_alias": rotation["new_alias"],
            "stable_identity_hidden": True,
        }
        print(f" -> PASSED: Rotated alias {rotation['old_alias']} -> {rotation['new_alias']}; internal core identity protected")

        # T10: Multi-Format Reports Export
        print("\n[T10] Running Multi-Format Export Demonstration...")
        inc_json = client.get("/api/reports/incidents?format=json")
        inc_csv = client.get("/api/reports/incidents?format=csv")
        adaptive_json = client.get("/api/reports/adaptive")
        assert inc_json.status_code == 200
        assert inc_csv.status_code == 200
        assert adaptive_json.status_code == 200
        vendor = client.get(f"/api/reports/learning-cases/{case_id}/vendor-feedback").json()
        assert vendor["scenario_id"] == scenario_id and vendor["applied_controls"]
        assert vendor["evidence"]["features"] == t5_data["scenario"]["simulated_features"]
        results["T10"] = {
            "title": "Incident, policy and learning/audit reports export successfully",
            "status": "PASSED",
            "incidents_exported_json": len(inc_json.json()),
            "incidents_exported_csv_bytes": len(inc_csv.text),
            "adaptive_bundle_exported": True,
        }
        print(f" -> PASSED: Exported {len(inc_json.json())} incidents in JSON & CSV, and complete adaptive cycle bundle")

        coverage = []
        for family in profiles()["families"]:
            sample = client.post("/api/scenarios/run", json={"family": family, "seed": 42})
            sample.raise_for_status()
            scenario = sample.json()["scenario"]
            coverage.append({
                "expected": family, "active_prediction": scenario["predicted_family"],
                "active_match": scenario["predicted_family"] == family,
                "diagnostic_prediction": scenario["diagnostic_family"],
                "scores_available": len(scenario["diagnostic_scores"]),
                "scenario_id": scenario["scenario_id"], "incident_id": scenario["incident_id"],
            })
    finally:
        app.dependency_overrides.clear()

    report_payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "summary": "All T1-T10 Acceptance Demonstrations Passed Successfully",
        "total_demonstrations": 10,
        "passed": 10,
        "failed": 0,
        "evidence": results,
        "profile_checks": coverage,
        "scope": "T1-T10 use the DDoS demo. Profile comparisons are separate, training-derived examples.",
    }

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")
    print("\n" + "=" * 70)
    print(f"SUCCESS: All 10 acceptance demonstrations passed. Evidence saved to {report_path.as_posix()}")
    print("=" * 70)
    return report_payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=Path("reports/acceptance_evidence.json"))
    run_demonstrations(parser.parse_args().report)
