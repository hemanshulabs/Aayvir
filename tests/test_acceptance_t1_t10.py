"""Acceptance test suite executing T1-T10 industry specification demonstrations."""

from fastapi.testclient import TestClient
import pytest

from aayvir.adaptive.mtd import AliasMapper
from aayvir.api.main import (
    app,
    get_alias_mapper,
    get_incident_repository,
    get_lifecycle_repository,
    get_model_router,
)
from aayvir.core.safety import emergency_stop_manager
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


@pytest.fixture
def client(fixture_ddos_router):
    engine = make_engine("sqlite://")
    incidents = IncidentRepository(engine)
    lifecycle = LifecycleRepository(engine)
    incidents.initialize()
    lifecycle.initialize()

    mapper = AliasMapper("trusted-hidden-core", alias_prefix="ext-")

    app.dependency_overrides[get_model_router] = lambda: fixture_ddos_router
    app.dependency_overrides[get_incident_repository] = lambda: incidents
    app.dependency_overrides[get_lifecycle_repository] = lambda: lifecycle
    app.dependency_overrides[get_alias_mapper] = lambda: mapper

    if emergency_stop_manager.is_engaged():
        emergency_stop_manager.disengage("acceptance test setup")

    test_client = TestClient(app)
    yield test_client, incidents, lifecycle, mapper
    app.dependency_overrides.clear()


def test_t1_known_family_detection(client):
    """T1: Known-family detection shows family, confidence, severity and incident record."""
    c, incidents, _, _ = client
    resp = c.post("/api/analyze", json={"features": DDOS_FLOW_FEATURES, "asset_criticality": 100})
    assert resp.status_code == 200
    data = resp.json()
    assert data["family"] == "ddos"
    assert data["confidence"] > 0.6
    assert data["severity"] in {"high", "critical"}
    assert data["incident_id"].startswith("INC-")
    assert incidents.get(data["incident_id"]) is not None


def test_t2_high_severity_control_action_selection(client):
    """T2: High-severity event selects and shows a suitable control action."""
    c, _, _, _ = client
    resp = c.post("/api/analyze", json={"features": DDOS_FLOW_FEATURES, "asset_criticality": 100})
    assert resp.status_code == 200
    data = resp.json()
    assert data["policy_id"] == "PB-THREAT-HIGH"
    actions = data["actions"]
    assert "restrict_access" in actions
    assert "isolate_simulated_target" in actions
    assert "increase_monitoring" in actions


def test_t3_scenario_bounded_and_lab_only(client):
    """T3: A generated unique scenario is bounded and published only inside the virtual lab."""
    c, _, _, _ = client
    resp = c.post(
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
    assert resp.status_code == 200
    data = resp.json()
    scenario = data["scenario"]
    assert scenario["scenario_id"].startswith("SCN-")
    assert scenario["target"] == "127.0.0.1"
    assert scenario["duration_seconds"] == 10
    # Destination outside virtual lab is strictly rejected
    bad_resp = c.post(
        "/api/scenarios/run",
        json={"family": "ddos", "base_features": DDOS_FLOW_FEATURES, "target": "8.8.8.8"},
    )
    assert bad_resp.status_code == 422


def test_t4_successful_prevention_shows_contained_outcome(client):
    """T4: Successful prevention shows blocked/contained outcome, policy and timestamp."""
    c, _, _, _ = client
    resp = c.post(
        "/api/scenarios/run",
        json={
            "family": "ddos",
            "base_features": DDOS_FLOW_FEATURES,
            "asset_criticality": 100,
            "force_simulated_bypass": False,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    incident = data["incident"]
    assert incident["outcome"] == "blocked"
    assert incident["policy_id"] == "PB-THREAT-HIGH"
    assert "created_at" in incident
    assert len(incident["control_actions"]) >= 3


def test_t5_controlled_bypass_shows_captured_evidence(client):
    """T5: Controlled bypass shows bypass/affected outcome and captured evidence."""
    c, _, _, _ = client
    resp = c.post(
        "/api/scenarios/run",
        json={
            "family": "ddos",
            "base_features": DDOS_FLOW_FEATURES,
            "asset_criticality": 100,
            "force_simulated_bypass": True,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    incident = data["incident"]
    assert incident["outcome"] == "bypassed"
    assert data["learning"] is not None
    assert "evidence" in data["learning"]["case"]


def test_t6_bypass_creates_weakness_and_learning_case(client):
    """T6: Bypass automatically creates a weakness classification and learning case."""
    c, _, _, _ = client
    resp = c.post(
        "/api/scenarios/run",
        json={
            "family": "ddos",
            "base_features": DDOS_FLOW_FEATURES,
            "asset_criticality": 100,
            "force_simulated_bypass": True,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    case = data["learning"]["case"]
    assert case["case_id"].startswith("CASE-")
    assert case["family"] == "ddos"
    assert case["weakness"] in {"missing_control", "confidence_gap", "policy_mismatch"}
    candidate = data["learning"]["candidate"]
    assert candidate["status"] == "inactive_pending_validation"


def test_t7_candidate_validation_shows_evidence_and_history(client):
    """T7: Candidate policy validation shows pass/fail evidence and preserves versions."""
    c, _, _, _ = client
    run = c.post(
        "/api/scenarios/run",
        json={
            "family": "ddos",
            "base_features": DDOS_FLOW_FEATURES,
            "asset_criticality": 100,
            "force_simulated_bypass": True,
        },
    )
    case_id = run.json()["learning"]["case"]["case_id"]

    val_resp = c.post(f"/api/learning-cases/{case_id}/validate-automated")
    assert val_resp.status_code == 200
    val_data = val_resp.json()
    assert val_data["validation"]["status"] == "passed"
    assert val_data["validation"]["bypass_retest_blocked"] is True

    # Validate candidate revision and history
    c.post(
        f"/api/learning-cases/{case_id}/revise",
        json={"actions": ["restrict_access", "isolate_simulated_target", "increase_monitoring"], "operator": "lead"},
    )
    c.post(f"/api/learning-cases/{case_id}/validate-automated")
    hist_resp = c.get(f"/api/learning-cases/{case_id}/history")
    assert hist_resp.status_code == 200
    hist = hist_resp.json()
    assert len(hist["validations"]) >= 2
    assert len(hist["revisions"]) >= 1


def test_t8_approved_policy_activation_retest_and_rollback(client):
    """T8: Approved policy retests the same bypass scenario, activates, and records rollback."""
    c, _, lifecycle, _ = client
    run = c.post(
        "/api/scenarios/run",
        json={
            "family": "ddos",
            "base_features": DDOS_FLOW_FEATURES,
            "asset_criticality": 100,
            "force_simulated_bypass": True,
        },
    )
    case_id = run.json()["learning"]["case"]["case_id"]
    scenario_id = run.json()["scenario"]["scenario_id"]

    # Validate
    c.post(f"/api/learning-cases/{case_id}/validate-automated")

    # Activation requires explicit confirmation
    act_resp = c.post(
        f"/api/learning-cases/{case_id}/activate",
        json={"operator": "secops_admin", "confirmation": "ACTIVATE_SIMULATED_POLICY"},
    )
    assert act_resp.status_code == 200
    policy = act_resp.json()
    assert policy["status"] == "active_lab"
    assert policy["id"] == "PB-ADAPT-DDOS"

    # Retest the same bypass scenario with replay
    replay_resp = c.post(
        f"/api/scenarios/{scenario_id}/replay",
        json={"asset_criticality": 100, "force_simulated_bypass": False},
    )
    assert replay_resp.status_code == 200
    replayed = replay_resp.json()
    assert replayed["incident"]["outcome"] == "blocked"
    assert replayed["incident"]["policy_id"] == "PB-ADAPT-DDOS"

    # Rollback to configured baseline
    roll_resp = c.post(
        f"/api/policies/{policy['id']}/rollback",
        json={"operator": "secops_admin", "confirmation": "ROLLBACK_SIMULATED_POLICY"},
    )
    assert roll_resp.status_code == 200
    assert roll_resp.json()["status"] == "rolled_back"
    assert lifecycle.active_policies() == []


def test_t9_mtd_rotates_alias_preserving_hidden_identity(client):
    """T9: MTD rotates external alias, preserves hidden stable identity and service continuity."""
    c, _, _, mapper = client
    resp = c.post(
        "/api/scenarios/run",
        json={
            "family": "ddos",
            "base_features": DDOS_FLOW_FEATURES,
            "asset_criticality": 100,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    rotation = data["mtd_rotation"]
    assert rotation is not None
    assert rotation["rotation_id"].startswith("MTD-")
    assert rotation["old_alias"] != rotation["new_alias"]
    assert "trusted-hidden-core" not in str(data)
    assert mapper.resolve_for_trusted_service(rotation["new_alias"]) == "trusted-hidden-core"


def test_t10_incident_policy_and_learning_reports_export(client):
    """T10: Incident, policy, and learning/audit reports export successfully."""
    c, _, _, _ = client
    # Generate some activity first
    c.post(
        "/api/scenarios/run",
        json={
            "family": "ddos",
            "base_features": DDOS_FLOW_FEATURES,
            "asset_criticality": 100,
            "force_simulated_bypass": True,
        },
    )

    # Export incidents JSON and CSV
    json_export = c.get("/api/reports/incidents?format=json")
    assert json_export.status_code == 200
    assert len(json_export.json()) >= 1

    csv_export = c.get("/api/reports/incidents?format=csv")
    assert csv_export.status_code == 200
    assert "incident_id" in csv_export.text

    # Export adaptive cycle bundle
    bundle_export = c.get("/api/reports/adaptive")
    assert bundle_export.status_code == 200
    bundle = bundle_export.json()
    assert bundle["simulation_only"] is True
    assert "scenarios" in bundle
    assert "learning_cases" in bundle
    assert "audit_records" in bundle
