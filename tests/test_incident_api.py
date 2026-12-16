"""Tests for persisted simulated analysis API behavior."""

from dataclasses import dataclass

from fastapi.testclient import TestClient

from aayvir.adaptive.mtd import AliasMapper
from aayvir.api.main import (
    app,
    get_alias_mapper,
    get_incident_repository,
    get_lifecycle_repository,
    get_model_router,
)
from aayvir.core.safety import emergency_stop_manager
from aayvir.ml.inference import FamilyPrediction
from aayvir.storage.database import make_engine
from aayvir.storage.incidents import IncidentRepository
from aayvir.storage.lifecycle import LifecycleRepository


@dataclass
class FakeRouter:
    def predict(self, features):
        return FamilyPrediction(
            family="ddos",
            confidence=0.95,
            detected=True,
            model_version="test",
            probabilities={"ddos": 0.95},
            reason="test router",
        )


@dataclass
class BenignAwareFakeRouter:
    def predict(self, features):
        if features.get("packets_per_second", 0) > 10.0 or features.get("source_packets", 0) > 50:
            return FamilyPrediction(
                family="ddos",
                confidence=0.95,
                detected=True,
                model_version="test",
                probabilities={"ddos": 0.95},
                reason="test router attack",
            )
        return FamilyPrediction(
            family="unknown",
            confidence=0.01,
            detected=False,
            model_version=None,
            probabilities={"ddos": 0.01},
            reason="test router benign",
        )


def _repository() -> IncidentRepository:
    repository = IncidentRepository(make_engine("sqlite://"))
    repository.initialize()
    return repository


def _repositories() -> tuple[IncidentRepository, LifecycleRepository]:
    engine = make_engine("sqlite://")
    incidents = IncidentRepository(engine)
    lifecycle = LifecycleRepository(engine)
    incidents.initialize()
    lifecycle.initialize()
    return incidents, lifecycle


FEATURES = {
    "duration_seconds": 10.0,
    "source_packets": 100.0,
    "destination_packets": 80.0,
    "source_bytes": 5000.0,
    "destination_bytes": 4000.0,
    "packets_per_second": 18.0,
    "bytes_per_second": 900.0,
}


def test_analyze_persists_and_lists_incident():
    repository, lifecycle = _repositories()
    app.dependency_overrides[get_model_router] = lambda: FakeRouter()
    app.dependency_overrides[get_incident_repository] = lambda: repository
    app.dependency_overrides[get_lifecycle_repository] = lambda: lifecycle
    if emergency_stop_manager.is_engaged():
        emergency_stop_manager.disengage("test setup")
    try:
        client = TestClient(app)
        response = client.post(
            "/api/analyze",
            headers={"X-Request-ID": "test-analysis-001"},
            json={"features": {"duration_seconds": 1.0}, "asset_criticality": 80},
        )
        assert response.status_code == 200
        assert response.headers["X-Request-ID"] == "test-analysis-001"
        incident = response.json()
        assert incident["family"] == "ddos"
        assert incident["simulated"] is True
        assert "risk_config=1.0.0" in incident["reason"]
        assert len(incident["control_actions"]) == 3
        assert {item["adapter"] for item in incident["control_actions"]} == {
            "simulated_firewall",
            "simulated_ids",
        }
        listing = client.get("/api/incidents", params={"family": "ddos"})
        assert listing.status_code == 200
        assert listing.json()[0]["incident_id"] == incident["incident_id"]
        detail = client.get(f"/api/incidents/{incident['incident_id']}")
        assert detail.status_code == 200
        assert len(detail.json()["control_actions"]) == 3
        csv_export = client.get("/api/reports/incidents", params={"format": "csv"})
        assert csv_export.status_code == 200
        assert "incident_id" in csv_export.text
        json_export = client.get("/api/reports/incidents", params={"format": "json"})
        assert json_export.status_code == 200
        assert json_export.json()[0]["incident_id"] == incident["incident_id"]
        schema = client.get("/api/system/schema")
        assert schema.status_code == 200
        assert schema.json()["ready"] is True
        assert schema.json()["current_version"] == 5
        audit = client.get("/api/audit", params={"request_id": "test-analysis-001"})
        assert audit.status_code == 200
        assert audit.json()[0]["event_type"] == "incident_analyzed"
        assert audit.json()[0]["entity_id"] == incident["incident_id"]
    finally:
        app.dependency_overrides.clear()


def test_emergency_stop_blocks_analysis():
    repository, lifecycle = _repositories()
    app.dependency_overrides[get_model_router] = lambda: FakeRouter()
    app.dependency_overrides[get_incident_repository] = lambda: repository
    app.dependency_overrides[get_lifecycle_repository] = lambda: lifecycle
    emergency_stop_manager.engage("API blocking test")
    try:
        response = TestClient(app).post("/api/analyze", json={"features": {"x": 1.0}})
        assert response.status_code == 423
        assert repository.list() == []
    finally:
        emergency_stop_manager.disengage("API blocking test complete")
        app.dependency_overrides.clear()


def test_scenario_bypass_persists_learning_validation_and_mtd_audit():
    incidents, lifecycle = _repositories()
    app.dependency_overrides[get_model_router] = lambda: BenignAwareFakeRouter()
    app.dependency_overrides[get_incident_repository] = lambda: incidents
    app.dependency_overrides[get_lifecycle_repository] = lambda: lifecycle
    app.dependency_overrides[get_alias_mapper] = lambda: AliasMapper("private-test-core")
    if emergency_stop_manager.is_engaged():
        emergency_stop_manager.disengage("test setup")
    try:
        client = TestClient(app)
        response = client.post(
            "/api/scenarios/run",
            json={
                "family": "ddos",
                "base_features": FEATURES,
                "asset_criticality": 100,
                "force_simulated_bypass": True,
                "seed": 11,
            },
        )
        assert response.status_code == 200
        body = response.json()
        assert body["incident"]["outcome"] == "bypassed"
        assert {
            action["status"] for action in body["incident"]["control_actions"]
        } == {"simulated_ineffective"}
        assert body["learning"]["candidate"]["status"] == "inactive_pending_validation"
        assert body["mtd_rotation"]["severity"] == "critical"
        assert "private-test-core" not in response.text
        assert body["safety_boundary"].startswith("feature-level simulation")

        case_id = body["learning"]["case"]["case_id"]
        incident_detail = client.get(
            f"/api/incidents/{body['incident']['incident_id']}"
        ).json()
        assert incident_detail["scenario"]["scenario_id"] == body["scenario"]["scenario_id"]
        assert incident_detail["learning"]["case"]["case_id"] == case_id
        assert (
            incident_detail["mtd_rotations"][0]["rotation_id"]
            == body["mtd_rotation"]["rotation_id"]
        )
        validation = client.post(
            f"/api/learning-cases/{case_id}/validate",
            json={
                "bypass_retest_blocked": True,
                "benign_cases_tested": 100,
                "benign_false_positives": 1,
                "service_continuity_passed": True,
                "safety_checks_passed": True,
            },
        )
        assert validation.status_code == 200
        validated = validation.json()
        assert validated["validation"]["status"] == "passed"
        assert validated["candidate"]["status"] == "inactive_pending_validation"
        unverified = client.post(
            f"/api/learning-cases/{case_id}/activate",
            json={"operator": "test_operator", "confirmation": "ACTIVATE_SIMULATED_POLICY"},
        )
        assert unverified.status_code == 409
        assert client.post(f"/api/learning-cases/{case_id}/validate-automated").json()["validation"]["status"] == "passed"
        activation = client.post(
            f"/api/learning-cases/{case_id}/activate",
            json={"operator": "test_operator", "confirmation": "ACTIVATE_SIMULATED_POLICY"},
        )
        assert activation.status_code == 200
        policy = activation.json()
        assert policy["status"] == "active_lab"
        assert policy["id"] == "PB-ADAPT-DDOS"
        assert client.get("/api/policies/versions").json()[0]["status"] == "active_lab"
        selected = client.post(
            "/api/analyze",
            json={"features": FEATURES, "asset_criticality": 100},
        )
        assert selected.status_code == 200
        assert selected.json()["policy_id"] == "PB-ADAPT-DDOS"

        rollback = client.post(
            f"/api/policies/{policy['id']}/rollback",
            json={"operator": "test_operator", "confirmation": "ROLLBACK_SIMULATED_POLICY"},
        )
        assert rollback.status_code == 200
        assert rollback.json()["status"] == "rolled_back"
        assert lifecycle.active_policies() == []
        assert len(client.get("/api/learning-cases").json()) == 1
        assert len(client.get("/api/scenarios").json()) == 1
        assert len(client.get("/api/mtd/rotations").json()) == 2
        assert len(client.get("/api/control-actions").json()) >= 3
        adaptive_export = client.get("/api/reports/adaptive")
        assert adaptive_export.status_code == 200
        assert adaptive_export.json()["simulation_only"] is True
        feedback = client.get(f"/api/reports/learning-cases/{case_id}/vendor-feedback")
        assert feedback.status_code == 200
        assert feedback.json()["delivery"] == "local_export_only"
    finally:
        app.dependency_overrides.clear()


def test_bounded_batch_and_exact_replay_preserve_lineage():
    incidents, lifecycle = _repositories()
    app.dependency_overrides[get_model_router] = lambda: FakeRouter()
    app.dependency_overrides[get_incident_repository] = lambda: incidents
    app.dependency_overrides[get_lifecycle_repository] = lambda: lifecycle
    app.dependency_overrides[get_alias_mapper] = lambda: AliasMapper("private-test-core")
    if emergency_stop_manager.is_engaged():
        emergency_stop_manager.disengage("test setup")
    try:
        client = TestClient(app)
        item = {
            "family": "ddos",
            "base_features": FEATURES,
            "asset_criticality": 30,
            "variation_ratio": 0.1,
        }
        batch = client.post("/api/scenarios/batch", json={"scenarios": [item, item]})
        assert batch.status_code == 200
        assert batch.json()["count"] == 2
        first = batch.json()["results"][0]["scenario"]

        detail = client.get(f"/api/scenarios/{first['scenario_id']}")
        assert detail.status_code == 200
        replay = client.post(
            f"/api/scenarios/{first['scenario_id']}/replay",
            json={"asset_criticality": 30},
        )
        assert replay.status_code == 200
        replayed = replay.json()["scenario"]
        assert replayed["replay_of"] == first["scenario_id"]
        assert replayed["simulated_features"] == first["simulated_features"]
        assert len(lifecycle.list_scenarios()) == 3

        oversized = client.post(
            "/api/scenarios/batch", json={"scenarios": [item, item, item, item, item, item]}
        )
        assert oversized.status_code == 422
        assert len(lifecycle.list_scenarios()) == 3
    finally:
        app.dependency_overrides.clear()


def test_scenario_rejects_external_target_and_emergency_stop():
    incidents, lifecycle = _repositories()
    app.dependency_overrides[get_model_router] = lambda: FakeRouter()
    app.dependency_overrides[get_incident_repository] = lambda: incidents
    app.dependency_overrides[get_lifecycle_repository] = lambda: lifecycle
    app.dependency_overrides[get_alias_mapper] = lambda: AliasMapper("private-test-core")
    client = TestClient(app)
    request = {"family": "ddos", "base_features": FEATURES}
    try:
        external = client.post(
            "/api/scenarios/run", json={**request, "target": "192.0.2.10"}
        )
        assert external.status_code == 422
        emergency_stop_manager.engage("scenario blocking test")
        stopped = client.post("/api/scenarios/run", json=request)
        assert stopped.status_code == 423
        assert incidents.list() == []
        assert lifecycle.list_scenarios() == []
    finally:
        if emergency_stop_manager.is_engaged():
            emergency_stop_manager.disengage("scenario blocking test complete")
        app.dependency_overrides.clear()


def test_automated_validation_candidate_revision_and_history_api():
    incidents, lifecycle = _repositories()
    app.dependency_overrides[get_model_router] = lambda: BenignAwareFakeRouter()
    app.dependency_overrides[get_incident_repository] = lambda: incidents
    app.dependency_overrides[get_lifecycle_repository] = lambda: lifecycle
    app.dependency_overrides[get_alias_mapper] = lambda: AliasMapper("private-test-core")
    if emergency_stop_manager.is_engaged():
        emergency_stop_manager.disengage("test setup")
    client = TestClient(app)
    try:
        run = client.post(
            "/api/scenarios/run",
            json={
                "family": "ddos",
                "base_features": FEATURES,
                "asset_criticality": 100,
                "force_simulated_bypass": True,
            },
        )
        assert run.status_code == 200
        case_id = run.json()["learning"]["case"]["case_id"]

        # Test automated validation
        auto_val = client.post(f"/api/learning-cases/{case_id}/validate-automated")
        assert auto_val.status_code == 200
        auto_val_data = auto_val.json()
        assert auto_val_data["validation"]["status"] == "passed"
        assert auto_val_data["validation"]["bypass_retest_blocked"] is True

        # Test candidate revision
        rev = client.post(
            f"/api/learning-cases/{case_id}/revise",
            json={
                "actions": ["restrict_access", "isolate_simulated_target", "increase_monitoring"],
                "operator": "secops_lead",
            },
        )
        assert rev.status_code == 200
        rev_data = rev.json()
        assert rev_data["candidate"]["status"] == "inactive_pending_validation"
        assert rev_data["candidate"]["revision"] == 1
        assert "isolate_simulated_target" in rev_data["candidate"]["actions"]

        # Validate revised candidate with automated validation
        auto_val2 = client.post(f"/api/learning-cases/{case_id}/validate-automated")
        assert auto_val2.status_code == 200
        assert auto_val2.json()["validation"]["status"] == "failed"
        assert "No change" in auto_val2.json()["validation"]["reason"]

        # Check history endpoint
        history = client.get(f"/api/learning-cases/{case_id}/history")
        assert history.status_code == 200
        history_data = history.json()
        assert len(history_data["validations"]) >= 2
        assert len(history_data["revisions"]) >= 1
    finally:
        app.dependency_overrides.clear()


def test_retention_api_preview_and_prune():
    incidents, lifecycle = _repositories()
    app.dependency_overrides[get_model_router] = lambda: BenignAwareFakeRouter()
    app.dependency_overrides[get_incident_repository] = lambda: incidents
    app.dependency_overrides[get_lifecycle_repository] = lambda: lifecycle
    app.dependency_overrides[get_alias_mapper] = lambda: AliasMapper("private-test-core")
    client = TestClient(app)
    try:
        # Create an incident
        client.post("/api/analyze", json={"features": FEATURES, "asset_criticality": 100})
        preview = client.post("/api/storage/retention/preview", json={"older_than_days": 0})
        assert preview.status_code == 200
        assert "records_to_prune" in preview.json()

        # Prune with wrong confirmation fails
        bad_prune = client.post(
            "/api/storage/retention/prune",
            json={"confirmation": "INVALID", "operator": "admin", "older_than_days": 0},
        )
        assert bad_prune.status_code == 422

        # Prune with correct confirmation succeeds
        prune = client.post(
            "/api/storage/retention/prune",
            json={"confirmation": "CONFIRM_PRUNE_RECORDS", "operator": "admin", "older_than_days": 0},
        )
        assert prune.status_code == 200
        assert prune.json()["pruned"] is True
        assert prune.json()["deleted_counts"]["incidents"] >= 1
    finally:
        app.dependency_overrides.clear()


def test_multiple_bypass_cases_for_same_family_allocate_next_policy_version():
    incidents, lifecycle = _repositories()
    app.dependency_overrides[get_model_router] = lambda: BenignAwareFakeRouter()
    app.dependency_overrides[get_incident_repository] = lambda: incidents
    app.dependency_overrides[get_lifecycle_repository] = lambda: lifecycle
    app.dependency_overrides[get_alias_mapper] = lambda: AliasMapper("private-test-core")
    if emergency_stop_manager.is_engaged():
        emergency_stop_manager.disengage("test setup")
    client = TestClient(app)
    try:
        r1 = client.post(
            "/api/scenarios/run",
            json={"family": "ddos", "base_features": FEATURES, "asset_criticality": 100, "force_simulated_bypass": True, "seed": 1},
        )
        c1 = r1.json()["learning"]["case"]["case_id"]
        assert client.post(f"/api/learning-cases/{c1}/validate-automated").status_code == 200
        a1 = client.post(
            f"/api/learning-cases/{c1}/activate",
            json={"operator": "test_op", "confirmation": "ACTIVATE_SIMULATED_POLICY"},
        )
        assert a1.status_code == 200
        assert a1.json()["version"] == 2

        # Activating the same case twice must still fail cleanly with 409
        dup = client.post(
            f"/api/learning-cases/{c1}/activate",
            json={"operator": "test_op", "confirmation": "ACTIVATE_SIMULATED_POLICY"},
        )
        assert dup.status_code == 409

        # A second bypass case for the same family increments to version 3 instead of colliding with 409
        r2 = client.post(
            "/api/scenarios/run",
            json={"family": "ddos", "base_features": FEATURES, "asset_criticality": 100, "force_simulated_bypass": True, "seed": 2},
        )
        c2 = r2.json()["learning"]["case"]["case_id"]
        assert client.post(f"/api/learning-cases/{c2}/validate-automated").status_code == 200
        a2 = client.post(
            f"/api/learning-cases/{c2}/activate",
            json={"operator": "test_op", "confirmation": "ACTIVATE_SIMULATED_POLICY"},
        )
        assert a2.status_code == 200
        assert a2.json()["version"] == 3

        cases = {item["case"]["case_id"]: item for item in client.get("/api/learning-cases").json()}
        assert cases[c1]["candidate"]["status"] == "superseded"
        assert cases[c2]["candidate"]["status"] == "active"
        rollback = client.post("/api/policies/PB-ADAPT-DDOS/rollback", json={
            "operator": "test_op", "confirmation": "ROLLBACK_SIMULATED_POLICY"})
        assert rollback.status_code == 200
        assert lifecycle.active_policies()[0]["version"] == 2
        assert lifecycle.get_learning_case(c1)["candidate"]["status"] == "active"
    finally:
        app.dependency_overrides.clear()
