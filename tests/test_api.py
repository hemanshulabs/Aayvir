"""Tests for FastAPI safety endpoints and health checks."""

from fastapi.testclient import TestClient
from aayvir.api.main import app
from aayvir.core.safety import emergency_stop_manager


client = TestClient(app)


def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["mode"] == "simulation-only"
    assert "emergency_stop" in data


def test_safety_emergency_stop_and_resume_flow():
    # Make sure we start disengaged
    if emergency_stop_manager.is_engaged():
        emergency_stop_manager.disengage("Clean test start")

    # Check status
    res = client.get("/api/safety/status")
    assert res.status_code == 200
    assert res.json()["engaged"] is False

    # Engage
    stop_payload = {"reason": "Integration drill triggered", "operator": "sec_ops"}
    res_stop = client.post("/api/safety/emergency-stop", json=stop_payload)
    assert res_stop.status_code == 200
    stop_data = res_stop.json()
    assert stop_data["action"] == "ENGAGED"
    assert stop_data["reason"] == "Integration drill triggered"
    assert stop_data["operator"] == "sec_ops"

    # Verify status changed
    res_status = client.get("/api/safety/status")
    assert res_status.json()["engaged"] is True

    # Health check reflects change
    res_health = client.get("/health")
    assert res_health.json()["emergency_stop"] is True

    # Resume
    resume_payload = {"reason": "Integration drill completed successfully", "operator": "sec_ops"}
    res_resume = client.post("/api/safety/resume", json=resume_payload)
    assert res_resume.status_code == 200
    resume_data = res_resume.json()
    assert resume_data["action"] == "DISENGAGED"

    # Audit list
    res_audit = client.get("/api/safety/audit")
    assert res_audit.status_code == 200
    audit_list = res_audit.json()
    assert len(audit_list) >= 2
    assert audit_list[0]["action"] == "DISENGAGED"
