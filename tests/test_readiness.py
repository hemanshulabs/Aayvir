import json
import subprocess

from fastapi.testclient import TestClient

from aayvir.api import main
from aayvir.core.safety import EmergencyStopManager


def test_missing_models_keep_health_available_and_analysis_unavailable(monkeypatch):
    def missing_models():
        raise FileNotFoundError("active models have not been installed")

    monkeypatch.setattr(main, "load_active_versions", missing_models)
    with TestClient(main.app) as client:
        assert client.get("/health").status_code == 200
        status = client.get("/api/models/status").json()
        assert status["ready"] is False
        assert status["active_versions"] == {}
        response = client.post("/api/analyze", json={"features": {}})
        assert response.status_code == 503
        assert "Development models unavailable" in response.json()["detail"]


def test_failed_acceptance_run_does_not_return_old_pass_results(tmp_path, monkeypatch):
    reports = tmp_path / "reports"
    reports.mkdir()
    old_report = reports / "acceptance_evidence.json"
    old_report.write_text(json.dumps({"evidence": {"T1": {"status": "PASSED"}}}), encoding="utf-8")
    monkeypatch.setattr(main, "__file__", str(tmp_path / "src" / "aayvir" / "api" / "main.py"))
    monkeypatch.setattr(main, "emergency_stop_manager", EmergencyStopManager())

    def fail_runner(command, **kwargs):
        assert "--report" in command
        raise subprocess.CalledProcessError(1, command, stderr="Simulated test runner failure")

    monkeypatch.setattr(main.subprocess, "run", fail_runner)
    with TestClient(main.app) as client:
        response = client.post("/api/acceptance/run")
        assert response.status_code == 503
        assert "Simulated test runner failure" in response.json()["detail"]
