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


def test_ensure_model_bundle_hydrates_missing_artifacts(tmp_path, monkeypatch):
    import io
    import tarfile
    import httpx
    from aayvir.ml import bundle

    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "active_models.yaml").write_text(
        "version: 1\nmodels:\n  ddos:\n    version: dev-test.1\n    status: active_development\n",
        encoding="utf-8",
    )
    assert bundle.model_artifacts_ready(tmp_path) is False

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, content in [
            ("models/registry/ddos/dev-test.1/metadata.json", b"{}"),
            ("models/registry/ddos/dev-test.1/pipeline.joblib", b"stub-model"),
            ("reports/development_models.json", b"{}"),
        ]:
            info = tarfile.TarInfo(rel)
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))
    archive_bytes = buf.getvalue()

    transport = httpx.MockTransport(lambda request: httpx.Response(200, content=archive_bytes))
    orig_client = httpx.Client
    monkeypatch.setattr(bundle.httpx, "Client", lambda **kwargs: orig_client(transport=transport, **kwargs))

    assert bundle.ensure_model_bundle("https://example.invalid/models.tar.gz", base_dir=tmp_path) is True
    assert bundle.model_artifacts_ready(tmp_path) is True
