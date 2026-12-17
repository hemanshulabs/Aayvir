"""Cross-component checks of the lab, policy evidence and live dashboard."""
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from aayvir.adaptive.mtd import AliasMapper
from aayvir.adaptive.scenarios import profiles
from aayvir.adaptive.validation import DEFAULT_BENIGN_REGRESSION_SUITE
from aayvir.api.main import (
    app, get_incident_repository, get_lifecycle_repository, get_model_router, get_alias_mapper,
)
from aayvir.lab.adapters import HostOnlyLabController
from aayvir.storage.database import make_engine
from aayvir.storage.incidents import IncidentRepository
from aayvir.storage.lifecycle import LifecycleRepository


@pytest.fixture
def lab(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'lab.db'}")
    history = IncidentRepository(engine)
    history.initialize()
    store = LifecycleRepository(engine)
    mapper = AliasMapper("test-private", engine=engine)
    app.dependency_overrides.update({
        get_incident_repository: lambda: history,
        get_lifecycle_repository: lambda: store,
        get_alias_mapper: lambda: mapper,
    })
    try:
        yield TestClient(app), engine
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_alias_survives_restart_and_old_mapping_is_retired(lab, fixture_ddos_router):
    client, engine = lab
    app.dependency_overrides[get_model_router] = lambda: fixture_ddos_router
    sample = {**DEFAULT_BENIGN_REGRESSION_SUITE[0], "packets_per_second": 25}
    before = client.get("/api/mtd/status").json()["alias"]
    result = client.post("/api/analyze", json={"features": sample, "asset_criticality": 100}).json()
    new = result["mtd_rotation"]["new_alias"]
    assert before != new
    restarted = AliasMapper("unused", engine=engine)
    assert restarted.current_alias == new
    assert restarted.resolve_for_trusted_service(new) == "test-private"
    assert client.get("/api/mtd/service/" + before).status_code == 404
    assert client.get("/api/mtd/service/" + new).json() == {"available": True}
    assert "test-private" not in client.get("/api/reports/adaptive").text
    assert client.get("/api/overview").json()["counts"]["total"] == 1
    assert client.get("/api/incidents?policy_version=99").json() == []


@pytest.mark.parametrize(("action", "status", "outcome"), [
    ("increase_monitoring", 200, "observed"), ("rate_limit", 429, "blocked"),
    ("restrict_access", 403, "blocked"), ("quarantine", 423, "blocked"),
    ("redirect_to_decoy", 200, "blocked"),
])
def test_recorded_lab_response(action, status, outcome):
    controller = HostOnlyLabController()
    assert controller.execute_controls([action])[0].value == outcome
    assert controller.observation["http_status"] == status
    assert controller.observation["core_reached"] == (outcome == "observed")
    assert controller.observation["inspected"] == (action == "increase_monitoring")


def test_replay_keeps_outage_and_unchanged_candidate_fails(lab, fixture_ddos_router):
    client, _ = lab
    app.dependency_overrides[get_model_router] = lambda: fixture_ddos_router
    sample = {**DEFAULT_BENIGN_REGRESSION_SUITE[0], "packets_per_second": 25}
    result = client.post("/api/scenarios/run", json={
        "family": "ddos", "base_features": sample, "asset_criticality": 100,
        "force_simulated_bypass": True,
    }).json()
    scenario = result["scenario"]
    path = "/api/learning-cases/" + result["learning"]["case"]["case_id"]
    replay = client.post("/api/scenarios/" + scenario["scenario_id"] + "/replay", json={}).json()
    assert replay["incident"]["outcome"] == "bypassed"
    assert replay["scenario"]["unavailable"] == scenario["unavailable"]
    assert replay["scenario"]["asset_criticality"] == 100
    assert replay["scenario"]["simulated_features"] == scenario["simulated_features"]
    validation = client.post(path + "/validate-automated").json()["validation"]
    assert validation["status"] == "passed"
    assert validation["comparison"]["benign_outcomes"] == ["observed"] * 5
    assert client.post(path + "/revise", json={"actions": result["incident"]["actions"]}).status_code == 200
    assert client.post(path + "/validate-automated").json()["validation"]["status"] == "failed"
    assert client.post(path + "/activate", json={"confirmation": "ACTIVATE_SIMULATED_POLICY",
                                                  "operator": "test"}).status_code == 409


def test_all_profiles_are_scored_without_promoting_diagnostic_models(lab):
    client, _ = lab
    data = profiles()
    if not all(Path("models/registry", k, data["version"], "pipeline.joblib").exists()
               for k in data["families"]):
        pytest.skip("Full development model bundle required")
    active = client.get("/api/models/status").json()["loaded_families"]
    for family in data["families"]:
        result = client.post("/api/scenarios/run", json={"family": family, "seed": 1})
        assert result.status_code == 200, result.text
        scenario = result.json()["scenario"]
        assert set(scenario["diagnostic_scores"]) == set(data["families"])
        assert scenario["predicted_family"] in [*active, "unknown"]
        assert scenario["family"] == family
        assert scenario["profile_version"] == data["version"]
    assert client.get("/api/overview").json()["counts"]["total"] == 8


def test_dashboard_lifecycle(lab, monkeypatch, fixture_ddos_router):
    from streamlit.testing.v1 import AppTest

    client, _ = lab
    app.dependency_overrides[get_model_router] = lambda: fixture_ddos_router
    monkeypatch.setenv("AAYVIR_API_URL", "http://testserver")
    def local_request(method, url, **kwargs):
        assert url.startswith("http://testserver/")
        return client.request(method, url, json=kwargs.get("json"))
    monkeypatch.setattr(httpx, "request", local_request)
    dashboard = AppTest.from_file(str(Path("src/aayvir/dashboard/app.py").resolve()), default_timeout=45)
    dashboard.run()
    def check():
        assert not dashboard.exception, [e.message for e in dashboard.exception]
        assert not dashboard.error, [e.value for e in dashboard.error]
    def click(label):
        next(b for b in dashboard.button if b.label == label).click().run()
        check()
    check()
    next(b for b in dashboard.selectbox if b.label == "Choose a sample").select("Defense bypass")
    click("Run simulation")
    dashboard.run()
    check()
    assert len(dashboard.get("plotly_chart")) == 2
    assert any("Critical" in e.value for e in dashboard.warning)
    click("Test suggested rule")
    next(b for b in dashboard.checkbox if b.label == "Use this rule in future simulations").check().run()
    click("Activate rule")
    click("Retest after activation")
    next(b for b in dashboard.checkbox if b.label == "Restore preceding policy").check().run()
    click("Roll back policy")
    click("Run scenarios")
    click("Prepare exports")
    next(b for b in dashboard.selectbox if b.label == "Inspect incident").select(
        client.get("/api/incidents").json()[0]["incident_id"]).run()
    check()
    click("Replay saved conditions")
    assert client.get("/api/overview").json()["counts"]["total"] >= 3


def test_scenario_volume_reserves_whole_batches_and_expires():
    from aayvir.core.safety import DispatchWindow
    window = DispatchWindow()
    assert window.admit(4, 5, 0)
    assert not window.admit(2, 5, 1)
    assert window.admit(1, 5, 2)
    assert not window.admit(1, 5, 59)
    assert window.admit(4, 5, 60)


def test_profile_variation_preserves_counts_and_rate_relationships():
    from aayvir.adaptive.scenarios import generate_scenario
    base = DEFAULT_BENIGN_REGRESSION_SUITE[0]
    sample = generate_scenario("ddos", base, preserve_counts=True, seed=12).simulated_features
    assert sample["duration_seconds"] != base["duration_seconds"]
    for key in ("source_packets", "destination_packets", "source_bytes", "destination_bytes"):
        assert sample[key] == base[key]
    for key in ("packets_per_second", "bytes_per_second"):
        assert sample[key] * sample["duration_seconds"] == pytest.approx(base[key] * base["duration_seconds"])


def test_policy_evidence_separates_severity_from_safety(lab, fixture_ddos_router):
    client, _ = lab
    app.dependency_overrides[get_model_router] = lambda: fixture_ddos_router
    url = "/api/policies/health"
    empty = client.get(url).json()
    assert not empty["events"]
    assert all(sum(p["counts"].values()) == 0 for p in empty["policies"])
    sample = DEFAULT_BENIGN_REGRESSION_SUITE[0]
    client.post("/api/analyze", json={"features": sample}).raise_for_status()
    body = dict(family="ddos", asset_criticality=100, base_features={**sample, "packets_per_second": 20})
    client.post("/api/scenarios/run", json=body).raise_for_status()
    failed = client.post("/api/scenarios/run", json=dict(body, force_simulated_bypass=True)).json()
    path = "/api/learning-cases/" + failed["learning"]["case"]["case_id"]
    client.post(path + "/validate-automated").raise_for_status()
    client.post(path + "/activate", json={"operator": "test", "confirmation": "ACTIVATE_SIMULATED_POLICY"}).raise_for_status()
    client.post("/api/scenarios/" + failed["scenario"]["scenario_id"] + "/replay", json={}).raise_for_status()
    report = client.get(url).json()
    fixed, broken, blocked, monitored = report["events"]
    assert monitored["state"] == "Unverified"
    assert blocked["severity"] == "critical" and blocked["state"] == "Safe"
    assert broken["state"] == "Critical" and "outage" in broken["reason"]
    assert fixed["state"] == "Safe" and fixed["http_status"] == 423
    assert {r["status"] for r in fixed["controls"]} == {"Unavailable", "Applied"}
    assert sum(sum(p["counts"].values()) for p in report["policies"]) == 4
    assert "test-private" not in str(report)


def test_html_report_scores_and_refresh(lab, fixture_ddos_router):
    from base64 import b64decode
    client, _ = lab
    app.dependency_overrides[get_model_router] = lambda: fixture_ddos_router
    assert "Live defence report" in client.get("/").text
    assert "Policy Health" in client.get("/portal").text
    first = client.get("/api/report")
    assert not first.json()["events"]
    headers = {"If-None-Match": first.headers["etag"]}
    assert client.get("/api/report", headers=headers).status_code == 304
    sample = {**DEFAULT_BENIGN_REGRESSION_SUITE[0], "packets_per_second": 25}
    client.post("/api/analyze", json={"features": sample}).raise_for_status()
    response = client.get("/api/report", headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert len(data["figures"]) == 6
    assert all(b64decode(image).startswith(bytes([137, 80, 78, 71])) for image in data["figures"].values())
    event = data["events"][0]
    assert event["prediction"]["version"] == "fixture"
    assert event["prediction"]["scores"]["ddos"] == event["confidence"]
    result = client.get(f"/api/report/{event['id']}/scores").json()
    assert result["family"] == "ddos" and result["versions"]["ddos"] == "fixture"
    assert len(client.get("/api/incidents").json()) == 1
    assert "test-private" not in response.text


def test_web_interface_parity_and_system_status(lab, fixture_ddos_router):
    client, _ = lab
    app.dependency_overrides[get_model_router] = lambda: fixture_ddos_router
    root_html = client.get("/").text
    portal_html = client.get("/portal").text
    assert 'data-default-view="report"' in root_html
    assert 'data-default-view="demo"' in portal_html
    for marker in (
        "Live defence report",
        "Run a simulation",
        "Policy Health",
        "Scenario lab",
        "Review bypass cases",
        "Incident history",
        "Reports &amp; tools",
    ):
        assert marker in root_html
        assert marker in portal_html
    status = client.get("/api/system/status")
    assert status.status_code == 200
    payload = status.json()
    assert payload["mode"] == "simulation-only"
    assert payload["models"]["ready"] is True
    assert "127.0.0.1" in payload["allowed_targets"]
    assert payload["schema"]["current_version"] >= 5
    assert "Model self-learning" in root_html
    assert "btn-theme" in root_html
    assert "page-loader" in root_html
    assert "top-progress" in root_html


def test_dark_theme_charts_and_self_learning_cycle(lab, fixture_ddos_router):
    from base64 import b64decode

    client, _ = lab
    app.dependency_overrides[get_model_router] = lambda: fixture_ddos_router
    sample = {**DEFAULT_BENIGN_REGRESSION_SUITE[0], "packets_per_second": 25}

    # Trigger two bypasses so failure pattern tracking records occurrences
    for _ in range(2):
        client.post(
            "/api/scenarios/run",
            json={
                "family": "ddos",
                "base_features": sample,
                "asset_criticality": 100,
                "force_simulated_bypass": True,
            },
        ).raise_for_status()

    light_rep = client.get("/api/report?theme=light")
    dark_rep = client.get("/api/report?theme=dark")
    assert light_rep.status_code == 200 and dark_rep.status_code == 200
    assert light_rep.headers["etag"] != dark_rep.headers["etag"]
    assert all(b64decode(img).startswith(bytes([137, 80, 78, 71])) for img in dark_rep.json()["figures"].values())
    assert dark_rep.json()["learning_summary"]["total_cases"] == 2

    insights = client.get("/api/learning/insights").json()
    assert insights["summary"]["total_cases"] == 2
    assert insights["summary"]["patterns_tracked"] >= 1
    assert insights["patterns"][0]["occurrences"] == 2
    diag = insights["diagnoses"][0]
    assert diag["failed_layers"]
    assert "PB-THREAT-HIGH" in diag["policy"]

    # Auto-activate without explicit confirmation must fail closed
    rejected = client.post("/api/learning/run-cycle", json={"auto_activate": True})
    assert rejected.status_code == 422

    # Run bounded validate + activate + replay verification cycle on first case
    first_case_id = insights["diagnoses"][0]["case_id"]
    learned = client.post(
        "/api/learning/run-cycle",
        json={
            "case_id": first_case_id,
            "auto_activate": True,
            "confirmation": "ACTIVATE_SIMULATED_POLICY",
        },
    )
    assert learned.status_code == 200, learned.text
    body = learned.json()
    assert body["processed_count"] == 1
    assert body["validated_passed"] == 1
    assert body["activated_count"] == 1
    assert body["verified_blocked"] == 1
    assert body["insights"]["summary"]["active_learned"] >= 1
    assert set(body["insights"]["figures"]) == {"progress", "impact"}
    assert all(b64decode(img).startswith(bytes([137, 80, 78, 71])) for img in body["insights"]["figures"].values())
    dark_insights = client.get("/api/learning/insights?theme=dark").json()
    assert dark_insights["figures"]["progress"] != body["insights"]["figures"]["progress"]


def test_model_self_learning_adapts_missed_attack_and_protects_benign(lab, fixture_ddos_router):
    from aayvir.ml.self_learning import AdaptiveModelMemory

    client, engine = lab
    store = LifecycleRepository(engine)
    app.dependency_overrides[get_model_router] = lambda: fixture_ddos_router.with_memory(
        AdaptiveModelMemory(store.list_model_feedback(status="active"))
    )

    missed_web_attack = {
        "duration_seconds": 45.0,
        "source_packets": 180.0,
        "destination_packets": 40.0,
        "source_bytes": 42000.0,
        "destination_bytes": 12000.0,
        "packets_per_second": 4.9,
        "bytes_per_second": 1200.0,
    }
    scn = client.post(
        "/api/scenarios/run",
        json={"family": "web_attacks", "base_features": missed_web_attack, "variation_ratio": 0},
    )
    assert scn.status_code == 200
    incident_id = scn.json()["incident"]["incident_id"]
    assert scn.json()["incident"]["family"] == "unknown"

    insights = client.get("/api/learning/insights").json()
    assert insights["model_summary"]["gaps_detected"] == 1
    assert insights["model_gaps"][0]["expected_family"] == "web_attacks"

    learned = client.post("/api/learning/model/learn", json={"learn_all_gaps": True}).json()
    assert learned["learned_count"] == 1
    assert learned["rejected_count"] == 0
    sample_id = learned["results"][0]["sample"]["sample_id"]
    assert learned["insights"]["model_summary"]["active_learned"] == 1

    rescore = client.get(f"/api/report/{incident_id}/scores").json()
    assert rescore["family"] == "web_attacks"
    assert rescore["scores"]["web_attacks"] >= 0.6

    benign_check = client.post("/api/analyze", json={"features": DEFAULT_BENIGN_REGRESSION_SUITE[0]}).json()
    assert benign_check["family"] == "unknown"

    # Attempting to label a benign flow as an attack must fail the benign regression gate
    benign_incident_id = benign_check["incident_id"]
    rejected = client.post(
        "/api/learning/model/learn",
        json={"incident_id": benign_incident_id, "true_family": "dos"},
    ).json()
    assert rejected["learned_count"] == 0
    assert rejected["rejected_count"] == 1

    rolled = client.post(f"/api/learning/model/{sample_id}/rollback", json={"operator": "test"}).json()
    assert rolled["insights"]["model_summary"]["active_learned"] == 0
    reverted = client.get(f"/api/report/{incident_id}/scores").json()
    assert reverted["family"] == "unknown"


def test_eight_family_demo_and_evaluation_coverage(lab):
    client, _ = lab
    html = client.get("/").text
    for sample_name in (
        "DDoS traffic",
        "Reconnaissance traffic",
        "DoS traffic",
        "Exploitation traffic",
        "Brute force traffic",
        "Web attacks traffic",
        "Botnet traffic",
        "Infiltration traffic",
        "Test all 8 attack families",
    ):
        assert sample_name in html

    data = profiles()
    if not all(Path("models/registry", k, data["version"], "pipeline.joblib").exists() for k in data["families"]):
        pytest.skip("Full development model bundle required")

    samples = {
        "brute_force": data["families"]["brute_force"]["examples"][0],
        "web_attacks": data["families"]["web_attacks"]["examples"][0],
        "botnet": data["families"]["botnet"]["examples"][0],
        "infiltration": data["families"]["infiltration"]["examples"][3],
    }
    for family, features in samples.items():
        ev = client.post("/api/models/evaluate", json={"features": features})
        assert ev.status_code == 200
        assert ev.json()["family"] == family
        assert set(ev.json()["scores"]) == set(data["families"])


def test_dual_zone_honeypot_isolates_internal_vault_and_auto_learns(lab, fixture_ddos_router):
    from aayvir.ml.self_learning import AdaptiveModelMemory

    client, engine = lab
    store = LifecycleRepository(engine)
    app.dependency_overrides[get_model_router] = lambda: fixture_ddos_router.with_memory(
        AdaptiveModelMemory(store.list_model_feedback(status="active"))
    )

    html = client.get("/").text
    assert "view-deception" in html
    assert "Internal vault vs. external honeypot" in html

    # 1. Authorized trusted client reaches the protected Internal Vault (zero canary, live prefix INT-).
    trusted = client.post(
        "/api/deception/simulate",
        json={"mode": "trusted_client", "resource": "customers"},
    )
    assert trusted.status_code == 200
    t_body = trusted.json()
    assert t_body["zone"] == "internal_system"
    assert t_body["deception_triggered"] is False
    assert t_body["internal_protected"] is True
    assert t_body["caller_response"]["service"] == "protected-target-service"
    assert all(r["record_id"].startswith("INT-") for r in t_body["caller_response"]["records"])

    # 2. Hacker presenting retired/stale alias or unauthenticated gateway probe is trapped in External Honeypot.
    before_alias = client.get("/api/deception/status").json()["internal_system"]["current_alias"]
    hacker = client.post(
        "/api/deception/access",
        json={"alias": "ext-staleattacker00", "resource": "customers", "payload": "GET /vault/customers"},
    )
    assert hacker.status_code == 200
    h_body = hacker.json()
    assert h_body["zone"] == "external_honeypot"
    assert h_body["deception_triggered"] is True
    assert h_body["internal_protected"] is True
    assert h_body["internal_records_exposed"] == 0
    assert h_body["caller_response"]["service"] == "customer-gateway-mirror"
    assert all(r["record_id"].startswith("DEC-") for r in h_body["caller_response"]["records"])
    assert "INT-" not in hacker.text
    assert h_body["security_telemetry"]["canary_token"].startswith("CNY-")

    # 3. Attacker holding valid alias WITHOUT clearance token attempting secrets exfiltration traps + rotates alias.
    exfil = client.post(
        "/api/deception/access",
        json={"alias": before_alias, "resource": "secrets", "payload": "export_secrets&dump_all=true"},
    )
    assert exfil.status_code == 200
    e_body = exfil.json()
    assert e_body["zone"] == "external_honeypot"
    assert e_body["internal_records_exposed"] == 0
    assert e_body["security_telemetry"]["mtd_rotation"] is not None
    new_alias = e_body["security_telemetry"]["mtd_rotation"]["new_alias"]
    assert new_alias != before_alias
    assert client.get(f"/api/deception/status").json()["internal_system"]["current_alias"] == new_alias

    # 4. Stealth exploit missed by base classifier auto-learns into AdaptiveModelMemory without benign FPs.
    stealth = client.post(
        "/api/deception/simulate",
        json={"mode": "hacker_stealth_zero_day", "resource": "config"},
    )
    assert stealth.status_code == 200
    s_body = stealth.json()
    assert s_body["zone"] == "external_honeypot"
    assert s_body["security_telemetry"]["learned_sample"] is not None
    assert s_body["security_telemetry"]["learned_sample"]["source"] == "honeypot_trap"
    assert s_body["security_telemetry"]["learned_sample"]["benign_false_positives"] == 0

    status = client.get("/api/deception/status").json()
    assert status["summary"]["unauthorized_internal_exposures"] == 0
    assert status["summary"]["honeypot_trapped_count"] == 3
    assert status["summary"]["internal_authorized_count"] == 1
    assert status["summary"]["auto_learned_from_traps"] == 1


def test_health_supports_get_and_head(lab):
    client, _ = lab
    get_res = client.get("/health")
    assert get_res.status_code == 200
    assert get_res.json()["status"] == "ok"

    head_res = client.head("/health")
    assert head_res.status_code == 200
    assert head_res.text == ""
