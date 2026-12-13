"""Evaluator and client-facing testing dashboard with interactive simulation controls."""

import json
import os
from pathlib import Path
import subprocess
import sys
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import pandas as pd
import streamlit as st

_SRC_DIR = str(Path(__file__).resolve().parents[2])
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from aayvir.core.config import load_settings


def _resolve_api_base_url() -> str:
    env_url = os.environ.get("AAYVIR_API_URL", "").strip()
    if env_url:
        return env_url.rstrip("/")
    try:
        secret_url = str(st.secrets.get("AAYVIR_API_URL", "")).strip()
        if secret_url:
            return secret_url.rstrip("/")
    except Exception:
        pass
    return "http://127.0.0.1:8000"


API_BASE_URL = _resolve_api_base_url()


@st.cache_resource(show_spinner=False)
def _ensure_local_api(base_url: str) -> bool:
    """Start the local FastAPI backend automatically when running standalone (e.g. Streamlit Cloud)."""
    if base_url != "http://127.0.0.1:8000":
        return False
    try:
        with urlopen(f"{base_url}/health", timeout=1):
            return True
    except (URLError, TimeoutError):
        pass

    repo_root = str(Path(__file__).resolve().parents[3])
    env = os.environ.copy()
    env["PYTHONPATH"] = _SRC_DIR
    subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "aayvir.api.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            "8000",
            "--log-level",
            "warning",
        ],
        cwd=repo_root,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = monotonic() + 12.0
    while monotonic() < deadline:
        try:
            with urlopen(f"{base_url}/health", timeout=1):
                return True
        except (URLError, TimeoutError):
            sleep(0.25)
    return False


def api_request(path: str, *, method: str = "GET", payload: dict | None = None, timeout: int = 15):
    request = Request(
        f"{API_BASE_URL}{path}",
        data=json.dumps(payload).encode("utf-8") if payload is not None else None,
        headers={"Content-Type": "application/json"},
        method=method,
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except HTTPError as exc:
        try:
            detail = json.load(exc).get("detail", exc.reason)
        except ValueError:
            detail = exc.reason
        st.error(f"Aayvir API returned HTTP {exc.code}: {detail}")
    except (URLError, TimeoutError):
        st.error(f"Could not reach the Aayvir API at {API_BASE_URL}. Check that it is running.")
    return None


def post_simulation(path: str, payload: dict | None = None) -> dict | None:
    if is_stopped:
        st.error("Simulation requires an available API with emergency stop disengaged.")
        return None
    return api_request(path, method="POST", payload=payload)


def run_bypass(features: dict[str, float], criticality: int, indicators: int) -> dict | None:
    return post_simulation(
        "/api/scenarios/run",
        {
            "family": "ddos",
            "base_features": features,
            "variation_ratio": 0,
            "asset_criticality": criticality,
            "behavior_indicators": indicators,
            "force_simulated_bypass": True,
        },
    )


def show_lab_result(action: str, target: str = "127.0.0.1", duration_seconds: int = 5) -> None:
    result = post_simulation(
        "/api/lab/test-action",
        {"action": action, "target": target, "duration_seconds": duration_seconds},
    )
    if result is not None:
        for item in result["results"]:
            if item["status"] == "simulated_success":
                st.success(item["detail"])
            else:
                st.warning(item["detail"])



st.set_page_config(page_title="Aayvir | Client workspace", layout="wide")

st.markdown(
    """
    <style>
    .stMainBlockContainer {max-width: 72rem; padding-top: 4.5rem; padding-bottom: 3rem;}
    .aayvir-header {border-bottom: 1px solid color-mix(in srgb, currentColor 22%, transparent);
                    padding-bottom: 1rem; margin-bottom: 1rem;}
    .aayvir-header h1 {font: 600 clamp(2.35rem, 8vw, 3.3rem)/1.08 Georgia, serif;
                       letter-spacing: -0.055em; padding: 0; margin: 0 0 .4rem;}
    .aayvir-header p {margin: 0;}
    [role="tab"] {white-space: nowrap;}
    [data-testid="stBaseButton-primary"]:enabled {background: #15594e; border-color: #15594e; color: white;}
    [data-testid="stBaseButton-primary"]:enabled:hover {background: #11493f; border-color: #11493f;}
    @media (max-width: 600px) {
        [role="tablist"] {gap: .5rem;}
        [role="tab"] p {font-size: .8rem;}
    }
    </style>
    <div class="aayvir-header">
      <h1>Aayvir</h1>
      <p>Run a security demo, review what happened, and share the results.</p>
    </div>
    """,
    unsafe_allow_html=True,
)

_ensure_local_api(API_BASE_URL)
settings = load_settings()
status = api_request("/api/safety/status")
model_status = api_request("/api/models/status") if status is not None else None
loaded_models = (
    {family: model_status["active_versions"][family] for family in model_status["loaded_families"]}
    if model_status and model_status["ready"]
    else {}
)
is_stopped = status is None or status["engaged"]
can_run = not is_stopped and bool(loaded_models)


def family_label(family: str) -> str:
    return {
        "ddos": "DDoS",
        "dos": "DoS",
        "reconnaissance_scanning": "Reconnaissance",
        "unknown": "No threat family identified",
    }.get(family, family.replace("_", " ").title())


outcome_labels = {
    "blocked": "Contained in simulation",
    "bypassed": "Simulated defenses bypassed",
    "observed": "Observed in simulation",
}

if status is None:
    st.warning("Aayvir is offline. Start the local API and refresh this page.")
else:
    if is_stopped:
        st.warning(f"Simulations paused. {status['last_reason']}")
    elif not loaded_models:
        st.warning("No detection models are currently available.")
    else:
        names = ", ".join(family_label(family) for family in loaded_models)
        st.caption(f"Simulation mode  |  Active detection: {names}")

    with st.expander("Pause or resume simulations", expanded=is_stopped):
        action = "Resume" if is_stopped else "Pause"
        default_reason = "Ready to resume the demo" if is_stopped else "Operator paused the demo"
        reason = st.text_input("Reason", default_reason, key=f"{action}_reason")
        operator = st.text_input("Operator name", "dashboard_analyst", key=f"{action}_operator")
        if st.button(f"{action} simulations"):
            endpoint = "/api/safety/resume" if is_stopped else "/api/safety/emergency-stop"
            if api_request(endpoint, method="POST", payload={"reason": reason, "operator": operator}) is not None:
                st.rerun()

DDOS_FEATURES = {
    "duration_seconds": 119.893441,
    "source_packets": 309629.0,
    "destination_packets": 0.0,
    "source_bytes": 9908128.0,
    "destination_bytes": 0.0,
    "packets_per_second": 2582.534936,
    "bytes_per_second": 82641.11796,
}

BENIGN_FEATURES = {
    "duration_seconds": 1.0,
    "source_packets": 2.0,
    "destination_packets": 2.0,
    "source_bytes": 120.0,
    "destination_bytes": 100.0,
    "packets_per_second": 4.0,
    "bytes_per_second": 220.0,
}

RECON_FEATURES = {
    "duration_seconds": 0.674665,
    "source_packets": 10.0,
    "destination_packets": 8.0,
    "source_bytes": 564.0,
    "destination_bytes": 354.0,
    "packets_per_second": 25.197692,
    "bytes_per_second": 1360.675298,
}

DOS_FEATURES = {
    "duration_seconds": 28.213135,
    "source_packets": 20.0,
    "destination_packets": 0.0,
    "source_bytes": 1280.0,
    "destination_bytes": 0.0,
    "packets_per_second": 0.673445,
    "bytes_per_second": 45.368939,
}

EXPLOITATION_FEATURES = {
    "duration_seconds": 0.258515,
    "source_packets": 10.0,
    "destination_packets": 6.0,
    "source_bytes": 1064.0,
    "destination_bytes": 268.0,
    "packets_per_second": 58.023712,
    "bytes_per_second": 5152.505657,
}


samples = {
    "DDoS traffic": (DDOS_FEATURES, "See how the active detector handles high-volume sample traffic."),
    "Reconnaissance traffic": (RECON_FEATURES, "Try a scanning sample and inspect what the loaded models report."),
    "DoS traffic": (DOS_FEATURES, "Try a Denial-of-Service sample flow from the held-out test split."),
    "Exploitation traffic": (EXPLOITATION_FEATURES, "Try an exploitation sample flow from the held-out test split."),
    "Normal traffic": (BENIGN_FEATURES, "See how Aayvir handles an ordinary sample connection."),
    "Defense bypass": (DDOS_FEATURES, "Simulate a failed defense and create a case for review."),
}

demo_tab, cases_tab, history_tab, reports_tab = st.tabs(
    ["Run a demo", "Review cases", "Incident history", "Reports & tools"]
)

with demo_tab:
    st.subheader("Run a simulation")
    st.caption("Each demo uses sample traffic data. Controls are simulated.")
    controls, output = st.columns([1, 1.25], gap="large")

    with controls:
        with st.container(border=True):
            sample = st.selectbox("Choose a sample", list(samples))
            features, description = samples[sample]
            st.caption(description)
            if sample == "Reconnaissance traffic" and "reconnaissance_scanning" not in loaded_models:
                st.info("The reconnaissance detector is inactive. Aayvir will only evaluate this sample with the models shown above.")
            with st.expander("Optional demo settings"):
                criticality = st.slider("How important is the system?", 0, 100, 80)
                indicators = st.slider("Number of suspicious signals", 0, 20, 2)
            if st.button("Run simulation", type="primary", key="run_demo", disabled=not can_run, use_container_width=True):
                st.session_state.pop("latest_demo", None)
                with st.spinner("Running your simulation..."):
                    if sample == "Defense bypass":
                        scenario = run_bypass(features, criticality, indicators)
                        if scenario is not None:
                            st.session_state["latest_demo"] = (sample, scenario["incident"], scenario["learning"])
                    else:
                        incident = post_simulation(
                            "/api/analyze",
                            {"features": features, "asset_criticality": criticality, "behavior_indicators": indicators},
                        )
                        if incident is not None:
                            st.session_state["latest_demo"] = (sample, incident, None)

    with output:
        with st.container(border=True):
            st.markdown("#### Latest result")
            latest = st.session_state.get("latest_demo")
            if latest is None:
                st.caption("Run a simulation to see the result here. Saved incidents also appear in Incident history.")
            else:
                sample_name, incident, learning = latest
                outcome = incident["outcome"]
                st.caption(sample_name)
                if outcome == "blocked":
                    st.success(outcome_labels[outcome])
                elif outcome == "bypassed":
                    st.warning(outcome_labels[outcome])
                else:
                    st.info(outcome_labels[outcome])
                st.write(f"**Detection:** {family_label(incident['family'])}")
                st.write(f"**Severity:** {incident['severity'].title()}")
                if learning:
                    st.caption("A case was saved. Open Review cases to test the suggested rule.")
                with st.expander("Result details"):
                    st.write(f"**Top model score:** {incident['confidence']:.1%}")
                    st.write(f"**Defense rule:** {incident['policy_id']}")
                    st.caption(f"Incident {incident['incident_id']}")
                    if incident["control_actions"]:
                        actions = pd.DataFrame(incident["control_actions"])[["action", "status", "detail"]]
                        st.dataframe(actions, hide_index=True, use_container_width=True)

with cases_tab:
    st.subheader("Review bypass cases")
    st.caption("Test the suggested rule before using it in future simulations.")
    if message := st.session_state.pop("activation_message", None):
        st.success(message)

    cases = api_request("/api/learning-cases") if status is not None else None
    if cases == []:
        st.info("No cases yet. Choose Defense bypass under Run a demo to create one.")
    elif cases:
        cases_by_id = {entry["case"]["case_id"]: entry for entry in cases}
        case_id = st.selectbox(
            "Choose a saved case",
            list(cases_by_id),
            format_func=lambda item: f"{family_label(cases_by_id[item]['case']['family'])} / {item}",
        )
        selected_case = cases_by_id[case_id]
        if st.button("Test suggested rule", type="primary", disabled=not can_run):
            with st.spinner("Testing the rule against the bypass and normal samples..."):
                tested = post_simulation(f"/api/learning-cases/{case_id}/validate-automated")
                if tested is not None:
                    selected_case = tested

        validation = selected_case.get("validation") or {}
        state = validation.get("status")
        if state == "passed":
            st.success("Rule test passed.")
        elif state:
            st.warning(f"Rule test result: {state.replace('_', ' ')}.")
        else:
            st.info("The suggested rule is ready to test.")
        if validation:
            st.caption(
                f"Normal samples checked: {validation['benign_cases_tested']}  |  "
                f"False positives: {validation['benign_false_positives']}"
            )

        candidate = selected_case["candidate"]
        if candidate["status"] == "active":
            st.success("This rule is active in simulations.")
        elif state == "passed":
            confirmed = st.checkbox("Use this rule in future simulations", key=f"confirm_{case_id}", disabled=is_stopped)
            if st.button("Activate rule", disabled=is_stopped or not confirmed):
                policy = post_simulation(
                    f"/api/learning-cases/{case_id}/activate",
                    {"operator": "dashboard_admin", "confirmation": "ACTIVATE_SIMULATED_POLICY"},
                )
                if policy is not None:
                    st.session_state["activation_message"] = f"{policy['id']} is active in simulations."
                    st.rerun()

        with st.expander("Case details"):
            st.write(f"**Suggested rule:** {candidate['proposed_policy_id']}")
            st.write(f"**Finding:** {selected_case['case']['weakness'].replace('_', ' ').capitalize()}")
            st.caption(f"Incident {selected_case['case']['incident_id']}")
            if validation:
                st.json(validation)

with history_tab:
    st.subheader("Incident history")
    st.caption("See the latest 500 saved simulation results.")
    incidents = api_request("/api/incidents?limit=500") if status is not None else None
    if incidents == []:
        st.info("No incidents yet. Run a demo to save your first result.")
    elif incidents:
        table = pd.DataFrame(
            {
                "Incident": item["incident_id"],
                "Recorded at": item["created_at"],
                "Detection": family_label(item["family"]),
                "Severity": item["severity"].title(),
                "Outcome": outcome_labels[item["outcome"]],
            }
            for item in incidents
        )
        with st.expander("Filter results"):
            detection_col, severity_col = st.columns(2)
            detection = detection_col.selectbox("Detection", ["All", *sorted(table["Detection"].unique())])
            severity = severity_col.selectbox("Severity", ["All", *sorted(table["Severity"].unique())])
        if detection != "All":
            table = table[table["Detection"] == detection]
        if severity != "All":
            table = table[table["Severity"] == severity]
        st.dataframe(table, hide_index=True, use_container_width=True)

with reports_tab:
    st.subheader("Demo report")
    st.caption("Run ten simulation checks and download the results to share.")
    if st.button("Run all demo checks", type="primary", use_container_width=True, disabled=not can_run):
        st.session_state.pop("acceptance_evidence", None)
        with st.spinner("Running the demo checks..."):
            report = api_request("/api/acceptance/run?full_report=true", method="POST", timeout=95)
            if report is not None:
                st.session_state["acceptance_evidence"] = report

    if evidence_data := st.session_state.get("acceptance_evidence"):
        summary = f"{evidence_data['passed']} of {evidence_data['total_demonstrations']} checks passed."
        if evidence_data["failed"] == 0:
            st.success(summary)
        else:
            st.error(summary)
        st.caption(f"Run completed at {evidence_data['timestamp']}")
        cards = [
            {"ID": key, "Criterion": entry["title"], "Status": entry["status"]}
            for key, entry in evidence_data["evidence"].items()
        ]
        st.dataframe(pd.DataFrame(cards), use_container_width=True)
        st.download_button(
            "Download results (JSON)",
            data=json.dumps(evidence_data, indent=2),
            file_name="acceptance_evidence.json",
            mime="application/json",
            use_container_width=True,
        )

    with st.expander("Model results"):
        st.caption("See which models are loaded and open their saved evaluation scores.")
        benchmark = api_request("/api/models/benchmark") if status is not None else None
        if benchmark:
            rows = [
                {
                    "Family": entry["family"],
                    "Algorithm": entry["algorithm"],
                    "Training Source": entry["dataset"],
                    "External Source": entry["external_dataset"],
                    "Internal F1": entry["test_f1"],
                    "External F1": entry["external_f1"],
                    "Gate": "Passed" if entry["gate_passed"] else "Failed",
                    "Model Version": entry["version"],
                    "Runtime Status": (
                        "Unavailable" if model_status is None or not model_status["ready"]
                        else "Loaded" if entry["loaded"]
                        else "Inactive"
                    ),
                    "Trained At": entry["trained_at"],
                }
                for entry in benchmark
            ]
            st.dataframe(pd.DataFrame(rows), use_container_width=True)
        elif benchmark == []:
            st.info("The training report contains no benchmark results.")

    with st.expander("Lab checks"):
        st.caption("Check simulated controls and the configured safety limits.")
        lab_c1, lab_c2, lab_c3 = st.columns(3)
        with lab_c1:
            st.markdown("#### Traffic limits")
            if st.button("Test a simulated block", key="lab_block", use_container_width=True):
                show_lab_result("block_traffic")
            if st.button("Test a simulated rate limit", key="lab_rate", use_container_width=True):
                show_lab_result("rate_limit")

        with lab_c2:
            st.markdown("#### Decoys and aliases")
            if st.button("Test a decoy redirect", key="lab_decoy", use_container_width=True):
                show_lab_result("redirect_to_decoy")
            if st.button("Test alias rotation", key="lab_rotate", use_container_width=True):
                scenario = post_simulation("/api/scenarios/run", {
                    "family": "ddos",
                    "base_features": DDOS_FEATURES,
                    "variation_ratio": 0,
                    "asset_criticality": 100,
                })
                if scenario is not None:
                    rotation = scenario["mtd_rotation"]
                    if rotation is not None:
                        st.success(f"Simulated alias rotated from {rotation['old_alias']} to {rotation['new_alias']}.")
                    else:
                        st.info("This scenario did not trigger an alias rotation.")
            if st.button("Show alias history", key="lab_history", use_container_width=True):
                rotations = api_request("/api/mtd/rotations?limit=10")
                if rotations:
                    st.dataframe(pd.DataFrame(rotations), use_container_width=True)
                elif rotations == []:
                    st.info("No simulated alias rotations recorded.")

        with lab_c3:
            st.markdown("#### Alerts and boundaries")
            if st.button("Test an alert", key="lab_alert", use_container_width=True):
                show_lab_result("log_alert")
            if st.button("Test the time limit", key="lab_duration", use_container_width=True):
                show_lab_result("rate_limit", duration_seconds=45)
            if st.button("Test a disallowed address", key="lab_target", use_container_width=True):
                show_lab_result("block_traffic", target="192.0.2.1")

    with st.expander("Delete old records"):
        st.caption("Preview the records first. Confirming deletion permanently removes them.")
        ret_c1, ret_c2 = st.columns(2)
        with ret_c1:
            days = st.number_input("Keep records for this many days", min_value=0, max_value=365, value=30)
            if st.button("Preview records to delete", use_container_width=True):
                preview = api_request("/api/storage/retention/preview", method="POST", payload={"older_than_days": days})
                st.session_state["retention_preview"] = (days, preview)
            preview_days, preview = st.session_state.get("retention_preview", (None, None))
            if preview_days != days:
                preview = None
            if preview is not None:
                st.write(f"Records eligible for deletion: **{preview['total_prunable']}**")
                st.json(preview["records_to_prune"])

        with ret_c2:
            conf_str = st.text_input("Type 'CONFIRM_PRUNE_RECORDS' to authorize:")
            if st.button("Delete previewed records", type="primary", use_container_width=True, disabled=preview is None or conf_str != "CONFIRM_PRUNE_RECORDS" or status is None):
                pruned = api_request(
                    "/api/storage/retention/prune",
                    method="POST",
                    payload={"cutoff_date": preview["cutoff"], "confirmation": conf_str, "operator": "streamlit_admin"},
                )
                if pruned is not None:
                    st.session_state.pop("retention_preview", None)
                    st.session_state["retention_result"] = pruned["total_deleted"]
                    st.rerun()
            if (deleted := st.session_state.pop("retention_result", None)) is not None:
                st.success(f"Pruned {deleted} records using the previewed cutoff.")

    with st.expander("System status"):
        if status is not None:
            st.write(f"**Safety:** {status['status_label'].title()}")
            st.write(f"**Allowed targets:** {', '.join(settings.safety.allowed_targets)}")
            st.write(f"**Safety events:** {status['total_audit_records']}")
        for family, version in loaded_models.items():
            st.caption(f"{family_label(family)}: {version}")
        if model_status is not None and not model_status["ready"]:
            st.caption(model_status.get("detail", "Model status unavailable."))
