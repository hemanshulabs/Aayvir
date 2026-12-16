"""Evaluator and client-facing testing dashboard with interactive simulation controls."""

import json
import os
from pathlib import Path
import subprocess
import sys
from time import monotonic, sleep

import httpx
import pandas as pd
import streamlit as st

_SRC_DIR = str(Path(__file__).resolve().parents[2])
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from aayvir.core.config import load_settings
from aayvir.dashboard import workbench, health

DEFAULT_LOCAL_API_URL = "http://127.0.0.1:8000"
DEFAULT_CLOUD_API_URL = "https://aayvir.onrender.com"


def _normalize_api_url(raw_url: str) -> str:
    cleaned = raw_url.strip().strip('"').strip("'").rstrip("/")
    if not cleaned:
        return ""
    if "://" not in cleaned:
        scheme = "http" if cleaned.startswith(("127.0.0.1", "localhost")) else "https"
        cleaned = f"{scheme}://{cleaned}"
    return cleaned


def _resolve_api_base_url() -> str:
    override = _normalize_api_url(str(st.session_state.get("aayvir_api_url_override", "")))
    if override:
        return override
    env_url = _normalize_api_url(os.environ.get("AAYVIR_API_URL", ""))
    if env_url:
        return env_url
    try:
        for key in ("AAYVIR_API_URL", "aayvir_api_url"):
            secret_url = _normalize_api_url(str(st.secrets.get(key, "")))
            if secret_url:
                return secret_url
    except Exception:
        pass
    return DEFAULT_LOCAL_API_URL


@st.cache_resource(show_spinner=False)
def _local_api_state() -> dict[str, object]:
    return {"proc": None, "error": ""}


def _ensure_local_api(base_url: str) -> tuple[bool, str]:
    """Start the local FastAPI backend automatically when targeting 127.0.0.1:8000."""
    if base_url != DEFAULT_LOCAL_API_URL:
        return False, ""
    try:
        response = httpx.get(f"{base_url}/health", timeout=2.0)
        if response.is_success:
            return True, ""
    except httpx.HTTPError:
        pass

    state = _local_api_state()
    proc = state.get("proc")
    if proc is None or proc.poll() is not None:
        repo_root = str(Path(__file__).resolve().parents[3])
        env = os.environ.copy()
        env["PYTHONPATH"] = _SRC_DIR
        proc = subprocess.Popen(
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
            stderr=subprocess.PIPE,
            text=True,
        )
        state["proc"] = proc
        state["error"] = ""

    deadline = monotonic() + 25.0
    while monotonic() < deadline:
        if proc.poll() is not None:
            err_text = ""
            if proc.stderr is not None:
                err_text = (proc.stderr.read() or "").strip()
            state["error"] = err_text[-800:] if err_text else f"uvicorn exited with code {proc.returncode}"
            return False, str(state["error"])
        try:
            response = httpx.get(f"{base_url}/health", timeout=1.5)
            if response.is_success:
                return True, ""
        except httpx.HTTPError:
            sleep(0.3)
    return False, str(state.get("error", ""))


def api_request(
    path: str,
    *,
    method: str = "GET",
    payload: dict | None = None,
    timeout: float = 60.0,
    ignore_statuses: tuple[int, ...] = (),
):
    try:
        response = httpx.request(
            method,
            f"{API_BASE_URL}{path}",
            json=payload,
            headers={"User-Agent": "AAYVIR-Dashboard/1.0"},
            timeout=timeout,
            follow_redirects=True,
        )
        response.raise_for_status()
        return response.json()
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in ignore_statuses:
            return None
        try:
            detail = exc.response.json().get("detail", exc.response.reason_phrase)
        except ValueError:
            detail = exc.response.reason_phrase or str(exc.response.status_code)
        st.error(f"Aayvir API returned HTTP {exc.response.status_code}: {detail}")
    except (httpx.HTTPError, OSError) as exc:
        st.error(
            f"Could not reach the Aayvir API at {API_BASE_URL} "
            f"({type(exc).__name__}: {exc}). Check that it is running."
        )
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
      <p>Isolated defence lab &nbsp; / &nbsp; Incident review and policy testing</p>
    </div>
    """,
    unsafe_allow_html=True,
)

API_BASE_URL = _resolve_api_base_url()
_, _local_api_error = _ensure_local_api(API_BASE_URL)
settings = load_settings()
if API_BASE_URL != DEFAULT_LOCAL_API_URL:
    with st.spinner(f"Connecting to Aayvir API at {API_BASE_URL} (waking server if idle)..."):
        status = api_request("/api/safety/status")
else:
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
    st.warning(f"Aayvir API is offline or unreachable at `{API_BASE_URL}`.")
    if _local_api_error:
        st.code(_local_api_error, language="text")
    with st.container(border=True):
        st.markdown("#### Connect to your Aayvir API")
        suggested_url = DEFAULT_CLOUD_API_URL if API_BASE_URL == DEFAULT_LOCAL_API_URL else API_BASE_URL
        manual_url = st.text_input("Aayvir API URL", value=suggested_url, key="manual_api_url_input")
        c_conn1, c_conn2 = st.columns([1, 2])
        with c_conn1:
            if st.button("Connect / Wake API", type="primary", width="stretch"):
                st.session_state["aayvir_api_url_override"] = manual_url
                st.rerun()
        with c_conn2:
            st.caption(
                "On Streamlit Cloud, add `AAYVIR_API_URL = \"https://aayvir.onrender.com\"` "
                "under App Settings → Secrets to connect automatically on every load."
            )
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

demo_tab, overview_tab, policy_tab, scenario_tab, cases_tab, history_tab, reports_tab = st.tabs(
    ["Run a demo", "Monitor", "Policy health", "Scenarios", "Review cases", "Incident history", "Reports & tools"]
)

if status is not None:
    with overview_tab:
        workbench.monitor(api_request, family_label)
    with policy_tab:
        health.render(api_request, family_label)
    with scenario_tab:
        workbench.scenario_lab(api_request, post_simulation, family_label, can_run, loaded_models)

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
            if st.button("Run simulation", type="primary", key="run_demo", disabled=not can_run, width="stretch"):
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
                    st.write(incident["reason"])
                    if incident.get("mtd_rotation"):
                        st.caption("Rotated alias  ?  " + incident["mtd_rotation"]["new_alias"])
                    if incident["control_actions"]:
                        actions = pd.DataFrame(incident["control_actions"])[["action", "status", "detail"]]
                        st.dataframe(actions, hide_index=True, width="stretch")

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
        pending = selected_case["candidate"]["status"] == "inactive_pending_validation"
        if st.button("Test suggested rule", type="primary", disabled=not can_run or not pending):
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
        elif state == "passed" and pending and validation.get("comparison"):
            confirmed = st.checkbox("Use this rule in future simulations", key=f"confirm_{case_id}", disabled=is_stopped)
            if st.button("Activate rule", disabled=is_stopped or not confirmed):
                policy = post_simulation(
                    f"/api/learning-cases/{case_id}/activate",
                    {"operator": "dashboard_admin", "confirmation": "ACTIVATE_SIMULATED_POLICY"},
                )
                if policy is not None:
                    st.session_state["activation_message"] = f"{policy['id']} is active in simulations."
                    st.rerun()

        workbench.case_actions(api_request, post_simulation, selected_case, can_run)
        with st.expander("Case details"):
            st.write(f"**Suggested rule:** {candidate['proposed_policy_id']}")
            st.write(f"**Finding:** {selected_case['case']['weakness'].replace('_', ' ').capitalize()}")
            st.caption(f"Incident {selected_case['case']['incident_id']}")
            if validation:
                st.json(validation)

with history_tab:
    if status is not None:
        workbench.history(api_request, post_simulation, family_label, can_run)

with reports_tab:
    if status is not None:
        with st.expander("Export saved evidence"):
            st.caption("Each collection includes up to 500 recent records.")
            if st.button("Prepare exports"):
                st.session_state["exports"] = {
                    "incidents": api_request("/api/reports/incidents"),
                    "adaptive": api_request("/api/reports/adaptive"),
                }
            for label, data in st.session_state.get("exports", {}).items():
                if data is not None:
                    workbench.download("Download " + label + " JSON", data, label)
    st.subheader("Demo report")
    st.caption("Run ten simulation checks and download the results to share.")
    if st.button("Run all demo checks", type="primary", width="stretch", disabled=not can_run):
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
        if evidence_data.get("profile_checks"):
            st.caption(evidence_data["scope"])
            st.dataframe(evidence_data["profile_checks"], hide_index=True)
        cards = [
            {"ID": key, "Criterion": entry["title"], "Status": entry["status"]}
            for key, entry in evidence_data["evidence"].items()
        ]
        st.dataframe(pd.DataFrame(cards), width="stretch")
        st.download_button(
            "Download results (JSON)",
            data=json.dumps(evidence_data, indent=2),
            file_name="acceptance_evidence.json",
            mime="application/json",
            width="stretch",
        )

    with st.expander("Model results"):
        st.caption("See which models are loaded and open their saved evaluation scores.")
        benchmark = api_request("/api/models/benchmark", ignore_statuses=(503,)) if status is not None else None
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
            st.dataframe(pd.DataFrame(rows), width="stretch")
        elif benchmark == []:
            st.info("The training report contains no benchmark results.")
        elif status is not None:
            st.info("Saved evaluation report is not present on this API server yet.")

    with st.expander("Lab checks"):
        st.caption("Check simulated controls and the configured safety limits.")
        lab_c1, lab_c2, lab_c3 = st.columns(3)
        with lab_c1:
            st.markdown("#### Traffic limits")
            if st.button("Test a simulated block", key="lab_block", width="stretch"):
                show_lab_result("block_traffic")
            if st.button("Test a simulated rate limit", key="lab_rate", width="stretch"):
                show_lab_result("rate_limit")

        with lab_c2:
            st.markdown("#### Decoys and aliases")
            if st.button("Test a decoy redirect", key="lab_decoy", width="stretch"):
                show_lab_result("redirect_to_decoy")
            if st.button("Test alias rotation", key="lab_rotate", width="stretch"):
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
            if st.button("Show alias history", key="lab_history", width="stretch"):
                rotations = api_request("/api/mtd/rotations?limit=10")
                if rotations:
                    st.dataframe(pd.DataFrame(rotations), width="stretch")
                elif rotations == []:
                    st.info("No simulated alias rotations recorded.")

        with lab_c3:
            st.markdown("#### Alerts and boundaries")
            if st.button("Test an alert", key="lab_alert", width="stretch"):
                show_lab_result("log_alert")
            if st.button("Test the time limit", key="lab_duration", width="stretch"):
                show_lab_result("rate_limit", duration_seconds=45)
            if st.button("Test a disallowed address", key="lab_target", width="stretch"):
                show_lab_result("block_traffic", target="192.0.2.1")

    with st.expander("Delete old records"):
        st.caption("Preview the records first. Confirming deletion permanently removes them.")
        ret_c1, ret_c2 = st.columns(2)
        with ret_c1:
            days = st.number_input("Keep records for this many days", min_value=0, max_value=365, value=30)
            if st.button("Preview records to delete", width="stretch"):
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
            if st.button("Delete previewed records", type="primary", width="stretch", disabled=preview is None or conf_str != "CONFIRM_PRUNE_RECORDS" or status is None):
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
        st.write(f"**API endpoint:** `{API_BASE_URL}`")
        if status is not None:
            st.write(f"**Safety:** {status['status_label'].title()}")
            st.write(f"**Allowed targets:** {', '.join(settings.safety.allowed_targets)}")
            st.write(f"**Safety events:** {status['total_audit_records']}")
        for family, version in loaded_models.items():
            st.caption(f"{family_label(family)}: {version}")
        if model_status is not None and not model_status["ready"]:
            st.caption(model_status.get("detail", "Model status unavailable."))
