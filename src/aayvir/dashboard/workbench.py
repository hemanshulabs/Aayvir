"""Streamlit views for the isolated evaluator workspace."""
import json

import pandas as pd
import streamlit as st


def download(label, data, name):
    st.download_button(label, json.dumps(data, indent=2), file_name=f"{name}.json",
                       mime="application/json", key=f"download_{name}")


def monitor(api, family_label):
    auto = st.toggle("Refresh every 10 seconds", value=True)

    @st.fragment(run_every=10 if auto else None)
    def render():
        data = api("/api/overview")
        if not data:
            return
        counts = data["counts"]
        state = data["safety"]["status_label"]
        st.caption(f"LAB  /  {state}     ·     External alias  {data['alias']}     ·     All saved incidents")
        panels = st.columns(4)
        panels[0].metric("Incidents", counts["total"])
        for panel, key in zip(panels[1:], ("blocked", "bypassed", "observed")):
            panel.metric(key.title(), counts["outcome"].get(key, 0))
        if not counts["total"]:
            st.info("Run a demo or generate a scenario to begin the timeline.")
        else:
            left, right = st.columns([3, 2])
            with left:
                st.markdown("#### Detections")
                breakdown = {family_label(k): v for k, v in counts["family"].items()}
                st.bar_chart(pd.Series(breakdown, name="Incidents"), horizontal=True,
                             color="#33978B", height=210)
            with right:
                st.markdown("#### Severity")
                breakdown = {k.title(): counts["severity"].get(k, 0)
                             for k in ("low", "medium", "high", "critical")}
                st.bar_chart(pd.Series(breakdown, name="Incidents"), color="#C28847", height=210)
            st.markdown("#### Latest incidents")
            st.dataframe(pd.DataFrame(data["recent"])[["created_at", "family", "severity",
                "outcome", "policy_id", "policy_version", "incident_id"]], hide_index=True)
        if data["rotation"]:
            entry = data["rotation"]
            st.caption(f"Last rotation  {entry['old_alias']} → {entry['new_alias']}  ·  {entry['created_at']}")
        with st.expander("Active policies and recent case decisions"):
            st.dataframe([{"Policy": p["id"], "Version": p["version"], "Family": ", ".join(p["families"]),
                           "Trigger": ", ".join(p["severities"]), "Actions": ", ".join(p["actions"])}
                          for p in data["policies"]], hide_index=True)
            if data["cases"]:
                st.dataframe([{"Case": c["case"]["case_id"], "Family": c["case"]["family"],
                               "Validation": (c["validation"] or {}).get("status", "pending"),
                               "Policy": c["candidate"]["status"]} for c in data["cases"]], hide_index=True)
        if data["scenarios"]:
            with st.expander("Recent scenario results"):
                st.dataframe([{k: row.get(k) for k in ("scenario_id", "family", "predicted_family",
                              "outcome", "created_at")} for row in data["scenarios"]], hide_index=True)
    render()


def scenario_lab(api, post, family_label, can_run, loaded_models):
    data = api("/api/scenarios/profiles")
    if not data:
        return
    st.subheader("Scenario lab")
    st.caption("Generate bounded variations from training profiles. The expected family is never supplied to the predictor.")
    left, right = st.columns(2)
    with left:
        family = st.selectbox("Expected family", list(data["families"]), format_func=family_label)
        info = data["families"][family]
        st.caption(f"{info['dataset']}  ·  {info['positive_training_rows']:,} training flows  ·  {data['version']}")
        if family not in loaded_models:
            st.warning("This classifier is available for evaluation only. The active models decide the response.")
        count = st.slider("Runs", 1, 5, 1)
        outage = st.checkbox("Test an outage of the selected controls")
    with right:
        severity = st.selectbox("Intended severity", ["low", "medium", "high", "critical"], index=2)
        seed = st.number_input("Random seed", min_value=0, max_value=1000000, value=42)
        variation = st.slider("Maximum variation (%)", 0, 25, 5)
    if st.button("Run scenarios", type="primary", disabled=not can_run):
        criticality, signals = {"low": (5, 0), "medium": (40, 1), "high": (80, 2), "critical": (100, 3)}[severity]
        batch = [dict(family=family, variation_ratio=variation / 100, seed=seed+i,
                      force_simulated_bypass=outage, intended_severity=severity,
                      asset_criticality=criticality, behavior_indicators=signals) for i in range(count)]
        st.session_state["profile_runs"] = post("/api/scenarios/batch", {"scenarios": batch})
    if report := st.session_state.get("profile_runs"):
        rows = []
        for item in report["results"]:
            s, inc = item["scenario"], item["incident"]
            rows.append({"Scenario": s["scenario_id"], "Expected": s["family"], "Detected": inc["family"],
                         "Intended": s["intended_severity"], "Severity": inc["severity"],
                         "Outcome": inc["outcome"], "Evaluation only": s["diagnostic_family"]})
        st.dataframe(rows, hide_index=True)
        st.caption("Evaluation scores include available inactive classifiers and never trigger a policy.")
        with st.expander("Scores and lab evidence"):
            st.json(report)
        download("Download scenario evidence", report, "scenario-results")
    alias = api("/api/mtd/status")
    if alias and st.button("Check current alias", disabled=not can_run):
        result = api("/api/mtd/service/" + alias["alias"])
        if result and result["available"]:
            st.success(f"Service available through {alias['alias']}.")


def history(api, post, family_label, can_run):
    st.subheader("Incident history")
    st.caption("Times are UTC. The table covers the latest 500 records.")
    incidents = api("/api/incidents?limit=500")
    if not incidents:
        st.info("No saved incidents yet.")
        return
    table = pd.DataFrame(incidents)
    table["family"] = table["family"].map(family_label)
    table["policy"] = table.policy_id + " v" + table.policy_version.astype(str)
    table["created_at"] = pd.to_datetime(table.created_at, utc=True, format="mixed")
    with st.expander("Filter results"):
        for col, key in zip(st.columns(4), ("family", "severity", "outcome", "policy")):
            chosen = col.multiselect(key.title(), sorted(table[key].unique()))
            if chosen:
                table = table[table[key].isin(chosen)]
        dates = st.date_input("Date range (UTC)", value=())
        if dates:
            table = table[table.created_at.dt.date.between(dates[0], dates[-1])]
    cols = ["created_at", "incident_id", "family", "confidence", "severity", "policy", "outcome"]
    st.dataframe(table[cols], hide_index=True)
    if table.empty:
        st.caption("No matching incidents.")
        return
    st.download_button("Download filtered CSV", table[cols].to_csv(index=False), "incident-history.csv", "text/csv")
    selected = st.selectbox("Inspect incident", table.incident_id.tolist(), index=None)
    if selected and (incident := api("/api/incidents/" + selected)):
        st.markdown(f"#### {incident['policy_id']} · v{incident['policy_version']}")
        st.write(incident["reason"])
        st.dataframe(incident["control_actions"], hide_index=True)
        case = incident.get("learning")
        if case:
            validation = (case.get("validation") or {}).get("status", "pending")
            st.write(f"Learning · {case['case']['weakness']}  /  {case['candidate']['status']}  /  Validation {validation}")
        if incident.get("scenario") and st.button("Replay saved conditions", disabled=not can_run):
            replay(post, incident["scenario"]["scenario_id"])
        with st.expander("Full record, alias history and audit trail"):
            st.json(incident)
        download("Download incident", incident, selected)


def replay(post, scenario_id):
    result = post(f"/api/scenarios/{scenario_id}/replay", {})
    if result:
        inc = result["incident"]
        st.write(f"{inc['policy_id']} v{inc['policy_version']}  ·  {inc['outcome']}  ·  {inc['incident_id']}")
        st.json(inc["observation"])


def case_actions(api, post, case, can_run):
    candidate = case["candidate"]
    case_id = case["case"]["case_id"]
    previous = case["case"]["evidence"].get("actions", [])
    st.caption("Original controls  ·  " + ", ".join(previous))
    st.write("Proposed controls  ·  " + ", ".join(candidate["actions"]))
    validation = case.get("validation") or {}
    if validation:
        st.write(validation["reason"])
    if comparison := validation.get("comparison"):
        old, new = comparison["baseline"], comparison["candidate"]
        st.write(f"Baseline HTTP {old['http_status']} → Candidate HTTP {new['http_status']}  ·  "
                 f"{comparison['blocked_cases_tested']} containment checks")
    if candidate["status"] == "active":
        if original := case["case"]["evidence"].get("scenario_id"):
            if st.button("Retest after activation", disabled=not can_run):
                replay(post, original)
        if st.checkbox("Restore preceding policy", key="restore_"+case_id):
            if st.button("Roll back policy", disabled=not can_run):
                result = post(f"/api/policies/{candidate['proposed_policy_id']}/rollback",
                              {"operator": "dashboard_admin", "confirmation": "ROLLBACK_SIMULATED_POLICY",
                               "version": candidate["proposed_version"]})
                if result:
                    st.rerun()
    elif candidate["status"] == "inactive_pending_validation":
        with st.expander("Revise controls"):
            choices = sorted(set(candidate["actions"]) | {"rate_limit", "restrict_access", "quarantine",
                "increase_monitoring", "redirect_to_decoy", "isolate_simulated_target", "block_traffic"})
            actions = st.multiselect("Candidate actions", choices, default=candidate["actions"], key=candidate["candidate_id"])
            if st.button("Save revision", disabled=not actions or not can_run):
                if post(f"/api/learning-cases/{case_id}/revise", {"operator": "dashboard_admin", "actions": actions}):
                    st.rerun()
    report = api(f"/api/reports/learning-cases/{case_id}/vendor-feedback")
    if report:
        download("Download vendor feedback", report, "feedback-"+case_id)
