"""Policy evidence from recorded lab responses, without replaying traffic."""
from collections import Counter, defaultdict
from sqlalchemy import select
from sqlalchemy.orm import Session

from aayvir.defense.policies import load_policies
from aayvir.lab.probe import CONTAINMENT
from aayvir.storage.lifecycle import AuditRecord, ControlActionRecord, ScenarioRunRecord

CONTROL_NAMES = {
    "restrict_access": "Firewall / access restriction",
    "block_traffic": "Firewall / block",
    "rate_limit": "Firewall / rate limit",
    "increase_monitoring": "IDS / monitoring",
    "log_alert": "IDS / alert",
    "isolate_simulated_target": "Endpoint isolation",
    "quarantine": "Endpoint quarantine",
    "redirect_to_decoy": "Decoy routing",
    "require_secondary_signal": "Secondary signal",
}


def policy_key(policy, version):
    return f"{policy} v{version}"


def explain(incident, observation, records):
    reached = observation.get("core_reached")
    disabled = set(observation.get("unavailable", []))
    controls = []
    for action in incident["actions"]:
        record = records.get(action, {})
        if action in disabled:
            status = "Unavailable"
        elif record.get("status") == "simulated_ineffective":
            status = "Ineffective"
        elif record.get("status") == "simulated_success":
            status = "Applied" if action in CONTAINMENT else "Monitoring"
        else:
            status = "Unverified"
        controls.append({"control": CONTROL_NAMES.get(action, action), "status": status,
                         "detail": record.get("detail", "No saved action evidence")})
    outcome = incident["outcome"]
    code = observation.get("http_status")
    if outcome == "bypassed" and reached is True:
        state = "Critical"
        failed = [CONTROL_NAMES.get(a, a) for a in incident["actions"] if a in disabled & CONTAINMENT]
        reason = ("Lab outage disabled " + ", ".join(failed) + ". " if failed else
                  "The failure cause was not recorded. ")
        reason += "The request reached the protected service."
    elif outcome == "blocked" and reached is False:
        state = "Safe"
        reason = ("The request went to the decoy." if observation.get("destination") == "decoy"
                  else {403: "The firewall denied access.", 429: "The rate limit rejected the request.",
                        423: "The endpoint was locked."}.get(code, "The protected service was not reached."))
    else:
        state = "Unverified"
        reason = ("Monitoring only. No containment was tested." if outcome == "observed"
                  else "The recorded outcome lacks matching service evidence.")
    return {"state": state, "reason": reason, "controls": controls, "http_status": code,
            "core_reached": reached, "transport": observation.get("transport")}


def report(incidents, lifecycle):
    recent = incidents.list(limit=500)
    ids = [i["incident_id"] for i in recent]
    actions = defaultdict(dict)
    observations, expected, predictions = {}, {}, {}
    with Session(lifecycle.engine) as session:
        for row in session.scalars(select(ControlActionRecord).where(ControlActionRecord.incident_id.in_(ids))):
            actions[row.incident_id][row.action] = row.as_dict()
        for row in session.scalars(select(AuditRecord).where(
                AuditRecord.entity_id.in_(ids), AuditRecord.event_type.in_(["incident_analyzed", "scenario_completed"]))):
            details = row.as_dict()["details"]
            observations[row.entity_id] = details.get("observation") or {}
            predictions[row.entity_id] = details.get("prediction") or {}
        for row in session.scalars(select(ScenarioRunRecord).where(ScenarioRunRecord.incident_id.in_(ids))):
            observations[row.incident_id] = row.as_dict().get("observation") or {}
            expected[row.incident_id] = row.family

    catalogue = {}
    for policy in [*load_policies(), *lifecycle.list_policy_versions(limit=None)]:
        key = policy_key(policy["id"], policy["version"])
        catalogue[key] = {"policy": key, "status": policy["status"],
                          "families": ", ".join(policy["families"]),
                          "severities": ", ".join(policy["severities"]),
                          "controls": [CONTROL_NAMES.get(a, a) for a in policy["actions"]]}
    counts = defaultdict(Counter)
    events = []
    for item in recent:
        iid = item["incident_id"]
        key = policy_key(item["policy_id"], item["policy_version"])
        detail = explain(item, observations.get(iid, {}), actions[iid])
        catalogue.setdefault(key, {"policy": key, "status": "historical", "families": "—",
                                   "severities": "—", "controls": [c["control"] for c in detail["controls"]]})
        counts[key][detail["state"]] += 1
        events.append({"id": iid, "time": item["created_at"], "policy": key,
                       "confidence": item["confidence"], "prediction": predictions.get(iid, {}),
                       "attack": item["family"], "expected": expected.get(iid), "severity": item["severity"],
                       "outcome": item["outcome"], **detail})
    for key, row in catalogue.items():
        row["counts"] = {state: counts[key][state] for state in ("Safe", "Critical", "Unverified")}
    return {"policies": list(catalogue.values()), "events": events, "limit": 500}
