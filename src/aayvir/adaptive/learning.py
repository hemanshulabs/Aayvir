"""Explainable bypass classification, root-cause diagnosis, and learning memory."""

from collections import Counter
from datetime import datetime, timezone
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, Field

from aayvir.core.domain import ActionStatus, IncidentResult, Outcome
from aayvir.lab.probe import CONTAINMENT

CONTROL_LAYER = {
    "restrict_access": "Firewall",
    "block_traffic": "Firewall",
    "rate_limit": "Firewall",
    "isolate_simulated_target": "Endpoint",
    "quarantine": "Endpoint",
    "increase_monitoring": "IDS / Monitoring",
    "log_alert": "IDS / Monitoring",
    "redirect_to_decoy": "Decoy / MTD",
    "require_secondary_signal": "Signal Gate",
}

CONTROL_DISPLAY = {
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


class WeaknessType(StrEnum):
    MISSING_CONTROL = "missing_control"
    CONFIDENCE_GAP = "confidence_gap"
    FEATURE_GAP = "feature_gap"
    POLICY_MISMATCH = "policy_mismatch"
    SEQUENCE_MISMATCH = "sequence_mismatch"
    UNKNOWN = "unknown"


class BypassCase(BaseModel):
    case_id: str = Field(default_factory=lambda: f"CASE-{uuid4().hex[:12].upper()}")
    incident_id: str
    family: str
    policy_id: str
    policy_version: int
    weakness: WeaknessType
    classification_confidence: float = Field(ge=0, le=1)
    reason: str
    expected_behavior: str
    observed_behavior: str
    evidence: dict
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class CandidatePolicy(BaseModel):
    candidate_id: str = Field(default_factory=lambda: f"CAND-{uuid4().hex[:12].upper()}")
    case_id: str
    family: str
    base_policy_id: str
    proposed_policy_id: str
    base_version: int
    proposed_version: int
    severities: list[str]
    actions: list[str]
    rationale: str
    revision: int = 1
    status: str = "inactive_pending_validation"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


def _control_breakdown(
    actions: list[str],
    unavailable: list[str] | set[str],
    action_results: list[dict],
) -> tuple[list[str], list[str], list[str]]:
    disabled = set(unavailable or [])
    status_by_action = {row.get("action"): row.get("status") for row in action_results}
    failed: list[str] = []
    healthy: list[str] = []
    for action in actions:
        if action in disabled or status_by_action.get(action) == ActionStatus.SIMULATED_INEFFECTIVE.value:
            failed.append(action)
        else:
            healthy.append(action)
    if not failed and actions:
        failed = [a for a in actions if a in CONTAINMENT] or list(actions)
        healthy = [a for a in actions if a not in failed]
    layers = list(dict.fromkeys(CONTROL_LAYER.get(a, "Policy Control") for a in failed))
    if not layers and not actions:
        layers = ["Policy Coverage"]
    return failed, healthy, layers


def _build_root_cause_summary(
    *,
    policy_id: str,
    policy_version: int,
    weakness: str,
    failed_controls: list[str],
    healthy_controls: list[str],
    failed_layers: list[str],
    observation: dict,
    confidence: float,
) -> str:
    policy_ref = f"{policy_id} v{policy_version}"
    http_status = observation.get("http_status")
    http_note = f" (HTTP {http_status})" if http_status else ""
    if weakness == WeaknessType.MISSING_CONTROL.value and not failed_controls:
        return (
            f"{policy_ref} lacked containment or monitoring controls, allowing the flow to reach "
            f"the protected service{http_note}."
        )
    failed_names = ", ".join(CONTROL_DISPLAY.get(a, a) for a in failed_controls) or "configured controls"
    layer_names = ", ".join(failed_layers) or "Policy Control"
    healthy_names = ", ".join(CONTROL_DISPLAY.get(a, a) for a in healthy_controls)
    if observation.get("unavailable"):
        detail = (
            f"{layer_names} failure on {policy_ref}: {failed_names} unavailable during the simulated outage; "
            f"no backup containment stopped the request{http_note}."
        )
    elif weakness == WeaknessType.CONFIDENCE_GAP.value:
        detail = (
            f"Classifier confidence ({confidence:.1%}) fell below the 70.0% policy certainty floor while "
            f"{failed_names} failed to contain the flow{http_note}."
        )
    else:
        detail = (
            f"{layer_names} gap on {policy_ref}: {failed_names} did not block the request{http_note}."
        )
    if healthy_names:
        detail += f" Non-blocking controls still active: {healthy_names}."
    return detail


def classify_bypass(incident: IncidentResult) -> BypassCase:
    """Classify a simulated bypass using transparent, deterministic rules."""
    if incident.outcome != Outcome.BYPASSED:
        raise ValueError("Only bypassed simulated incidents can become learning cases")
    if not incident.actions:
        weakness = WeaknessType.MISSING_CONTROL
        classification_confidence = 0.9
        reason = "The selected policy contained no simulated control actions"
    elif incident.event.confidence < 0.7:
        weakness = WeaknessType.CONFIDENCE_GAP
        classification_confidence = 0.8
        reason = "Detection confidence was below the learning threshold"
    elif "increase_monitoring" not in incident.actions:
        weakness = WeaknessType.MISSING_CONTROL
        classification_confidence = 0.75
        reason = "The selected policy lacked the minimum monitoring action"
    else:
        weakness = WeaknessType.POLICY_MISMATCH
        classification_confidence = 0.65
        reason = "Controls were selected but were unavailable during the lab outage"

    control_results = [r.model_dump(mode="json") for r in incident.action_results]
    failed_controls, healthy_controls, failed_layers = _control_breakdown(
        incident.actions,
        incident.observation.get("unavailable", []),
        control_results,
    )
    root_cause_summary = _build_root_cause_summary(
        policy_id=incident.policy_id,
        policy_version=incident.policy_version,
        weakness=weakness.value,
        failed_controls=failed_controls,
        healthy_controls=healthy_controls,
        failed_layers=failed_layers,
        observation=incident.observation,
        confidence=incident.event.confidence,
    )
    return BypassCase(
        incident_id=incident.incident_id,
        family=incident.event.family,
        policy_id=incident.policy_id,
        policy_version=incident.policy_version,
        weakness=weakness,
        classification_confidence=classification_confidence,
        reason=reason,
        expected_behavior="selected simulated controls contain the event",
        observed_behavior="Protected lab resource was reachable during the outage",
        evidence={
            "confidence": incident.event.confidence,
            "severity": incident.event.severity.value,
            "outcome": incident.outcome.value,
            "action_count": len(incident.actions),
            "actions": incident.actions,
            "features": incident.event.features,
            "observation": incident.observation,
            "control_results": control_results,
            "failed_controls": failed_controls,
            "healthy_controls": healthy_controls,
            "failed_layers": failed_layers,
            "root_cause_summary": root_cause_summary,
        },
    )


def recommend_candidate(case: BypassCase, current_actions: list[str]) -> CandidatePolicy:
    """Recommend an auditable candidate without activating it."""
    actions = list(dict.fromkeys(current_actions))
    additions = {
        WeaknessType.MISSING_CONTROL: ["increase_monitoring", "rate_limit"],
        WeaknessType.CONFIDENCE_GAP: ["increase_monitoring", "require_secondary_signal"],
        WeaknessType.FEATURE_GAP: ["increase_monitoring", "require_secondary_signal"],
        WeaknessType.POLICY_MISMATCH: ["increase_monitoring", "isolate_simulated_target"],
        WeaknessType.SEQUENCE_MISMATCH: ["increase_monitoring", "rate_limit"],
        WeaknessType.UNKNOWN: ["increase_monitoring"],
    }[case.weakness]
    actions.extend(action for action in additions if action not in actions)
    # Retain working controls and add independent containment for the recorded outage.
    for fallback in ("quarantine", "redirect_to_decoy", "block_traffic"):
        if fallback not in actions:
            actions.append(fallback)
            break
    return CandidatePolicy(
        case_id=case.case_id,
        family=case.family,
        base_policy_id=case.policy_id,
        proposed_policy_id=f"PB-ADAPT-{case.family.upper()}",
        base_version=case.policy_version,
        proposed_version=case.policy_version + 1,
        severities=[str(case.evidence["severity"])],
        actions=actions,
        rationale=f"Candidate generated from simulated bypass classified as {case.weakness.value}",
    )


def diagnose_policy_failure(
    entry: dict,
    *,
    incident: dict | None = None,
    observation: dict | None = None,
    control_actions: list[dict] | None = None,
) -> dict:
    """Produce a structured root-cause & learning record for a saved learning case."""
    case = entry["case"]
    cand = entry["candidate"]
    val = entry.get("validation") or {}
    evidence = case.get("evidence") or {}
    obs = observation or evidence.get("observation") or {}
    actions = evidence.get("actions") or (incident or {}).get("actions") or []
    action_results = control_actions or evidence.get("control_results") or []

    failed_controls, healthy_controls, failed_layers = _control_breakdown(
        actions,
        obs.get("unavailable", []),
        action_results,
    )
    confidence = float(evidence.get("confidence") or (incident or {}).get("confidence") or 0.0)
    why_failed = evidence.get("root_cause_summary") or _build_root_cause_summary(
        policy_id=case["policy_id"],
        policy_version=case["policy_version"],
        weakness=case["weakness"],
        failed_controls=failed_controls,
        healthy_controls=healthy_controls,
        failed_layers=failed_layers,
        observation=obs,
        confidence=confidence,
    )

    added_actions = [a for a in cand.get("actions", []) if a not in set(actions)]
    comparison = val.get("comparison") or {}
    baseline_http = (comparison.get("baseline") or {}).get("http_status") or obs.get("http_status")
    candidate_http = (comparison.get("candidate") or {}).get("http_status")

    val_status = val.get("status", "pending")
    cand_status = cand.get("status", "inactive_pending_validation")
    if cand_status == "active":
        learning_stage = "Learned & active"
    elif val_status == "passed":
        learning_stage = "Validated; ready to promote"
    elif val_status == "failed":
        learning_stage = "Needs control revision"
    else:
        learning_stage = "Diagnosed; awaiting validation"

    return {
        "case_id": case["case_id"],
        "incident_id": case["incident_id"],
        "family": case["family"],
        "policy": f"{case['policy_id']} v{case['policy_version']}",
        "policy_id": case["policy_id"],
        "policy_version": case["policy_version"],
        "weakness": case["weakness"],
        "classification_confidence": case.get("classification_confidence", 0.0),
        "failed_layers": failed_layers,
        "failed_controls": [CONTROL_DISPLAY.get(a, a) for a in failed_controls],
        "failed_control_keys": failed_controls,
        "healthy_controls": [CONTROL_DISPLAY.get(a, a) for a in healthy_controls],
        "why_failed": why_failed,
        "original_actions": actions,
        "added_actions": added_actions,
        "proposed_policy": f"{cand['proposed_policy_id']} v{cand['proposed_version']}",
        "proposed_policy_id": cand["proposed_policy_id"],
        "proposed_version": cand["proposed_version"],
        "proposed_actions": cand.get("actions", []),
        "validation_status": val_status,
        "candidate_status": cand_status,
        "learning_stage": learning_stage,
        "benign_checked": val.get("benign_cases_tested", 0),
        "false_positives": val.get("benign_false_positives", 0),
        "baseline_http": baseline_http,
        "candidate_http": candidate_http,
        "http_status": obs.get("http_status"),
        "core_reached": obs.get("core_reached"),
        "features": evidence.get("features") or (incident or {}).get("features") or {},
        "created_at": case.get("created_at"),
    }


def summarize_learning_insights(
    cases: list[dict],
    *,
    incidents_by_id: dict[str, dict] | None = None,
    observations_by_id: dict[str, dict] | None = None,
    actions_by_id: dict[str, list[dict]] | None = None,
) -> dict:
    """Aggregate root-cause failure patterns and self-learning progression across saved cases."""
    incidents_by_id = incidents_by_id or {}
    observations_by_id = observations_by_id or {}
    actions_by_id = actions_by_id or {}

    diagnoses = [
        diagnose_policy_failure(
            entry,
            incident=incidents_by_id.get(entry["case"]["incident_id"]),
            observation=observations_by_id.get(entry["case"]["incident_id"]),
            control_actions=actions_by_id.get(entry["case"]["incident_id"]),
        )
        for entry in cases
    ]

    layer_counts: Counter[str] = Counter()
    groups: dict[tuple, dict] = {}
    validated_passed = 0
    active_learned = 0
    pending = 0
    failed_validation = 0
    benign_checks_total = 0
    false_positives_total = 0

    for item in diagnoses:
        for layer in item["failed_layers"]:
            layer_counts[layer] += 1
        if item["candidate_status"] == "active":
            active_learned += 1
        if item["validation_status"] == "passed":
            validated_passed += 1
        elif item["validation_status"] == "failed":
            failed_validation += 1
        else:
            pending += 1
        benign_checks_total += int(item["benign_checked"] or 0)
        false_positives_total += int(item["false_positives"] or 0)

        key = (
            item["policy"],
            item["weakness"],
            tuple(sorted(item["failed_control_keys"])),
        )
        group = groups.get(key)
        if not group:
            groups[key] = {
                "pattern_id": f"PAT-{len(groups) + 1:02d}",
                "policy": item["policy"],
                "weakness": item["weakness"],
                "failed_layers": list(item["failed_layers"]),
                "failed_controls": list(item["failed_controls"]),
                "why_failed": item["why_failed"],
                "occurrences": 1,
                "families": [item["family"]],
                "learned_actions": list(item["added_actions"] or item["proposed_actions"]),
                "proposed_policy": item["proposed_policy"],
                "status": item["learning_stage"],
                "first_seen": item["created_at"],
                "last_seen": item["created_at"],
                "case_ids": [item["case_id"]],
                "incident_ids": [item["incident_id"]],
            }
        else:
            group["occurrences"] += 1
            if item["family"] not in group["families"]:
                group["families"].append(item["family"])
            group["case_ids"].append(item["case_id"])
            group["incident_ids"].append(item["incident_id"])
            if item["created_at"] and (not group["first_seen"] or item["created_at"] < group["first_seen"]):
                group["first_seen"] = item["created_at"]
            if item["created_at"] and (not group["last_seen"] or item["created_at"] > group["last_seen"]):
                group["last_seen"] = item["created_at"]
            if item["candidate_status"] == "active":
                group["status"] = "Learned & active"
            elif item["validation_status"] == "passed" and group["status"] != "Learned & active":
                group["status"] = "Validated; ready to promote"

    patterns = sorted(groups.values(), key=lambda g: (-g["occurrences"], g["policy"]))
    return {
        "summary": {
            "total_cases": len(diagnoses),
            "patterns_tracked": len(patterns),
            "validated_passed": validated_passed,
            "active_learned": active_learned,
            "pending_validation": pending,
            "failed_validation": failed_validation,
            "benign_checks_total": benign_checks_total,
            "false_positives_total": false_positives_total,
            "failed_layers": dict(layer_counts),
        },
        "patterns": patterns,
        "diagnoses": diagnoses,
    }
