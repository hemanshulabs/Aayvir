"""Deterministic incident exports for evaluation and handover."""

from __future__ import annotations

import csv
from io import StringIO
import json


EXPORT_COLUMNS = (
    "incident_id",
    "event_id",
    "family",
    "confidence",
    "severity",
    "policy_id",
    "policy_version",
    "actions",
    "outcome",
    "reason",
    "simulated",
    "created_at",
)


def incidents_to_json(incidents: list[dict]) -> str:
    return json.dumps(incidents, indent=2, sort_keys=True)


def incidents_to_csv(incidents: list[dict]) -> str:
    stream = StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=EXPORT_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for incident in incidents:
        row = dict(incident)
        row["actions"] = json.dumps(row.get("actions", []), separators=(",", ":"))
        writer.writerow(row)
    return stream.getvalue()


def adaptive_bundle_to_json(
    *,
    scenarios: list[dict],
    learning_cases: list[dict],
    policy_versions: list[dict],
    mtd_rotations: list[dict],
    control_actions: list[dict],
    audit_records: list[dict],
) -> str:
    """Export adaptive-cycle evidence without protected MTD identity data."""
    return json.dumps(
        {
            "simulation_only": True,
            "scenarios": scenarios,
            "learning_cases": learning_cases,
            "policy_versions": policy_versions,
            "mtd_rotations": mtd_rotations,
            "control_actions": control_actions,
            "audit_records": audit_records,
        },
        indent=2,
        sort_keys=True,
    )


def vendor_feedback_to_json(learning_record: dict) -> str:
    """Create a stored/mock-safe structured feedback report for a bypass case."""
    case = learning_record["case"]
    candidate = learning_record["candidate"]
    return json.dumps(
        {
            "report_type": "simulated_defence_feedback",
            "simulation_only": True,
            "incident_id": case["incident_id"],
            "family": case["family"],
            "weakness": case["weakness"],
            "policy_id": case.get("policy_id"),
            "policy_version": case.get("policy_version"),
            "scenario_id": case["evidence"].get("scenario_id"),
            "applied_controls": case["evidence"].get("actions", []),
            "observed_behavior": case.get("observed_behavior"),
            "recommendation": candidate.get("rationale"),
            "evidence": case["evidence"],
            "recommended_actions": candidate["actions"],
            "validation": learning_record.get("validation"),
            "delivery": "local_export_only",
        },
        indent=2,
        sort_keys=True,
    )

