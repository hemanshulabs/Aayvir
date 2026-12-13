"""Tests for stable incident export formats."""

import csv
from io import StringIO
import json

from aayvir.reporting.exports import (
    adaptive_bundle_to_json,
    incidents_to_csv,
    incidents_to_json,
    vendor_feedback_to_json,
)


INCIDENT = {
    "incident_id": "INC-1",
    "event_id": "EVT-1",
    "family": "ddos",
    "features": {"duration_seconds": 1.0},
    "confidence": 0.9,
    "severity": "critical",
    "policy_id": "PB-THREAT-HIGH",
    "policy_version": 1,
    "actions": ["restrict_access"],
    "outcome": "blocked",
    "reason": "test",
    "simulated": True,
    "created_at": "2026-10-22T00:00:00+00:00",
}


def test_json_and_csv_exports_are_parseable():
    assert json.loads(incidents_to_json([INCIDENT]))[0]["incident_id"] == "INC-1"
    rows = list(csv.DictReader(StringIO(incidents_to_csv([INCIDENT]))))
    assert rows[0]["incident_id"] == "INC-1"
    assert rows[0]["actions"] == '["restrict_access"]'


def test_adaptive_and_vendor_exports_are_structured_and_simulation_only():
    learning = {
        "case": {
            "incident_id": "INC-1",
            "family": "ddos",
            "weakness": "policy_mismatch",
            "evidence": {"confidence": 0.9},
        },
        "candidate": {"actions": ["increase_monitoring"]},
        "validation": None,
    }
    bundle = json.loads(
        adaptive_bundle_to_json(
            scenarios=[],
            learning_cases=[learning],
            policy_versions=[],
            mtd_rotations=[],
            control_actions=[],
            audit_records=[],
        )
    )
    feedback = json.loads(vendor_feedback_to_json(learning))
    assert bundle["simulation_only"] is True
    assert feedback["delivery"] == "local_export_only"
    assert feedback["incident_id"] == "INC-1"
