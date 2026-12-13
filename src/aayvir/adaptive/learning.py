"""Explainable bypass classification and inactive policy recommendations."""

from datetime import datetime, timezone
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, Field

from aayvir.core.domain import IncidentResult, Outcome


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
    evidence: dict[str, str | float | int]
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
        reason = "Controls were selected but were ineffective in the forced bypass simulation"
    return BypassCase(
        incident_id=incident.incident_id,
        family=incident.event.family,
        policy_id=incident.policy_id,
        policy_version=incident.policy_version,
        weakness=weakness,
        classification_confidence=classification_confidence,
        reason=reason,
        expected_behavior="selected simulated controls contain the event",
        observed_behavior="forced simulated bypass",
        evidence={
            "confidence": incident.event.confidence,
            "severity": incident.event.severity.value,
            "outcome": incident.outcome.value,
            "action_count": len(incident.actions),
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
