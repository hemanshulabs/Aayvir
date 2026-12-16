"""Candidate policy validation lifecycle state values."""

from datetime import datetime, timezone
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, Field

from aayvir.adaptive.learning import CandidatePolicy
from aayvir.core.domain import Outcome
from aayvir.core.engine import analyze_and_simulate
from aayvir.lab.probe import ALLOWED, CONTAINMENT, probe

DEFAULT_BENIGN_REGRESSION_SUITE: list[dict[str, float]] = [
    {
        "duration_seconds": 1.0,
        "source_packets": 2.0,
        "destination_packets": 2.0,
        "source_bytes": 120.0,
        "destination_bytes": 100.0,
        "packets_per_second": 4.0,
        "bytes_per_second": 220.0,
    },
    {
        "duration_seconds": 0.5,
        "source_packets": 1.0,
        "destination_packets": 1.0,
        "source_bytes": 64.0,
        "destination_bytes": 64.0,
        "packets_per_second": 4.0,
        "bytes_per_second": 256.0,
    },
    {
        "duration_seconds": 2.0,
        "source_packets": 3.0,
        "destination_packets": 3.0,
        "source_bytes": 200.0,
        "destination_bytes": 180.0,
        "packets_per_second": 3.0,
        "bytes_per_second": 190.0,
    },
    {
        "duration_seconds": 0.8,
        "source_packets": 2.0,
        "destination_packets": 1.0,
        "source_bytes": 90.0,
        "destination_bytes": 70.0,
        "packets_per_second": 3.75,
        "bytes_per_second": 200.0,
    },
    {
        "duration_seconds": 1.5,
        "source_packets": 2.0,
        "destination_packets": 2.0,
        "source_bytes": 140.0,
        "destination_bytes": 110.0,
        "packets_per_second": 2.67,
        "bytes_per_second": 166.7,
    },
]


class ValidationStatus(StrEnum):
    PENDING = "pending"
    PASSED = "passed"
    FAILED = "failed"
    REJECTED = "rejected"


class ValidationEvidence(BaseModel):
    validation_id: str = Field(default_factory=lambda: f"VAL-{uuid4().hex[:12].upper()}")
    candidate_id: str
    status: ValidationStatus
    bypass_retest_blocked: bool
    benign_cases_tested: int = Field(ge=0)
    benign_false_positives: int = Field(ge=0)
    service_continuity_passed: bool
    safety_checks_passed: bool
    comparison: dict = Field(default_factory=dict)
    reason: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


def validate_candidate(
    candidate: CandidatePolicy,
    *,
    bypass_retest_blocked: bool,
    benign_cases_tested: int,
    benign_false_positives: int,
    service_continuity_passed: bool,
    safety_checks_passed: bool,
    max_false_positive_rate: float = 0.05,
) -> ValidationEvidence:
    """Evaluate supplied simulation evidence; passing never activates the policy."""
    if benign_false_positives > benign_cases_tested:
        raise ValueError("benign_false_positives cannot exceed benign_cases_tested")
    false_positive_rate = (
        benign_false_positives / benign_cases_tested if benign_cases_tested else 1.0
    )
    passed = all(
        (
            bypass_retest_blocked,
            benign_cases_tested > 0,
            false_positive_rate <= max_false_positive_rate,
            service_continuity_passed,
            safety_checks_passed,
        )
    )
    return ValidationEvidence(
        candidate_id=candidate.candidate_id,
        status=ValidationStatus.PASSED if passed else ValidationStatus.FAILED,
        bypass_retest_blocked=bypass_retest_blocked,
        benign_cases_tested=benign_cases_tested,
        benign_false_positives=benign_false_positives,
        service_continuity_passed=service_continuity_passed,
        safety_checks_passed=safety_checks_passed,
        reason=(
            f"Simulation gate {'passed' if passed else 'failed'}; "
            f"false_positive_rate={false_positive_rate:.4f}; candidate remains inactive"
        ),
    )


def validate_candidate_automated(
    candidate: CandidatePolicy,
    *,
    bypass_features: dict[str, float],
    router,
    baseline_policies: list[dict],
    benign_suite: list[dict[str, float]] | None = None,
    max_false_positive_rate: float = 0.05,
    asset_criticality: int = 100,
    behavior_indicators: int = 0,
    severity_thresholds: dict[str, int] | None = None,
    risk_config_version: str = "1.0.0",
    unavailable: list[str] | None = None,
    blocked_suite: list[dict] | None = None,
    target: str = "127.0.0.1",
    duration_seconds: int = 5,
    allowed_targets: set[str] | None = None,
) -> ValidationEvidence:
    """Compare policies under identical conditions. Reject a pass by fallback."""
    staged = {
        "id": candidate.proposed_policy_id, "version": candidate.proposed_version,
        "families": [candidate.family], "severities": candidate.severities,
        "actions": candidate.actions, "status": "active",
    }
    if not set(candidate.actions) <= ALLOWED:
        return ValidationEvidence(candidate_id=candidate.candidate_id, status=ValidationStatus.FAILED,
            bypass_retest_blocked=False, benign_cases_tested=0, benign_false_positives=0,
            service_continuity_passed=False, safety_checks_passed=False, reason="Unsupported lab action")
    proposed = [staged, *baseline_policies]
    def run(features, policies, criticality, signals, disabled=(), destination=target, duration=duration_seconds):
        return analyze_and_simulate(
            features, router=router, policies=policies, asset_criticality=criticality,
            behavior_indicators=signals, severity_thresholds=severity_thresholds,
            risk_config_version=risk_config_version, unavailable=tuple(disabled),
            target=destination, duration_seconds=duration, allowed_targets=allowed_targets,
        )

    ordinary = run(bypass_features, baseline_policies, asset_criticality, behavior_indicators)
    outage = ordinary.actions if unavailable is None else unavailable
    before = run(bypass_features, baseline_policies, asset_criticality, behavior_indicators, outage)
    after = run(bypass_features, proposed, asset_criticality, behavior_indicators, outage)
    reasons = []
    if (before.policy_id, before.policy_version) != (candidate.base_policy_id, candidate.base_version):
        reasons.append("Original policy changed")
    if before.outcome != Outcome.BYPASSED or not before.observation.get("core_reached"):
        reasons.append("Original failure did not reproduce")
    if after.policy_id != staged["id"] or after.outcome != Outcome.BLOCKED:
        reasons.append("Candidate did not contain the original failure")
    if set(before.actions) == set(after.actions):
        reasons.append("No change to controls")
    safe = bool(
        set(candidate.actions) <= ALLOWED and set(candidate.actions) & CONTAINMENT
        and len(candidate.actions) == len(set(candidate.actions))
        and candidate.severities == [before.event.severity.value]
        and candidate.family == before.event.family
        and candidate.proposed_policy_id == f"PB-ADAPT-{candidate.family.upper()}"
        and candidate.proposed_version > candidate.base_version
    )
    if not safe:
        reasons.append("Invalid control list or trigger")
    benign = DEFAULT_BENIGN_REGRESSION_SUITE if benign_suite is None else benign_suite
    normal = [run(row, proposed, 20, 0) for row in benign]
    false_positives = sum(i.outcome != Outcome.OBSERVED for i in normal)
    continuity = probe([])["core_reached"] and all(i.observation.get("core_reached") for i in normal)
    # Include a known successful run even on an empty database.
    regression = [dict(simulated_features=bypass_features, asset_criticality=asset_criticality,
                       behavior_indicators=behavior_indicators, target=target, duration_seconds=duration_seconds)]
    regression.extend(blocked_suite or [])
    failures = []
    for sample in regression:
        checked = run(sample["simulated_features"], proposed, sample.get("asset_criticality", 50),
                      sample.get("behavior_indicators", 0), sample.get("unavailable", []),
                      sample["target"], sample["duration_seconds"])
        if checked.outcome != Outcome.BLOCKED:
            failures.append(sample.get("scenario_id", "normal-control-replay"))
    if failures:
        reasons.append("Previously blocked cases regressed")
    evidence = validate_candidate(
        candidate, bypass_retest_blocked=after.outcome == Outcome.BLOCKED,
        benign_cases_tested=len(normal), benign_false_positives=false_positives,
        service_continuity_passed=continuity, safety_checks_passed=safe,
        max_false_positive_rate=max_false_positive_rate,
    )
    evidence.comparison = {
        "baseline": before.observation, "candidate": after.observation,
        "baseline_actions": before.actions, "candidate_actions": after.actions,
        "baseline_policy": before.policy_id, "baseline_version": before.policy_version,
        "candidate_policy": after.policy_id, "candidate_version": after.policy_version,
        "blocked_cases_tested": len(regression), "regressions": failures,
        "benign_outcomes": [i.outcome.value for i in normal],
        "outage_reproduced": before.outcome == Outcome.BYPASSED,
    }
    if reasons:
        evidence.status = ValidationStatus.FAILED
        evidence.reason = ". ".join(reasons)
    return evidence
