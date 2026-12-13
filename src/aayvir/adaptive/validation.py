"""Candidate policy validation lifecycle state values."""

from datetime import datetime, timezone
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, Field

from aayvir.adaptive.learning import CandidatePolicy
from aayvir.core.domain import Outcome
from aayvir.core.engine import analyze_and_simulate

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
    asset_criticality: int = 50,
    behavior_indicators: int = 0,
    severity_thresholds: dict[str, int] | None = None,
    risk_config_version: str = "1.0.0",
) -> ValidationEvidence:
    """Automate bypass replay and benign regression testing to generate empirical validation evidence."""
    staged_policy = {
        "id": candidate.proposed_policy_id,
        "version": candidate.proposed_version,
        "families": [candidate.family],
        "severities": candidate.severities,
        "actions": candidate.actions,
        "status": "active",
    }
    evaluation_policies = [staged_policy, *baseline_policies]

    # 1. Replay bypass scenario without forcing bypass
    replay_incident = analyze_and_simulate(
        bypass_features,
        router=router,
        policies=evaluation_policies,
        asset_criticality=asset_criticality,
        behavior_indicators=behavior_indicators,
        severity_thresholds=severity_thresholds,
        risk_config_version=risk_config_version,
        force_bypass=False,
    )
    bypass_retest_blocked = replay_incident.outcome == Outcome.BLOCKED

    # 2. Run benign regression cases
    suite = benign_suite or DEFAULT_BENIGN_REGRESSION_SUITE
    false_positives = 0
    disruptive_actions = {"isolate_simulated_target", "restrict_access"}
    for item in suite:
        benign_incident = analyze_and_simulate(
            item,
            router=router,
            policies=evaluation_policies,
            asset_criticality=20,
            behavior_indicators=0,
            severity_thresholds=severity_thresholds,
            risk_config_version=risk_config_version,
            force_bypass=False,
        )
        if any(act in disruptive_actions for act in benign_incident.actions) and benign_incident.outcome == Outcome.BLOCKED:
            false_positives += 1

    benign_tested = len(suite)
    fp_rate = false_positives / benign_tested if benign_tested else 0.0
    service_continuity_passed = fp_rate <= max_false_positive_rate
    safety_checks_passed = all(
        act in {
            "increase_monitoring",
            "rate_limit",
            "restrict_access",
            "isolate_simulated_target",
            "require_secondary_signal",
        }
        for act in candidate.actions
    )

    return validate_candidate(
        candidate,
        bypass_retest_blocked=bypass_retest_blocked,
        benign_cases_tested=benign_tested,
        benign_false_positives=false_positives,
        service_continuity_passed=service_continuity_passed,
        safety_checks_passed=safety_checks_passed,
        max_false_positive_rate=max_false_positive_rate,
    )
