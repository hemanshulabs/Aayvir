"""Tests for bounded scenario learning, validation, and MTD behavior."""

import pytest

from aayvir.adaptive.learning import classify_bypass, recommend_candidate
from aayvir.adaptive.mtd import AliasMapper
from aayvir.adaptive.scenarios import generate_scenario
from aayvir.adaptive.validation import ValidationStatus, validate_candidate
from aayvir.core.domain import IncidentResult, Outcome, SecurityEvent, Severity


FEATURES = {
    "duration_seconds": 10.0,
    "source_packets": 100.0,
    "destination_packets": 80.0,
    "source_bytes": 5000.0,
    "destination_bytes": 4000.0,
    "packets_per_second": 18.0,
    "bytes_per_second": 900.0,
}


def _bypass() -> IncidentResult:
    return IncidentResult(
        event=SecurityEvent(
            family="ddos", features=FEATURES, confidence=0.95, severity=Severity.CRITICAL
        ),
        policy_id="PB-THREAT-HIGH",
        policy_version=1,
        actions=["restrict_access", "increase_monitoring"],
        outcome=Outcome.BYPASSED,
        reason="forced simulation",
    )


def test_scenario_variation_is_reproducible_and_bounded():
    first = generate_scenario("ddos", FEATURES, variation_ratio=0.2, seed=7)
    second = generate_scenario("ddos", FEATURES, variation_ratio=0.2, seed=7)
    assert first.simulated_features == second.simulated_features
    for name, original in FEATURES.items():
        assert original * 0.8 <= first.simulated_features[name] <= original * 1.2


def test_scenario_rejects_features_outside_contract():
    with pytest.raises(ValueError, match="runtime contract"):
        generate_scenario("ddos", {"unexpected": 1.0})


def test_bypass_creates_inactive_candidate_and_validation_does_not_activate():
    case = classify_bypass(_bypass())
    candidate = recommend_candidate(case, _bypass().actions)
    assert case.classification_confidence > 0
    assert case.expected_behavior != case.observed_behavior
    assert candidate.status == "inactive_pending_validation"
    evidence = validate_candidate(
        candidate,
        bypass_retest_blocked=True,
        benign_cases_tested=100,
        benign_false_positives=2,
        service_continuity_passed=True,
        safety_checks_passed=True,
    )
    assert evidence.status == ValidationStatus.PASSED
    assert candidate.status == "inactive_pending_validation"


def test_validation_fails_closed_without_benign_regression_cases():
    candidate = recommend_candidate(classify_bypass(_bypass()), _bypass().actions)
    evidence = validate_candidate(
        candidate,
        bypass_retest_blocked=True,
        benign_cases_tested=0,
        benign_false_positives=0,
        service_continuity_passed=True,
        safety_checks_passed=True,
    )
    assert evidence.status == ValidationStatus.FAILED


def test_mtd_rotates_only_for_configured_risk_without_identity_disclosure():
    mapper = AliasMapper("private-core")
    assert mapper.rotate_for_risk(Severity.LOW, "INC-LOW", {"high", "critical"}) is None
    audit = mapper.rotate_for_risk(Severity.HIGH, "INC-HIGH", {"high", "critical"})
    assert audit is not None
    assert audit.old_alias != audit.new_alias
    assert "private-core" not in audit.model_dump_json()
    assert mapper.resolve_for_trusted_service(audit.new_alias) == "private-core"


def test_automated_validation_replays_bypass_and_runs_benign_regression(fixture_ddos_router):
    from aayvir.adaptive.validation import validate_candidate_automated
    from aayvir.defense.policies import load_policies

    case = classify_bypass(_bypass())
    candidate = recommend_candidate(case, _bypass().actions)
    evidence = validate_candidate_automated(
        candidate,
        bypass_features=FEATURES,
        router=fixture_ddos_router,
        baseline_policies=load_policies(),
    )
    assert evidence.status == ValidationStatus.PASSED
    assert evidence.bypass_retest_blocked is True
    assert evidence.benign_cases_tested > 0
    assert evidence.benign_false_positives == 0
    assert evidence.service_continuity_passed is True
    assert evidence.safety_checks_passed is True
