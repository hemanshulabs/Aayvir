"""Tests for inference routing, severity and simulated response orchestration."""

from dataclasses import dataclass

import pytest

from aayvir.core.engine import analyze_and_simulate
from aayvir.core.risk import assess_risk
from aayvir.defense.policies import load_policies
from aayvir.ml.inference import FamilyPrediction


@dataclass
class FakeRouter:
    prediction: FamilyPrediction

    def predict(self, features):
        return self.prediction


def test_high_confidence_ddos_selects_critical_simulated_policy():
    router = FakeRouter(
        FamilyPrediction(
            family="ddos",
            confidence=0.99,
            detected=True,
            model_version="test-v1",
            probabilities={"ddos": 0.99},
            reason="test prediction",
        )
    )
    result = analyze_and_simulate(
        {"duration_seconds": 1.0},
        router=router,
        policies=load_policies(),
        asset_criticality=80,
        behavior_indicators=2,
    )
    assert result.event.severity.value == "critical"
    assert result.policy_id == "PB-THREAT-HIGH"
    assert result.outcome.value == "blocked"
    assert result.event.simulated is True


def test_low_confidence_unknown_increases_monitoring_only():
    router = FakeRouter(
        FamilyPrediction(
            family="unknown",
            confidence=0.2,
            detected=False,
            model_version=None,
            probabilities={"ddos": 0.2},
            reason="below threshold",
        )
    )
    result = analyze_and_simulate(
        {"duration_seconds": 1.0}, router=router, policies=load_policies(), asset_criticality=10
    )
    assert result.event.severity.value == "low"
    assert result.actions == ["increase_monitoring"]


def test_risk_inputs_fail_closed():
    with pytest.raises(ValueError, match="confidence"):
        assess_risk("ddos", 1.5)
    with pytest.raises(ValueError, match="thresholds"):
        assess_risk("ddos", 0.8, thresholds={"medium": 50, "high": 25, "critical": 75})

