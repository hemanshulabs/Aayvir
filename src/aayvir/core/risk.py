"""Explainable deterministic severity scoring for simulated incidents."""

from __future__ import annotations

from dataclasses import dataclass

from aayvir.core.domain import Severity


FAMILY_BASE_RISK = {
    "unknown": 10,
    "reconnaissance_scanning": 20,
    "brute_force": 40,
    "dos": 55,
    "ddos": 70,
    "web_attacks": 60,
    "botnet": 65,
    "infiltration": 80,
    "exploitation": 85,
}


@dataclass(frozen=True)
class RiskAssessment:
    score: float
    severity: Severity
    reason: str


def assess_risk(
    family: str,
    confidence: float,
    *,
    asset_criticality: int = 50,
    behavior_indicators: int = 0,
    thresholds: dict[str, int] | None = None,
) -> RiskAssessment:
    if not 0 <= confidence <= 1:
        raise ValueError("confidence must be between 0 and 1")
    if not 0 <= asset_criticality <= 100:
        raise ValueError("asset_criticality must be between 0 and 100")
    if behavior_indicators < 0:
        raise ValueError("behavior_indicators cannot be negative")
    limits = thresholds or {"medium": 25, "high": 50, "critical": 75}
    if not (limits["medium"] < limits["high"] < limits["critical"]):
        raise ValueError("Severity thresholds must increase from medium to critical")

    base = FAMILY_BASE_RISK.get(family, FAMILY_BASE_RISK["unknown"])
    indicator_bonus = min(behavior_indicators * 5, 15)
    score = min(100.0, 0.45 * base + 0.35 * confidence * 100 + 0.20 * asset_criticality + indicator_bonus)
    if score >= limits["critical"]:
        severity = Severity.CRITICAL
    elif score >= limits["high"]:
        severity = Severity.HIGH
    elif score >= limits["medium"]:
        severity = Severity.MEDIUM
    else:
        severity = Severity.LOW
    reason = (
        f"score={score:.2f}: family_base={base}, confidence={confidence:.3f}, "
        f"asset_criticality={asset_criticality}, behavior_indicators={behavior_indicators}"
    )
    return RiskAssessment(score=round(score, 4), severity=severity, reason=reason)

