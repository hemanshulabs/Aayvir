"""Local detect-to-simulated-response vertical slice."""

from __future__ import annotations

from aayvir.core.domain import IncidentResult, SecurityEvent
from aayvir.core.risk import assess_risk
from aayvir.defense.policies import select_policy
from aayvir.lab.adapters import HostOnlyLabController


def analyze_and_simulate(
    features: dict[str, float],
    *,
    router,
    policies: list[dict],
    asset_criticality: int = 50,
    behavior_indicators: int = 0,
    severity_thresholds: dict[str, int] | None = None,
    risk_config_version: str = "unversioned",
    force_bypass: bool = False,
    unavailable: tuple[str, ...] = (),
    target: str = "127.0.0.1",
    duration_seconds: int = 5,
    allowed_targets: set[str] | None = None,
) -> IncidentResult:
    """Predict, score, select a policy and simulate its result without external effects."""
    prediction = router.predict(features)
    risk = assess_risk(
        prediction.family,
        prediction.confidence,
        asset_criticality=asset_criticality,
        behavior_indicators=behavior_indicators,
        thresholds=severity_thresholds,
    )
    event = SecurityEvent(
        family=prediction.family,
        features=features,
        confidence=prediction.confidence,
        severity=risk.severity,
    )
    policy = select_policy(prediction.family, risk.severity.value, policies)
    actions = list(policy.get("actions", []))
    # The default boundary is loopback. Callers may pass the configured allow-list,
    # but every action still crosses the adapter's final safety checks.
    controller = HostOnlyLabController(
        allowed_targets if allowed_targets is not None else {"127.0.0.1", "localhost", "::1"}
    )
    outcome, action_results = controller.execute_controls(
        actions,
        target=target,
        duration_seconds=duration_seconds,
        force_bypass=force_bypass,
        unavailable=unavailable,
    )
    return IncidentResult(
        event=event,
        policy_id=str(policy["id"]),
        policy_version=int(policy["version"]),
        actions=actions,
        action_results=action_results,
        observation=controller.observation,
        prediction_details={
            "version": prediction.model_version,
            "scores": prediction.probabilities,
            "threshold": getattr(router, "confidence_threshold", None),
        },
        outcome=outcome,
        reason=(
            f"{prediction.reason}; {risk.reason}; risk_config={risk_config_version}; "
            f"{prediction.family}/{risk.severity.value} -> {policy['id']} v{policy['version']}; "
            f"lab HTTP {controller.observation.get('http_status')}"
        ),
    )

