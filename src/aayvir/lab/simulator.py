"""Deterministic, side-effect-free control simulation for dashboard/demo wiring."""

from aayvir.core.domain import ActionStatus, ControlActionResult, Outcome


def execute_simulated_controls(
    actions: list[str], force_bypass: bool = False
) -> tuple[Outcome, list[ControlActionResult]]:
    """Return auditable control results without calling any external system."""
    status = (
        ActionStatus.SIMULATED_INEFFECTIVE
        if force_bypass
        else ActionStatus.SIMULATED_SUCCESS
    )
    results = [
        ControlActionResult(
            action=action,
            status=status,
            detail=(
                "Forced test bypass; no external control was called"
                if force_bypass
                else "Simulated control accepted; no external control was called"
            ),
        )
        for action in actions
    ]
    if force_bypass:
        return Outcome.BYPASSED, results
    from aayvir.lab.probe import CONTAINMENT
    if CONTAINMENT.intersection(actions):
        return Outcome.BLOCKED, results
    return Outcome.OBSERVED, results


def simulate_control(actions: list[str], force_bypass: bool = False) -> Outcome:
    """Backward-compatible outcome-only simulation helper."""
    return execute_simulated_controls(actions, force_bypass)[0]
