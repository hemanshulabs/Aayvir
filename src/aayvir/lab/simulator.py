"""Deterministic simulated control outcome for dashboard/demo wiring."""

from aayvir.core.domain import Outcome


def simulate_control(actions: list[str], force_bypass: bool = False) -> Outcome:
    if force_bypass:
        return Outcome.BYPASSED
    if actions:
        return Outcome.BLOCKED
    return Outcome.OBSERVED
