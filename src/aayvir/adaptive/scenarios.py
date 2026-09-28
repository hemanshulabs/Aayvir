"""Bounded simulation scenario records. Publishing requires an approved lab adapter."""

from uuid import uuid4

from pydantic import BaseModel, Field

from aayvir.core.safety import emergency_stop_manager


class Scenario(BaseModel):
    scenario_id: str = Field(default_factory=lambda: f"SCN-{uuid4().hex[:12].upper()}")
    family: str
    target: str = "127.0.0.1"
    duration_seconds: int = Field(default=5, ge=1, le=30)
    simulated_features: dict[str, float | int]


def validate_scenario(
    scenario: Scenario,
    allowed_targets: set[str],
    emergency_stop: bool | None = None,
) -> None:
    """Validate scenario bounds against allow-list and global emergency stop state."""
    stop_active = emergency_stop if emergency_stop is not None else emergency_stop_manager.is_engaged()
    if stop_active:
        raise RuntimeError("Scenario execution disabled by emergency stop")

    if scenario.target not in allowed_targets:
        raise ValueError(
            f"Scenario target '{scenario.target}' is outside the configured lab allow-list: {allowed_targets}"
        )
