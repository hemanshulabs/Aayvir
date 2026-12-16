"""Bounded feature-level scenarios; this module never emits network traffic."""

import json
from pathlib import Path
import math
import random
from uuid import uuid4

from pydantic import BaseModel, Field

from aayvir.core.safety import emergency_stop_manager
from aayvir.data.contracts import load_data_contracts


class Scenario(BaseModel):
    scenario_id: str = Field(default_factory=lambda: f"SCN-{uuid4().hex[:12].upper()}")
    family: str
    asset_criticality: int = 50
    behavior_indicators: int = 0
    unavailable: list[str] = Field(default_factory=list)
    observation: dict = Field(default_factory=dict)
    profile_version: str | None = None
    predicted_family: str | None = None
    diagnostic_scores: dict[str, float] = Field(default_factory=dict)
    diagnostic_family: str | None = None
    intended_severity: str | None = None
    target: str = "127.0.0.1"
    duration_seconds: int = Field(default=5, ge=1, le=30)
    simulated_features: dict[str, float | int]
    variation_ratio: float = Field(default=0.1, ge=0, le=0.25)
    seed: int = 42
    replay_of: str | None = None


def generate_scenario(
    family: str,
    base_features: dict[str, float | int],
    *,
    target: str = "127.0.0.1",
    duration_seconds: int = 5,
    variation_ratio: float = 0.1,
    seed: int = 42,
    replay_of: str | None = None,
    preserve_counts: bool = False,
) -> Scenario:
    """Create a reproducible numeric variation inside the runtime data contract.

    Values are varied by at most ``variation_ratio``. No packets, payloads, commands,
    or exploit material are generated.
    """
    if not 0 <= variation_ratio <= 0.25:
        raise ValueError("variation_ratio must be between 0 and 0.25")
    feature_names = set(load_data_contracts().feature_names)
    supplied = set(base_features)
    if supplied != feature_names:
        missing = sorted(feature_names - supplied)
        extra = sorted(supplied - feature_names)
        raise ValueError(
            f"Scenario features must match the runtime contract; "
            f"missing={missing}, extra={extra}"
        )

    generator = random.Random(seed)
    varied: dict[str, float] = {}
    for name in sorted(feature_names):
        value = float(base_features[name])
        if not math.isfinite(value) or value < 0:
            raise ValueError(f"Scenario feature {name!r} must be finite and non-negative")
        factor = 1.0 + generator.uniform(-variation_ratio, variation_ratio)
        varied[name] = max(0.0, value * factor)
    if preserve_counts:
        # A sampled flow keeps its integer totals. Change its clock and both
        # rates together, respecting the same relative bound for all fields.
        factor = generator.uniform(1 / (1 + variation_ratio), 1 + variation_ratio)
        varied = {key: float(value) for key, value in base_features.items()}
        varied["duration_seconds"] *= factor
        for key in ("packets_per_second", "bytes_per_second"):
            varied[key] /= factor
    if not all(math.isfinite(v) for v in varied.values()):
        raise ValueError("Scenario exceeds the numeric range")
    return Scenario(
        family=family,
        target=target,
        duration_seconds=duration_seconds,
        simulated_features=varied,
        variation_ratio=variation_ratio,
        seed=seed,
        replay_of=replay_of,
    )


def validate_scenario(
    scenario: Scenario,
    allowed_targets: set[str],
    emergency_stop: bool | None = None,
) -> None:
    """Validate scenario bounds against allow-list and global emergency stop state."""
    stop_active = (
        emergency_stop if emergency_stop is not None else emergency_stop_manager.is_engaged()
    )
    if stop_active:
        raise RuntimeError("Scenario execution disabled by emergency stop")

    if scenario.target not in allowed_targets:
        raise ValueError(
            f"Scenario target '{scenario.target}' is outside the configured lab allow-list: "
            f"{allowed_targets}"
        )


def profiles():
    return json.loads(Path("config/scenario_profiles.json").read_text(encoding="utf-8"))


def profile_features(family, seed, policy_version):
    data = profiles()
    samples = data["families"][family]["examples"]
    return samples[(seed + policy_version - 1) % len(samples)], data["version"]
