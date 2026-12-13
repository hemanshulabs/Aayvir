"""Version-checked routing across dedicated attack-family classifiers."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pandas as pd
import yaml

from aayvir.data.contracts import DataContracts, load_data_contracts
from aayvir.ml.registry import ModelRegistry


def load_active_versions(path: str | Path = "config/active_models.yaml") -> dict[str, str]:
    """Load only model versions that passed the configured activation gate."""
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    models = raw.get("models", {})
    if not models:
        raise ValueError("Active model configuration contains no accepted models")
    return {str(family): str(specification["version"]) for family, specification in models.items()}


@dataclass(frozen=True)
class FamilyPrediction:
    family: str
    confidence: float
    detected: bool
    model_version: str | None
    probabilities: dict[str, float]
    reason: str


class FamilyModelRouter:
    """Load compatible family models and select the strongest positive prediction."""

    def __init__(
        self,
        active_versions: dict[str, str],
        *,
        registry: ModelRegistry | None = None,
        contracts: DataContracts | None = None,
        confidence_threshold: float = 0.6,
    ) -> None:
        if not 0 <= confidence_threshold <= 1:
            raise ValueError("confidence_threshold must be between 0 and 1")
        if not active_versions:
            raise ValueError("At least one active family model is required")
        self.contracts = contracts or load_data_contracts()
        self.confidence_threshold = confidence_threshold
        self.models: dict[str, tuple[object, dict]] = {}
        active_registry = registry or ModelRegistry()
        for family, version in active_versions.items():
            self.models[family] = active_registry.load(
                family, version, contract_version=self.contracts.version
            )

    def predict(self, features: dict[str, float] | pd.DataFrame) -> FamilyPrediction:
        frame = pd.DataFrame([features]) if isinstance(features, dict) else features.copy()
        missing = set(self.contracts.feature_names) - set(frame.columns)
        if missing:
            raise ValueError(f"Runtime event is missing features: {sorted(missing)}")
        ordered = frame.loc[:, self.contracts.feature_names]
        if len(ordered) != 1:
            raise ValueError("Runtime prediction accepts exactly one event")

        probabilities: dict[str, float] = {}
        versions: dict[str, str] = {}
        for family, (pipeline, metadata) in self.models.items():
            if not hasattr(pipeline, "predict_proba"):
                raise TypeError(f"Model {family!r} does not expose predict_proba")
            probabilities[family] = float(pipeline.predict_proba(ordered)[0][1])
            versions[family] = str(metadata["version"])

        family = max(probabilities, key=probabilities.get)
        confidence = probabilities[family]
        if confidence < self.confidence_threshold:
            return FamilyPrediction(
                family="unknown",
                confidence=confidence,
                detected=False,
                model_version=None,
                probabilities=probabilities,
                reason=(
                    f"No family probability reached threshold {self.confidence_threshold:.3f}; "
                    "increase monitoring without asserting an attack family"
                ),
            )
        return FamilyPrediction(
            family=family,
            confidence=confidence,
            detected=True,
            model_version=versions[family],
            probabilities=probabilities,
            reason=f"{family} produced the highest probability above the configured threshold",
        )

