"""Version-checked routing across dedicated attack-family classifiers."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd
import yaml

from aayvir.data.contracts import DataContracts, load_data_contracts
from aayvir.ml.registry import ModelRegistry
from aayvir.ml.self_learning import AdaptiveModelMemory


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
        memory: AdaptiveModelMemory | None = None,
    ) -> None:
        if not 0 <= confidence_threshold <= 1:
            raise ValueError("confidence_threshold must be between 0 and 1")
        if not active_versions:
            raise ValueError("At least one active family model is required")
        self.contracts = contracts or load_data_contracts()
        self.confidence_threshold = confidence_threshold
        self.memory = memory
        self.models: dict[str, tuple[object, dict]] = {}
        active_registry = registry or ModelRegistry()
        for family, version in active_versions.items():
            self.models[family] = active_registry.load(
                family, version, contract_version=self.contracts.version
            )

    def with_memory(self, memory: AdaptiveModelMemory | None) -> FamilyModelRouter:
        """Return a lightweight view of this router with a fresh AdaptiveModelMemory."""
        clone = object.__new__(FamilyModelRouter)
        clone.contracts = self.contracts
        clone.confidence_threshold = self.confidence_threshold
        clone.models = self.models
        clone.memory = memory
        return clone

    def predict(self, features: dict[str, float] | pd.DataFrame) -> FamilyPrediction:
        frame = pd.DataFrame([features]) if isinstance(features, dict) else features.copy()
        missing = set(self.contracts.feature_names) - set(frame.columns)
        if missing:
            raise ValueError(f"Runtime event is missing features: {sorted(missing)}")
        ordered = frame.loc[:, self.contracts.feature_names]
        if len(ordered) != 1:
            raise ValueError("Runtime prediction accepts exactly one event")

        values = ordered.to_numpy(dtype=float)
        if not np.isfinite(values).all() or (values < 0).any():
            raise ValueError("Runtime features must be finite and non-negative")

        probabilities: dict[str, float] = {}
        versions: dict[str, str] = {}
        for family, (pipeline, metadata) in self.models.items():
            if not hasattr(pipeline, "predict_proba"):
                raise TypeError(f"Model {family!r} does not expose predict_proba")
            probabilities[family] = float(pipeline.predict_proba(ordered)[0][1])
            versions[family] = str(metadata["version"])

        adapted_family: str | None = None
        if self.memory is not None and self.memory.active_count > 0:
            feature_dict = {name: float(ordered.iloc[0][name]) for name in self.contracts.feature_names}
            probabilities, adapted_family = self.memory.calibrate(feature_dict, probabilities)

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
        base_version = versions.get(family)
        if adapted_family == family and self.memory is not None:
            model_version = f"{base_version}+{self.memory.version_tag}" if base_version else self.memory.version_tag
            reason = f"{family} matched learned failure memory and exceeded threshold"
        else:
            model_version = base_version
            reason = f"{family} produced the highest probability above the configured threshold"
        return FamilyPrediction(
            family=family,
            confidence=confidence,
            detected=True,
            model_version=model_version,
            probabilities=probabilities,
            reason=reason,
        )

