"""Online exemplar-calibrated self-learning memory for FamilyModelRouter."""

from __future__ import annotations

import math
from typing import Iterable

import numpy as np


def _vectorize(features: dict[str, float | int], feature_names: list[str]) -> np.ndarray:
    arr = np.array([float(features[name]) for name in feature_names], dtype=float)
    return np.log1p(np.maximum(arr, 0.0))


class AdaptiveModelMemory:
    """Bounded RBF-kernel exemplar calibration learned from verified detection failures."""

    def __init__(
        self,
        samples: Iterable[dict] = (),
        *,
        feature_names: list[str] | None = None,
        bandwidth: float = 0.65,
        min_similarity: float = 0.35,
        max_boost: float = 0.96,
    ) -> None:
        self.feature_names = feature_names or [
            "duration_seconds",
            "source_packets",
            "destination_packets",
            "source_bytes",
            "destination_bytes",
            "packets_per_second",
            "bytes_per_second",
        ]
        self.bandwidth = bandwidth
        self.min_similarity = min_similarity
        self.max_boost = max_boost
        self.samples: list[dict] = [
            s for s in samples if s.get("status") == "active" and s.get("features")
        ]
        self._vectors = (
            np.vstack([_vectorize(s["features"], self.feature_names) for s in self.samples])
            if self.samples
            else np.empty((0, len(self.feature_names)), dtype=float)
        )

    @property
    def active_count(self) -> int:
        return len(self.samples)

    @property
    def version_tag(self) -> str:
        return f"adapt-m{self.active_count}" if self.active_count else ""

    def calibrate(
        self,
        features: dict[str, float | int],
        base_probabilities: dict[str, float],
    ) -> tuple[dict[str, float], str | None]:
        """Calibrate base probabilities using active learned failure exemplars."""
        adjusted = dict(base_probabilities)
        if not self.samples:
            return adjusted, None

        query = _vectorize(features, self.feature_names)
        diffs = self._vectors - query
        sq_dists = np.sum(diffs * diffs, axis=1)
        denom = 2.0 * (self.bandwidth ** 2)
        similarities = np.exp(-sq_dists / denom)

        best_by_family: dict[str, float] = {}
        for sample, sim in zip(self.samples, similarities, strict=True):
            sim_val = float(sim)
            if not math.isfinite(sim_val) or sim_val < self.min_similarity:
                continue
            fam = str(sample["true_family"])
            score = sim_val * self.max_boost
            if score > best_by_family.get(fam, 0.0):
                best_by_family[fam] = score

        adapted_family: str | None = None
        for fam, learned_score in best_by_family.items():
            prev = adjusted.get(fam, 0.0)
            if learned_score > prev:
                adjusted[fam] = round(min(0.999, learned_score), 6)
                adapted_family = fam

        return adjusted, adapted_family
