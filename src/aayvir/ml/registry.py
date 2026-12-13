"""Filesystem-backed model registry with compatibility metadata."""

from __future__ import annotations

import json
from pathlib import Path

import joblib


class ModelRegistry:
    def __init__(self, root: str | Path = "models/registry") -> None:
        self.root = Path(root)

    def artifact_path(self, family: str, version: str) -> Path:
        return self.root / family / version / "pipeline.joblib"

    def metadata_path(self, family: str, version: str) -> Path:
        return self.root / family / version / "metadata.json"

    def save(self, family: str, version: str, pipeline, metadata: dict) -> tuple[Path, Path]:
        artifact = self.artifact_path(family, version)
        metadata_path = self.metadata_path(family, version)
        artifact.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(pipeline, artifact)
        metadata_path.write_text(json.dumps(metadata, indent=2, sort_keys=True), encoding="utf-8")
        return artifact, metadata_path

    def load(self, family: str, version: str, *, contract_version: str | None = None):
        artifact = self.artifact_path(family, version)
        metadata_path = self.metadata_path(family, version)
        if not artifact.exists() or not metadata_path.exists():
            raise FileNotFoundError(f"Incomplete model artifact: {family}/{version}")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        if contract_version and metadata.get("contract_version") != contract_version:
            raise ValueError(
                f"Model contract {metadata.get('contract_version')!r} is incompatible with "
                f"runtime contract {contract_version!r}"
            )
        return joblib.load(artifact), metadata
