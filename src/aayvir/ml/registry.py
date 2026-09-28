"""Filesystem-backed model registry conventions."""

from pathlib import Path


class ModelRegistry:
    def __init__(self, root: str | Path = "models/registry") -> None:
        self.root = Path(root)

    def artifact_path(self, family: str, version: str) -> Path:
        return self.root / family / version / "pipeline.joblib"
