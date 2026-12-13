"""Helpers for hydrating gitignored development model artifacts in cloud runtimes."""

from contextlib import suppress
import logging
import os
from pathlib import Path
import tarfile
from tempfile import NamedTemporaryFile

import httpx

from aayvir.core.config import load_settings
from aayvir.ml.inference import load_active_versions

DEFAULT_MODEL_BUNDLE_URL = (
    "https://github.com/hemanshulabs/Aayvir/releases/download/"
    "models-dev-20261213.2/aayvir-models-dev-20261213.2.tar.gz"
)

logger = logging.getLogger(__name__)


def _repo_root() -> Path:
    cwd = Path.cwd()
    if (cwd / "config" / "active_models.yaml").is_file():
        return cwd
    return Path(__file__).resolve().parents[3]


def model_artifacts_ready(base_dir: Path | None = None) -> bool:
    """Return True when active model files and the benchmark report exist locally."""
    root = base_dir or _repo_root()
    settings = load_settings()
    registry = Path(settings.paths.model_registry)
    reports = Path(settings.paths.reports)
    if not registry.is_absolute():
        registry = root / registry
    if not reports.is_absolute():
        reports = root / reports

    active_config = root / "config" / "active_models.yaml"
    try:
        versions = load_active_versions(active_config if active_config.exists() else None)
    except (FileNotFoundError, ValueError):
        return False

    if not versions:
        return False
    for family, version in versions.items():
        model_dir = registry / family / version
        if not (model_dir / "metadata.json").is_file() or not (model_dir / "pipeline.joblib").is_file():
            return False
    return (reports / "development_models.json").is_file()


def _safe_extract_tar_gz(archive_path: Path, destination: Path) -> None:
    resolved_dest = destination.resolve()
    with tarfile.open(archive_path, "r:gz") as tf:
        for member in tf.getmembers():
            target = (resolved_dest / member.name).resolve()
            if target != resolved_dest and resolved_dest not in target.parents:
                raise ValueError(f"Unsafe archive entry path: {member.name}")
        if hasattr(tarfile, "data_filter"):
            tf.extractall(resolved_dest, filter="data")
        else:
            tf.extractall(resolved_dest)


def ensure_model_bundle(bundle_url: str | None = None, base_dir: Path | None = None) -> bool:
    """Download and extract the packaged model bundle when local artifacts are absent."""
    root = base_dir or _repo_root()
    if model_artifacts_ready(root):
        return True

    url = (bundle_url or os.environ.get("AAYVIR_MODEL_BUNDLE_URL") or DEFAULT_MODEL_BUNDLE_URL).strip()
    if not url:
        return False

    tmp_path: Path | None = None
    try:
        with httpx.Client(follow_redirects=True, timeout=60.0) as client:
            response = client.get(url, headers={"User-Agent": "AAYVIR-Bootstrap/1.0"})
            response.raise_for_status()
            with NamedTemporaryFile(suffix=".tar.gz", delete=False) as tmp:
                tmp.write(response.content)
                tmp_path = Path(tmp.name)
        _safe_extract_tar_gz(tmp_path, root)
    finally:
        if tmp_path is not None:
            with suppress(OSError):
                tmp_path.unlink()

    return model_artifacts_ready(root)


def maybe_auto_fetch_model_bundle() -> bool:
    """Auto-hydrate models on cloud hosts (e.g. Render) when artifacts are missing."""
    if os.environ.get("AAYVIR_AUTO_FETCH_MODELS", "true").strip().lower() == "false":
        return False
    if not (os.environ.get("RENDER") or os.environ.get("AAYVIR_MODEL_BUNDLE_URL")):
        return False
    try:
        return ensure_model_bundle()
    except Exception as exc:  # pragma: no cover - defensive cloud startup guard
        logger.warning("Could not fetch AAYVIR model bundle: %s", exc)
        return False
