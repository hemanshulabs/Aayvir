"""Tests for the versioned multi-family development manifest."""

import json
from pathlib import Path

import pytest
import yaml

from aayvir.ml.batch_training import (
    evaluate_activation,
    load_training_manifest,
    write_active_config,
)
from aayvir.ml.inference import load_active_versions
from aayvir.ml.training import FAMILY_NAMES
from aayvir.ml.training import select_candidate_algorithm


def test_repository_manifest_configures_all_families():
    manifest = load_training_manifest("config/development_models.yaml", require_files=False)
    assert set(manifest["families"]) == set(FAMILY_NAMES)


def test_manifest_rejects_missing_family(tmp_path: Path):
    path = tmp_path / "manifest.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "artifact_version": "test",
                "families": {"ddos": {"dataset": "x", "source": "missing.csv"}},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="exactly the eight families"):
        load_training_manifest(path)


def test_activation_gate_rejects_weak_or_unvalidated_models():
    gate = yaml.safe_load(Path("config/model_validation.yaml").read_text())
    strong = {
        "test_metrics": {"precision": 0.9, "f1": 0.9},
        "external_evaluation": {"metrics": {"precision": 0.8, "f1": 0.8}},
    }
    assert evaluate_activation(strong, gate)["accepted"] is True
    weak = {"test_metrics": {"precision": 0.9, "f1": 0.9}}
    result = evaluate_activation(weak, gate)
    assert result["accepted"] is False
    assert "external evaluation is required" in result["reasons"]


def test_failed_candidate_run_preserves_previous_gate_passing_version(tmp_path: Path, monkeypatch):
    gate_path = Path("config/model_validation.yaml").resolve()
    monkeypatch.chdir(tmp_path)
    previous = Path("models/registry/ddos/dev-previous")
    previous.mkdir(parents=True)
    (previous / "metadata.json").write_text(
        json.dumps({
            "version": "dev-previous",
            "test_metrics": {"precision": 0.9, "f1": 0.9},
            "external_evaluation": {"metrics": {"precision": 0.8, "f1": 0.8}},
        }),
        encoding="utf-8",
    )
    config_path = tmp_path / "active.yaml"
    config_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "contract_version": "1.0.0",
                "models": {
                    "ddos": {
                        "version": "dev-previous",
                        "status": "active_development",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    weak_candidate = {
        "version": "dev-candidate",
        "contract_version": "1.0.0",
        "test_metrics": {"precision": 0.1, "f1": 0.1},
        "external_evaluation": {"metrics": {"precision": 0.1, "f1": 0.1}},
        "activation": {"accepted": False, "reasons": ["below thresholds"]},
    }
    write_active_config(
        {"ddos": weak_candidate}, config_path, "manifest.yaml", gate_path=gate_path
    )
    active = load_active_versions(config_path)
    assert active == {"ddos": "dev-previous"}


def test_candidate_selection_prefers_simpler_model_inside_validation_tolerance():
    results = {
        "logistic_regression": {"validation_metrics": {"f1": 0.9997, "precision": 0.9995}},
        "decision_tree": {"validation_metrics": {"f1": 0.9998, "precision": 0.9998}},
        "random_forest": {"validation_metrics": {"f1": 1.0, "precision": 0.9999}},
    }
    assert select_candidate_algorithm(results, f1_tolerance=0.001) == "logistic_regression"
    assert select_candidate_algorithm(results, f1_tolerance=0.0001) == "random_forest"
