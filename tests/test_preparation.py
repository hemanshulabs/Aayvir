"""Tests for leakage-resistant family preparation and model persistence."""

from pathlib import Path

import pandas as pd
import pytest

from aayvir.data.contracts import load_data_contracts
from aayvir.data.preparation import prepare_family_frame, split_family_frame
from aayvir.ml.registry import ModelRegistry
from aayvir.ml.training import _evaluate_external_source, train_family_model


FIXTURES = Path(__file__).parent / "fixtures" / "data"


def _training_fixture(path: Path) -> None:
    rows = []
    for index in range(30):
        rows.append([1_000_000 + index, 2 + index, 2, 120 + index, 100, 4, 220, "BENIGN"])
        rows.append([2_000_000 + index, 20 + index, 4, 2000 + index, 400, 12, 1200, "DDoS"])
    pd.DataFrame(
        rows,
        columns=[
            "Flow Duration",
            "Total Fwd Packets",
            "Total Backward Packets",
            "Total Length of Fwd Packets",
            "Total Length of Bwd Packets",
            "Flow Packets/s",
            "Flow Bytes/s",
            "Label",
        ],
    ).to_csv(path, index=False)


def test_preparation_removes_duplicates_before_split():
    frame = pd.read_csv(FIXTURES / "cic_ids2017_sample.csv")
    frame = pd.concat([frame, frame.iloc[[0]]], ignore_index=True)
    prepared, report = prepare_family_frame(frame, "cic_ids2017", "ddos")
    assert report.duplicate_rows_removed == 1
    assert len(prepared) == 2


def test_preparation_counts_invalid_numeric_rows():
    frame = pd.read_csv(FIXTURES / "cic_ids2017_sample.csv")
    second_attack = frame.iloc[[0]].copy()
    second_attack["Flow Duration"] = 3_000_000
    frame = pd.concat([frame, second_attack], ignore_index=True)
    frame.loc[0, "Flow Duration"] = -1
    prepared, report = prepare_family_frame(frame, "cic_ids2017", "ddos")
    assert report.invalid_rows_removed == 1
    assert len(prepared) == 2


def test_three_way_split_preserves_both_classes():
    rows = []
    source = pd.read_csv(FIXTURES / "cic_ids2017_sample.csv")
    for offset in range(10):
        copy = source.copy()
        copy["Flow Duration"] += offset
        rows.append(copy)
    prepared, _ = prepare_family_frame(pd.concat(rows), "cic_ids2017", "ddos")
    contracts = load_data_contracts()
    splits = split_family_frame(prepared, contracts.feature_names)
    assert set(splits.y_train.unique()) == {0, 1}
    assert set(splits.y_validation.unique()) == {0, 1}
    assert set(splits.y_test.unique()) == {0, 1}


def test_training_saves_metrics_and_checks_contract_compatibility(tmp_path: Path):
    source = tmp_path / "training.csv"
    _training_fixture(source)
    registry = ModelRegistry(tmp_path / "models")
    metadata = train_family_model(
        source_path=source,
        dataset_id="cic_ids2017",
        family="ddos",
        version="test-v1",
        registry=registry,
    )
    assert metadata["development_only"] is True
    assert metadata["test_metrics"]["recall"] >= 0.5
    _, loaded = registry.load("ddos", "test-v1", contract_version="1.0.0")
    assert loaded["feature_order"] == list(load_data_contracts().feature_names)
    with pytest.raises(ValueError, match="incompatible"):
        registry.load("ddos", "test-v1", contract_version="2.0.0")


def test_external_evaluation_removes_training_overlap(tmp_path: Path):
    training_source = tmp_path / "training.csv"
    external_source = tmp_path / "external.csv"
    _training_fixture(training_source)
    training = pd.read_csv(training_source)
    external = training.copy()
    external["Flow Duration"] += 100
    external = pd.concat([training.iloc[:4], external], ignore_index=True)
    external.to_csv(external_source, index=False)
    registry = ModelRegistry(tmp_path / "models")
    metadata = train_family_model(
        source_path=training_source,
        dataset_id="cic_ids2017",
        family="ddos",
        version="external-v1",
        registry=registry,
        external_source_path=external_source,
        external_dataset_id="cic_ids2017",
    )
    assert metadata["external_evaluation"]["contracted_overlap_removed"] == 4
    assert metadata["external_evaluation"]["metrics"]["rows"] == 60


def test_multi_algorithm_benchmarking_records_candidates_and_selects_best(tmp_path: Path):
    source = tmp_path / "training.csv"
    _training_fixture(source)
    registry = ModelRegistry(tmp_path / "models")
    metadata = train_family_model(
        source_path=source,
        dataset_id="cic_ids2017",
        family="ddos",
        version="bench-v1",
        registry=registry,
    )
    assert "benchmark_candidates" in metadata
    assert set(metadata["benchmark_candidates"]) == {
        "logistic_regression",
        "decision_tree",
        "random_forest",
        "hist_gradient_boosting",
    }
    assert len(metadata["benchmark_results"]) == 4
    for candidate_name, result in metadata["benchmark_results"].items():
        assert "validation_metrics" in result
        assert "f1" in result["validation_metrics"]
    assert metadata["selected_algorithm"] in metadata["benchmark_candidates"]


def test_thresholded_engineered_pipeline_round_trips_through_registry(tmp_path: Path):
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import FunctionTransformer
    from aayvir.ml.training import ThresholdedClassifier, engineer_flow_features

    contracts = load_data_contracts()
    rows = [
        {name: 1.0 + i for name in contracts.feature_names}
        for i in range(20)
    ] + [
        {name: 500.0 + i for name in contracts.feature_names}
        for i in range(20)
    ]
    x = pd.DataFrame(rows, columns=contracts.feature_names)
    y = [0] * 20 + [1] * 20
    pipe = Pipeline([
        ("features", FunctionTransformer(engineer_flow_features, validate=False)),
        ("classifier", HistGradientBoostingClassifier(max_iter=10, random_state=42)),
    ])
    wrapped = ThresholdedClassifier(pipe, threshold=0.8).fit(x, y)
    registry = ModelRegistry(tmp_path / "models")
    registry.save("ddos", "roundtrip-v1", wrapped, {"contract_version": contracts.version, "version": "roundtrip-v1"})
    loaded, _ = registry.load("ddos", "roundtrip-v1", contract_version=contracts.version)
    probs = loaded.predict_proba(x)
    preds = loaded.predict(x)
    assert probs.shape == (40, 2)
    assert ((probs[:, 1] >= 0.5).astype(int) == preds).all()

