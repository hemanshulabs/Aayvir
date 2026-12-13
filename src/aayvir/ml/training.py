"""Deterministic training for dedicated binary attack-family classifiers."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, ClassifierMixin
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.tree import DecisionTreeClassifier

from aayvir.data.contracts import load_data_contracts
from aayvir.data.preparation import load_source_csv, prepare_family_frame, split_family_frame
from aayvir.ml.registry import ModelRegistry

FAMILY_NAMES = (
    "reconnaissance_scanning", "brute_force", "dos", "ddos",
    "web_attacks", "botnet", "infiltration", "exploitation",
)
ALGORITHM_COMPLEXITY = {
    "logistic_regression": 0,
    "decision_tree": 1,
    "random_forest": 2,
    "hist_gradient_boosting": 3,
}


def engineer_flow_features(values) -> np.ndarray:
    """Derive scale- and rate-invariant flow features from the 7 contracted inputs."""
    arr = np.asarray(values, dtype=np.float64)
    dur = np.maximum(arr[:, 0], 0.0)
    sp = np.maximum(arr[:, 1], 0.0)
    dp = np.maximum(arr[:, 2], 0.0)
    sb = np.maximum(arr[:, 3], 0.0)
    db = np.maximum(arr[:, 4], 0.0)
    pps = np.maximum(arr[:, 5], 0.0)
    bps = np.maximum(arr[:, 6], 0.0)

    tot_p = sp + dp
    tot_b = sb + db
    eps = 1e-6

    feats = [
        np.log1p(dur),
        np.log1p(sp),
        np.log1p(dp),
        np.log1p(sb),
        np.log1p(db),
        np.log1p(pps),
        np.log1p(bps),
        np.log1p(tot_p),
        np.log1p(tot_b),
        np.log1p(sb / (sp + eps)),
        np.log1p(db / (dp + eps)),
        np.log1p(tot_b / (tot_p + eps)),
        sp / (tot_p + eps),
        sb / (tot_b + eps),
        np.log1p(sp / (dp + 1.0)),
        np.log1p(sb / (db + 1.0)),
        np.log1p(dur / (tot_p + 1.0)),
        np.log1p((sp + 1.0) / (dur + 1e-3)),
        np.log1p((dp + 1.0) / (dur + 1e-3)),
    ]
    return np.nan_to_num(np.column_stack(feats), nan=0.0, posinf=30.0, neginf=0.0)


class ThresholdedClassifier(BaseEstimator, ClassifierMixin):
    """Wrap a probabilistic pipeline with a validation-calibrated decision threshold."""

    def __init__(self, estimator, threshold: float = 0.5) -> None:
        self.estimator = estimator
        self.threshold = float(threshold)
        self.classes_ = getattr(estimator, "classes_", np.array([0, 1]))

    def fit(self, X, y=None):
        self.estimator.fit(X, y)
        self.classes_ = getattr(self.estimator, "classes_", np.array([0, 1]))
        return self

    def predict_proba(self, X) -> np.ndarray:
        raw = np.asarray(self.estimator.predict_proba(X), dtype=np.float64)
        p1 = np.clip(raw[:, 1], 0.0, 1.0)
        th = float(np.clip(self.threshold, 1e-6, 1.0 - 1e-6))
        if abs(th - 0.5) < 1e-9:
            return raw
        cal = np.where(
            p1 < th,
            0.5 * (p1 / th),
            0.5 + 0.5 * ((p1 - th) / (1.0 - th)),
        )
        cal = np.clip(cal, 0.0, 1.0)
        return np.column_stack([1.0 - cal, cal])

    def predict(self, X) -> np.ndarray:
        raw_p1 = np.asarray(self.estimator.predict_proba(X), dtype=np.float64)[:, 1]
        return (raw_p1 >= self.threshold).astype(int)


def _select_validation_threshold(y_true, proba: np.ndarray) -> tuple[float, dict]:
    """Select threshold on validation data only, keeping 0.5 when competitive."""
    base_pred = (proba >= 0.5).astype(int)
    base_metrics = _metrics(y_true, base_pred)
    best_th = 0.5
    best_metrics = base_metrics
    best_key = (
        1 if base_metrics["precision"] >= 0.85 else 0,
        round(base_metrics["f1"], 6),
        round(base_metrics["precision"], 6),
    )
    for th in np.linspace(0.30, 0.90, 13):
        th_val = float(round(th, 4))
        metrics = _metrics(y_true, (proba >= th_val).astype(int))
        key = (
            1 if metrics["precision"] >= 0.85 else 0,
            round(metrics["f1"], 6),
            round(metrics["precision"], 6),
        )
        if key > best_key:
            best_key = key
            best_th = th_val
            best_metrics = metrics
    if (
        base_metrics["precision"] >= 0.85
        and best_metrics["f1"] - base_metrics["f1"] <= 0.002
    ):
        return 0.5, base_metrics
    return best_th, best_metrics


def select_candidate_algorithm(
    benchmark_results: dict[str, dict], *, f1_tolerance: float = 0.001
) -> str:
    """Choose the simplest candidate within a declared validation-F1 tolerance.

    This avoids selecting a materially more complex estimator for a negligible
    validation improvement. Precision and F1 are both used only on validation data.
    """
    if not 0 <= f1_tolerance <= 1:
        raise ValueError("f1_tolerance must be between 0 and 1")
    if not benchmark_results:
        raise ValueError("benchmark_results cannot be empty")
    unknown = set(benchmark_results) - set(ALGORITHM_COMPLEXITY)
    if unknown:
        raise ValueError(f"Unknown candidate algorithms: {sorted(unknown)}")
    best_f1 = max(item["validation_metrics"]["f1"] for item in benchmark_results.values())
    eligible = [
        name
        for name, item in benchmark_results.items()
        if item["validation_metrics"]["f1"] >= best_f1 - f1_tolerance
    ]
    return min(
        eligible,
        key=lambda name: (
            ALGORITHM_COMPLEXITY[name],
            -benchmark_results[name]["validation_metrics"]["precision"],
            -benchmark_results[name]["validation_metrics"]["f1"],
        ),
    )


def build_candidate_pipelines(random_seed: int = 42) -> dict[str, Pipeline]:
    """Deterministic candidate baseline algorithms for multi-model benchmarking."""
    return {
        "logistic_regression": Pipeline(
            [
                ("scale", StandardScaler()),
                (
                    "classifier",
                    LogisticRegression(
                        class_weight="balanced",
                        max_iter=500,
                        random_state=random_seed,
                    ),
                ),
            ]
        ),
        "decision_tree": Pipeline(
            [
                ("scale", StandardScaler()),
                (
                    "classifier",
                    DecisionTreeClassifier(
                        max_depth=8,
                        class_weight="balanced",
                        random_state=random_seed,
                    ),
                ),
            ]
        ),
        "random_forest": Pipeline(
            [
                ("scale", StandardScaler()),
                (
                    "classifier",
                    RandomForestClassifier(
                        n_estimators=30,
                        max_depth=8,
                        class_weight="balanced",
                        random_state=random_seed,
                        n_jobs=1,
                    ),
                ),
            ]
        ),
        "hist_gradient_boosting": Pipeline(
            [
                ("features", FunctionTransformer(engineer_flow_features, validate=False)),
                (
                    "classifier",
                    HistGradientBoostingClassifier(
                        max_iter=200,
                        max_leaf_nodes=15,
                        l2_regularization=5.0,
                        class_weight="balanced",
                        random_state=random_seed,
                    ),
                ),
            ]
        ),
    }


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest().upper()


def _metrics(y_true, predicted) -> dict:
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, predicted, average="binary", zero_division=0
    )
    return {
        "accuracy": float(accuracy_score(y_true, predicted)),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "confusion_matrix": confusion_matrix(y_true, predicted).tolist(),
        "rows": int(len(y_true)),
    }


def _evaluate_external_source(
    *,
    pipeline,
    training_prepared: pd.DataFrame,
    source_path: str | Path,
    dataset_id: str,
    family: str,
    feature_names: tuple[str, ...],
) -> dict:
    contracts = load_data_contracts()
    source = load_source_csv(source_path, dataset_id, contracts)
    prepared, report = prepare_family_frame(source, dataset_id, family, contracts)
    fingerprint_columns = list(feature_names) + ["target"]
    training_fingerprints = set(
        pd.util.hash_pandas_object(
            training_prepared[fingerprint_columns], index=False
        ).astype("uint64")
    )
    external_fingerprints = pd.util.hash_pandas_object(
        prepared[fingerprint_columns], index=False
    ).astype("uint64")
    overlap = external_fingerprints.isin(training_fingerprints)
    overlap_removed = int(overlap.sum())
    prepared = prepared.loc[~overlap].copy()
    if prepared["target"].nunique() != 2:
        raise ValueError(
            f"External evaluation for {family!r} has fewer than two classes after overlap removal"
        )
    predicted = pipeline.predict(prepared[list(feature_names)])
    return {
        "dataset_id": dataset_id,
        "source_file": str(Path(source_path).as_posix()),
        "source_sha256": sha256_file(source_path),
        "contracted_overlap_removed": overlap_removed,
        "preparation": asdict(report),
        "metrics": _metrics(prepared["target"], predicted),
    }


def _load_benign_augmentation(
    source_path: str | Path,
    dataset_id: str,
    max_rows: int,
    random_seed: int,
) -> tuple[pd.DataFrame, dict]:
    """Load strictly benign-only training rows to calibrate out-of-distribution normals."""
    from aayvir.data.contracts import transform_to_runtime_features

    contracts = load_data_contracts()
    feature_names = list(contracts.feature_names)
    source = load_source_csv(source_path, dataset_id, contracts)
    transformed = transform_to_runtime_features(
        source, dataset_id, contracts, invalid_value_policy="coerce"
    )
    finite = np.isfinite(transformed[feature_names].to_numpy(dtype="float64")).all(axis=1)
    benign = transformed.loc[finite & transformed["family"].eq("benign")].drop_duplicates(
        subset=feature_names
    )
    if len(benign) > max_rows:
        benign = benign.sample(n=max_rows, random_state=random_seed)
    benign = benign.reset_index(drop=True)
    return benign[feature_names], {
        "dataset_id": dataset_id,
        "source_file": str(Path(source_path).as_posix()),
        "source_sha256": sha256_file(source_path),
        "rows_added_to_train": len(benign),
    }


def train_family_model(
    *,
    source_path: str | Path,
    dataset_id: str,
    family: str,
    version: str,
    registry: ModelRegistry | None = None,
    random_seed: int = 42,
    selection_f1_tolerance: float = 0.001,
    test_size: float = 0.2,
    validation_size: float = 0.2,
    source_provenance_verified: bool = False,
    external_source_path: str | Path | None = None,
    external_dataset_id: str | None = None,
    benign_augmentation_path: str | Path | None = None,
    benign_augmentation_dataset_id: str | None = None,
    benign_augmentation_rows: int = 5000,
) -> dict:
    if family not in FAMILY_NAMES:
        raise ValueError(f"Unsupported attack family: {family}")

    contracts = load_data_contracts()
    source = load_source_csv(source_path, dataset_id, contracts)
    prepared, preparation_report = prepare_family_frame(source, dataset_id, family, contracts)
    splits = split_family_frame(
        prepared,
        contracts.feature_names,
        test_size=test_size,
        validation_size=validation_size,
        random_seed=random_seed,
    )

    x_train = splits.x_train
    y_train = splits.y_train
    benign_aug_info: dict | None = None
    if benign_augmentation_path or benign_augmentation_dataset_id:
        if not benign_augmentation_path or not benign_augmentation_dataset_id:
            raise ValueError("Benign augmentation requires both path and dataset ID")
        aug_x, benign_aug_info = _load_benign_augmentation(
            benign_augmentation_path,
            benign_augmentation_dataset_id,
            benign_augmentation_rows,
            random_seed,
        )
        aug_y = pd.Series(np.zeros(len(aug_x), dtype="int8"))
        x_train = pd.concat([x_train, aug_x], ignore_index=True)
        y_train = pd.concat([y_train, aug_y], ignore_index=True)

    candidates = build_candidate_pipelines(random_seed)
    benchmark_results: dict[str, dict] = {}

    for name, candidate_pipe in candidates.items():
        candidate_pipe.fit(x_train, y_train)
        if name == "hist_gradient_boosting" and hasattr(candidate_pipe, "predict_proba"):
            val_proba = candidate_pipe.predict_proba(splits.x_validation)[:, 1]
            threshold, val_metrics = _select_validation_threshold(splits.y_validation, val_proba)
            wrapped = ThresholdedClassifier(candidate_pipe, threshold=threshold)
        else:
            threshold = 0.5
            val_pred = candidate_pipe.predict(splits.x_validation)
            val_metrics = _metrics(splits.y_validation, val_pred)
            wrapped = candidate_pipe
        candidates[name] = wrapped
        benchmark_results[name] = {
            "validation_metrics": val_metrics,
            "threshold": threshold,
        }
    best_name = select_candidate_algorithm(
        benchmark_results, f1_tolerance=selection_f1_tolerance
    )
    pipeline = candidates[best_name]
    validation_metrics = benchmark_results[best_name]["validation_metrics"]
    selected_threshold = benchmark_results[best_name]["threshold"]
    test_metrics = _metrics(splits.y_test, pipeline.predict(splits.x_test))

    metadata = {
        "family": family,
        "version": version,
        "algorithm": (
            "flow_features_hist_gradient_boosting"
            if best_name == "hist_gradient_boosting"
            else f"standard_scaler_{best_name}"
        ),
        "threshold": selected_threshold,
        "benchmark_candidates": list(candidates.keys()),
        "benchmark_results": benchmark_results,
        "selected_algorithm": best_name,
        "selection_rule": {
            "primary_metric": "validation_f1",
            "simplicity_tolerance": selection_f1_tolerance,
            "tie_breaker": "prefer_simplest_candidate_within_tolerance_then_precision",
        },
        "contract_version": contracts.version,
        "feature_order": list(contracts.feature_names),
        "dataset_id": dataset_id,
        "source_file": str(Path(source_path).as_posix()),
        "source_sha256": sha256_file(source_path),
        "source_provenance_verified": source_provenance_verified,
        "development_only": True,
        "random_seed": random_seed,
        "test_size": test_size,
        "validation_size": validation_size,
        "imbalance_handling": "class_weight_balanced_on_training_estimator_only",
        "preparation": asdict(preparation_report),
        "split_rows": {
            "train": len(splits.y_train),
            "validation": len(splits.y_validation),
            "test": len(splits.y_test),
        },
        "validation_metrics": validation_metrics,
        "test_metrics": test_metrics,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    if benign_aug_info is not None:
        metadata["benign_augmentation"] = benign_aug_info
    if external_source_path or external_dataset_id:
        if not external_source_path or not external_dataset_id:
            raise ValueError("External evaluation requires both source path and dataset ID")
        metadata["external_evaluation"] = _evaluate_external_source(
            pipeline=pipeline,
            training_prepared=prepared,
            source_path=external_source_path,
            dataset_id=external_dataset_id,
            family=family,
            feature_names=contracts.feature_names,
        )
    active_registry = registry or ModelRegistry()
    artifact, metadata_path = active_registry.save(family, version, pipeline, metadata)
    return {**metadata, "artifact_path": str(artifact), "metadata_path": str(metadata_path)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--family", choices=FAMILY_NAMES, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--provenance-verified", action="store_true")
    parser.add_argument("--external-source")
    parser.add_argument("--external-dataset")
    args = parser.parse_args()
    result = train_family_model(
        source_path=args.source,
        dataset_id=args.dataset,
        family=args.family,
        version=args.version,
        source_provenance_verified=args.provenance_verified,
        external_source_path=args.external_source,
        external_dataset_id=args.external_dataset,
    )
    print(result)


if __name__ == "__main__":
    main()
