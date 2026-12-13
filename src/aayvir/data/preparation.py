"""Leakage-resistant preparation for dedicated attack-family classifiers."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from aayvir.data.contracts import DataContracts, load_data_contracts, transform_to_runtime_features


@dataclass(frozen=True)
class PreparationReport:
    source_rows: int
    invalid_rows_removed: int
    duplicate_rows_removed: int
    unsupported_rows_removed: int
    other_family_rows_removed: int
    output_rows: int


@dataclass(frozen=True)
class DatasetSplits:
    x_train: pd.DataFrame
    x_validation: pd.DataFrame
    x_test: pd.DataFrame
    y_train: pd.Series
    y_validation: pd.Series
    y_test: pd.Series


def load_source_csv(
    path: str | Path,
    dataset_id: str,
    contracts: DataContracts | None = None,
) -> pd.DataFrame:
    """Read only columns declared by a dataset contract."""
    active = contracts or load_data_contracts()
    dataset = active.datasets[dataset_id]
    columns = {str(dataset["label_column"]).strip()}
    for mapping in dataset["feature_map"].values():
        if mapping.get("source"):
            columns.add(str(mapping["source"]).strip())
        columns.update(str(item).strip() for item in mapping.get("sources", []))
        if mapping.get("divisor"):
            columns.add(str(mapping["divisor"]).strip())

    header = pd.read_csv(path, nrows=0)
    actual = {str(column).strip(): column for column in header.columns}
    missing = columns - set(actual)
    if missing:
        raise ValueError(f"Source file is missing contract columns: {sorted(missing)}")
    return pd.read_csv(path, usecols=[actual[name] for name in sorted(columns)], low_memory=False)


def prepare_family_frame(
    frame: pd.DataFrame,
    dataset_id: str,
    family: str,
    contracts: DataContracts | None = None,
) -> tuple[pd.DataFrame, PreparationReport]:
    """Create a binary family-vs-benign frame without balancing any partition."""
    active = contracts or load_data_contracts()
    transformed = transform_to_runtime_features(
        frame, dataset_id, active, invalid_value_policy="coerce"
    )
    feature_names = list(active.feature_names)
    source_rows = len(frame)

    numeric_valid = np.isfinite(transformed[feature_names].to_numpy(dtype="float64")).all(axis=1)
    invalid_rows_removed = int((~numeric_valid).sum())
    transformed = transformed.loc[numeric_valid].copy()

    supported = transformed["supported_family"]
    unsupported_rows_removed = int((~supported).sum())
    transformed = transformed.loc[supported].copy()

    relevant = transformed["family"].isin(["benign", family])
    other_family_rows_removed = int((~relevant).sum())
    transformed = transformed.loc[relevant].copy()
    transformed["target"] = transformed["family"].eq(family).astype("int8")

    before_deduplication = len(transformed)
    transformed = transformed.drop_duplicates(subset=feature_names + ["target"])
    duplicate_rows_removed = before_deduplication - len(transformed)
    transformed = transformed.reset_index(drop=True)

    if transformed["target"].nunique() != 2:
        raise ValueError(f"Family {family!r} requires both positive and benign rows")

    report = PreparationReport(
        source_rows=source_rows,
        invalid_rows_removed=invalid_rows_removed,
        duplicate_rows_removed=duplicate_rows_removed,
        unsupported_rows_removed=unsupported_rows_removed,
        other_family_rows_removed=other_family_rows_removed,
        output_rows=len(transformed),
    )
    return transformed, report


def split_family_frame(
    prepared: pd.DataFrame,
    feature_names: tuple[str, ...] | list[str],
    *,
    test_size: float = 0.2,
    validation_size: float = 0.2,
    random_seed: int = 42,
) -> DatasetSplits:
    """Split before any balancing and preserve validation/test distributions."""
    if test_size <= 0 or validation_size <= 0 or test_size + validation_size >= 1:
        raise ValueError("test_size and validation_size must be positive and sum to less than 1")
    class_counts = prepared["target"].value_counts()
    if len(class_counts) != 2 or int(class_counts.min()) < 5:
        raise ValueError("At least five rows per class are required for a three-way split")

    x = prepared[list(feature_names)]
    y = prepared["target"]
    x_train_validation, x_test, y_train_validation, y_test = train_test_split(
        x,
        y,
        test_size=test_size,
        random_state=random_seed,
        stratify=y,
    )
    adjusted_validation = validation_size / (1.0 - test_size)
    x_train, x_validation, y_train, y_validation = train_test_split(
        x_train_validation,
        y_train_validation,
        test_size=adjusted_validation,
        random_state=random_seed,
        stratify=y_train_validation,
    )
    return DatasetSplits(
        x_train=x_train,
        x_validation=x_validation,
        x_test=x_test,
        y_train=y_train,
        y_validation=y_validation,
        y_test=y_test,
    )

