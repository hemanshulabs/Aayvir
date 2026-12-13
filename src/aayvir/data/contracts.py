"""Versioned dataset schema and runtime feature-contract support."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import yaml


DEFAULT_CONTRACT_PATH = Path("config/data_contracts.yaml")


class DataContractError(ValueError):
    """Raised when a dataset cannot satisfy the declared feature contract."""


@dataclass(frozen=True)
class RuntimeFeature:
    name: str
    dtype: str
    unit: str
    minimum: float | None = None


@dataclass(frozen=True)
class DataContracts:
    version: str
    runtime_features: tuple[RuntimeFeature, ...]
    datasets: dict[str, dict[str, Any]]

    @property
    def feature_names(self) -> tuple[str, ...]:
        return tuple(feature.name for feature in self.runtime_features)


def normalize_label(value: object) -> str:
    """Normalize source label spelling/encoding without changing its semantics."""
    text = unicodedata.normalize("NFKD", str(value)).casefold()
    return re.sub(r"[^a-z0-9]+", " ", text).strip()


def _normalized_frame(frame: pd.DataFrame) -> pd.DataFrame:
    result = frame.copy()
    stripped = [str(column).strip() for column in result.columns]
    if len(stripped) != len(set(stripped)):
        raise DataContractError("Column names are duplicated after whitespace normalization")
    result.columns = stripped
    return result


def load_data_contracts(path: str | Path = DEFAULT_CONTRACT_PATH) -> DataContracts:
    """Load and validate the versioned runtime and dataset mapping contract."""
    contract_path = Path(path)
    if not contract_path.exists():
        raise DataContractError(f"Data contract file not found: {contract_path}")
    raw = yaml.safe_load(contract_path.read_text(encoding="utf-8")) or {}
    if not raw.get("version") or not raw.get("runtime_features") or not raw.get("datasets"):
        raise DataContractError("Contract requires version, runtime_features and datasets")

    features = tuple(RuntimeFeature(**feature) for feature in raw["runtime_features"])
    names = [feature.name for feature in features]
    if len(names) != len(set(names)):
        raise DataContractError("Runtime feature names must be unique")

    for dataset_id, dataset in raw["datasets"].items():
        missing = set(names) - set(dataset.get("feature_map", {}))
        if missing:
            raise DataContractError(
                f"Dataset {dataset_id!r} does not map runtime features: {sorted(missing)}"
            )
        if not dataset.get("label_column") or not dataset.get("labels"):
            raise DataContractError(f"Dataset {dataset_id!r} requires labels and label_column")

    return DataContracts(str(raw["version"]), features, raw["datasets"])


def _required_source_columns(dataset: dict[str, Any]) -> set[str]:
    required = {str(dataset["label_column"]).strip()}
    for mapping in dataset["feature_map"].values():
        if "source" in mapping:
            required.add(str(mapping["source"]).strip())
        required.update(str(source).strip() for source in mapping.get("sources", []))
        if mapping.get("divisor"):
            required.add(str(mapping["divisor"]).strip())
    return required


def validate_dataset_schema(
    frame: pd.DataFrame, dataset_id: str, contracts: DataContracts
) -> None:
    """Fail closed when an input frame does not match its declared source schema."""
    if dataset_id not in contracts.datasets:
        raise DataContractError(f"Unknown dataset contract: {dataset_id}")
    normalized = _normalized_frame(frame)
    missing = _required_source_columns(contracts.datasets[dataset_id]) - set(normalized.columns)
    if missing:
        raise DataContractError(
            f"Dataset {dataset_id!r} is missing required source columns: {sorted(missing)}"
        )


def _map_feature(frame: pd.DataFrame, mapping: dict[str, Any]) -> pd.Series:
    if mapping.get("operation", "source") == "source":
        values = pd.to_numeric(frame[str(mapping["source"]).strip()], errors="coerce")
    elif mapping.get("operation") == "sum_divide":
        numerator = sum(
            (pd.to_numeric(frame[str(source).strip()], errors="coerce") for source in mapping["sources"]),
            start=pd.Series(0.0, index=frame.index),
        )
        divisor = pd.to_numeric(frame[str(mapping["divisor"]).strip()], errors="coerce")
        values = numerator.div(divisor.replace(0, np.nan))
        values = values.mask(divisor.eq(0) & np.isfinite(numerator), 0.0)
    else:
        raise DataContractError(f"Unsupported feature-map operation: {mapping['operation']}")
    return values.astype("float64") * float(mapping.get("scale", 1.0))


def transform_to_runtime_features(
    frame: pd.DataFrame,
    dataset_id: str,
    contracts: DataContracts | None = None,
    *,
    invalid_value_policy: str = "raise",
) -> pd.DataFrame:
    """Transform a source frame to ordered runtime features and normalized labels.

    Explicitly declared unsupported labels are retained with ``supported_family=False``.
    Unknown labels fail closed so new source semantics cannot be merged silently.
    Repeated CSV header rows declared in ``invalid_labels`` are removed.
    """
    if invalid_value_policy not in {"raise", "coerce"}:
        raise ValueError("invalid_value_policy must be 'raise' or 'coerce'")
    active = contracts or load_data_contracts()
    validate_dataset_schema(frame, dataset_id, active)
    dataset = active.datasets[dataset_id]
    source = _normalized_frame(frame)
    label_column = str(dataset["label_column"]).strip()
    normalized_labels = source[label_column].map(normalize_label)
    invalid = {normalize_label(label) for label in dataset.get("invalid_labels", [])}
    keep = ~normalized_labels.isin(invalid)
    source = source.loc[keep].copy()
    normalized_labels = normalized_labels.loc[keep]

    unknown = sorted(set(normalized_labels) - set(dataset["labels"]))
    if unknown:
        raise DataContractError(
            f"Dataset {dataset_id!r} contains unmapped labels: {unknown[:10]}"
        )

    output = pd.DataFrame(index=source.index)
    for feature in active.runtime_features:
        values = _map_feature(source, dataset["feature_map"][feature.name])
        if feature.minimum is not None:
            below_minimum = values < feature.minimum
            if below_minimum.any():
                if invalid_value_policy == "raise":
                    raise DataContractError(
                        f"Feature {feature.name!r} contains values below {feature.minimum}"
                    )
                values = values.mask(below_minimum, np.nan)
        output[feature.name] = values

    label_specs = normalized_labels.map(dataset["labels"])
    output["source_label"] = source[label_column].astype(str).str.strip()
    output["normalized_label"] = normalized_labels
    output["family"] = label_specs.map(lambda item: item["family"])
    output["supported_family"] = label_specs.map(lambda item: bool(item["supported"]))
    output["is_attack"] = output["family"].ne("benign")
    return output.reset_index(drop=True)

