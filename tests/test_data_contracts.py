"""Tests for dataset-specific mappings and the common runtime feature contract."""

from pathlib import Path

import pandas as pd
import pytest

from aayvir.data.contracts import (
    DataContractError,
    load_data_contracts,
    transform_to_runtime_features,
    validate_dataset_schema,
)


FIXTURES = Path(__file__).parent / "fixtures" / "data"


def test_contract_is_versioned_and_ordered():
    contracts = load_data_contracts()
    assert contracts.version == "1.0.0"
    assert contracts.feature_names == (
        "duration_seconds",
        "source_packets",
        "destination_packets",
        "source_bytes",
        "destination_bytes",
        "packets_per_second",
        "bytes_per_second",
    )


def test_cic_ids2017_mapping_normalizes_units_and_labels():
    frame = pd.read_csv(FIXTURES / "cic_ids2017_sample.csv")
    result = transform_to_runtime_features(frame, "cic_ids2017")
    assert result.loc[0, "duration_seconds"] == 2.0
    assert result.loc[0, "family"] == "ddos"
    assert bool(result.loc[1, "is_attack"]) is False


def test_cse_mapping_drops_repeated_header_row():
    frame = pd.read_csv(FIXTURES / "cse_cic_ids2018_sample.csv")
    result = transform_to_runtime_features(frame, "cse_cic_ids2018")
    assert len(result) == 1
    assert result.loc[0, "family"] == "ddos"


def test_unsw_mapping_derives_byte_rate_and_preserves_unsupported_labels():
    frame = pd.read_csv(FIXTURES / "unsw_nb15_sample.csv")
    result = transform_to_runtime_features(frame, "unsw_nb15")
    assert result.loc[0, "bytes_per_second"] == 750.0
    assert result.loc[0, "family"] == "exploitation"
    assert result.loc[1, "bytes_per_second"] == 0.0
    assert result.loc[1, "family"] == "unsupported"
    assert bool(result.loc[1, "supported_family"]) is False


def test_derived_rate_preserves_invalid_values_for_quarantine():
    frame = pd.read_csv(FIXTURES / "unsw_nb15_sample.csv")
    frame["dur"] = frame["dur"].astype(object)
    frame.loc[0, "dur"] = "invalid"
    result = transform_to_runtime_features(frame, "unsw_nb15", invalid_value_policy="coerce")
    assert pd.isna(result.loc[0, "bytes_per_second"])
    assert result.loc[1, "bytes_per_second"] == 0.0


def test_unknown_label_fails_closed():
    frame = pd.read_csv(FIXTURES / "cic_ids2017_sample.csv")
    frame.loc[0, "Label"] = "Novel attack label"
    with pytest.raises(DataContractError, match="unmapped labels"):
        transform_to_runtime_features(frame, "cic_ids2017")


def test_missing_source_column_fails_schema_validation():
    frame = pd.read_csv(FIXTURES / "unsw_nb15_sample.csv").drop(columns=["rate"])
    with pytest.raises(DataContractError, match="rate"):
        validate_dataset_schema(frame, "unsw_nb15", load_data_contracts())


def test_runtime_rejects_negative_values_but_batch_can_quarantine_them():
    frame = pd.read_csv(FIXTURES / "unsw_nb15_sample.csv")
    frame.loc[0, "dur"] = -1
    with pytest.raises(DataContractError, match="below"):
        transform_to_runtime_features(frame, "unsw_nb15")
    result = transform_to_runtime_features(
        frame, "unsw_nb15", invalid_value_policy="coerce"
    )
    assert pd.isna(result.loc[0, "duration_seconds"])

