"""Prepare defensive evaluation rows from the CTU-13 bidirectional flow export."""

from pathlib import Path

import numpy as np
import pandas as pd


def load_ctu13_botnet_flows(path: str | Path) -> tuple[pd.DataFrame, dict[str, int]]:
    """Keep flows explicitly labeled as originating from botnet or normal hosts."""
    feature_columns = {
        "Dur": "duration_seconds",
        "SrcPkts": "source_packets",
        "DstPkts": "destination_packets",
        "SrcBytes": "source_bytes",
        "DstBytes": "destination_bytes",
    }
    retained = []
    source_rows = 0
    unmapped_rows = 0
    invalid_rows = 0
    for chunk in pd.read_csv(path, usecols=[*feature_columns, "Label"], chunksize=150000):
        source_rows += len(chunk)
        label = chunk["Label"].astype("string").str.strip().str.removeprefix("flow=")
        botnet = label.str.startswith("From-Botnet", na=False)
        benign = label.str.startswith("From-Normal", na=False)
        labeled = botnet | benign
        unmapped_rows += int((~labeled).sum())
        sample = chunk.loc[labeled, list(feature_columns)].rename(columns=feature_columns)
        sample = sample.apply(pd.to_numeric, errors="coerce").astype("float64")
        duration = sample["duration_seconds"]
        valid = np.isfinite(sample).all(axis=1) & sample.ge(0).all(axis=1) & duration.gt(0)
        invalid_rows += int((~valid).sum())
        sample = sample.loc[valid].copy()
        sample["packets_per_second"] = (sample["source_packets"] + sample["destination_packets"]) / sample["duration_seconds"]
        sample["bytes_per_second"] = (sample["source_bytes"] + sample["destination_bytes"]) / sample["duration_seconds"]
        sample["target"] = botnet.loc[sample.index].astype("int8")
        retained.append(sample)

    prepared = pd.concat(retained, ignore_index=True)
    return prepared, {
        "source_rows": source_rows,
        "excluded_label_rows": unmapped_rows,
        "excluded_invalid_or_zero_duration_rows": invalid_rows,
    }
