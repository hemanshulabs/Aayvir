"""Evaluate the saved botnet model on the published CTU-13 scenario 11 flows."""

import argparse
import json
from pathlib import Path

import pandas as pd
import yaml

from aayvir.data.contracts import load_data_contracts
from aayvir.data.ctu13 import load_ctu13_botnet_flows
from aayvir.data.preparation import load_source_csv, prepare_family_frame
from aayvir.ml.batch_training import evaluate_activation
from aayvir.ml.registry import ModelRegistry
from aayvir.ml.training import _metrics, sha256_file

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source",
        type=Path,
        default=Path("data/raw/CTU-13/capture20110818-2.binetflow.2format"),
    )
    parser.add_argument("--output", type=Path, default=Path("reports/ctu13-botnet-scenario-11.json"))
    args = parser.parse_args()
    path = args.source
    source_hash = sha256_file(path)
    if source_hash.upper() != "A78E3A297FD07FE4B9A076A93C94B06732679947D96179EBE662CEC4339374FC":
        parser.error("The source file does not match the documented CTU-13 scenario 11 export.")
    contracts = load_data_contracts()
    pipeline, metadata = ModelRegistry().load("botnet", "dev-20261027.2", contract_version=contracts.version)
    features = list(contracts.feature_names)
    prepared, counts = load_ctu13_botnet_flows(path)
    columns = [*features, "target"]
    unique = prepared.drop_duplicates(subset=columns).copy()
    source = load_source_csv(metadata["source_file"], metadata["dataset_id"], contracts)
    training, _ = prepare_family_frame(source, metadata["dataset_id"], "botnet", contracts)
    training_hashes = pd.util.hash_pandas_object(training[columns], index=False)
    external_hashes = pd.util.hash_pandas_object(unique[columns], index=False)
    overlap = external_hashes.isin(training_hashes)
    evaluation = unique.loc[~overlap]
    if evaluation["target"].nunique() != 2:
        raise ValueError("Evaluation requires both benign and botnet labels after filtering")
    metrics = _metrics(evaluation["target"], pipeline.predict(evaluation[features]))
    gate = yaml.safe_load(Path("config/model_validation.yaml").read_text(encoding="utf-8"))
    simulated_gate = evaluate_activation({**metadata, "external_evaluation": {"metrics": metrics}}, gate)
    report = {
        "scope": "Exploratory capture-level external evaluation. Model activation was not changed.",
        "dataset": "CTU-13",
        "scenario": "11",
        "source_url": (
            "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-52/"
            "capture20110818-2.binetflow.2format"
        ),
        "source_file": path.as_posix(),
        "source_sha256": source_hash,
        "source_bytes": path.stat().st_size,
        **counts,
        "removed_duplicate_feature_label_rows": int(len(prepared) - len(unique)),
        "removed_training_feature_label_overlaps": int(overlap.sum()),
        "model_version": metadata["version"],
        "family": "botnet",
        "positive_rows": int(evaluation["target"].sum()),
        "benign_rows": int(evaluation["target"].eq(0).sum()),
        "internal_metrics": metadata["test_metrics"],
        "external_metrics": metrics,
        "gate_if_accepted_as_formal_evidence": simulated_gate,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
