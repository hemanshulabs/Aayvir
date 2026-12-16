"""Derive compact, anonymous scenario profiles only from the training partition."""
import json
from pathlib import Path

import numpy as np
import yaml

from aayvir.data.contracts import load_data_contracts
from aayvir.data.preparation import load_source_csv, prepare_family_frame, split_family_frame
from aayvir.ml.training import sha256_file


def build():
    manifest = yaml.safe_load(Path("config/development_models.yaml").read_text())
    contract = load_data_contracts()
    profiles = {}
    for family, spec in manifest["families"].items():
        dataset = spec["dataset"]
        frame, _ = prepare_family_frame(load_source_csv(spec["source"], dataset), dataset, family)
        split = split_family_frame(frame, contract.feature_names)
        rows = split.x_train.loc[split.y_train == 1]
        # Representative coherent flows near the centre of four intensity bands.
        bands = np.array_split(rows["packets_per_second"].sort_values().index.to_numpy(), 4)
        examples = []
        for indices in bands:
            group = np.log1p(rows.loc[indices])
            distance = (group - group.median()).abs().sum(axis=1)
            examples.append(rows.loc[distance.idxmin()].to_dict())
        profiles[family] = {
            "dataset": dataset, "source_sha256": sha256_file(spec["source"]),
            "positive_training_rows": len(rows), "examples": examples,
            "p05": rows.quantile(0.05).to_dict(), "p95": rows.quantile(0.95).to_dict(),
        }
        print(family, len(rows), flush=True)
    return {"version": manifest["artifact_version"], "contract": contract.version, "families": profiles}


if __name__ == "__main__":
    Path("config/scenario_profiles.json").write_text(json.dumps(build(), indent=2) + "\n")
