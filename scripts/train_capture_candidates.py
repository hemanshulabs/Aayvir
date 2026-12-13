"""Train defensive family models with capture-level validation and a separate holdout."""

from argparse import ArgumentParser
from collections import Counter
from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path

import numpy as np
import pandas as pd
import yaml
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from aayvir.data.contracts import load_data_contracts
from aayvir.data.ctu13 import load_ctu13_botnet_flows
from aayvir.data.preparation import load_source_csv, prepare_family_frame
from aayvir.ml.batch_training import evaluate_activation
from aayvir.ml.registry import ModelRegistry
from aayvir.ml.training import _metrics, sha256_file


PASSWORD_PROXY = "ton_iot_password_proxy"


def load_capture(specification, family, contracts):
    path = Path(specification["path"])
    dataset = specification["dataset"]
    features = list(contracts.feature_names)
    if dataset == PASSWORD_PROXY:
        if family != "brute_force":
            raise ValueError("The password proxy only applies to brute-force research.")
        original = contracts.datasets["ton_iot_network"]
        labels = {**original["labels"], "password": {"family": family, "supported": True}}
        proxy = {**original, "labels": labels}
        contracts = replace(contracts, datasets={**contracts.datasets, PASSWORD_PROXY: proxy})
    if dataset == "ctu13_bidirectional" and family == "botnet":
        source, _ = load_ctu13_botnet_flows(path)
        frame = source.drop_duplicates(subset=[*features, "target"]).copy()
    else:
        source = load_source_csv(path, dataset, contracts)
        frame, _ = prepare_family_frame(source, dataset, family, contracts)
    frame["feature_hash"] = pd.util.hash_pandas_object(
        frame[features], index=False
    )
    return frame, {**specification, "sha256": sha256_file(path), "prepared_rows": len(frame)}


def train_pool(frames, features):
    samples = []
    weights = []
    for frame in frames:
        for _, rows in frame.groupby("target"):
            sample = rows.sample(n=min(len(rows), 12000), random_state=42)
            samples.append(sample)
            weights.extend([1.0 / len(sample)] * len(sample))
    training = pd.concat(samples, ignore_index=True)
    weights = np.asarray(weights)
    return training[features], training["target"], weights / weights.mean()


def eligible(frame, excluded):
    result = frame.loc[~frame["feature_hash"].isin(excluded)]
    if result["target"].nunique() != 2:
        raise ValueError("Both labels must remain after excluding shared feature vectors.")
    return result


def score(model, frame, features):
    return _metrics(frame["target"], model.predict(frame[features]))


def train_family(family, plan, version, contracts, gate):
    features = list(contracts.feature_names)
    if any(spec["dataset"] == PASSWORD_PROXY for spec in plan["development"]):
        raise ValueError("The mixed password category is restricted to exploratory holdout scoring.")
    captures = [load_capture(spec, family, contracts) for spec in plan["development"]]
    if len(captures) < 2:
        raise ValueError("At least two separate development captures are required.")
    partition_hashes = [info["sha256"] for _, info in captures]
    if len(set(partition_hashes)) != len(partition_hashes):
        raise ValueError("Development captures must have distinct file checksums.")
    all_frames = [frame for frame, _ in captures]
    factories = {
        "logistic_regression": lambda: make_pipeline(
            FunctionTransformer(np.log1p), StandardScaler(), LogisticRegression(max_iter=400)
        ),
        "hist_gradient_boosting": lambda: HistGradientBoostingClassifier(
            max_iter=90, max_leaf_nodes=15, l2_regularization=1.0, random_state=42
        ),
    }
    fold_results = {name: [] for name in factories}
    for index, (validation, info) in enumerate(captures):
        others = [frame for i, frame in enumerate(all_frames) if i != index]
        seen = set().union(*(frame["feature_hash"] for frame in others))
        filtered = eligible(validation, seen)
        x, y, weights = train_pool(others, features)
        for name, factory in factories.items():
            candidate = factory()
            fit_options = (
                {"logisticregression__sample_weight": weights}
                if name == "logistic_regression"
                else {"sample_weight": weights}
            )
            candidate.fit(x, y, **fit_options)
            fold_results[name].append(
                {
                    "capture": info["path"],
                    "removed_feature_overlaps": len(validation) - len(filtered),
                    **score(candidate, filtered, features),
                }
            )

    def rank(name):
        folds = fold_results[name]
        return min(row["f1"] for row in folds), min(row["precision"] for row in folds)

    selected = max(factories, key=rank)
    model = factories[selected]()
    x, y, weights = train_pool(all_frames, features)
    if selected == "logistic_regression":
        model.fit(x, y, logisticregression__sample_weight=weights)
    else:
        model.fit(x, y, sample_weight=weights)

    holdout, holdout_info = load_capture(plan["holdout"], family, contracts)
    if holdout_info["sha256"] in partition_hashes:
        raise ValueError("The holdout must be a separate capture.")
    seen = set().union(*(frame["feature_hash"] for frame in all_frames))
    filtered = eligible(holdout, seen)
    minimum_f1, minimum_precision = rank(selected)
    evaluation = {
        **holdout_info,
        "removed_feature_overlaps": len(holdout) - len(filtered),
        "class_rows": dict(Counter(int(value) for value in filtered["target"])),
        "metrics": score(model, filtered, features),
    }
    metadata = {
        "version": version,
        "contract_version": contracts.version,
        "feature_order": features,
        "development_only": True,
        "family": family,
        "selected_algorithm": selected,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "development_sources": [info for _, info in captures],
        "validation_folds": fold_results,
        "test_metrics": {"precision": minimum_precision, "f1": minimum_f1},
        "external_evaluation": evaluation,
    }
    metadata["activation"] = evaluate_activation(metadata, gate)
    if plan["holdout"]["dataset"] == PASSWORD_PROXY:
        metadata["activation"]["accepted"] = False
        metadata["activation"]["reasons"].append(
            "The ToN-IoT password category is broader than brute force and is exploratory only."
        )
    ModelRegistry().save(family, version, model, metadata)
    return metadata


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--family", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new output file for each evaluation.")
    plan = yaml.safe_load(args.plan.read_text(encoding="utf-8"))
    gate = yaml.safe_load(Path("config/model_validation.yaml").read_text(encoding="utf-8"))
    metadata_path = ModelRegistry().metadata_path(args.family, plan["version"])
    if metadata_path.exists():
        parser.error("Choose a new candidate version instead of replacing an existing model.")
    result = train_family(
        args.family, plan["families"][args.family], plan["version"], load_data_contracts(), gate
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as report:
        json.dump(result, report, indent=2)
    print(json.dumps({"family": args.family, "holdout": result["external_evaluation"], "gate": result["activation"]}, indent=2))


if __name__ == "__main__":
    main()
