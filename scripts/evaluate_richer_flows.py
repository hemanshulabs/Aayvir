"""Offline, separately versioned challenger for the four inactive families.

Uses aggregate CIC timing/length statistics. No IPs, timestamps, or flow IDs.
No automatic promotion to the seven-feature router.
"""
from pathlib import Path
import json

import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
import yaml

from aayvir.data.contracts import load_data_contracts, DataContracts, RuntimeFeature
from aayvir.data.preparation import load_source_csv, prepare_family_frame, split_family_frame
from aayvir.ml.batch_training import evaluate_activation
from aayvir.ml.registry import ModelRegistry
from aayvir.ml.training import _metrics, _select_validation_threshold, sha256_file, ThresholdedClassifier


def extended_contract():
    base = load_data_contracts()
    extras = []
    for metric in ("Fwd Pkt Len Max", "Fwd Pkt Len Std", "Bwd Pkt Len Max", "Bwd Pkt Len Std",
                   "Flow IAT Std", "Fwd IAT Mean", "Bwd IAT Mean", "Pkt Len Std",
                   "Fwd Header Len", "Bwd Header Len", "Active Mean", "Idle Mean",
                   "FIN Flag Cnt", "SYN Flag Cnt", "PSH Flag Cnt", "ACK Flag Cnt"):
        name = metric.lower().replace(" ", "_")
        unit = "count" if "Flag" in metric else "bytes" if "Len" in metric else "microseconds"
        extras.append(RuntimeFeature(name, "float64", unit, 0))
        legacy = metric.replace("Pkt", "Packet").replace(" Len", " Length").replace("Cnt", "Count")
        base.datasets["cic_ids2017"]["feature_map"][name] = {"source": legacy}
        base.datasets["cse_cic_ids2018"]["feature_map"][name] = {"source": metric}
    return DataContracts("cic-aggregate-2", base.runtime_features + tuple(extras), base.datasets)


def experiment(family, spec):
    contract = extended_contract()
    names = list(contract.feature_names)
    def load(prefix):
        source, dataset = spec[prefix+"source"], spec[prefix+"dataset"]
        rows, _ = prepare_family_frame(load_source_csv(source, dataset, contract), dataset, family, contract)
        rows = rows.drop_duplicates(names, keep=False)
        return rows[names + ["target"]], sha256_file(source)

    dev, digest = load("")
    split = split_family_frame(dev, names)
    model = HistGradientBoostingClassifier(max_iter=120, max_leaf_nodes=19, l2_regularization=3,
                                           class_weight="balanced", random_state=42)
    model.fit(split.x_train, split.y_train)
    threshold, validation = _select_validation_threshold(split.y_validation,
                                                         model.predict_proba(split.x_validation)[:, 1])
    classifier = ThresholdedClassifier(model, threshold)
    internal = _metrics(split.y_test, classifier.predict(split.x_test))
    seen = pd.util.hash_pandas_object(dev[names], index=False)
    del dev, split
    external, ext_digest = load("external_")
    if digest == ext_digest:
        raise ValueError("External capture must be distinct")
    overlap = pd.util.hash_pandas_object(external[names], index=False).isin(seen)
    held = external.loc[~overlap]
    if held.target.nunique() != 2:
        raise ValueError("Insufficient external classes")
    meta = dict(version="lab-aggregate-v2", feature_order=names, contract_version=contract.version,
                threshold=threshold, training_sha256=digest, validation_metrics=validation, test_metrics=internal,
                external_evaluation=dict(sha256=ext_digest, removed=int(overlap.sum()),
                                         metrics=_metrics(held.target, classifier.predict(held[names]))))
    meta["activation"] = evaluate_activation(meta, yaml.safe_load(Path("config/model_validation.yaml").read_text()))
    ModelRegistry().save(family, meta["version"], classifier, meta)
    return meta


if __name__ == "__main__":
    manifest = yaml.safe_load(Path("config/development_models.yaml").read_text())
    results = {}
    for family in ("web_attacks", "brute_force", "botnet", "infiltration"):
        meta = experiment(family, manifest["families"][family])
        results[family] = meta
        Path("reports/aggregate-challengers.json").write_text(json.dumps(results, indent=2))
        print(family, meta["test_metrics"]["f1"], meta["external_evaluation"]["metrics"]["f1"],
              meta["activation"], flush=True)
