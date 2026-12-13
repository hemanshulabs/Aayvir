"""Measure a saved family model against a separate, contracted evaluation source."""

from argparse import ArgumentParser
import json
from pathlib import Path

import yaml

from aayvir.data.contracts import load_data_contracts
from aayvir.data.preparation import load_source_csv, prepare_family_frame
from aayvir.ml.batch_training import evaluate_activation
from aayvir.ml.registry import ModelRegistry
from aayvir.ml.training import FAMILY_NAMES, _evaluate_external_source, sha256_file


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--family", choices=FAMILY_NAMES, required=True)
    parser.add_argument("--version", default="dev-20261027.2")
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--source-url", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    contracts = load_data_contracts()
    pipeline, metadata = ModelRegistry().load(
        args.family, args.version, contract_version=contracts.version
    )
    original_path = Path(metadata["source_file"])
    original_hash = sha256_file(original_path)
    if original_hash != metadata["source_sha256"]:
        parser.error("The training source checksum differs from the saved model metadata.")
    if sha256_file(args.source) == original_hash:
        parser.error("The evaluation input is identical to the training source.")

    original = load_source_csv(original_path, metadata["dataset_id"], contracts)
    training, _ = prepare_family_frame(original, metadata["dataset_id"], args.family, contracts)
    evaluation = _evaluate_external_source(
        pipeline=pipeline,
        training_prepared=training,
        source_path=args.source,
        dataset_id=args.dataset,
        family=args.family,
        feature_names=contracts.feature_names,
    )
    gate = yaml.safe_load(Path("config/model_validation.yaml").read_text(encoding="utf-8"))
    report = {
        "family": args.family,
        "model_version": args.version,
        "source_url": args.source_url,
        "internal_metrics": metadata["test_metrics"],
        "external_evaluation": evaluation,
        "gate_on_this_evaluation": evaluate_activation(
            {**metadata, "external_evaluation": evaluation}, gate
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
