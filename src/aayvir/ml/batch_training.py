"""Train every development family declared in a versioned manifest."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

import yaml

from aayvir.ml.training import FAMILY_NAMES, train_family_model


def evaluate_activation(metadata: dict, gate: dict) -> dict:
    reasons: list[str] = []
    internal = metadata["test_metrics"]
    if internal["precision"] < float(gate["minimum_internal_precision"]):
        reasons.append("internal precision below threshold")
    if internal["f1"] < float(gate["minimum_internal_f1"]):
        reasons.append("internal F1 below threshold")
    external = metadata.get("external_evaluation")
    if gate.get("require_external_evaluation") and not external:
        reasons.append("external evaluation is required")
    if external:
        metrics = external["metrics"]
        if metrics["precision"] < float(gate["minimum_external_precision"]):
            reasons.append("external precision below threshold")
        if metrics["f1"] < float(gate["minimum_external_f1"]):
            reasons.append("external F1 below threshold")
    return {"accepted": not reasons, "reasons": reasons}


def load_training_manifest(path: str | Path, *, require_files: bool = True) -> dict:
    manifest_path = Path(path)
    raw = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
    required = set(FAMILY_NAMES)
    configured = set(raw.get("families", {}))
    if configured != required:
        raise ValueError(
            f"Training manifest must configure exactly the eight families; "
            f"missing={sorted(required - configured)}, extra={sorted(configured - required)}"
        )
    if not raw.get("artifact_version"):
        raise ValueError("Training manifest requires artifact_version")
    for family, specification in raw["families"].items():
        source = specification.get("source")
        if not specification.get("dataset") or not source or (require_files and not Path(source).is_file()):
            raise ValueError(f"Invalid training source for {family}: {source}")
        external = specification.get("external_source")
        if bool(external) != bool(specification.get("external_dataset")):
            raise ValueError(f"External source and dataset must be paired for {family}")
        if require_files and external and not Path(external).is_file():
            raise ValueError(f"External evaluation source does not exist for {family}: {external}")
    return raw


def train_manifest(
    path: str | Path,
    *,
    gate_path: str | Path = "config/model_validation.yaml",
) -> dict[str, dict]:
    manifest = load_training_manifest(path)
    gate = yaml.safe_load(Path(gate_path).read_text(encoding="utf-8")) or {}
    results: dict[str, dict] = {}
    for family in FAMILY_NAMES:
        specification = manifest["families"][family]
        results[family] = train_family_model(
            source_path=specification["source"],
            dataset_id=specification["dataset"],
            family=family,
            version=str(manifest["artifact_version"]),
            source_provenance_verified=bool(manifest.get("source_provenance_verified", False)),
            selection_f1_tolerance=float(manifest.get("selection_f1_tolerance", 0.001)),
            external_source_path=specification.get("external_source"),
            external_dataset_id=specification.get("external_dataset"),
            benign_augmentation_path=specification.get("benign_augmentation_source"),
            benign_augmentation_dataset_id=specification.get("benign_augmentation_dataset"),
            benign_augmentation_rows=int(specification.get("benign_augmentation_rows", 5000)),
        )
        results[family]["activation"] = evaluate_activation(results[family], gate)
    return results


def write_active_config(
    results: dict[str, dict],
    path: str | Path,
    manifest_path: str,
    *,
    gate_path: str | Path = "config/model_validation.yaml",
) -> None:
    """Promote passing versions while retaining previously accepted versions on failure."""
    gate = yaml.safe_load(Path(gate_path).read_text(encoding="utf-8")) or {}
    active: dict[str, dict] = {}
    active_path = Path(path)
    if active_path.exists():
        previous = yaml.safe_load(active_path.read_text(encoding="utf-8")) or {}
        for family, specification in (previous.get("models") or {}).items():
            version = str(specification.get("version", ""))
            metadata_path = Path("models/registry") / family / version / "metadata.json"
            if not version or not metadata_path.is_file():
                continue
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            if metadata.get("version") != version or not evaluate_activation(metadata, gate)["accepted"]:
                continue
            active[family] = specification

    for family, metadata in results.items():
        if not metadata["activation"]["accepted"]:
            continue
        external = metadata.get("external_evaluation", {}).get("metrics", {})
        active[family] = {
            "version": metadata["version"],
            "status": "active_development",
            "internal_precision": metadata["test_metrics"]["precision"],
            "internal_f1": metadata["test_metrics"]["f1"],
            "external_f1": external.get("f1"),
            "external_precision": external.get("precision"),
        }
    if not active:
        raise ValueError(
            "No development model passes activation gates; existing active configuration was preserved"
        )
    payload = {
        "version": 1,
        "contract_version": next(iter(results.values()))["contract_version"],
        "generated_from": manifest_path.replace("\\", "/"),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "models": active,
    }
    active_path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")


def write_model_report(results: dict[str, dict], path: str | Path) -> None:
    """Write an evidence-derived summary directly from the just-trained metadata."""
    if not results:
        raise ValueError("Cannot write an empty model report")
    lines = [
        "# Development Model Report",
        "",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        "",
        "This report is generated from the model metadata produced by the latest declared",
        "training manifest. Development artifacts do not establish dataset provenance or",
        "production readiness. Only models listed in `config/active_models.yaml` are routed.",
        "",
        "## Training and selection procedure",
        "",
        "Each family is trained as a binary family-versus-benign classifier. Contracted rows",
        "are cleaned and exact feature/label duplicates removed before a deterministic",
        "stratified train/validation/test split. Class weighting is applied only while fitting",
        "candidate estimators. Candidate algorithms are selected by validation F1, with",
        "validation precision as the tie-breaker; the selected candidate is evaluated once on",
        "the untouched test partition and, when declared, an external dataset. Selection",
        "uses validation F1; within the declared F1 tolerance it prefers the simpler model",
        "and then higher validation precision.",
        "",
        "## Family results",
        "",
        "| Family | Selected algorithm | Validation P / F1 | Test P / F1 | External P / F1 | External source | Gate | Runtime status |",
        "| --- | --- | ---: | ---: | ---: | --- | --- | --- |",
    ]
    active_map = (
        (yaml.safe_load(Path("config/active_models.yaml").read_text(encoding="utf-8")) or {}).get(
            "models", {}
        )
        if Path("config/active_models.yaml").is_file()
        else {}
    )
    for family, metadata in results.items():
        validation = metadata["validation_metrics"]
        test = metadata["test_metrics"]
        external = metadata.get("external_evaluation")
        external_metrics = external["metrics"] if external else None
        external_label = external.get("dataset_id", "") if external else "none"
        gate = metadata["activation"]
        active_version = str(active_map.get(family, {}).get("version", ""))
        if active_version == metadata["version"]:
            runtime_status = "active_development"
        elif active_version:
            runtime_status = f"active_prior_version:{active_version}"
        else:
            runtime_status = "inactive"
        lines.append(
            "| {family} | {algorithm} | {vp:.4f} / {vf:.4f} | {tp:.4f} / {tf:.4f} | "
            "{ep} | {source} | {gate} | {status} |".format(
                family=family,
                algorithm=metadata["selected_algorithm"],
                vp=validation["precision"],
                vf=validation["f1"],
                tp=test["precision"],
                tf=test["f1"],
                ep=(
                    f"{external_metrics['precision']:.4f} / {external_metrics['f1']:.4f}"
                    if external_metrics
                    else "not available"
                ),
                source=external_label,
                gate="passed" if gate["accepted"] else "failed",
                status=runtime_status,
            )
        )
    lines.extend(
        [
            "",
            "## Candidate benchmark results",
            "",
            "Candidate metrics below use validation partitions only. Test metrics are not used",
            "to select the algorithm.",
            "",
        ]
    )
    for family, metadata in results.items():
        active_version = str(active_map.get(family, {}).get("version", ""))
        if active_version == metadata["version"]:
            family_status = "active_development"
        elif active_version:
            family_status = f"active_prior_version:{active_version}"
        else:
            family_status = "inactive"
        lines.extend([f"### {family}", "", "| Candidate | Validation precision | Validation recall | Validation F1 |", "| --- | ---: | ---: | ---: |"])
        for candidate, candidate_result in metadata["benchmark_results"].items():
            metrics = candidate_result["validation_metrics"]
            lines.append(
                f"| {candidate} | {metrics['precision']:.4f} | {metrics['recall']:.4f} | {metrics['f1']:.4f} |"
            )
        lines.extend(
            [
                "",
                f"Selected: `{metadata['selected_algorithm']}`. Candidate gate: "
                f"{'passed' if metadata['activation']['accepted'] else 'failed'}. "
                f"Runtime status: `{family_status}`.",
                "",
                f"Training source: `{metadata['source_file']}`  ",
                f"SHA-256: `{metadata['source_sha256']}`  ",
                f"Source provenance verified: `{metadata['source_provenance_verified']}`  ",
                f"Train / validation / test rows: {metadata['split_rows']['train']} / "
                f"{metadata['split_rows']['validation']} / {metadata['split_rows']['test']}",
                "",
            ]
        )
        if metadata["activation"]["reasons"]:
            lines.append("Activation gate reasons: " + "; ".join(metadata["activation"]["reasons"]) + ".")
            lines.append("")
        external = metadata.get("external_evaluation")
        if external:
            lines.append(
                f"External evaluation source: `{external['source_file']}`  "
                f"SHA-256: `{external['source_sha256']}`  "
                f"Exact contracted overlap removed: {external['contracted_overlap_removed']} rows."
            )
            lines.append("")
    lines.extend(
        [
            "## Interpretation and limitations",
            "",
            "- These are binary family-versus-benign models, not a single calibrated eight-class model.",
            "- Scores from independently trained family models may not be comparable across families.",
            "- A high score on one held-out capture does not establish performance on live or novel traffic.",
            "- All artifacts remain development-only while source acquisition provenance is unverified.",
            "- Families without an external evaluation remain inactive under the current gate.",
            "- Scenarios in this project vary flow features in simulation and do not emit attack traffic.",
            "",
        ]
    )
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default="config/development_models.yaml")
    parser.add_argument("--gate", default="config/model_validation.yaml")
    parser.add_argument("--summary", default="reports/development_models.json")
    parser.add_argument("--active-config", default="config/active_models.yaml")
    parser.add_argument("--model-report", default="docs/MODEL_REPORT.md")
    args = parser.parse_args()
    results = train_manifest(args.manifest, gate_path=args.gate)
    summary_path = Path(args.summary)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(results, indent=2, sort_keys=True), encoding="utf-8")
    write_active_config(
        results, args.active_config, args.manifest, gate_path=args.gate
    )
    write_model_report(results, args.model_report)
    print(json.dumps({family: data["test_metrics"] for family, data in results.items()}, indent=2))


if __name__ == "__main__":
    main()

