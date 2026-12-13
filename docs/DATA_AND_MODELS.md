# Data and model plan

The requirement names CIC-IDS2017, CSE-CIC-IDS2018, CIC-DDoS2019, UNSW-NB15, CTU-13
and ToN-IoT as sources. Inspect the exact downloads, license/source, labels and schemas
before mapping. Keep each source's cleanup and label mapping separate; do not blindly
concatenate heterogeneous feature spaces.

Planned families: reconnaissance/scanning, brute force, DoS, DDoS, web attacks, botnet,
infiltration and exploitation. For every trained artifact preserve the feature order,
preprocessor, family mapping, dataset/preprocessing/model versions, thresholds, seed and
evaluation metrics. Split before balancing, balance only training data, and leave test data
untouched. Report precision, recall, F1 and confusion matrix alongside accuracy.

The first executable contract is defined in `config/data_contracts.yaml` version `1.0.0`
and enforced by `aayvir.data.contracts`. It provides a stable ordered runtime feature vector
for locally verified CIC-IDS2017, CSE-CIC-IDS2018 and UNSW-NB15 files, including source-unit
conversion and explicit label-family mappings. Unknown labels fail closed. UNSW categories
that do not map cleanly to the eight target families remain unsupported rather than being
silently relabelled.

This contract is a compatibility boundary, not a completed preprocessing pipeline. Dataset
splitting, train-only imbalance handling, fitted preprocessors and model training remain the
next phase. Exact local file evidence and excluded artifacts are documented in
`DATASET_MANIFEST.md`.

The first development vertical slice is the DDoS model `dev-20261022.1`. Its full metrics,
source identity and limitations are in `MODEL_REPORT.md`. It validates plumbing only; the
artifact remains development-only because provenance and cross-capture generalization are
not yet established.

Runtime loading is contract-checked by `aayvir.ml.inference.FamilyModelRouter`. A prediction
below the configured threshold returns `unknown` and routes to monitoring rather than
asserting a family. `aayvir.core.risk` produces an explainable deterministic score, and
`aayvir.core.engine` connects prediction, severity, policy selection and the side-effect-free
simulator. Persistence and real lab-control adapters remain deliberately absent.
