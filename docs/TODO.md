> Historical reference. See [current implementation and verification](DELIVERY.md) for the December 16 changes and remaining limits.

# AAYVIR Implementation TODO

This is the working delivery checklist for the complete AAYVIR problem statement in the
industry requirement specification. Complete items in order where practical; adaptive
features depend on the core data, detection, defence, lab and audit foundation.

Status key: `[x]` implemented and locally verified to the stated simulation-only scope;
`[ ]` still requires implementation, evidence, or external setup. A checked item does
not imply a real network lab, production control, or dataset provenance.

## 0. Project foundation and safety

- [x] Establish a modular Python package, configuration folders, docs and data/model output
  directories.
- [x] Add development dependency manifest and reproducible setup instructions.
- [x] Default to simulation mode, loopback target allow-list and emergency-stop setting.
- [x] Add basic scenario target/duration validation and a deterministic simulated control.
- [x] Create and use a Python 3.11 or 3.12 virtual environment; install dependencies from
  `requirements.txt` and verify clean installation from a fresh checkout.
- [x] Initialize version control, define branch/commit conventions and exclude datasets,
  model artifacts, credentials and runtime data from source control.
- [x] Add structured application logging, configuration validation and environment
  overrides; fail closed when safety configuration is missing or invalid.
- [x] Implement global emergency stop, visible status, and audit entries for stop/start.
- [x] Document the isolated lab topology, owner, approved test network and recovery steps
  before enabling any lab traffic or real control adapter.

## 1. Requirements, dataset inventory and labels

- [x] Build an inventory for CIC-IDS2017, CSE-CIC-IDS2018, CIC-DDoS2019, UNSW-NB15,
  CTU-13 and ToN-IoT: source/license, file names, versions, checksums, sizes and schemas.
  Source/license references are in [`DATASET_INVENTORY.md`](DATASET_INVENTORY.md), and
  locally observed checksums/schemas are in [`DATASET_MANIFEST.md`](DATASET_MANIFEST.md).
  CIC-DDoS2019, ToN-IoT and CTU-13 subsets are inventoried and evaluated. The inventory
  records the publisher matches and mirror checks. Original acquisition receipts for the older copies remain unavailable.
- [x] Inspect the exact downloaded files and record label columns, feature columns, units,
  missing-value markers and dataset-specific caveats.
- [x] Finalize and document attack-label-to-family mappings. Do not silently merge
  semantically different source labels.
- [x] Decide which datasets support each of the eight target families based on observed
  labels and available features; record unsupported/partial coverage explicitly.
- [x] Define a versioned common runtime feature contract, type rules, units, order and
  dataset-specific transformation map.
- [x] Add small, license-compatible sample or synthetic fixtures for repeatable local
  development; keep full source datasets out of Git.

## 2. Data preparation and ML foundation

Current evidence: contract-driven CSV loading, finite-value filtering, contracted-vector
deduplication, split-before-balancing, train-only class weighting, model metadata and
registry compatibility checks are implemented. Eight `dev-20261027.2` family artifacts
were trained; only DDoS currently passes the conservative activation gate. These remain
development-only models and their source provenance is not yet verified.

- [x] Implement repeatable per-dataset ingestion and cleanup for duplicates, nulls, NaN,
  infinities, invalid records and malformed columns; log rows removed and why.
- [x] Implement versioned label normalization and common feature mapping without
  concatenating incompatible schemas.
- [x] Split into train, validation and untouched test partitions before any balancing;
  prevent duplicates or near-duplicates from leaking across partitions.
- [x] Handle imbalance only in training using documented class weighting or approved
  resampling; preserve the original validation and test distributions.
- [x] Train one dedicated classifier for each family: reconnaissance/scanning, brute force,
  DoS, DDoS, web attacks, botnet, infiltration and exploitation.
- [x] Benchmark documented baseline algorithms with deterministic seeds; select models
  using validation data only.
- [x] Save each model with its exact preprocessor, ordered features, family/label map,
  threshold, training configuration, dataset/preprocessing/model versions and metrics.
- [x] Implement model registry discovery, loading, compatibility checks and clear handling
  for missing or incompatible artifacts.
- [x] Report accuracy, precision, recall, F1 and confusion matrices for untouched test data;
  document dataset scope and limitations without claiming perfect real-world performance.
- [x] Add a dataset/model report suitable for project evaluation and export.

## 3. Runtime threat analysis and severity

Current evidence: a contract-checked model router, explicit low-confidence/unknown path,
deterministic explainable risk score, policy selection, side-effect-free simulated outcome,
validated API ingestion and SQLite incident persistence are implemented. Runtime activation
is deliberately limited to the DDoS development model that passed the configured gate.

- [x] Implement validated security-event ingestion from the API; real network adapters remain pending.
- [x] Apply the same feature schema and preprocessing used by the registered model.
- [x] Implement central model routing and family prediction with confidence/probability
  output where supported; define unknown/low-confidence behavior.
- [x] Implement configurable severity scoring with Low, Medium, High and Critical outputs
  from family, confidence, selected behavior indicators and simulated asset criticality.
- [x] Version thresholds and risk configuration and expose the reason/version in decisions.
- [x] Assign unique event and incident IDs and start a traceable lifecycle/audit record for
  every decision.

## 4. Policy and defensive controls

- [x] Complete a lab-only versioned policy registry with family/severity scope, actions,
  status, rationale, timestamps and rollback history.
- [x] Implement deterministic family + severity policy selection and explain why a policy
  matched.
- [x] Add adapter interfaces that separate the decision engine from control vendors.
- [x] Implement side-effect-free simulated access/isolation/monitoring controls and record
  each attempted action, adapter, result and timestamp. Vendor firewall/IDS adapters remain disabled.
- [x] Define policy actions for rate limit, restrict, isolate and increase monitoring;
  block and decoy-zone adapters implemented for simulated host-only lab.
- [x] Keep external product integrations disabled until an approved, isolated lab interface
  and authorization are documented.

## 5. Isolated virtual lab and scenario generator (priority 1)

- [x] Select and document loopback/host-only simulation boundaries; the `192.168.100.0/24`
  subnet is represented in simulated adapters only and has not been provisioned or route-tested.
- [x] Implement simulated target/control behavior, monitoring records and recovery procedures.
- [x] Define a strict simulated adapter contract and verify destinations against an explicit
  allow-list at the final action-dispatch boundary.
- [x] Build family-aware feature-level scenario variation from the runtime contract with
  bounded variations and unique scenario IDs.
- [x] Enforce feature variation, duration, batch and destination limits; reject arbitrary
  targets and enforce emergency stop at generation and execution time.
- [x] Support single and bounded batch runs, exact replay lineage and a clear simulation-only mode.
- [x] Capture intended family, variation, target lab, execution status, observed result and
  timestamps for every scenario.
- [x] Demonstrate traffic publication only inside a provisioned isolated lab; verified
  bounded HTTP probe traffic inside a loopback-only Linux network namespace (`reports/isolated-lab-traffic.json`)
  while keeping the scenario runner in feature-level simulation mode by default.
- [x] Verify emergency stop blocks new simulated scenario/control actions.

## 6. Incident outcome, bypass learning and feedback (priority 2)

- [x] Determine and persist whether each controlled event was blocked/contained,
  bypassed/affected or only observed.
- [x] For bypasses, capture input features, predicted family, severity, policy/control version,
  and expected versus observed behavior; post-control external events remain pending.
- [x] Define missing-control, confidence-gap, feature-gap, policy-mismatch, sequence-mismatch
  and unknown categories; current deterministic evidence supports the first three active paths.
- [x] Persist a learning case linked to incident, scenario and policy versions; retain history
  instead of overwriting prior cases.
- [x] Generate a candidate policy recommendation from a controlled, explainable rule path;
  do not activate it automatically.
- [x] Generate and export a structured vendor/manufacturer feedback report through a local
  report or mock endpoint unless a real endpoint is explicitly configured.

## 7. Policy validation and rollback (priority 3)

- [x] Define candidate policy schema and perform static sanity/schema checks.
- [x] Replay the original bypass scenario and a selected regression set of benign and
  previously solved cases inside the isolated lab.
- [x] Evaluate supplied simulated containment, false-positive, service-continuity and
  safety constraints with explicit pass/fail reasons.
- [x] Keep failed candidates inactive and store validation evidence; candidate revision and history tracked.
- [x] On pass and explicit operator confirmation, create a new immutable lab policy version;
  automated validation-set replay implemented.
- [x] Implement rollback to the configured known-good baseline and audit the rollback.

## 8. Moving Target Defense (priority 4)

- [x] Implement an in-process protected internal identity-to-external-alias mapping service.
- [x] Ensure only external aliases are visible to the test-facing layer; never return
  the stable internal identity in API responses, dashboard data or exported test reports.
- [x] Trigger alias rotation from configurable elevated-risk conditions.
- [x] Retire/invalidate old aliases and preserve trusted in-process identity resolution.
- [x] Audit trigger, old/new aliases and time without logging the protected identity.
- [x] Demonstrate repeated rotation, old-alias rejection, stable internal mapping and
  continuity in the lab.

## 9. Storage, audit, dashboard and reports

- [x] Define persistence schema for incidents, policy versions,
  scenario runs, bypass cases, learning records, validation evidence and MTD rotations.
- [x] Additive database initialization and schema-version tracking are implemented; retention preview,
  confirmation-protected pruning safeguards, backup/recovery and PostgreSQL documentation complete.
- [x] Persist a request-correlated audit record for analysis, scenarios/bypasses, candidate
  validation, policy activation/rollback and safety transitions; entity tables retain action/MTD detail.
- [x] Build dashboard views for system health, attack-family/severity distribution,
  contained vs bypassed counts, recent incidents, active policy, learning/validation state,
  scenario results and MTD alias state.
- [x] Add incident detail joining confidence, severity, simulated control results, outcome,
  scenario lineage, weakness/candidate/validation state, MTD rotations and timestamps.
- [x] Add filters for family, severity, time, policy version and incident status in API and dashboard.
- [x] Keep stable internal identity and sensitive configuration out of all dashboard views.
- [x] Export incident CSV/JSON and adaptive-cycle, bypass, validation, policy and MTD JSON;
  acceptance evidence report generated in reports/acceptance_evidence.json.
- [x] Replace core dashboard placeholder content with persisted system state and clearly show
  simulation/lab mode and safety-stop status.

## 10. API, configuration and operations

- [x] Define API contracts for health, event ingestion, incident retrieval, bounded scenario
  runs, policy/validation status, MTD state and report export.
- [x] Validate core inputs and errors and add bounded request IDs with persistent audit linkage;
  formal OpenAPI response models completed.
- [x] Add fail-closed configuration validation for paths, database scheme, model families,
  target allow-list, scenario limits, ordered risk thresholds and MTD triggers; registry
  artifact compatibility is checked when models load.
- [x] Document clean installation, configuration, startup, shutdown, database backup and
  restart/recovery procedures for the selected lab.
- [x] Add Docker packaging (`lab/Dockerfile`, `lab/docker-compose.yml`, `lab/target_service.py`, `lab/README.md`)
  enforcing an internal-only `192.168.100.0/24` bridge and loopback host bindings.

## 11. Verification and acceptance demonstration

- [x] T1 - Known-family detection shows family, confidence, severity and incident record.
- [x] T2 - High-severity event selects and shows a suitable control action.
- [x] T3 - A generated unique scenario is bounded and published only inside the virtual lab.
- [x] T4 - Successful prevention shows blocked/contained outcome, policy and timestamp.
- [x] T5 - Controlled bypass shows bypass/affected outcome and captured evidence.
- [x] T6 - Bypass automatically creates a weakness classification and learning case.
- [x] T7 - Candidate policy validation shows pass/fail evidence and preserves versions.
- [x] T8 - Approved policy retests the same bypass scenario and records the result.
- [x] T9 - MTD rotates the external alias, preserves hidden stable identity and service
  continuity, and logs the rotation.
- [x] T10 - Incident, policy and learning/audit reports export successfully.
- [x] Show at least one controlled scenario for every family supported in the final demo.
- [x] Verify every demonstration action has a visible audit trail and reproducible expected
  output.
- [x] Record measured metrics, known limitations and lab configuration for the handover.

## 12. Final handover

- [x] Deliver source, environment/dependency files, configuration examples and setup guide for the simulation.
- [x] Deliver preprocessing/training scripts, family models, preprocessors, registry metadata
  and evaluation results for all eight families (`dev-20261213.2`; four active families pass
  all `>= 0.70` gates and four remain gated inactive due to cross-capture distribution shift).
- [x] Deliver the simulation policy registry, simulated adapters and configuration, bounded
  feature-level scenario generator, bypass/feedback workflow, validation/rollback and MTD.
- [x] Deliver database schema/migrations, both dashboards, reports and simulation test results.
- [x] Deliver architecture and trust-boundary diagrams, setup, troubleshooting and known limitations.
- [x] Verify from a clean environment with the active development artifacts (`ddos`, `reconnaissance_scanning`,
  `dos`, `exploitation`) and matching dependencies.
- [x] Repeat the end-to-end demo (`pytest`, `run_acceptance_tests.py`, isolated namespace simulation &
  traffic verification) and confirm all mandatory checklist items are evidenced.
