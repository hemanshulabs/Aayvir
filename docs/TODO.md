# AAYVIR Implementation TODO

This is the working delivery checklist for the complete AAYVIR problem statement in the
industry requirement specification. Complete items in order where practical; adaptive
features depend on the core data, detection, defence, lab and audit foundation.

Status key: `[x]` scaffolded in this repository, `[ ]` still to implement or verify.
Scaffolded means a starting file or safe default exists; it does not mean the feature is
complete or accepted.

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
- [ ] Add structured application logging, configuration validation and environment
  overrides; fail closed when safety configuration is missing or invalid.
- [ ] Implement global emergency stop, visible status, and audit entries for stop/start.
- [ ] Document the isolated lab topology, owner, approved test network and recovery steps
  before enabling any lab traffic or real control adapter.

## 1. Requirements, dataset inventory and labels

- [ ] Build an inventory for CIC-IDS2017, CSE-CIC-IDS2018, CIC-DDoS2019, UNSW-NB15,
  CTU-13 and ToN-IoT: source/license, file names, versions, checksums, sizes and schemas.
- [ ] Inspect the exact downloaded files and record label columns, feature columns, units,
  missing-value markers and dataset-specific caveats.
- [ ] Finalize and document attack-label-to-family mappings. Do not silently merge
  semantically different source labels.
- [ ] Decide which datasets support each of the eight target families based on observed
  labels and available features; record unsupported/partial coverage explicitly.
- [ ] Define a versioned common runtime feature contract, type rules, units, order and
  dataset-specific transformation map.
- [ ] Add small, license-compatible sample or synthetic fixtures for repeatable local
  development; keep full source datasets out of Git.

## 2. Data preparation and ML foundation

- [ ] Implement repeatable per-dataset ingestion and cleanup for duplicates, nulls, NaN,
  infinities, invalid records and malformed columns; log rows removed and why.
- [ ] Implement versioned label normalization and common feature mapping without
  concatenating incompatible schemas.
- [ ] Split into train, validation and untouched test partitions before any balancing;
  prevent duplicates or near-duplicates from leaking across partitions.
- [ ] Handle imbalance only in training using documented class weighting or approved
  resampling; preserve the original validation and test distributions.
- [ ] Train one dedicated classifier for each family: reconnaissance/scanning, brute force,
  DoS, DDoS, web attacks, botnet, infiltration and exploitation.
- [ ] Benchmark documented baseline algorithms with deterministic seeds; select models
  using validation data only.
- [ ] Save each model with its exact preprocessor, ordered features, family/label map,
  threshold, training configuration, dataset/preprocessing/model versions and metrics.
- [ ] Implement model registry discovery, loading, compatibility checks and clear handling
  for missing or incompatible artifacts.
- [ ] Report accuracy, precision, recall, F1 and confusion matrices for untouched test data;
  document dataset scope and limitations without claiming perfect real-world performance.
- [ ] Add a dataset/model report suitable for project evaluation and export.

## 3. Runtime threat analysis and severity

- [ ] Implement validated security-event ingestion from the API and approved lab adapters.
- [ ] Apply the same feature schema and preprocessing used by the registered model.
- [ ] Implement central model routing and family prediction with confidence/probability
  output where supported; define unknown/low-confidence behavior.
- [ ] Implement configurable severity scoring with Low, Medium, High and Critical outputs
  from family, confidence, selected behavior indicators and simulated asset criticality.
- [ ] Version thresholds and risk configuration; expose the reason for severity decisions.
- [ ] Assign unique event and incident IDs and start a traceable lifecycle/audit record for
  every decision.

## 4. Policy and defensive controls

- [ ] Complete a versioned policy registry with trigger conditions, family/severity scope,
  actions, status, rationale, timestamps and rollback history.
- [ ] Implement deterministic family + severity policy selection and explain why a policy
  matched.
- [ ] Add adapter interfaces that separate the decision engine from control vendors.
- [ ] Implement simulated firewall, IDS/IPS and endpoint/access/isolation controls for the
  demonstration; record attempted action, result, version and timestamp.
- [ ] Define policy actions for block, rate limit, restrict, isolate, increase monitoring and
  route to a controlled decoy/test zone where represented safely.
- [ ] Keep external product integrations disabled until an approved, isolated lab interface
  and authorization are documented.

## 5. Isolated virtual lab and scenario generator (priority 1)

- [ ] Select and document VirtualBox, VMware or a Docker-based isolated lab and its test
  network; ensure the runner, target, firewall and IDS/IPS have no route to production or
  arbitrary external destinations.
- [ ] Implement target/core service, control nodes, monitoring and recovery procedures.
- [ ] Define a strict lab adapter contract and verify destinations against an explicit
  allow-list at the final publish boundary.
- [ ] Build family-aware synthetic scenario generation from documented safe behavior
  profiles, with bounded variations and unique scenario IDs.
- [ ] Enforce duration, rate/volume, destination and batch limits; reject arbitrary targets;
  enforce emergency stop at generation and execution time.
- [ ] Support single and bounded batch runs, replay controls and a clear dry-run mode.
- [ ] Capture intended family, variation, target lab, execution status, observed result and
  timestamps for every scenario.
- [ ] Demonstrate the runner publishes only to the isolated lab and that emergency stop
  blocks queued and new scenarios.

## 6. Incident outcome, bypass learning and feedback (priority 2)

- [ ] Determine and persist whether each controlled event was blocked/contained,
  bypassed/affected or only observed.
- [ ] For bypasses, capture input features, predicted family, severity, policy/control version,
  expected and observed behavior, and relevant post-control events.
- [ ] Classify suspected weakness as missing rule, threshold gap, feature gap, policy
  mismatch, sequence mismatch or unknown/other, with evidence and confidence/reason.
- [ ] Persist a learning case linked to incident, scenario and policy versions; retain history
  instead of overwriting prior cases.
- [ ] Generate a candidate policy recommendation from a controlled, explainable rule path;
  do not activate it automatically.
- [ ] Generate and export a structured vendor/manufacturer feedback report; use a stored
  report or mock endpoint unless a real endpoint is explicitly configured.

## 7. Policy validation and rollback (priority 3)

- [ ] Define candidate policy schema and perform static sanity/schema checks.
- [ ] Replay the original bypass scenario and a selected regression set of benign and
  previously solved cases inside the isolated lab.
- [ ] Evaluate containment improvement, false-positive impact, service continuity and
  safety constraints with explicit pass/fail reasons.
- [ ] Keep failed candidates inactive; store evidence and allow revise/retry.
- [ ] On pass, create a new immutable policy version, activate it in the lab, retest the
  original scenario and log the result.
- [ ] Implement rollback to the prior known-good policy version and audit the rollback.

## 8. Moving Target Defense (priority 4)

- [ ] Implement a protected internal identity-to-external-alias mapping service/store.
- [ ] Ensure only the current external alias is visible to the test-facing layer; never return
  the stable internal identity in API responses, dashboard data or exported test reports.
- [ ] Trigger alias rotation from configurable elevated-risk conditions or policy.
- [ ] Retire/invalidate old aliases according to policy and preserve legitimate continuity
  through trusted internal mapping.
- [ ] Audit trigger, old/new aliases and time without logging the protected identity.
- [ ] Demonstrate repeated rotation, old-alias rejection, stable internal mapping and
  continuity in the lab.

## 9. Storage, audit, dashboard and reports

- [ ] Define and version persistence schema for incidents, events, policy versions,
  scenario runs, bypass cases, learning records, validation evidence and MTD rotations.
- [ ] Add database initialization/migrations, retention rules, timestamps and transaction
  handling; support SQLite for the prototype and document optional PostgreSQL setup.
- [ ] Audit every detection, severity decision, policy selection/action, scenario, bypass,
  candidate, validation decision, activation/rollback and MTD rotation.
- [ ] Build dashboard views for system health, attack-family/severity distribution,
  contained vs bypassed counts, recent incidents, active policy, learning/validation state,
  scenario results and MTD alias state.
- [ ] Add incident detail with confidence, severity, controls, outcome, weakness, learning,
  validation, MTD status and timestamps.
- [ ] Add filters for family, severity, time, policy version and incident status.
- [ ] Keep stable internal identity and sensitive configuration out of all dashboard views.
- [ ] Export incident, policy, bypass, validation and audit reports in useful submission
  formats (CSV/JSON and a human-readable report as appropriate).
- [ ] Replace dashboard placeholder content with persisted system state and clearly show
  simulation/lab mode and safety-stop status.

## 10. API, configuration and operations

- [ ] Define API contracts for health, event ingestion, incident retrieval, bounded scenario
  runs, policy/validation status, MTD state and report export.
- [ ] Validate inputs and responses; add useful error states, request IDs and audit linkage.
- [ ] Add configuration validation for paths, database, model registry, target allow-list,
  limits and risk thresholds.
- [ ] Document clean installation, configuration, startup, shutdown, database backup and
  restart/recovery procedures for the selected lab.
- [ ] Add Docker packaging only if it improves reproducible operation of the selected lab;
  document host/network boundaries.

## 11. Verification and acceptance demonstration

- [ ] T1 - Known-family detection shows family, confidence, severity and incident record.
- [ ] T2 - High-severity event selects and shows a suitable control action.
- [ ] T3 - A generated unique scenario is bounded and published only inside the virtual lab.
- [ ] T4 - Successful prevention shows blocked/contained outcome, policy and timestamp.
- [ ] T5 - Controlled bypass shows bypass/affected outcome and captured evidence.
- [ ] T6 - Bypass automatically creates a weakness classification and learning case.
- [ ] T7 - Candidate policy validation shows pass/fail evidence and preserves versions.
- [ ] T8 - Approved policy retests the same bypass scenario and records the result.
- [ ] T9 - MTD rotates the external alias, preserves hidden stable identity and service
  continuity, and logs the rotation.
- [ ] T10 - Incident, policy and learning/audit reports export successfully.
- [ ] Show at least one controlled scenario for every family supported in the final demo.
- [ ] Verify every demonstration action has a visible audit trail and reproducible expected
  output.
- [ ] Record measured metrics, known limitations and lab configuration for the handover.

## 12. Final handover

- [ ] Deliver source, environment/dependency files, configuration examples and setup guide.
- [ ] Deliver preprocessing/training scripts, family models, preprocessors, registry metadata
  and evaluation results for supported families.
- [ ] Deliver policy registry, lab adapters/configuration, bounded scenario generator,
  bypass/feedback workflow, validation/rollback and MTD implementation.
- [ ] Deliver database schema/migrations, dashboard, reports and test scenarios/results.
- [ ] Deliver architecture/trust-boundary diagram, user guide, troubleshooting notes and
  known limitations.
- [ ] Repeat the end-to-end demo from a clean start and confirm all mandatory checklist
  items are evidenced before marking the project complete.
