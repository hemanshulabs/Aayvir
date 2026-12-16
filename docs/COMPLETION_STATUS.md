> Historical reference. See [current implementation and verification](DELIVERY.md) for the December 16 changes and remaining limits.

# AAYVIR Completion Status and Evidence

Last checked: 2026-12-13. This status records the verified simulation software, active models, isolated lab packaging, and remaining data/generalization limitations.

## Current status

| Area | Status | Evidence / limitation |
| --- | --- | --- |
| Software prototype | Complete for simulation-first demonstration | FastAPI, web portal, Streamlit dashboard, feature-based scenarios, multi-family model routing, risk/policy selection, simulated controls, adaptive policy validation/rollback, MTD aliases, persistence, audit and exports are verified. |
| Streamlit and web portal | Backed by the local API and saved results | Live safety status, loaded model versions, saved benchmarks, persisted incidents, candidate validation and activation, and fresh acceptance reports across DDoS, Reconnaissance, DoS, Exploitation, Normal, and Bypass scenarios. |
| Defensive action boundary | Locally verified | Main analysis path executes through host-only simulated adapters. Controller checks emergency stop, allow-listed target and 1–30 second duration before any adapter records an action. No real firewall or network control is invoked. |
| Automated checks | Passing | The current suite passed 87 tests and compilation (`compileall` + `git diff --check`). T1–T10 acceptance checks pass 10/10 against the active 4-family router. |
| Model training | 4 of 8 families active (`dev-20261213.2`); all 8 externally evaluated | `ddos`, `reconnaissance_scanning`, `dos`, and `exploitation` pass all `>= 0.70` internal and external precision/F1 gates and are active in `config/active_models.yaml`. The remaining four (`brute_force`, `web_attacks`, `botnet`, `infiltration`) have recorded external evaluations and remain gated inactive due to cross-capture shift on the 7-feature contract. |
| Dataset evidence | Inventoried and checksum-verified | All six named datasets (`CIC-IDS2017`, `CSE-CIC-IDS2018`, `CIC-DDoS2019`, `UNSW-NB15`, `ToN-IoT`, `CTU-13`) are checksummed and schema-inspected in `DATASET_INVENTORY.md` and `DATASET_MANIFEST.md`. Original download receipts for legacy pre-existing copies remain unknown. |
| Virtual lab & Docker | Isolated simulation & namespace traffic verified | All 10 checks (`reports/isolated-simulation.json`) and bounded HTTP traffic publication (`reports/isolated-lab-traffic.json`) passed in a loopback-only WSL2 Linux network namespace with zero default routes. Internal-only `192.168.100.0/24` Docker packaging is delivered in `lab/docker-compose.yml`. |

## Model status

Training records are in `reports/development_models.json`; the generated summary is
`docs/MODEL_REPORT.md`. Models use binary family-versus-benign tasks and remain marked
development-only (`source_provenance_verified: false`).

- **Active (`dev-20261213.2`)**:
  - `ddos` (`logistic_regression`): internal `0.9997` P / `0.9999` F1, external CIC-IDS2017 `0.8752` P / `0.8595` F1.
  - `reconnaissance_scanning` (`hist_gradient_boosting` + engineered flow features): internal `0.9378` P / `0.9400` F1, external UNSW-NB15 `0.8142` P / `0.8712` F1.
  - `dos` (`hist_gradient_boosting` + engineered flow features): internal `0.8812` P / `0.7649` F1, external UNSW-NB15 `0.7362` P / `0.7246` F1.
  - `exploitation` (`hist_gradient_boosting` + engineered flow features): internal `0.9275` P / `0.9287` F1, external UNSW-NB15 `0.7834` P / `0.8507` F1.
- **Gated inactive**:
  - `web_attacks` (`0.5670` P / `0.5923` F1 on CSE-CIC-IDS2018 Fri 23-02), `brute_force` (`0.1836` P / `0.0010` F1 across 2017→2018 due to 40x inverted packet rates), `botnet` (`0.0000` F1 across 2017→2018; `0.2031` F1 on CTU-13 11→7), and `infiltration` (`0.2993` P / `0.4076` F1 internal, `0.0004` F1 external).

## Lab and safety status

Scenario generation mutates contracted feature vectors; policy effects are recorded by
in-memory simulated adapters. The main incident and scenario paths enforce the configured
target allow-list and duration limit at the controller boundary, with emergency stop checked
before adapter dispatch. API defaults remain loopback. Both `scripts/verify_isolated_simulation.py`
and `scripts/verify_isolated_traffic.py` pass inside an isolated WSL2 network namespace, and
`lab/docker-compose.yml` defines the internal-only `192.168.100.0/24` multi-container topology.
