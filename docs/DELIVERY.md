# AAYVIR lab demonstration

Verified 16 December 2026 against the local development bundle. This guide supersedes earlier status notes.

## Client HTML page

After starting the lab, open [Live defence report](http://127.0.0.1:8000/).
The page checks for updates every ten seconds and draws six Matplotlib figures
from up to 500 saved lab incidents. A new installation starts without incident
history. Run a sample in the [operator portal](http://127.0.0.1:8000/portal)
to populate the report. Safe and critical outcomes describe the simulated service
checks. Unverified outcomes remain separate.

Select an incident under **ML predictions** to inspect its recorded result.
Older records may lack the model version and individual scores. **Score again
with current models** runs the saved features through the currently active models
and leaves the original record unchanged. Each classifier scores independently,
so the percentages need not add up to 100%.

## Optional operator demonstration

1. Install the dependencies in the README and run `.\scripts\start_lab.ps1`. The Windows launcher uses the embedded lab and a separate persistent SQLite database named `aayvir-demo.db`. Only use trusted model files.
2. Open [the dashboard](http://127.0.0.1:8501). Run **Normal traffic** and check that it is observed. Run the four labelled traffic samples and inspect the confidence, severity, policy and controls.
3. Select **Defense bypass**. This drill makes the selected controls unavailable for one application request. The service records the affected actions, response, original features and severity. No exploit is generated.
4. Under **Review cases**, compare the original and proposed actions. Run **Test suggested rule**. The same failure must be reproduced before a different policy can pass. Review the application responses, benign decisions and regression count. The vendor JSON stays local.
5. Confirm activation, retest the saved conditions and roll back. The most recent prior version for that family and severity is restored. A fresh outage exercises all controls selected at that time. Use **Retest after activation** to compare against the original outage.
6. Visit **Monitor** for refreshable incident totals, family and severity charts, active policies, case status and the latest alias. Run **Check current alias** under **Scenarios**. High and critical decisions rotate the alias. Retired aliases return HTTP 404. The protected mapping is stored in the trusted database, which must remain private.
7. Under **Scenarios**, select a family and run one to five variations. Counts come from representative training flows. Duration and rates change together. The intended severity and family are test expectations, never input labels for prediction. A different seed or active policy version can select a different intensity band.
8. Inspect a saved incident, filter by family, severity, outcome, policy version and UTC date, and download the filtered CSV or detailed JSON. Under **Reports & tools** prepare incident and adaptive evidence exports. Each collection covers up to 500 recent records.
9. **Pause simulations** stops subsequent dispatches on this API process. Resume explicitly. A paused run does not undo existing records. The lab is designed for one local API worker. It has no public operator authentication layer.

## Policy health

Open **Policy health** in Streamlit or **Policy Health** in the web portal. The catalogue lists every configured and saved policy version, including untested policies. Counts refer to the latest 500 saved incidents. The Streamlit section refreshes every 15 seconds. Use Refresh in the web portal.

Filter by policy, then select an incident to inspect firewall, endpoint, monitoring and other control results. The breakdown and timeline distinguish the lab service outcome from the attack severity.

- **Safe** means a containment result and a matching record that the protected service was not reached.
- **Critical** means a recorded bypass reached the service. A simulated outage is explicitly identified.
- **Unverified** means observation only or insufficient matching evidence. Untested policies do not count towards the graph.

The result of a single test cannot establish overall system security. Controls marked Applied may have run alongside another control which actually stopped the request.

## Verification and limits

| Check | Result |
| --- | --- |
| Python test suite | 101 passed, including a Streamlit interaction test |
| Controlled DDoS demonstration | T1–T10 passed with the active router |
| WSL2 isolation | Loopback only, no default routes, separate gateway and target HTTP listeners |
| Same outage before and after | Original HTTP 200 with a target receipt. Candidate HTTP 423 with no target receipt |
| Regression | Five normal flows observed and three containment checks passed in the scripted comparison |
| Bounded HTTP exercise | 24 requests succeeded. The subsequent scenario was rejected with HTTP 423 after emergency stop. Flow packet and byte totals are estimates from request counts |
| Docker | Compose configuration validated. Docker Desktop runtime was unavailable |
| Local UI | Four fixed attack samples correctly identified. Normal sample unclassified and observed |

The saved DDoS workflow does not measure family detection accuracy. One additional scenario per family used the generated training profile and default seed 42. Three of eight active predictions matched their intended family. These eight examples are diagnostic checks, not a held-out benchmark.

| Expected | Policy router | Evaluation with eight models |
| --- | --- | --- |
| Reconnaissance | Reconnaissance | Reconnaissance |
| Brute force | Unknown | Brute force |
| DoS | Exploitation | Exploitation |
| DDoS | DDoS | DDoS |
| Web attacks | DDoS | DDoS |
| Botnet | Unknown | Botnet |
| Infiltration | Unknown | Unknown |
| Exploitation | Exploitation | Exploitation |

All eight classifiers are available locally for scoring. The policy router uses four passing models. A separate experiment added 16 timing, flag and packet length statistics to the seven common features. None of the four challengers met the unchanged 0.70 precision and F1 gates on both internal and external data. The independent capture results are in `reports/aggregate-challengers.json`. The extended models are incompatible with seven-feature inference and remain offline. Additional representative labelled captures and independent validation are needed before claiming reliable eight-family operation.

| Extended classifier | Internal F1 | External F1 |
| --- | ---: | ---: |
| Brute force | 0.9950 | 0.000043 |
| Botnet | 0.9919 | 0.000362 |
| Web attacks | 0.3475 | 0.256696 |
| Infiltration | 0.1804 | 0.000280 |

## Reproduce the checks

Run these commands from the project root after setup. Tests use temporary storage. The developer package contains the models and saved reports. Retraining requires the separately supplied datasets.

```powershell
$env:PYTHONPATH = "src"
$env:AAYVIR_STORAGE_DATABASE_URL = "sqlite://"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts/run_acceptance_tests.py --report reports/local-demo.json
Remove-Item Env:AAYVIR_STORAGE_DATABASE_URL
docker compose -f lab/docker-compose.yml config --quiet
```

To repeat the isolated HTTP checks, use a Linux shell at the project root, with the Python dependencies installed in a Linux environment. The namespace requires permission to create a private network namespace. The scripts refuse non-loopback interfaces or default routes.

```bash
export PYTHONPATH=src
export AAYVIR_AUTO_FETCH_MODELS=false
unshare -Urn -- sh -c 'ip link set lo up && python scripts/verify_isolated_simulation.py'
unshare -Urn -- sh -c 'ip link set lo up && python scripts/verify_isolated_traffic.py'
```

Read `reports/isolated-simulation.json`, `reports/isolated-simulation-acceptance.json` and `reports/isolated-lab-traffic.json`. The Linux verification uses actual HTTP and application-level controls. The Windows dashboard uses in-process WSGI requests. Compose targets an internal gateway and dedicated responders. Control outages and policy actions are bounded lab simulations. No OS packet filter or independent network IDS is installed.

Use `scripts/build_profiles.py` to rebuild the training-only profiles and `scripts/evaluate_richer_flows.py` to reproduce the extended feature experiment. Both read the development manifest. Earlier stored cases lacking an outage snapshot cannot prove a policy improvement. Create a new controlled case for comparison.
