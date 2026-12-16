# AAYVIR Local Test Guide

All commands below operate in simulation mode. They do not send packets or modify a real
firewall. Keep `config/settings.yaml` in demo mode with loopback-only targets.

## 1. Automated verification

```powershell
$env:PYTHONPATH = "src"
$env:AAYVIR_STORAGE_DATABASE_URL = "sqlite://"
.\.venv\Scripts\python.exe -m pytest -q
Remove-Item Env:AAYVIR_STORAGE_DATABASE_URL
.\.venv\Scripts\python.exe -m compileall -q src tests
git diff --check
```

## 2. Train and check activation-gated models

```powershell
.\.venv\Scripts\python.exe -m aayvir.ml.batch_training `
  --manifest config/development_models.yaml
Get-Content config/active_models.yaml
```

The command trains all eight development classifiers, evaluates declared external datasets
where available, writes `reports/development_models.json`, and activates only models that
pass `config/model_validation.yaml`. Activation here means local development inference, not
production deployment.

## 3. Start the API and dashboard

Use separate PowerShell terminals. Press Ctrl+C in each terminal to stop foreground services. For the background launcher, stop the two process trees it printed after checking their identities in Task Manager.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\uvicorn.exe aayvir.api.main:app --reload
```

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\streamlit.exe run src/aayvir/dashboard/app.py
```

Open `http://127.0.0.1:8000/docs` for the interactive API and
`http://127.0.0.1:8501` for the dashboard. Start in **Run a demo**, pick a
sample, and click **Run simulation**. The **Defense bypass** sample saves a
case you can test under **Review cases**. Use **Incident history** to see
saved outcomes and **Reports & tools** to run and download the demo checks.

Check model readiness:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/models/status
```

## 4. Exercise the complete simulated adaptive cycle

Create a canonical seven-feature body:

```powershell
$scenario = @{
  family = "ddos"
  base_features = @{
    duration_seconds = 119.893441
    source_packets = 309629
    destination_packets = 0
    source_bytes = 9908128
    destination_bytes = 0
    packets_per_second = 2582.534936
    bytes_per_second = 82641.11796
  }
  target = "127.0.0.1"
  duration_seconds = 5
  variation_ratio = 0.10
  seed = 42
  asset_criticality = 100
  force_simulated_bypass = $true
} | ConvertTo-Json -Depth 5

$run = Invoke-RestMethod -Method Post `
  -Uri http://127.0.0.1:8000/api/scenarios/run `
  -ContentType "application/json" -Body $scenario
$run
```

`force_simulated_bypass` records the selected actions as unavailable for a controlled
outage. Every replay keeps the original feature vector, outage and risk context.
The manual evidence endpoint cannot authorize activation. Use automated validation.

```powershell
$caseId = $run.learning.case.case_id
$tested = Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8000/api/learning-cases/$caseId/validate-automated"
$tested.validation.comparison
```

Passing validation does not activate a candidate. Lab-only activation requires explicit
operator confirmation:

```powershell
$activation = @{
  operator = "demo_operator"
  confirmation = "ACTIVATE_SIMULATED_POLICY"
} | ConvertTo-Json

$policy = Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8000/api/learning-cases/$caseId/activate" `
  -ContentType "application/json" -Body $activation
```

Retest with the original conditions before rolling back.

```powershell
$scenarioId = $run.scenario.scenario_id
$replay = Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8000/api/scenarios/$scenarioId/replay" `
  -ContentType "application/json" -Body "{}"
$replay.incident.observation
```

Roll back the simulated policy.

```powershell
$rollback = @{
  operator = "demo_operator"
  confirmation = "ROLLBACK_SIMULATED_POLICY"
} | ConvertTo-Json

Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8000/api/policies/$($policy.id)/rollback" `
  -ContentType "application/json" -Body $rollback
```

## 5. Inspect evidence and safety behavior

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/incidents
Invoke-RestMethod http://127.0.0.1:8000/api/scenarios
Invoke-RestMethod http://127.0.0.1:8000/api/learning-cases
Invoke-RestMethod http://127.0.0.1:8000/api/policies/versions
Invoke-RestMethod http://127.0.0.1:8000/api/mtd/rotations
Invoke-RestMethod http://127.0.0.1:8000/api/control-actions
Invoke-RestMethod http://127.0.0.1:8000/api/audit
Invoke-WebRequest http://127.0.0.1:8000/api/reports/adaptive -OutFile adaptive-cycle.json
```

Every API response includes `X-Request-ID`. Supply your own bounded identifier through the
same request header to correlate incidents, scenarios, validation and policy changes in
`GET /api/audit`; invalid or oversized identifiers are replaced with a generated ID.

For bounded batch execution, submit one to five scenario objects under a `scenarios` array
to `POST /api/scenarios/batch`. Replay a stored scenario without changing its feature vector:

```powershell
$scenarioId = $run.scenario.scenario_id
Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8000/api/scenarios/$scenarioId/replay" `
  -ContentType "application/json" -Body (@{ asset_criticality = 100 } | ConvertTo-Json)
```

The replay response has a new scenario ID and records the original ID in `replay_of`.

## 6. Back up local evidence

Stop write activity, then create a new non-overwriting SQLite backup:

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m aayvir.storage.backup `
  --destination "backups\aayvir-demo-2026-10-26.db"
```

The command refuses in-memory/non-SQLite databases and refuses to overwrite an existing
destination. Restore remains an explicit operator procedure: stop AAYVIR, preserve the
current database, validate the backup with SQLite tooling, then update the configured
database path. Automatic destructive restore is intentionally not exposed through the API.

Engage the emergency stop and verify `/api/analyze`, `/api/scenarios/run`, and policy
activation return HTTP 423 until operations are resumed. Also test that a non-loopback
scenario target is rejected with HTTP 422.

## Current acceptance boundary

The test suite proves feature-level simulation, persistence, deterministic routing/risk,
bypass learning, validation gates, simulated policy activation/rollback, MTD alias privacy,
and exports. It does not prove a physical VM lab, real firewall/IDS integration, dataset
provenance, or production readiness.
