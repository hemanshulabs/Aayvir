# AAYVIR Installation, Clean-Checkout, and Recovery Guide

This document details the step-by-step instructions to set up AAYVIR from a clean checkout, execute the automated verification suite, run non-overwriting database backups, and perform emergency disaster recovery.

---

## 1. Clean Installation Procedure

### Prerequisites
- Python 3.11 or 3.12 (64-bit)
- Git (Windows / Linux / macOS)
- PowerShell (Windows) or Bash (Linux / macOS)

### Step-by-Step Setup (PowerShell)

```powershell
# 1. Clone repository into workspace (or navigate to existing directory)
cd "C:\Client Projects\Aayvir"

# 2. Create isolated virtual environment
py -3.12 -m venv .venv

# 3. Activate virtual environment
.\.venv\Scripts\Activate.ps1

# 4. Upgrade pip and install package in editable development mode
python -m pip install --upgrade pip
python -m pip install -e ".[test]"

# 5. Initialize environment variables from template
Copy-Item .env.example .env
```

---

## 2. Automated Baseline Verification

Verify code compilation and run the full test suite before starting any services:

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall -q src tests
git diff --check
```

The test suite uses isolated fixture data and can run before development models or source datasets are installed.

---

## 3. Service Startup

AAYVIR provides two primary runtime interfaces:

### Terminal 1: FastAPI Threat Engine & Ingestion API
```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\uvicorn.exe aayvir.api.main:app --host 127.0.0.1 --port 8000 --reload
```
- Interactive Swagger OpenAPI Docs: `http://127.0.0.1:8000/docs`
- Health check: `http://127.0.0.1:8000/health`

### Terminal 2: Streamlit Evaluator Dashboard
```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\streamlit.exe run src/aayvir/dashboard/app.py
```
- Dashboard URL: `http://localhost:8501`

---

## 4. Acceptance Demonstration Execution

To execute the complete T1–T10 acceptance demonstration suite and capture fresh evidence:

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe scripts/run_acceptance_tests.py
```

Evidence output will be saved to `reports/acceptance_evidence.json`.

---

## 5. Non-Overwriting Backup & Disaster Recovery

### Non-Overwriting SQLite Backup
Stop write activity or ensure quiescent state, then execute:

```powershell
$env:PYTHONPATH = "src"
$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
.\.venv\Scripts\python.exe -m aayvir.storage.backup --destination "backups\aayvir-backup-$timestamp.db"
```

Safety rules enforced by the backup module:
1. Rejects non-file or in-memory SQLite databases.
2. Refuses to overwrite any existing backup file (`FileExistsError`).
3. Verifies backup integrity using `sqlite3` online vacuum backup APIs.

### Offline Database Restore Procedure
Automatic destructive database overwrite is intentionally prohibited through the API. To perform a disaster restore:
1. **Halt Application Instances:** Stop all `uvicorn` and `streamlit` processes.
2. **Preserve Current State:** Rename the active database:
   ```powershell
   Move-Item aayvir.db "aayvir-corrupt-backup-$timestamp.db"
   ```
3. **Verify Integrity of Backup Copy:**
   ```powershell
   python -c "import sqlite3; conn = sqlite3.connect('backups\\aayvir-backup-XYZ.db'); print('Integrity check:', conn.execute('PRAGMA integrity_check').fetchone()[0])"
   ```
4. **Deploy Restored File:**
   ```powershell
   Copy-Item "backups\aayvir-backup-XYZ.db" aayvir.db
   ```
5. **Restart Services & Verify Schema:**
   ```powershell
   Invoke-RestMethod http://127.0.0.1:8000/api/system/schema
   ```

---

## 6. Emergency Recovery Reset

If an abnormal condition occurs:
1. Engage emergency stop via API:
   ```powershell
   Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/safety/emergency-stop `
     -ContentType "application/json" -Body (@{ reason = "Emergency operational halt"; operator = "admin" } | ConvertTo-Json)
   ```
2. Reset host-only simulated lab state (flush simulated firewall rule table and MTD alias cache).
3. Verify liveness via `GET /health`.
4. Resume normal operations:
   ```powershell
   Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/safety/resume `
     -ContentType "application/json" -Body (@{ reason = "Safe baseline verified"; operator = "admin" } | ConvertTo-Json)
   ```
