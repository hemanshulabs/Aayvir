# AAYVIR Troubleshooting Guide

This guide covers common operational and development failure modes encountered in the AAYVIR platform, root causes, and explicit recovery procedures.

---

## 1. Environment & Pre-Tool Execution Hooks

### Issue: `JSON hook "jsonhook__..._PreToolUse_..." failed: The system cannot find the path specified`
* **Symptoms:** CLI halts before any tool execution (file read, command run, edit).
* **Root Cause:** A pre-tool hook in `~/.gemini/` or `.agy/` references a workspace directory containing spaces (e.g., `C:\Client Projects\Aayvir`) without quotes, or points to an interpreter/binary that does not exist.
* **Resolution:**
  1. Open PowerShell and search for hook definitions:
     ```powershell
     Get-ChildItem -Path "$HOME\.gemini", "." -Recurse -Filter "*ghostex*" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
     ```
  2. Inspect `hooks.json` or `settings.json` under `~/.gemini/` and ensure all paths and variables (`%WORKSPACE%`) are wrapped in quotes (`"%WORKSPACE%"`).

---

## 2. Safety Boundary & Emergency Stop Failures

### Issue: HTTP 423 Locked (`Emergency stop is engaged; analysis is halted`)
* **Symptoms:** Calls to `POST /api/analyze`, `POST /api/scenarios/run`, or `POST /api/learning-cases/{id}/activate` fail with HTTP 423.
* **Root Cause:** Global emergency stop is armed (`emergency_stop: true` in `settings.yaml`, or engaged via API/Dashboard).
* **Resolution:**
  - **Via Dashboard:** Open `http://localhost:8501` and click **✅ DISENGAGE STOP & RESUME**.
  - **Via API:**
    ```powershell
    Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/safety/resume `
      -ContentType "application/json" -Body (@{ reason = "Safe recovery verified"; operator = "secops_lead" } | ConvertTo-Json)
    ```
  - **Via In-Memory State / Python:**
    ```python
    from aayvir.core.safety import emergency_stop_manager
    emergency_stop_manager.disengage(reason="Verified safe condition", operator="analyst")
    ```

### Issue: HTTP 422 Unprocessable Entity (`target ... not in host-only allow-list`)
* **Symptoms:** Scenario runner rejects a submitted target destination.
* **Root Cause:** AAYVIR strictly enforces loopback and host-only addresses (`127.0.0.1`, `localhost`, `192.168.100.0/24`). Public IP addresses (e.g. `8.8.8.8`) or arbitrary corporate LAN subnets are blocked fail-closed.
* **Resolution:**
  - Target must reside inside the approved lab boundary enumerated in `config/settings.yaml` under `safety.allowed_targets`.

---

## 3. Storage & Concurrency Failures

### Issue: `sqlite3.OperationalError: database is locked`
* **Symptoms:** Bulk operations or concurrent requests fail with a database lock error.
* **Root Cause:** Multiple concurrent write transactions attempted on SQLite within the same process or across multiple uvicorn worker processes without session sharing.
* **Resolution:**
  - Always pass existing SQLAlchemy `Session` instances across cascading repository methods (`prune_before(cutoff, session=session)`).
  - For multi-worker or high-concurrency environments, switch from SQLite to PostgreSQL by configuring `DATABASE_URL` as documented in `docs/POSTGRESQL.md`.

---

## 4. Model Training & Activation Gate Rejections

### Issue: Model trained but omitted from `config/active_models.yaml`
* **Symptoms:** `GET /api/models/status` only lists `ddos` even after running batch training for all 8 families.
* **Root Cause:** `config/model_validation.yaml` enforces conservative precision and F1 thresholds ($\ge 0.70$ internal, $\ge 0.70$ external). Families without external datasets or with metrics below threshold fail the gate.
* **Resolution:**
  - This is an intentional safety feature: underperforming models remain inactive.
  - Review `reports/development_models.json` for detailed per-family metrics and gate failure reasons.

---

## 5. Candidate Validation & Benign False Positives

### Issue: `validate-automated` fails candidate with `status='failed'`
* **Symptoms:** Candidate policy fails automated validation.
* **Root Cause:** Either the candidate policy actions failed to block the bypass scenario upon replay, or the proposed actions (e.g., aggressive `isolate_simulated_target`) triggered disruptive false positives on benign regression flows exceeding `max_false_positive_rate` ($0.05$).
* **Resolution:**
  - Use `POST /api/learning-cases/{case_id}/revise` to moderate the proposed actions (e.g., substitute `rate_limit` or `increase_monitoring` instead of immediate target isolation).
  - Re-run `POST /api/learning-cases/{case_id}/validate-automated` to verify the revision.
