# AAYVIR

**Adaptive AI-Based Vulnerability and Intrusion Response** is a simulation-first cyber-defence lab platform featuring machine-learning attack classification, automated policy & model self-learning, Moving Target Defence (MTD) alias rotation, and a split **Internal Protected Vault vs. External Honeypot** deception architecture.

---

## Key Capabilities

- **8 Attack-Family Classifiers & Router**: Evaluates `DDoS`, `DoS`, `Exploitation`, `Reconnaissance`, `Brute force`, `Web attacks`, `Botnet`, and `Infiltration` using a canonical 7-feature flow contract ([config/active_models.yaml](config/active_models.yaml), [config/development_models.yaml](config/development_models.yaml)).
- **Automatic Self-Learning Engine**:
  - Automatically diagnoses *why* a policy or firewall/endpoint/IDS control failed during bypasses and validates candidate remediations against benign baseline traffic before activation.
  - Adapts an RBF-kernel exemplar memory (`AdaptiveModelMemory`) on stealth/missed attack flows with a strict zero-false-positive benign regression gate.
  - Visualizes failures vs. learned adaptations and layer impact with Light/Dark theme charts.
- **Dual-Zone Honeypot & Internal Vault Isolation**:
  - **Internal Protected Zone (`protected-target-service`)**: Holds protected live records (`INT-...`), accessible only with an active rotating MTD alias, verified HMAC clearance token, clean payload check, and benign ML verdict.
  - **External Honeypot Zone (`mtd-decoy-zone`)**: Silently traps unauthorized callers, stolen/retired aliases, suspicious payloads, and intrusions, serving convincing dummy data (`DEC-...`) watermarked with traceable **Canary Tokens (`CNY-...`)**, rotating the real internal alias immediately, and feeding stealth captures into Self-Learning.
- **Unified Web Console + Streamlit Parity + OpenAPI**: Full dark/light web UI (`/` and `/portal`) with page/section/action loading indicators, live Matplotlib figures, interactive scenario runner, self-learning diagnostics, honeypot console, acceptance runner (`T1–T10`), and Streamlit mirror (`8501`).

---

## Safety Boundary

Run AAYVIR only inside a project-owned lab environment:
- The default gateway runs embedded in-memory; the namespace mode uses loopback services (`127.0.0.1`); the Docker lab attaches containers to an internal-only `192.168.100.0/24` bridge with zero external egress.
- Emergency Stop (`/api/safety/emergency-stop`) halts control dispatches and gateway routing immediately when engaged.
- No host OS firewall, production network, or external target is touched.

See [docs/DELIVERY.md](docs/DELIVERY.md), [docs/SAFETY.md](docs/SAFETY.md), and [docs/MODEL_REPORT.md](docs/MODEL_REPORT.md) for measured benchmarks and limitations.

---

## Tech Stack

- **Runtime**: Python `3.11` or `3.12`
- **ML & Data**: `pandas`, `numpy`, `scikit-learn`, `joblib`, `matplotlib`
- **Backend & UI**: `FastAPI`, `Uvicorn`, unified HTML/CSS/JS workspace (`/` and `/portal`), and `Streamlit` (`8501`)
- **Persistence**: `SQLAlchemy` + `SQLite` (`aayvir.db` by default; `aayvir-demo.db` via demo launcher)
- **Container Lab**: Docker Compose isolated virtual topology (`lab/docker-compose.yml`)

---

## Full Project Setup

### 1. Clone & Create Virtual Environment

**Windows (PowerShell):**
```powershell
git clone https://github.com/hemanshulabs/Aayvir.git
cd Aayvir

py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[test]"

if (-not (Test-Path -LiteralPath .env)) { Copy-Item .env.example .env }
```

**Linux / macOS (Bash):**
```bash
git clone https://github.com/hemanshulabs/Aayvir.git
cd Aayvir

python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[test]"

[ -f .env ] || cp .env.example .env
```

### 2. Install Model Artifacts

Because Git excludes binary `.joblib` model files and raw datasets, choose one of the two options below:

**Option A — Download the pre-packaged release model bundle (fastest):**
```powershell
# Windows (PowerShell)
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe scripts\fetch_models.py
```
```bash
# Linux / macOS
PYTHONPATH=src python scripts/fetch_models.py
```

**Option B — Train locally from approved captures under `data/raw/<dataset>/`:**
```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m aayvir.ml.batch_training --manifest config/development_models.yaml
.\.venv\Scripts\python.exe scripts\build_profiles.py
```
See [docs/DATA_AND_MODELS.md](docs/DATA_AND_MODELS.md) before modifying dataset mappings.

---

## Running AAYVIR

### Option 1: One-Command Demo Launcher (Windows)

Starts both the FastAPI server (`8000`) and Streamlit dashboard (`8501`) using a dedicated `aayvir-demo.db` and logs under `logs/`:

```powershell
.\scripts\start_lab.ps1
```

### Option 2: Run Services in Foreground Terminals

**Terminal 1 — FastAPI API & Web Console:**
```powershell
# Windows (PowerShell)
$env:PYTHONPATH = "src"
$env:AAYVIR_STORAGE_DATABASE_URL = "sqlite:///./aayvir-demo.db"
$env:AAYVIR_LAB_TRANSPORT = "embedded"
$env:AAYVIR_APP_DEMO_MODE = "true"
$env:AAYVIR_SAFETY_ALLOWED_TARGETS = "127.0.0.1,localhost"
$env:AAYVIR_AUTO_FETCH_MODELS = "false"
$env:OMP_NUM_THREADS = "2"
.\.venv\Scripts\python.exe -m uvicorn aayvir.api.main:app --host 127.0.0.1 --port 8000
```
```bash
# Linux / macOS
PYTHONPATH=src AAYVIR_STORAGE_DATABASE_URL=sqlite:///./aayvir-demo.db \
  AAYVIR_LAB_TRANSPORT=embedded AAYVIR_APP_DEMO_MODE=true \
  AAYVIR_SAFETY_ALLOWED_TARGETS=127.0.0.1,localhost AAYVIR_AUTO_FETCH_MODELS=false \
  OMP_NUM_THREADS=2 uvicorn aayvir.api.main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 — Optional Streamlit Evaluator UI:**
```powershell
# Windows (PowerShell)
$env:PYTHONPATH = "src"
$env:AAYVIR_API_URL = "http://127.0.0.1:8000"
.\.venv\Scripts\python.exe -m streamlit run src/aayvir/dashboard/app.py --server.port 8501
```
```bash
# Linux / macOS
PYTHONPATH=src AAYVIR_API_URL=http://127.0.0.1:8000 \
  streamlit run src/aayvir/dashboard/app.py --server.port 8501
```

### Option 3: Isolated Docker Virtual Lab

Launches `core-runner`, `inspection-node`, `target-service`, `mtd-decoy`, and `dashboard` on an internal-only `192.168.100.0/24` bridge (ports bound strictly to `127.0.0.1`):

```bash
docker compose -f lab/docker-compose.yml up --build
```
Stop the Docker lab:
```bash
docker compose -f lab/docker-compose.yml down
```

### Web Interfaces & Endpoints

| Interface | URL |
| :--- | :--- |
| Live Defence Report (Web UI) | `http://127.0.0.1:8000/` |
| Run Demo (All 8 Attack Families) | `http://127.0.0.1:8000/#demo` |
| Self-Learning & Root-Cause Charts | `http://127.0.0.1:8000/#selflearning` |
| Dual-Zone Honeypot & Internal Vault | `http://127.0.0.1:8000/#deception` |
| Reports & Tools (T1–T10, Benchmarks, Retention) | `http://127.0.0.1:8000/#tools` |
| Operator Portal View | `http://127.0.0.1:8000/portal` |
| Streamlit Dashboard | `http://127.0.0.1:8501` |
| Interactive Swagger / OpenAPI Docs | `http://127.0.0.1:8000/docs` |

---

## Testing & Verification Commands

### 1. Full Automated Test Suite (Isolated In-Memory SQLite)

```powershell
# Windows (PowerShell)
$env:PYTHONPATH = "src"
$env:AAYVIR_STORAGE_DATABASE_URL = "sqlite://"
$env:AAYVIR_AUTO_FETCH_MODELS = "false"
$env:OMP_NUM_THREADS = "2"
.\.venv\Scripts\python.exe -m pytest -q
```
```bash
# Linux / macOS
PYTHONPATH=src AAYVIR_STORAGE_DATABASE_URL=sqlite:// AAYVIR_AUTO_FETCH_MODELS=false \
  OMP_NUM_THREADS=2 pytest -q
```

### 2. Targeted Feature Tests

```powershell
# Honeypot isolation & automatic self-learning from decoy traps
.\.venv\Scripts\python.exe -m pytest -q tests/test_project_delivery.py -k honeypot

# Full delivery, dark/light charts, model self-learning & 8-family coverage
.\.venv\Scripts\python.exe -m pytest -q tests/test_project_delivery.py

# Syntax, compilation, and patch hygiene checks
.\.venv\Scripts\python.exe -m compileall -q src tests
git diff --check
```

### 3. Acceptance & Isolated Lab Verification Scripts

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe scripts/run_acceptance_tests.py
.\.venv\Scripts\python.exe scripts/verify_isolated_simulation.py
.\.venv\Scripts\python.exe scripts/verify_isolated_traffic.py
```

### 4. Quick API Smoke Checks (While Server Is Running)

```powershell
# Model and system readiness
Invoke-RestMethod http://127.0.0.1:8000/api/models/status
Invoke-RestMethod http://127.0.0.1:8000/api/system/status

# Self-learning summary
Invoke-RestMethod http://127.0.0.1:8000/api/learning/insights

# Dual-zone honeypot status
Invoke-RestMethod http://127.0.0.1:8000/api/deception/status

# Test hacker request -> trapped into External Honeypot (dummy DEC- records + CNY- canary)
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/deception/access `
  -ContentType "application/json" `
  -Body '{"alias":"ext-stale1234","resource":"secrets","payload":"export_secrets&dump_all=true"}'

# Test authorized client -> reaches Internal Protected Vault (live INT- records)
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/deception/simulate `
  -ContentType "application/json" `
  -Body '{"mode":"trusted_client","resource":"customers"}'
```

---

## Cloud Deployment (Render & Vercel)

### 1. Deploy Backend & Full App on Render (Required for Python/ML Runtime)

AAYVIR includes [render.yaml](render.yaml) configured for Python `3.12.8` serving the FastAPI API, scikit-learn models, SQLite storage, Matplotlib charts, and Web Console:

1. In Render, choose **New + -> Blueprint** (or **Web Service**) and connect `https://github.com/hemanshulabs/Aayvir`.
2. Render reads [render.yaml](render.yaml) automatically:
   - **Build Command**: `pip install --upgrade pip && pip install -e . && python scripts/fetch_models.py`
   - **Start Command**: `uvicorn aayvir.api.main:app --app-dir src --host 0.0.0.0 --port $PORT`
   - **Health Check**: `/health`
3. Once deployed, open `https://<your-render-service>.onrender.com/` — the full UI, Honeypot, Self-Learning charts, `/portal`, and `/docs` work out-of-the-box.

### 2. Optional Frontend Edge Proxy on Vercel

Because Vercel Python Serverless Functions enforce a `250 MB` bundle cap (which `scikit-learn` + `pandas` + `matplotlib` exceed), [vercel.json](vercel.json) deploys the Web UI statically on Vercel's edge CDN and proxies `/api/*`, `/health`, `/portal`, and `/docs` directly to Render:

1. Deploy Render first and note your `.onrender.com` URL (default service name in `render.yaml` is `https://aayvir-api.onrender.com`).
2. If Render assigns a different subdomain, update the `destination` host in [vercel.json](vercel.json).
3. In Vercel, **Add New -> Project**, import `hemanshulabs/Aayvir`, and deploy (Vercel automatically builds `public/index.html` from `src/aayvir/dashboard/report.html` without Python build bloat).

---

## Project Layout

```text
config/                 YAML settings, policies, scenario profiles, active model manifest
data/raw/               User-provided source datasets (excluded from Git)
data/interim/           Cleaned dataset partitions (excluded from Git)
data/processed/         Contracted feature splits (excluded from Git)
docs/                   Architecture, safety boundary, delivery evidence, testing guide
lab/                    Docker Compose isolated lab topology & decoy/target HTTP responders
models/registry/        Trained classifier artifacts (refreshable via scripts/fetch_models.py)
scripts/                Launchers, bundle fetchers, profiling, training, acceptance checks
src/aayvir/
  ├── adaptive/         Bypass root-cause diagnosis, scenarios, benign validation, MTD alias mapper
  ├── api/              FastAPI application & endpoints
  ├── core/             Domain models, risk scoring, engine, safety controls
  ├── dashboard/        Unified web UI (report.html), portal router, Streamlit dashboard
  ├── lab/              Host-only firewall/IDS/decoy adapters, probe gateway, dual-zone honeypot engine
  ├── ml/               Batch training, model registry, router, online AdaptiveModelMemory
  ├── reporting/        Light/Dark Matplotlib figures, policy health analytics, JSON/CSV exports
  └── storage/          SQLAlchemy schema, incident & lifecycle repositories
tests/                  Pytest unit, API, adaptive, lab, delivery, and deception test suites
```

---

## Additional Documentation

- [docs/DELIVERY.md](docs/DELIVERY.md) — Current evidence, acceptance criteria, and classifier limits
- [docs/TESTING.md](docs/TESTING.md) — Detailed test walkthroughs and isolated run procedures
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Component boundaries and data flow
- [docs/DATA_AND_MODELS.md](docs/DATA_AND_MODELS.md) — Dataset preparation and retraining rules
- [docs/SAFETY.md](docs/SAFETY.md) — Lab isolation and emergency-stop guarantees
- [lab/README.md](lab/README.md) — Docker Compose virtual network instructions
