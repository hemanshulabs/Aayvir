# AAYVIR

Adaptive AI-Based Vulnerability and Intrusion Response is a controlled, simulation-first
cyber-defence capstone prototype. This repository is a modular starting point for the
industry specification; it is not a production security product.

## Safety boundary

All scenario execution must remain in a project-owned isolated virtual lab. The initial
configuration permits only loopback targets and demo mode. No raw packet sender, exploit,
or external firewall/IDS integration is enabled by this scaffold. Any later adapter must
enforce target allow-lists, rate and duration limits, and an emergency stop.

## Stack

- Python 3.11 or 3.12
- pandas, NumPy, scikit-learn and joblib for the reproducible family-model pipeline
- FastAPI for service APIs and Streamlit for the evaluator dashboard
- SQLAlchemy with SQLite by default for incidents, policies, learning cases and audit data
- YAML configuration; Docker/lab adapters can be added after the isolated lab is selected

## Setup (PowerShell)

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
Copy-Item .env.example .env
```

Put approved dataset files under `data/raw/<dataset>/`. Do not combine source datasets
until their labels and schemas have been inspected. See `docs/DATA_AND_MODELS.md`.

## Run

```powershell
uvicorn aayvir.api.main:app --host 127.0.0.1 --port 8000
streamlit run src/aayvir/dashboard/app.py --server.address 127.0.0.1 --server.port 8501
```

Run the two commands in separate terminals. Open the dashboard at http://127.0.0.1:8501
or the web portal at http://127.0.0.1:8000. The API and dashboard can start before model
artifacts are installed. Inference and the T1–T10 demonstration require the trained DDoS
artifact. Install the pinned dependencies when reusing the local model artifacts.

Train all eight development family models from the declared local manifest:

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m aayvir.ml.batch_training `
  --manifest config/development_models.yaml
```

Generated artifacts are ignored by Git and are not approved for deployment. Conservative
internal/external activation gates currently admit only the DDoS development model; see
[`docs/MODEL_REPORT.md`](docs/MODEL_REPORT.md) for evidence and limitations.

The service now exposes simulated analysis, bounded feature-level scenario runs, incident
persistence, bypass learning, candidate validation, explicitly confirmed lab-policy
activation/rollback, risk-triggered alias rotation, and JSON/CSV reports. It still emits no
network traffic and has no physical firewall/IDS adapter. Use `/docs` after starting FastAPI
for the current request schemas and endpoint list.

Run the step-by-step demonstration in [`docs/TESTING.md`](docs/TESTING.md), and track the
remaining requirement-to-delivery work in [`docs/TODO.md`](docs/TODO.md).
The concise final-project gap analysis is in
[`docs/COMPLETION_STATUS.md`](docs/COMPLETION_STATUS.md).

## Project layout

```text
config/                 Safe defaults, family taxonomy, policies
data/raw/               User-provided source datasets (ignored by Git)
data/interim/           Dataset-specific cleaned data (ignored by Git)
data/processed/         Versioned feature sets (ignored by Git)
docs/                   Architecture, data, safety and delivery plan
models/registry/        Locally trained artifacts (ignored by Git)
src/aayvir/             API, domain, data, ML, defence, adaptive, lab and UI modules
```
