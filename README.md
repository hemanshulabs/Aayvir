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
pip install -e .
Copy-Item .env.example .env
```

Put approved dataset files under `data/raw/<dataset>/`. Do not combine source datasets
until their labels and schemas have been inspected. See `docs/DATA_AND_MODELS.md`.

## Run

```powershell
uvicorn aayvir.api.main:app --reload
streamlit run src/aayvir/dashboard/app.py
```

The initial service exposes health/readiness only. Runtime detection, the 8 family-model
registry, and physical lab adapters are explicit implementation stages described in
`docs/ARCHITECTURE.md` and `docs/IMPLEMENTATION_PLAN.md`.

Track the complete requirement-to-delivery work in [`docs/TODO.md`](docs/TODO.md).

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
