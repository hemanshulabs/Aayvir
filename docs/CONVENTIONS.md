# AAYVIR Version Control and Development Conventions

This document establishes the official version control workflow, branch naming strategy, commit message formatting, and data/secret handling conventions for the AAYVIR project.

---

## 1. Branch Naming Conventions

All branch names must use kebab-case and follow one of the designated prefixes:

| Prefix | Usage | Example |
| :--- | :--- | :--- |
| `main` | Production/baseline branch; always deployable and verified. | `main` |
| `feat/` | New functional features or capabilities. | `feat/recon-family-model`, `feat/mtd-alias-rotation` |
| `fix/` | Bug fixes and corrections to existing implementations. | `fix/severity-threshold-boundary`, `fix/lab-target-validation` |
| `lab/` | Virtual lab configuration, Docker sandboxes, network adapters. | `lab/docker-isolated-bridge`, `lab/simulated-firewall` |
| `data/` | Data pipeline preprocessing, cleaning logic, schema definitions. | `data/cic-ids2017-cleaner`, `data/common-feature-contract` |
| `docs/` | Documentation additions or updates. | `docs/architecture-update`, `docs/threat-model` |
| `test/` | Adding test suites, fixtures, or verification scenarios. | `test/acceptance-t1-t5`, `test/validation-replays` |
| `refactor/` | Code refactoring without behavioral changes. | `refactor/policy-registry-engine` |
| `chore/` | Tooling, configuration, dependencies, and repo hygiene. | `chore/update-requirements`, `chore/setup-venv` |

---

## 2. Commit Message Conventions

Commit messages must follow the [Conventional Commits](https://www.conventionalcommits.org/) specification:

```text
<type>(<optional scope>): <imperative summary>

[optional detailed body explaining why and what changed]

[optional footer(s), e.g., Refs: #12, Closes: #4]
```

### Commit Types
* `feat`: A new user-facing or system capability (e.g. `feat(ml): add brute force classifier`).
* `fix`: A bug fix (e.g. `fix(lab): reject non-allow-listed lab targets`).
* `docs`: Documentation-only updates (e.g. `docs(safety): document lab network topology`).
* `style`: Formatting, missing semicolons, whitespace (no code change).
* `refactor`: Refactoring code that neither fixes a bug nor adds a feature.
* `perf`: Performance improvements.
* `test`: Adding or correcting tests.
* `chore`: Maintenance tasks, dependencies, setup scripts (e.g. `chore(deps): bump pydantic to 2.13.5`).

### Rules for Writing Commit Messages
1. Use imperative mood in the summary: *"add feature"*, not *"added feature"* or *"adds feature"*.
2. Do not end the summary line with a period.
3. Keep the summary under 72 characters.
4. Separate summary from body with a blank line when a body is provided.

---

## 3. Strict Data, Secret & Artifact Exclusions

To maintain safety and repository integrity, the following rules are non-negotiable:

1. **Source Datasets:**
   * **Never** commit raw, interim, or processed datasets (`CIC-IDS2017`, `UNSW-NB15`, `ToN-IoT`, `.pcap`, `.csv`, `.parquet`).
   * Only lightweight, synthetic/mock test fixtures may be placed under test directories if needed for unit tests.
2. **Trained Model Artifacts:**
   * **Never** commit binary serialized models (`.joblib`, `.pkl`, `.pt`, `.onnx`, `.bin`).
   * Model registry directories track only `.gitkeep` files; trained artifacts must be generated locally or pulled from an external artifact repository.
3. **Secrets and Credentials:**
   * **Never** commit `.env`, API keys, private keys (`.pem`, `.key`), certificates, or internal tokens.
   * Only `.env.example` with safe, placeholder defaults is tracked in source control.
4. **Runtime and Audit Databases:**
   * **Never** commit SQLite database files (`*.db`, `*.sqlite`, `*.sqlite3`) or active runtime log files.
