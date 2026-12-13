# PostgreSQL Setup, Operations, and Transaction Isolation Guide

AAYVIR defaults to local SQLite (`sqlite:///./aayvir.db`) for developer ease and isolated single-process operation. For enterprise deployments, multi-worker FastAPI setups, or multi-analyst environments, AAYVIR fully supports **PostgreSQL** via SQLAlchemy.

---

## 1. Connection Configuration

To configure AAYVIR for PostgreSQL, set the `DATABASE_URL` environment variable in `.env` or update `config/settings.yaml`:

```yaml
storage:
  database_url: "postgresql+psycopg2://aayvir_user:secure_password@127.0.0.1:5432/aayvir_db"
```

### Supported Drivers
* **`psycopg2-binary`** or **`psycopg2`**: Standard synchronous driver recommended for production.
* **`psycopg` (v3)**: Supported with `postgresql+psycopg://...`.

---

## 2. Connection Pool & Performance Tuning

When running under multiple `uvicorn` worker processes or containers, configure SQLAlchemy's `QueuePool`:

```python
from sqlalchemy import create_engine

engine = create_engine(
    database_url,
    pool_size=10,            # Core connections kept open per worker process
    max_overflow=20,         # Maximum overflow connections during traffic bursts
    pool_timeout=30,         # Seconds to wait before raising TimeoutError
    pool_recycle=1800,       # Recycle connections every 30 minutes to prevent stale sockets
    pool_pre_ping=True,      # Test liveness before checkout (prevents disconnect errors)
)
```

---

## 3. Transaction Isolation & Concurrency Behavior

AAYVIR manages several distinct operational data streams with differing concurrency requirements:

| Table / Entity | Concurrency Pattern | Recommended Isolation Level | Justification |
| :--- | :--- | :--- | :--- |
| **`incidents`** | Append-heavy, read-frequent | **`READ COMMITTED`** | Eliminates serialization anomalies; fast inserts under high scenario flow rates. |
| **`scenario_runs`** | Append-only per scenario | **`READ COMMITTED`** | Unique scenario IDs prevent conflicts. |
| **`policy_versions`** | Low-frequency, atomic state transitions | **`SERIALIZABLE`** (or advisory locks) | Prevents race conditions where two operators activate competing candidates simultaneously. |
| **`mtd_rotations`** | Sequential rotations | **`READ COMMITTED`** | Monotonic rotation sequence; protected internal ID never leaves memory. |
| **`audit_records`** | Strictly append-only | **`READ COMMITTED`** | Immutable append stream correlated with `request_id`. |
| **`retention_prune`** | Bulk delete operations | **`READ COMMITTED`** | Scoped date deletion inside explicit transaction with audit record. |

### Concurrency Safeguards for Policy Activation

When activating a candidate policy (`POST /api/learning-cases/{case_id}/activate`), AAYVIR executes within an atomic transaction:
1. Verifies the candidate has passed validation evidence (`status = 'passed'`).
2. Checks that `proposed_policy_id` and `proposed_version` are unique.
3. Marks previously active policies for that family as `superseded`.
4. Inserts the new immutable `active_lab` record.
5. In PostgreSQL, use an advisory lock or `SELECT ... FOR UPDATE` on `policy_versions` to guarantee that concurrent activation attempts for the same family cannot interleave.

---

## 4. Schema Initialization and Migrations

AAYVIR implements additive, idempotent schema migrations tracked in `schema_versions`:

1. Version 1: `incident persistence foundation` (`incidents`)
2. Version 2: `adaptive scenarios learning policies and MTD` (`scenario_runs`, `learning_cases`, `mtd_rotations`, `policy_versions`)
3. Version 3: `simulated control action audit` (`control_actions`)
4. Version 4: `correlated lifecycle audit stream` (`audit_records`, `validation_attempts`, `candidate_revisions`)

### Manual Pre-Flight Script (PostgreSQL)

```sql
CREATE DATABASE aayvir_db;
CREATE USER aayvir_user WITH ENCRYPTED PASSWORD 'secure_password';
GRANT ALL PRIVILEGES ON DATABASE aayvir_db TO aayvir_user;
ALTER DATABASE aayvir_db SET timezone TO 'UTC';
```

When AAYVIR starts up, `initialize_schema(engine)` automatically creates tables and registers migrations idempotently.

---

## 5. Retention Pruning & Maintenance

PostgreSQL handles retention deletion efficiently using indexed timestamps on `created_at`:

```sql
-- Indices automatically created on timestamp columns:
CREATE INDEX idx_incidents_created_at ON incidents(created_at);
CREATE INDEX idx_scenario_runs_created_at ON scenario_runs(created_at);
CREATE INDEX idx_audit_records_created_at ON audit_records(created_at);
```

After major pruning runs via `POST /api/storage/retention/prune`, schedule regular `VACUUM ANALYZE`:
```bash
vacuumdb -U aayvir_user -d aayvir_db -z --table=incidents --table=scenario_runs --table=audit_records
```

---

## 6. Backup & Disaster Recovery

### Full Database Backup
```bash
pg_dump -U aayvir_user -h 127.0.0.1 -F c -b -v -f "backups/aayvir_pg_$(date +%Y%m%d_%H%M%S).dump" aayvir_db
```

### Point-in-Time Restore
```bash
# 1. Stop AAYVIR application instances
# 2. Restore into a fresh database or overwrite existing:
pg_restore -U aayvir_user -h 127.0.0.1 -d aayvir_db -v -c "backups/aayvir_pg_20261027_120000.dump"
# 3. Verify schema readiness via GET /api/system/schema
```
