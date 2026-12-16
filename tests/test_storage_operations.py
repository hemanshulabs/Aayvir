"""Tests for schema tracking and safe SQLite backup behavior."""

import sqlite3

import pytest

from aayvir.storage.backup import backup_sqlite_database, sqlite_path_from_url
from aayvir.storage.database import make_engine
from aayvir.storage.incidents import IncidentRepository, schema_status


def test_schema_initialization_is_versioned_and_idempotent(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'source.db'}")
    repository = IncidentRepository(engine)
    repository.initialize()
    repository.initialize()
    status = schema_status(engine)
    assert status["ready"] is True
    assert [item["version"] for item in status["applied"]] == [1, 2, 3, 4, 5]


def test_backup_creates_valid_copy_and_never_overwrites(tmp_path):
    source = tmp_path / "source.db"
    destination = tmp_path / "backups" / "copy.db"
    IncidentRepository(make_engine(f"sqlite:///{source}")).initialize()
    assert backup_sqlite_database(source, destination) == destination.resolve()
    with sqlite3.connect(destination) as connection:
        versions = connection.execute("SELECT COUNT(*) FROM schema_versions").fetchone()[0]
    assert versions == 5
    with pytest.raises(FileExistsError):
        backup_sqlite_database(source, destination)


def test_backup_rejects_non_file_sqlite_urls():
    with pytest.raises(ValueError):
        sqlite_path_from_url("sqlite://")
    with pytest.raises(ValueError):
        sqlite_path_from_url("postgresql://example")


def test_retention_preview_and_confirmation_prune(tmp_path):
    from datetime import datetime, timedelta, timezone
    from aayvir.core.domain import IncidentResult, SecurityEvent, Severity, Outcome
    from aayvir.storage.lifecycle import LifecycleRepository

    engine = make_engine(f"sqlite:///{tmp_path / 'retention.db'}")
    incidents = IncidentRepository(engine)
    lifecycle = LifecycleRepository(engine)
    incidents.initialize()
    lifecycle.initialize()

    # Create old incident (40 days ago) and fresh incident (today)
    old_time = datetime.now(timezone.utc) - timedelta(days=40)
    old_incident = IncidentResult(
        event=SecurityEvent(
            family="ddos",
            features={"duration_seconds": 1.0, "source_packets": 10.0, "destination_packets": 5.0, "source_bytes": 100.0, "destination_bytes": 50.0, "packets_per_second": 10.0, "bytes_per_second": 100.0},
            confidence=0.9,
            severity=Severity.HIGH,
        ),
        policy_id="PB-GENERAL-MEDIUM",
        policy_version=1,
        actions=["rate_limit"],
        outcome=Outcome.BLOCKED,
        reason="old test incident",
        created_at=old_time,
    )
    incidents.save(old_incident)

    fresh_incident = IncidentResult(
        event=SecurityEvent(
            family="ddos",
            features={"duration_seconds": 1.0, "source_packets": 10.0, "destination_packets": 5.0, "source_bytes": 100.0, "destination_bytes": 50.0, "packets_per_second": 10.0, "bytes_per_second": 100.0},
            confidence=0.9,
            severity=Severity.HIGH,
        ),
        policy_id="PB-GENERAL-MEDIUM",
        policy_version=1,
        actions=["rate_limit"],
        outcome=Outcome.BLOCKED,
        reason="fresh test incident",
        created_at=datetime.now(timezone.utc),
    )
    incidents.save(fresh_incident)

    cutoff = datetime.now(timezone.utc) - timedelta(days=30)
    preview = lifecycle.preview_retention_prune(incidents, cutoff_date=cutoff)
    assert preview["records_to_prune"]["incidents"] == 1
    assert preview["total_prunable"] >= 1

    # Pruning without exact confirmation must fail
    with pytest.raises(ValueError, match="Explicit confirmation string"):
        lifecycle.prune_retention(
            incidents,
            cutoff_date=cutoff,
            operator="admin",
            confirmation="WRONG_CONFIRMATION",
        )

    # Pruning with exact confirmation succeeds
    prune_res = lifecycle.prune_retention(
        incidents,
        cutoff_date=cutoff,
        operator="admin",
        confirmation="CONFIRM_PRUNE_RECORDS",
        reason="Test retention pruning",
    )
    assert prune_res["pruned"] is True
    assert prune_res["deleted_counts"]["incidents"] == 1

    # Fresh incident is preserved
    remaining = incidents.list()
    assert len(remaining) == 1
    assert remaining[0]["reason"] == "fresh test incident"

    # Audit record for pruning exists
    audits = lifecycle.list_audit(event_type="retention_pruned")
    assert len(audits) == 1
    assert audits[0]["details"]["operator"] == "admin"
