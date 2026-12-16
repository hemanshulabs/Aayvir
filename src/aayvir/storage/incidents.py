"""SQLite-compatible incident persistence for the simulated analysis lifecycle."""

from __future__ import annotations

import json
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from aayvir.core.domain import IncidentResult


class Base(DeclarativeBase):
    pass


CURRENT_SCHEMA_VERSION = 5
MIGRATION_DESCRIPTIONS = {
    1: "incident persistence foundation",
    2: "adaptive scenarios learning policies and MTD",
    3: "simulated control action audit",
    4: "correlated lifecycle audit stream",
    5: "trusted alias mapping",
}


class SchemaVersionRecord(Base):
    __tablename__ = "schema_versions"

    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    description: Mapped[str] = mapped_column(String(128))
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class IncidentRecord(Base):
    __tablename__ = "incidents"

    incident_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    event_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    family: Mapped[str] = mapped_column(String(64), index=True)
    features_json: Mapped[str] = mapped_column(Text)
    confidence: Mapped[float] = mapped_column(Float)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    policy_id: Mapped[str] = mapped_column(String(64))
    policy_version: Mapped[int] = mapped_column(Integer)
    actions_json: Mapped[str] = mapped_column(Text)
    outcome: Mapped[str] = mapped_column(String(16), index=True)
    reason: Mapped[str] = mapped_column(Text)
    simulated: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    def as_dict(self) -> dict:
        return {
            "incident_id": self.incident_id,
            "event_id": self.event_id,
            "family": self.family,
            "features": json.loads(self.features_json),
            "confidence": self.confidence,
            "severity": self.severity,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "actions": json.loads(self.actions_json),
            "outcome": self.outcome,
            "reason": self.reason,
            "simulated": self.simulated,
            "created_at": self.created_at.isoformat(),
        }


class IncidentRepository:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    def initialize(self) -> None:
        initialize_schema(self.engine)

    def save(self, incident: IncidentResult) -> dict:
        record = IncidentRecord(
            incident_id=incident.incident_id,
            event_id=incident.event.event_id,
            family=incident.event.family,
            features_json=json.dumps(incident.event.features, sort_keys=True),
            confidence=incident.event.confidence,
            severity=incident.event.severity.value,
            policy_id=incident.policy_id,
            policy_version=incident.policy_version,
            actions_json=json.dumps(incident.actions),
            outcome=incident.outcome.value,
            reason=incident.reason,
            simulated=incident.event.simulated,
            created_at=incident.created_at,
        )
        with Session(self.engine) as session:
            session.add(record)
            session.commit()
            session.refresh(record)
            return record.as_dict()

    def get(self, incident_id: str) -> dict | None:
        with Session(self.engine) as session:
            record = session.get(IncidentRecord, incident_id)
            return record.as_dict() if record else None

    def list(
        self,
        *,
        family: str | None = None,
        severity: str | None = None,
        outcome: str | None = None,
        policy_id: str | None = None,
        policy_version: int | None = None,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        limit: int = 100,
    ) -> list[dict]:
        statement = select(IncidentRecord).order_by(IncidentRecord.created_at.desc()).limit(limit)
        if family:
            statement = statement.where(IncidentRecord.family == family)
        if severity:
            statement = statement.where(IncidentRecord.severity == severity)
        if outcome:
            statement = statement.where(IncidentRecord.outcome == outcome)
        if policy_id:
            statement = statement.where(IncidentRecord.policy_id == policy_id)
        if policy_version is not None:
            statement = statement.where(IncidentRecord.policy_version == policy_version)
        if start_time:
            st = datetime.fromisoformat(start_time) if isinstance(start_time, str) else start_time
            statement = statement.where(IncidentRecord.created_at >= st)
        if end_time:
            et = datetime.fromisoformat(end_time) if isinstance(end_time, str) else end_time
            statement = statement.where(IncidentRecord.created_at <= et)
        with Session(self.engine) as session:
            return [record.as_dict() for record in session.scalars(statement)]

    def summary(self):
        from sqlalchemy import func
        with Session(self.engine) as session:
            def counts(column):
                return dict(session.execute(select(column, func.count()).group_by(column)).all())
            outcomes = counts(IncidentRecord.outcome)
            return {"total": sum(outcomes.values()), "outcome": outcomes,
                    "severity": counts(IncidentRecord.severity), "family": counts(IncidentRecord.family)}

    def count_before(self, cutoff: datetime, session: Session | None = None) -> int:
        from sqlalchemy import func
        if session is not None:
            return session.scalar(
                select(func.count(IncidentRecord.incident_id)).where(IncidentRecord.created_at < cutoff)
            ) or 0
        with Session(self.engine) as s:
            return s.scalar(
                select(func.count(IncidentRecord.incident_id)).where(IncidentRecord.created_at < cutoff)
            ) or 0

    def prune_before(self, cutoff: datetime, session: Session | None = None) -> int:
        from sqlalchemy import delete
        if session is not None:
            result = session.execute(
                delete(IncidentRecord).where(IncidentRecord.created_at < cutoff)
            )
            return result.rowcount
        with Session(self.engine) as s:
            result = s.execute(
                delete(IncidentRecord).where(IncidentRecord.created_at < cutoff)
            )
            s.commit()
            return result.rowcount


def initialize_schema(engine: Engine) -> None:
    """Apply the prototype's additive, idempotent schema migrations."""
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        existing = set(session.scalars(select(SchemaVersionRecord.version)))
        now = datetime.now().astimezone()
        for version, description in MIGRATION_DESCRIPTIONS.items():
            if version not in existing:
                session.add(
                    SchemaVersionRecord(
                        version=version,
                        description=description,
                        applied_at=now,
                    )
                )
        session.commit()


def schema_status(engine: Engine) -> dict:
    with Session(engine) as session:
        records = session.scalars(
            select(SchemaVersionRecord).order_by(SchemaVersionRecord.version)
        ).all()
    applied = [
        {
            "version": record.version,
            "description": record.description,
            "applied_at": record.applied_at.isoformat(),
        }
        for record in records
    ]
    return {
        "current_version": applied[-1]["version"] if applied else 0,
        "expected_version": CURRENT_SCHEMA_VERSION,
        "ready": bool(applied) and applied[-1]["version"] == CURRENT_SCHEMA_VERSION,
        "applied": applied,
    }

