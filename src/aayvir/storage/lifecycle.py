"""Persistence for simulated scenarios, learning cases, validation, and MTD audits."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Mapped, Session, mapped_column

from aayvir.adaptive.learning import BypassCase, CandidatePolicy
from aayvir.adaptive.mtd import MTDRotationAudit
from aayvir.adaptive.scenarios import Scenario
from aayvir.adaptive.validation import ValidationEvidence
from aayvir.core.domain import IncidentResult
from aayvir.storage.incidents import Base, initialize_schema


def _json(model) -> str:
    return json.dumps(model.model_dump(mode="json"), sort_keys=True)


class ScenarioRunRecord(Base):
    __tablename__ = "scenario_runs"

    scenario_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    family: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(16), index=True)
    scenario_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    def as_dict(self) -> dict:
        result = json.loads(self.scenario_json)
        result.update(
            {
                "incident_id": self.incident_id,
                "outcome": self.outcome,
                "created_at": self.created_at.isoformat(),
            }
        )
        return result


class LearningCaseRecord(Base):
    __tablename__ = "learning_cases"

    case_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    family: Mapped[str] = mapped_column(String(64), index=True)
    weakness: Mapped[str] = mapped_column(String(32), index=True)
    case_json: Mapped[str] = mapped_column(Text)
    candidate_json: Mapped[str] = mapped_column(Text)
    validation_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    def as_dict(self) -> dict:
        return {
            "case": json.loads(self.case_json),
            "candidate": json.loads(self.candidate_json),
            "validation": json.loads(self.validation_json) if self.validation_json else None,
        }


class MTDRotationRecord(Base):
    __tablename__ = "mtd_rotations"

    rotation_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    audit_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    def as_dict(self) -> dict:
        return json.loads(self.audit_json)


class PolicyVersionRecord(Base):
    __tablename__ = "policy_versions"

    record_id: Mapped[str] = mapped_column(String(96), primary_key=True)
    policy_id: Mapped[str] = mapped_column(String(64), index=True)
    version: Mapped[int] = mapped_column(Integer)
    family: Mapped[str] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(24), index=True)
    policy_json: Mapped[str] = mapped_column(Text)
    operator: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    def as_dict(self) -> dict:
        return json.loads(self.policy_json)


class ControlActionRecord(Base):
    __tablename__ = "control_actions"

    action_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(32), index=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    adapter: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(32), index=True)
    detail: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    def as_dict(self) -> dict:
        return {
            "action_id": self.action_id,
            "incident_id": self.incident_id,
            "action": self.action,
            "adapter": self.adapter,
            "status": self.status,
            "detail": self.detail,
            "created_at": self.created_at.isoformat(),
        }


class AuditRecord(Base):
    __tablename__ = "audit_records"

    audit_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    request_id: Mapped[str] = mapped_column(String(64), index=True)
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    entity_type: Mapped[str] = mapped_column(String(32), index=True)
    entity_id: Mapped[str] = mapped_column(String(96), index=True)
    details_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    def as_dict(self) -> dict:
        return {
            "audit_id": self.audit_id,
            "request_id": self.request_id,
            "event_type": self.event_type,
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "details": json.loads(self.details_json),
            "created_at": self.created_at.isoformat(),
        }


class ValidationAttemptRecord(Base):
    __tablename__ = "validation_attempts"

    attempt_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    case_id: Mapped[str] = mapped_column(String(32), index=True)
    candidate_id: Mapped[str] = mapped_column(String(32), index=True)
    status: Mapped[str] = mapped_column(String(24), index=True)
    evidence_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    def as_dict(self) -> dict:
        return json.loads(self.evidence_json)


class CandidateRevisionRecord(Base):
    __tablename__ = "candidate_revisions"

    revision_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    case_id: Mapped[str] = mapped_column(String(32), index=True)
    revision_number: Mapped[int] = mapped_column(Integer)
    candidate_json: Mapped[str] = mapped_column(Text)
    operator: Mapped[str] = mapped_column(String(128))
    rationale: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    def as_dict(self) -> dict:
        return {
            "revision_id": self.revision_id,
            "case_id": self.case_id,
            "revision_number": self.revision_number,
            "candidate": json.loads(self.candidate_json),
            "operator": self.operator,
            "rationale": self.rationale,
            "created_at": self.created_at.isoformat(),
        }


class ModelFeedbackRecord(Base):
    __tablename__ = "model_feedback_samples"

    sample_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(32), index=True)
    scenario_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    true_family: Mapped[str] = mapped_column(String(64), index=True)
    original_family: Mapped[str] = mapped_column(String(64))
    original_confidence: Mapped[float] = mapped_column(Float)
    adapted_confidence: Mapped[float] = mapped_column(Float)
    benign_cases_tested: Mapped[int] = mapped_column(Integer)
    benign_false_positives: Mapped[int] = mapped_column(Integer)
    features_json: Mapped[str] = mapped_column(Text)
    source: Mapped[str] = mapped_column(String(32))
    reason: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(24), index=True)
    operator: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    def as_dict(self) -> dict:
        return {
            "sample_id": self.sample_id,
            "incident_id": self.incident_id,
            "scenario_id": self.scenario_id,
            "true_family": self.true_family,
            "original_family": self.original_family,
            "original_confidence": self.original_confidence,
            "adapted_confidence": self.adapted_confidence,
            "benign_cases_tested": self.benign_cases_tested,
            "benign_false_positives": self.benign_false_positives,
            "features": json.loads(self.features_json),
            "source": self.source,
            "reason": self.reason,
            "status": self.status,
            "operator": self.operator,
            "created_at": self.created_at.isoformat(),
        }


class HoneypotEventRecord(Base):
    __tablename__ = "honeypot_events"

    event_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    request_type: Mapped[str] = mapped_column(String(32), index=True)
    zone_served: Mapped[str] = mapped_column(String(32), index=True)
    resource: Mapped[str] = mapped_column(String(64), index=True)
    presented_alias: Mapped[str] = mapped_column(String(128))
    alias_status: Mapped[str] = mapped_column(String(32))
    auth_status: Mapped[str] = mapped_column(String(32))
    detected_family: Mapped[str] = mapped_column(String(64), index=True)
    confidence: Mapped[float] = mapped_column(Float)
    payload_excerpt: Mapped[str] = mapped_column(Text)
    canary_token: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    decoy_records_served: Mapped[int] = mapped_column(Integer)
    internal_protected: Mapped[bool] = mapped_column(Boolean, default=True)
    mtd_rotation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    learned_sample_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    trap_reason: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    def as_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "request_type": self.request_type,
            "zone_served": self.zone_served,
            "resource": self.resource,
            "presented_alias": self.presented_alias,
            "alias_status": self.alias_status,
            "auth_status": self.auth_status,
            "detected_family": self.detected_family,
            "confidence": self.confidence,
            "payload_excerpt": self.payload_excerpt,
            "canary_token": self.canary_token,
            "decoy_records_served": self.decoy_records_served,
            "internal_protected": self.internal_protected,
            "mtd_rotation_id": self.mtd_rotation_id,
            "learned_sample_id": self.learned_sample_id,
            "trap_reason": self.trap_reason,
            "created_at": self.created_at.isoformat(),
        }


class LifecycleRepository:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    def initialize(self) -> None:
        initialize_schema(self.engine)

    def save_scenario(self, scenario: Scenario, incident: IncidentResult) -> dict:
        record = ScenarioRunRecord(
            scenario_id=scenario.scenario_id,
            incident_id=incident.incident_id,
            family=scenario.family,
            target=scenario.target,
            outcome=incident.outcome.value,
            scenario_json=_json(scenario),
            created_at=incident.created_at,
        )
        with Session(self.engine) as session:
            session.add(record)
            session.commit()
            return record.as_dict()

    def get_scenario(self, scenario_id: str) -> dict | None:
        with Session(self.engine) as session:
            record = session.get(ScenarioRunRecord, scenario_id)
            return record.as_dict() if record else None

    def get_scenario_by_incident(self, incident_id: str) -> dict | None:
        with Session(self.engine) as session:
            record = session.scalar(
                select(ScenarioRunRecord).where(ScenarioRunRecord.incident_id == incident_id)
            )
            return record.as_dict() if record else None

    def save_control_actions(self, incident: IncidentResult) -> list[dict]:
        records = [
            ControlActionRecord(
                action_id=result.action_id,
                incident_id=incident.incident_id,
                action=result.action,
                adapter=result.adapter,
                status=result.status.value,
                detail=result.detail,
                created_at=result.created_at,
            )
            for result in incident.action_results
        ]
        if not records:
            return []
        with Session(self.engine) as session:
            session.add_all(records)
            session.commit()
            return [record.as_dict() for record in records]

    def list_control_actions(
        self, *, incident_id: str | None = None, limit: int = 500
    ) -> list[dict]:
        statement = select(ControlActionRecord).order_by(
            ControlActionRecord.created_at.desc()
        ).limit(limit)
        if incident_id:
            statement = statement.where(ControlActionRecord.incident_id == incident_id)
        with Session(self.engine) as session:
            return [record.as_dict() for record in session.scalars(statement)]

    def save_audit(
        self,
        *,
        audit_id: str,
        request_id: str,
        event_type: str,
        entity_type: str,
        entity_id: str,
        details: dict | None = None,
        created_at: datetime | None = None,
    ) -> dict:
        record = AuditRecord(
            audit_id=audit_id,
            request_id=request_id,
            event_type=event_type,
            entity_type=entity_type,
            entity_id=entity_id,
            details_json=json.dumps(details or {}, sort_keys=True),
            created_at=created_at or datetime.now(timezone.utc),
        )
        with Session(self.engine) as session:
            session.add(record)
            session.commit()
            return record.as_dict()

    def list_audit(
        self,
        *,
        request_id: str | None = None,
        entity_id: str | None = None,
        event_type: str | None = None,
        limit: int = 500,
    ) -> list[dict]:
        statement = select(AuditRecord).order_by(AuditRecord.created_at.desc()).limit(limit)
        if request_id:
            statement = statement.where(AuditRecord.request_id == request_id)
        if entity_id:
            statement = statement.where(AuditRecord.entity_id == entity_id)
        if event_type:
            statement = statement.where(AuditRecord.event_type == event_type)
        with Session(self.engine) as session:
            return [record.as_dict() for record in session.scalars(statement)]

    def save_learning_case(self, case: BypassCase, candidate: CandidatePolicy) -> dict:
        record = LearningCaseRecord(
            case_id=case.case_id,
            incident_id=case.incident_id,
            family=case.family,
            weakness=case.weakness.value,
            case_json=_json(case),
            candidate_json=_json(candidate),
            created_at=case.created_at,
        )
        with Session(self.engine) as session:
            session.add(record)
            session.commit()
            return record.as_dict()

    def get_learning_case(self, case_id: str) -> dict | None:
        with Session(self.engine) as session:
            record = session.get(LearningCaseRecord, case_id)
            if not record:
                return None
            data = record.as_dict()
            attempts = session.scalars(
                select(ValidationAttemptRecord)
                .where(ValidationAttemptRecord.case_id == case_id)
                .order_by(ValidationAttemptRecord.created_at.desc())
            ).all()
            data["validation_history"] = [attempt.as_dict() for attempt in attempts]
            revisions = session.scalars(
                select(CandidateRevisionRecord)
                .where(CandidateRevisionRecord.case_id == case_id)
                .order_by(CandidateRevisionRecord.created_at.desc())
            ).all()
            data["revisions"] = [rev.as_dict() for rev in revisions]
            return data

    def get_learning_case_by_incident(self, incident_id: str) -> dict | None:
        with Session(self.engine) as session:
            record = session.scalar(
                select(LearningCaseRecord).where(LearningCaseRecord.incident_id == incident_id)
            )
            return self.get_learning_case(record.case_id) if record else None

    def save_validation(self, case_id: str, evidence: ValidationEvidence) -> dict:
        with Session(self.engine) as session:
            record = session.get(LearningCaseRecord, case_id)
            if record is None:
                raise LookupError("Learning case not found")
            if json.loads(record.candidate_json)["candidate_id"] != evidence.candidate_id:
                raise ValueError("Candidate changed during testing")
            record.validation_json = _json(evidence)
            attempt = ValidationAttemptRecord(
                attempt_id=evidence.validation_id,
                case_id=case_id,
                candidate_id=evidence.candidate_id,
                status=evidence.status.value,
                evidence_json=_json(evidence),
                created_at=evidence.created_at,
            )
            session.add(attempt)
            session.commit()
            return self.get_learning_case(case_id) or record.as_dict()

    def list_validation_attempts(self, case_id: str) -> list[dict]:
        with Session(self.engine) as session:
            statement = (
                select(ValidationAttemptRecord)
                .where(ValidationAttemptRecord.case_id == case_id)
                .order_by(ValidationAttemptRecord.created_at.desc())
            )
            return [attempt.as_dict() for attempt in session.scalars(statement)]

    def revise_candidate(
        self,
        case_id: str,
        *,
        actions: list[str] | None = None,
        severities: list[str] | None = None,
        rationale: str | None = None,
        operator: str = "operator",
    ) -> dict:
        with Session(self.engine) as session:
            record = session.get(LearningCaseRecord, case_id)
            if record is None:
                raise LookupError("Learning case not found")
            candidate_dict = json.loads(record.candidate_json)
            if candidate_dict["status"] != "inactive_pending_validation":
                raise ValueError("Only pending candidates can be revised")
            existing_revs = session.scalars(
                select(CandidateRevisionRecord).where(CandidateRevisionRecord.case_id == case_id)
            ).all()
            rev_num = len(existing_revs) + 1
            if actions is not None:
                candidate_dict["actions"] = actions
            if severities is not None:
                candidate_dict["severities"] = severities
            if rationale is not None:
                candidate_dict["rationale"] = rationale
            candidate_dict["candidate_id"] = f"CAND-{uuid4().hex[:12].upper()}"
            candidate_dict["status"] = "inactive_pending_validation"
            candidate_dict["revision"] = rev_num
            updated_json = json.dumps(candidate_dict, sort_keys=True)
            record.candidate_json = updated_json
            record.validation_json = None
            rev_record = CandidateRevisionRecord(
                revision_id=f"REV-{uuid4().hex[:12].upper()}",
                case_id=case_id,
                revision_number=rev_num,
                candidate_json=updated_json,
                operator=operator,
                rationale=rationale or "Candidate policy revised by operator",
                created_at=datetime.now(timezone.utc),
            )
            session.add(rev_record)
            session.commit()
            return self.get_learning_case(case_id) or record.as_dict()

    def list_candidate_revisions(self, case_id: str) -> list[dict]:
        with Session(self.engine) as session:
            statement = (
                select(CandidateRevisionRecord)
                .where(CandidateRevisionRecord.case_id == case_id)
                .order_by(CandidateRevisionRecord.created_at.desc())
            )
            return [rev.as_dict() for rev in session.scalars(statement)]

    def save_mtd_rotation(self, audit: MTDRotationAudit) -> dict:
        record = MTDRotationRecord(
            rotation_id=audit.rotation_id,
            severity=audit.severity.value,
            audit_json=_json(audit),
            created_at=audit.created_at,
        )
        with Session(self.engine) as session:
            session.add(record)
            session.commit()
            return record.as_dict()

    def list_learning_cases(
        self,
        *,
        family: str | None = None,
        weakness: str | None = None,
        limit: int = 100,
    ) -> list[dict]:
        statement = select(LearningCaseRecord).order_by(
            LearningCaseRecord.created_at.desc()
        ).limit(limit)
        if family:
            statement = statement.where(LearningCaseRecord.family == family)
        if weakness:
            statement = statement.where(LearningCaseRecord.weakness == weakness)
        with Session(self.engine) as session:
            return [record.as_dict() for record in session.scalars(statement)]

    def list_scenarios(
        self,
        *,
        family: str | None = None,
        outcome: str | None = None,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        limit: int = 100,
    ) -> list[dict]:
        statement = select(ScenarioRunRecord).order_by(
            ScenarioRunRecord.created_at.desc()
        ).limit(limit)
        if family:
            statement = statement.where(ScenarioRunRecord.family == family)
        if outcome:
            statement = statement.where(ScenarioRunRecord.outcome == outcome)
        if start_time:
            st = datetime.fromisoformat(start_time) if isinstance(start_time, str) else start_time
            statement = statement.where(ScenarioRunRecord.created_at >= st)
        if end_time:
            et = datetime.fromisoformat(end_time) if isinstance(end_time, str) else end_time
            statement = statement.where(ScenarioRunRecord.created_at <= et)
        with Session(self.engine) as session:
            return [record.as_dict() for record in session.scalars(statement)]

    def list_mtd_rotations(self, limit: int | None = 100) -> list[dict]:
        statement = select(MTDRotationRecord).order_by(
            MTDRotationRecord.created_at.desc()
        ).limit(limit)
        with Session(self.engine) as session:
            return [record.as_dict() for record in session.scalars(statement)]

    def mtd_rotations_for_incident(self, incident_id: str) -> list[dict]:
        return [
            rotation
            for rotation in self.list_mtd_rotations(limit=None)
            if rotation.get("trigger") == incident_id
        ]

    def activate_candidate(self, case_id: str, operator: str) -> dict:
        """Create an immutable lab-only version after validation has passed."""
        with Session(self.engine) as session:
            case = session.get(LearningCaseRecord, case_id)
            if case is None:
                raise LookupError("Learning case not found")
            if not case.validation_json:
                raise ValueError("Candidate has no validation evidence")
            validation = json.loads(case.validation_json)
            if validation.get("status") != "passed":
                raise ValueError("Only a passed candidate can be activated")
            candidate = json.loads(case.candidate_json)
            comparison = validation.get("comparison", {})
            if (validation.get("candidate_id") != candidate["candidate_id"]
                    or not comparison.get("outage_reproduced")
                    or comparison.get("candidate_actions") != candidate["actions"]):
                raise ValueError("Run automated comparison for the current candidate before activation")
            if candidate.get("status") != "inactive_pending_validation":
                raise ValueError("This candidate policy is already active for this learning case")
            existing_versions = session.scalars(
                select(PolicyVersionRecord.version).where(
                    PolicyVersionRecord.policy_id == candidate["proposed_policy_id"]
                )
            ).all()
            target_version = int(candidate["proposed_version"])
            if existing_versions:
                target_version = max(target_version, max(existing_versions) + 1)
            record_id = f"{candidate['proposed_policy_id']}:{target_version}"
            active = session.scalars(
                select(PolicyVersionRecord).where(
                    PolicyVersionRecord.family == candidate["family"],
                    PolicyVersionRecord.status == "active_lab",
                )
            ).all()
            # A new severity-specific policy must not retire rules for a different severity.
            active = [item for item in active if set(item.as_dict()["severities"]) & set(candidate["severities"])]
            current = active[0] if active else None
            if current and (
                current.policy_id, current.version
            ) != (candidate["base_policy_id"], candidate["base_version"]):
                raise ValueError("The active policy changed since validation")
            if not current and candidate["base_policy_id"].startswith("PB-ADAPT-"):
                raise ValueError("The baseline was rolled back")
            for previous in active:
                payload = previous.as_dict()
                payload["status"] = "superseded"
                previous.status = "superseded"
                previous.policy_json = json.dumps(payload, sort_keys=True)
                prev_case_id = payload.get("source_case_id")
                if prev_case_id:
                    prev_case = session.get(LearningCaseRecord, prev_case_id)
                    if prev_case is not None:
                        prev_cand = json.loads(prev_case.candidate_json)
                        prev_cand["status"] = "superseded"
                        prev_case.candidate_json = json.dumps(prev_cand, sort_keys=True)
            policy = {
                "id": candidate["proposed_policy_id"],
                "version": target_version,
                "families": [candidate["family"]],
                "severities": candidate["severities"],
                "actions": candidate["actions"],
                "status": "active_lab",
                "previous_record": current.record_id if current else None,
                "source_case_id": case_id,
                "operator": operator,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            candidate["proposed_version"] = target_version
            candidate["status"] = "active"
            case.candidate_json = json.dumps(candidate, sort_keys=True)
            record = PolicyVersionRecord(
                record_id=record_id,
                policy_id=policy["id"],
                version=policy["version"],
                family=candidate["family"],
                status="active_lab",
                policy_json=json.dumps(policy, sort_keys=True),
                operator=operator,
                created_at=datetime.now(timezone.utc),
            )
            session.add(record)
            session.commit()
            return policy

    def active_policies(self) -> list[dict]:
        with Session(self.engine) as session:
            records = session.scalars(
                select(PolicyVersionRecord).where(PolicyVersionRecord.status == "active_lab")
            )
            policies = [record.as_dict() for record in records]
        for policy in policies:
            policy["status"] = "active"
        return policies

    def list_policy_versions(
        self,
        *,
        status: str | None = None,
        family: str | None = None,
        limit: int | None = 100,
    ) -> list[dict]:
        statement = select(PolicyVersionRecord).order_by(
            PolicyVersionRecord.created_at.desc()
        ).limit(limit)
        if status:
            statement = statement.where(PolicyVersionRecord.status == status)
        if family:
            statement = statement.where(PolicyVersionRecord.family == family)
        with Session(self.engine) as session:
            return [record.as_dict() for record in session.scalars(statement)]

    def rollback_policy(self, policy_id: str, operator: str, version: int | None = None) -> dict:
        """Restore the preceding version or the configured baseline."""
        with Session(self.engine) as session:
            query = select(PolicyVersionRecord).where(
                PolicyVersionRecord.policy_id == policy_id,
                PolicyVersionRecord.status == "active_lab",
            )
            if version is not None:
                query = query.where(PolicyVersionRecord.version == version)
            record = session.scalar(query.order_by(PolicyVersionRecord.version.desc()))
            if record is None:
                raise LookupError("Active lab policy not found")
            policy = record.as_dict()
            policy.update(
                {
                    "status": "rolled_back",
                    "rollback_operator": operator,
                    "rolled_back_at": datetime.now(timezone.utc).isoformat(),
                }
            )
            record.status = "rolled_back"
            record.policy_json = json.dumps(policy, sort_keys=True)
            if policy.get("previous_record"):
                prior = session.get(PolicyVersionRecord, policy["previous_record"])
                if prior and prior.status == "superseded":
                    previous = prior.as_dict()
                    previous["status"] = prior.status = "active_lab"
                    prior.policy_json = json.dumps(previous, sort_keys=True)
                    prior_case = session.get(LearningCaseRecord, previous["source_case_id"])
                    if prior_case:
                        restored = json.loads(prior_case.candidate_json)
                        restored["status"] = "active"
                        prior_case.candidate_json = json.dumps(restored, sort_keys=True)
            source_case_id = policy.get("source_case_id")
            if source_case_id:
                source_case = session.get(LearningCaseRecord, source_case_id)
                if source_case is not None:
                    cand = json.loads(source_case.candidate_json)
                    cand["status"] = "rolled_back"
                    source_case.candidate_json = json.dumps(cand, sort_keys=True)
            session.commit()
            return policy

    def preview_retention_prune(
        self,
        incident_repo,
        *,
        cutoff_date: datetime,
    ) -> dict:
        from sqlalchemy import func
        with Session(self.engine) as session:
            counts = {
                "incidents": incident_repo.count_before(cutoff_date, session=session),
                "scenario_runs": session.scalar(
                    select(func.count(ScenarioRunRecord.scenario_id)).where(ScenarioRunRecord.created_at < cutoff_date)
                ) or 0,
                "learning_cases": session.scalar(
                    select(func.count(LearningCaseRecord.case_id)).where(LearningCaseRecord.created_at < cutoff_date)
                ) or 0,
                "mtd_rotations": session.scalar(
                    select(func.count(MTDRotationRecord.rotation_id)).where(MTDRotationRecord.created_at < cutoff_date)
                ) or 0,
                "control_actions": session.scalar(
                    select(func.count(ControlActionRecord.action_id)).where(ControlActionRecord.created_at < cutoff_date)
                ) or 0,
                "validation_attempts": session.scalar(
                    select(func.count(ValidationAttemptRecord.attempt_id)).where(ValidationAttemptRecord.created_at < cutoff_date)
                ) or 0,
                "audit_records": session.scalar(
                    select(func.count(AuditRecord.audit_id)).where(AuditRecord.created_at < cutoff_date)
                ) or 0,
                "honeypot_events": session.scalar(
                    select(func.count(HoneypotEventRecord.event_id)).where(HoneypotEventRecord.created_at < cutoff_date)
                ) or 0,
            }
        total = sum(counts.values())
        return {
            "cutoff": cutoff_date.isoformat(),
            "records_to_prune": counts,
            "total_prunable": total,
        }

    def prune_retention(
        self,
        incident_repo,
        *,
        cutoff_date: datetime,
        operator: str,
        confirmation: str,
        reason: str = "Automated data retention policy enforcement",
    ) -> dict:
        if confirmation != "CONFIRM_PRUNE_RECORDS":
            raise ValueError("Explicit confirmation string 'CONFIRM_PRUNE_RECORDS' required for pruning")

        from sqlalchemy import delete
        with Session(self.engine) as session:
            deleted_actions = session.execute(
                delete(ControlActionRecord).where(ControlActionRecord.created_at < cutoff_date)
            ).rowcount
            deleted_val_attempts = session.execute(
                delete(ValidationAttemptRecord).where(ValidationAttemptRecord.created_at < cutoff_date)
            ).rowcount
            deleted_learning = session.execute(
                delete(LearningCaseRecord).where(LearningCaseRecord.created_at < cutoff_date)
            ).rowcount
            deleted_scenarios = session.execute(
                delete(ScenarioRunRecord).where(ScenarioRunRecord.created_at < cutoff_date)
            ).rowcount
            deleted_mtd = session.execute(
                delete(MTDRotationRecord).where(MTDRotationRecord.created_at < cutoff_date)
            ).rowcount
            deleted_audit = session.execute(
                delete(AuditRecord).where(AuditRecord.created_at < cutoff_date)
            ).rowcount
            deleted_honeypot = session.execute(
                delete(HoneypotEventRecord).where(HoneypotEventRecord.created_at < cutoff_date)
            ).rowcount
            deleted_incidents = incident_repo.prune_before(cutoff_date, session=session)
            session.commit()

        deleted_counts = {
            "incidents": deleted_incidents,
            "scenario_runs": deleted_scenarios,
            "learning_cases": deleted_learning,
            "mtd_rotations": deleted_mtd,
            "control_actions": deleted_actions,
            "validation_attempts": deleted_val_attempts,
            "audit_records": deleted_audit,
            "honeypot_events": deleted_honeypot,
        }
        total_deleted = sum(deleted_counts.values())

        self.save_audit(
            audit_id=f"AUD-{uuid4().hex[:12].upper()}",
            request_id="PRUNE-OP",
            event_type="retention_pruned",
            entity_type="system",
            entity_id="retention_policy",
            details={
                "operator": operator,
                "cutoff": cutoff_date.isoformat(),
                "reason": reason,
                "deleted_counts": deleted_counts,
                "total_deleted": total_deleted,
            },
        )

        return {
            "pruned": True,
            "cutoff": cutoff_date.isoformat(),
            "operator": operator,
            "reason": reason,
            "deleted_counts": deleted_counts,
            "total_deleted": total_deleted,
        }

    def save_model_feedback(
        self,
        *,
        incident_id: str,
        scenario_id: str | None,
        true_family: str,
        original_family: str,
        original_confidence: float,
        adapted_confidence: float,
        benign_cases_tested: int,
        benign_false_positives: int,
        features: dict[str, float | int],
        source: str,
        reason: str,
        operator: str = "self_learning",
        status: str = "active",
    ) -> dict:
        record = ModelFeedbackRecord(
            sample_id=f"MFB-{uuid4().hex[:12].upper()}",
            incident_id=incident_id,
            scenario_id=scenario_id,
            true_family=true_family,
            original_family=original_family,
            original_confidence=original_confidence,
            adapted_confidence=adapted_confidence,
            benign_cases_tested=benign_cases_tested,
            benign_false_positives=benign_false_positives,
            features_json=json.dumps(features, sort_keys=True),
            source=source,
            reason=reason,
            status=status,
            operator=operator,
            created_at=datetime.now(timezone.utc),
        )
        with Session(self.engine) as session:
            session.add(record)
            session.commit()
            session.refresh(record)
            return record.as_dict()

    def list_model_feedback(
        self, *, status: str | None = None, limit: int = 500
    ) -> list[dict]:
        statement = (
            select(ModelFeedbackRecord)
            .order_by(ModelFeedbackRecord.created_at.desc())
            .limit(limit)
        )
        if status:
            statement = statement.where(ModelFeedbackRecord.status == status)
        with Session(self.engine) as session:
            return [record.as_dict() for record in session.scalars(statement)]

    def rollback_model_feedback(self, sample_id: str, operator: str = "operator") -> dict:
        with Session(self.engine) as session:
            record = session.get(ModelFeedbackRecord, sample_id)
            if not record:
                raise LookupError(f"Model feedback sample not found: {sample_id}")
            record.status = "rolled_back"
            record.operator = operator
            session.commit()
            session.refresh(record)
            return record.as_dict()

    def save_honeypot_event(
        self,
        *,
        request_type: str,
        zone_served: str,
        resource: str,
        presented_alias: str,
        alias_status: str,
        auth_status: str,
        detected_family: str,
        confidence: float,
        payload_excerpt: str,
        canary_token: str | None,
        decoy_records_served: int,
        internal_protected: bool,
        mtd_rotation_id: str | None,
        learned_sample_id: str | None,
        trap_reason: str,
    ) -> dict:
        record = HoneypotEventRecord(
            event_id=f"HPE-{uuid4().hex[:12].upper()}",
            request_type=request_type,
            zone_served=zone_served,
            resource=resource,
            presented_alias=presented_alias[:128],
            alias_status=alias_status,
            auth_status=auth_status,
            detected_family=detected_family,
            confidence=confidence,
            payload_excerpt=payload_excerpt,
            canary_token=canary_token,
            decoy_records_served=decoy_records_served,
            internal_protected=internal_protected,
            mtd_rotation_id=mtd_rotation_id,
            learned_sample_id=learned_sample_id,
            trap_reason=trap_reason,
            created_at=datetime.now(timezone.utc),
        )
        with Session(self.engine) as session:
            session.add(record)
            session.commit()
            session.refresh(record)
            return record.as_dict()

    def list_honeypot_events(
        self, *, zone: str | None = None, limit: int = 100
    ) -> list[dict]:
        statement = (
            select(HoneypotEventRecord)
            .order_by(HoneypotEventRecord.created_at.desc())
            .limit(limit)
        )
        if zone:
            statement = statement.where(HoneypotEventRecord.zone_served == zone)
        with Session(self.engine) as session:
            return [record.as_dict() for record in session.scalars(statement)]

    def summarize_honeypot_events(self, limit: int = 500) -> dict:
        events = self.list_honeypot_events(limit=limit)
        trapped = [e for e in events if e["zone_served"] == "external_honeypot"]
        internal = [e for e in events if e["zone_served"] == "internal_system"]
        unauthorized_exposures = sum(
            1 for e in events if not e.get("internal_protected", True)
        )
        by_family: dict[str, int] = {}
        by_resource: dict[str, int] = {}
        for event in trapped:
            fam = event["detected_family"]
            res = event["resource"]
            by_family[fam] = by_family.get(fam, 0) + 1
            by_resource[res] = by_resource.get(res, 0) + 1
        return {
            "total_requests": len(events),
            "internal_authorized_count": len(internal),
            "honeypot_trapped_count": len(trapped),
            "decoy_records_served_total": sum(int(e["decoy_records_served"]) for e in trapped),
            "unique_canaries_issued": len({e["canary_token"] for e in trapped if e.get("canary_token")}),
            "auto_learned_from_traps": sum(1 for e in trapped if e.get("learned_sample_id")),
            "unauthorized_internal_exposures": unauthorized_exposures,
            "by_family": by_family,
            "by_resource": by_resource,
        }
