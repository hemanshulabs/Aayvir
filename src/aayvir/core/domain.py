"""Shared domain values used across detection and response modules."""

from datetime import datetime, timezone
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, Field


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Outcome(StrEnum):
    BLOCKED = "blocked"
    BYPASSED = "bypassed"
    OBSERVED = "observed"


class SecurityEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: f"EVT-{uuid4().hex[:12].upper()}")
    family: str
    features: dict[str, float | int | str]
    confidence: float = Field(ge=0, le=1)
    severity: Severity
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    simulated: bool = True


class IncidentResult(BaseModel):
    incident_id: str = Field(default_factory=lambda: f"INC-{uuid4().hex[:12].upper()}")
    event: SecurityEvent
    policy_id: str
    policy_version: int
    actions: list[str]
    outcome: Outcome
    reason: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
