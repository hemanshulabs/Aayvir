"""Structured records for controlled bypass analysis."""

from pydantic import BaseModel


class BypassCase(BaseModel):
    incident_id: str
    family: str
    policy_id: str
    policy_version: int
    weakness: str
    evidence: dict[str, str | float | int]
