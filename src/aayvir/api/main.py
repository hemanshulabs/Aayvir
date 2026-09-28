"""FastAPI entry point with health checks and safety emergency controls."""

from typing import Any
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from aayvir.core.safety import EmergencyStopAuditEntry, emergency_stop_manager

app = FastAPI(
    title="AAYVIR",
    version="0.1.0",
    description="Adaptive AI-Based Vulnerability and Intrusion Response (Simulation-First Prototype)",
)


class StopRequest(BaseModel):
    reason: str = Field(min_length=3, description="Operational reason for triggering emergency stop")
    operator: str = Field(default="api_user", description="Operator identity initiating the stop")
    details: dict[str, Any] = Field(default_factory=dict)


class ResumeRequest(BaseModel):
    reason: str = Field(min_length=3, description="Operational reason for resuming operations")
    operator: str = Field(default="api_user", description="Operator identity authorizing resumption")
    details: dict[str, Any] = Field(default_factory=dict)


@app.get("/health")
def health() -> dict[str, Any]:
    """Health check reflecting runtime mode and emergency stop status."""
    status = emergency_stop_manager.get_status()
    return {
        "status": "ok",
        "mode": "simulation-only",
        "emergency_stop": status["engaged"],
        "safety_status": status["status_label"],
    }


@app.get("/api/safety/status")
def get_safety_status() -> dict[str, Any]:
    """Expose the visible status of the global emergency stop."""
    return emergency_stop_manager.get_status()


@app.post("/api/safety/emergency-stop", response_model=EmergencyStopAuditEntry)
def engage_emergency_stop(req: StopRequest) -> EmergencyStopAuditEntry:
    """Trigger global emergency stop to immediately block scenario execution."""
    return emergency_stop_manager.engage(
        reason=req.reason,
        operator=req.operator,
        details=req.details,
    )


@app.post("/api/safety/resume", response_model=EmergencyStopAuditEntry)
def resume_operations(req: ResumeRequest) -> EmergencyStopAuditEntry:
    """Disengage emergency stop and resume normal operational mode."""
    if not emergency_stop_manager.is_engaged():
        raise HTTPException(status_code=400, detail="Emergency stop is not currently engaged.")
    return emergency_stop_manager.disengage(
        reason=req.reason,
        operator=req.operator,
        details=req.details,
    )


@app.get("/api/safety/audit", response_model=list[EmergencyStopAuditEntry])
def get_safety_audit(limit: int = 50) -> list[EmergencyStopAuditEntry]:
    """Return audit log of safety stop and resume events."""
    return emergency_stop_manager.get_audit_log(limit=limit)
