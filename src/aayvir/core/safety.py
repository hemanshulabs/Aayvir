"""Global emergency stop management, visible status, and audit trail."""

from datetime import datetime, timezone
import threading
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from aayvir.core.logging import get_logger

logger = get_logger("safety.emergency_stop")


class EmergencyStopAuditEntry(BaseModel):
    """Immutable audit record for emergency stop activation or deactivation."""
    entry_id: str = Field(default_factory=lambda: f"ESTOP-{uuid4().hex[:10].upper()}")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    action: str  # "ENGAGED" or "DISENGAGED"
    reason: str
    operator: str = "system"
    details: dict[str, Any] = Field(default_factory=dict)


class EmergencyStopManager:
    """Thread-safe global emergency stop coordinator with an audit log."""

    def __init__(self, initial_engaged: bool = False):
        self._lock = threading.Lock()
        self._is_engaged: bool = initial_engaged
        self._last_transition: datetime = datetime.now(timezone.utc)
        self._last_reason: str = "Initial system startup"
        self._last_operator: str = "system"
        self._audit_history: list[EmergencyStopAuditEntry] = []

        if initial_engaged:
            entry = EmergencyStopAuditEntry(
                action="ENGAGED",
                reason="Default configuration start in stopped state",
                operator="system",
            )
            self._audit_history.append(entry)

    def is_engaged(self) -> bool:
        """Check if global emergency stop is currently active."""
        with self._lock:
            return self._is_engaged

    def engage(
        self,
        reason: str,
        operator: str = "system",
        details: dict[str, Any] | None = None,
    ) -> EmergencyStopAuditEntry:
        """Activate global emergency stop, halting all scenarios and publishing."""
        with self._lock:
            self._is_engaged = True
            self._last_transition = datetime.now(timezone.utc)
            self._last_reason = reason
            self._last_operator = operator
            entry = EmergencyStopAuditEntry(
                action="ENGAGED",
                reason=reason,
                operator=operator,
                details=details or {},
            )
            self._audit_history.append(entry)

        logger.critical(
            "GLOBAL EMERGENCY STOP ENGAGED",
            extra={
                "audit_entry_id": entry.entry_id,
                "operator": operator,
                "reason": reason,
            },
        )
        return entry

    def disengage(
        self,
        reason: str,
        operator: str = "system",
        details: dict[str, Any] | None = None,
    ) -> EmergencyStopAuditEntry:
        """Deactivate global emergency stop and return system to operational armed state."""
        with self._lock:
            self._is_engaged = False
            self._last_transition = datetime.now(timezone.utc)
            self._last_reason = reason
            self._last_operator = operator
            entry = EmergencyStopAuditEntry(
                action="DISENGAGED",
                reason=reason,
                operator=operator,
                details=details or {},
            )
            self._audit_history.append(entry)

        logger.warning(
            "GLOBAL EMERGENCY STOP DISENGAGED - SYSTEM RESUMED",
            extra={
                "audit_entry_id": entry.entry_id,
                "operator": operator,
                "reason": reason,
            },
        )
        return entry

    def get_status(self) -> dict[str, Any]:
        """Return the current emergency stop status and last state transition."""
        with self._lock:
            return {
                "engaged": self._is_engaged,
                "status_label": "HALTED" if self._is_engaged else "OPERATIONAL",
                "last_transition": self._last_transition.isoformat(),
                "last_reason": self._last_reason,
                "last_operator": self._last_operator,
                "total_audit_records": len(self._audit_history),
            }

    def get_audit_log(self, limit: int = 50) -> list[EmergencyStopAuditEntry]:
        """Return the audit log entries in reverse chronological order."""
        with self._lock:
            return list(reversed(self._audit_history[-limit:]))


# Global singleton instance
emergency_stop_manager = EmergencyStopManager()


class DispatchWindow:
    """Bound scenario volume across single, replay and batch requests per API process."""

    def __init__(self):
        from collections import deque
        self._admitted = deque()
        self._lock = threading.Lock()

    def admit(self, count, limit, now):
        with self._lock:
            while self._admitted and now - self._admitted[0] >= 60:
                self._admitted.popleft()
            if len(self._admitted) + count > limit:
                return False
            self._admitted.extend([now] * count)
            return True
