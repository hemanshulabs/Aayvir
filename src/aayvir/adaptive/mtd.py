"""In-memory demo alias rotation; stable identity never appears in audit output."""

from datetime import datetime, timezone
from uuid import uuid4

from pydantic import BaseModel, Field

from aayvir.core.domain import Severity


class MTDRotationAudit(BaseModel):
    rotation_id: str = Field(default_factory=lambda: f"MTD-{uuid4().hex[:12].upper()}")
    trigger: str
    severity: Severity
    old_alias: str
    new_alias: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AliasMapper:
    def __init__(self, stable_identity: str, alias_prefix: str = "ext-") -> None:
        self.__stable_identity = stable_identity
        self.alias_prefix = alias_prefix
        self.current_alias = f"{alias_prefix}{uuid4().hex[:8]}"

    def rotate(self) -> tuple[str, str]:
        old = self.current_alias
        self.current_alias = f"{self.alias_prefix}{uuid4().hex[:8]}"
        return old, self.current_alias

    def rotate_for_risk(
        self, severity: Severity, trigger: str, rotate_on: set[str]
    ) -> MTDRotationAudit | None:
        if severity.value not in rotate_on:
            return None
        old_alias, new_alias = self.rotate()
        return MTDRotationAudit(
            trigger=trigger,
            severity=severity,
            old_alias=old_alias,
            new_alias=new_alias,
        )

    def resolve_for_trusted_service(self, alias: str) -> str:
        if alias != self.current_alias:
            raise LookupError("Alias is retired or unknown")
        return self.__stable_identity
