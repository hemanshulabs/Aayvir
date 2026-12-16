"""Trusted alias rotation; stable identity never appears in audit output."""

from datetime import datetime, timezone
from uuid import uuid4

from pydantic import BaseModel, Field

from aayvir.core.domain import Severity
from aayvir.storage.incidents import Base
from sqlalchemy import String, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, Mapped, mapped_column


class IdentityMapping(Base):
    __tablename__ = "trusted_identity_mapping"

    slot: Mapped[int] = mapped_column(primary_key=True)
    identity: Mapped[str] = mapped_column(String(128))
    alias: Mapped[str] = mapped_column(String(128))



class MTDRotationAudit(BaseModel):
    rotation_id: str = Field(default_factory=lambda: f"MTD-{uuid4().hex[:12].upper()}")
    trigger: str
    severity: Severity
    old_alias: str
    new_alias: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AliasMapper:
    def __init__(self, stable_identity: str, alias_prefix: str = "ext-", engine=None) -> None:
        self.__stable_identity = stable_identity
        self.alias_prefix = alias_prefix
        self._engine = engine
        self._alias = f"{alias_prefix}{uuid4().hex[:16]}"
        if engine is not None:
            with Session(engine) as session:
                if session.get(IdentityMapping, 1) is None:
                    session.add(IdentityMapping(slot=1, identity=stable_identity, alias=self._alias))
                    try:
                        session.commit()
                    except IntegrityError:
                        session.rollback()
                self.__stable_identity = session.get(IdentityMapping, 1).identity

    @property
    def current_alias(self):
        if self._engine is None:
            return self._alias
        with Session(self._engine) as session:
            return session.get(IdentityMapping, 1).alias

    def rotate(self) -> tuple[str, str]:
        new = f"{self.alias_prefix}{uuid4().hex[:16]}"
        if self._engine is None:
            old, self._alias = self._alias, new
            return old, new
        for _ in range(5):
            old = self.current_alias
            with Session(self._engine) as session:
                changed = session.execute(update(IdentityMapping).where(
                    IdentityMapping.slot == 1, IdentityMapping.alias == old
                ).values(alias=new)).rowcount
                session.commit()
            if changed:
                return old, new
        raise RuntimeError("Concurrent rotation conflict")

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
