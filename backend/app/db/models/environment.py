"""Environment Persistence Model.
Phase 5 - Persistent Banking Assessment Platform
"""

import uuid
from enum import Enum
from datetime import datetime, timezone
from typing import List, Optional, TYPE_CHECKING
from sqlalchemy import String, Text, DateTime, Uuid, ForeignKey, UniqueConstraint, Index
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

if TYPE_CHECKING:
    from app.db.models.organization import Organization
    from app.db.models.banking_system import BankingSystem


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(timezone.utc)


class EnvironmentType(str, Enum):
    """Normalized banking deployment environment types."""
    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"
    DISASTER_RECOVERY = "disaster_recovery"
    OTHER = "other"


class Environment(Base):
    """
    Represents an operational tier within a banking organization (e.g., Production, Staging, DR).
    """
    __tablename__ = "environments"
    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_environment_org_name"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("organizations.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )
    environment_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default=EnvironmentType.PRODUCTION.value,
    )
    description: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    # Relationships
    organization: Mapped["Organization"] = relationship(
        "Organization",
        back_populates="environments",
    )
    banking_systems: Mapped[List["BankingSystem"]] = relationship(
        "BankingSystem",
        back_populates="environment",
        cascade="save-update, merge",
    )

    def __repr__(self) -> str:
        return f"<Environment id={self.id} org_id={self.organization_id} name={self.name!r} type={self.environment_type!r}>"

