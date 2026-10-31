"""Banking System Persistence Model.
Phase 5 - Persistent Banking Assessment Platform
"""

import uuid
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any, TYPE_CHECKING
from sqlalchemy import (
    String,
    Text,
    Boolean,
    DateTime,
    Uuid,
    ForeignKey,
    JSON,
    UniqueConstraint,
    Index,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

if TYPE_CHECKING:
    from app.db.models.environment import Environment
    from app.db.models.assessment import Assessment
    from app.db.models.remediation import RemediationPlan


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(timezone.utc)


class BankingSystem(Base):
    """
    Represents a mission-critical banking system or architectural component
    (e.g., Core Banking, UPI Switch, Payment Gateway, ATM Processing, KYC Vault).
    """
    __tablename__ = "banking_systems"
    __table_args__ = (
        UniqueConstraint("environment_id", "name", name="uq_banking_system_env_name"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    environment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("environments.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )
    system_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )
    description: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True,
    )
    criticality: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="HIGH",
    )
    data_sensitivity: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="CONFIDENTIAL",
    )
    retention_lifetime: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="LONG",
    )
    network_exposure: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="INTERNAL",
    )
    migration_effort: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="HIGH",
    )
    latency_sensitivity: Mapped[Optional[str]] = mapped_column(
        String(50),
        nullable=True,
        default="STANDARD",
    )
    active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )

    # Technical & Scanner Metadata (mapped to SQL column "metadata")
    system_metadata: Mapped[Dict[str, Any]] = mapped_column(
        "metadata",
        JSON,
        default=dict,
        nullable=False,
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
    environment: Mapped["Environment"] = relationship(
        "Environment",
        back_populates="banking_systems",
    )
    assessments: Mapped[List["Assessment"]] = relationship(
        "Assessment",
        back_populates="banking_system",
        cascade="save-update, merge",
    )
    remediation_plans: Mapped[List["RemediationPlan"]] = relationship(
        "RemediationPlan",
        back_populates="banking_system",
        cascade="save-update, merge",
    )

    def __repr__(self) -> str:
        return f"<BankingSystem id={self.id} name={self.name!r} type={self.system_type!r} criticality={self.criticality!r}>"
