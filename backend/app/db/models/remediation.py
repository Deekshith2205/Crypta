"""Remediation Plan & Action Persistence Models.
Phase 5 - Persistent Banking Assessment Platform
"""

import uuid
from enum import Enum
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any, TYPE_CHECKING
from sqlalchemy import (
    String,
    Text,
    DateTime,
    Uuid,
    ForeignKey,
    JSON,
    Index,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

if TYPE_CHECKING:
    from app.db.models.banking_system import BankingSystem
    from app.db.models.assessment import Assessment


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(timezone.utc)


class RemediationPlanStatus(str, Enum):
    """Lifecycle statuses for remediation and migration plans."""
    DRAFT = "DRAFT"
    APPROVED = "APPROVED"
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETED = "COMPLETED"
    CANCELLED = "CANCELLED"


class RemediationActionStatus(str, Enum):
    """Execution statuses for individual remediation tasks."""
    PENDING = "PENDING"
    IN_PROGRESS = "IN_PROGRESS"
    VALIDATED = "VALIDATED"
    COMPLETED = "COMPLETED"
    BLOCKED = "BLOCKED"


class RemediationPlan(Base):
    """
    Represents an actionable Post-Quantum Cryptographic (PQC) or classical remediation plan
    for a BankingSystem, optionally pinned to a historical Assessment baseline.
    """
    __tablename__ = "remediation_plans"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    banking_system_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("banking_systems.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    assessment_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assessments.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    status: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default=RemediationPlanStatus.DRAFT.value,
    )
    priority: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="P1",
    )
    title: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )
    description: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True,
    )
    target_state: Mapped[Optional[Dict[str, Any]]] = mapped_column(
        JSON,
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
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Relationships
    banking_system: Mapped["BankingSystem"] = relationship(
        "BankingSystem",
        back_populates="remediation_plans",
    )
    assessment: Mapped[Optional["Assessment"]] = relationship(
        "Assessment",
        back_populates="remediation_plans",
    )
    actions: Mapped[List["RemediationAction"]] = relationship(
        "RemediationAction",
        back_populates="remediation_plan",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return f"<RemediationPlan id={self.id} title={self.title!r} status={self.status!r} priority={self.priority!r}>"


class RemediationAction(Base):
    """
    Granular migration task belonging to a RemediationPlan
    (e.g., 'Migrate RSA-2048 wrapping to ML-KEM-768', 'Upgrade HSM firmware').
    """
    __tablename__ = "remediation_actions"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    remediation_plan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("remediation_plans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    title: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )
    description: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True,
    )
    action_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default=RemediationActionStatus.PENDING.value,
    )
    priority: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="P1",
    )
    estimated_effort: Mapped[Optional[str]] = mapped_column(
        String(50),
        nullable=True,
    )
    dependency_data: Mapped[Optional[Dict[str, Any]]] = mapped_column(
        JSON,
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
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Relationships
    remediation_plan: Mapped["RemediationPlan"] = relationship(
        "RemediationPlan",
        back_populates="actions",
    )

    def __repr__(self) -> str:
        return f"<RemediationAction id={self.id} plan_id={self.remediation_plan_id} type={self.action_type!r} status={self.status!r}>"

