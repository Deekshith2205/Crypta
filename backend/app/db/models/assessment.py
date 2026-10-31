"""Assessment Persistence Model.
Phase 5 - Persistent Banking Assessment Platform
"""

import uuid
from enum import Enum
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any, TYPE_CHECKING
from sqlalchemy import (
    String,
    Float,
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
    from app.db.models.finding import AssessmentFinding
    from app.db.models.remediation import RemediationPlan
    from app.db.models.audit import AuditRecord


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(timezone.utc)


class AssessmentStatus(str, Enum):
    """Lifecycle states for assessment executions."""
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class Assessment(Base):
    """
    Represents an immutable cryptographic and architectural audit run
    against a specific BankingSystem. Supports historical version tracking.
    """
    __tablename__ = "assessments"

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
    status: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default=AssessmentStatus.RUNNING.value,
    )
    trigger_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="MANUAL",
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    quantum_score: Mapped[Optional[float]] = mapped_column(
        Float,
        nullable=True,
    )
    classical_score: Mapped[Optional[float]] = mapped_column(
        Float,
        nullable=True,
    )
    priority_score: Mapped[Optional[float]] = mapped_column(
        Float,
        nullable=True,
    )
    priority_band: Mapped[Optional[str]] = mapped_column(
        String(20),
        nullable=True,
    )
    migration_impact: Mapped[Optional[str]] = mapped_column(
        String(50),
        nullable=True,
    )
    summary: Mapped[Optional[Dict[str, Any]]] = mapped_column(
        JSON,
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    # Relationships
    banking_system: Mapped["BankingSystem"] = relationship(
        "BankingSystem",
        back_populates="assessments",
    )
    findings: Mapped[List["AssessmentFinding"]] = relationship(
        "AssessmentFinding",
        back_populates="assessment",
        cascade="all, delete-orphan",
    )
    remediation_plans: Mapped[List["RemediationPlan"]] = relationship(
        "RemediationPlan",
        back_populates="assessment",
    )
    audit_records: Mapped[List["AuditRecord"]] = relationship(
        "AuditRecord",
        back_populates="assessment",
        passive_deletes=False,
    )

    def __repr__(self) -> str:
        return f"<Assessment id={self.id} system_id={self.banking_system_id} status={self.status!r} band={self.priority_band!r}>"

