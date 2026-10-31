"""Assessment Finding Persistence Model.
Phase 5 - Persistent Banking Assessment Platform
"""

import uuid
import hashlib
from enum import Enum
from datetime import datetime, timezone
from typing import Optional, Dict, Any, Union, TYPE_CHECKING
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
    from app.db.models.assessment import Assessment


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(timezone.utc)


class FindingLifecycleState(str, Enum):
    """Lifecycle tracking states for security and cryptographic findings."""
    DISCOVERED = "DISCOVERED"
    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    IN_REMEDIATION = "IN_REMEDIATION"
    RESOLVED = "RESOLVED"
    REOPENED = "REOPENED"
    ACCEPTED_RISK = "ACCEPTED_RISK"


def compute_finding_fingerprint(
    system_id: Union[str, uuid.UUID],
    rule_id: str,
    role: str = "",
    layer: str = "",
    canonical_value: str = "",
) -> str:
    """
    Compute deterministic SHA-256 finding fingerprint as specified by architecture audit:
    SHA-256(system_id | rule_id | role | layer | canonical_value)
    Used by repository layer to correlate findings across multiple assessment executions.
    """
    raw = f"{str(system_id).strip()}|{str(rule_id).strip()}|{str(role).strip()}|{str(layer).strip()}|{str(canonical_value).strip()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class AssessmentFinding(Base):
    """
    Represents an individual cryptographic or architectural finding from an Assessment.
    Preserves evidence provenance and redacted technical context.
    """
    __tablename__ = "assessment_findings"
    __table_args__ = (
        Index("ix_finding_assessment_rule", "assessment_id", "rule_id"),
        Index("ix_finding_fingerprint_lifecycle", "finding_fingerprint", "lifecycle_state"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    assessment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assessments.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    finding_fingerprint: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )
    rule_id: Mapped[str] = mapped_column(
        String(100),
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
    severity: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="HIGH",
    )
    category: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True,
    )
    layer: Mapped[Optional[str]] = mapped_column(
        String(50),
        nullable=True,
    )
    role: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True,
    )
    evidence_status: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="OBSERVED",
    )
    quantum_relevance: Mapped[Optional[str]] = mapped_column(
        String(50),
        nullable=True,
    )
    classical_relevance: Mapped[Optional[str]] = mapped_column(
        String(50),
        nullable=True,
    )
    observed_value: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True,
    )
    recommended_action: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True,
    )
    raw_evidence: Mapped[Optional[Dict[str, Any]]] = mapped_column(
        JSON,
        nullable=True,
        default=dict,
    )
    lifecycle_state: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default=FindingLifecycleState.DISCOVERED.value,
        index=True,
    )
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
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
    assessment: Mapped["Assessment"] = relationship(
        "Assessment",
        back_populates="findings",
    )

    def __repr__(self) -> str:
        return f"<AssessmentFinding id={self.id} rule_id={self.rule_id!r} severity={self.severity!r} state={self.lifecycle_state!r}>"

