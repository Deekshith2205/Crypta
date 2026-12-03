"""Audit Ledger Record Persistence Model.
Phase 5 - Persistent Banking Assessment Platform
"""

import uuid
from datetime import datetime, timezone
from typing import Optional, TYPE_CHECKING
from sqlalchemy import (
    String,
    Text,
    BigInteger,
    DateTime,
    Uuid,
    ForeignKey,
    UniqueConstraint,
    Index,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

if TYPE_CHECKING:
    from app.db.models.organization import Organization
    from app.db.models.assessment import Assessment


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(timezone.utc)


class AuditRecord(Base):
    """
    Immutable ledger entity persisting cryptographic tamper-evident audit records.
    Provides mathematically verifiable provenance chains linking assessments to financial ledgers.
    """
    __tablename__ = "audit_records"
    __table_args__ = (
        UniqueConstraint("organization_id", "sequence_number", name="uq_audit_org_sequence"),
        UniqueConstraint("organization_id", "record_hash", name="uq_audit_org_record_hash"),
        Index("ix_audit_record_seq", "sequence_number"),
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
    assessment_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assessments.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    sequence_number: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
    )
    event_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )
    canonical_payload: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )
    payload_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )
    previous_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )
    record_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )
    signature: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
        default="",
    )
    signature_algorithm: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="HMAC-SHA256",
    )
    schema_version: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="1.0.0",
    )
    assessment_ref: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True,
        index=True,
    )
    record_timestamp: Mapped[Optional[str]] = mapped_column(
        String(64),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    # Relationships
    organization: Mapped["Organization"] = relationship(
        "Organization",
        back_populates="audit_records",
    )
    assessment: Mapped[Optional["Assessment"]] = relationship(
        "Assessment",
        back_populates="audit_records",
    )

    def __repr__(self) -> str:
        return f"<AuditRecord id={self.id} org_id={self.organization_id} seq={self.sequence_number} hash={self.record_hash[:8]}...>"

