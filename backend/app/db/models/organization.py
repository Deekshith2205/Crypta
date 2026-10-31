"""Organization Persistence Model.
Phase 5 - Persistent Banking Assessment Platform
"""

import uuid
from datetime import datetime, timezone
from typing import List, Optional, TYPE_CHECKING
from sqlalchemy import String, Text, DateTime, Uuid, UniqueConstraint, Index
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

if TYPE_CHECKING:
    from app.db.models.environment import Environment
    from app.db.models.audit import AuditRecord


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(timezone.utc)


class Organization(Base):
    """
    Represents a bank or financial enterprise using QuantumShield.
    Root entity of the multi-environment hierarchy.
    """
    __tablename__ = "organizations"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    name: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )
    slug: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        unique=True,
        index=True,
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
    environments: Mapped[List["Environment"]] = relationship(
        "Environment",
        back_populates="organization",
        cascade="save-update, merge",
    )
    audit_records: Mapped[List["AuditRecord"]] = relationship(
        "AuditRecord",
        back_populates="organization",
        passive_deletes=False,
    )

    def __repr__(self) -> str:
        return f"<Organization id={self.id} slug={self.slug!r} name={self.name!r}>"

