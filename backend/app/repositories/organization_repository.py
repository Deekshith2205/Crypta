"""Organization Repository.
Phase 5 - Step 4: Repository Layer + Persistent System/Assessment Access
"""

import uuid
from typing import List, Optional, Union
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.organization import Organization


class OrganizationRepository:
    """
    Persistence repository for Organization entities.
    Caller/service manages transaction commits and rollbacks.
    """

    def __init__(self, session: Session):
        self.session = session

    def create(
        self,
        name: str,
        slug: str,
        description: Optional[str] = None,
    ) -> Organization:
        """
        Creates and persists a new banking organization.
        Flushes to assign primary key and timestamps without committing.
        """
        org = Organization(
            name=name,
            slug=slug,
            description=description,
        )
        self.session.add(org)
        self.session.flush()
        return org

    def get_by_id(self, organization_id: Union[str, uuid.UUID]) -> Optional[Organization]:
        """Look up an organization by its UUID. Returns None if not found."""
        try:
            target_uuid = uuid.UUID(str(organization_id))
        except (ValueError, TypeError):
            return None

        stmt = select(Organization).where(Organization.id == target_uuid)
        return self.session.execute(stmt).scalar_one_or_none()

    def get_by_slug(self, slug: str) -> Optional[Organization]:
        """Look up an organization by its unique slug."""
        stmt = select(Organization).where(Organization.slug == slug)
        return self.session.execute(stmt).scalar_one_or_none()

    def get_by_name(self, name: str) -> Optional[Organization]:
        """Look up an organization by its exact display name."""
        stmt = select(Organization).where(Organization.name == name)
        return self.session.execute(stmt).scalar_one_or_none()

    def list(self, skip: int = 0, limit: int = 100) -> List[Organization]:
        """Lists organizations ordered by creation date."""
        stmt = (
            select(Organization)
            .order_by(Organization.created_at.asc())
            .offset(skip)
            .limit(limit)
        )
        return list(self.session.execute(stmt).scalars().all())

    def exists(self, organization_id: Union[str, uuid.UUID]) -> bool:
        """Checks if an organization exists by ID."""
        return self.get_by_id(organization_id) is not None

