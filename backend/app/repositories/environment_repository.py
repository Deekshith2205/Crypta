"""Environment Repository.
Phase 5 - Step 4: Repository Layer + Persistent System/Assessment Access
"""

import uuid
from typing import List, Optional, Union
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.environment import Environment, EnvironmentType


class EnvironmentRepository:
    """
    Persistence repository for Environment tiers (production, staging, etc.).
    Enforces strict organization ownership boundaries.
    """

    def __init__(self, session: Session):
        self.session = session

    def create(
        self,
        organization_id: Union[str, uuid.UUID],
        name: str,
        environment_type: str = EnvironmentType.PRODUCTION.value,
        description: Optional[str] = None,
    ) -> Environment:
        """
        Creates a new operational environment tied to a parent organization.
        Flushes to assign ID without closing transaction.
        """
        org_uuid = uuid.UUID(str(organization_id))
        env = Environment(
            organization_id=org_uuid,
            name=name,
            environment_type=environment_type,
            description=description,
        )
        self.session.add(env)
        self.session.flush()
        return env

    def get_by_id(self, environment_id: Union[str, uuid.UUID]) -> Optional[Environment]:
        """Look up an environment by its UUID."""
        try:
            target_uuid = uuid.UUID(str(environment_id))
        except (ValueError, TypeError):
            return None

        stmt = select(Environment).where(Environment.id == target_uuid)
        return self.session.execute(stmt).scalar_one_or_none()

    def get_by_id_for_organization(
        self,
        environment_id: Union[str, uuid.UUID],
        organization_id: Union[str, uuid.UUID],
    ) -> Optional[Environment]:
        """
        Look up an environment enforcing organization ownership.
        Returns None if environment does not belong to the given organization.
        """
        try:
            target_env_uuid = uuid.UUID(str(environment_id))
            target_org_uuid = uuid.UUID(str(organization_id))
        except (ValueError, TypeError):
            return None

        stmt = (
            select(Environment)
            .where(
                Environment.id == target_env_uuid,
                Environment.organization_id == target_org_uuid,
            )
        )
        return self.session.execute(stmt).scalar_one_or_none()

    def get_by_name(
        self,
        organization_id: Union[str, uuid.UUID],
        name: str,
    ) -> Optional[Environment]:
        """Look up an environment by unique name within an organization."""
        try:
            target_org_uuid = uuid.UUID(str(organization_id))
        except (ValueError, TypeError):
            return None

        stmt = (
            select(Environment)
            .where(
                Environment.organization_id == target_org_uuid,
                Environment.name == name,
            )
        )
        return self.session.execute(stmt).scalar_one_or_none()

    def list_by_organization(
        self,
        organization_id: Union[str, uuid.UUID],
        skip: int = 0,
        limit: int = 100,
    ) -> List[Environment]:
        """Lists all environments owned by an organization."""
        try:
            target_org_uuid = uuid.UUID(str(organization_id))
        except (ValueError, TypeError):
            return []

        stmt = (
            select(Environment)
            .where(Environment.organization_id == target_org_uuid)
            .order_by(Environment.created_at.asc())
            .offset(skip)
            .limit(limit)
        )
        return list(self.session.execute(stmt).scalars().all())

