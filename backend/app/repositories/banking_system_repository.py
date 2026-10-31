"""Banking System Repository.
Phase 5 - Step 4: Repository Layer + Persistent System/Assessment Access
"""

import uuid
from typing import List, Optional, Union, Dict, Any
from sqlalchemy import select, or_
from sqlalchemy.orm import Session

from app.db.models.banking_system import BankingSystem
from app.db.models.environment import Environment


class BankingSystemRepository:
    """
    Persistence repository for BankingSystem entities.
    Enforces hierarchical Organization -> Environment -> BankingSystem scoping.
    """

    def __init__(self, session: Session):
        self.session = session

    def create(
        self,
        environment_id: Union[str, uuid.UUID],
        name: str,
        system_type: str,
        asset_id: Optional[str] = None,
        description: Optional[str] = None,
        criticality: str = "HIGH",
        data_sensitivity: str = "CONFIDENTIAL",
        retention_lifetime: str = "LONG",
        network_exposure: str = "INTERNAL",
        migration_effort: str = "HIGH",
        latency_sensitivity: Optional[str] = "STANDARD",
        active: bool = True,
        system_metadata: Optional[Dict[str, Any]] = None,
    ) -> BankingSystem:
        """
        Creates a new banking system component.
        Ensures asset_id is preserved in system_metadata for domain correlation.
        """
        env_uuid = uuid.UUID(str(environment_id))
        meta = dict(system_metadata or {})
        if asset_id:
            meta["asset_id"] = asset_id

        system = BankingSystem(
            environment_id=env_uuid,
            name=name,
            system_type=system_type,
            description=description,
            criticality=criticality,
            data_sensitivity=data_sensitivity,
            retention_lifetime=retention_lifetime,
            network_exposure=network_exposure,
            migration_effort=migration_effort,
            latency_sensitivity=latency_sensitivity,
            active=active,
            system_metadata=meta,
        )
        self.session.add(system)
        self.session.flush()
        return system

    def get_by_id(
        self,
        system_id: Union[str, uuid.UUID],
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> Optional[BankingSystem]:
        """
        Retrieves a banking system by UUID.
        If organization_id is provided, strictly validates organization ownership.
        """
        try:
            target_sys_uuid = uuid.UUID(str(system_id))
        except (ValueError, TypeError):
            return None

        stmt = select(BankingSystem).where(BankingSystem.id == target_sys_uuid)

        if organization_id:
            try:
                target_org_uuid = uuid.UUID(str(organization_id))
                stmt = stmt.join(Environment).where(Environment.organization_id == target_org_uuid)
            except (ValueError, TypeError):
                return None

        return self.session.execute(stmt).scalar_one_or_none()

    def list_by_environment(
        self,
        environment_id: Union[str, uuid.UUID],
        active_only: bool = False,
    ) -> List[BankingSystem]:
        """Lists all banking systems within an operational environment."""
        try:
            target_env_uuid = uuid.UUID(str(environment_id))
        except (ValueError, TypeError):
            return []

        stmt = select(BankingSystem).where(BankingSystem.environment_id == target_env_uuid)
        if active_only:
            stmt = stmt.where(BankingSystem.active.is_(True))

        stmt = stmt.order_by(BankingSystem.created_at.asc())
        return list(self.session.execute(stmt).scalars().all())

    def list_by_organization(
        self,
        organization_id: Union[str, uuid.UUID],
        active_only: bool = False,
        skip: int = 0,
        limit: int = 100,
    ) -> List[BankingSystem]:
        """
        Lists all banking systems across all environments belonging to an organization.
        Guarantees complete organization isolation.
        """
        try:
            target_org_uuid = uuid.UUID(str(organization_id))
        except (ValueError, TypeError):
            return []

        stmt = (
            select(BankingSystem)
            .join(Environment, BankingSystem.environment_id == Environment.id)
            .where(Environment.organization_id == target_org_uuid)
        )
        if active_only:
            stmt = stmt.where(BankingSystem.active.is_(True))

        stmt = stmt.order_by(BankingSystem.name.asc()).offset(skip).limit(limit)
        return list(self.session.execute(stmt).scalars().all())

    def get_by_asset_id(
        self,
        asset_id: str,
        organization_id: Optional[Union[str, uuid.UUID]] = None,
        environment_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> Optional[BankingSystem]:
        """
        Retrieves a banking system by asset_id (matching metadata['asset_id'],
        metadata['system_id'], or name), respecting organization/environment boundaries.
        """
        conditions = [
            BankingSystem.system_metadata["asset_id"].as_string() == asset_id,
            BankingSystem.system_metadata["system_id"].as_string() == asset_id,
            BankingSystem.name == asset_id,
        ]
        # Also match if asset_id is a UUID matching system.id
        try:
            uid = uuid.UUID(str(asset_id))
            conditions.append(BankingSystem.id == uid)
        except (ValueError, TypeError):
            pass

        stmt = select(BankingSystem).where(or_(*conditions))

        if environment_id:
            try:
                stmt = stmt.where(BankingSystem.environment_id == uuid.UUID(str(environment_id)))
            except (ValueError, TypeError):
                return None

        if organization_id:
            try:
                target_org_uuid = uuid.UUID(str(organization_id))
                stmt = stmt.join(Environment, BankingSystem.environment_id == Environment.id).where(
                    Environment.organization_id == target_org_uuid
                )
            except (ValueError, TypeError):
                return None

        return self.session.execute(stmt).scalar_one_or_none()

    def update(
        self,
        system_id: Union[str, uuid.UUID],
        organization_id: Optional[Union[str, uuid.UUID]] = None,
        **kwargs: Any,
    ) -> Optional[BankingSystem]:
        """
        Updates fields on an existing banking system.
        Flushes changes to session.
        """
        system = self.get_by_id(system_id, organization_id=organization_id)
        if not system:
            return None

        for field, value in kwargs.items():
            if field == "metadata":
                system.system_metadata = value
            elif hasattr(system, field):
                setattr(system, field, value)

        self.session.flush()
        return system

