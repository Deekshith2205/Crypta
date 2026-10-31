"""Assessment Repository.
Phase 5 - Step 4: Repository Layer + Persistent System/Assessment Access
"""

import uuid
from datetime import datetime, timezone
from typing import List, Optional, Union, Dict, Any
from sqlalchemy import select, func
from sqlalchemy.orm import Session

from app.db.models.assessment import Assessment, AssessmentStatus
from app.db.models.banking_system import BankingSystem
from app.db.models.environment import Environment


class AssessmentRepository:
    """
    Persistence repository for Assessment runs and audit snapshots.
    Supports complete historical assessment versioning without overwriting previous results.
    """

    def __init__(self, session: Session):
        self.session = session

    def create(
        self,
        banking_system_id: Union[str, uuid.UUID],
        status: str = AssessmentStatus.COMPLETED.value,
        trigger_type: str = "MANUAL",
        quantum_score: Optional[float] = None,
        classical_score: Optional[float] = None,
        priority_score: Optional[float] = None,
        priority_band: Optional[str] = None,
        migration_impact: Optional[str] = None,
        summary: Optional[Dict[str, Any]] = None,
        started_at: Optional[datetime] = None,
        completed_at: Optional[datetime] = None,
    ) -> Assessment:
        """
        Persists a new assessment execution run.
        Flushes to assign ID without committing.
        """
        sys_uuid = uuid.UUID(str(banking_system_id))
        now = datetime.now(timezone.utc)

        assessment = Assessment(
            banking_system_id=sys_uuid,
            status=status,
            trigger_type=trigger_type,
            quantum_score=quantum_score,
            classical_score=classical_score,
            priority_score=priority_score,
            priority_band=priority_band,
            migration_impact=migration_impact,
            summary=summary,
            started_at=started_at or now,
            completed_at=completed_at or (now if status == AssessmentStatus.COMPLETED.value else None),
            created_at=now,
        )
        self.session.add(assessment)
        self.session.flush()
        return assessment

    def get_by_id(
        self,
        assessment_id: Union[str, uuid.UUID],
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> Optional[Assessment]:
        """
        Retrieves an assessment by its UUID.
        If organization_id is provided, enforces organization ownership.
        """
        try:
            target_uuid = uuid.UUID(str(assessment_id))
        except (ValueError, TypeError):
            return None

        stmt = select(Assessment).where(Assessment.id == target_uuid)

        if organization_id:
            try:
                target_org_uuid = uuid.UUID(str(organization_id))
                stmt = (
                    stmt.join(BankingSystem, Assessment.banking_system_id == BankingSystem.id)
                    .join(Environment, BankingSystem.environment_id == Environment.id)
                    .where(Environment.organization_id == target_org_uuid)
                )
            except (ValueError, TypeError):
                return None

        return self.session.execute(stmt).scalar_one_or_none()

    def list_by_system(
        self,
        banking_system_id: Union[str, uuid.UUID],
        organization_id: Optional[Union[str, uuid.UUID]] = None,
        skip: int = 0,
        limit: int = 100,
    ) -> List[Assessment]:
        """
        Returns all historical assessments for a banking system ordered newest to oldest.
        """
        try:
            target_sys_uuid = uuid.UUID(str(banking_system_id))
        except (ValueError, TypeError):
            return []

        stmt = (
            select(Assessment)
            .where(Assessment.banking_system_id == target_sys_uuid)
        )

        if organization_id:
            try:
                target_org_uuid = uuid.UUID(str(organization_id))
                stmt = (
                    stmt.join(BankingSystem, Assessment.banking_system_id == BankingSystem.id)
                    .join(Environment, BankingSystem.environment_id == Environment.id)
                    .where(Environment.organization_id == target_org_uuid)
                )
            except (ValueError, TypeError):
                return []

        stmt = stmt.order_by(Assessment.created_at.desc(), Assessment.id.desc()).offset(skip).limit(limit)
        return list(self.session.execute(stmt).scalars().all())

    def get_latest_for_system(
        self,
        banking_system_id: Union[str, uuid.UUID],
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> Optional[Assessment]:
        """
        Returns the most recent assessment for a banking system deterministically.
        """
        try:
            target_sys_uuid = uuid.UUID(str(banking_system_id))
        except (ValueError, TypeError):
            return None

        stmt = (
            select(Assessment)
            .where(Assessment.banking_system_id == target_sys_uuid)
        )

        if organization_id:
            try:
                target_org_uuid = uuid.UUID(str(organization_id))
                stmt = (
                    stmt.join(BankingSystem, Assessment.banking_system_id == BankingSystem.id)
                    .join(Environment, BankingSystem.environment_id == Environment.id)
                    .where(Environment.organization_id == target_org_uuid)
                )
            except (ValueError, TypeError):
                return None

        stmt = stmt.order_by(Assessment.created_at.desc(), Assessment.id.desc()).limit(1)
        return self.session.execute(stmt).scalar_one_or_none()

    def count_for_system(
        self,
        banking_system_id: Union[str, uuid.UUID],
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> int:
        """Counts the total historical assessments executed for a system."""
        try:
            target_sys_uuid = uuid.UUID(str(banking_system_id))
        except (ValueError, TypeError):
            return 0

        stmt = (
            select(func.count(Assessment.id))
            .where(Assessment.banking_system_id == target_sys_uuid)
        )

        if organization_id:
            try:
                target_org_uuid = uuid.UUID(str(organization_id))
                stmt = (
                    stmt.join(BankingSystem, Assessment.banking_system_id == BankingSystem.id)
                    .join(Environment, BankingSystem.environment_id == Environment.id)
                    .where(Environment.organization_id == target_org_uuid)
                )
            except (ValueError, TypeError):
                return 0

        return int(self.session.execute(stmt).scalar() or 0)

