"""Remediation Repository.
Phase 5 - Step 4: Repository Layer + Persistent System/Assessment Access
"""

import uuid
from datetime import datetime, timezone
from typing import List, Optional, Union, Dict, Any
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.remediation import (
    RemediationPlan,
    RemediationAction,
    RemediationPlanStatus,
    RemediationActionStatus,
)
from app.db.models.banking_system import BankingSystem
from app.db.models.environment import Environment


class RemediationRepository:
    """
    Persistence repository for RemediationPlan and RemediationAction entities.
    Tracks migration roadmaps and granular tasks per banking system.
    """

    def __init__(self, session: Session):
        self.session = session

    def create_plan(
        self,
        banking_system_id: Union[str, uuid.UUID],
        title: str,
        assessment_id: Optional[Union[str, uuid.UUID]] = None,
        status: str = RemediationPlanStatus.DRAFT.value,
        priority: str = "P1",
        description: Optional[str] = None,
        target_state: Optional[Dict[str, Any]] = None,
    ) -> RemediationPlan:
        """Creates and persists a new remediation plan for a banking system."""
        sys_uuid = uuid.UUID(str(banking_system_id))
        asmt_uuid = uuid.UUID(str(assessment_id)) if assessment_id else None
        now = datetime.now(timezone.utc)

        plan = RemediationPlan(
            banking_system_id=sys_uuid,
            assessment_id=asmt_uuid,
            status=status,
            priority=priority,
            title=title,
            description=description,
            target_state=target_state or {},
            created_at=now,
            updated_at=now,
        )
        self.session.add(plan)
        self.session.flush()
        return plan

    def get_plan(
        self,
        plan_id: Union[str, uuid.UUID],
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> Optional[RemediationPlan]:
        """Looks up a remediation plan by UUID, enforcing organization isolation if requested."""
        try:
            target_plan_uuid = uuid.UUID(str(plan_id))
        except (ValueError, TypeError):
            return None

        stmt = select(RemediationPlan).where(RemediationPlan.id == target_plan_uuid)

        if organization_id:
            try:
                target_org_uuid = uuid.UUID(str(organization_id))
                stmt = (
                    stmt.join(BankingSystem, RemediationPlan.banking_system_id == BankingSystem.id)
                    .join(Environment, BankingSystem.environment_id == Environment.id)
                    .where(Environment.organization_id == target_org_uuid)
                )
            except (ValueError, TypeError):
                return None

        return self.session.execute(stmt).scalar_one_or_none()

    def list_plans_for_system(
        self,
        banking_system_id: Union[str, uuid.UUID],
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> List[RemediationPlan]:
        """Lists all remediation plans associated with a banking system."""
        try:
            target_sys_uuid = uuid.UUID(str(banking_system_id))
        except (ValueError, TypeError):
            return []

        stmt = select(RemediationPlan).where(RemediationPlan.banking_system_id == target_sys_uuid)

        if organization_id:
            try:
                target_org_uuid = uuid.UUID(str(organization_id))
                stmt = (
                    stmt.join(BankingSystem, RemediationPlan.banking_system_id == BankingSystem.id)
                    .join(Environment, BankingSystem.environment_id == Environment.id)
                    .where(Environment.organization_id == target_org_uuid)
                )
            except (ValueError, TypeError):
                return []

        stmt = stmt.order_by(RemediationPlan.created_at.desc())
        return list(self.session.execute(stmt).scalars().all())

    def create_action(
        self,
        remediation_plan_id: Union[str, uuid.UUID],
        title: str,
        action_type: str,
        status: str = RemediationActionStatus.PENDING.value,
        priority: str = "P1",
        description: Optional[str] = None,
        estimated_effort: Optional[str] = None,
        dependency_data: Optional[Dict[str, Any]] = None,
    ) -> RemediationAction:
        """Creates a granular remediation task within an approved or draft plan."""
        plan_uuid = uuid.UUID(str(remediation_plan_id))
        now = datetime.now(timezone.utc)

        action = RemediationAction(
            remediation_plan_id=plan_uuid,
            title=title,
            action_type=action_type,
            status=status,
            priority=priority,
            description=description,
            estimated_effort=estimated_effort,
            dependency_data=dependency_data or {},
            created_at=now,
            updated_at=now,
        )
        self.session.add(action)
        self.session.flush()
        return action

    def list_actions_for_plan(
        self,
        remediation_plan_id: Union[str, uuid.UUID],
    ) -> List[RemediationAction]:
        """Lists all actions belonging to a remediation plan."""
        try:
            plan_uuid = uuid.UUID(str(remediation_plan_id))
        except (ValueError, TypeError):
            return []

        stmt = (
            select(RemediationAction)
            .where(RemediationAction.remediation_plan_id == plan_uuid)
            .order_by(RemediationAction.created_at.asc())
        )
        return list(self.session.execute(stmt).scalars().all())

    def update_action_status(
        self,
        action_id: Union[str, uuid.UUID],
        status: str,
        completed: bool = False,
    ) -> Optional[RemediationAction]:
        """Updates the status and optional completion timestamp of a remediation action."""
        try:
            target_act_uuid = uuid.UUID(str(action_id))
        except (ValueError, TypeError):
            return None

        stmt = select(RemediationAction).where(RemediationAction.id == target_act_uuid)
        action = self.session.execute(stmt).scalar_one_or_none()
        if not action:
            return None

        now = datetime.now(timezone.utc)
        action.status = status
        action.updated_at = now
        if completed or status in (RemediationActionStatus.COMPLETED.value, "COMPLETED"):
            action.completed_at = now

        self.session.flush()
        return action

