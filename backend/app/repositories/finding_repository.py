"""Assessment Finding Repository.
Phase 5 - Step 4: Repository Layer + Persistent System/Assessment Access
"""

import uuid
from datetime import datetime, timezone
from typing import List, Optional, Union, Dict, Any
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.finding import (
    AssessmentFinding,
    FindingLifecycleState,
    compute_finding_fingerprint,
)
from app.db.models.assessment import Assessment
from app.db.models.banking_system import BankingSystem
from app.db.models.environment import Environment

OPEN_LIFECYCLE_STATES = [
    FindingLifecycleState.DISCOVERED.value,
    FindingLifecycleState.OPEN.value,
    FindingLifecycleState.ACKNOWLEDGED.value,
    FindingLifecycleState.IN_REMEDIATION.value,
    FindingLifecycleState.REOPENED.value,
]


class FindingRepository:
    """
    Persistence repository for AssessmentFinding entities.
    Correlates findings across historical assessments using deterministic SHA-256 fingerprints.
    """

    def __init__(self, session: Session):
        self.session = session

    def create(
        self,
        assessment_id: Union[str, uuid.UUID],
        finding_fingerprint: str,
        rule_id: str,
        title: str,
        severity: str = "HIGH",
        description: Optional[str] = None,
        category: Optional[str] = None,
        layer: Optional[str] = None,
        role: Optional[str] = None,
        evidence_status: str = "OBSERVED",
        quantum_relevance: Optional[str] = None,
        classical_relevance: Optional[str] = None,
        observed_value: Optional[str] = None,
        recommended_action: Optional[str] = None,
        raw_evidence: Optional[Dict[str, Any]] = None,
        lifecycle_state: str = FindingLifecycleState.DISCOVERED.value,
    ) -> AssessmentFinding:
        """
        Persists a single cryptographic or architectural finding.
        Flushes to assign ID without committing.
        """
        asmt_uuid = uuid.UUID(str(assessment_id))
        now = datetime.now(timezone.utc)

        finding = AssessmentFinding(
            assessment_id=asmt_uuid,
            finding_fingerprint=finding_fingerprint,
            rule_id=rule_id,
            title=title,
            severity=severity,
            description=description,
            category=category,
            layer=layer,
            role=role,
            evidence_status=evidence_status,
            quantum_relevance=quantum_relevance,
            classical_relevance=classical_relevance,
            observed_value=observed_value,
            recommended_action=recommended_action,
            raw_evidence=raw_evidence or {},
            lifecycle_state=lifecycle_state,
            first_seen_at=now,
            last_seen_at=now,
            created_at=now,
            updated_at=now,
        )
        self.session.add(finding)
        self.session.flush()
        return finding

    def get_by_id(self, finding_id: Union[str, uuid.UUID]) -> Optional[AssessmentFinding]:
        """Look up a finding by its primary UUID."""
        try:
            target_uuid = uuid.UUID(str(finding_id))
        except (ValueError, TypeError):
            return None

        stmt = select(AssessmentFinding).where(AssessmentFinding.id == target_uuid)
        return self.session.execute(stmt).scalar_one_or_none()

    def list_by_assessment(
        self,
        assessment_id: Union[str, uuid.UUID],
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> List[AssessmentFinding]:
        """
        Lists all findings discovered during a specific assessment run.
        Optionally validates organization ownership.
        """
        try:
            asmt_uuid = uuid.UUID(str(assessment_id))
        except (ValueError, TypeError):
            return []

        stmt = (
            select(AssessmentFinding)
            .where(AssessmentFinding.assessment_id == asmt_uuid)
        )

        if organization_id:
            try:
                target_org_uuid = uuid.UUID(str(organization_id))
                stmt = (
                    stmt.join(Assessment, AssessmentFinding.assessment_id == Assessment.id)
                    .join(BankingSystem, Assessment.banking_system_id == BankingSystem.id)
                    .join(Environment, BankingSystem.environment_id == Environment.id)
                    .where(Environment.organization_id == target_org_uuid)
                )
            except (ValueError, TypeError):
                return []

        stmt = stmt.order_by(AssessmentFinding.severity.desc(), AssessmentFinding.title.asc())
        return list(self.session.execute(stmt).scalars().all())

    def list_open_by_system(
        self,
        banking_system_id: Union[str, uuid.UUID],
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> List[AssessmentFinding]:
        """
        Lists all non-resolved findings associated with a banking system.
        """
        try:
            target_sys_uuid = uuid.UUID(str(banking_system_id))
        except (ValueError, TypeError):
            return []

        stmt = (
            select(AssessmentFinding)
            .join(Assessment, AssessmentFinding.assessment_id == Assessment.id)
            .where(
                Assessment.banking_system_id == target_sys_uuid,
                AssessmentFinding.lifecycle_state.in_(OPEN_LIFECYCLE_STATES),
            )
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

        stmt = stmt.order_by(AssessmentFinding.created_at.desc())
        return list(self.session.execute(stmt).scalars().all())

    def get_by_fingerprint(
        self,
        finding_fingerprint: str,
        assessment_id: Optional[Union[str, uuid.UUID]] = None,
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> List[AssessmentFinding]:
        """
        Retrieves historical finding occurrences correlated by deterministic fingerprint.
        Enables tracking the appearance and lifecycle evolution of a vulnerability across scans.
        """
        stmt = (
            select(AssessmentFinding)
            .where(AssessmentFinding.finding_fingerprint == finding_fingerprint)
        )

        if assessment_id:
            try:
                stmt = stmt.where(AssessmentFinding.assessment_id == uuid.UUID(str(assessment_id)))
            except (ValueError, TypeError):
                return []

        if organization_id:
            try:
                target_org_uuid = uuid.UUID(str(organization_id))
                stmt = (
                    stmt.join(Assessment, AssessmentFinding.assessment_id == Assessment.id)
                    .join(BankingSystem, Assessment.banking_system_id == BankingSystem.id)
                    .join(Environment, BankingSystem.environment_id == Environment.id)
                    .where(Environment.organization_id == target_org_uuid)
                )
            except (ValueError, TypeError):
                return []

        stmt = stmt.order_by(AssessmentFinding.created_at.desc())
        return list(self.session.execute(stmt).scalars().all())

