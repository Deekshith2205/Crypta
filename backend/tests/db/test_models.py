"""Domain Persistence Models & Schema Migration Tests.
Phase 5 - Step 2: Core Domain Entities & Persistence Models
"""

import uuid
import pytest
from datetime import datetime, timezone
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.exc import IntegrityError
from alembic.config import Config
from alembic import command
from pathlib import Path

from app.db.base import Base
from app.db.models import (
    Organization,
    Environment,
    EnvironmentType,
    BankingSystem,
    Assessment,
    AssessmentStatus,
    AssessmentFinding,
    FindingLifecycleState,
    compute_finding_fingerprint,
    RemediationPlan,
    RemediationAction,
    RemediationPlanStatus,
    RemediationActionStatus,
    AuditRecord,
)


@pytest.fixture
def db_session():
    """Provides an isolated in-memory SQLite database session for model testing."""
    engine = create_engine("sqlite:///:memory:", echo=False)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


# ---------------------------------------------------------------------------
# Organization Tests
# ---------------------------------------------------------------------------

def test_organization_creation_uuid_slug(db_session: Session):
    """Test 1: Organization creation, automatic UUID primary key, and unique slug constraint."""
    org = Organization(
        name="Apex Continental Reserve Bank",
        slug="apex-reserve",
        description="Tier-1 commercial clearing and settlement banking institution.",
    )
    db_session.add(org)
    db_session.commit()

    assert isinstance(org.id, uuid.UUID)
    assert org.slug == "apex-reserve"
    assert org.created_at is not None
    assert org.created_at.tzinfo == timezone.utc

    # Verify unique slug constraint
    duplicate_org = Organization(
        name="Apex Duplicate Branch",
        slug="apex-reserve",
    )
    db_session.add(duplicate_org)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


# ---------------------------------------------------------------------------
# Environment Tests
# ---------------------------------------------------------------------------

def test_environment_relationship_and_uniqueness(db_session: Session):
    """Test 2: Environment relationship to Organization and scoped unique naming."""
    org = Organization(name="Sovereign Trust Bank", slug="sovereign-trust")
    db_session.add(org)
    db_session.commit()

    env_prod = Environment(
        organization_id=org.id,
        name="Production Primary",
        environment_type=EnvironmentType.PRODUCTION.value,
        description="Live transaction processing cluster.",
    )
    env_dr = Environment(
        organization_id=org.id,
        name="Disaster Recovery Cold Site",
        environment_type=EnvironmentType.DISASTER_RECOVERY.value,
    )
    db_session.add_all([env_prod, env_dr])
    db_session.commit()

    # Relationship navigation
    reloaded_org = db_session.execute(select(Organization).where(Organization.id == org.id)).scalar_one()
    assert len(reloaded_org.environments) == 2
    env_names = [e.name for e in reloaded_org.environments]
    assert "Production Primary" in env_names
    assert "Disaster Recovery Cold Site" in env_names

    # Duplicate name within same org must fail
    dup_env = Environment(
        organization_id=org.id,
        name="Production Primary",
        environment_type=EnvironmentType.STAGING.value,
    )
    db_session.add(dup_env)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


# ---------------------------------------------------------------------------
# BankingSystem Tests
# ---------------------------------------------------------------------------

def test_banking_system_classification_and_metadata(db_session: Session):
    """Test 3: BankingSystem classifications, active flag, and JSON metadata storage."""
    org = Organization(name="National Clearing Bank", slug="national-clearing")
    db_session.add(org)
    db_session.commit()

    env = Environment(organization_id=org.id, name="Production", environment_type="production")
    db_session.add(env)
    db_session.commit()

    system = BankingSystem(
        environment_id=env.id,
        name="Core Banking Ledger",
        system_type="CORE_BANKING",
        description="High-volume account ledger and settlement engine.",
        criticality="CRITICAL",
        data_sensitivity="HIGHLY_SENSITIVE",
        retention_lifetime="VERY_LONG",
        network_exposure="RESTRICTED",
        migration_effort="VERY_HIGH",
        latency_sensitivity="ULTRA_LOW",
        active=True,
        system_metadata={
            "hsm_model": "Thales Luna 7",
            "tls_profile": "strict_1_3",
            "key_wrapping": "RSA-4096-OAEP",
            "crypto_agility_score": 25,
            "data_at_rest": "AES-256-GCM",
        },
    )
    db_session.add(system)
    db_session.commit()

    # Verify query and JSON deserialization
    retrieved = db_session.execute(select(BankingSystem).where(BankingSystem.id == system.id)).scalar_one()
    assert retrieved.name == "Core Banking Ledger"
    assert retrieved.criticality == "CRITICAL"
    assert retrieved.system_metadata["hsm_model"] == "Thales Luna 7"
    assert retrieved.system_metadata["key_wrapping"] == "RSA-4096-OAEP"
    assert retrieved.active is True
    assert retrieved.environment.name == "Production"


# ---------------------------------------------------------------------------
# Assessment Tests
# ---------------------------------------------------------------------------

def test_assessment_historical_coexistence(db_session: Session):
    """Test 4: Historical assessments coexist independently without overwriting."""
    org = Organization(name="Horizon Capital Bank", slug="horizon-capital")
    env = Environment(organization=org, name="Prod", environment_type="production")
    system = BankingSystem(
        environment=env,
        name="UPI Switch",
        system_type="UPI_PAYMENT_SERVICE",
        criticality="CRITICAL",
    )
    db_session.add_all([org, env, system])
    db_session.commit()

    # Create Assessment #1 (Initial baseline - High risk)
    a1 = Assessment(
        banking_system_id=system.id,
        status=AssessmentStatus.COMPLETED.value,
        trigger_type="MANUAL",
        quantum_score=92.5,
        classical_score=85.0,
        priority_score=90.0,
        priority_band="P0",
        migration_impact="VERY_HIGH",
        summary={"findings_count": 8, "shor_exposed": 5},
    )
    # Create Assessment #2 (Post partial remediation - Reduced risk)
    a2 = Assessment(
        banking_system_id=system.id,
        status=AssessmentStatus.COMPLETED.value,
        trigger_type="CI_CD",
        quantum_score=68.0,
        classical_score=40.0,
        priority_score=60.0,
        priority_band="P1",
        migration_impact="HIGH",
        summary={"findings_count": 4, "shor_exposed": 2},
    )
    # Create Assessment #3 (Active running assessment)
    a3 = Assessment(
        banking_system_id=system.id,
        status=AssessmentStatus.RUNNING.value,
        trigger_type="SCHEDULED",
    )
    db_session.add_all([a1, a2, a3])
    db_session.commit()

    # Query all assessments for the system
    all_assessments = db_session.execute(
        select(Assessment).where(Assessment.banking_system_id == system.id).order_by(Assessment.created_at)
    ).scalars().all()

    assert len(all_assessments) == 3
    assert all_assessments[0].priority_band == "P0"
    assert all_assessments[1].priority_band == "P1"
    assert all_assessments[2].status == AssessmentStatus.RUNNING.value


# ---------------------------------------------------------------------------
# AssessmentFinding & Fingerprint Tests
# ---------------------------------------------------------------------------

def test_assessment_finding_fingerprint_and_lifecycle(db_session: Session):
    """Test 5: Deterministic finding fingerprint, lifecycle state, and redacted raw evidence."""
    org = Organization(name="First Interbank Trust", slug="first-interbank")
    env = Environment(organization=org, name="Staging", environment_type="staging")
    system = BankingSystem(environment=env, name="Payment Gateway", system_type="PAYMENT_GATEWAY")
    assessment = Assessment(banking_system=system, status="COMPLETED")
    db_session.add_all([org, env, system, assessment])
    db_session.commit()

    # Compute deterministic fingerprint according to architecture audit specification
    fp = compute_finding_fingerprint(
        system_id=system.id,
        rule_id="QS-CRYPTO-RSA-WRAP",
        role="KEY_WRAPPING",
        layer="DATA_AND_KEYS",
        canonical_value="RSA-2048",
    )
    assert len(fp) == 64  # SHA-256 hex string

    finding = AssessmentFinding(
        assessment_id=assessment.id,
        finding_fingerprint=fp,
        rule_id="QS-CRYPTO-RSA-WRAP",
        title="Shor-Vulnerable RSA-2048 Key Encapsulation in Database Layer",
        description="Master encryption key wrapping uses RSA-2048 vulnerable to polynomial-time factoring under Shor's algorithm.",
        severity="CRITICAL",
        category="POST_QUANTUM_VULNERABILITY",
        layer="DATA_AND_KEYS",
        role="KEY_WRAPPING",
        evidence_status="OBSERVED",
        quantum_relevance="SHOR_VULNERABLE",
        classical_relevance="DEPRECATED",
        observed_value="RSA-2048 / PKCS#1 v1.5",
        recommended_action="Migrate to ML-KEM-768 or composite ML-KEM-768/X25519 hybrid scheme.",
        raw_evidence={
            "source_file": "db/crypto/kms_wrapper.py",
            "source_line": 142,
            "sanitized_snippet": "key_wrap_cipher = PKCS1_v1_5.new(pub_key)  # REDACTED_KEY_REF",
        },
        lifecycle_state=FindingLifecycleState.DISCOVERED.value,
    )
    db_session.add(finding)
    db_session.commit()

    # Reload and verify
    retrieved = db_session.execute(
        select(AssessmentFinding).where(AssessmentFinding.finding_fingerprint == fp)
    ).scalar_one()

    assert retrieved.title.startswith("Shor-Vulnerable")
    assert retrieved.severity == "CRITICAL"
    assert retrieved.lifecycle_state == "DISCOVERED"
    assert retrieved.raw_evidence["source_line"] == 142
    assert "REDACTED_KEY_REF" in retrieved.raw_evidence["sanitized_snippet"]
    assert retrieved.assessment.id == assessment.id


# ---------------------------------------------------------------------------
# RemediationPlan & Action Tests
# ---------------------------------------------------------------------------

def test_remediation_plan_and_action_cascade(db_session: Session):
    """Test 6: Remediation plan and granular actions with cascade deletion on action items."""
    org = Organization(name="Equator Federal Bank", slug="equator-federal")
    env = Environment(organization=org, name="Production", environment_type="production")
    system = BankingSystem(environment=env, name="ATM Processing Switch", system_type="ATM_NETWORK")
    db_session.add_all([org, env, system])
    db_session.commit()

    plan = RemediationPlan(
        banking_system_id=system.id,
        title="ATM Switch Post-Quantum Cryptographic Migration Plan",
        status=RemediationPlanStatus.APPROVED.value,
        priority="P0",
        description="Comprehensive upgrade of PIN-block encryption and host security module interfaces.",
        target_state={"pqc_kem": "ML-KEM-768", "pqc_dsa": "ML-DSA-65"},
    )
    db_session.add(plan)
    db_session.commit()

    action1 = RemediationAction(
        remediation_plan_id=plan.id,
        title="Upgrade HSM Firmware to v8.4 (PQC Beta Support)",
        action_type="FIRMWARE_UPDATE",
        status=RemediationActionStatus.COMPLETED.value,
        priority="P0",
        estimated_effort="MEDIUM",
    )
    action2 = RemediationAction(
        remediation_plan_id=plan.id,
        title="Transition Pin Block Wrapping from 3DES/RSA to AES-256/ML-KEM",
        action_type="ALGORITHM_MIGRATION",
        status=RemediationActionStatus.IN_PROGRESS.value,
        priority="P0",
        estimated_effort="HIGH",
        dependency_data={"depends_on": [str(action1.id)]},
    )
    db_session.add_all([action1, action2])
    db_session.commit()

    # Verify actions loaded through plan
    reloaded_plan = db_session.execute(select(RemediationPlan).where(RemediationPlan.id == plan.id)).scalar_one()
    assert len(reloaded_plan.actions) == 2

    # Verify action cascade delete when plan is deleted
    db_session.delete(reloaded_plan)
    db_session.commit()

    actions_left = db_session.execute(
        select(RemediationAction).where(RemediationAction.remediation_plan_id == plan.id)
    ).scalars().all()
    assert len(actions_left) == 0


# ---------------------------------------------------------------------------
# AuditRecord Ledger Tests
# ---------------------------------------------------------------------------

def test_audit_record_ledger_integrity_and_immutability(db_session: Session):
    """Test 7: AuditRecord sequence tracking, cryptographic hash chain, and uniqueness."""
    org = Organization(name="Central Mercantile Bank", slug="central-mercantile")
    env = Environment(organization=org, name="Prod", environment_type="production")
    system = BankingSystem(environment=env, name="KYC Vault", system_type="CUSTOMER_DATABASE")
    assessment = Assessment(banking_system=system, status="COMPLETED")
    db_session.add_all([org, env, system, assessment])
    db_session.commit()

    genesis_prev = "0" * 64
    payload_1 = '{"event": "ASSESSMENT_INITIATED", "system": "KYC Vault"}'
    import hashlib
    payload_hash_1 = hashlib.sha256(payload_1.encode()).hexdigest()
    record_hash_1 = hashlib.sha256(f"{payload_hash_1}:{genesis_prev}".encode()).hexdigest()

    rec1 = AuditRecord(
        organization_id=org.id,
        assessment_id=assessment.id,
        sequence_number=1,
        event_type="ASSESSMENT_INITIATED",
        canonical_payload=payload_1,
        payload_hash=payload_hash_1,
        previous_hash=genesis_prev,
        record_hash=record_hash_1,
    )
    db_session.add(rec1)
    db_session.commit()

    payload_2 = '{"event": "ASSESSMENT_COMPLETED", "score": 85.0}'
    payload_hash_2 = hashlib.sha256(payload_2.encode()).hexdigest()
    record_hash_2 = hashlib.sha256(f"{payload_hash_2}:{record_hash_1}".encode()).hexdigest()

    rec2 = AuditRecord(
        organization_id=org.id,
        assessment_id=assessment.id,
        sequence_number=2,
        event_type="ASSESSMENT_COMPLETED",
        canonical_payload=payload_2,
        payload_hash=payload_hash_2,
        previous_hash=record_hash_1,
        record_hash=record_hash_2,
    )
    db_session.add(rec2)
    db_session.commit()

    # Query audit chain
    chain = db_session.execute(
        select(AuditRecord).where(AuditRecord.organization_id == org.id).order_by(AuditRecord.sequence_number)
    ).scalars().all()
    assert len(chain) == 2
    assert chain[0].previous_hash == genesis_prev
    assert chain[1].previous_hash == chain[0].record_hash

    # Verify duplicate sequence number for same org is rejected by unique constraint
    dup_rec = AuditRecord(
        organization_id=org.id,
        sequence_number=1,  # Duplicate sequence 1 for same org
        event_type="CORRUPT_EVENT",
        canonical_payload="{}",
        payload_hash=hashlib.sha256(b"{}").hexdigest(),
        previous_hash="0" * 64,
        record_hash=hashlib.sha256(b"unique").hexdigest(),
    )
    db_session.add(dup_rec)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


# ---------------------------------------------------------------------------
# Alembic Migration End-to-End Tests
# ---------------------------------------------------------------------------

def test_alembic_migration_upgrade_and_downgrade(tmp_path: Path):
    """Test 8: Full schema migration upgrade to head, verify tables, downgrade, and re-upgrade."""
    test_db_path = tmp_path / "test_migration.db"
    test_db_url = f"sqlite:///{test_db_path.as_posix()}"

    alembic_ini_path = Path(__file__).resolve().parent.parent.parent / "alembic.ini"
    alembic_cfg = Config(str(alembic_ini_path))
    alembic_cfg.set_main_option("sqlalchemy.url", test_db_url)

    # 1. Upgrade to head
    command.upgrade(alembic_cfg, "head")

    test_engine = create_engine(test_db_url)
    with test_engine.connect() as conn:
        tables = conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'alembic_%'")
        ).scalars().all()
        assert "organizations" in tables
        assert "environments" in tables
        assert "banking_systems" in tables
        assert "assessments" in tables
        assert "assessment_findings" in tables
        assert "remediation_plans" in tables
        assert "remediation_actions" in tables
        assert "audit_records" in tables

    test_engine.dispose()

    # 2. Downgrade to base
    command.downgrade(alembic_cfg, "base")

    test_engine = create_engine(test_db_url)
    with test_engine.connect() as conn:
        tables_after_downgrade = conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'alembic_%'")
        ).scalars().all()
        assert len(tables_after_downgrade) == 0

    test_engine.dispose()

    # 3. Re-upgrade to head
    command.upgrade(alembic_cfg, "head")

    test_engine = create_engine(test_db_url)
    with test_engine.connect() as conn:
        tables_reupgraded = conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'alembic_%'")
        ).scalars().all()
        assert len(tables_reupgraded) == 8

    test_engine.dispose()

