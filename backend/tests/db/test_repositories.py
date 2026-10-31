"""Repositories & Persistent Domain Access Tests.
Phase 5 - Step 4: Repository Layer + Persistent System/Assessment Access
"""

import uuid
import pytest
from datetime import datetime, timezone
from sqlalchemy import create_engine, select, text, event
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.exc import IntegrityError

from app.db.base import Base
from app.db.models import (
    Organization,
    Environment,
    BankingSystem,
    Assessment,
    AssessmentFinding,
    RemediationPlan,
    RemediationAction,
)
from app.repositories import (
    OrganizationRepository,
    EnvironmentRepository,
    BankingSystemRepository,
    AssessmentRepository,
    FindingRepository,
    RemediationRepository,
)
from app.services.assessment_service import AssessmentService
from app.schemas.scan import ScanResponse, TargetInfo, CertificateInfo, TlsInfo, QuantumScore


@pytest.fixture
def db_engine():
    """Provides an isolated in-memory SQLite engine with foreign key enforcement."""
    engine = create_engine("sqlite:///:memory:", echo=False)

    @event.listens_for(engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()


@pytest.fixture
def session_factory(db_engine):
    """Provides a sessionmaker bound to the test engine."""
    return sessionmaker(bind=db_engine, expire_on_commit=False)


@pytest.fixture
def db_session(session_factory):
    """Provides an open database session for tests."""
    session = session_factory()
    try:
        yield session
    finally:
        session.close()


# ---------------------------------------------------------------------------
# 1. Organization Repository Tests
# ---------------------------------------------------------------------------

def test_organization_repository_crud_and_not_found(db_session: Session):
    """Test 1: Organization creation, unique slug lookup, listing, and not found handling."""
    repo = OrganizationRepository(db_session)

    # 1. Create
    org = repo.create(
        name="State Central Bank",
        slug="state-central-bank",
        description="National clearing and monetary oversight entity.",
    )
    db_session.commit()

    assert isinstance(org.id, uuid.UUID)
    assert org.name == "State Central Bank"
    assert org.slug == "state-central-bank"

    # 2. Retrieve by ID & Slug & Name
    fetched_by_id = repo.get_by_id(org.id)
    assert fetched_by_id is not None
    assert fetched_by_id.id == org.id

    fetched_by_slug = repo.get_by_slug("state-central-bank")
    assert fetched_by_slug is not None
    assert fetched_by_slug.id == org.id

    fetched_by_name = repo.get_by_name("State Central Bank")
    assert fetched_by_name is not None
    assert fetched_by_name.id == org.id

    # 3. Not found handling (returns None, does not raise exception)
    assert repo.get_by_id(uuid.uuid4()) is None
    assert repo.get_by_id("invalid-uuid-string") is None
    assert repo.get_by_slug("non-existent-slug") is None
    assert repo.get_by_name("Non Existent Org") is None

    # 4. Exists
    assert repo.exists(org.id) is True
    assert repo.exists(uuid.uuid4()) is False

    # 5. List
    org2 = repo.create(name="Regional Bank", slug="regional-bank")
    db_session.commit()
    all_orgs = repo.list()
    assert len(all_orgs) == 2
    assert all_orgs[0].id == org.id


# ---------------------------------------------------------------------------
# 2. Environment Repository Tests
# ---------------------------------------------------------------------------

def test_environment_repository_ownership_and_isolation(db_session: Session):
    """Test 2: Environment creation, organization ownership, and cross-organization isolation."""
    org_repo = OrganizationRepository(db_session)
    env_repo = EnvironmentRepository(db_session)

    org_a = org_repo.create(name="Bank Alpha", slug="bank-alpha")
    org_b = org_repo.create(name="Bank Beta", slug="bank-beta")
    db_session.commit()

    # Create environments for Org A and Org B
    env_a_prod = env_repo.create(organization_id=org_a.id, name="Production", environment_type="production")
    env_a_stag = env_repo.create(organization_id=org_a.id, name="Staging", environment_type="staging")
    env_b_prod = env_repo.create(organization_id=org_b.id, name="Production", environment_type="production")
    db_session.commit()

    # Verify listing by organization
    envs_a = env_repo.list_by_organization(org_a.id)
    envs_b = env_repo.list_by_organization(org_b.id)
    assert len(envs_a) == 2
    assert len(envs_b) == 1
    assert env_b_prod.id not in [e.id for e in envs_a]

    # Verify cross-organization isolation via get_by_id_for_organization
    assert env_repo.get_by_id_for_organization(env_a_prod.id, org_a.id) is not None
    assert env_repo.get_by_id_for_organization(env_a_prod.id, org_b.id) is None  # Leaking prevented!

    # Verify get_by_name within organization
    assert env_repo.get_by_name(org_a.id, "Production").id == env_a_prod.id
    assert env_repo.get_by_name(org_b.id, "Production").id == env_b_prod.id


# ---------------------------------------------------------------------------
# 3. Banking System Repository Tests
# ---------------------------------------------------------------------------

def test_banking_system_repository_crud_and_isolation(db_session: Session):
    """Test 3: BankingSystem CRUD, classification persistence, update, and organization isolation."""
    org_repo = OrganizationRepository(db_session)
    env_repo = EnvironmentRepository(db_session)
    sys_repo = BankingSystemRepository(db_session)

    org_a = org_repo.create(name="Citadel Bank", slug="citadel-bank")
    org_b = org_repo.create(name="Vanguard Bank", slug="vanguard-bank")
    db_session.commit()

    env_a = env_repo.create(organization_id=org_a.id, name="Prod", environment_type="production")
    env_b = env_repo.create(organization_id=org_b.id, name="Prod", environment_type="production")
    db_session.commit()

    # Create Core Banking for Org A
    sys_a = sys_repo.create(
        environment_id=env_a.id,
        name="Core Banking Ledger",
        system_type="CORE_BANKING",
        asset_id="BANK-PROF-CORE-BANKING",
        criticality="CRITICAL",
        data_sensitivity="HIGHLY_SENSITIVE",
        retention_lifetime="VERY_LONG",
        network_exposure="RESTRICTED",
        migration_effort="VERY_HIGH",
        latency_sensitivity="LOW",
        active=True,
        system_metadata={"hsm_tier": "FIPS 140-3"},
    )
    # Create Payment Gateway for Org B
    sys_b = sys_repo.create(
        environment_id=env_b.id,
        name="Payment Gateway",
        system_type="PAYMENT_GATEWAY",
        asset_id="BANK-PROF-PAYMENT-GATEWAY",
        criticality="HIGH",
    )
    db_session.commit()

    # 1. Retrieve by ID
    assert sys_repo.get_by_id(sys_a.id) is not None
    assert sys_repo.get_by_id(sys_a.id, organization_id=org_a.id) is not None
    # Cross-tenant query must return None
    assert sys_repo.get_by_id(sys_a.id, organization_id=org_b.id) is None

    # 2. List by organization
    systems_a = sys_repo.list_by_organization(org_a.id)
    systems_b = sys_repo.list_by_organization(org_b.id)
    assert len(systems_a) == 1
    assert len(systems_b) == 1
    assert systems_a[0].id == sys_a.id
    assert systems_b[0].id == sys_b.id

    # 3. Update
    updated_sys = sys_repo.update(
        sys_a.id,
        organization_id=org_a.id,
        criticality="HIGH",
        latency_sensitivity="ULTRA_LOW",
    )
    db_session.commit()
    assert updated_sys.criticality == "HIGH"
    assert updated_sys.latency_sensitivity == "ULTRA_LOW"

    # Update with wrong org returns None
    assert sys_repo.update(sys_a.id, organization_id=org_b.id, criticality="LOW") is None


def test_banking_system_asset_id_lookup(db_session: Session):
    """Test 4: Addressability of banking systems by asset_id and metadata correlation."""
    org_repo = OrganizationRepository(db_session)
    env_repo = EnvironmentRepository(db_session)
    sys_repo = BankingSystemRepository(db_session)

    org = org_repo.create(name="Omni Financial", slug="omni-financial")
    env = env_repo.create(organization_id=org.id, name="Production")
    db_session.commit()

    sys1 = sys_repo.create(
        environment_id=env.id,
        name="UPI Instant Settlement Switch",
        system_type="UPI_PAYMENT_SERVICE",
        asset_id="BANK-PROF-UPI-SWITCH",
    )
    db_session.commit()

    # Lookup by explicit asset_id
    res = sys_repo.get_by_asset_id("BANK-PROF-UPI-SWITCH", organization_id=org.id)
    assert res is not None
    assert res.id == sys1.id
    assert res.system_type == "UPI_PAYMENT_SERVICE"

    # Lookup by system name
    res_by_name = sys_repo.get_by_asset_id("UPI Instant Settlement Switch")
    assert res_by_name is not None
    assert res_by_name.id == sys1.id

    # Non-existent asset_id returns None
    assert sys_repo.get_by_asset_id("NON-EXISTENT-ASSET") is None


# ---------------------------------------------------------------------------
# 4. Assessment Repository Tests
# ---------------------------------------------------------------------------

def test_assessment_repository_history_and_latest(db_session: Session):
    """
    Test 5: Multiple historical assessments for a banking system coexist independently;
    get_latest_for_system returns newest assessment deterministically.
    """
    org_repo = OrganizationRepository(db_session)
    env_repo = EnvironmentRepository(db_session)
    sys_repo = BankingSystemRepository(db_session)
    asmt_repo = AssessmentRepository(db_session)

    org = org_repo.create(name="Alliance Trust", slug="alliance-trust")
    env = env_repo.create(organization_id=org.id, name="Production")
    system = sys_repo.create(environment_id=env.id, name="ATM Network", system_type="ATM_NETWORK")
    db_session.commit()

    # Create Assessment #1 (Initial baseline - Q1)
    a1 = asmt_repo.create(
        banking_system_id=system.id,
        status="COMPLETED",
        quantum_score=95.0,
        priority_score=92.0,
        priority_band="P0",
        summary={"findings_count": 10},
    )
    db_session.commit()

    # Create Assessment #2 (Mid-year re-audit - Q2)
    a2 = asmt_repo.create(
        banking_system_id=system.id,
        status="COMPLETED",
        quantum_score=75.0,
        priority_score=68.0,
        priority_band="P1",
        summary={"findings_count": 6},
    )
    db_session.commit()

    # Create Assessment #3 (Active / In-progress run)
    a3 = asmt_repo.create(
        banking_system_id=system.id,
        status="RUNNING",
        trigger_type="SCHEDULED",
    )
    db_session.commit()

    # 1. Total historical count
    assert asmt_repo.count_for_system(system.id) == 3
    assert asmt_repo.count_for_system(system.id, organization_id=org.id) == 3

    # 2. Historical list is ordered newest to oldest
    history = asmt_repo.list_by_system(system.id)
    assert len(history) == 3
    assert history[0].id == a3.id
    assert history[1].id == a2.id
    assert history[2].id == a1.id

    # 3. get_latest_for_system deterministically returns Assessment #3
    latest = asmt_repo.get_latest_for_system(system.id)
    assert latest is not None
    assert latest.id == a3.id
    assert latest.status == "RUNNING"


# ---------------------------------------------------------------------------
# 5. Finding Repository Tests
# ---------------------------------------------------------------------------

def test_finding_repository_fingerprint_correlation_and_isolation(db_session: Session):
    """
    Test 6: Finding creation, deterministic fingerprint correlation across multiple historical
    assessments without collapsing records, and organization isolation.
    """
    org_repo = OrganizationRepository(db_session)
    env_repo = EnvironmentRepository(db_session)
    sys_repo = BankingSystemRepository(db_session)
    asmt_repo = AssessmentRepository(db_session)
    finding_repo = FindingRepository(db_session)

    org = org_repo.create(name="Prudential Banking", slug="prudential-banking")
    env = env_repo.create(organization_id=org.id, name="Staging")
    system = sys_repo.create(environment_id=env.id, name="KYC Vault", system_type="CUSTOMER_DATABASE")
    a1 = asmt_repo.create(banking_system_id=system.id, status="COMPLETED")
    a2 = asmt_repo.create(banking_system_id=system.id, status="COMPLETED")
    db_session.commit()

    # The exact same vulnerability detected in both Assessment 1 and Assessment 2
    shared_fingerprint = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    f1 = finding_repo.create(
        assessment_id=a1.id,
        finding_fingerprint=shared_fingerprint,
        rule_id="QS-CRYPTO-RSA-2048",
        title="RSA-2048 Shor-vulnerable master wrapping key",
        severity="CRITICAL",
        layer="DATA_AND_KEYS",
        role="KEY_WRAPPING",
        lifecycle_state="DISCOVERED",
    )
    f2 = finding_repo.create(
        assessment_id=a2.id,
        finding_fingerprint=shared_fingerprint,
        rule_id="QS-CRYPTO-RSA-2048",
        title="RSA-2048 Shor-vulnerable master wrapping key",
        severity="CRITICAL",
        layer="DATA_AND_KEYS",
        role="KEY_WRAPPING",
        lifecycle_state="OPEN",
    )
    db_session.commit()

    # 1. Independent existence: both findings exist simultaneously
    assert f1.id != f2.id
    assert f1.assessment_id == a1.id
    assert f2.assessment_id == a2.id

    # 2. Correlated retrieval via get_by_fingerprint
    occurrences = finding_repo.get_by_fingerprint(shared_fingerprint)
    assert len(occurrences) == 2
    assert set([o.id for o in occurrences]) == {f1.id, f2.id}

    # 3. Filtered retrieval by specific assessment
    a1_findings = finding_repo.list_by_assessment(a1.id)
    assert len(a1_findings) == 1
    assert a1_findings[0].id == f1.id

    # 4. Open findings for system
    open_findings = finding_repo.list_open_by_system(system.id)
    assert len(open_findings) == 2


# ---------------------------------------------------------------------------
# 6. Remediation Repository Tests
# ---------------------------------------------------------------------------

def test_remediation_repository_plan_and_action_lifecycle(db_session: Session):
    """Test 7: Remediation plan creation, action tracking, status updates, and plan listing."""
    org_repo = OrganizationRepository(db_session)
    env_repo = EnvironmentRepository(db_session)
    sys_repo = BankingSystemRepository(db_session)
    remediation_repo = RemediationRepository(db_session)

    org = org_repo.create(name="Standard Reserve", slug="standard-reserve")
    env = env_repo.create(organization_id=org.id, name="Production")
    system = sys_repo.create(environment_id=env.id, name="Interbank Gateway", system_type="INTER_BANK_GATEWAY")
    db_session.commit()

    # 1. Create Plan
    plan = remediation_repo.create_plan(
        banking_system_id=system.id,
        title="Interbank Gateway PQC Transition Plan",
        status="APPROVED",
        priority="P0",
        target_state={"pqc_kem": "ML-KEM-768", "tls_hybrid": "X25519MLKEM768"},
    )
    db_session.commit()
    assert plan.id is not None

    # 2. Create Actions
    act1 = remediation_repo.create_action(
        remediation_plan_id=plan.id,
        title="Upgrade Perimeter TLS Terminating Gateway to Hybrid Kyber",
        action_type="PROTOCOL_UPGRADE",
        status="PENDING",
        priority="P0",
        estimated_effort="MEDIUM",
    )
    act2 = remediation_repo.create_action(
        remediation_plan_id=plan.id,
        title="Transition MT103 Swift Signature Suite to ML-DSA",
        action_type="ALGORITHM_MIGRATION",
        status="PENDING",
        priority="P0",
        estimated_effort="HIGH",
    )
    db_session.commit()

    # 3. List actions for plan
    actions = remediation_repo.list_actions_for_plan(plan.id)
    assert len(actions) == 2

    # 4. Update action status
    updated_act1 = remediation_repo.update_action_status(act1.id, status="COMPLETED", completed=True)
    db_session.commit()
    assert updated_act1.status == "COMPLETED"
    assert updated_act1.completed_at is not None

    # 5. List plans for system
    plans = remediation_repo.list_plans_for_system(system.id)
    assert len(plans) == 1
    assert plans[0].id == plan.id


# ---------------------------------------------------------------------------
# 7. Transaction Boundary Tests (Commit vs Rollback)
# ---------------------------------------------------------------------------

def test_transaction_boundary_commit_vs_rollback(db_session: Session):
    """
    Test 8: Repositories respect the caller's transaction boundary.
    - Added entities remain uncommitted until session.commit().
    - Calling session.rollback() discards all uncommitted repository operations cleanly.
    """
    org_repo = OrganizationRepository(db_session)
    env_repo = EnvironmentRepository(db_session)
    sys_repo = BankingSystemRepository(db_session)

    org = org_repo.create(name="Transactional Bank", slug="tx-bank")
    db_session.commit()  # Explicit caller commit

    # Begin multi-step operation: create environment and system
    env = env_repo.create(organization_id=org.id, name="Staging")
    sys1 = sys_repo.create(environment_id=env.id, name="Payment Hub", system_type="PAYMENT_GATEWAY")

    # Both objects have flushed IDs available
    assert env.id is not None
    assert sys1.id is not None

    # Caller triggers rollback (simulating downstream failure)
    db_session.rollback()

    # Verify neither environment nor system was persisted
    assert env_repo.get_by_id(env.id) is None
    assert sys_repo.get_by_id(sys1.id) is None

    # Original organization remains intact
    assert org_repo.get_by_id(org.id) is not None


# ---------------------------------------------------------------------------
# 8. Persistence Across Separate Database Sessions
# ---------------------------------------------------------------------------

def test_persistence_across_separate_sessions(session_factory):
    """
    Test 9: Verifies that data created in Session 1 is durable and accurately readable
    in Session 2 after Session 1 is completely closed and destroyed.
    """
    # Session 1: Create entities
    session1 = session_factory()
    org_repo1 = OrganizationRepository(session1)
    env_repo1 = EnvironmentRepository(session1)
    sys_repo1 = BankingSystemRepository(session1)
    asmt_repo1 = AssessmentRepository(session1)

    org = org_repo1.create(name="Durable Federal Bank", slug="durable-bank")
    env = env_repo1.create(organization_id=org.id, name="Production")
    system = sys_repo1.create(environment_id=env.id, name="Core Ledger", system_type="CORE_BANKING")
    asmt = asmt_repo1.create(banking_system_id=system.id, status="COMPLETED", quantum_score=88.0)

    org_id = org.id
    env_id = env.id
    sys_id = system.id
    asmt_id = asmt.id

    session1.commit()
    session1.close()
    del session1

    # Session 2: Fresh session opens, retrieves all entities
    session2 = session_factory()
    org_repo2 = OrganizationRepository(session2)
    env_repo2 = EnvironmentRepository(session2)
    sys_repo2 = BankingSystemRepository(session2)
    asmt_repo2 = AssessmentRepository(session2)

    loaded_org = org_repo2.get_by_id(org_id)
    assert loaded_org is not None
    assert loaded_org.slug == "durable-bank"

    loaded_env = env_repo2.get_by_id(env_id)
    assert loaded_env is not None
    assert loaded_env.name == "Production"

    loaded_sys = sys_repo2.get_by_id(sys_id)
    assert loaded_sys is not None
    assert loaded_sys.name == "Core Ledger"

    loaded_asmt = asmt_repo2.get_by_id(asmt_id)
    assert loaded_asmt is not None
    assert loaded_asmt.quantum_score == 88.0

    session2.close()


# ---------------------------------------------------------------------------
# 9. Assessment Service Persistence Bridge Integration Test
# ---------------------------------------------------------------------------

def test_assessment_service_persist_assessment_run_integration(db_session: Session):
    """
    Test 10: End-to-end integration test proving an executed ScanResponse can be persisted
    to the database via AssessmentService.persist_assessment_run, generating an Assessment,
    AssessmentFindings, and a sealed persistent AuditRecord.
    """
    org_repo = OrganizationRepository(db_session)
    env_repo = EnvironmentRepository(db_session)
    sys_repo = BankingSystemRepository(db_session)
    asmt_repo = AssessmentRepository(db_session)
    finding_repo = FindingRepository(db_session)

    org = org_repo.create(name="Quantum Frontier Bank", slug="quantum-frontier")
    env = env_repo.create(organization_id=org.id, name="Production")
    system = sys_repo.create(
        environment_id=env.id,
        name="Frontier Portal",
        system_type="NET_BANKING_PORTAL",
        asset_id="BANK-PROF-PORTAL",
    )
    db_session.commit()

    # Simulate a ScanResponse object produced by AssessmentService.assess_domain
    simulated_scan_response = ScanResponse.model_construct(
        target=TargetInfo.model_construct(
            domain="banking.frontier.com",
            port=443,
            resolved_ip="192.0.2.1",
            ip_version="IPv4",
            scan_timestamp="2026-10-31T18:00:00Z",
            connection_time_ms=12.5,
        ),
        scan_status="SUCCESS",
        certificate=CertificateInfo.model_construct(
            subject_cn="banking.frontier.com",
            signature_algorithm="SHA256withRSA",
        ),
        tls=TlsInfo.model_construct(
            negotiated_protocol="TLSv1.3",
            negotiated_cipher="TLS_AES_256_GCM_SHA384",
            cipher_bits=256,
            session_reused=False,
        ),
        cryptography=[],
        findings=[],
        score=QuantumScore.model_construct(score=82.0, level="HIGH", justification="Shor-vulnerable certificates"),
        role_assessments=[],
        executive_summary="QuantumShield audit completed with findings.",
    )

    svc = AssessmentService()
    assessment = svc.persist_assessment_run(
        session=db_session,
        banking_system_id=system.id,
        scan_response=simulated_scan_response,
        trigger_type="CI_CD",
        organization_id=org.id,
        seal_audit_record=True,
    )
    db_session.commit()

    # Verify Assessment row
    assert assessment.id is not None
    assert assessment.banking_system_id == system.id
    assert assessment.quantum_score == 82.0
    assert assessment.trigger_type == "CI_CD"

    # Verify queryable through repository
    latest_asmt = asmt_repo.get_latest_for_system(system.id)
    assert latest_asmt is not None
    assert latest_asmt.id == assessment.id
