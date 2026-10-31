"""Persistent Audit Hash Chain Tests.
Phase 5 - Step 3: Persistent and restart-safe cryptographic audit ledger.
"""

import uuid
import hashlib
import pytest
from unittest.mock import patch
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
    AssessmentStatus,
    AuditRecord as AuditRecordORM,
)
from app.services.audit_chain_service import (
    AuditChainService,
    canonicalize_json,
    compute_sha256,
    GENESIS_PREVIOUS_HASH,
)


@pytest.fixture
def db_session():
    """Provides an isolated in-memory SQLite database session for persistent audit tests."""
    engine = create_engine("sqlite:///:memory:", echo=False)

    @event.listens_for(engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


@pytest.fixture
def sample_org(db_session: Session) -> Organization:
    """Fixture creating a standard test banking organization."""
    org = Organization(
        name="Global Reserve Financial Group",
        slug="global-reserve-group",
        description="Tier-1 settlement authority for quantum audit testing.",
    )
    db_session.add(org)
    db_session.commit()
    db_session.refresh(org)
    return org


# ---------------------------------------------------------------------------
# 1. Persistent Append
# ---------------------------------------------------------------------------

def test_persistent_append(db_session: Session, sample_org: Organization):
    """Test 1: Newly created audit record is persisted into database with correct sequence and hashes."""
    svc = AuditChainService(db=db_session, organization_id=sample_org.id)
    payload = {"system": "Core Banking", "quantum_score": 92.5, "priority": "P0"}

    record = svc.create_audit_record(
        assessment_data=payload,
        event_type="ASSESSMENT_SEALED",
    )

    assert record.record_id
    assert record.sequence_number == 1
    assert record.previous_hash == GENESIS_PREVIOUS_HASH
    assert len(record.assessment_hash) == 64
    assert len(record.current_hash) == 64

    # Verify persisted in database
    orm_rec = db_session.execute(
        select(AuditRecordORM).where(AuditRecordORM.id == uuid.UUID(record.record_id))
    ).scalar_one()

    assert orm_rec.sequence_number == 1
    assert orm_rec.organization_id == sample_org.id
    assert orm_rec.previous_hash == GENESIS_PREVIOUS_HASH
    assert orm_rec.payload_hash == record.assessment_hash
    assert orm_rec.record_hash == record.current_hash
    assert orm_rec.event_type == "ASSESSMENT_SEALED"


# ---------------------------------------------------------------------------
# 2. Record Retrieval
# ---------------------------------------------------------------------------

def test_record_retrieval(db_session: Session, sample_org: Organization):
    """Test 2: Records can be retrieved in ascending sequence order."""
    svc = AuditChainService(db=db_session, organization_id=sample_org.id)

    svc.create_audit_record({"action": "scan_1"}, event_type="SCAN_INITIAL")
    svc.create_audit_record({"action": "scan_2"}, event_type="SCAN_COMPLETED")

    records = svc.get_persisted_records()
    assert len(records) == 2
    assert records[0].sequence_number == 1
    assert records[1].sequence_number == 2
    assert records[0].event_type == "SCAN_INITIAL"
    assert records[1].event_type == "SCAN_COMPLETED"
    assert records[1].previous_hash == records[0].record_hash


# ---------------------------------------------------------------------------
# 3. Restart Persistence (Mandatory Service Reconstitution Test)
# ---------------------------------------------------------------------------

def test_restart_persistence(db_session: Session, sample_org: Organization):
    """
    Test 3 (Mandatory): Service instance is destroyed, a brand-new instance is created,
    and it successfully reloads and verifies the persisted chain.
    """
    # Phase 1: Initialize service and append records
    svc1 = AuditChainService(db=db_session, organization_id=sample_org.id)
    r1 = svc1.create_audit_record({"batch": 1, "target": "UPI Switch"})
    r2 = svc1.create_audit_record({"batch": 2, "target": "Payment Gateway"})
    r3 = svc1.create_audit_record({"batch": 3, "target": "Core Banking Ledger"})

    head_hash_svc1 = svc1.get_latest_hash()
    assert head_hash_svc1 == r3.current_hash

    # Phase 2: Destroy service instance
    del svc1

    # Phase 3: Create NEW service instance against the same database
    svc2 = AuditChainService(db=db_session, organization_id=sample_org.id)

    # Must immediately identify previous chain head
    assert svc2.get_latest_hash() == head_hash_svc1

    # Must verify the entire persisted chain successfully
    verify_res = svc2.verify_persisted_chain()
    assert verify_res.valid is True
    assert verify_res.records_checked == 3
    assert verify_res.details["head_hash"] == head_hash_svc1

    # Append new record with new service instance: must chain seamlessly from previous head
    r4 = svc2.create_audit_record({"batch": 4, "target": "ATM Processing"})
    assert r4.sequence_number == 4
    assert r4.previous_hash == head_hash_svc1

    # Re-verify full chain (now 4 records)
    verify_res_4 = svc2.verify_persisted_chain()
    assert verify_res_4.valid is True
    assert verify_res_4.records_checked == 4


# ---------------------------------------------------------------------------
# 4. Chain Verification
# ---------------------------------------------------------------------------

def test_chain_verification(db_session: Session, sample_org: Organization):
    """Test 4: Multi-record persistent chain verifies end-to-end cryptographic integrity."""
    svc = AuditChainService(db=db_session, organization_id=sample_org.id)

    for i in range(1, 5):
        svc.create_audit_record({"iteration": i, "status": "APPROVED"})

    result = svc.verify_persisted_chain()
    assert result.valid is True
    assert result.records_checked == 4
    assert result.details["chain_length"] == 4


# ---------------------------------------------------------------------------
# 5. Payload Tampering Test
# ---------------------------------------------------------------------------

def test_payload_tampering(db_session: Session, sample_org: Organization):
    """Test 5: Directly modifying canonical_payload in database fails verification."""
    svc = AuditChainService(db=db_session, organization_id=sample_org.id)

    svc.create_audit_record({"critical_risk": "RSA-2048", "score": 95})
    svc.create_audit_record({"critical_risk": "ECC-256", "score": 80})

    # Malicious actor changes payload directly in DB
    rec1 = db_session.execute(
        select(AuditRecordORM).where(AuditRecordORM.sequence_number == 1)
    ).scalar_one()
    rec1.canonical_payload = '{"critical_risk":"FAKE_SECURE","score":10}'
    db_session.commit()

    res = svc.verify_persisted_chain()
    assert res.valid is False
    assert "payload tampering detected" in res.error.lower() or "modified in storage" in res.error.lower()


# ---------------------------------------------------------------------------
# 6. Payload Hash Tampering Test
# ---------------------------------------------------------------------------

def test_payload_hash_tampering(db_session: Session, sample_org: Organization):
    """Test 6: Directly modifying payload_hash in database fails verification."""
    svc = AuditChainService(db=db_session, organization_id=sample_org.id)

    svc.create_audit_record({"event": "KEY_ROTATION"})
    svc.create_audit_record({"event": "POLICY_UPDATE"})

    db_session.execute(
        text("UPDATE audit_records SET payload_hash = '11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff' WHERE sequence_number = 2")
    )
    db_session.commit()

    res = svc.verify_persisted_chain()
    assert res.valid is False
    assert "tampering detected" in res.error.lower() or "modified in storage" in res.error.lower()


# ---------------------------------------------------------------------------
# 7. Previous Hash Tampering Test
# ---------------------------------------------------------------------------

def test_previous_hash_tampering(db_session: Session, sample_org: Organization):
    """Test 7: Modifying previous_hash in database breaks cryptographic continuity."""
    svc = AuditChainService(db=db_session, organization_id=sample_org.id)

    svc.create_audit_record({"step": 1})
    svc.create_audit_record({"step": 2})
    svc.create_audit_record({"step": 3})

    fake_prev = "f" * 64
    db_session.execute(
        text(f"UPDATE audit_records SET previous_hash = '{fake_prev}' WHERE sequence_number = 2")
    )
    db_session.commit()

    res = svc.verify_persisted_chain()
    assert res.valid is False
    assert "signature invalid" in res.error.lower() or "broken audit hash chain" in res.error.lower()


# ---------------------------------------------------------------------------
# 8. Record Hash Tampering Test
# ---------------------------------------------------------------------------

def test_record_hash_tampering(db_session: Session, sample_org: Organization):
    """Test 8: Modifying record_hash in database fails verification."""
    svc = AuditChainService(db=db_session, organization_id=sample_org.id)

    svc.create_audit_record({"step": 1})
    svc.create_audit_record({"step": 2})

    fake_record_hash = "a" * 64
    db_session.execute(
        text(f"UPDATE audit_records SET record_hash = '{fake_record_hash}' WHERE sequence_number = 1")
    )
    db_session.commit()

    res = svc.verify_persisted_chain()
    assert res.valid is False
    assert "signature invalid" in res.error.lower() or "broken" in res.error.lower()


# ---------------------------------------------------------------------------
# 9. Sequence Gap Detection
# ---------------------------------------------------------------------------

def test_sequence_gap(db_session: Session, sample_org: Organization):
    """Test 9: Deleting an intermediate record causes verification to detect sequence gap."""
    svc = AuditChainService(db=db_session, organization_id=sample_org.id)

    svc.create_audit_record({"rec": 1})
    svc.create_audit_record({"rec": 2})
    svc.create_audit_record({"rec": 3})

    # Delete sequence 2 to create a gap (1 -> 3)
    db_session.execute(text("DELETE FROM audit_records WHERE sequence_number = 2"))
    db_session.commit()

    res = svc.verify_persisted_chain()
    assert res.valid is False
    assert "sequence gap detected" in res.error.lower()


# ---------------------------------------------------------------------------
# 10. Multi-Organization Isolation
# ---------------------------------------------------------------------------

def test_multi_organization_isolation(db_session: Session):
    """
    Test 10: Organization A and Organization B maintain independent sequence numbers
    and cryptographic chains without collision or cross-contamination.
    """
    orgA = Organization(name="Bank Alpha", slug="bank-alpha")
    orgB = Organization(name="Bank Beta", slug="bank-beta")
    db_session.add_all([orgA, orgB])
    db_session.commit()

    svcA = AuditChainService(db=db_session, organization_id=orgA.id)
    svcB = AuditChainService(db=db_session, organization_id=orgB.id)

    # Append 2 records to Org A
    recA1 = svcA.create_audit_record({"bank": "Alpha", "tx": 1})
    recA2 = svcA.create_audit_record({"bank": "Alpha", "tx": 2})

    # Append 2 records to Org B
    recB1 = svcB.create_audit_record({"bank": "Beta", "tx": 1})
    recB2 = svcB.create_audit_record({"bank": "Beta", "tx": 2})

    # Assert sequence numbers are independent and both start at 1
    assert recA1.sequence_number == 1
    assert recA2.sequence_number == 2
    assert recB1.sequence_number == 1
    assert recB2.sequence_number == 2

    # Assert Genesis previous_hash for both
    assert recA1.previous_hash == GENESIS_PREVIOUS_HASH
    assert recB1.previous_hash == GENESIS_PREVIOUS_HASH

    # Assert Org B's sequence 1 did NOT chain from Org A's sequence 2
    assert recB1.previous_hash != recA2.current_hash

    # Verify both chains independently
    resA = svcA.verify_persisted_chain()
    assert resA.valid is True
    assert resA.records_checked == 2

    resB = svcB.verify_persisted_chain()
    assert resB.valid is True
    assert resB.records_checked == 2


# ---------------------------------------------------------------------------
# 11. Assessment Linkage
# ---------------------------------------------------------------------------

def test_assessment_linkage(db_session: Session, sample_org: Organization):
    """Test 11: Foreign key assessment linkage stores valid UUID or remains nullable."""
    env = Environment(organization_id=sample_org.id, name="Prod", environment_type="production")
    system = BankingSystem(environment=env, name="KYC Service", system_type="CUSTOMER_DATABASE")
    assessment = Assessment(banking_system=system, status=AssessmentStatus.COMPLETED.value)
    db_session.add_all([env, system, assessment])
    db_session.commit()

    svc = AuditChainService(db=db_session, organization_id=sample_org.id)

    # Record linked to actual Assessment row
    rec_linked = svc.create_audit_record(
        {"report": "assessment_done"},
        assessment_id=str(assessment.id),
    )
    orm_linked = db_session.execute(
        select(AuditRecordORM).where(AuditRecordORM.id == uuid.UUID(rec_linked.record_id))
    ).scalar_one()
    assert orm_linked.assessment_id == assessment.id

    # Record not linked to an assessment row (e.g. system report string or None)
    rec_unlinked = svc.create_audit_record(
        {"report": "general_ledger_seal"},
        assessment_id="NON_UUID_REPORT_STRING",
    )
    orm_unlinked = db_session.execute(
        select(AuditRecordORM).where(AuditRecordORM.id == uuid.UUID(rec_unlinked.record_id))
    ).scalar_one()
    assert orm_unlinked.assessment_id is None


# ---------------------------------------------------------------------------
# 12. Failed Transaction Behavior
# ---------------------------------------------------------------------------

def test_failed_transaction_behavior(db_session: Session, sample_org: Organization):
    """Test 12: Errors during append result in session rollback and do not persist corrupted records."""
    svc = AuditChainService(db=db_session, organization_id=sample_org.id)
    svc.create_audit_record({"valid": "first_record"})

    # Intentionally trigger database commit failure via mock to verify atomic rollback
    with patch.object(db_session, "commit", side_effect=RuntimeError("Database write failure")):
        with pytest.raises(RuntimeError):
            svc.create_audit_record({"should": "fail"})

    # Ensure original chain remains unaffected and intact
    res = svc.verify_persisted_chain()
    assert res.valid is True
    assert res.records_checked == 1


# ---------------------------------------------------------------------------
# 13. Multiple Records Verification
# ---------------------------------------------------------------------------

def test_multiple_records(db_session: Session, sample_org: Organization):
    """Test 13: 8 consecutive records persist and chain seamlessly."""
    svc = AuditChainService(db=db_session, organization_id=sample_org.id)

    for i in range(1, 9):
        svc.create_audit_record({"ledger_entry": i, "timestamp": datetime.now(timezone.utc).isoformat()})

    res = svc.verify_persisted_chain()
    assert res.valid is True
    assert res.records_checked == 8
    assert res.details["chain_length"] == 8


# ---------------------------------------------------------------------------
# 14. Empty Chain Verification
# ---------------------------------------------------------------------------

def test_empty_chain_verification(db_session: Session, sample_org: Organization):
    """Test 14: Verifying an empty organization chain returns valid=True with 0 records checked."""
    svc = AuditChainService(db=db_session, organization_id=sample_org.id)
    res = svc.verify_persisted_chain()
    assert res.valid is True
    assert res.records_checked == 0


# ---------------------------------------------------------------------------
# 15. Concurrent Conflicting Sequence Behavior
# ---------------------------------------------------------------------------

def test_concurrent_conflicting_sequence_behavior(db_session: Session, sample_org: Organization):
    """
    Test 15: Database uniqueness constraint uq_audit_org_sequence prevents duplicate sequence numbers,
    preventing chain forks under simultaneous write attempts.
    """
    svc = AuditChainService(db=db_session, organization_id=sample_org.id)
    rec1 = svc.create_audit_record({"seq": 1})

    # Attempt to insert another record with sequence 1 for the exact same organization
    duplicate_seq_record = AuditRecordORM(
        id=uuid.uuid4(),
        organization_id=sample_org.id,
        sequence_number=1,  # Conflict!
        event_type="MALICIOUS_FORK",
        canonical_payload="{}",
        payload_hash=compute_sha256("{}"),
        previous_hash=GENESIS_PREVIOUS_HASH,
        record_hash=compute_sha256("{}" + GENESIS_PREVIOUS_HASH),
        created_at=datetime.now(timezone.utc),
    )
    db_session.add(duplicate_seq_record)

    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # Verify original chain remains verified and uncorrupted
    res = svc.verify_persisted_chain()
    assert res.valid is True
    assert res.records_checked == 1
