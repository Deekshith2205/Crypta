"""Integrated Security & Persistence Tests for SQLAlchemy Audit Hash Chain.

Covers all integrated merge and metadata-integrity requirements:
1. SQLAlchemy persistent audit record creation
2. Restart-safe recovery (across fresh engine/session instances)
3. HMAC-SHA256 signature creation and verification
4. Invalid signature detection (valid hash chain must NOT bypass signature verification)
5. Payload tampering detection
6. Record-hash tampering detection
7. Previous-hash tampering detection
8. Sequence-gap detection
9. Multi-organization isolation
10. Organization-specific external checkpoints
11. External checkpoint rollback / divergence detection
12. External checkpoint suffix-truncation detection
13. Idempotency scoped to organization and assessment
14. Concurrent record creation against SQLAlchemy persistence
15. Alembic migration upgrade/downgrade preserving existing Step 2-4 audit records
16. Independent tampering detection for organization_id, sequence_number, event_type,
    assessment_id, schema_version, signature_algorithm, and timestamp
17. V1 API compatibility through authoritative DB lookup without trusting client overrides
"""

import concurrent.futures
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.db.base import Base
from app.db.models import (
    Assessment,
    AssessmentStatus,
    AuditRecord as AuditRecordORM,
    BankingSystem,
    Environment,
    Organization,
)
from app.models.audit_chain import AuditVerificationStatus
from app.security.audit_key import AuditKeyManager
from app.security.external_checkpoint import (
    CheckpointError,
    InMemoryExternalCheckpointProvider,
)
from app.services.audit_chain_service import (
    AuditChainService,
    GENESIS_PREVIOUS_HASH,
    _build_signature_material,
    compute_sha256,
)


@pytest.fixture
def sqlite_file_env(tmp_path: Path):
    """Provides a persistent file-backed SQLite database, key manager, and external checkpoint provider."""
    db_path = tmp_path / "integrated_audit.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    engine = create_engine(
        db_url,
        connect_args={"check_same_thread": False, "timeout": 30.0},
        echo=False,
    )

    @event.listens_for(engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.close()

    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    # Seed two isolated organizations
    with session_factory() as sess:
        org_a = Organization(name="Alpha Clearing Bank", slug="alpha-clearing")
        org_b = Organization(name="Beta Settlement Bank", slug="beta-settlement")
        sess.add_all([org_a, org_b])
        sess.commit()
        org_a_id = org_a.id
        org_b_id = org_b.id

    km = AuditKeyManager(data_dir=tmp_path / "keys")
    ext_provider = InMemoryExternalCheckpointProvider(signing_key=b"test-ext-chk-key-32-bytes-long!!")

    try:
        yield {
            "db_url": db_url,
            "db_path": db_path,
            "engine": engine,
            "session_factory": session_factory,
            "org_a_id": org_a_id,
            "org_b_id": org_b_id,
            "key_manager": km,
            "checkpoint_provider": ext_provider,
            "tmp_path": tmp_path,
        }
    finally:
        engine.dispose()


def test_01_sqlalchemy_persistent_record_creation_with_hmac(sqlite_file_env):
    """1 & 3: Creating a record persists to SQLAlchemy AuditRecordORM with valid HMAC-SHA256 signature."""
    env = sqlite_file_env
    with env["session_factory"]() as sess:
        svc = AuditChainService(
            db=sess,
            organization_id=env["org_a_id"],
            key_manager=env["key_manager"],
            checkpoint_provider=env["checkpoint_provider"],
        )
        rec = svc.create_audit_record(
            assessment_data={"system": "CORE-01", "quantum_score": 88},
            assessment_id="SYS-CORE-01",
            event_type="ASSESSMENT_SEALED",
        )

        assert rec.record_id
        assert rec.sequence_number == 1
        assert rec.previous_hash == GENESIS_PREVIOUS_HASH
        assert rec.signature
        assert len(rec.signature) == 64

        orm_row = sess.execute(
            select(AuditRecordORM).where(AuditRecordORM.id == uuid.UUID(rec.record_id))
        ).scalar_one()
        assert orm_row.signature == rec.signature
        assert orm_row.signature_algorithm == "HMAC-SHA256"
        assert orm_row.assessment_ref == "SYS-CORE-01"
        assert orm_row.organization_id == env["org_a_id"]

        res = svc.verify_audit_record(rec, assessment_data={"system": "CORE-01", "quantum_score": 88})
        assert res.valid is True
        assert res.status == AuditVerificationStatus.VALID.value
        assert res.details["signature_valid"] is True
        assert res.details["ledger_verified"] is True


def test_02_restart_safe_recovery(sqlite_file_env):
    """2: Reconstructing a brand-new engine, session, KeyManager, and service recovers and verifies the chain."""
    env = sqlite_file_env
    with env["session_factory"]() as sess1:
        svc1 = AuditChainService(
            db=sess1,
            organization_id=env["org_a_id"],
            key_manager=env["key_manager"],
            checkpoint_provider=env["checkpoint_provider"],
        )
        r1 = svc1.create_audit_record({"step": 1}, assessment_id="SYS-1")
        r2 = svc1.create_audit_record({"step": 2}, assessment_id="SYS-2")
        chk = svc1.create_external_checkpoint()
        assert chk is not None
        assert chk.record_count == 2

    # Simulate process restart with new engine, new session_factory, and reloaded KeyManager
    new_engine = create_engine(env["db_url"], connect_args={"check_same_thread": False})
    new_sf = sessionmaker(bind=new_engine, expire_on_commit=False)
    new_km = AuditKeyManager(data_dir=env["tmp_path"] / "keys")
    try:
        svc2 = AuditChainService(
            session_factory=new_sf,
            organization_id=env["org_a_id"],
            key_manager=new_km,
            checkpoint_provider=env["checkpoint_provider"],
        )
        assert svc2.get_latest_hash() == r2.current_hash
        ledger_res = svc2.verify_ledger(require_external=True)
        assert ledger_res.valid is True
        assert ledger_res.status == AuditVerificationStatus.EXTERNALLY_ANCHORED.value
        assert ledger_res.records_checked == 2

        # Appending after restart links seamlessly from r2
        r3 = svc2.create_audit_record({"step": 3}, assessment_id="SYS-3")
        assert r3.sequence_number == 3
        assert r3.previous_hash == r2.current_hash
    finally:
        new_engine.dispose()


def test_03_valid_hash_chain_does_not_bypass_invalid_signature(sqlite_file_env):
    """4: A forged/invalid HMAC signature fails verification even if payload_hash and record_hash are valid."""
    env = sqlite_file_env
    with env["session_factory"]() as sess:
        svc = AuditChainService(
            db=sess,
            organization_id=env["org_a_id"],
            key_manager=env["key_manager"],
            checkpoint_provider=env["checkpoint_provider"],
        )
        rec = svc.create_audit_record({"score": 70}, assessment_id="SYS-SIG")

        # Tamper signature in DB directly while leaving payload_hash & record_hash untouched
        sess.execute(
            text("UPDATE audit_records SET signature = :bad_sig WHERE id = :rid"),
            {"bad_sig": "f" * 64, "rid": uuid.UUID(rec.record_id).hex},
        )
        sess.commit()

        ledger_res = svc.verify_ledger()
        assert ledger_res.valid is False
        assert ledger_res.status == AuditVerificationStatus.LEDGER_CORRUPTED.value
        assert "signature" in ledger_res.error.lower()

        # Also test valid signature made by attacker key on valid hash chain
        attacker_km = AuditKeyManager(data_dir=env["tmp_path"] / "attacker_keys")
        forged_sig = attacker_km.sign(
            _build_signature_material(
                record_id=rec.record_id,
                assessment_id=rec.assessment_id,
                assessment_hash=rec.assessment_hash,
                previous_hash=rec.previous_hash,
                current_hash=rec.current_hash,
                timestamp=rec.timestamp,
                organization_id=rec.organization_id,
                sequence_number=rec.sequence_number,
                event_type=rec.event_type,
                schema_version=rec.schema_version,
                signature_algorithm=rec.signature_algorithm,
            )
        )
        forged_rec = rec.model_copy(update={"signature": forged_sig})
        rec_res = svc.verify_audit_record(forged_rec)
        assert rec_res.valid is False
        assert rec_res.status == AuditVerificationStatus.INVALID_SIGNATURE.value


def test_04_valid_signature_does_not_bypass_ledger_membership(sqlite_file_env):
    """Valid HMAC signature created offline (store=False) fails ledger membership verification."""
    env = sqlite_file_env
    with env["session_factory"]() as sess:
        svc = AuditChainService(
            db=sess,
            organization_id=env["org_a_id"],
            key_manager=env["key_manager"],
        )
        unrecorded = svc.create_audit_record(
            {"score": 100},
            assessment_id="SYS-OFFLINE",
            store=False,
        )
        res = svc.verify_audit_record(unrecorded, check_ledger=True)
        assert res.valid is False
        assert res.status == AuditVerificationStatus.RECORD_NOT_IN_LEDGER.value


def test_05_tampering_payload_record_hash_previous_hash_and_sequence_gap(sqlite_file_env):
    """5, 6, 7, 8: Detects payload tampering, record_hash tampering, previous_hash tampering, and sequence gaps."""
    env = sqlite_file_env

    # 5. Payload tampering
    with env["session_factory"]() as sess:
        svc = AuditChainService(db=sess, organization_id=env["org_a_id"], key_manager=env["key_manager"])
        r1 = svc.create_audit_record({"risk": "HIGH"}, assessment_id="SYS-1")
        sess.execute(
            text("UPDATE audit_records SET canonical_payload = '{\"risk\":\"LOW\"}' WHERE id = :rid"),
            {"rid": uuid.UUID(r1.record_id).hex},
        )
        sess.commit()
        res = svc.verify_ledger()
        assert res.valid is False
        assert res.status == AuditVerificationStatus.LEDGER_CORRUPTED.value

    # Reset audit_records cleanly for next attack checks
    with env["session_factory"]() as sess:
        sess.execute(text("DELETE FROM audit_records"))
        sess.commit()

    # 6. Record-hash tampering
    with env["session_factory"]() as sess:
        svc = AuditChainService(db=sess, organization_id=env["org_a_id"], key_manager=env["key_manager"])
        r1 = svc.create_audit_record({"step": 1}, assessment_id="SYS-1")
        sess.execute(
            text("UPDATE audit_records SET record_hash = :fake WHERE id = :rid"),
            {"fake": "a" * 64, "rid": uuid.UUID(r1.record_id).hex},
        )
        sess.commit()
        res = svc.verify_ledger()
        assert res.valid is False
        assert res.status == AuditVerificationStatus.LEDGER_CORRUPTED.value

    with env["session_factory"]() as sess:
        sess.execute(text("DELETE FROM audit_records"))
        sess.commit()

    # 7. Previous-hash tampering
    with env["session_factory"]() as sess:
        svc = AuditChainService(db=sess, organization_id=env["org_a_id"], key_manager=env["key_manager"])
        svc.create_audit_record({"step": 1}, assessment_id="SYS-1")
        r2 = svc.create_audit_record({"step": 2}, assessment_id="SYS-2")
        sess.execute(
            text("UPDATE audit_records SET previous_hash = :fake WHERE id = :rid"),
            {"fake": "b" * 64, "rid": uuid.UUID(r2.record_id).hex},
        )
        sess.commit()
        res = svc.verify_ledger()
        assert res.valid is False
        assert res.status == AuditVerificationStatus.LEDGER_CORRUPTED.value

    with env["session_factory"]() as sess:
        sess.execute(text("DELETE FROM audit_records"))
        sess.commit()

    # 8. Sequence-gap detection
    with env["session_factory"]() as sess:
        svc = AuditChainService(db=sess, organization_id=env["org_a_id"], key_manager=env["key_manager"])
        svc.create_audit_record({"step": 1}, assessment_id="SYS-1")
        r2 = svc.create_audit_record({"step": 2}, assessment_id="SYS-2")
        svc.create_audit_record({"step": 3}, assessment_id="SYS-3")
        sess.execute(
            text("DELETE FROM audit_records WHERE id = :rid"),
            {"rid": uuid.UUID(r2.record_id).hex},
        )
        sess.commit()
        res = svc.verify_ledger()
        assert res.valid is False
        assert "sequence gap detected" in res.error.lower()


def test_06_multi_org_isolation_external_checkpoints_and_rollback_truncation(sqlite_file_env):
    """9, 10, 11, 12: Multi-org isolation, org-specific external checkpoints, rollback, and suffix-truncation."""
    env = sqlite_file_env
    shared_provider = env["checkpoint_provider"]

    with env["session_factory"]() as sess:
        svc_a = AuditChainService(
            db=sess,
            organization_id=env["org_a_id"],
            key_manager=env["key_manager"],
            checkpoint_provider=shared_provider,
        )
        svc_b = AuditChainService(
            db=sess,
            organization_id=env["org_b_id"],
            key_manager=env["key_manager"],
            checkpoint_provider=shared_provider,
        )

        # Even identical genesis payloads across two orgs must succeed independently
        a1 = svc_a.create_audit_record({"identical": True}, assessment_id="SYS-SHARED")
        a2 = svc_a.create_audit_record({"tx": "alpha-2"}, assessment_id="SYS-ALPHA-2")
        b1 = svc_b.create_audit_record({"identical": True}, assessment_id="SYS-SHARED")

        assert a1.record_id != b1.record_id
        assert a1.sequence_number == 1
        assert b1.sequence_number == 1
        assert a1.previous_hash == GENESIS_PREVIOUS_HASH
        assert b1.previous_hash == GENESIS_PREVIOUS_HASH

        # Anchor both orgs in shared external checkpoint provider
        chk_a = svc_a.create_external_checkpoint()
        chk_b = svc_b.create_external_checkpoint()
        assert chk_a.organization_id == str(env["org_a_id"])
        assert chk_b.organization_id == str(env["org_b_id"])
        assert chk_a.record_count == 2
        assert chk_b.record_count == 1

        # Cross-org verification fails: Org A record checked against Org B ledger
        cross_res = svc_b.verify_audit_record(a1, check_ledger=True)
        assert cross_res.valid is False
        assert cross_res.status == AuditVerificationStatus.RECORD_NOT_IN_LEDGER.value

        # Both chains verify cleanly as EXTERNALLY_ANCHORED
        assert svc_a.verify_ledger(require_external=True).status == AuditVerificationStatus.EXTERNALLY_ANCHORED.value
        assert svc_b.verify_ledger(require_external=True).status == AuditVerificationStatus.EXTERNALLY_ANCHORED.value

        # Suffix truncation on Org A only: delete a2
        sess.execute(
            text("DELETE FROM audit_records WHERE id = :rid"),
            {"rid": uuid.UUID(a2.record_id).hex},
        )
        sess.commit()

        trunc_a = svc_a.verify_ledger(require_external=True)
        assert trunc_a.valid is False
        assert trunc_a.status == AuditVerificationStatus.LEDGER_SUFFIX_TRUNCATION_DETECTED.value

        # Org B remains unaffected and externally anchored
        assert svc_b.verify_ledger(require_external=True).status == AuditVerificationStatus.EXTERNALLY_ANCHORED.value

        # Rollback / chain divergence on Org B: replace Org B's sole record with forged chain of same length (1)
        sess.execute(
            text("DELETE FROM audit_records WHERE organization_id = :oid"),
            {"oid": env["org_b_id"].hex},
        )
        sess.commit()
        svc_b.create_audit_record({"identical": "rewritten"}, assessment_id="SYS-SHARED")

        div_b = svc_b.verify_ledger(require_external=True)
        assert div_b.valid is False
        assert div_b.status == AuditVerificationStatus.LEDGER_ROLLBACK_DETECTED.value


def test_07_idempotency_scoped_to_organization_and_assessment(sqlite_file_env):
    """13: Idempotency returns existing record only within same organization AND same assessment."""
    env = sqlite_file_env
    payload = {"system": "PAYMENTS", "score": 65}

    with env["session_factory"]() as sess:
        svc_a = AuditChainService(db=sess, organization_id=env["org_a_id"], key_manager=env["key_manager"])
        svc_b = AuditChainService(db=sess, organization_id=env["org_b_id"], key_manager=env["key_manager"])

        rec_a1 = svc_a.create_audit_record(payload, assessment_id="SYS-IDEM")
        rec_a1_retry = svc_a.create_audit_record(payload, assessment_id="SYS-IDEM")
        assert rec_a1_retry.record_id == rec_a1.record_id
        assert len(svc_a.get_ledger()) == 1

        # Same payload, different assessment in same org -> new record appended
        rec_a2 = svc_a.create_audit_record(payload, assessment_id="SYS-OTHER")
        assert rec_a2.record_id != rec_a1.record_id
        assert len(svc_a.get_ledger()) == 2

        # Same payload and assessment_id in DIFFERENT org -> must NOT return Org A's record!
        rec_b1 = svc_b.create_audit_record(payload, assessment_id="SYS-IDEM")
        assert rec_b1.record_id != rec_a1.record_id
        assert rec_b1.organization_id == str(env["org_b_id"])
        assert len(svc_b.get_ledger()) == 1


def test_08_concurrent_sqlalchemy_record_creation(sqlite_file_env):
    """14: Concurrent appends across separate sessions/threads maintain contiguous sequences and valid chain."""
    env = sqlite_file_env
    num_workers = 8

    def worker(idx: int):
        svc = AuditChainService(
            session_factory=env["session_factory"],
            organization_id=env["org_a_id"],
            key_manager=env["key_manager"],
        )
        return svc.create_audit_record(
            {"worker": idx, "msg": f"concurrent-{idx}"},
            assessment_id=f"SYS-CONC-{idx}",
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=num_workers) as pool:
        results = list(pool.map(worker, range(num_workers)))

    assert len(results) == num_workers
    seqs = sorted(r.sequence_number for r in results)
    assert seqs == list(range(1, num_workers + 1))

    verifier = AuditChainService(
        session_factory=env["session_factory"],
        organization_id=env["org_a_id"],
        key_manager=env["key_manager"],
    )
    res = verifier.verify_ledger()
    assert res.valid is True
    assert res.records_checked == num_workers


def test_09_alembic_migration_preserves_existing_audit_records(tmp_path: Path):
    """15: Upgrading from Step 4 revision (4c7dbb1d9707) to head preserves existing records and supports downgrade."""
    db_path = tmp_path / "legacy_step4.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    ini_path = Path(__file__).resolve().parent.parent.parent / "alembic.ini"
    cfg = Config(str(ini_path))
    cfg.set_main_option("sqlalchemy.url", db_url)

    # 1. Migrate to Step 4 revision (pre-signature columns)
    command.upgrade(cfg, "4c7dbb1d9707")

    engine = create_engine(db_url)
    org_id = uuid.uuid4()
    asmt_id = uuid.uuid4()
    rec_id = uuid.uuid4()
    now_dt = datetime(2026, 10, 31, 12, 0, 0, tzinfo=timezone.utc)
    payload = '{"legacy":true}'
    p_hash = compute_sha256(payload)
    r_hash = compute_sha256(payload + GENESIS_PREVIOUS_HASH)

    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO organizations (id, name, slug, created_at, updated_at) "
                "VALUES (:id, :name, :slug, :ts, :ts)"
            ),
            {"id": org_id.hex, "name": "Legacy Bank", "slug": "legacy-bank", "ts": now_dt},
        )
        env_id = uuid.uuid4()
        sys_id = uuid.uuid4()
        conn.execute(
            text(
                "INSERT INTO environments (id, organization_id, name, environment_type, created_at, updated_at) "
                "VALUES (:id, :oid, 'Prod', 'production', :ts, :ts)"
            ),
            {"id": env_id.hex, "oid": org_id.hex, "ts": now_dt},
        )
        conn.execute(
            text(
                "INSERT INTO banking_systems (id, environment_id, name, system_type, criticality, "
                "data_sensitivity, retention_lifetime, network_exposure, migration_effort, active, metadata, created_at, updated_at) "
                "VALUES (:id, :eid, 'Core', 'CORE_BANKING', 'HIGH', 'CONFIDENTIAL', 'LONG', 'INTERNAL', 'HIGH', 1, '{}', :ts, :ts)"
            ),
            {"id": sys_id.hex, "eid": env_id.hex, "ts": now_dt},
        )
        conn.execute(
            text(
                "INSERT INTO assessments (id, banking_system_id, status, trigger_type, started_at, created_at) "
                "VALUES (:id, :sid, 'COMPLETED', 'MANUAL', :ts, :ts)"
            ),
            {"id": asmt_id.hex, "sid": sys_id.hex, "ts": now_dt},
        )
        conn.execute(
            text(
                "INSERT INTO audit_records (id, organization_id, assessment_id, sequence_number, event_type, "
                "canonical_payload, payload_hash, previous_hash, record_hash, created_at) "
                "VALUES (:id, :oid, :aid, 1, 'ASSESSMENT_SEALED', :payload, :ph, :prev, :rh, :ts)"
            ),
            {
                "id": rec_id.hex,
                "oid": org_id.hex,
                "aid": asmt_id.hex,
                "payload": payload,
                "ph": p_hash,
                "prev": GENESIS_PREVIOUS_HASH,
                "rh": r_hash,
                "ts": now_dt,
            },
        )
    engine.dispose()

    # 2. Upgrade to head (7b727fb6356d)
    command.upgrade(cfg, "head")

    engine = create_engine(db_url)
    sf = sessionmaker(bind=engine)
    with sf() as sess:
        migrated = sess.execute(
            select(AuditRecordORM).where(AuditRecordORM.id == rec_id)
        ).scalar_one()
        assert migrated.organization_id == org_id
        assert migrated.assessment_id == asmt_id
        assert migrated.assessment_ref == str(asmt_id)
        assert migrated.sequence_number == 1
        assert migrated.event_type == "ASSESSMENT_SEALED"
        assert migrated.canonical_payload == payload
        assert migrated.payload_hash == p_hash
        assert migrated.previous_hash == GENESIS_PREVIOUS_HASH
        assert migrated.record_hash == r_hash
        assert migrated.signature == ""
        assert migrated.signature_algorithm == "HMAC-SHA256"
        assert migrated.schema_version == "1.0.0"
        assert migrated.record_timestamp is not None

        # Pre-migration unsigned record must NOT pass HMAC verification silently!
        svc = AuditChainService(db=sess, organization_id=org_id)
        verify_res = svc.verify_audit_record(migrated)
        assert verify_res.valid is False
        assert verify_res.status == AuditVerificationStatus.INVALID_SIGNATURE.value
    engine.dispose()

    # 3. Verify downgrade preserves legacy columns and data
    command.downgrade(cfg, "4c7dbb1d9707")
    engine = create_engine(db_url)
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT organization_id, assessment_id, sequence_number, event_type, record_hash FROM audit_records")
        ).fetchone()
        assert row is not None
        assert row[0] == org_id.hex
        assert row[1] == asmt_id.hex
        assert row[2] == 1
        assert row[3] == "ASSESSMENT_SEALED"
        assert row[4] == r_hash
    engine.dispose()


def test_10_hmac_binds_all_immutable_metadata_fields(sqlite_file_env):
    """
    Changing any single bound metadata field independently (organization_id, sequence_number,
    event_type, assessment_id, schema_version, signature_algorithm, timestamp) must fail
    cryptographic verification.
    """
    env = sqlite_file_env
    with env["session_factory"]() as sess:
        svc = AuditChainService(
            db=sess,
            organization_id=env["org_a_id"],
            key_manager=env["key_manager"],
        )
        rec = svc.create_audit_record(
            assessment_data={"system": "CORE-META", "score": 91},
            assessment_id="SYS:COLON:BOUNDARY",
            event_type="ASSESSMENT_SEALED",
        )

        # Baseline verification succeeds (including ORM serialization/deserialization)
        orm_row = sess.execute(
            select(AuditRecordORM).where(AuditRecordORM.id == uuid.UUID(rec.record_id))
        ).scalar_one()
        assert svc.verify_audit_record(orm_row).valid is True
        assert svc.verify_audit_record(rec).valid is True

        # 1. organization_id tampering
        tampered_org = rec.model_copy(update={"organization_id": str(env["org_b_id"])})
        res_org = svc.verify_audit_record(tampered_org, check_ledger=False)
        assert res_org.valid is False
        assert res_org.status == AuditVerificationStatus.INVALID_SIGNATURE.value

        # 2. sequence_number tampering
        tampered_seq = rec.model_copy(update={"sequence_number": 99})
        res_seq = svc.verify_audit_record(tampered_seq, check_ledger=False)
        assert res_seq.valid is False
        assert res_seq.status == AuditVerificationStatus.INVALID_SIGNATURE.value

        # 3. event_type tampering
        tampered_evt = rec.model_copy(update={"event_type": "POLICY_OVERRIDE"})
        res_evt = svc.verify_audit_record(tampered_evt, check_ledger=False)
        assert res_evt.valid is False
        assert res_evt.status == AuditVerificationStatus.INVALID_SIGNATURE.value

        # 4. assessment_id tampering
        tampered_asmt = rec.model_copy(update={"assessment_id": "SYS:TAMPERED"})
        res_asmt = svc.verify_audit_record(tampered_asmt, check_ledger=False)
        assert res_asmt.valid is False
        assert res_asmt.status == AuditVerificationStatus.INVALID_SIGNATURE.value

        # 5. schema_version tampering
        tampered_schema = rec.model_copy(update={"schema_version": "2.0.0"})
        res_schema = svc.verify_audit_record(tampered_schema, check_ledger=False)
        assert res_schema.valid is False
        assert res_schema.status == AuditVerificationStatus.INVALID_SIGNATURE.value

        # 6. signature_algorithm tampering
        tampered_alg = rec.model_copy(update={"signature_algorithm": "HMAC-SHA512"})
        res_alg = svc.verify_audit_record(tampered_alg, check_ledger=False)
        assert res_alg.valid is False
        assert res_alg.status == AuditVerificationStatus.INVALID_SIGNATURE.value

        # 7. timestamp tampering
        tampered_ts = rec.model_copy(update={"timestamp": "2099-01-01T00:00:00+00:00"})
        res_ts = svc.verify_audit_record(tampered_ts, check_ledger=False)
        assert res_ts.valid is False
        assert res_ts.status == AuditVerificationStatus.INVALID_SIGNATURE.value


def test_11_db_metadata_tampering_caught_by_hmac_in_ledger_verification(sqlite_file_env):
    """Direct SQL mutation of event_type, assessment_ref, schema_version, signature_algorithm, or record_timestamp fails verify_ledger()."""
    env = sqlite_file_env
    mutations = [
        ("event_type", "FORGED_EVENT"),
        ("assessment_ref", "FORGED-SYS"),
        ("schema_version", "9.9.9"),
        ("signature_algorithm", "NONE"),
        ("record_timestamp", "2020-01-01T00:00:00+00:00"),
    ]
    for col, bad_val in mutations:
        with env["session_factory"]() as sess:
            sess.execute(text("DELETE FROM audit_records"))
            sess.commit()
            svc = AuditChainService(db=sess, organization_id=env["org_a_id"], key_manager=env["key_manager"])
            rec = svc.create_audit_record({"check": col}, assessment_id="SYS-DB-MUT", event_type="ASSESSMENT_SEALED")
            sess.execute(
                text(f"UPDATE audit_records SET {col} = :val WHERE id = :rid"),
                {"val": bad_val, "rid": uuid.UUID(rec.record_id).hex},
            )
            sess.commit()
            res = svc.verify_ledger()
            assert res.valid is False, f"Mutation of {col} should have failed verification"
            assert res.status == AuditVerificationStatus.LEDGER_CORRUPTED.value


def test_12_canonical_signature_input_prevents_delimiter_collision():
    """Values containing ':' delimiters cannot cause canonical signature material collisions."""
    m1 = _build_signature_material(
        record_id="rec-1",
        assessment_id="A:B",
        assessment_hash="h" * 64,
        previous_hash="p" * 64,
        current_hash="c" * 64,
        timestamp="2026-12-03T00:00:00+00:00",
        organization_id="org-1",
        sequence_number=1,
        event_type="C",
    )
    m2 = _build_signature_material(
        record_id="rec-1",
        assessment_id="A",
        assessment_hash="h" * 64,
        previous_hash="p" * 64,
        current_hash="c" * 64,
        timestamp="2026-12-03T00:00:00+00:00",
        organization_id="org-1",
        sequence_number=1,
        event_type="B:C",
    )
    assert m1 != m2


def test_13_v1_api_ledger_to_verify_roundtrip_and_untrusted_client_rejection(sqlite_file_env, monkeypatch):
    """
    V1 GET /api/audit/ledger -> POST /api/audit/verify works via authoritative DB lookup
    even though GET /api/audit/ledger omits internal fields (organization_id, sequence_number,
    event_type, canonical_payload), and rejects untrusted client overrides of those fields.
    """
    from fastapi.testclient import TestClient
    from app.main import app

    env = sqlite_file_env
    svc = AuditChainService(
        session_factory=env["session_factory"],
        organization_id=env["org_a_id"],
        key_manager=env["key_manager"],
    )
    rec = svc.create_audit_record(
        {"system_id": "BANK-V1-COMPAT", "score": 84},
        assessment_id="BANK-V1-COMPAT",
        event_type="ASSESSMENT_SEALED",
    )

    unbound_svc = AuditChainService(
        session_factory=env["session_factory"],
        key_manager=env["key_manager"],
    )

    monkeypatch.setattr("app.api.routes.DEFAULT_AUDIT_CHAIN_SERVICE", svc)
    monkeypatch.setattr("app.services.audit_chain_service.DEFAULT_AUDIT_CHAIN_SERVICE", svc)
    client = TestClient(app)

    # 1. GET /api/audit/ledger returns V1 fields without exposing secrets or internal org/seq fields
    ledger_resp = client.get("/api/audit/ledger?system_id=BANK-V1-COMPAT")
    assert ledger_resp.status_code == 200
    records = ledger_resp.json()["records"]
    assert len(records) == 1
    v1_rec = records[0]
    assert v1_rec["record_id"] == rec.record_id
    assert "organization_id" not in v1_rec
    assert "sequence_number" not in v1_rec
    assert "event_type" not in v1_rec

    # 2. POST /api/audit/verify succeeds using authoritative DB lookup
    verify_resp = client.post("/api/audit/verify", json={"record": v1_rec})
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True
    assert verify_resp.json()["status"] == AuditVerificationStatus.VALID.value

    # 3. Unbound service verifies V1 dict seamlessly via authoritative DB metadata
    assert unbound_svc.verify_audit_record(v1_rec).valid is True

    # 4. Untrusted client supplying spoofed organization_id or sequence_number is rejected
    spoofed_org_rec = dict(v1_rec, organization_id=str(env["org_b_id"]))
    spoofed_org_resp = client.post("/api/audit/verify", json={"record": spoofed_org_rec})
    assert spoofed_org_resp.status_code == 200
    assert spoofed_org_resp.json()["valid"] is False
    assert spoofed_org_resp.json()["status"] == AuditVerificationStatus.RECORD_NOT_IN_LEDGER.value

    res_unbound_org = unbound_svc.verify_audit_record(spoofed_org_rec)
    assert res_unbound_org.valid is False

    spoofed_seq_rec = dict(v1_rec, sequence_number=999)
    res_unbound_seq = unbound_svc.verify_audit_record(spoofed_seq_rec)
    assert res_unbound_seq.valid is False
    assert res_unbound_seq.status == AuditVerificationStatus.INVALID_SIGNATURE.value

    # 5. GET /api/audit/head works cleanly without leaking keys
    head_resp = client.get("/api/audit/head")
    assert head_resp.status_code == 200
    head_data = head_resp.json()
    assert head_data["chain_valid"] is True
    assert head_data["record_id"] == rec.record_id
    assert "key" not in head_data
