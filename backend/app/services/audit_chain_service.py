"""Audit Hash Chain Service.
Implements tamper-evident cryptographic history for assessments and reports.
Uses SHA-256 over RFC 8785 compliant canonical JSON representations,
HMAC-SHA256 record signatures, organization-isolated SQLAlchemy persistence,
and independently verified external checkpoints.
"""

import hashlib
import hmac
import inspect
import json
import logging
import os
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Union

from sqlalchemy import func, inspect as sa_inspect, or_, select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.db.base import Base
from app.db.models.audit import AuditRecord as AuditRecordORM
from app.db.session import SessionLocal
from app.models.audit_chain import (
    AuditRecord as PydanticAuditRecord,
    AuditVerificationResult,
    AuditVerificationStatus,
)
from app.security.audit_key import AuditKeyManager, DEFAULT_AUDIT_KEY_MANAGER
from app.security.external_checkpoint import (
    BaseCheckpointProvider,
    CheckpointError,
    DEFAULT_EXTERNAL_CHECKPOINT_PROVIDER,
    InMemoryExternalCheckpointProvider,
    TrustedCheckpoint,
)

if TYPE_CHECKING:
    from app.security.audit_storage import AuditLedgerStorage

# Backwards-compatible alias for Pydantic AuditRecord
AuditRecord = PydanticAuditRecord

logger = logging.getLogger("quantumshield.audit")

GENESIS_PREVIOUS_HASH: str = "0" * 64
DEFAULT_ORGANIZATION_SLUG: str = "quantumshield-default-bank"
DEFAULT_ORGANIZATION_NAME: str = "QuantumShield Default Institution"

VOLATILE_FIELD_KEYS = {
    "timestamp",
    "scanned_at",
    "created_at",
    "generated_at",
    "report_id",
    "simulation_id",
    "record_id",
    "audit_record_id",
    "execution_time_ms",
    "latency_ms",
    "duration_ms",
}

# Process-wide per-organization write locks to serialize concurrent sequence allocation
_ORG_LOCKS_GUARD = threading.Lock()
_ORG_LOCKS: Dict[str, threading.RLock] = {}


def _get_org_lock(org_key: Optional[Union[str, uuid.UUID]]) -> threading.RLock:
    key = str(org_key) if org_key is not None else "__global__"
    with _ORG_LOCKS_GUARD:
        lock = _ORG_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _ORG_LOCKS[key] = lock
        return lock


def strip_volatile_fields(data: Any) -> Any:
    """Recursively removes volatile timestamps, generated report IDs, and execution latency fields."""
    if hasattr(data, "model_dump"):
        data = data.model_dump(mode="json")
    elif hasattr(data, "dict"):
        data = data.dict()

    if isinstance(data, dict):
        return {
            k: strip_volatile_fields(v)
            for k, v in data.items()
            if k.lower() not in VOLATILE_FIELD_KEYS
        }
    elif isinstance(data, list):
        return [strip_volatile_fields(item) for item in data]
    else:
        return data


def canonicalize_json(data: Any, strip_volatile: bool = False) -> str:
    """
    Produces deterministic, RFC 8785 canonical JSON serialization:
    - Sorts dictionary keys lexicographically
    - Uses compact formatting (no indentation, no extra whitespace after ':' or ',')
    - Handles nested dictionaries, lists, and primitives consistently
    - Optionally strips volatile metadata fields
    """
    if hasattr(data, "model_dump"):
        data = data.model_dump(mode="json")
    elif hasattr(data, "dict"):
        data = data.dict()

    if strip_volatile:
        data = strip_volatile_fields(data)

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def compute_sha256(data_str: str) -> str:
    """Computes SHA-256 hexadecimal digest of UTF-8 encoded string."""
    return hashlib.sha256(data_str.encode("utf-8")).hexdigest()


def compute_payload_hash(data: Any) -> str:
    """Computes deterministic SHA-256 content hash of assessment payload with volatile metadata excluded."""
    canonical = canonicalize_json(data, strip_volatile=True)
    return compute_sha256(canonical)


def _format_orm_timestamp(orm_rec: AuditRecordORM) -> str:
    """Formats timestamp deterministically, prioritizing exact stored record_timestamp."""
    stored_ts = getattr(orm_rec, "record_timestamp", None)
    if stored_ts:
        return stored_ts
    created_at = getattr(orm_rec, "created_at", None)
    if created_at is None:
        return ""
    if getattr(created_at, "tzinfo", None) is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    return created_at.isoformat()


def _orm_to_pydantic(orm_rec: AuditRecordORM) -> PydanticAuditRecord:
    """Explicit adapter converting SQLAlchemy AuditRecordORM to Pydantic AuditRecord."""
    a_ref = getattr(orm_rec, "assessment_ref", None)
    if a_ref is not None:
        a_id = a_ref
    elif orm_rec.assessment_id is not None:
        a_id = str(orm_rec.assessment_id)
    else:
        a_id = ""

    return PydanticAuditRecord(
        record_id=str(orm_rec.id),
        assessment_id=a_id,
        assessment_hash=orm_rec.payload_hash,
        previous_hash=orm_rec.previous_hash,
        current_hash=orm_rec.record_hash,
        timestamp=_format_orm_timestamp(orm_rec),
        signature=getattr(orm_rec, "signature", "") or "",
        signature_algorithm=getattr(orm_rec, "signature_algorithm", "HMAC-SHA256") or "HMAC-SHA256",
        schema_version=getattr(orm_rec, "schema_version", "1.0.0") or "1.0.0",
        canonical_payload=orm_rec.canonical_payload,
        organization_id=str(orm_rec.organization_id),
        sequence_number=orm_rec.sequence_number,
        event_type=orm_rec.event_type,
    )


def _build_signature_material(
    record_id: str,
    assessment_id: str,
    assessment_hash: str,
    previous_hash: str,
    current_hash: str,
    timestamp: str,
    organization_id: Optional[str] = None,
    sequence_number: Optional[int] = None,
    event_type: Optional[str] = None,
    schema_version: str = "1.0.0",
    signature_algorithm: str = "HMAC-SHA256",
) -> bytes:
    """
    Constructs unambiguous RFC 8785 canonical JSON signature input material
    binding all immutable audit-record metadata for HMAC-SHA256 verification.
    """
    payload = {
        "assessment_hash": assessment_hash,
        "assessment_id": assessment_id,
        "current_hash": current_hash,
        "event_type": event_type,
        "organization_id": organization_id,
        "previous_hash": previous_hash,
        "record_id": record_id,
        "schema_version": schema_version,
        "sequence_number": sequence_number,
        "signature_algorithm": signature_algorithm,
        "timestamp": timestamp,
    }
    return canonicalize_json(payload, strip_volatile=False).encode("utf-8")


class AuditPersistenceAdapter:
    """
    Authoritative persistence adapter bridging AuditChainService to SQLAlchemy AuditRecordORM.
    Supports both caller-managed SQLAlchemy Sessions and thread-safe session_factory scopes.
    Enforces strict multi-organization isolation and transactional atomicity.
    """

    def __init__(
        self,
        session: Optional[Session] = None,
        session_factory: Optional[Any] = None,
    ):
        if session is None and session_factory is None:
            raise ValueError("AuditPersistenceAdapter requires either a Session or session_factory.")
        self.session: Optional[Session] = session
        self._session_factory = session_factory
        self._schema_lock = threading.Lock()
        self._schema_initialized = False

    def _ensure_schema(self, sess: Session) -> None:
        """Lazily ensures database tables exist when running via default session_factory."""
        if self._schema_initialized or self.session is not None:
            return
        with self._schema_lock:
            if self._schema_initialized:
                return
            bind = sess.get_bind()
            if bind is not None:
                inspector = sa_inspect(bind)
                if not inspector.has_table("audit_records"):
                    import app.db.models  # noqa: F401 - ensures all ORM tables are registered
                    Base.metadata.create_all(bind=bind)
            self._schema_initialized = True

    @contextmanager
    def _session_scope(self):
        if self.session is not None:
            yield self.session
        else:
            sess: Session = self._session_factory()
            try:
                self._ensure_schema(sess)
                yield sess
            finally:
                sess.close()

    def get_or_create_default_organization(self) -> uuid.UUID:
        """Ensure a default organization exists for audit records when none is explicitly specified."""
        from app.db.models.organization import Organization

        with self._session_scope() as sess:
            stmt = select(Organization).where(Organization.slug == DEFAULT_ORGANIZATION_SLUG)
            org = sess.execute(stmt).scalar_one_or_none()
            if org is not None:
                return org.id

            org = Organization(
                name=DEFAULT_ORGANIZATION_NAME,
                slug=DEFAULT_ORGANIZATION_SLUG,
                description="Default financial organization for persistent cryptographic audits.",
            )
            try:
                sess.add(org)
                sess.commit()
                sess.refresh(org)
                return org.id
            except IntegrityError:
                sess.rollback()
                org = sess.execute(stmt).scalar_one()
                return org.id

    def _lock_organization_in_session(self, sess: Session, organization_id: uuid.UUID) -> None:
        """Locks the parent organization row on row-locking backends (PostgreSQL) to serialize sequence allocation."""
        from app.db.models.organization import Organization

        bind = sess.get_bind()
        if bind is not None and bind.dialect.name != "sqlite":
            stmt = (
                select(Organization.id)
                .where(Organization.id == organization_id)
                .with_for_update()
            )
            sess.execute(stmt).scalar_one_or_none()

    def get_latest_record(
        self,
        organization_id: uuid.UUID,
        for_update: bool = False,
        sess: Optional[Session] = None,
    ) -> Optional[AuditRecordORM]:
        """Fetch the most recent audit record for an organization by sequence_number."""
        def _query(active_sess: Session) -> Optional[AuditRecordORM]:
            if for_update:
                self._lock_organization_in_session(active_sess, organization_id)
            stmt = (
                select(AuditRecordORM)
                .where(AuditRecordORM.organization_id == organization_id)
                .order_by(AuditRecordORM.sequence_number.desc())
                .limit(1)
            )
            rec = active_sess.execute(stmt).scalar_one_or_none()
            if rec is not None and self.session is None:
                active_sess.expunge(rec)
            return rec

        if sess is not None:
            return _query(sess)
        with self._session_scope() as scoped_sess:
            return _query(scoped_sess)

    def get_record_by_id(
        self,
        record_id: Union[str, uuid.UUID],
        organization_id: Optional[uuid.UUID] = None,
    ) -> Optional[AuditRecordORM]:
        """Look up a persisted audit record by ID, optionally enforcing organization isolation."""
        try:
            rec_uuid = uuid.UUID(str(record_id))
        except (ValueError, TypeError):
            return None

        with self._session_scope() as sess:
            stmt = select(AuditRecordORM).where(AuditRecordORM.id == rec_uuid)
            if organization_id is not None:
                stmt = stmt.where(AuditRecordORM.organization_id == organization_id)
            rec = sess.execute(stmt).scalar_one_or_none()
            if rec is not None and self.session is None:
                sess.expunge(rec)
            return rec

    def _build_assessment_filter(self, assessment_id: str):
        conditions = [AuditRecordORM.assessment_ref == str(assessment_id)]
        try:
            candidate_uuid = uuid.UUID(str(assessment_id))
            conditions.append(AuditRecordORM.assessment_id == candidate_uuid)
        except (ValueError, TypeError):
            pass
        return or_(*conditions)

    def get_latest_record_for_system(
        self,
        system_id: str,
        organization_id: uuid.UUID,
        sess: Optional[Session] = None,
    ) -> Optional[AuditRecordORM]:
        """Fetch the latest audit record matching an assessment/system identifier within an organization."""
        if not system_id:
            return None

        def _query(active_sess: Session) -> Optional[AuditRecordORM]:
            stmt = (
                select(AuditRecordORM)
                .where(
                    AuditRecordORM.organization_id == organization_id,
                    self._build_assessment_filter(str(system_id)),
                )
                .order_by(AuditRecordORM.sequence_number.desc())
                .limit(1)
            )
            rec = active_sess.execute(stmt).scalar_one_or_none()
            if rec is not None and self.session is None:
                active_sess.expunge(rec)
            return rec

        if sess is not None:
            return _query(sess)
        with self._session_scope() as scoped_sess:
            return _query(scoped_sess)

    def get_records(
        self,
        organization_id: uuid.UUID,
        limit: Optional[int] = None,
        offset: int = 0,
        assessment_id: Optional[str] = None,
    ) -> List[AuditRecordORM]:
        """Fetch audit records for an organization in ascending sequence order."""
        with self._session_scope() as sess:
            stmt = (
                select(AuditRecordORM)
                .where(AuditRecordORM.organization_id == organization_id)
            )
            if assessment_id:
                stmt = stmt.where(self._build_assessment_filter(str(assessment_id)))
            stmt = stmt.order_by(AuditRecordORM.sequence_number.asc())
            if offset:
                stmt = stmt.offset(offset)
            if limit is not None:
                stmt = stmt.limit(limit)
            records = list(sess.execute(stmt).scalars().all())
            if self.session is None:
                for rec in records:
                    sess.expunge(rec)
            return records

    def get_record_count(
        self,
        organization_id: uuid.UUID,
        assessment_id: Optional[str] = None,
    ) -> int:
        """Count audit records for an organization (optionally filtered by assessment/system ID)."""
        with self._session_scope() as sess:
            stmt = select(func.count(AuditRecordORM.id)).where(
                AuditRecordORM.organization_id == organization_id
            )
            if assessment_id:
                stmt = stmt.where(self._build_assessment_filter(str(assessment_id)))
            return int(sess.execute(stmt).scalar() or 0)

    def append_record(
        self,
        record: AuditRecordORM,
        sess: Optional[Session] = None,
    ) -> AuditRecordORM:
        """
        Persist a new audit record atomically.
        Commits immediately. Rolls back completely on failure.
        """
        def _write(active_sess: Session) -> AuditRecordORM:
            try:
                active_sess.add(record)
                active_sess.commit()
                active_sess.refresh(record)
                if self.session is None:
                    active_sess.expunge(record)
                return record
            except Exception:
                active_sess.rollback()
                raise

        if sess is not None:
            return _write(sess)
        with self._session_scope() as scoped_sess:
            return _write(scoped_sess)

    def check_assessment_exists(
        self,
        assessment_id: uuid.UUID,
        sess: Optional[Session] = None,
    ) -> bool:
        """Verify whether an assessment exists to satisfy the foreign key constraint."""
        from app.db.models.assessment import Assessment

        def _query(active_sess: Session) -> bool:
            stmt = select(Assessment.id).where(Assessment.id == assessment_id)
            return active_sess.execute(stmt).scalar_one_or_none() is not None

        if sess is not None:
            return _query(sess)
        with self._session_scope() as scoped_sess:
            return _query(scoped_sess)


class SQLAlchemyAuditStorageFacade:
    """
    Read-only / query compatibility facade exposing AuditLedgerStorage-compatible read methods
    backed directly by the authoritative SQLAlchemy AuditPersistenceAdapter.
    """

    def __init__(
        self,
        adapter: AuditPersistenceAdapter,
        default_org_id: Optional[uuid.UUID] = None,
    ):
        self._adapter = adapter
        self._default_org_id = default_org_id

    def _org_id(self, organization_id: Optional[Union[str, uuid.UUID]] = None) -> uuid.UUID:
        if organization_id is not None:
            return uuid.UUID(str(organization_id))
        if self._default_org_id is not None:
            return self._default_org_id
        return self._adapter.get_or_create_default_organization()

    def get_record_count(
        self,
        assessment_id: Optional[str] = None,
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> int:
        return self._adapter.get_record_count(
            organization_id=self._org_id(organization_id),
            assessment_id=assessment_id,
        )

    def get_records(
        self,
        limit: int = 50,
        offset: int = 0,
        assessment_id: Optional[str] = None,
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> List[PydanticAuditRecord]:
        orm_records = self._adapter.get_records(
            organization_id=self._org_id(organization_id),
            limit=limit,
            offset=offset,
            assessment_id=assessment_id,
        )
        return [_orm_to_pydantic(rec) for rec in orm_records]

    def get_record_by_id(
        self,
        record_id: str,
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> Optional[PydanticAuditRecord]:
        orm_rec = self._adapter.get_record_by_id(
            record_id=record_id,
            organization_id=self._org_id(organization_id),
        )
        return _orm_to_pydantic(orm_rec) if orm_rec is not None else None

    def get_latest_hash(
        self,
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> str:
        latest = self._adapter.get_latest_record(self._org_id(organization_id))
        return latest.record_hash if latest is not None else GENESIS_PREVIOUS_HASH


class AuditChainService:
    """
    Manages creation, storage, signing, external checkpointing, and cryptographic
    verification of tamper-evident audit records.
    Uses SQLAlchemy AuditRecordORM as the authoritative database persistence layer,
    with optional legacy AuditLedgerStorage support for isolated storage tests and
    in-memory fallback for ephemeral unit tests.
    """

    def __init__(
        self,
        db: Optional[Session] = None,
        organization_id: Optional[Union[str, uuid.UUID]] = None,
        storage: Optional["AuditLedgerStorage"] = None,
        key_manager: Optional[AuditKeyManager] = None,
        checkpoint_provider: Optional[BaseCheckpointProvider] = None,
        session_factory: Optional[Any] = None,
    ):
        self.db: Optional[Session] = db
        self.organization_id: Optional[uuid.UUID] = (
            uuid.UUID(str(organization_id)) if organization_id else None
        )
        self._key_manager = key_manager if key_manager is not None else DEFAULT_AUDIT_KEY_MANAGER
        self._checkpoint_provider = (
            checkpoint_provider
            if checkpoint_provider is not None
            else DEFAULT_EXTERNAL_CHECKPOINT_PROVIDER
        )
        self._lock = threading.RLock()
        self._in_memory_fallback: List[PydanticAuditRecord] = []
        # Alias preserved for Phase 5 Step 3 in-memory callers
        self._ledger: List[PydanticAuditRecord] = self._in_memory_fallback

        if db is not None or session_factory is not None:
            self.adapter: Optional[AuditPersistenceAdapter] = AuditPersistenceAdapter(
                session=db,
                session_factory=session_factory,
            )
            self._storage: Optional[Any] = SQLAlchemyAuditStorageFacade(
                self.adapter,
                default_org_id=self.organization_id,
            )
        elif storage is not None:
            self.adapter = None
            self._storage = storage
        else:
            self.adapter = None
            self._storage = None

    def _resolve_organization_id(
        self, org_id_override: Optional[Union[str, uuid.UUID]] = None
    ) -> Optional[uuid.UUID]:
        """Resolves target organization UUID using override, instance attribute, or default."""
        if org_id_override:
            return uuid.UUID(str(org_id_override))
        if self.organization_id:
            return self.organization_id
        if self.adapter:
            return self.adapter.get_or_create_default_organization()
        return None

    def get_latest_hash(
        self, organization_id: Optional[Union[str, uuid.UUID]] = None
    ) -> str:
        """
        Returns the current_hash of the latest record or GENESIS_PREVIOUS_HASH.
        When SQLAlchemy persistence is active, retrieves the latest hash scoped to the organization.
        """
        if self.adapter:
            org_id = self._resolve_organization_id(organization_id)
            latest = self.adapter.get_latest_record(org_id)
            if latest is not None:
                return latest.record_hash
            return GENESIS_PREVIOUS_HASH

        if self._storage is not None:
            return self._storage.get_latest_hash()

        if organization_id is not None:
            org_str = str(organization_id)
            for rec in reversed(self._in_memory_fallback):
                if rec.organization_id == org_str:
                    return rec.current_hash
            return GENESIS_PREVIOUS_HASH

        if not self._in_memory_fallback:
            return GENESIS_PREVIOUS_HASH
        return self._in_memory_fallback[-1].current_hash

    def get_latest_record_for_system(
        self,
        system_id: Optional[str],
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> Optional[PydanticAuditRecord]:
        """Returns the latest audit record for a given system/assessment scoped to the organization."""
        if not system_id:
            return None
        target_sys = str(system_id)

        if self.adapter:
            org_id = self._resolve_organization_id(organization_id)
            orm_rec = self.adapter.get_latest_record_for_system(target_sys, org_id)
            return _orm_to_pydantic(orm_rec) if orm_rec is not None else None

        if self._storage is not None:
            count = self._storage.get_record_count(assessment_id=target_sys)
            if count > 0:
                records = self._storage.get_records(
                    limit=1, offset=count - 1, assessment_id=target_sys
                )
                if records:
                    return records[0]
            return None

        org_str = str(organization_id) if organization_id is not None else (
            str(self.organization_id) if self.organization_id is not None else None
        )
        for rec in reversed(self._in_memory_fallback):
            if rec.assessment_id == target_sys:
                if org_str is None or rec.organization_id == org_str:
                    return rec
        return None

    @property
    def is_external_checkpoint_mandatory(self) -> bool:
        """Returns True if QS_REQUIRE_EXTERNAL_CHECKPOINT is set in environment."""
        val = os.environ.get("QS_REQUIRE_EXTERNAL_CHECKPOINT", "").strip().lower()
        return val in ("1", "true", "yes", "mandatory", "required")

    def _get_latest_external_checkpoint(
        self, organization_id: Optional[str] = None
    ) -> Optional[TrustedCheckpoint]:
        """Safely queries the external checkpoint provider with optional organization_id support."""
        provider = self._checkpoint_provider
        if provider is None:
            return None
        if organization_id is not None:
            try:
                sig = inspect.signature(provider.get_latest_checkpoint)
                if "organization_id" in sig.parameters:
                    return provider.get_latest_checkpoint(organization_id=organization_id)
            except (TypeError, ValueError):
                pass
        return provider.get_latest_checkpoint()

    def _should_auto_checkpoint(self, auto_checkpoint: Optional[bool]) -> bool:
        if auto_checkpoint is not None:
            return auto_checkpoint
        return bool(
            self.is_external_checkpoint_mandatory
            or (
                self._checkpoint_provider is not None
                and self._checkpoint_provider.is_configured()
                and not isinstance(
                    self._checkpoint_provider, InMemoryExternalCheckpointProvider
                )
            )
        )

    def _finalize_external_checkpoint_on_store(
        self,
        record: PydanticAuditRecord,
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> Optional[TrustedCheckpoint]:
        """
        Finalizes external checkpoint anchoring after an audit record is committed to storage.
        Ensures checkpoint corresponds to the actual persisted ledger state.
        Handles mandatory vs optional policies safely.
        """
        is_mandatory = self.is_external_checkpoint_mandatory
        provider = self._checkpoint_provider

        if provider is None or not provider.is_configured():
            if is_mandatory:
                logger.error("Mandatory external audit checkpointing failed: provider is unconfigured.")
                raise CheckpointError("Mandatory external audit checkpointing failed: provider is unconfigured.")
            return None

        try:
            return self.create_external_checkpoint(organization_id=organization_id)
        except Exception as exc:
            logger.error(
                "Failed to anchor external checkpoint after storing record %s: %s",
                record.record_id,
                exc,
            )
            if is_mandatory:
                raise CheckpointError(f"Mandatory external audit checkpointing failed: {exc}") from exc
            return None

    def create_audit_record(
        self,
        assessment_data: Any,
        assessment_id: Optional[Union[str, uuid.UUID]] = None,
        previous_hash: Optional[str] = None,
        store: bool = True,
        event_type: str = "ASSESSMENT_SEALED",
        organization_id: Optional[Union[str, uuid.UUID]] = None,
        auto_checkpoint: Optional[bool] = None,
    ) -> PydanticAuditRecord:
        """
        Creates a new tamper-evident audit record using RFC 8785 + SHA-256 hash chaining + HMAC-SHA256 signing:
        1. canonical_json = canonicalize_json(assessment_data, strip_volatile=True)
        2. assessment_hash = SHA256(canonical_json)
        3. previous_hash = latest organization record hash (or genesis)
        4. current_hash = SHA256(canonical_json + previous_hash)
        5. signature = HMAC-SHA256(rec_id:assessment_id:a_hash:prev:c_hash:timestamp)
        6. Enforces organization- and assessment-scoped idempotency when assessment_id is present.
        7. Persists atomically to SQLAlchemy AuditRecordORM when configured and anchors external checkpoint.
        """
        assessment_id_str = str(assessment_id) if assessment_id is not None else ""
        canonical = canonicalize_json(assessment_data, strip_volatile=True)
        a_hash = compute_sha256(canonical)

        if self.adapter and store:
            org_id = self._resolve_organization_id(organization_id)
            org_lock = _get_org_lock(org_id)
            with org_lock, self._lock:
                max_attempts = 5 if previous_hash is None else 1
                last_exc: Optional[Exception] = None
                for attempt in range(max_attempts):
                    try:
                        with self.adapter._session_scope() as sess:
                            # Organization + assessment scoped idempotency
                            if assessment_id_str:
                                latest_existing = self.adapter.get_latest_record_for_system(
                                    assessment_id_str, org_id, sess=sess
                                )
                                if (
                                    latest_existing is not None
                                    and hmac.compare_digest(latest_existing.payload_hash, a_hash)
                                ):
                                    return _orm_to_pydantic(latest_existing)

                            latest = self.adapter.get_latest_record(
                                org_id, for_update=True, sess=sess
                            )
                            if latest is None:
                                prev = (
                                    previous_hash
                                    if previous_hash is not None
                                    else GENESIS_PREVIOUS_HASH
                                )
                                next_seq = 1
                            else:
                                prev = (
                                    previous_hash
                                    if previous_hash is not None
                                    else latest.record_hash
                                )
                                next_seq = latest.sequence_number + 1

                            c_hash = compute_sha256(canonical + prev)
                            record_uuid = uuid.uuid4()
                            rec_id = str(record_uuid)
                            now_dt = datetime.now(timezone.utc)
                            now_iso = now_dt.isoformat()

                            sig_material = _build_signature_material(
                                record_id=rec_id,
                                assessment_id=assessment_id_str,
                                assessment_hash=a_hash,
                                previous_hash=prev,
                                current_hash=c_hash,
                                timestamp=now_iso,
                                organization_id=str(org_id),
                                sequence_number=next_seq,
                                event_type=event_type,
                                schema_version="1.0.0",
                                signature_algorithm="HMAC-SHA256",
                            )
                            sig = self._key_manager.sign(sig_material)

                            assessment_fk: Optional[uuid.UUID] = None
                            if assessment_id_str:
                                try:
                                    candidate_uuid = uuid.UUID(assessment_id_str)
                                    if self.adapter.check_assessment_exists(candidate_uuid, sess=sess):
                                        assessment_fk = candidate_uuid
                                except (ValueError, TypeError):
                                    assessment_fk = None

                            orm_record = AuditRecordORM(
                                id=record_uuid,
                                organization_id=org_id,
                                assessment_id=assessment_fk,
                                assessment_ref=assessment_id_str or None,
                                sequence_number=next_seq,
                                event_type=event_type,
                                canonical_payload=canonical,
                                payload_hash=a_hash,
                                previous_hash=prev,
                                record_hash=c_hash,
                                signature=sig,
                                signature_algorithm="HMAC-SHA256",
                                schema_version="1.0.0",
                                record_timestamp=now_iso,
                                created_at=now_dt,
                            )
                            self.adapter.append_record(orm_record, sess=sess)
                            pydantic_record = _orm_to_pydantic(orm_record)
                            break
                    except (IntegrityError, OperationalError) as exc:
                        last_exc = exc
                        if attempt + 1 >= max_attempts:
                            raise
                else:
                    if last_exc is not None:
                        raise last_exc

                if self._should_auto_checkpoint(auto_checkpoint):
                    self._finalize_external_checkpoint_on_store(
                        pydantic_record, organization_id=org_id
                    )
                return pydantic_record

        with self._lock:
            org_id_val = self._resolve_organization_id(organization_id)
            org_str = str(org_id_val) if org_id_val else None

            # Scoped idempotency for legacy AuditLedgerStorage / in-memory execution
            if store and assessment_id_str:
                latest_existing = self.get_latest_record_for_system(
                    assessment_id_str, organization_id=org_id_val
                )
                if (
                    latest_existing is not None
                    and hmac.compare_digest(latest_existing.assessment_hash, a_hash)
                ):
                    return latest_existing

            prev = (
                previous_hash
                if previous_hash is not None
                else self.get_latest_hash(organization_id=org_id_val)
            )
            c_hash = compute_sha256(canonical + prev)
            now_dt = datetime.now(timezone.utc)
            ts = now_dt.isoformat()
            rec_id = str(uuid.uuid4())

            is_legacy_storage = self._storage is not None and self.adapter is None
            if is_legacy_storage:
                # Legacy AuditLedgerStorage does not persist organization_id/event_type/sequence_number
                # in its SQLite schema; keep those fields None so creation and reload match identically.
                sig_org_id = None
                sig_seq_num = None
                sig_event_type = None
            else:
                sig_org_id = org_str
                sig_seq_num = (
                    sum(
                        1
                        for r in self._in_memory_fallback
                        if org_str is None or r.organization_id == org_str
                    )
                    + 1
                )
                sig_event_type = event_type

            sig_material = _build_signature_material(
                record_id=rec_id,
                assessment_id=assessment_id_str,
                assessment_hash=a_hash,
                previous_hash=prev,
                current_hash=c_hash,
                timestamp=ts,
                organization_id=sig_org_id,
                sequence_number=sig_seq_num,
                event_type=sig_event_type,
                schema_version="1.0.0",
                signature_algorithm="HMAC-SHA256",
            )
            sig = self._key_manager.sign(sig_material)

            record = PydanticAuditRecord(
                record_id=rec_id,
                assessment_id=assessment_id_str,
                assessment_hash=a_hash,
                previous_hash=prev,
                current_hash=c_hash,
                signature=sig,
                signature_algorithm="HMAC-SHA256",
                timestamp=ts,
                schema_version="1.0.0",
                canonical_payload=canonical,
                organization_id=sig_org_id,
                sequence_number=sig_seq_num,
                event_type=sig_event_type,
            )

            if store:
                if self._storage is not None:
                    self._storage.append_record(record)
                else:
                    self._in_memory_fallback.append(record)

                if self._should_auto_checkpoint(auto_checkpoint):
                    self._finalize_external_checkpoint_on_store(
                        record, organization_id=org_id_val
                    )

            return record

    # Backwards-compatible alias
    append = create_audit_record

    @staticmethod
    def _extract_record_fields(
        record: Union[PydanticAuditRecord, AuditRecordORM, Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Normalizes field extraction across Pydantic AuditRecord, SQLAlchemy AuditRecordORM, and dict."""
        if isinstance(record, dict):
            return {
                "record_id": str(record.get("record_id") or record.get("id") or ""),
                "assessment_id": str(
                    record.get("assessment_id")
                    if record.get("assessment_id") is not None
                    else (record.get("assessment_ref") or "")
                ),
                "assessment_hash": record.get("assessment_hash") or record.get("payload_hash") or "",
                "previous_hash": record.get("previous_hash") or "",
                "current_hash": record.get("current_hash") or record.get("record_hash") or "",
                "timestamp": record.get("timestamp") or record.get("record_timestamp") or "",
                "signature": record.get("signature") or "",
                "signature_algorithm": record.get("signature_algorithm"),
                "schema_version": record.get("schema_version"),
                "canonical_payload": record.get("canonical_payload"),
                "organization_id": (
                    str(record["organization_id"])
                    if record.get("organization_id") is not None
                    else None
                ),
                "sequence_number": record.get("sequence_number"),
                "event_type": record.get("event_type"),
            }
        if isinstance(record, AuditRecordORM):
            a_ref = getattr(record, "assessment_ref", None)
            a_id = (
                a_ref
                if a_ref is not None
                else (str(record.assessment_id) if record.assessment_id is not None else "")
            )
            return {
                "record_id": str(record.id) if record.id else "",
                "assessment_id": a_id,
                "assessment_hash": record.payload_hash or "",
                "previous_hash": record.previous_hash or "",
                "current_hash": record.record_hash or "",
                "timestamp": _format_orm_timestamp(record),
                "signature": getattr(record, "signature", "") or "",
                "signature_algorithm": getattr(record, "signature_algorithm", "HMAC-SHA256") or "HMAC-SHA256",
                "schema_version": getattr(record, "schema_version", "1.0.0") or "1.0.0",
                "canonical_payload": record.canonical_payload,
                "organization_id": (
                    str(record.organization_id)
                    if getattr(record, "organization_id", None) is not None
                    else None
                ),
                "sequence_number": record.sequence_number,
                "event_type": record.event_type,
            }
        return {
            "record_id": record.record_id or "",
            "assessment_id": record.assessment_id or "",
            "assessment_hash": record.assessment_hash or "",
            "previous_hash": record.previous_hash or "",
            "current_hash": record.current_hash or "",
            "timestamp": record.timestamp or "",
            "signature": getattr(record, "signature", "") or "",
            "signature_algorithm": getattr(record, "signature_algorithm", "HMAC-SHA256") or "HMAC-SHA256",
            "schema_version": getattr(record, "schema_version", "1.0.0") or "1.0.0",
            "canonical_payload": record.canonical_payload,
            "organization_id": getattr(record, "organization_id", None),
            "sequence_number": getattr(record, "sequence_number", None),
            "event_type": getattr(record, "event_type", None),
        }

    def verify_audit_record(
        self,
        record: Union[PydanticAuditRecord, AuditRecordORM, Dict[str, Any]],
        assessment_data: Optional[Any] = None,
        check_ledger: Optional[bool] = None,
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> AuditVerificationResult:
        """
        Verifies the cryptographic integrity of a single audit record independently across 5 layers:
        1. Required metadata integrity
        2. Payload content hash (assessment_hash / payload_hash)
        3. Current hash linkage (current_hash / record_hash == SHA256(canonical_payload + previous_hash))
        4. HMAC-SHA256 signature verification via AuditKeyManager
        5. Authoritative persistent ledger membership scoped to organization
        """
        try:
            fields = self._extract_record_fields(record)
            r_id = fields["record_id"]
            a_id = fields["assessment_id"]
            a_hash = fields["assessment_hash"]
            p_hash = fields["previous_hash"]
            c_hash = fields["current_hash"]
            ts = fields["timestamp"]
            sig = fields["signature"]
            payload = fields["canonical_payload"]
            rec_org_id = fields["organization_id"]
            rec_seq = fields["sequence_number"]
            rec_event_type = fields["event_type"]
            rec_schema_ver = fields["schema_version"]
            rec_sig_alg = fields["signature_algorithm"]

            # Step 0: Check mandatory cryptographic fields
            if not r_id or not c_hash or not ts or not a_hash:
                return AuditVerificationResult(
                    valid=False,
                    status=AuditVerificationStatus.VERIFICATION_ERROR.value,
                    record_id=r_id or None,
                    error="Audit record is missing mandatory cryptographic fields.",
                )

            should_check_ledger = (
                check_ledger
                if check_ledger is not None
                else (self.adapter is not None or self._storage is not None)
            )

            # Resolve authoritative stored SQLAlchemy record early when ledger checks are active
            # so V1 representations omitting internal fields can be verified without trusting
            # client-supplied organization_id or sequence_number.
            stored_orm: Optional[AuditRecordORM] = None
            stored_fields: Optional[Dict[str, Any]] = None
            if should_check_ledger and self.adapter is not None:
                if organization_id is not None:
                    target_org: Optional[uuid.UUID] = uuid.UUID(str(organization_id))
                elif self.organization_id is not None:
                    target_org = self.organization_id
                else:
                    target_org = None

                stored_orm = self.adapter.get_record_by_id(
                    r_id, organization_id=target_org
                )
                if stored_orm is not None:
                    stored_fields = self._extract_record_fields(stored_orm)

            # Step 1: Verify canonical payload against assessment_data, submitted payload, or authoritative payload
            effective_payload = payload
            if assessment_data is not None:
                recalculated_canonical = canonicalize_json(assessment_data, strip_volatile=True)
                recalculated_a_hash = compute_sha256(recalculated_canonical)
                if not hmac.compare_digest(recalculated_a_hash, a_hash):
                    alt_raw = compute_sha256(
                        canonicalize_json(assessment_data, strip_volatile=False)
                    )
                    if hmac.compare_digest(alt_raw, a_hash):
                        recalculated_a_hash = alt_raw
                if not hmac.compare_digest(recalculated_a_hash, a_hash):
                    return AuditVerificationResult(
                        valid=False,
                        status=AuditVerificationStatus.PAYLOAD_HASH_MISMATCH.value,
                        record_id=r_id,
                        error=f"Assessment data tampering detected! Recalculated hash {recalculated_a_hash} != recorded hash {a_hash}",
                        details={"expected_hash": a_hash, "computed_hash": recalculated_a_hash},
                    )
            else:
                if effective_payload is None and stored_fields is not None:
                    effective_payload = stored_fields["canonical_payload"]
                if effective_payload is not None:
                    recalculated_a_hash = compute_sha256(effective_payload)
                    if not hmac.compare_digest(recalculated_a_hash, a_hash):
                        try:
                            parsed = json.loads(effective_payload)
                            alt_hash = compute_payload_hash(parsed)
                            if hmac.compare_digest(alt_hash, a_hash):
                                recalculated_a_hash = alt_hash
                        except Exception:
                            pass
                    if not hmac.compare_digest(recalculated_a_hash, a_hash):
                        return AuditVerificationResult(
                            valid=False,
                            status=AuditVerificationStatus.PAYLOAD_HASH_MISMATCH.value,
                            record_id=r_id,
                            error="Canonical payload does not match assessment_hash. Record modified in storage.",
                            details={"expected_hash": a_hash, "computed_hash": recalculated_a_hash},
                        )

            # Step 2: Verify current_hash = SHA256(canonical_payload + previous_hash)
            raw_payload = effective_payload or (
                canonicalize_json(assessment_data, strip_volatile=True)
                if assessment_data is not None
                else ""
            )
            recalculated_current = compute_sha256(raw_payload + p_hash)

            if not hmac.compare_digest(recalculated_current, c_hash):
                if assessment_data is not None:
                    alt_current = compute_sha256(
                        canonicalize_json(assessment_data, strip_volatile=False) + p_hash
                    )
                    if hmac.compare_digest(alt_current, c_hash):
                        recalculated_current = alt_current
            if not hmac.compare_digest(recalculated_current, c_hash):
                return AuditVerificationResult(
                    valid=False,
                    status=AuditVerificationStatus.CHAIN_BROKEN.value,
                    record_id=r_id,
                    error=f"Cryptographic hash chain signature invalid! Recalculated current_hash {recalculated_current} != {c_hash}",
                    details={"expected_hash": c_hash, "computed_hash": recalculated_current},
                )

            # Step 3: Verify HMAC-SHA256 signature independently (valid hash chain never bypasses signature)
            if not sig:
                return AuditVerificationResult(
                    valid=False,
                    status=AuditVerificationStatus.INVALID_SIGNATURE.value,
                    record_id=r_id,
                    error="Audit record signature is missing.",
                    details={"record_id": r_id},
                )

            # Reject unsupported algorithms and mismatched client-supplied metadata when DB record exists
            auth_org_id = rec_org_id
            auth_seq = rec_seq
            auth_event_type = rec_event_type
            auth_schema_ver = rec_schema_ver or "1.0.0"
            auth_sig_alg = rec_sig_alg or "HMAC-SHA256"

            if stored_fields is not None:
                if rec_org_id is not None and rec_org_id != stored_fields["organization_id"]:
                    return AuditVerificationResult(
                        valid=False,
                        status=AuditVerificationStatus.RECORD_NOT_IN_LEDGER.value,
                        record_id=r_id,
                        error="Record organization does not match authoritative audit ledger.",
                        details={"record_id": r_id, "in_ledger": False},
                    )
                if rec_seq is not None and rec_seq != stored_fields["sequence_number"]:
                    return AuditVerificationResult(
                        valid=False,
                        status=AuditVerificationStatus.INVALID_SIGNATURE.value,
                        record_id=r_id,
                        error="Submitted sequence_number does not match authoritative audit record.",
                        details={"record_id": r_id},
                    )
                if rec_event_type is not None and rec_event_type != stored_fields["event_type"]:
                    return AuditVerificationResult(
                        valid=False,
                        status=AuditVerificationStatus.INVALID_SIGNATURE.value,
                        record_id=r_id,
                        error="Submitted event_type does not match authoritative audit record.",
                        details={"record_id": r_id},
                    )
                if rec_schema_ver is not None and rec_schema_ver != stored_fields["schema_version"]:
                    return AuditVerificationResult(
                        valid=False,
                        status=AuditVerificationStatus.INVALID_SIGNATURE.value,
                        record_id=r_id,
                        error="Submitted schema_version does not match authoritative audit record.",
                        details={"record_id": r_id},
                    )
                if rec_sig_alg is not None and rec_sig_alg != stored_fields["signature_algorithm"]:
                    return AuditVerificationResult(
                        valid=False,
                        status=AuditVerificationStatus.INVALID_SIGNATURE.value,
                        record_id=r_id,
                        error="Submitted signature_algorithm does not match authoritative audit record.",
                        details={"record_id": r_id},
                    )

                # Always use authoritative DB metadata (handles V1 representations omitting internal fields)
                auth_org_id = stored_fields["organization_id"]
                auth_seq = stored_fields["sequence_number"]
                auth_event_type = stored_fields["event_type"]
                auth_schema_ver = stored_fields["schema_version"]
                auth_sig_alg = stored_fields["signature_algorithm"]

            if auth_sig_alg != "HMAC-SHA256":
                return AuditVerificationResult(
                    valid=False,
                    status=AuditVerificationStatus.INVALID_SIGNATURE.value,
                    record_id=r_id,
                    error=f"Unsupported signature_algorithm: {auth_sig_alg}",
                    details={"record_id": r_id},
                )

            sig_material = _build_signature_material(
                record_id=r_id,
                assessment_id=a_id,
                assessment_hash=a_hash,
                previous_hash=p_hash,
                current_hash=c_hash,
                timestamp=ts,
                organization_id=auth_org_id,
                sequence_number=auth_seq,
                event_type=auth_event_type,
                schema_version=auth_schema_ver,
                signature_algorithm=auth_sig_alg,
            )
            if not self._key_manager.verify(sig_material, sig):
                return AuditVerificationResult(
                    valid=False,
                    status=AuditVerificationStatus.INVALID_SIGNATURE.value,
                    record_id=r_id,
                    error="Audit record signature verification failed.",
                    details={"record_id": r_id},
                )

            # Step 4: Authoritative persistent ledger membership check (valid signature never bypasses ledger check)
            if should_check_ledger:
                if self.adapter is not None:
                    if stored_orm is None or stored_fields is None:
                        return AuditVerificationResult(
                            valid=False,
                            status=AuditVerificationStatus.RECORD_NOT_IN_LEDGER.value,
                            record_id=r_id,
                            error="Valid signature, but record is not present in the verified audit ledger.",
                            details={"record_id": r_id, "in_ledger": False},
                        )
                    if (
                        not hmac.compare_digest(stored_orm.record_hash, c_hash)
                        or not hmac.compare_digest(stored_orm.payload_hash, a_hash)
                        or not hmac.compare_digest(stored_orm.previous_hash, p_hash)
                        or not hmac.compare_digest(stored_orm.signature or "", sig)
                        or not hmac.compare_digest(stored_fields["timestamp"], ts)
                        or not hmac.compare_digest(stored_fields["assessment_id"], a_id)
                        or stored_fields["schema_version"] != auth_schema_ver
                        or stored_fields["signature_algorithm"] != auth_sig_alg
                    ):
                        return AuditVerificationResult(
                            valid=False,
                            status=AuditVerificationStatus.LEDGER_CORRUPTED.value,
                            record_id=r_id,
                            error="Record content does not match persistent ledger copy.",
                            details={"stored_hash": stored_orm.record_hash, "presented_hash": c_hash},
                        )
                elif self._storage is not None:
                    stored = self._storage.get_record_by_id(r_id)
                    if stored is None:
                        return AuditVerificationResult(
                            valid=False,
                            status=AuditVerificationStatus.RECORD_NOT_IN_LEDGER.value,
                            record_id=r_id,
                            error="Valid signature, but record is not present in the verified audit ledger.",
                            details={"record_id": r_id, "in_ledger": False},
                        )
                    if (
                        not hmac.compare_digest(stored.current_hash, c_hash)
                        or not hmac.compare_digest(stored.assessment_hash, a_hash)
                        or not hmac.compare_digest(stored.previous_hash, p_hash)
                        or not hmac.compare_digest(stored.signature or "", sig)
                    ):
                        return AuditVerificationResult(
                            valid=False,
                            status=AuditVerificationStatus.LEDGER_CORRUPTED.value,
                            record_id=r_id,
                            error="Record content does not match persistent ledger copy.",
                            details={"stored_hash": stored.current_hash, "presented_hash": c_hash},
                        )
                elif self._in_memory_fallback:
                    in_mem = next(
                        (r for r in self._in_memory_fallback if r.record_id == r_id),
                        None,
                    )
                    if in_mem is None:
                        return AuditVerificationResult(
                            valid=False,
                            status=AuditVerificationStatus.RECORD_NOT_IN_LEDGER.value,
                            record_id=r_id,
                            error="Valid signature, but record is not present in the verified audit ledger.",
                            details={"record_id": r_id, "in_ledger": False},
                        )
                    if (
                        not hmac.compare_digest(in_mem.current_hash, c_hash)
                        or not hmac.compare_digest(in_mem.assessment_hash, a_hash)
                    ):
                        return AuditVerificationResult(
                            valid=False,
                            status=AuditVerificationStatus.LEDGER_CORRUPTED.value,
                            record_id=r_id,
                            error="Record content does not match in-memory ledger copy.",
                            details={"stored_hash": in_mem.current_hash, "presented_hash": c_hash},
                        )

            return AuditVerificationResult(
                valid=True,
                status=AuditVerificationStatus.VALID.value,
                record_id=r_id,
                records_checked=1,
                details={
                    "assessment_hash": a_hash,
                    "current_hash": c_hash,
                    "signature_valid": True,
                    "ledger_verified": bool(
                        should_check_ledger
                        and (self.adapter is not None or self._storage is not None or self._in_memory_fallback)
                    ),
                },
            )
        except Exception as e:
            return AuditVerificationResult(
                valid=False,
                status=AuditVerificationStatus.VERIFICATION_ERROR.value,
                record_id=str(getattr(record, "record_id", getattr(record, "id", "")) or "") or None,
                error=f"Malformed audit record: {str(e)}",
            )

    # Backwards-compatible alias
    verify = verify_audit_record

    def verify_audit_chain(
        self,
        records: List[Union[PydanticAuditRecord, AuditRecordORM, Dict[str, Any]]],
        check_ledger: bool = False,
    ) -> AuditVerificationResult:
        """
        Verifies an entire sequence of chained audit records:
        1. Each record's payload hash, record hash, and HMAC-SHA256 signature.
        2. Sequence number continuity (detects sequence gaps).
        3. Hash chain linkage (record[i].previous_hash == record[i-1].current_hash).
        """
        if not records:
            return AuditVerificationResult(
                valid=True,
                status=AuditVerificationStatus.VALID.value,
                records_checked=0,
                details={"message": "Empty chain is valid"},
            )

        for i, rec in enumerate(records):
            res = self.verify_audit_record(rec, check_ledger=check_ledger)
            fields = self._extract_record_fields(rec)
            r_id = fields["record_id"] or f"record_{i}"

            if not res.valid:
                return AuditVerificationResult(
                    valid=False,
                    status=res.status,
                    record_id=r_id,
                    error=f"Record #{i} ({r_id}) verification failed: {res.error}",
                    records_checked=i,
                    details=res.details,
                )

            curr_p_hash = fields["previous_hash"]
            curr_seq = fields["sequence_number"]

            if i > 0:
                prev_fields = self._extract_record_fields(records[i - 1])
                prev_c_hash = prev_fields["current_hash"]
                prev_seq = prev_fields["sequence_number"]

                if curr_seq is not None and prev_seq is not None:
                    if curr_seq != prev_seq + 1:
                        return AuditVerificationResult(
                            valid=False,
                            status=AuditVerificationStatus.CHAIN_BROKEN.value,
                            record_id=r_id,
                            error=f"Sequence gap detected: expected sequence {prev_seq + 1}, found {curr_seq}",
                            records_checked=i,
                        )

                if not hmac.compare_digest(curr_p_hash, prev_c_hash):
                    return AuditVerificationResult(
                        valid=False,
                        status=AuditVerificationStatus.CHAIN_BROKEN.value,
                        record_id=r_id,
                        error=f"Broken audit hash chain at index {i}! Record previous_hash {curr_p_hash} != prior record current_hash {prev_c_hash}",
                        records_checked=i,
                        details={"index": i, "expected_prev": prev_c_hash, "actual_prev": curr_p_hash},
                    )

        first_fields = self._extract_record_fields(records[0])
        last_fields = self._extract_record_fields(records[-1])

        return AuditVerificationResult(
            valid=True,
            status=AuditVerificationStatus.VALID.value,
            records_checked=len(records),
            details={
                "chain_length": len(records),
                "head_hash": last_fields["current_hash"],
                "genesis_hash": first_fields["previous_hash"],
            },
        )

    # Backwards-compatible alias
    verify_chain = verify_audit_chain

    def get_persisted_records(
        self, organization_id: Optional[Union[str, uuid.UUID]] = None
    ) -> List[AuditRecordORM]:
        """Loads all persisted SQLAlchemy AuditRecordORM records for an organization."""
        if not self.adapter:
            return []
        org_id = self._resolve_organization_id(organization_id)
        return self.adapter.get_records(org_id)

    def create_external_checkpoint(
        self, organization_id: Optional[Union[str, uuid.UUID]] = None
    ) -> Optional[TrustedCheckpoint]:
        """
        Creates and stores an independently authenticated checkpoint of the organization's
        current ledger head. Enforces monotonic sequence numbering for replay attack protection.
        """
        with self._lock:
            if self._checkpoint_provider is None or not self._checkpoint_provider.is_configured():
                return None

            org_id = self._resolve_organization_id(organization_id)
            org_id_str = str(org_id) if org_id is not None else None

            records = self.get_ledger(organization_id=org_id)
            head_hash = self.get_latest_hash(organization_id=org_id)
            count = len(records)
            prev_chk = self._get_latest_external_checkpoint(organization_id=org_id_str)

            # Prevent duplicate checkpoint creation if already anchored at current ledger state
            if prev_chk is not None:
                if prev_chk.head_hash == head_hash and prev_chk.record_count == count:
                    return prev_chk
                if count < prev_chk.record_count:
                    raise CheckpointError(
                        f"Cannot anchor rollback: ledger record count {count} < latest checkpoint record count {prev_chk.record_count}"
                    )

            seq = (prev_chk.sequence_number + 1) if prev_chk else 1
            now_ts = datetime.now(timezone.utc).isoformat()

            chk = TrustedCheckpoint(
                checkpoint_id=str(uuid.uuid4()),
                sequence_number=seq,
                head_hash=head_hash,
                record_count=count,
                timestamp=now_ts,
                provider_type=self._checkpoint_provider.__class__.__name__,
                organization_id=org_id_str,
            )
            self._checkpoint_provider.save_checkpoint(chk)
            return chk

    def verify_ledger(
        self,
        require_external: bool = False,
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> AuditVerificationResult:
        """
        Verifies the full persistent audit ledger for an organization:
        1. Validates entire chain sequence continuity from genesis to head, payload/record hashes, and HMAC signatures.
        2. Validates internal SQLite checkpoint if using legacy AuditLedgerStorage.
        3. Validates independently protected external checkpoints (detecting suffix truncation and rollback).
        """
        require_external = require_external or self.is_external_checkpoint_mandatory
        try:
            org_id = self._resolve_organization_id(organization_id)
            org_id_str = str(org_id) if org_id is not None else None
            records = self.get_ledger(organization_id=org_id)

            # Check external anchor even if records list is empty to detect full-table wipe
            ext_status = "UNCONFIGURED"
            ext_chk: Optional[TrustedCheckpoint] = None
            ext_chk_data: Optional[Dict[str, Any]] = None
            ext_unavailable_error: Optional[str] = None

            if self._checkpoint_provider is not None and self._checkpoint_provider.is_configured():
                try:
                    ext_chk = self._get_latest_external_checkpoint(organization_id=org_id_str)
                except Exception as e:
                    ext_unavailable_error = str(e)
                    ext_status = f"UNAVAILABLE: {e}"
                    ext_chk = None

            if not records:
                if ext_chk is not None:
                    if not self._checkpoint_provider.verify_signature(ext_chk):
                        return AuditVerificationResult(
                            valid=False,
                            status=AuditVerificationStatus.EXTERNAL_ANCHOR_INVALID.value,
                            error="External checkpoint signature verification failed.",
                            records_checked=0,
                            details={"checkpoint": ext_chk.model_dump(mode="json")},
                        )
                    if ext_chk.record_count > 0:
                        return AuditVerificationResult(
                            valid=False,
                            status=AuditVerificationStatus.LEDGER_SUFFIX_TRUNCATION_DETECTED.value,
                            error=f"Ledger suffix truncation detected! Stored records (0) < external anchor count ({ext_chk.record_count}).",
                            records_checked=0,
                            details={"external_checkpoint": ext_chk.model_dump(mode="json")},
                        )
                return AuditVerificationResult(
                    valid=True,
                    status=AuditVerificationStatus.VALID.value,
                    records_checked=0,
                    details={"message": "Audit ledger is empty.", "external_anchor": "EMPTY"},
                )

            # Verify genesis sequence and genesis previous_hash continuity
            first_fields = self._extract_record_fields(records[0])
            if first_fields["sequence_number"] is not None and first_fields["sequence_number"] != 1:
                return AuditVerificationResult(
                    valid=False,
                    status=AuditVerificationStatus.LEDGER_CORRUPTED.value,
                    record_id=first_fields["record_id"],
                    error=f"Sequence gap detected: initial record sequence is {first_fields['sequence_number']}, expected 1",
                    records_checked=0,
                )
            if not hmac.compare_digest(first_fields["previous_hash"], GENESIS_PREVIOUS_HASH):
                return AuditVerificationResult(
                    valid=False,
                    status=AuditVerificationStatus.LEDGER_CORRUPTED.value,
                    record_id=first_fields["record_id"],
                    error=f"Genesis previous_hash invalid: expected {GENESIS_PREVIOUS_HASH}, found {first_fields['previous_hash']}",
                    records_checked=0,
                )

            # Validate full chain (hashes, HMAC signatures, sequence numbers, linkage)
            chain_res = self.verify_audit_chain(records, check_ledger=False)
            if not chain_res.valid:
                status = (
                    AuditVerificationStatus.LEDGER_CORRUPTED.value
                    if chain_res.status
                    in (
                        AuditVerificationStatus.CHAIN_BROKEN.value,
                        AuditVerificationStatus.PAYLOAD_HASH_MISMATCH.value,
                        AuditVerificationStatus.INVALID_SIGNATURE.value,
                    )
                    else chain_res.status
                )
                return AuditVerificationResult(
                    valid=False,
                    status=status,
                    record_id=chain_res.record_id,
                    error=f"Audit ledger integrity corrupted: {chain_res.error}",
                    records_checked=chain_res.records_checked,
                    details=chain_res.details,
                )

            # Validate internal SQLite checkpoint if using legacy AuditLedgerStorage
            if (
                self.adapter is None
                and self._storage is not None
                and hasattr(self._storage, "get_latest_checkpoint")
            ):
                chk = self._storage.get_latest_checkpoint()
                if chk is not None:
                    if len(records) < chk["record_count"]:
                        return AuditVerificationResult(
                            valid=False,
                            status=AuditVerificationStatus.LEDGER_CORRUPTED.value,
                            error=f"Ledger truncation detected! Record count {len(records)} < checkpoint record count {chk['record_count']}.",
                            records_checked=len(records),
                        )
                    chk_idx = chk["record_count"] - 1
                    if chk_idx < len(records):
                        chk_rec = records[chk_idx]
                        if not hmac.compare_digest(chk_rec.current_hash, chk["head_hash"]):
                            return AuditVerificationResult(
                                valid=False,
                                status=AuditVerificationStatus.LEDGER_CORRUPTED.value,
                                record_id=chk_rec.record_id,
                                error=f"Ledger checkpoint mismatch! Expected {chk['head_hash']}, got {chk_rec.current_hash}.",
                                records_checked=len(records),
                            )

            # Validate external independent checkpoint
            if self._checkpoint_provider is not None and self._checkpoint_provider.is_configured():
                if ext_unavailable_error is not None:
                    if require_external:
                        return AuditVerificationResult(
                            valid=False,
                            status=AuditVerificationStatus.EXTERNAL_ANCHOR_UNAVAILABLE.value,
                            error=f"External checkpoint provider unavailable: {ext_unavailable_error}",
                            records_checked=len(records),
                        )
                elif ext_chk is not None:
                    ext_chk_data = ext_chk.model_dump(mode="json")
                    if not self._checkpoint_provider.verify_signature(ext_chk):
                        return AuditVerificationResult(
                            valid=False,
                            status=AuditVerificationStatus.EXTERNAL_ANCHOR_INVALID.value,
                            error="External checkpoint signature verification failed.",
                            records_checked=len(records),
                            details={"checkpoint": ext_chk_data},
                        )

                    if (
                        org_id_str is not None
                        and ext_chk.organization_id is not None
                        and ext_chk.organization_id != org_id_str
                    ):
                        return AuditVerificationResult(
                            valid=False,
                            status=AuditVerificationStatus.EXTERNAL_ANCHOR_INVALID.value,
                            error="External checkpoint organization scope mismatch.",
                            records_checked=len(records),
                            details={"checkpoint": ext_chk_data},
                        )

                    # Suffix truncation check
                    if len(records) < ext_chk.record_count:
                        return AuditVerificationResult(
                            valid=False,
                            status=AuditVerificationStatus.LEDGER_SUFFIX_TRUNCATION_DETECTED.value,
                            error=f"Ledger suffix truncation detected! Stored records ({len(records)}) < external anchor count ({ext_chk.record_count}).",
                            records_checked=len(records),
                            details={"external_checkpoint": ext_chk_data},
                        )

                    # Rollback / divergence check
                    if ext_chk.record_count > 0:
                        chk_idx = ext_chk.record_count - 1
                        if chk_idx < len(records):
                            rec_at_chk = records[chk_idx]
                            if not hmac.compare_digest(rec_at_chk.current_hash, ext_chk.head_hash):
                                return AuditVerificationResult(
                                    valid=False,
                                    status=AuditVerificationStatus.LEDGER_ROLLBACK_DETECTED.value,
                                    error=f"Ledger rollback or chain divergence detected! Record hash {rec_at_chk.current_hash} != external anchor {ext_chk.head_hash}.",
                                    records_checked=len(records),
                                    details={
                                        "external_checkpoint": ext_chk_data,
                                        "divergent_record": rec_at_chk.record_id,
                                    },
                                )

                    return AuditVerificationResult(
                        valid=True,
                        status=AuditVerificationStatus.EXTERNALLY_ANCHORED.value,
                        records_checked=len(records),
                        details={
                            "chain_length": len(records),
                            "ledger_length": len(records),
                            "head_hash": records[-1].current_hash,
                            "genesis_hash": records[0].previous_hash,
                            "external_anchor": "VERIFIED",
                            "external_checkpoint": ext_chk_data,
                        },
                    )
            elif require_external:
                prov_status = (
                    self._checkpoint_provider.get_status()
                    if self._checkpoint_provider
                    else "UNCONFIGURED"
                )
                return AuditVerificationResult(
                    valid=False,
                    status=AuditVerificationStatus.EXTERNAL_ANCHOR_UNAVAILABLE.value,
                    error=f"External checkpoint anchoring is required but unavailable or unconfigured ({prov_status}).",
                    records_checked=len(records),
                )

            return AuditVerificationResult(
                valid=True,
                status=AuditVerificationStatus.LOCALLY_VERIFIED.value,
                records_checked=len(records),
                details={
                    "chain_length": len(records),
                    "ledger_length": len(records),
                    "head_hash": records[-1].current_hash,
                    "genesis_hash": records[0].previous_hash,
                    "external_anchor": ext_status,
                },
            )
        except Exception as e:
            return AuditVerificationResult(
                valid=False,
                status=AuditVerificationStatus.LEDGER_CORRUPTED.value,
                error=f"Failed to verify ledger integrity: {str(e)}",
            )

    def verify_persisted_chain(
        self,
        organization_id: Optional[Union[str, uuid.UUID]] = None,
        require_external: bool = False,
    ) -> AuditVerificationResult:
        """
        Loads all persisted records for an organization directly from SQLAlchemy
        and verifies sequence continuity, cryptographic hashes, HMAC signatures, and external checkpoints.
        """
        if not self.adapter:
            if self._storage is not None:
                return self.verify_ledger(require_external=require_external)
            return self.verify_audit_chain(self._in_memory_fallback)

        return self.verify_ledger(
            require_external=require_external,
            organization_id=organization_id,
        )

    def get_ledger(
        self,
        organization_id: Optional[Union[str, uuid.UUID]] = None,
        limit: Optional[int] = None,
        offset: int = 0,
        assessment_id: Optional[str] = None,
    ) -> List[PydanticAuditRecord]:
        """Returns the audit ledger as Pydantic AuditRecord objects scoped to the organization."""
        if self.adapter:
            org_id = self._resolve_organization_id(organization_id)
            orm_records = self.adapter.get_records(
                organization_id=org_id,
                limit=limit,
                offset=offset,
                assessment_id=assessment_id,
            )
            return [_orm_to_pydantic(r) for r in orm_records]

        if self._storage is not None:
            return self._storage.get_records(
                limit=limit if limit is not None else 100000,
                offset=offset,
                assessment_id=assessment_id,
            )

        records = list(self._in_memory_fallback)
        if organization_id is not None:
            org_str = str(organization_id)
            records = [r for r in records if r.organization_id == org_str]
        if assessment_id:
            records = [r for r in records if r.assessment_id == str(assessment_id)]
        if offset:
            records = records[offset:]
        if limit is not None:
            records = records[:limit]
        return records

    # Backwards-compatible alias
    get_records = get_ledger


# Authoritative SQLAlchemy-backed default singleton instance
DEFAULT_AUDIT_CHAIN_SERVICE = AuditChainService(session_factory=SessionLocal)


def seed_baseline_audit_records(service: Optional[AuditChainService] = None) -> None:
    """
    Seeds baseline synthetic profiles into the authoritative persistent ledger once on initialization
    if any profile does not yet have a sealed audit record.
    """
    svc = service or DEFAULT_AUDIT_CHAIN_SERVICE
    if svc.adapter is None and svc._storage is None:
        return
    try:
        from app.models.profiles import SYNTHETIC_BANKING_PROFILES
        from app.services.report_service import build_complete_json_report

        for profile in SYNTHETIC_BANKING_PROFILES:
            if svc.get_latest_record_for_system(profile.id) is None:
                build_complete_json_report(profile.id, seal_audit=True, audit_service=svc)
    except Exception:
        logger.debug("Baseline audit record seeding skipped or encountered an error.", exc_info=True)


# Ensure baseline records are seeded in the authoritative SQLAlchemy ledger
seed_baseline_audit_records(DEFAULT_AUDIT_CHAIN_SERVICE)
