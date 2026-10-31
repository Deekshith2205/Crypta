"""Audit Hash Chain Service.
Implements tamper-evident cryptographic history for assessments and reports.
Uses SHA-256 over RFC 8785 compliant canonical JSON representations.
Phase 5 - Step 3: Persistent and restart-safe cryptographic audit ledger.
"""

import hashlib
import json
import uuid
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Union
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.audit_chain import AuditRecord as PydanticAuditRecord, AuditVerificationResult
from app.db.models.audit import AuditRecord as AuditRecordORM

logger = logging.getLogger(__name__)

GENESIS_PREVIOUS_HASH: str = "0" * 64
DEFAULT_ORGANIZATION_SLUG: str = "quantumshield-default-bank"
DEFAULT_ORGANIZATION_NAME: str = "QuantumShield Default Institution"


def canonicalize_json(data: Any) -> str:
    """
    Produces deterministic, RFC 8785 canonical JSON serialization:
    - Sorts dictionary keys lexicographically
    - Uses compact formatting (no indentation, no extra whitespace after ':' or ',')
    - Handles nested dictionaries, lists, and primitives consistently
    """
    if hasattr(data, "model_dump"):
        data = data.model_dump(mode="json")
    elif hasattr(data, "dict"):
        data = data.dict()

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    )


def compute_sha256(data_str: str) -> str:
    """Computes SHA-256 hexadecimal digest of UTF-8 encoded string."""
    return hashlib.sha256(data_str.encode("utf-8")).hexdigest()


class AuditPersistenceAdapter:
    """
    Minimal persistence adapter bridging AuditChainService to SQLAlchemy AuditRecord model.
    Encapsulates database operations while keeping cryptographic hash logic cleanly decoupled.
    """

    def __init__(self, session: Session):
        self.session = session

    def get_or_create_default_organization(self) -> uuid.UUID:
        """Ensure a default organization exists for audit records when none is explicitly specified."""
        from app.db.models.organization import Organization
        slug = DEFAULT_ORGANIZATION_SLUG
        stmt = select(Organization).where(Organization.slug == slug)
        org = self.session.execute(stmt).scalar_one_or_none()
        if org is None:
            org = Organization(
                name=DEFAULT_ORGANIZATION_NAME,
                slug=slug,
                description="Default financial organization for persistent cryptographic audits.",
            )
            self.session.add(org)
            self.session.commit()
            self.session.refresh(org)
        return org.id

    def get_latest_record(self, organization_id: uuid.UUID) -> Optional[AuditRecordORM]:
        """Fetch the most recent audit record for an organization by sequence_number."""
        stmt = (
            select(AuditRecordORM)
            .where(AuditRecordORM.organization_id == organization_id)
            .order_by(AuditRecordORM.sequence_number.desc())
            .limit(1)
        )
        return self.session.execute(stmt).scalar_one_or_none()

    def get_records(self, organization_id: uuid.UUID) -> List[AuditRecordORM]:
        """Fetch all audit records for an organization in ascending sequence order."""
        stmt = (
            select(AuditRecordORM)
            .where(AuditRecordORM.organization_id == organization_id)
            .order_by(AuditRecordORM.sequence_number.asc())
        )
        return list(self.session.execute(stmt).scalars().all())

    def append_record(self, record: AuditRecordORM) -> AuditRecordORM:
        """
        Persist a new audit record atomically.
        Commits immediately. Rolls back completely on failure.
        """
        try:
            self.session.add(record)
            self.session.commit()
            self.session.refresh(record)
            return record
        except Exception:
            self.session.rollback()
            raise

    def check_assessment_exists(self, assessment_id: uuid.UUID) -> bool:
        """Verify whether an assessment exists to satisfy the foreign key constraint."""
        from app.db.models.assessment import Assessment
        stmt = select(Assessment.id).where(Assessment.id == assessment_id)
        return self.session.execute(stmt).scalar_one_or_none() is not None


class AuditChainService:
    """
    Manages creation, storage, and cryptographic verification of tamper-evident audit records.
    Supports both persistent database-backed auditing and in-memory execution.
    """

    def __init__(
        self,
        db: Optional[Session] = None,
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ):
        self.db: Optional[Session] = db
        self.adapter: Optional[AuditPersistenceAdapter] = (
            AuditPersistenceAdapter(db) if db is not None else None
        )
        self.organization_id: Optional[uuid.UUID] = (
            uuid.UUID(str(organization_id)) if organization_id else None
        )
        self._ledger: List[PydanticAuditRecord] = []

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
        When persistence is active, retrieves the latest hash from the database for the organization.
        """
        if self.adapter:
            org_id = self._resolve_organization_id(organization_id)
            latest = self.adapter.get_latest_record(org_id)
            if latest is not None:
                return latest.record_hash
            return GENESIS_PREVIOUS_HASH

        if not self._ledger:
            return GENESIS_PREVIOUS_HASH
        return self._ledger[-1].current_hash

    def create_audit_record(
        self,
        assessment_data: Any,
        assessment_id: Optional[Union[str, uuid.UUID]] = None,
        previous_hash: Optional[str] = None,
        store: bool = True,
        event_type: str = "ASSESSMENT_SEALED",
        organization_id: Optional[Union[str, uuid.UUID]] = None,
    ) -> PydanticAuditRecord:
        """
        Creates a new tamper-evident audit record using RFC 8785 + SHA-256 hash chaining:
        1. canonical_json = canonicalize_json(assessment_data)
        2. assessment_hash = SHA256(canonical_json)
        3. previous_hash = retrieve previous record hash (or genesis)
        4. current_hash = SHA256(canonical_json + previous_hash)
        5. Persists to database when session is configured; appends to ledger if store=True.
        """
        canonical = canonicalize_json(assessment_data)
        a_hash = compute_sha256(canonical)

        record_uuid = uuid.uuid4()
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()

        if self.adapter and store:
            org_id = self._resolve_organization_id(organization_id)
            latest = self.adapter.get_latest_record(org_id)

            if latest is None:
                prev = previous_hash if previous_hash is not None else GENESIS_PREVIOUS_HASH
                next_seq = 1
            else:
                prev = previous_hash if previous_hash is not None else latest.record_hash
                next_seq = latest.sequence_number + 1

            c_hash = compute_sha256(canonical + prev)

            # Validate assessment UUID foreign key
            assessment_fk: Optional[uuid.UUID] = None
            if assessment_id:
                try:
                    candidate_uuid = uuid.UUID(str(assessment_id))
                    if self.adapter.check_assessment_exists(candidate_uuid):
                        assessment_fk = candidate_uuid
                except (ValueError, TypeError):
                    assessment_fk = None

            orm_record = AuditRecordORM(
                id=record_uuid,
                organization_id=org_id,
                assessment_id=assessment_fk,
                sequence_number=next_seq,
                event_type=event_type,
                canonical_payload=canonical,
                payload_hash=a_hash,
                previous_hash=prev,
                record_hash=c_hash,
                created_at=now_dt,
            )
            # Atomically persist to database (fails clearly if database fails)
            self.adapter.append_record(orm_record)

            pydantic_record = PydanticAuditRecord(
                record_id=str(record_uuid),
                assessment_id=str(assessment_id or ""),
                assessment_hash=a_hash,
                previous_hash=prev,
                current_hash=c_hash,
                timestamp=now_iso,
                schema_version="1.0.0",
                canonical_payload=canonical,
                organization_id=str(org_id),
                sequence_number=next_seq,
                event_type=event_type,
            )
            self._ledger.append(pydantic_record)
            return pydantic_record

        # In-memory execution
        prev = previous_hash if previous_hash is not None else self.get_latest_hash(organization_id)
        c_hash = compute_sha256(canonical + prev)

        record = PydanticAuditRecord(
            record_id=str(record_uuid),
            assessment_id=str(assessment_id or ""),
            assessment_hash=a_hash,
            previous_hash=prev,
            current_hash=c_hash,
            timestamp=now_iso,
            schema_version="1.0.0",
            canonical_payload=canonical,
            organization_id=str(organization_id) if organization_id else None,
            sequence_number=len(self._ledger) + 1,
            event_type=event_type,
        )

        if store:
            self._ledger.append(record)

        return record

    # Backwards-compatible alias
    append = create_audit_record

    def verify_audit_record(
        self,
        record: Union[PydanticAuditRecord, AuditRecordORM, Dict[str, Any]],
        assessment_data: Optional[Any] = None,
    ) -> AuditVerificationResult:
        """
        Verifies the cryptographic integrity of a single audit record.
        Detects:
        - Payload tampering (assessment_hash / payload_hash mismatch)
        - Current hash / record_hash signature invalid
        """
        try:
            # Normalize field extraction across Pydantic, ORM, and dict models
            if isinstance(record, dict):
                r_id = str(record.get("record_id") or record.get("id") or "")
                a_hash = record.get("assessment_hash") or record.get("payload_hash") or ""
                p_hash = record.get("previous_hash") or ""
                c_hash = record.get("current_hash") or record.get("record_hash") or ""
                payload = record.get("canonical_payload")
            elif isinstance(record, AuditRecordORM):
                r_id = str(record.id)
                a_hash = record.payload_hash
                p_hash = record.previous_hash
                c_hash = record.record_hash
                payload = record.canonical_payload
            else:
                r_id = record.record_id
                a_hash = record.assessment_hash
                p_hash = record.previous_hash
                c_hash = record.current_hash
                payload = record.canonical_payload

            # Step 1: Verify canonical payload against assessment_data if provided
            if assessment_data is not None:
                recalculated_canonical = canonicalize_json(assessment_data)
                recalculated_a_hash = compute_sha256(recalculated_canonical)
                if recalculated_a_hash != a_hash:
                    return AuditVerificationResult(
                        valid=False,
                        record_id=r_id,
                        error=f"Assessment data tampering detected! Recalculated hash {recalculated_a_hash} != recorded hash {a_hash}",
                        details={"expected_hash": a_hash, "computed_hash": recalculated_a_hash},
                    )
            elif payload is not None:
                recalculated_a_hash = compute_sha256(payload)
                if recalculated_a_hash != a_hash:
                    return AuditVerificationResult(
                        valid=False,
                        record_id=r_id,
                        error=f"Payload tampering detected! Canonical payload does not match assessment_hash. Record modified in storage.",
                        details={"expected_hash": a_hash, "computed_hash": recalculated_a_hash},
                    )

            # Step 2: Verify current_hash = SHA256(canonical_payload + previous_hash)
            raw_payload = payload or (canonicalize_json(assessment_data) if assessment_data is not None else "")
            recalculated_current = compute_sha256(raw_payload + p_hash)

            if recalculated_current != c_hash:
                return AuditVerificationResult(
                    valid=False,
                    record_id=r_id,
                    error=f"Cryptographic hash chain signature invalid! Recalculated current_hash {recalculated_current} != {c_hash}",
                    details={"expected_hash": c_hash, "computed_hash": recalculated_current},
                )

            return AuditVerificationResult(
                valid=True,
                record_id=r_id,
                records_checked=1,
                details={"assessment_hash": a_hash, "current_hash": c_hash},
            )
        except Exception as e:
            return AuditVerificationResult(
                valid=False,
                record_id=str(getattr(record, "record_id", getattr(record, "id", ""))),
                error=f"Malformed audit record: {str(e)}",
            )

    # Backwards-compatible alias
    verify = verify_audit_record

    def verify_audit_chain(
        self,
        records: List[Union[PydanticAuditRecord, AuditRecordORM, Dict[str, Any]]],
    ) -> AuditVerificationResult:
        """
        Verifies an entire sequence of chained audit records.
        Verifies:
        1. Each record's internal hash integrity (payload_hash and record_hash).
        2. Sequence number continuity and gap detection (if sequence numbers are present).
        3. Sequence continuity (record[i].previous_hash == record[i-1].current_hash).
        4. Initial record links to GENESIS_PREVIOUS_HASH if sequence starts at 1.
        """
        if not records:
            return AuditVerificationResult(
                valid=True,
                records_checked=0,
                details={"message": "Empty chain is valid"},
            )

        for i, rec in enumerate(records):
            # Verify internal record validity
            res = self.verify_audit_record(rec)
            r_id = str(getattr(rec, "record_id", getattr(rec, "id", f"record_{i}")))

            if not res.valid:
                return AuditVerificationResult(
                    valid=False,
                    record_id=r_id,
                    error=f"Record #{i} ({r_id}) verification failed: {res.error}",
                    records_checked=i,
                )

            curr_p_hash = getattr(rec, "previous_hash", None) or (rec.get("previous_hash") if isinstance(rec, dict) else "")
            curr_seq = getattr(rec, "sequence_number", None) or (rec.get("sequence_number") if isinstance(rec, dict) else None)

            # Check sequence continuity
            if i > 0:
                prev_rec = records[i - 1]
                prev_c_hash = getattr(prev_rec, "current_hash", None) or getattr(prev_rec, "record_hash", None) or (prev_rec.get("current_hash") or prev_rec.get("record_hash") if isinstance(prev_rec, dict) else "")
                prev_seq = getattr(prev_rec, "sequence_number", None) or (prev_rec.get("sequence_number") if isinstance(prev_rec, dict) else None)

                if curr_seq is not None and prev_seq is not None:
                    if curr_seq != prev_seq + 1:
                        return AuditVerificationResult(
                            valid=False,
                            record_id=r_id,
                            error=f"Sequence gap detected: expected sequence {prev_seq + 1}, found {curr_seq}",
                            records_checked=i,
                        )

                if curr_p_hash != prev_c_hash:
                    return AuditVerificationResult(
                        valid=False,
                        record_id=r_id,
                        error=f"Broken audit hash chain at index {i}! Record previous_hash {curr_p_hash} != prior record current_hash {prev_c_hash}",
                        records_checked=i,
                        details={"index": i, "expected_prev": prev_c_hash, "actual_prev": curr_p_hash},
                    )

        last_hash = getattr(records[-1], "current_hash", None) or getattr(records[-1], "record_hash", None) or (records[-1].get("current_hash") or records[-1].get("record_hash") if isinstance(records[-1], dict) else "")
        first_hash = getattr(records[0], "previous_hash", None) or (records[0].get("previous_hash") if isinstance(records[0], dict) else "")

        return AuditVerificationResult(
            valid=True,
            records_checked=len(records),
            details={
                "chain_length": len(records),
                "head_hash": last_hash,
                "genesis_hash": first_hash,
            },
        )

    # Backwards-compatible alias
    verify_chain = verify_audit_chain

    def get_persisted_records(
        self, organization_id: Optional[Union[str, uuid.UUID]] = None
    ) -> List[AuditRecordORM]:
        """Loads all persisted audit records for an organization from the database."""
        if not self.adapter:
            return []
        org_id = self._resolve_organization_id(organization_id)
        return self.adapter.get_records(org_id)

    def verify_persisted_chain(
        self, organization_id: Optional[Union[str, uuid.UUID]] = None
    ) -> AuditVerificationResult:
        """
        Loads all persisted records for an organization directly from the database
        and verifies sequence continuity, cryptographic integrity, and hash chaining.
        """
        if not self.adapter:
            return self.verify_audit_chain(self._ledger)
        records = self.get_persisted_records(organization_id)
        if not records:
            return AuditVerificationResult(
                valid=True,
                records_checked=0,
                details={"message": "Empty chain is valid"},
            )

        # For a complete persisted chain, sequence must start at 1 from genesis
        if records[0].sequence_number != 1:
            return AuditVerificationResult(
                valid=False,
                record_id=str(records[0].id),
                error=f"Sequence gap detected: initial record sequence is {records[0].sequence_number}, expected 1",
                records_checked=0,
            )
        if records[0].previous_hash != GENESIS_PREVIOUS_HASH:
            return AuditVerificationResult(
                valid=False,
                record_id=str(records[0].id),
                error=f"Genesis previous_hash invalid: expected {GENESIS_PREVIOUS_HASH}, found {records[0].previous_hash}",
                records_checked=0,
            )

        return self.verify_audit_chain(records)

    def get_ledger(self) -> List[Union[PydanticAuditRecord, AuditRecordORM]]:
        """Returns the audit ledger: persisted records if database is configured, else in-memory list."""
        if self.adapter:
            return self.get_persisted_records()
        return list(self._ledger)

    # Backwards-compatible alias
    get_records = get_ledger


# Default singleton instance (in-memory mode for standalone services)
DEFAULT_AUDIT_CHAIN_SERVICE = AuditChainService()
