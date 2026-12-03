"""add_audit_security_fields

Revision ID: 7b727fb6356d
Revises: 4c7dbb1d9707
Create Date: 2026-12-03 07:45:48.012779

"""
import uuid
from datetime import timezone
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '7b727fb6356d'
down_revision: Union[str, Sequence[str], None] = '4c7dbb1d9707'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade audit_records schema to persist HMAC signatures and security metadata."""
    with op.batch_alter_table('audit_records') as batch_op:
        batch_op.add_column(
            sa.Column('signature', sa.String(length=128), nullable=False, server_default='')
        )
        batch_op.add_column(
            sa.Column('signature_algorithm', sa.String(length=50), nullable=False, server_default='HMAC-SHA256')
        )
        batch_op.add_column(
            sa.Column('schema_version', sa.String(length=20), nullable=False, server_default='1.0.0')
        )
        batch_op.add_column(
            sa.Column('assessment_ref', sa.String(length=255), nullable=True)
        )
        batch_op.add_column(
            sa.Column('record_timestamp', sa.String(length=64), nullable=True)
        )
        batch_op.drop_constraint('uq_audit_record_hash', type_='unique')
        batch_op.create_unique_constraint(
            'uq_audit_org_record_hash', ['organization_id', 'record_hash']
        )

    op.create_index(
        op.f('ix_audit_records_assessment_ref'),
        'audit_records',
        ['assessment_ref'],
        unique=False,
    )

    # Preserve existing audit records by backfilling assessment_ref and record_timestamp
    conn = op.get_bind()
    audit_table = sa.table(
        'audit_records',
        sa.column('id', sa.Uuid()),
        sa.column('assessment_id', sa.Uuid()),
        sa.column('assessment_ref', sa.String(255)),
        sa.column('created_at', sa.DateTime(timezone=True)),
        sa.column('record_timestamp', sa.String(64)),
    )
    rows = conn.execute(
        sa.select(
            audit_table.c.id,
            audit_table.c.assessment_id,
            audit_table.c.created_at,
        )
    ).fetchall()
    for row in rows:
        updates = {}
        if row.assessment_id is not None:
            updates['assessment_ref'] = str(uuid.UUID(str(row.assessment_id)))
        if row.created_at is not None:
            dt = row.created_at
            if getattr(dt, 'tzinfo', None) is None:
                dt = dt.replace(tzinfo=timezone.utc)
            updates['record_timestamp'] = dt.isoformat()
        if updates:
            conn.execute(
                audit_table.update()
                .where(audit_table.c.id == row.id)
                .values(**updates)
            )


def downgrade() -> None:
    """Downgrade audit_records schema."""
    op.drop_index(op.f('ix_audit_records_assessment_ref'), table_name='audit_records')
    with op.batch_alter_table('audit_records') as batch_op:
        batch_op.drop_constraint('uq_audit_org_record_hash', type_='unique')
        batch_op.create_unique_constraint('uq_audit_record_hash', ['record_hash'])
        batch_op.drop_column('record_timestamp')
        batch_op.drop_column('assessment_ref')
        batch_op.drop_column('schema_version')
        batch_op.drop_column('signature_algorithm')
        batch_op.drop_column('signature')
