"""Create the append-only event table and grant narrowly scoped runtime access."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB


revision = '0001'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'audit_events',
        sa.Column('id', sa.Uuid, primary_key=True),
        sa.Column('service', sa.String(8), nullable=False),
        sa.Column('event_type', sa.String(32), nullable=False),
        sa.Column('user_id', sa.Uuid),
        sa.Column('resource_id', sa.Uuid),
        sa.Column('severity', sa.String(8), nullable=False),
        sa.Column('status', sa.String(8), nullable=False),
        sa.Column('correlation_id', sa.Uuid, nullable=False),
        sa.Column('metadata', JSONB, nullable=False),
        sa.Column('occurred_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("service IN ('auth', 'stego')", name='audit_service_valid'),
        sa.CheckConstraint("severity IN ('info', 'warning', 'error', 'critical')", name='audit_severity_valid'),
        sa.CheckConstraint("status IN ('success', 'denied', 'failure', 'started')", name='audit_status_valid'),
        sa.CheckConstraint("""
            event_type IN ('ACCESS_DENIED', 'TOKEN_REJECTED')
            OR (service = 'auth' AND event_type IN (
                'LOGIN_SUCCESS', 'LOGIN_FAILED', 'USER_CREATED', 'USER_UPDATED',
                'ROLE_ASSIGNED', 'ROLE_REVOKED', 'SERVICE_AUTH_FAILED', 'AUTHORIZATION_GRANTED'))
            OR (service = 'stego' AND event_type IN (
                'FILE_RECEIVED', 'FILE_REJECTED', 'ANALYSIS_STARTED', 'ANALYSIS_COMPLETED',
                'STEGANOGRAPHY_DETECTED', 'FILE_QUARANTINED', 'AUTH_SERVICE_UNAVAILABLE',
                'ANALYSIS_FAILED', 'QUARANTINE_FAILED'))
        """, name='audit_event_source_valid'),
        sa.CheckConstraint("jsonb_typeof(metadata) = 'object' AND octet_length(metadata::text) <= 1024",
                           name='audit_metadata_valid'),
    )
    op.create_index('ix_audit_time', 'audit_events', ['occurred_at', 'id'])
    for field in ('service', 'event_type', 'severity', 'status', 'user_id', 'correlation_id'):
        op.create_index(f'ix_audit_{field}_time', 'audit_events', [field, 'occurred_at', 'id'])
    op.execute('REVOKE ALL ON TABLE audit_events FROM PUBLIC, audit_app')
    op.execute('GRANT SELECT ON TABLE audit_events TO audit_app')
    op.execute('''
        GRANT INSERT (id, service, event_type, user_id, resource_id, severity, status,
                      correlation_id, metadata, occurred_at) ON TABLE audit_events TO audit_app
    ''')


def downgrade():
    op.drop_table('audit_events')
