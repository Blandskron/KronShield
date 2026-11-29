"""Add project legal_hold and unified idempotent retention sweeper (PRIV-019)."""

from alembic import op

revision = "0021_retention_automation"
down_revision = "0020_dsar_lifecycle"
branch_labels = None
depends_on = None

SCHEMA = "pentest_agent"
ROLE = "pentest_agent_runtime"


def upgrade() -> None:
    op.execute(f"""
        ALTER TABLE {SCHEMA}.project
        ADD COLUMN legal_hold boolean NOT NULL DEFAULT false
    """)
    op.execute(f"GRANT UPDATE (legal_hold) ON {SCHEMA}.project TO {ROLE}")

    op.execute(f"""
        CREATE FUNCTION {SCHEMA}.sweep_all_retention() RETURNS jsonb
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE
            evidences_purged integer := 0;
            attempts_purged integer := 0;
            sessions_purged integer := 0;
            tokens_purged integer := 0;
            org_retention_purged integer := 0;
        BEGIN
            SELECT {SCHEMA}.sweep_evidence_retention() INTO evidences_purged;

            DELETE FROM {SCHEMA}.login_attempt
            WHERE expires_at < clock_timestamp() - interval '24 hours';
            GET DIAGNOSTICS attempts_purged = ROW_COUNT;

            DELETE FROM {SCHEMA}.web_session
            WHERE expires_at < clock_timestamp() - interval '24 hours';
            GET DIAGNOSTICS sessions_purged = ROW_COUNT;

            DELETE FROM {SCHEMA}.pilot_token
            WHERE expires_at < clock_timestamp() - interval '24 hours';
            GET DIAGNOSTICS tokens_purged = ROW_COUNT;

            DELETE FROM {SCHEMA}.evidence_projection AS e
            USING {SCHEMA}.organization AS o, {SCHEMA}.project AS p, {SCHEMA}.evidence_permission AS ep
            WHERE e.org_id = o.id
              AND e.org_id = p.org_id AND e.project_id = p.id
              AND (e.org_id, e.project_id, e.permission_id, e.revision) = (ep.org_id, ep.project_id, ep.id, ep.revision)
              AND o.retention_days IS NOT NULL
              AND p.legal_hold = false
              AND ep.created_at < clock_timestamp() - make_interval(days => o.retention_days);
            GET DIAGNOSTICS org_retention_purged = ROW_COUNT;

            RETURN jsonb_build_object(
                'evidences_purged', evidences_purged,
                'login_attempts_purged', attempts_purged,
                'web_sessions_purged', sessions_purged,
                'pilot_tokens_purged', tokens_purged,
                'org_retention_purged', org_retention_purged
            );
        END;
        $$
    """)
    op.execute(f"REVOKE ALL ON FUNCTION {SCHEMA}.sweep_all_retention() FROM PUBLIC")


def downgrade() -> None:
    op.execute(f"DROP FUNCTION {SCHEMA}.sweep_all_retention()")
    op.execute(f"REVOKE UPDATE (legal_hold) ON {SCHEMA}.project FROM {ROLE}")
    op.execute(f"ALTER TABLE {SCHEMA}.project DROP COLUMN legal_hold")
