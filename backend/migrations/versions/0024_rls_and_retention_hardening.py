"""Harden RLS policies, audit chain volatility, and legal_hold enforcement in evidence retention."""

from alembic import op

revision = "0024_rls_and_retention_hardening"
down_revision = "0023_security_audit_log"
branch_labels = None
depends_on = None

SCHEMA = "pentest_agent"
RUNTIME = "pentest_agent_runtime"
DISPOSITION = f"{SCHEMA}.evidence_disposition"


def upgrade() -> None:
    # 1. Enforce project.legal_hold = false in sweep_evidence_retention() (H-02)
    op.execute(f"""
        CREATE OR REPLACE FUNCTION {SCHEMA}.sweep_evidence_retention() RETURNS integer
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE purged integer;
        BEGIN
            INSERT INTO {DISPOSITION} (org_id, project_id, permission_id, revision, source_digest, kind, reason)
            SELECT p.org_id, p.project_id, p.id, p.revision, source->>'digest', 'expired', 'retention_elapsed'
            FROM {SCHEMA}.evidence_permission AS p
            JOIN {SCHEMA}.project AS pr
              ON pr.org_id = p.org_id AND pr.id = p.project_id
            CROSS JOIN LATERAL jsonb_array_elements(p.spec->'sources') AS source
            WHERE pr.legal_hold = false
              AND clock_timestamp() >= {SCHEMA}.evidence_retention_until(p.spec, source)
            ON CONFLICT DO NOTHING;

            DELETE FROM {SCHEMA}.evidence_projection AS e
            USING {DISPOSITION} AS d, {SCHEMA}.project AS pr
            WHERE (e.org_id, e.project_id, e.permission_id, e.revision, e.source_digest) =
                  (d.org_id, d.project_id, d.permission_id, d.revision, d.source_digest)
              AND pr.org_id = e.org_id
              AND pr.id = e.project_id
              AND pr.legal_hold = false;
            GET DIAGNOSTICS purged = ROW_COUNT;
            RETURN purged;
        END;
        $$
    """)
    op.execute(f"REVOKE ALL ON FUNCTION {SCHEMA}.sweep_evidence_retention() FROM PUBLIC")

    # 2. Scope analysis_cancellation RLS policies explicitly TO pentest_agent_runtime (H-06)
    cancel_policy = f"""
        org_id = NULLIF(current_setting('pentest_agent.org_id', true), '')::uuid
        AND project_id = NULLIF(current_setting('pentest_agent.project_id', true), '')::uuid
        AND EXISTS (
            SELECT 1 FROM {SCHEMA}.offline_analysis AS a
            WHERE (a.org_id, a.project_id, a.id) =
                  (analysis_cancellation.org_id, analysis_cancellation.project_id, analysis_cancellation.analysis_id)
        )
    """
    op.execute(f"DROP POLICY owner_read ON {SCHEMA}.analysis_cancellation")
    op.execute(f"DROP POLICY owner_insert ON {SCHEMA}.analysis_cancellation")
    op.execute(f"CREATE POLICY owner_read ON {SCHEMA}.analysis_cancellation FOR SELECT TO {RUNTIME} USING ({cancel_policy})")
    op.execute(
        f"CREATE POLICY owner_insert ON {SCHEMA}.analysis_cancellation FOR INSERT TO {RUNTIME} WITH CHECK ({cancel_policy})"
    )

    # 3. Mark next_audit_chain_head as VOLATILE to prevent stale planner caching within a transaction (H-06)
    op.execute(f"ALTER FUNCTION {SCHEMA}.next_audit_chain_head(uuid) VOLATILE")


def downgrade() -> None:
    op.execute(f"ALTER FUNCTION {SCHEMA}.next_audit_chain_head(uuid) STABLE")

    cancel_policy = f"""
        org_id = NULLIF(current_setting('pentest_agent.org_id', true), '')::uuid
        AND project_id = NULLIF(current_setting('pentest_agent.project_id', true), '')::uuid
        AND EXISTS (
            SELECT 1 FROM {SCHEMA}.offline_analysis AS a
            WHERE (a.org_id, a.project_id, a.id) =
                  (analysis_cancellation.org_id, analysis_cancellation.project_id, analysis_cancellation.analysis_id)
        )
    """
    op.execute(f"DROP POLICY owner_read ON {SCHEMA}.analysis_cancellation")
    op.execute(f"DROP POLICY owner_insert ON {SCHEMA}.analysis_cancellation")
    op.execute(f"CREATE POLICY owner_read ON {SCHEMA}.analysis_cancellation FOR SELECT USING ({cancel_policy})")
    op.execute(f"CREATE POLICY owner_insert ON {SCHEMA}.analysis_cancellation FOR INSERT WITH CHECK ({cancel_policy})")

    op.execute(f"""
        CREATE OR REPLACE FUNCTION {SCHEMA}.sweep_evidence_retention() RETURNS integer
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE purged integer;
        BEGIN
            INSERT INTO {DISPOSITION} (org_id, project_id, permission_id, revision, source_digest, kind, reason)
            SELECT p.org_id, p.project_id, p.id, p.revision, source->>'digest', 'expired', 'retention_elapsed'
            FROM {SCHEMA}.evidence_permission AS p, LATERAL jsonb_array_elements(p.spec->'sources') AS source
            WHERE clock_timestamp() >= {SCHEMA}.evidence_retention_until(p.spec, source)
            ON CONFLICT DO NOTHING;
            DELETE FROM {SCHEMA}.evidence_projection AS e USING {DISPOSITION} AS d
            WHERE (e.org_id, e.project_id, e.permission_id, e.revision, e.source_digest) =
                  (d.org_id, d.project_id, d.permission_id, d.revision, d.source_digest);
            GET DIAGNOSTICS purged = ROW_COUNT;
            RETURN purged;
        END;
        $$
    """)
    op.execute(f"REVOKE ALL ON FUNCTION {SCHEMA}.sweep_evidence_retention() FROM PUBLIC")
