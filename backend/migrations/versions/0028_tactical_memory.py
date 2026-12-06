"""Create Zero-PII Tactical Memory tables (tactical_pattern, tactical_feedback) with FORCE RLS and TTL sweep (EVO-C5-01)."""

from alembic import op

revision = "0028_tactical_memory"
down_revision = "0027_war_room_events"
branch_labels = None
depends_on = None

SCHEMA = "pentest_agent"
RUNTIME = "pentest_agent_runtime"
ORG = "NULLIF(current_setting('pentest_agent.org_id', true), '')::uuid"
PROJECT = "NULLIF(current_setting('pentest_agent.project_id', true), '')::uuid"
ACTOR = "NULLIF(current_setting('pentest_agent.user_id', true), '')::uuid"


def upgrade() -> None:
    op.execute(f"""
        CREATE TABLE {SCHEMA}.tactical_pattern (
            id uuid PRIMARY KEY,
            org_id uuid NOT NULL,
            project_id uuid NOT NULL,
            pattern_kind text NOT NULL CHECK (
                pattern_kind IN (
                    'false_positive_signature', 'friction_403_429',
                    'static_surface', 'tech_fingerprint', 'recurring_finding'
                )
            ),
            specialty text NOT NULL CHECK (
                specialty IN (
                    'white', 'red', 'blue', 'purple', 'yellow',
                    'orange', 'green', 'black', 'gold', 'rainbow'
                )
            ),
            fingerprint_key text NOT NULL CHECK (length(fingerprint_key) BETWEEN 3 AND 128),
            pattern_hash text NOT NULL CHECK (pattern_hash ~ '^[0-9a-f]{{64}}$'),
            summary text NOT NULL CHECK (length(summary) BETWEEN 8 AND 500),
            observed_attributes jsonb NOT NULL DEFAULT '{{}}'::jsonb CHECK (jsonb_typeof(observed_attributes) = 'object'),
            status text NOT NULL DEFAULT 'candidate' CHECK (status IN ('candidate', 'verified', 'revoked', 'expired')),
            confidence numeric(4,3) NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
            source_analysis_id uuid,
            source_evidence_digest text NOT NULL CHECK (source_evidence_digest ~ '^[0-9a-f]{{64}}$'),
            actor_id uuid NOT NULL REFERENCES {SCHEMA}.identity(id),
            reviewer_id uuid REFERENCES {SCHEMA}.identity(id),
            decision_reason text CHECK (decision_reason IS NULL OR length(decision_reason) BETWEEN 1 AND 500),
            expires_at timestamptz NOT NULL,
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            UNIQUE (org_id, project_id, pattern_hash),
            FOREIGN KEY (org_id, project_id) REFERENCES {SCHEMA}.project(org_id, id)
        )
    """)
    op.execute(
        f"CREATE INDEX tactical_pattern_lookup_idx ON {SCHEMA}.tactical_pattern "
        f"(org_id, project_id, status, pattern_kind, expires_at)"
    )
    op.execute(f"ALTER TABLE {SCHEMA}.tactical_pattern ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {SCHEMA}.tactical_pattern FORCE ROW LEVEL SECURITY")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {SCHEMA}.tactical_pattern TO {RUNTIME}")
    op.execute(f"""
        CREATE POLICY tactical_pattern_read ON {SCHEMA}.tactical_pattern FOR SELECT TO {RUNTIME}
        USING (org_id = {ORG} AND project_id = {PROJECT})
    """)
    op.execute(f"""
        CREATE POLICY tactical_pattern_insert ON {SCHEMA}.tactical_pattern FOR INSERT TO {RUNTIME}
        WITH CHECK (org_id = {ORG} AND project_id = {PROJECT} AND actor_id = {ACTOR} AND status = 'candidate')
    """)
    op.execute(f"""
        CREATE POLICY tactical_pattern_update ON {SCHEMA}.tactical_pattern FOR UPDATE TO {RUNTIME}
        USING (org_id = {ORG} AND project_id = {PROJECT})
        WITH CHECK (org_id = {ORG} AND project_id = {PROJECT})
    """)

    op.execute(f"""
        CREATE TABLE {SCHEMA}.tactical_feedback (
            id uuid PRIMARY KEY,
            org_id uuid NOT NULL,
            project_id uuid NOT NULL,
            pattern_id uuid NOT NULL REFERENCES {SCHEMA}.tactical_pattern(id) ON DELETE CASCADE,
            actor_id uuid NOT NULL REFERENCES {SCHEMA}.identity(id),
            feedback_kind text NOT NULL CHECK (feedback_kind IN ('confirm', 'false_positive', 'revoke')),
            reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            FOREIGN KEY (org_id, project_id) REFERENCES {SCHEMA}.project(org_id, id)
        )
    """)
    op.execute(f"ALTER TABLE {SCHEMA}.tactical_feedback ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {SCHEMA}.tactical_feedback FORCE ROW LEVEL SECURITY")
    op.execute(f"GRANT SELECT, INSERT ON {SCHEMA}.tactical_feedback TO {RUNTIME}")
    op.execute(f"""
        CREATE POLICY tactical_feedback_read ON {SCHEMA}.tactical_feedback FOR SELECT TO {RUNTIME}
        USING (org_id = {ORG} AND project_id = {PROJECT})
    """)
    op.execute(f"""
        CREATE POLICY tactical_feedback_insert ON {SCHEMA}.tactical_feedback FOR INSERT TO {RUNTIME}
        WITH CHECK (org_id = {ORG} AND project_id = {PROJECT} AND actor_id = {ACTOR})
    """)

    # Extend sweep_all_retention() to purge expired tactical_pattern rows respecting project.legal_hold
    op.execute(f"""
        CREATE OR REPLACE FUNCTION {SCHEMA}.sweep_all_retention() RETURNS jsonb
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE
            evidences_purged integer := 0;
            attempts_purged integer := 0;
            sessions_purged integer := 0;
            tokens_purged integer := 0;
            org_retention_purged integer := 0;
            tactical_purged integer := 0;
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

            DELETE FROM {SCHEMA}.tactical_pattern AS tp
            USING {SCHEMA}.project AS p
            WHERE tp.org_id = p.org_id AND tp.project_id = p.id
              AND p.legal_hold = false
              AND tp.expires_at < clock_timestamp();
            GET DIAGNOSTICS tactical_purged = ROW_COUNT;

            RETURN jsonb_build_object(
                'evidences_purged', evidences_purged,
                'login_attempts_purged', attempts_purged,
                'web_sessions_purged', sessions_purged,
                'pilot_tokens_purged', tokens_purged,
                'org_retention_purged', org_retention_purged,
                'tactical_patterns_purged', tactical_purged
            );
        END;
        $$
    """)
    op.execute(f"REVOKE ALL ON FUNCTION {SCHEMA}.sweep_all_retention() FROM PUBLIC")


def downgrade() -> None:
    op.drop_table("tactical_feedback", schema=SCHEMA)
    op.drop_table("tactical_pattern", schema=SCHEMA)
