"""Create defensive_artifact table for GREEN Team draft->approved workflow with FORCE RLS (EVO-C6-02)."""

from alembic import op

revision = "0029_defensive_artifacts"
down_revision = "0028_tactical_memory"
branch_labels = None
depends_on = None

SCHEMA = "pentest_agent"
RUNTIME = "pentest_agent_runtime"
ORG = "NULLIF(current_setting('pentest_agent.org_id', true), '')::uuid"
PROJECT = "NULLIF(current_setting('pentest_agent.project_id', true), '')::uuid"
ACTOR = "NULLIF(current_setting('pentest_agent.user_id', true), '')::uuid"


def upgrade() -> None:
    op.execute(f"""
        CREATE TABLE {SCHEMA}.defensive_artifact (
            id uuid PRIMARY KEY,
            org_id uuid NOT NULL,
            project_id uuid NOT NULL,
            artifact_kind text NOT NULL CHECK (
                artifact_kind IN ('sigma_rule', 'waf_secrule', 'nginx_config', 'hardening_policy')
            ),
            version integer NOT NULL DEFAULT 1 CHECK (version >= 1),
            status text NOT NULL DEFAULT 'draft' CHECK (
                status IN ('draft', 'in_review', 'approved', 'rejected', 'superseded')
            ),
            title text NOT NULL CHECK (length(title) BETWEEN 4 AND 160),
            content text NOT NULL CHECK (length(content) BETWEEN 1 AND 32768),
            content_sha256 text NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{{64}}$'),
            evidence_digests jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(evidence_digests) = 'array'),
            justification text NOT NULL CHECK (length(justification) BETWEEN 1 AND 1000),
            confidence numeric(4,3) NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
            limitations jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(limitations) = 'array'),
            mitre_d3fend_ids jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(mitre_d3fend_ids) = 'array'),
            generator_mode text NOT NULL DEFAULT 'deterministic' CHECK (generator_mode IN ('deterministic', 'assisted')),
            validation_report jsonb NOT NULL DEFAULT '{{}}'::jsonb CHECK (jsonb_typeof(validation_report) = 'object'),
            actor_id uuid NOT NULL REFERENCES {SCHEMA}.identity(id),
            reviewer_id uuid REFERENCES {SCHEMA}.identity(id),
            decision_reason text CHECK (decision_reason IS NULL OR length(decision_reason) BETWEEN 1 AND 500),
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            FOREIGN KEY (org_id, project_id) REFERENCES {SCHEMA}.project(org_id, id)
        )
    """)
    op.execute(
        f"CREATE INDEX defensive_artifact_project_idx ON {SCHEMA}.defensive_artifact "
        f"(org_id, project_id, status, created_at DESC)"
    )
    op.execute(f"ALTER TABLE {SCHEMA}.defensive_artifact ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {SCHEMA}.defensive_artifact FORCE ROW LEVEL SECURITY")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {SCHEMA}.defensive_artifact TO {RUNTIME}")
    op.execute(f"""
        CREATE POLICY defensive_artifact_read ON {SCHEMA}.defensive_artifact FOR SELECT TO {RUNTIME}
        USING (org_id = {ORG} AND project_id = {PROJECT})
    """)
    op.execute(f"""
        CREATE POLICY defensive_artifact_insert ON {SCHEMA}.defensive_artifact FOR INSERT TO {RUNTIME}
        WITH CHECK (org_id = {ORG} AND project_id = {PROJECT} AND actor_id = {ACTOR} AND status = 'draft')
    """)
    op.execute(f"""
        CREATE POLICY defensive_artifact_update ON {SCHEMA}.defensive_artifact FOR UPDATE TO {RUNTIME}
        USING (org_id = {ORG} AND project_id = {PROJECT})
        WITH CHECK (org_id = {ORG} AND project_id = {PROJECT})
    """)


def downgrade() -> None:
    op.drop_table("defensive_artifact", schema=SCHEMA)
