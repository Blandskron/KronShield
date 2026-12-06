"""Create append-only hash-chained evidence_custody_event ledger with immutability trigger and RLS (EVO-C3-01)."""

from alembic import op

revision = "0026_chain_of_custody"
down_revision = "0025_project_stop_and_pause"
branch_labels = None
depends_on = None

SCHEMA = "pentest_agent"
RUNTIME = "pentest_agent_runtime"
ORG = "NULLIF(current_setting('pentest_agent.org_id', true), '')::uuid"
PROJECT = "NULLIF(current_setting('pentest_agent.project_id', true), '')::uuid"
ACTOR = "NULLIF(current_setting('pentest_agent.user_id', true), '')::uuid"


def upgrade() -> None:
    op.execute(f"""
        CREATE TABLE {SCHEMA}.evidence_custody_event (
            id uuid PRIMARY KEY,
            org_id uuid NOT NULL,
            project_id uuid NOT NULL,
            evidence_digest text NOT NULL CHECK (evidence_digest ~ '^[0-9a-f]{{64}}$'),
            seq bigint NOT NULL CHECK (seq >= 1),
            action text NOT NULL CHECK (
                action IN ('ingested', 'accessed', 'projected_redacted', 'analyzed', 'exported', 'manifest_signed', 'disposed')
            ),
            artifact_lineage text NOT NULL CHECK (
                artifact_lineage IN (
                    'original_encrypted', 'redacted_projection', 'derived_conclusion',
                    'defensive_artifact_draft', 'published_report'
                )
            ),
            parent_digest text CHECK (parent_digest IS NULL OR parent_digest ~ '^[0-9a-f]{{64}}$'),
            actor_id uuid REFERENCES {SCHEMA}.identity(id),
            metadata_json jsonb NOT NULL DEFAULT '{{}}'::jsonb CHECK (jsonb_typeof(metadata_json) = 'object'),
            prev_hash text NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{{64}}$'),
            event_hash text NOT NULL CHECK (event_hash ~ '^[0-9a-f]{{64}}$'),
            occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            UNIQUE (org_id, project_id, evidence_digest, seq),
            FOREIGN KEY (org_id, project_id) REFERENCES {SCHEMA}.project(org_id, id)
        )
    """)
    op.execute(
        f"CREATE INDEX evidence_custody_event_lookup ON {SCHEMA}.evidence_custody_event "
        f"(org_id, project_id, evidence_digest, seq DESC)"
    )

    # Hard immutability trigger: prevent UPDATE or DELETE even for elevated roles
    op.execute(f"""
        CREATE FUNCTION {SCHEMA}.prevent_custody_mutation() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'evidence_custody_event is append-only and immutable'
                USING ERRCODE = 'insufficient_privilege';
        END;
        $$
    """)
    op.execute(f"""
        CREATE TRIGGER evidence_custody_immutable
        BEFORE UPDATE OR DELETE ON {SCHEMA}.evidence_custody_event
        FOR EACH ROW EXECUTE FUNCTION {SCHEMA}.prevent_custody_mutation()
    """)

    op.execute(f"ALTER TABLE {SCHEMA}.evidence_custody_event ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {SCHEMA}.evidence_custody_event FORCE ROW LEVEL SECURITY")
    op.execute(f"GRANT SELECT, INSERT ON {SCHEMA}.evidence_custody_event TO {RUNTIME}")

    op.execute(f"""
        CREATE POLICY custody_read ON {SCHEMA}.evidence_custody_event FOR SELECT TO {RUNTIME}
        USING (org_id = {ORG} AND project_id = {PROJECT})
    """)
    op.execute(f"""
        CREATE POLICY custody_append ON {SCHEMA}.evidence_custody_event FOR INSERT TO {RUNTIME}
        WITH CHECK (org_id = {ORG} AND project_id = {PROJECT} AND (actor_id IS NULL OR actor_id = {ACTOR}))
    """)
    op.execute(f"""
        CREATE POLICY custody_head_lookup ON {SCHEMA}.evidence_custody_event FOR SELECT TO CURRENT_USER
        USING (org_id = {ORG} AND project_id = {PROJECT})
    """)

    op.execute(f"""
        CREATE FUNCTION {SCHEMA}.next_custody_chain_head(
            target_org uuid, target_project uuid, target_digest text
        )
        RETURNS TABLE (next_seq bigint, prev_hash text)
        LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
            SELECT COALESCE((
                       SELECT seq + 1 FROM {SCHEMA}.evidence_custody_event
                       WHERE org_id = target_org AND project_id = target_project
                         AND evidence_digest = target_digest
                         AND target_org = {ORG} AND target_project = {PROJECT}
                       ORDER BY seq DESC LIMIT 1
                   ), 1::bigint),
                   COALESCE((
                       SELECT event_hash FROM {SCHEMA}.evidence_custody_event
                       WHERE org_id = target_org AND project_id = target_project
                         AND evidence_digest = target_digest
                         AND target_org = {ORG} AND target_project = {PROJECT}
                       ORDER BY seq DESC LIMIT 1
                   ), repeat('0', 64))
        $$
    """)
    sig = f"{SCHEMA}.next_custody_chain_head(uuid, uuid, text)"
    op.execute(f"REVOKE ALL ON FUNCTION {sig} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {sig} TO {RUNTIME}")


def downgrade() -> None:
    op.execute(f"DROP FUNCTION {SCHEMA}.next_custody_chain_head(uuid, uuid, text)")
    op.execute(f"DROP TRIGGER evidence_custody_immutable ON {SCHEMA}.evidence_custody_event")
    op.execute(f"DROP FUNCTION {SCHEMA}.prevent_custody_mutation()")
    op.drop_table("evidence_custody_event", schema=SCHEMA)
