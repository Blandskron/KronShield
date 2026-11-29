"""Create append-only hash-chained security_audit_event table with strict RLS (PRIV-024)."""

from alembic import op

revision = "0023_security_audit_log"
down_revision = "0022_provider_policy"
branch_labels = None
depends_on = None

SCHEMA = "pentest_agent"
ROLE = "pentest_agent_runtime"
ORG = "NULLIF(current_setting('pentest_agent.org_id', true), '')::uuid"
ACTOR = "NULLIF(current_setting('pentest_agent.user_id', true), '')::uuid"
ORG_ADMIN = f"{SCHEMA}.is_org_admin({ORG})"
PLATFORM = f"EXISTS (SELECT 1 FROM {SCHEMA}.platform_admin AS a WHERE a.user_id = {ACTOR})"


def upgrade() -> None:
    op.execute(f"""
        CREATE TABLE {SCHEMA}.security_audit_event (
            id uuid PRIMARY KEY,
            org_id uuid NOT NULL REFERENCES {SCHEMA}.organization(id),
            seq bigint NOT NULL CHECK (seq >= 1),
            actor_id uuid REFERENCES {SCHEMA}.identity(id),
            event_type text NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9._-]{{1,63}}$'),
            resource_type text NOT NULL CHECK (resource_type ~ '^[a-z][a-z0-9_-]{{0,63}}$'),
            resource_id text NOT NULL DEFAULT '' CHECK (length(resource_id) <= 128),
            request_id uuid,
            metadata_json jsonb NOT NULL DEFAULT '{{}}'::jsonb CHECK (jsonb_typeof(metadata_json) = 'object'),
            prev_hash text NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{{64}}$'),
            event_hash text NOT NULL CHECK (event_hash ~ '^[0-9a-f]{{64}}$'),
            occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            UNIQUE (org_id, seq)
        )
    """)
    op.execute(f"CREATE INDEX security_audit_event_org_time ON {SCHEMA}.security_audit_event (org_id, occurred_at DESC)")
    op.execute(f"ALTER TABLE {SCHEMA}.security_audit_event ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {SCHEMA}.security_audit_event FORCE ROW LEVEL SECURITY")
    # Append-only: explicitly grant ONLY SELECT and INSERT (never UPDATE or DELETE).
    op.execute(f"GRANT SELECT, INSERT ON {SCHEMA}.security_audit_event TO {ROLE}")
    op.execute(f"""
        CREATE POLICY audit_admin_read ON {SCHEMA}.security_audit_event FOR SELECT TO {ROLE}
        USING (org_id = {ORG} AND ({ORG_ADMIN} OR {PLATFORM}))
    """)
    op.execute(f"""
        CREATE POLICY audit_append_only ON {SCHEMA}.security_audit_event FOR INSERT TO {ROLE}
        WITH CHECK (org_id = {ORG} AND (actor_id IS NULL OR actor_id = {ACTOR}))
    """)
    op.execute(f"""
        CREATE POLICY audit_chain_head_lookup ON {SCHEMA}.security_audit_event FOR SELECT TO CURRENT_USER
        USING (org_id = {ORG})
    """)
    op.execute(f"""
        CREATE FUNCTION {SCHEMA}.next_audit_chain_head(target_org uuid)
        RETURNS TABLE (next_seq bigint, prev_hash text)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
            SELECT COALESCE((SELECT seq + 1 FROM {SCHEMA}.security_audit_event
                             WHERE org_id = target_org AND target_org = {ORG}
                             ORDER BY seq DESC LIMIT 1), 1::bigint),
                   COALESCE((SELECT event_hash FROM {SCHEMA}.security_audit_event
                             WHERE org_id = target_org AND target_org = {ORG}
                             ORDER BY seq DESC LIMIT 1), repeat('0', 64))
        $$
    """)
    op.execute(f"REVOKE ALL ON FUNCTION {SCHEMA}.next_audit_chain_head(uuid) FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {SCHEMA}.next_audit_chain_head(uuid) TO {ROLE}")


def downgrade() -> None:
    op.execute(f"DROP FUNCTION {SCHEMA}.next_audit_chain_head(uuid)")
    op.drop_table("security_audit_event", schema=SCHEMA)
