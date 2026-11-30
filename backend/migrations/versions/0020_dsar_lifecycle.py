"""Add DSAR request tracking, account restriction, and erasure tombstones with RLS (PRIV-016 / PRIV-017)."""

from alembic import op

revision = "0020_dsar_lifecycle"
down_revision = "0019_privacy_consent"
branch_labels = None
depends_on = None

SCHEMA = "pentest_agent"
ROLE = "pentest_agent_runtime"
ACTOR = "NULLIF(current_setting('pentest_agent.user_id', true), '')::uuid"
PLATFORM = f"EXISTS (SELECT 1 FROM {SCHEMA}.platform_admin AS a WHERE a.user_id = {ACTOR})"


def upgrade() -> None:
    op.execute(f"""
        ALTER TABLE {SCHEMA}.identity
        ADD COLUMN processing_restricted boolean NOT NULL DEFAULT false,
        ADD COLUMN deleted_at timestamptz
    """)
    op.execute(f"GRANT UPDATE (subject, processing_restricted, deleted_at) ON {SCHEMA}.identity TO {ROLE}")
    op.execute(f"""
        CREATE POLICY self_identity_update ON {SCHEMA}.identity FOR UPDATE TO {ROLE}
        USING (id = {ACTOR}) WITH CHECK (id = {ACTOR})
    """)

    op.execute(f"GRANT UPDATE (username), DELETE ON {SCHEMA}.pilot_account TO {ROLE}")
    op.execute(f"""
        CREATE POLICY self_account_update ON {SCHEMA}.pilot_account FOR UPDATE TO {ROLE}
        USING (user_id = {ACTOR}) WITH CHECK (user_id = {ACTOR})
    """)
    op.execute(f"""
        CREATE POLICY self_account_delete ON {SCHEMA}.pilot_account FOR DELETE TO {ROLE}
        USING (user_id = {ACTOR})
    """)

    for table in ("organization_membership", "project_membership", "platform_admin"):
        op.execute(f"GRANT DELETE ON {SCHEMA}.{table} TO {ROLE}")
        op.execute(f"""
            CREATE POLICY self_erasure_delete ON {SCHEMA}.{table} FOR DELETE TO {ROLE}
            USING (user_id = {ACTOR})
        """)

    op.execute(f"""
        CREATE POLICY self_session_read ON {SCHEMA}.web_session FOR SELECT TO {ROLE}
        USING (user_id = {ACTOR})
    """)

    op.execute(f"""
        CREATE TABLE {SCHEMA}.dsar_request (
            id uuid PRIMARY KEY,
            user_id uuid NOT NULL REFERENCES {SCHEMA}.identity(id) ON DELETE CASCADE,
            kind text NOT NULL CHECK (kind IN ('access', 'rectification', 'erasure', 'restriction', 'objection', 'portability')),
            status text NOT NULL CHECK (status IN ('open', 'completed', 'rejected')),
            reason text NOT NULL DEFAULT '' CHECK (length(reason) <= 500),
            requested_at timestamptz NOT NULL DEFAULT now(),
            due_at timestamptz NOT NULL,
            completed_at timestamptz,
            CHECK (due_at > requested_at)
        )
    """)
    op.execute(f"CREATE INDEX dsar_request_user ON {SCHEMA}.dsar_request (user_id, requested_at DESC)")
    op.execute(f"ALTER TABLE {SCHEMA}.dsar_request ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {SCHEMA}.dsar_request FORCE ROW LEVEL SECURITY")
    op.execute(f"GRANT SELECT, INSERT, UPDATE (status, completed_at) ON {SCHEMA}.dsar_request TO {ROLE}")
    op.execute(f"CREATE POLICY self_dsar_read ON {SCHEMA}.dsar_request FOR SELECT TO {ROLE} USING (user_id = {ACTOR})")
    op.execute(f"CREATE POLICY self_dsar_insert ON {SCHEMA}.dsar_request FOR INSERT TO {ROLE} WITH CHECK (user_id = {ACTOR})")
    op.execute(f"""
        CREATE POLICY self_dsar_update ON {SCHEMA}.dsar_request FOR UPDATE TO {ROLE}
        USING (user_id = {ACTOR}) WITH CHECK (user_id = {ACTOR})
    """)

    op.execute(f"""
        CREATE TABLE {SCHEMA}.dsar_tombstone (
            user_id uuid PRIMARY KEY REFERENCES {SCHEMA}.identity(id),
            pseudonym text NOT NULL UNIQUE CHECK (pseudonym ~ '^deleted:[0-9a-f]{{64}}$'),
            reason_code text NOT NULL CHECK (length(reason_code) BETWEEN 1 AND 64),
            executed_at timestamptz NOT NULL DEFAULT now()
        )
    """)
    op.execute(f"ALTER TABLE {SCHEMA}.dsar_tombstone ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {SCHEMA}.dsar_tombstone FORCE ROW LEVEL SECURITY")
    op.execute(f"GRANT SELECT, INSERT ON {SCHEMA}.dsar_tombstone TO {ROLE}")
    op.execute(f"""
        CREATE POLICY tombstone_read ON {SCHEMA}.dsar_tombstone FOR SELECT TO {ROLE}
        USING (user_id = {ACTOR} OR {PLATFORM})
    """)
    op.execute(f"""
        CREATE POLICY tombstone_insert ON {SCHEMA}.dsar_tombstone FOR INSERT TO {ROLE}
        WITH CHECK (user_id = {ACTOR} OR {PLATFORM})
    """)


def downgrade() -> None:
    op.drop_table("dsar_tombstone", schema=SCHEMA)
    op.drop_table("dsar_request", schema=SCHEMA)
    op.execute(f"DROP POLICY self_session_read ON {SCHEMA}.web_session")
    for table in ("platform_admin", "project_membership", "organization_membership"):
        op.execute(f"DROP POLICY self_erasure_delete ON {SCHEMA}.{table}")
    op.execute(f"DROP POLICY self_account_delete ON {SCHEMA}.pilot_account")
    op.execute(f"DROP POLICY self_account_update ON {SCHEMA}.pilot_account")
    op.execute(f"REVOKE UPDATE (username), DELETE ON {SCHEMA}.pilot_account FROM {ROLE}")
    op.execute(f"DROP POLICY self_identity_update ON {SCHEMA}.identity")
    op.execute(f"REVOKE UPDATE (subject, processing_restricted, deleted_at) ON {SCHEMA}.identity FROM {ROLE}")
    op.execute(f"ALTER TABLE {SCHEMA}.identity DROP COLUMN deleted_at, DROP COLUMN processing_restricted")
