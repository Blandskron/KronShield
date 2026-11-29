"""Add progressive lockout columns to pilot_account and revoke-all session RLS policies (PRIV-010)."""

from alembic import op

revision = "0018_auth_hardening"
down_revision = "0017_document_key_version"
branch_labels = None
depends_on = None

SCHEMA = "pentest_agent"
ROLE = "pentest_agent_runtime"
ACTOR = "NULLIF(current_setting('pentest_agent.user_id', true), '')::uuid"
TARGET = "NULLIF(current_setting('pentest_agent.revoke_target_user_id', true), '')::uuid"
PLATFORM = f"EXISTS (SELECT 1 FROM {SCHEMA}.platform_admin AS a WHERE a.user_id = {ACTOR})"


def upgrade() -> None:
    op.execute(f"""
        ALTER TABLE {SCHEMA}.pilot_account
        ADD COLUMN failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
        ADD COLUMN locked_until timestamptz
    """)
    op.execute(f"GRANT UPDATE (failed_attempts, locked_until) ON {SCHEMA}.pilot_account TO {ROLE}")
    op.execute(f"""
        CREATE POLICY login_lockout_update ON {SCHEMA}.pilot_account FOR UPDATE TO {ROLE}
        USING (username = current_setting('pentest_agent.pilot_username', true))
        WITH CHECK (username = current_setting('pentest_agent.pilot_username', true))
    """)

    revoke_expr = f"user_id = {TARGET} AND ({TARGET} = {ACTOR} OR {PLATFORM})"
    for table in ("web_session", "pilot_token"):
        op.execute(f"""
            CREATE POLICY user_revoke_all ON {SCHEMA}.{table} FOR DELETE TO {ROLE}
            USING ({revoke_expr})
        """)


def downgrade() -> None:
    for table in ("pilot_token", "web_session"):
        op.execute(f"DROP POLICY user_revoke_all ON {SCHEMA}.{table}")
    op.execute(f"DROP POLICY login_lockout_update ON {SCHEMA}.pilot_account")
    op.execute(f"REVOKE UPDATE (failed_attempts, locked_until) ON {SCHEMA}.pilot_account FROM {ROLE}")
    op.execute(f"""
        ALTER TABLE {SCHEMA}.pilot_account
        DROP COLUMN locked_until,
        DROP COLUMN failed_attempts
    """)
