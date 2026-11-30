"""Add organization-level external AI provider allowlist policy (PRIV-022)."""

from alembic import op

revision = "0022_provider_policy"
down_revision = "0021_retention_automation"
branch_labels = None
depends_on = None

SCHEMA = "pentest_agent"
ROLE = "pentest_agent_runtime"


def upgrade() -> None:
    op.execute(f"""
        ALTER TABLE {SCHEMA}.organization
        ADD COLUMN external_ai_policy jsonb NOT NULL
        DEFAULT '{{"enabled": false, "allowed_providers": []}}'::jsonb
        CHECK (
            jsonb_typeof(external_ai_policy) = 'object'
            AND jsonb_typeof(external_ai_policy->'enabled') = 'boolean'
            AND jsonb_typeof(external_ai_policy->'allowed_providers') = 'array'
        )
    """)
    op.execute(f"GRANT UPDATE (external_ai_policy) ON {SCHEMA}.organization TO {ROLE}")


def downgrade() -> None:
    op.execute(f"REVOKE UPDATE (external_ai_policy) ON {SCHEMA}.organization FROM {ROLE}")
    op.execute(f"ALTER TABLE {SCHEMA}.organization DROP COLUMN external_ai_policy")
