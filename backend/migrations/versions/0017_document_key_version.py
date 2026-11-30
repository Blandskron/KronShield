"""Add encryption key version identifier (key_id) for zero-downtime key rotation (PRIV-007)."""

from alembic import op

revision = "0017_document_key_version"
down_revision = "0016_sarif_evidence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for table in ("authorization_document", "evidence_projection"):
        op.execute(f"""
            ALTER TABLE pentest_agent.{table}
            ADD COLUMN key_id text NOT NULL DEFAULT 'v1'
            CHECK (key_id ~ '^[a-z0-9][a-z0-9_-]{{0,31}}$')
        """)


def downgrade() -> None:
    for table in ("evidence_projection", "authorization_document"):
        op.execute(f"ALTER TABLE pentest_agent.{table} DROP COLUMN key_id")
