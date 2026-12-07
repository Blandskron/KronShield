"""Create versioned privacy notices (ISO 29184) and consent records (ISO TS 27560) with RLS (PRIV-011)."""

import json

from alembic import op

from kronshield.application.privacy import (
    DEFAULT_PRIVACY_NOTICE_EFFECTIVE_FROM,
    DEFAULT_PRIVACY_NOTICE_LOCALE,
    DEFAULT_PRIVACY_NOTICE_SUMMARY,
    DEFAULT_PRIVACY_NOTICE_VERSION,
    notice_content_sha256,
)

revision = "0019_privacy_consent"
down_revision = "0018_auth_hardening"
branch_labels = None
depends_on = None

SCHEMA = "pentest_agent"
ROLE = "pentest_agent_runtime"
ACTOR = "NULLIF(current_setting('pentest_agent.user_id', true), '')::uuid"


def upgrade() -> None:
    op.execute(f"""
        CREATE TABLE {SCHEMA}.privacy_notice_version (
            version text PRIMARY KEY CHECK (version ~ '^v[0-9]+(\\.[0-9]+)?$'),
            locale text NOT NULL CHECK (locale ~ '^[a-z]{{2}}(-[A-Z]{{2}})?$'),
            content_sha256 text NOT NULL CHECK (content_sha256 ~ '^[0-9a-f]{{64}}$'),
            effective_from timestamptz NOT NULL,
            summary_json jsonb NOT NULL CHECK (jsonb_typeof(summary_json) = 'object')
        )
    """)
    digest = notice_content_sha256(DEFAULT_PRIVACY_NOTICE_SUMMARY)
    summary_literal = json.dumps(DEFAULT_PRIVACY_NOTICE_SUMMARY, ensure_ascii=False).replace("'", "''")
    op.execute(f"""
        INSERT INTO {SCHEMA}.privacy_notice_version (version, locale, content_sha256, effective_from, summary_json)
        VALUES ('{DEFAULT_PRIVACY_NOTICE_VERSION}', '{DEFAULT_PRIVACY_NOTICE_LOCALE}', '{digest}',
                '{DEFAULT_PRIVACY_NOTICE_EFFECTIVE_FROM}', '{summary_literal}'::jsonb)
    """)

    op.execute(f"ALTER TABLE {SCHEMA}.privacy_notice_version ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {SCHEMA}.privacy_notice_version FORCE ROW LEVEL SECURITY")
    op.execute(f"GRANT SELECT ON {SCHEMA}.privacy_notice_version TO {ROLE}")
    op.execute(f"CREATE POLICY notice_public_read ON {SCHEMA}.privacy_notice_version FOR SELECT TO {ROLE} USING (true)")

    op.execute(f"""
        CREATE TABLE {SCHEMA}.consent_record (
            id uuid PRIMARY KEY,
            user_id uuid NOT NULL REFERENCES {SCHEMA}.identity(id) ON DELETE CASCADE,
            org_id uuid REFERENCES {SCHEMA}.organization(id) ON DELETE CASCADE,
            purpose text NOT NULL CHECK (purpose IN ('external-ai-summary', 'local-inference-assistance')),
            notice_version text NOT NULL REFERENCES {SCHEMA}.privacy_notice_version(version),
            notice_sha256 text NOT NULL CHECK (notice_sha256 ~ '^[0-9a-f]{{64}}$'),
            status text NOT NULL CHECK (status IN ('granted', 'revoked')),
            granted_at timestamptz NOT NULL,
            revoked_at timestamptz,
            proof_digest text NOT NULL CHECK (proof_digest ~ '^[0-9a-f]{{64}}$'),
            CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
        )
    """)
    op.execute(f"CREATE INDEX consent_record_user_purpose ON {SCHEMA}.consent_record (user_id, purpose, granted_at DESC)")
    op.execute(f"ALTER TABLE {SCHEMA}.consent_record ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {SCHEMA}.consent_record FORCE ROW LEVEL SECURITY")
    op.execute(f"GRANT SELECT, INSERT, UPDATE (status, revoked_at, proof_digest) ON {SCHEMA}.consent_record TO {ROLE}")
    op.execute(f"""
        CREATE POLICY self_consent_read ON {SCHEMA}.consent_record FOR SELECT TO {ROLE}
        USING (user_id = {ACTOR})
    """)
    op.execute(f"""
        CREATE POLICY self_consent_insert ON {SCHEMA}.consent_record FOR INSERT TO {ROLE}
        WITH CHECK (user_id = {ACTOR})
    """)
    op.execute(f"""
        CREATE POLICY self_consent_update ON {SCHEMA}.consent_record FOR UPDATE TO {ROLE}
        USING (user_id = {ACTOR}) WITH CHECK (user_id = {ACTOR})
    """)


def downgrade() -> None:
    op.drop_table("consent_record", schema=SCHEMA)
    op.drop_table("privacy_notice_version", schema=SCHEMA)
