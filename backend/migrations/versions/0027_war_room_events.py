"""Create transactional war_room_event outbox table with FORCE RLS and NOTIFY trigger (EVO-C4-01)."""

from alembic import op

revision = "0027_war_room_events"
down_revision = "0026_chain_of_custody"
branch_labels = None
depends_on = None

SCHEMA = "pentest_agent"
RUNTIME = "pentest_agent_runtime"
ORG = "NULLIF(current_setting('pentest_agent.org_id', true), '')::uuid"
PROJECT = "NULLIF(current_setting('pentest_agent.project_id', true), '')::uuid"
ACTOR = "NULLIF(current_setting('pentest_agent.user_id', true), '')::uuid"


def upgrade() -> None:
    op.execute(f"""
        CREATE TABLE {SCHEMA}.war_room_event (
            seq bigserial PRIMARY KEY,
            id uuid NOT NULL UNIQUE,
            org_id uuid NOT NULL,
            project_id uuid NOT NULL,
            correlation_id uuid NOT NULL,
            analysis_id uuid,
            specialty text NOT NULL CHECK (
                specialty IN (
                    'white', 'red', 'blue', 'purple', 'yellow',
                    'orange', 'green', 'black', 'gold', 'rainbow', 'system'
                )
            ),
            event_type text NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9._-]{{1,63}}$'),
            status text NOT NULL CHECK (
                status IN (
                    'queued', 'running', 'paused', 'awaiting_review', 'approved',
                    'rejected', 'blocked', 'cancelled', 'completed', 'failed'
                )
            ),
            actor_id uuid REFERENCES {SCHEMA}.identity(id),
            payload_json jsonb NOT NULL DEFAULT '{{}}'::jsonb CHECK (jsonb_typeof(payload_json) = 'object'),
            occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            FOREIGN KEY (org_id, project_id) REFERENCES {SCHEMA}.project(org_id, id)
        )
    """)
    op.execute(
        f"CREATE INDEX war_room_event_stream_idx ON {SCHEMA}.war_room_event (org_id, project_id, seq DESC)"
    )
    op.execute(
        f"CREATE INDEX war_room_event_corr_idx ON {SCHEMA}.war_room_event (org_id, project_id, correlation_id)"
    )

    op.execute(f"ALTER TABLE {SCHEMA}.war_room_event ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {SCHEMA}.war_room_event FORCE ROW LEVEL SECURITY")
    op.execute(f"GRANT SELECT, INSERT ON {SCHEMA}.war_room_event TO {RUNTIME}")
    op.execute(f"GRANT USAGE, SELECT ON SEQUENCE {SCHEMA}.war_room_event_seq_seq TO {RUNTIME}")

    op.execute(f"""
        CREATE POLICY war_room_read ON {SCHEMA}.war_room_event FOR SELECT TO {RUNTIME}
        USING (org_id = {ORG} AND project_id = {PROJECT})
    """)
    op.execute(f"""
        CREATE POLICY war_room_insert ON {SCHEMA}.war_room_event FOR INSERT TO {RUNTIME}
        WITH CHECK (org_id = {ORG} AND project_id = {PROJECT} AND (actor_id IS NULL OR actor_id = {ACTOR}))
    """)

    # Metadata-only NOTIFY (never includes payload body or PII)
    op.execute(f"""
        CREATE FUNCTION {SCHEMA}.notify_war_room_event() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            PERFORM pg_notify(
                'war_room_event',
                json_build_object('seq', NEW.seq, 'org_id', NEW.org_id, 'project_id', NEW.project_id)::text
            );
            RETURN NEW;
        END;
        $$
    """)
    op.execute(f"""
        CREATE TRIGGER war_room_event_notify
        AFTER INSERT ON {SCHEMA}.war_room_event
        FOR EACH ROW EXECUTE FUNCTION {SCHEMA}.notify_war_room_event()
    """)


def downgrade() -> None:
    op.execute(f"DROP TRIGGER war_room_event_notify ON {SCHEMA}.war_room_event")
    op.execute(f"DROP FUNCTION {SCHEMA}.notify_war_room_event()")
    op.drop_table("war_room_event", schema=SCHEMA)
