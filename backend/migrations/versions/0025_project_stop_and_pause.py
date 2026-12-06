"""Add project-level kill switch (project_stop_event) and analysis pause/resume ledger (EVO-C2-01)."""

from alembic import op

revision = "0025_project_stop_and_pause"
down_revision = "0024_rls_and_retention_hardening"
branch_labels = None
depends_on = None

SCHEMA = "pentest_agent"
RUNTIME = "pentest_agent_runtime"
ORG = "NULLIF(current_setting('pentest_agent.org_id', true), '')::uuid"
PROJECT = "NULLIF(current_setting('pentest_agent.project_id', true), '')::uuid"
ACTOR = "NULLIF(current_setting('pentest_agent.user_id', true), '')::uuid"
PROJECT_STOP_AUTH = (
    f"({SCHEMA}.is_org_admin({ORG}) OR EXISTS ("
    f"SELECT 1 FROM {SCHEMA}.project_membership AS pm "
    f"WHERE pm.org_id = {ORG} AND pm.project_id = {PROJECT} AND pm.user_id = {ACTOR} "
    f"AND pm.role_id IN ('project_admin', 'approver')))"
)


def upgrade() -> None:
    # 1. Project-level kill switch
    op.execute(f"""
        ALTER TABLE {SCHEMA}.project
        ADD COLUMN kill_switch boolean NOT NULL DEFAULT false,
        ADD COLUMN stop_revision bigint NOT NULL DEFAULT 0 CHECK (stop_revision >= 0)
    """)
    op.execute(f"""
        CREATE TABLE {SCHEMA}.project_stop_event (
            org_id uuid NOT NULL,
            project_id uuid NOT NULL,
            revision bigint NOT NULL CHECK (revision > 0),
            enabled boolean NOT NULL,
            actor_id uuid NOT NULL REFERENCES {SCHEMA}.identity(id),
            reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (org_id, project_id, revision),
            FOREIGN KEY (org_id, project_id) REFERENCES {SCHEMA}.project(org_id, id)
        )
    """)
    op.execute(f"ALTER TABLE {SCHEMA}.project_stop_event ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {SCHEMA}.project_stop_event FORCE ROW LEVEL SECURITY")
    op.execute(f"GRANT SELECT ON {SCHEMA}.project_stop_event TO {RUNTIME}")
    op.execute(f"""
        CREATE POLICY project_stop_read ON {SCHEMA}.project_stop_event FOR SELECT TO {RUNTIME}
        USING (org_id = {ORG} AND project_id = {PROJECT})
    """)
    op.execute(f"""
        CREATE POLICY project_stop_write ON {SCHEMA}.project_stop_event FOR INSERT TO CURRENT_USER
        WITH CHECK (org_id = {ORG} AND project_id = {PROJECT} AND actor_id = {ACTOR} AND {PROJECT_STOP_AUTH})
    """)
    op.execute(f"""
        CREATE POLICY read_project_for_stop ON {SCHEMA}.project FOR SELECT TO CURRENT_USER
        USING (org_id = {ORG} AND id = {PROJECT} AND {PROJECT_STOP_AUTH})
    """)
    op.execute(f"""
        CREATE POLICY update_project_for_stop ON {SCHEMA}.project FOR UPDATE TO CURRENT_USER
        USING (org_id = {ORG} AND id = {PROJECT} AND {PROJECT_STOP_AUTH})
        WITH CHECK (org_id = {ORG} AND id = {PROJECT} AND {PROJECT_STOP_AUTH})
    """)
    op.execute(f"""
        CREATE FUNCTION {SCHEMA}.update_project_stop(expected bigint, desired boolean, justification text)
        RETURNS TABLE (enabled boolean, revision bigint)
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        DECLARE current_enabled boolean;
        DECLARE current_revision bigint;
        BEGIN
            IF NOT {PROJECT_STOP_AUTH} THEN
                RAISE insufficient_privilege;
            END IF;
            PERFORM pg_advisory_xact_lock(
                hashtextextended('project-work/' || {ORG}::text || '/' || {PROJECT}::text, 0)
            );
            SELECT p.kill_switch, p.stop_revision INTO current_enabled, current_revision
            FROM {SCHEMA}.project AS p
            WHERE p.org_id = {ORG} AND p.id = {PROJECT} AND p.state = 'active'
            FOR UPDATE;
            IF NOT FOUND OR current_revision <> expected THEN
                RETURN;
            END IF;
            IF current_enabled <> desired THEN
                current_revision := current_revision + 1;
                UPDATE {SCHEMA}.project
                SET kill_switch = desired, stop_revision = current_revision
                WHERE org_id = {ORG} AND id = {PROJECT};
                INSERT INTO {SCHEMA}.project_stop_event (org_id, project_id, revision, enabled, actor_id, reason)
                VALUES ({ORG}, {PROJECT}, current_revision, desired, {ACTOR}, justification);
            END IF;
            RETURN QUERY SELECT desired, current_revision;
        END;
        $$
    """)
    signature = f"{SCHEMA}.update_project_stop(bigint, boolean, text)"
    op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO {RUNTIME}")

    # 2. Analysis pause/resume event ledger
    op.execute(f"""
        CREATE TABLE {SCHEMA}.analysis_pause_event (
            org_id uuid NOT NULL,
            project_id uuid NOT NULL,
            analysis_id uuid NOT NULL,
            seq bigint NOT NULL CHECK (seq > 0),
            paused boolean NOT NULL,
            actor_id uuid NOT NULL REFERENCES {SCHEMA}.identity(id),
            reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (org_id, project_id, analysis_id, seq),
            FOREIGN KEY (org_id, project_id, analysis_id)
                REFERENCES {SCHEMA}.offline_analysis(org_id, project_id, id)
        )
    """)
    pause_policy = f"""
        org_id = {ORG}
        AND project_id = {PROJECT}
        AND EXISTS (
            SELECT 1 FROM {SCHEMA}.offline_analysis AS a
            WHERE (a.org_id, a.project_id, a.id) =
                  (analysis_pause_event.org_id, analysis_pause_event.project_id, analysis_pause_event.analysis_id)
        )
    """
    op.execute(f"ALTER TABLE {SCHEMA}.analysis_pause_event ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {SCHEMA}.analysis_pause_event FORCE ROW LEVEL SECURITY")
    op.execute(f"GRANT SELECT, INSERT ON {SCHEMA}.analysis_pause_event TO {RUNTIME}")
    op.execute(
        f"CREATE POLICY owner_read ON {SCHEMA}.analysis_pause_event FOR SELECT TO {RUNTIME} USING ({pause_policy})"
    )
    op.execute(
        f"CREATE POLICY owner_insert ON {SCHEMA}.analysis_pause_event FOR INSERT TO {RUNTIME} "
        f"WITH CHECK ({pause_policy} AND actor_id = {ACTOR})"
    )


def downgrade() -> None:
    op.drop_table("analysis_pause_event", schema=SCHEMA)
    op.execute(f"DROP FUNCTION {SCHEMA}.update_project_stop(bigint, boolean, text)")
    op.execute(f"DROP POLICY update_project_for_stop ON {SCHEMA}.project")
    op.execute(f"DROP POLICY read_project_for_stop ON {SCHEMA}.project")
    op.drop_table("project_stop_event", schema=SCHEMA)
    op.execute(f"ALTER TABLE {SCHEMA}.project DROP COLUMN stop_revision, DROP COLUMN kill_switch")
