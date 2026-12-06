"""Extend evidence_projection RLS policies to cover all 9 specialty source kinds (EVO-C7-01)."""

from alembic import op

revision = "0030_all_specialty_sources"
down_revision = "0029_defensive_artifacts"
branch_labels = None
depends_on = None

TABLE = "pentest_agent.evidence_projection"
ROLE = "pentest_agent_runtime"
ACTOR = "NULLIF(current_setting('pentest_agent.user_id', true), '')::uuid"
ORG = "NULLIF(current_setting('pentest_agent.org_id', true), '')::uuid"
PROJECT = "NULLIF(current_setting('pentest_agent.project_id', true), '')::uuid"

SPECIALTY_PAIRS = (
    ("capture-pair-v1", "capture-review"),
    ("learning-case-v1", "learning-brief"),
    ("remediation-pair-v1", "remediation-comparison"),
    ("tabletop-scenario-v1", "tabletop-scenario"),
    ("risk-summary-v1", "risk-summary"),
)


def upgrade() -> None:
    membership = f"""SELECT 1 FROM pentest_agent.project_membership AS m
        WHERE (m.org_id, m.project_id, m.user_id) = ({ORG}, {PROJECT}, {ACTOR})"""
    permission = f"""SELECT 1 FROM pentest_agent.evidence_permission AS p
        WHERE (p.org_id, p.project_id, p.id, p.revision) =
          ({ORG}, {PROJECT}, evidence_projection.permission_id, evidence_projection.revision)"""
    decision = f"""SELECT 1 FROM pentest_agent.evidence_decision AS d
        WHERE (d.org_id, d.project_id, d.permission_id, d.revision) =
          ({ORG}, {PROJECT}, evidence_projection.permission_id, evidence_projection.revision)"""
    approved = f"EXISTS ({decision} AND d.kind = 'approve')"
    pair_clauses = " OR ".join(
        f"p.spec->'sources' @> jsonb_build_array(jsonb_build_object("
        f"'digest', evidence_projection.source_digest, 'kind', '{kind}', 'capability', '{cap}'))"
        for kind, cap in SPECIALTY_PAIRS
    )
    granted = f"""org_id = {ORG} AND project_id = {PROJECT}
        AND EXISTS ({permission}
          AND ({pair_clauses})
          AND clock_timestamp() >= (p.spec->>'valid_from')::timestamptz
          AND clock_timestamp() < (p.spec->>'valid_until')::timestamptz
          AND NOT EXISTS (SELECT 1 FROM pentest_agent.evidence_permission AS later
              WHERE (later.org_id, later.project_id, later.id) = (p.org_id, p.project_id, p.id)
                AND later.revision > p.revision))
        AND NOT EXISTS ({decision} AND d.kind = 'revoke')
        AND EXISTS (SELECT 1 FROM pentest_agent.project AS p
            JOIN pentest_agent.organization AS o ON o.id = p.org_id
            WHERE (p.org_id, p.id) = ({ORG}, {PROJECT})
              AND p.state = 'active' AND NOT p.kill_switch AND o.state = 'active' AND NOT o.kill_switch)"""
    owner = f"EXISTS ({membership} AND m.role_id = 'operator') AND EXISTS ({permission} AND p.requester_id = {ACTOR})"
    reviewer = f"""EXISTS ({membership} AND m.role_id = 'approver')
        AND EXISTS ({decision} AND d.kind = 'approve' AND d.actor_id = {ACTOR})"""
    op.execute(f"""
        CREATE POLICY specialty_sources_read ON {TABLE} FOR SELECT TO {ROLE}
        USING ({granted} AND (({owner} AND {approved}) OR ({reviewer})))
    """)
    op.execute(f"""
        CREATE POLICY specialty_sources_insert ON {TABLE} FOR INSERT TO {ROLE}
        WITH CHECK ({granted} AND {owner} AND {approved})
    """)


def downgrade() -> None:
    op.execute(f"DROP POLICY specialty_sources_insert ON {TABLE}")
    op.execute(f"DROP POLICY specialty_sources_read ON {TABLE}")
