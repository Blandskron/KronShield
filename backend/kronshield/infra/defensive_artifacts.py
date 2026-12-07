"""PostgreSQL repository for GREEN Team defensive artifacts with 4-eyes approval (EVO-C6-02)."""

import json
from uuid import UUID, uuid4

from sqlalchemy import Connection, text

from kronshield.application.access import AccessError
from kronshield.application.green_synthesizer import DefensiveArtifactDraft

_COLS = """
    id, org_id, project_id, artifact_kind, version, status, title, content, content_sha256,
    evidence_digests, justification, confidence, limitations, mitre_d3fend_ids,
    generator_mode, validation_report, actor_id, reviewer_id, decision_reason,
    created_at, updated_at
"""


def create_draft(
    connection: Connection,
    *,
    org_id: UUID,
    project_id: UUID,
    actor_id: UUID,
    draft: DefensiveArtifactDraft,
) -> dict:
    row = connection.execute(
        text(f"""
            INSERT INTO pentest_agent.defensive_artifact (
                id, org_id, project_id, artifact_kind, version, status, title, content, content_sha256,
                evidence_digests, justification, confidence, limitations, mitre_d3fend_ids,
                generator_mode, validation_report, actor_id
            )
            VALUES (
                :id, :org, :project, :kind, :version, 'draft', :title, :content, :sha,
                CAST(:digests AS jsonb), :justification, :confidence, CAST(:limitations AS jsonb),
                CAST(:d3fend AS jsonb), :mode, CAST(:report AS jsonb), :actor
            )
            RETURNING {_COLS}
        """),
        {
            "id": uuid4(),
            "org": org_id,
            "project": project_id,
            "kind": draft.artifact_kind,
            "version": draft.version,
            "title": draft.title,
            "content": draft.content,
            "sha": draft.content_sha256,
            "digests": json.dumps(draft.evidence_digests),
            "justification": draft.justification,
            "confidence": draft.confidence,
            "limitations": json.dumps(draft.limitations, ensure_ascii=False),
            "d3fend": json.dumps(draft.mitre_d3fend_ids),
            "mode": draft.generator_mode,
            "report": draft.validation_report.model_dump_json(),
            "actor": actor_id,
        },
    ).mappings().one()
    return dict(row)


def list_artifacts(
    connection: Connection,
    *,
    org_id: UUID,
    project_id: UUID,
    status: str | None = None,
    artifact_kind: str | None = None,
    limit: int = 50,
) -> list[dict]:
    bounded = max(1, min(int(limit), 200))
    rows = connection.execute(
        text(f"""
            SELECT {_COLS}
            FROM pentest_agent.defensive_artifact
            WHERE org_id = :org AND project_id = :project
              AND (CAST(:status AS text) IS NULL OR status = :status)
              AND (CAST(:kind AS text) IS NULL OR artifact_kind = :kind)
            ORDER BY created_at DESC, id ASC
            LIMIT :limit
        """),
        {"org": org_id, "project": project_id, "status": status, "kind": artifact_kind, "limit": bounded},
    ).mappings().all()
    return [dict(row) for row in rows]


def get_artifact(connection: Connection, *, org_id: UUID, project_id: UUID, artifact_id: UUID) -> dict:
    row = connection.execute(
        text(f"SELECT {_COLS} FROM pentest_agent.defensive_artifact WHERE org_id = :org AND project_id = :project AND id = :id"),
        {"org": org_id, "project": project_id, "id": artifact_id},
    ).mappings().one_or_none()
    if row is None:
        raise AccessError(404, "defensive_artifact_not_found")
    return dict(row)


def decide_artifact(
    connection: Connection,
    *,
    org_id: UUID,
    project_id: UUID,
    artifact_id: UUID,
    reviewer_id: UUID,
    decision: str,
    reason: str,
) -> dict:
    existing = get_artifact(connection, org_id=org_id, project_id=project_id, artifact_id=artifact_id)
    if decision == "approved" and existing["actor_id"] == reviewer_id:
        raise AccessError(403, "four_eyes_required")
    row = connection.execute(
        text(f"""
            UPDATE pentest_agent.defensive_artifact
            SET status = :status, reviewer_id = :reviewer, decision_reason = :reason, updated_at = clock_timestamp()
            WHERE org_id = :org AND project_id = :project AND id = :id
            RETURNING {_COLS}
        """),
        {
            "status": decision,
            "reviewer": reviewer_id,
            "reason": reason,
            "org": org_id,
            "project": project_id,
            "id": artifact_id,
        },
    ).mappings().one()
    return dict(row)


def export_approved_artifact(connection: Connection, *, org_id: UUID, project_id: UUID, artifact_id: UUID) -> dict:
    artifact = get_artifact(connection, org_id=org_id, project_id=project_id, artifact_id=artifact_id)
    if artifact["status"] != "approved":
        raise AccessError(409, "artifact_not_approved")
    return artifact
