"""PostgreSQL repository for Zero-PII Tactical Memory (EVO-C5-01/02)."""

import json
from uuid import UUID, uuid4

from sqlalchemy import Connection, text

from kronshield.application.access import AccessError
from kronshield.application.tactical_memory import SanitizedTacticalCandidate

_SELECT_COLS = """
    id, org_id, project_id, pattern_kind, specialty, fingerprint_key, pattern_hash,
    summary, observed_attributes, status, confidence, source_analysis_id,
    source_evidence_digest, actor_id, reviewer_id, decision_reason,
    expires_at, created_at, updated_at
"""


def record_candidate(
    connection: Connection,
    *,
    org_id: UUID,
    project_id: UUID,
    actor_id: UUID,
    candidate: SanitizedTacticalCandidate,
) -> dict:
    row = connection.execute(
        text(f"""
            INSERT INTO pentest_agent.tactical_pattern (
                id, org_id, project_id, pattern_kind, specialty, fingerprint_key, pattern_hash,
                summary, observed_attributes, status, confidence, source_analysis_id,
                source_evidence_digest, actor_id, expires_at
            )
            VALUES (
                :id, :org, :project, :kind, :specialty, :fp, :hash,
                :summary, CAST(:attrs AS jsonb), 'candidate', :confidence, :analysis_id,
                :digest, :actor, :expires_at
            )
            ON CONFLICT (org_id, project_id, pattern_hash) DO UPDATE
                SET updated_at = clock_timestamp()
            RETURNING {_SELECT_COLS}
        """),
        {
            "id": uuid4(),
            "org": org_id,
            "project": project_id,
            "kind": candidate.pattern_kind,
            "specialty": candidate.specialty,
            "fp": candidate.fingerprint_key,
            "hash": candidate.pattern_hash,
            "summary": candidate.summary,
            "attrs": json.dumps(candidate.observed_attributes, sort_keys=True, ensure_ascii=False),
            "confidence": candidate.confidence,
            "analysis_id": candidate.source_analysis_id,
            "digest": candidate.source_evidence_digest,
            "actor": actor_id,
            "expires_at": candidate.expires_at,
        },
    ).mappings().one()
    return dict(row)


def list_patterns(
    connection: Connection,
    *,
    org_id: UUID,
    project_id: UUID,
    status: str | None = None,
    pattern_kind: str | None = None,
    specialty: str | None = None,
    limit: int = 50,
) -> list[dict]:
    bounded = max(1, min(int(limit), 200))
    rows = connection.execute(
        text(f"""
            SELECT {_SELECT_COLS}
            FROM pentest_agent.tactical_pattern
            WHERE org_id = :org AND project_id = :project
              AND (CAST(:status AS text) IS NULL OR status = :status)
              AND (CAST(:kind AS text) IS NULL OR pattern_kind = :kind)
              AND (CAST(:specialty AS text) IS NULL OR specialty = :specialty)
            ORDER BY updated_at DESC, id ASC
            LIMIT :limit
        """),
        {
            "org": org_id,
            "project": project_id,
            "status": status,
            "kind": pattern_kind,
            "specialty": specialty,
            "limit": bounded,
        },
    ).mappings().all()
    return [dict(row) for row in rows]


def decide_pattern(
    connection: Connection,
    *,
    org_id: UUID,
    project_id: UUID,
    pattern_id: UUID,
    reviewer_id: UUID,
    decision: str,
    reason: str,
) -> dict:
    existing = connection.execute(
        text(f"SELECT {_SELECT_COLS} FROM pentest_agent.tactical_pattern WHERE org_id = :org AND project_id = :project AND id = :id"),
        {"org": org_id, "project": project_id, "id": pattern_id},
    ).mappings().one_or_none()
    if existing is None:
        raise AccessError(404, "tactical_pattern_not_found")
    if decision == "verified" and existing["actor_id"] == reviewer_id:
        raise AccessError(403, "four_eyes_required")
    row = connection.execute(
        text(f"""
            UPDATE pentest_agent.tactical_pattern
            SET status = :status, reviewer_id = :reviewer, decision_reason = :reason, updated_at = clock_timestamp()
            WHERE org_id = :org AND project_id = :project AND id = :id
            RETURNING {_SELECT_COLS}
        """),
        {
            "status": decision,
            "reviewer": reviewer_id,
            "reason": reason,
            "org": org_id,
            "project": project_id,
            "id": pattern_id,
        },
    ).mappings().one()
    return dict(row)


def record_feedback(
    connection: Connection,
    *,
    org_id: UUID,
    project_id: UUID,
    pattern_id: UUID,
    actor_id: UUID,
    feedback_kind: str,
    reason: str,
) -> dict:
    row = connection.execute(
        text("""
            INSERT INTO pentest_agent.tactical_feedback (
                id, org_id, project_id, pattern_id, actor_id, feedback_kind, reason
            )
            VALUES (:id, :org, :project, :pattern_id, :actor, :kind, :reason)
            RETURNING id, pattern_id, actor_id, feedback_kind, reason, created_at
        """),
        {
            "id": uuid4(),
            "org": org_id,
            "project": project_id,
            "pattern_id": pattern_id,
            "actor": actor_id,
            "kind": feedback_kind,
            "reason": reason,
        },
    ).mappings().one()
    return dict(row)
