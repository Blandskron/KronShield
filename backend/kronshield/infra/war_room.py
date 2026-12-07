"""Transactional War Room event outbox and SSE formatter (EVO-C4-01)."""

import json
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import Connection, text

from kronshield.core.telemetry import sanitize_war_room_payload

Specialty = Literal[
    "white", "red", "blue", "purple", "yellow", "orange", "green", "black", "gold", "rainbow", "system"
]
WarRoomStatus = Literal[
    "queued", "running", "paused", "awaiting_review", "approved",
    "rejected", "blocked", "cancelled", "completed", "failed",
]


def emit_war_room_event(
    connection: Connection,
    *,
    org_id: UUID,
    project_id: UUID,
    correlation_id: UUID,
    specialty: Specialty,
    event_type: str,
    status: WarRoomStatus,
    actor_id: UUID | None = None,
    analysis_id: UUID | None = None,
    payload: dict | None = None,
) -> dict:
    """Persist an allowlisted, redacted War Room event (triggers PG NOTIFY on commit)."""
    safe_payload = sanitize_war_room_payload(payload)
    row = connection.execute(
        text("""
            INSERT INTO pentest_agent.war_room_event (
                id, org_id, project_id, correlation_id, analysis_id,
                specialty, event_type, status, actor_id, payload_json
            )
            VALUES (
                :id, :org, :project, :corr, :analysis,
                :specialty, :event_type, :status, :actor, CAST(:payload AS jsonb)
            )
            RETURNING seq, id, org_id, project_id, correlation_id, analysis_id,
                      specialty, event_type, status, actor_id, payload_json, occurred_at
        """),
        {
            "id": uuid4(),
            "org": org_id,
            "project": project_id,
            "corr": correlation_id,
            "analysis": analysis_id,
            "specialty": specialty,
            "event_type": event_type,
            "status": status,
            "actor": actor_id,
            "payload": json.dumps(safe_payload, sort_keys=True, ensure_ascii=False),
        },
    ).mappings().one()
    return dict(row)


def list_war_room_events(
    connection: Connection,
    *,
    org_id: UUID,
    project_id: UUID,
    after_seq: int = 0,
    specialty: str | None = None,
    status: str | None = None,
    correlation_id: UUID | None = None,
    limit: int = 50,
) -> list[dict]:
    bounded_limit = max(1, min(int(limit), 200))
    rows = connection.execute(
        text("""
            SELECT seq, id, org_id, project_id, correlation_id, analysis_id,
                   specialty, event_type, status, actor_id, payload_json, occurred_at
            FROM pentest_agent.war_room_event
            WHERE org_id = :org
              AND project_id = :project
              AND seq > :after_seq
              AND (CAST(:specialty AS text) IS NULL OR specialty = :specialty)
              AND (CAST(:status AS text) IS NULL OR status = :status)
              AND (CAST(:corr AS uuid) IS NULL OR correlation_id = :corr)
            ORDER BY seq ASC
            LIMIT :limit
        """),
        {
            "org": org_id,
            "project": project_id,
            "after_seq": max(0, int(after_seq)),
            "specialty": specialty,
            "status": status,
            "corr": correlation_id,
            "limit": bounded_limit,
        },
    ).mappings().all()
    return [dict(row) for row in rows]


def format_sse_event(event: dict) -> str:
    """Render a sanitized War Room event as a standard Server-Sent Event frame."""
    serializable = {
        "seq": int(event["seq"]),
        "id": str(event["id"]),
        "org_id": str(event["org_id"]),
        "project_id": str(event["project_id"]),
        "correlation_id": str(event["correlation_id"]),
        "analysis_id": str(event["analysis_id"]) if event.get("analysis_id") else None,
        "specialty": event["specialty"],
        "event_type": event["event_type"],
        "status": event["status"],
        "actor_id": str(event["actor_id"]) if event.get("actor_id") else None,
        "payload": sanitize_war_room_payload(event.get("payload_json") or {}),
        "occurred_at": (
            event["occurred_at"].isoformat()
            if hasattr(event["occurred_at"], "isoformat")
            else str(event["occurred_at"])
        ),
    }
    data = json.dumps(serializable, sort_keys=True, ensure_ascii=False)
    return f"id: {serializable['seq']}\nevent: {serializable['event_type']}\ndata: {data}\n\n"
