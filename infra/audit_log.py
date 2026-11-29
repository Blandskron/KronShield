"""Append-only hash-chained security and privacy audit log (PRIV-024 / PRIV-025)."""

from datetime import datetime, timezone
from hashlib import sha256
import json
from uuid import UUID, uuid4

from sqlalchemy import Connection, text

from application.redaction import redact_text

GENESIS_HASH = "0" * 64


def _redact_metadata(value: object) -> object:
    if isinstance(value, str):
        return redact_text(value).text
    if isinstance(value, list):
        return [_redact_metadata(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _redact_metadata(v) for k, v in value.items()}
    return value


def compute_event_hash(
    *,
    org_id: UUID,
    seq: int,
    actor_id: UUID | None,
    event_type: str,
    resource_type: str,
    resource_id: str,
    request_id: UUID | None,
    metadata: dict,
    prev_hash: str,
    occurred_at: datetime,
) -> str:
    payload = {
        "org_id": str(org_id),
        "seq": seq,
        "actor_id": str(actor_id) if actor_id else None,
        "event_type": event_type,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "request_id": str(request_id) if request_id else None,
        "metadata": metadata,
        "prev_hash": prev_hash,
        "occurred_at": occurred_at.astimezone(timezone.utc).isoformat(),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return sha256(canonical).hexdigest()


def verify_audit_chain(events: list[dict]) -> bool:
    """Verify monotonic sequence and SHA-256 hash chain integrity for an organization."""
    expected_prev = GENESIS_HASH
    for idx, item in enumerate(events, start=1):
        if item["seq"] != idx or item["prev_hash"] != expected_prev:
            return False
        recomputed = compute_event_hash(
            org_id=item["org_id"],
            seq=item["seq"],
            actor_id=item.get("actor_id"),
            event_type=item["event_type"],
            resource_type=item["resource_type"],
            resource_id=item.get("resource_id", ""),
            request_id=item.get("request_id"),
            metadata=item.get("metadata_json", {}),
            prev_hash=item["prev_hash"],
            occurred_at=item["occurred_at"],
        )
        if recomputed != item["event_hash"]:
            return False
        expected_prev = item["event_hash"]
    return True


def record_audit_event(
    connection: Connection,
    *,
    org_id: UUID,
    actor_id: UUID | None,
    event_type: str,
    resource_type: str,
    resource_id: str = "",
    request_id: UUID | None = None,
    metadata: dict | None = None,
) -> dict:
    connection.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
        {"key": f"security-audit/{org_id}"},
    )
    last = connection.execute(text("""
        SELECT seq, event_hash FROM pentest_agent.security_audit_event
        WHERE org_id = :org ORDER BY seq DESC LIMIT 1
    """), {"org": org_id}).mappings().one_or_none()
    seq = (int(last["seq"]) + 1) if last else 1
    prev_hash = last["event_hash"] if last else GENESIS_HASH
    now = datetime.now(timezone.utc)
    redacted_meta = _redact_metadata(metadata or {})
    event_id = uuid4()
    event_hash = compute_event_hash(
        org_id=org_id,
        seq=seq,
        actor_id=actor_id,
        event_type=event_type,
        resource_type=resource_type,
        resource_id=resource_id,
        request_id=request_id,
        metadata=redacted_meta,
        prev_hash=prev_hash,
        occurred_at=now,
    )
    connection.execute(text("""
        INSERT INTO pentest_agent.security_audit_event
            (id, org_id, seq, actor_id, event_type, resource_type, resource_id, request_id,
             metadata_json, prev_hash, event_hash, occurred_at)
        VALUES (:id, :org, :seq, :actor, :event_type, :resource_type, :resource_id, :request_id,
                CAST(:metadata AS jsonb), :prev_hash, :event_hash, :occurred_at)
    """), {
        "id": event_id,
        "org": org_id,
        "seq": seq,
        "actor": actor_id,
        "event_type": event_type,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "request_id": request_id,
        "metadata": json.dumps(redacted_meta, sort_keys=True, ensure_ascii=False),
        "prev_hash": prev_hash,
        "event_hash": event_hash,
        "occurred_at": now,
    })
    return {
        "id": event_id,
        "org_id": org_id,
        "seq": seq,
        "actor_id": actor_id,
        "event_type": event_type,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "request_id": request_id,
        "metadata_json": redacted_meta,
        "prev_hash": prev_hash,
        "event_hash": event_hash,
        "occurred_at": now,
    }


def list_audit_events(connection: Connection, org_id: UUID, *, after_seq: int | None = None, limit: int = 50) -> dict:
    rows = connection.execute(text("""
        SELECT id, org_id, seq, actor_id, event_type, resource_type, resource_id,
               request_id, metadata_json, prev_hash, event_hash, occurred_at
        FROM pentest_agent.security_audit_event
        WHERE org_id = :org AND (CAST(:after AS bigint) IS NULL OR seq < :after)
        ORDER BY seq DESC
        LIMIT :limit
    """), {"org": org_id, "after": after_seq, "limit": limit + 1}).mappings().all()
    page = rows[:limit]
    return {
        "items": [dict(row) for row in page],
        "next_seq": int(page[-1]["seq"]) if len(rows) > limit else None,
    }
