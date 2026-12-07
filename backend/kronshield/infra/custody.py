"""Append-only hash-chained Chain of Custody ledger for digital evidence (EVO-C3-01)."""

from hashlib import sha256
import json
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import Connection, text

from kronshield.application.redaction import redact_text

GENESIS_HASH = "0" * 64

CustodyAction = Literal[
    "ingested",
    "accessed",
    "projected_redacted",
    "analyzed",
    "exported",
    "manifest_signed",
    "disposed",
]

ArtifactLineage = Literal[
    "original_encrypted",
    "redacted_projection",
    "derived_conclusion",
    "defensive_artifact_draft",
    "published_report",
]


def _sanitize_metadata(metadata: dict | None) -> dict:
    if not metadata:
        return {}
    cleaned: dict = {}
    for key, value in metadata.items():
        safe_key = str(key)[:64]
        if isinstance(value, str):
            cleaned[safe_key] = redact_text(value).text[:256]
        elif isinstance(value, (int, float, bool)) or value is None:
            cleaned[safe_key] = value
        elif isinstance(value, UUID):
            cleaned[safe_key] = str(value)
        else:
            cleaned[safe_key] = redact_text(str(value)).text[:256]
    return cleaned


def compute_custody_hash(
    *,
    org_id: UUID | str,
    project_id: UUID | str,
    evidence_digest: str,
    seq: int,
    action: str,
    artifact_lineage: str,
    parent_digest: str | None,
    actor_id: UUID | str | None,
    metadata: dict,
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "org_id": str(org_id),
            "project_id": str(project_id),
            "evidence_digest": evidence_digest,
            "seq": seq,
            "action": action,
            "artifact_lineage": artifact_lineage,
            "parent_digest": parent_digest,
            "actor_id": str(actor_id) if actor_id is not None else None,
            "metadata": metadata,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return sha256(canonical).hexdigest()


def verify_custody_chain(events: list[dict]) -> bool:
    """Verify monotonic sequence, prev_hash continuity, and SHA-256 event hashes."""
    expected_prev = GENESIS_HASH
    for expected_seq, event in enumerate(events, start=1):
        if int(event["seq"]) != expected_seq:
            return False
        if event["prev_hash"] != expected_prev:
            return False
        recomputed = compute_custody_hash(
            org_id=event["org_id"],
            project_id=event["project_id"],
            evidence_digest=event["evidence_digest"],
            seq=int(event["seq"]),
            action=event["action"],
            artifact_lineage=event["artifact_lineage"],
            parent_digest=event.get("parent_digest"),
            actor_id=event.get("actor_id"),
            metadata=event.get("metadata_json") or {},
            prev_hash=event["prev_hash"],
        )
        if recomputed != event["event_hash"]:
            return False
        expected_prev = event["event_hash"]
    return True


def record_custody_event(
    connection: Connection,
    *,
    org_id: UUID,
    project_id: UUID,
    evidence_digest: str,
    action: CustodyAction,
    artifact_lineage: ArtifactLineage,
    actor_id: UUID | None = None,
    parent_digest: str | None = None,
    metadata: dict | None = None,
) -> dict:
    """Append a zero-PII hash-chained custody event under a transaction-scoped advisory lock."""
    sanitized = _sanitize_metadata(metadata)
    lock_key = f"evidence-custody/{org_id}/{project_id}/{evidence_digest}"
    connection.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
        {"lock_key": lock_key},
    )
    head = connection.execute(
        text(
            "SELECT next_seq, prev_hash FROM pentest_agent.next_custody_chain_head(:org, :project, :digest)"
        ),
        {"org": org_id, "project": project_id, "digest": evidence_digest},
    ).mappings().one()
    seq = int(head["next_seq"])
    prev_hash = str(head["prev_hash"])
    event_hash = compute_custody_hash(
        org_id=org_id,
        project_id=project_id,
        evidence_digest=evidence_digest,
        seq=seq,
        action=action,
        artifact_lineage=artifact_lineage,
        parent_digest=parent_digest,
        actor_id=actor_id,
        metadata=sanitized,
        prev_hash=prev_hash,
    )
    row = connection.execute(
        text("""
            INSERT INTO pentest_agent.evidence_custody_event (
                id, org_id, project_id, evidence_digest, seq, action, artifact_lineage,
                parent_digest, actor_id, metadata_json, prev_hash, event_hash
            )
            VALUES (
                :id, :org, :project, :digest, :seq, :action, :lineage,
                :parent, :actor, CAST(:meta AS jsonb), :prev_hash, :event_hash
            )
            RETURNING id, org_id, project_id, evidence_digest, seq, action, artifact_lineage,
                      parent_digest, actor_id, metadata_json, prev_hash, event_hash, occurred_at
        """),
        {
            "id": uuid4(),
            "org": org_id,
            "project": project_id,
            "digest": evidence_digest,
            "seq": seq,
            "action": action,
            "lineage": artifact_lineage,
            "parent": parent_digest,
            "actor": actor_id,
            "meta": json.dumps(sanitized, sort_keys=True, ensure_ascii=False),
            "prev_hash": prev_hash,
            "event_hash": event_hash,
        },
    ).mappings().one()
    return dict(row)


def list_custody_events(
    connection: Connection,
    *,
    org_id: UUID,
    project_id: UUID,
    evidence_digest: str,
) -> list[dict]:
    rows = connection.execute(
        text("""
            SELECT id, org_id, project_id, evidence_digest, seq, action, artifact_lineage,
                   parent_digest, actor_id, metadata_json, prev_hash, event_hash, occurred_at
            FROM pentest_agent.evidence_custody_event
            WHERE org_id = :org AND project_id = :project AND evidence_digest = :digest
            ORDER BY seq ASC
        """),
        {"org": org_id, "project": project_id, "digest": evidence_digest},
    ).mappings().all()
    return [dict(row) for row in rows]
