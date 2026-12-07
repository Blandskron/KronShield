"""PostgreSQL storage for privacy notices and user-scoped consent records (PRIV-011 / PRIV-012)."""

from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from sqlalchemy import Connection, text

from kronshield.application.access import AccessError
from kronshield.application.privacy import (
    DEFAULT_PRIVACY_NOTICE_EFFECTIVE_FROM,
    DEFAULT_PRIVACY_NOTICE_LOCALE,
    DEFAULT_PRIVACY_NOTICE_SUMMARY,
    DEFAULT_PRIVACY_NOTICE_VERSION,
    DSAR_LEGAL_WINDOW_DAYS,
    consent_proof_digest,
    notice_content_sha256,
    pseudonymize_subject,
)
from kronshield.infra.auth_store import _set_local


def active_notice(connection: Connection) -> dict:
    row = connection.execute(text("""
        SELECT version, locale, content_sha256, effective_from, summary_json
        FROM pentest_agent.privacy_notice_version
        ORDER BY effective_from DESC, version DESC
        LIMIT 1
    """)).mappings().one_or_none()
    if row is None:
        return {
            "version": DEFAULT_PRIVACY_NOTICE_VERSION,
            "locale": DEFAULT_PRIVACY_NOTICE_LOCALE,
            "content_sha256": notice_content_sha256(DEFAULT_PRIVACY_NOTICE_SUMMARY),
            "effective_from": datetime.fromisoformat(DEFAULT_PRIVACY_NOTICE_EFFECTIVE_FROM.replace("Z", "+00:00")),
            "summary": DEFAULT_PRIVACY_NOTICE_SUMMARY,
        }
    return {
        "version": row["version"],
        "locale": row["locale"],
        "content_sha256": row["content_sha256"],
        "effective_from": row["effective_from"],
        "summary": row["summary_json"],
    }


def list_consents(connection: Connection, user_id: UUID) -> list[dict]:
    rows = connection.execute(text("""
        SELECT id, user_id, org_id, purpose, notice_version, notice_sha256, status, granted_at, revoked_at, proof_digest
        FROM pentest_agent.consent_record
        WHERE user_id = :user
        ORDER BY granted_at DESC, id DESC
    """), {"user": user_id}).mappings().all()
    return [dict(row) for row in rows]


def get_consent(connection: Connection, user_id: UUID, consent_id: UUID) -> dict:
    row = connection.execute(text("""
        SELECT id, user_id, org_id, purpose, notice_version, notice_sha256, status, granted_at, revoked_at, proof_digest
        FROM pentest_agent.consent_record
        WHERE user_id = :user AND id = :id
    """), {"user": user_id, "id": consent_id}).mappings().one_or_none()
    if row is None:
        raise AccessError(404, "consent_not_found")
    return dict(row)


def grant_consent(
    connection: Connection,
    user_id: UUID,
    *,
    purpose: str,
    notice_version: str,
    org_id: UUID | None = None,
) -> dict:
    notice = connection.execute(text("""
        SELECT version, content_sha256
        FROM pentest_agent.privacy_notice_version
        WHERE version = :version
    """), {"version": notice_version}).mappings().one_or_none()
    if notice is None:
        raise AccessError(422, "unknown_privacy_notice_version")

    now = datetime.now(timezone.utc)
    consent_id = uuid4()
    proof = consent_proof_digest(
        consent_id=consent_id,
        user_id=user_id,
        purpose=purpose,
        notice_version=notice["version"],
        notice_sha256=notice["content_sha256"],
        status="granted",
        recorded_at=now,
    )
    connection.execute(text("""
        INSERT INTO pentest_agent.consent_record
            (id, user_id, org_id, purpose, notice_version, notice_sha256, status, granted_at, revoked_at, proof_digest)
        VALUES (:id, :user, :org, :purpose, :notice_version, :notice_sha256, 'granted', :granted_at, NULL, :proof)
    """), {
        "id": consent_id,
        "user": user_id,
        "org": org_id,
        "purpose": purpose,
        "notice_version": notice["version"],
        "notice_sha256": notice["content_sha256"],
        "granted_at": now,
        "proof": proof,
    })
    return get_consent(connection, user_id, consent_id)


def revoke_consent(connection: Connection, user_id: UUID, purpose: str) -> dict:
    row = connection.execute(text("""
        SELECT id, user_id, org_id, purpose, notice_version, notice_sha256, status, granted_at, revoked_at, proof_digest
        FROM pentest_agent.consent_record
        WHERE user_id = :user AND purpose = :purpose AND status = 'granted'
        ORDER BY granted_at DESC
        LIMIT 1
    """), {"user": user_id, "purpose": purpose}).mappings().one_or_none()
    if row is None:
        raise AccessError(404, "active_consent_not_found")

    now = datetime.now(timezone.utc)
    proof = consent_proof_digest(
        consent_id=row["id"],
        user_id=user_id,
        purpose=row["purpose"],
        notice_version=row["notice_version"],
        notice_sha256=row["notice_sha256"],
        status="revoked",
        recorded_at=now,
    )
    connection.execute(text("""
        UPDATE pentest_agent.consent_record
        SET status = 'revoked', revoked_at = :revoked_at, proof_digest = :proof
        WHERE user_id = :user AND id = :id
    """), {"user": user_id, "id": row["id"], "revoked_at": now, "proof": proof})
    return get_consent(connection, user_id, row["id"])



def list_dsar_requests(connection: Connection, user_id: UUID) -> list[dict]:
    rows = connection.execute(text("""
        SELECT id, user_id, kind, status, reason, requested_at, due_at, completed_at
        FROM pentest_agent.dsar_request
        WHERE user_id = :user
        ORDER BY requested_at DESC, id DESC
    """), {"user": user_id}).mappings().all()
    return [dict(row) for row in rows]


def create_dsar_request(connection: Connection, user_id: UUID, *, kind: str, reason: str = "") -> dict:
    now = datetime.now(timezone.utc)
    due = now + timedelta(days=DSAR_LEGAL_WINDOW_DAYS)
    request_id = uuid4()
    connection.execute(text("""
        INSERT INTO pentest_agent.dsar_request (id, user_id, kind, status, reason, requested_at, due_at, completed_at)
        VALUES (:id, :user, :kind, 'open', :reason, :requested_at, :due_at, NULL)
    """), {
        "id": request_id,
        "user": user_id,
        "kind": kind,
        "reason": reason,
        "requested_at": now,
        "due_at": due,
    })
    row = connection.execute(text("""
        SELECT id, user_id, kind, status, reason, requested_at, due_at, completed_at
        FROM pentest_agent.dsar_request
        WHERE user_id = :user AND id = :id
    """), {"user": user_id, "id": request_id}).mappings().one()
    return dict(row)


def export_personal_data(connection: Connection, user_id: UUID) -> dict:
    """Gather all personal data held for the authenticated principal (never includes secrets/hashes)."""
    identity = connection.execute(text("""
        SELECT id, issuer, subject, processing_restricted, deleted_at
        FROM pentest_agent.identity
        WHERE id = :user
    """), {"user": user_id}).mappings().one_or_none()
    if identity is None:
        raise AccessError(404, "identity_not_found")

    org_memberships = connection.execute(text("""
        SELECT org_id, role_id
        FROM pentest_agent.organization_membership
        WHERE user_id = :user
        ORDER BY org_id
    """), {"user": user_id}).mappings().all()

    sessions = connection.execute(text("""
        SELECT expires_at
        FROM pentest_agent.web_session
        WHERE user_id = :user AND expires_at > now()
        ORDER BY expires_at DESC
    """), {"user": user_id}).mappings().all()

    return {
        "schema_version": "kronshield-dsar-export-v1",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "identity": {
            "id": str(identity["id"]),
            "issuer": identity["issuer"],
            "subject": identity["subject"],
            "processing_restricted": bool(identity["processing_restricted"]),
            "deleted_at": identity["deleted_at"].isoformat() if identity["deleted_at"] else None,
        },
        "organization_memberships": [
            {"org_id": str(row["org_id"]), "role_id": row["role_id"]} for row in org_memberships
        ],
        "active_web_sessions": [
            {"expires_at": row["expires_at"].isoformat()} for row in sessions
        ],
        "consents": [
            {
                "id": str(c["id"]),
                "org_id": str(c["org_id"]) if c["org_id"] else None,
                "purpose": c["purpose"],
                "notice_version": c["notice_version"],
                "status": c["status"],
                "granted_at": c["granted_at"].isoformat(),
                "revoked_at": c["revoked_at"].isoformat() if c["revoked_at"] else None,
                "proof_digest": c["proof_digest"],
            }
            for c in list_consents(connection, user_id)
        ],
        "dsar_requests": [
            {
                "id": str(r["id"]),
                "kind": r["kind"],
                "status": r["status"],
                "reason": r["reason"],
                "requested_at": r["requested_at"].isoformat(),
                "due_at": r["due_at"].isoformat(),
                "completed_at": r["completed_at"].isoformat() if r["completed_at"] else None,
            }
            for r in list_dsar_requests(connection, user_id)
        ],
    }


def rectify_me(
    connection: Connection,
    user_id: UUID,
    *,
    processing_restricted: bool | None = None,
    username: str | None = None,
) -> dict:
    identity = connection.execute(text("""
        SELECT id, issuer, subject, processing_restricted, deleted_at
        FROM pentest_agent.identity
        WHERE id = :user
    """), {"user": user_id}).mappings().one_or_none()
    if identity is None:
        raise AccessError(404, "identity_not_found")
    if identity["deleted_at"] is not None:
        raise AccessError(409, "identity_erased")

    if processing_restricted is not None:
        connection.execute(text("""
            UPDATE pentest_agent.identity
            SET processing_restricted = :restricted
            WHERE id = :user
        """), {"restricted": processing_restricted, "user": user_id})

    if username is not None:
        if identity["issuer"] != "urn:pentest-agent:pilot":
            raise AccessError(422, "federated_subject_managed_by_idp")
        connection.execute(text("""
            UPDATE pentest_agent.pilot_account SET username = :username WHERE user_id = :user
        """), {"username": username, "user": user_id})
        connection.execute(text("""
            UPDATE pentest_agent.identity SET subject = :username WHERE id = :user
        """), {"username": username, "user": user_id})

    updated = connection.execute(text("""
        SELECT id, issuer, subject, processing_restricted, deleted_at
        FROM pentest_agent.identity
        WHERE id = :user
    """), {"user": user_id}).mappings().one()
    return dict(updated)


def erasure_user(connection: Connection, user_id: UUID, *, reason_code: str = "dsar_erasure") -> dict:
    """Erase credentials/memberships and irreversibly pseudonymize identity while preserving audit hashes (ADR-PRIV-002)."""
    identity = connection.execute(text("""
        SELECT id, deleted_at FROM pentest_agent.identity WHERE id = :user
    """), {"user": user_id}).mappings().one_or_none()
    if identity is None:
        raise AccessError(404, "identity_not_found")
    if identity["deleted_at"] is not None:
        raise AccessError(409, "identity_already_erased")

    now = datetime.now(timezone.utc)
    pseudonym = pseudonymize_subject(user_id)
    _set_local(connection, "revoke_target_user_id", str(user_id))

    web_deleted = connection.execute(
        text("DELETE FROM pentest_agent.web_session WHERE user_id = :user"), {"user": user_id}
    ).rowcount or 0
    cli_deleted = connection.execute(
        text("DELETE FROM pentest_agent.pilot_token WHERE user_id = :user"), {"user": user_id}
    ).rowcount or 0
    connection.execute(text("DELETE FROM pentest_agent.pilot_account WHERE user_id = :user"), {"user": user_id})
    connection.execute(text("DELETE FROM pentest_agent.project_membership WHERE user_id = :user"), {"user": user_id})
    connection.execute(text("DELETE FROM pentest_agent.organization_membership WHERE user_id = :user"), {"user": user_id})
    connection.execute(text("DELETE FROM pentest_agent.platform_admin WHERE user_id = :user"), {"user": user_id})

    connection.execute(text("""
        UPDATE pentest_agent.identity
        SET subject = :pseudonym, processing_restricted = true, deleted_at = :deleted_at
        WHERE id = :user
    """), {"pseudonym": pseudonym, "deleted_at": now, "user": user_id})

    connection.execute(text("""
        INSERT INTO pentest_agent.dsar_tombstone (user_id, pseudonym, reason_code, executed_at)
        VALUES (:user, :pseudonym, :reason_code, :executed_at)
        ON CONFLICT (user_id) DO NOTHING
    """), {"user": user_id, "pseudonym": pseudonym, "reason_code": reason_code, "executed_at": now})

    connection.execute(text("""
        UPDATE pentest_agent.dsar_request
        SET status = 'completed', completed_at = :completed_at
        WHERE user_id = :user AND kind = 'erasure' AND status = 'open'
    """), {"user": user_id, "completed_at": now})

    return {
        "user_id": user_id,
        "pseudonym": pseudonym,
        "executed_at": now,
        "revoked_web_sessions": int(web_deleted),
        "revoked_cli_tokens": int(cli_deleted),
    }


def get_external_ai_policy(connection: Connection, org_id: UUID) -> dict:
    row = connection.execute(text("""
        SELECT external_ai_policy FROM pentest_agent.organization WHERE id = :org
    """), {"org": org_id}).mappings().one_or_none()
    if row is None:
        raise AccessError(404, "organization_not_found")
    return dict(row["external_ai_policy"])


def update_external_ai_policy(
    connection: Connection,
    org_id: UUID,
    *,
    enabled: bool,
    allowed_providers: list[str],
) -> dict:
    import json

    policy = {"enabled": enabled, "allowed_providers": sorted(set(allowed_providers))}
    row = connection.execute(text("""
        UPDATE pentest_agent.organization
        SET external_ai_policy = CAST(:policy AS jsonb)
        WHERE id = :org
        RETURNING external_ai_policy
    """), {"org": org_id, "policy": json.dumps(policy)}).mappings().one_or_none()
    if row is None:
        raise AccessError(404, "organization_not_found")
    return dict(row["external_ai_policy"])
