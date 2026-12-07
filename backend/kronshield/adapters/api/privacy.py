"""HTTP endpoints for privacy notices (ISO 29184), consents (ISO TS 27560), and DSAR (PRIV-012, PRIV-015..017)."""

from datetime import datetime
from hashlib import sha256
import json
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from fastapi.responses import JSONResponse
from pydantic import StringConstraints

from kronshield.adapters.api.auth import AUTH_HEADERS, RequestAuth, RequestIdentity
from kronshield.adapters.api.contract import Output
from kronshield.adapters.api.engagement_models import Contract
from kronshield.application.access import AccessError
from kronshield.application.privacy import (
    ConsentPurpose,
    ConsentReceiptTS27560,
    ConsentStatus,
    DSARKind,
    DSARStatus,
    ExternalAIProvider,
    build_ts27560_receipt,
)
from kronshield.infra import audit_log
from kronshield.infra import privacy as privacy_store
from kronshield.infra.auth_store import PostgresAuthStore
from kronshield.infra.engagements import organization_role
from kronshield.infra.tenancy import tenant_transaction


class PrivacyNotice(Output):
    version: str
    locale: str
    content_sha256: str
    effective_from: datetime
    summary: dict[str, object]


class ConsentInput(Contract):
    purpose: ConsentPurpose
    notice_version: str
    org_id: UUID | None = None


class ConsentRecordOut(Output):
    id: UUID
    user_id: UUID
    org_id: UUID | None = None
    purpose: ConsentPurpose
    notice_version: str
    notice_sha256: str
    status: ConsentStatus
    granted_at: datetime
    revoked_at: datetime | None = None
    proof_digest: str


class ConsentList(Output):
    items: list[ConsentRecordOut]


class ProfileRectificationInput(Contract):
    processing_restricted: bool | None = None
    username: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{2,31}$")] | None = None


class IdentityPrivacyOut(Output):
    id: UUID
    issuer: str
    subject: str
    processing_restricted: bool
    deleted_at: datetime | None = None


class DSARCreateInput(Contract):
    kind: DSARKind
    reason: Annotated[str, StringConstraints(max_length=500)] = ""


class DSARRequestOut(Output):
    id: UUID
    user_id: UUID
    kind: DSARKind
    status: DSARStatus
    reason: str
    requested_at: datetime
    due_at: datetime
    completed_at: datetime | None = None


class DSARRequestList(Output):
    items: list[DSARRequestOut]


class ErasureInput(Contract):
    confirm: bool
    reason_code: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_-]{1,64}$")] = "dsar_erasure"


class ErasureReceipt(Output):
    user_id: UUID
    pseudonym: str
    executed_at: datetime
    revoked_web_sessions: int
    revoked_cli_tokens: int


class ExternalAIPolicyInput(Contract):
    enabled: bool = False
    allowed_providers: list[ExternalAIProvider] = []


class ExternalAIPolicyOut(Output):
    enabled: bool
    allowed_providers: list[ExternalAIProvider]


class SecurityAuditEventOut(Output):
    id: UUID
    org_id: UUID
    seq: int
    actor_id: UUID | None = None
    event_type: str
    resource_type: str
    resource_id: str
    request_id: UUID | None = None
    metadata_json: dict[str, object]
    prev_hash: str
    event_hash: str
    occurred_at: datetime


class SecurityAuditEventPage(Output):
    items: list[SecurityAuditEventOut]
    next_seq: int | None = None


def privacy_routes(access: RequestAuth, store: PostgresAuthStore) -> APIRouter:
    router = APIRouter(prefix="/api/v1/privacy")
    Caller = Annotated[RequestIdentity, Depends(access.identity)]

    @router.get("/notice", response_model=PrivacyNotice)
    def get_notice() -> dict:
        with store.engine.connect() as connection:
            return privacy_store.active_notice(connection)

    @router.get("/consents", response_model=ConsentList)
    def list_my_consents(identity: Caller) -> dict:
        with tenant_transaction(store.engine, user_id=identity.user_id, org_id=None) as connection:
            return {"items": privacy_store.list_consents(connection, identity.user_id)}

    @router.post("/consents", status_code=201, response_model=ConsentReceiptTS27560)
    def create_consent(identity: Caller, body: ConsentInput) -> JSONResponse:
        with tenant_transaction(store.engine, user_id=identity.user_id, org_id=None) as connection:
            record = privacy_store.grant_consent(
                connection,
                identity.user_id,
                purpose=body.purpose,
                notice_version=body.notice_version,
                org_id=body.org_id,
            )
        receipt = build_ts27560_receipt(record)
        return JSONResponse(receipt.model_dump(mode="json"), status_code=201, headers=AUTH_HEADERS)

    @router.delete("/consents/{purpose}", response_model=ConsentReceiptTS27560)
    def revoke_my_consent(identity: Caller, purpose: ConsentPurpose) -> JSONResponse:
        with tenant_transaction(store.engine, user_id=identity.user_id, org_id=None) as connection:
            record = privacy_store.revoke_consent(connection, identity.user_id, purpose)
        receipt = build_ts27560_receipt(record)
        return JSONResponse(receipt.model_dump(mode="json"), headers=AUTH_HEADERS)

    @router.get("/consents/{consent_id}/receipt", response_model=ConsentReceiptTS27560)
    def download_consent_receipt(identity: Caller, consent_id: UUID) -> JSONResponse:
        with tenant_transaction(store.engine, user_id=identity.user_id, org_id=None) as connection:
            record = privacy_store.get_consent(connection, identity.user_id, consent_id)
        receipt = build_ts27560_receipt(record)
        return JSONResponse(
            receipt.model_dump(mode="json"),
            headers={
                **AUTH_HEADERS,
                "Content-Disposition": f'attachment; filename="consent-receipt-{consent_id}.json"',
            },
        )

    @router.get("/me/export", response_class=Response)
    def export_my_data(identity: Caller) -> Response:
        with tenant_transaction(store.engine, user_id=identity.user_id, org_id=None) as connection:
            bundle = privacy_store.export_personal_data(connection, identity.user_id)
        raw = json.dumps(bundle, sort_keys=True, ensure_ascii=False, indent=2).encode("utf-8")
        digest = sha256(raw).hexdigest()
        return Response(
            content=raw,
            media_type="application/json",
            headers={
                **AUTH_HEADERS,
                "ETag": f'"{digest}"',
                "Content-Disposition": f'attachment; filename="personal-data-export-{identity.user_id}.json"',
            },
        )

    @router.patch("/me", response_model=IdentityPrivacyOut)
    def rectify_my_profile(identity: Caller, body: ProfileRectificationInput) -> dict:
        if body.processing_restricted is None and body.username is None:
            raise AccessError(422, "empty_rectification")
        with tenant_transaction(store.engine, user_id=identity.user_id, org_id=None) as connection:
            return privacy_store.rectify_me(
                connection,
                identity.user_id,
                processing_restricted=body.processing_restricted,
                username=body.username,
            )

    @router.get("/dsar", response_model=DSARRequestList)
    def list_my_dsar(identity: Caller) -> dict:
        with tenant_transaction(store.engine, user_id=identity.user_id, org_id=None) as connection:
            return {"items": privacy_store.list_dsar_requests(connection, identity.user_id)}

    @router.post("/dsar", status_code=201, response_model=DSARRequestOut)
    def submit_dsar(identity: Caller, body: DSARCreateInput) -> dict:
        with tenant_transaction(store.engine, user_id=identity.user_id, org_id=None) as connection:
            return privacy_store.create_dsar_request(
                connection, identity.user_id, kind=body.kind, reason=body.reason
            )

    @router.post("/me/erasure", response_model=ErasureReceipt)
    def erase_my_account(identity: Caller, body: ErasureInput) -> JSONResponse:
        if not body.confirm:
            raise AccessError(422, "erasure_confirmation_required")
        with tenant_transaction(store.engine, user_id=identity.user_id, org_id=None) as connection:
            receipt = privacy_store.erasure_user(connection, identity.user_id, reason_code=body.reason_code)
        payload = ErasureReceipt.model_validate(receipt).model_dump(mode="json")
        response = JSONResponse(payload, headers=AUTH_HEADERS)
        if identity.session is not None:
            response.delete_cookie(access.session_cookie, **access.cookie_options)
        return response

    @router.get("/organizations/{org_id}/ai-policy", response_model=ExternalAIPolicyOut)
    def get_org_ai_policy(identity: Caller, org_id: UUID) -> dict:
        with tenant_transaction(store.engine, user_id=identity.user_id, org_id=org_id) as connection:
            if organization_role(connection, identity.user_id, org_id) != "org_admin":
                raise AccessError(403, "permission_denied")
            return privacy_store.get_external_ai_policy(connection, org_id)

    @router.put("/organizations/{org_id}/ai-policy", response_model=ExternalAIPolicyOut)
    def put_org_ai_policy(identity: Caller, org_id: UUID, body: ExternalAIPolicyInput) -> dict:
        with tenant_transaction(store.engine, user_id=identity.user_id, org_id=org_id) as connection:
            if organization_role(connection, identity.user_id, org_id) != "org_admin":
                raise AccessError(403, "permission_denied")
            updated = privacy_store.update_external_ai_policy(
                connection,
                org_id,
                enabled=body.enabled,
                allowed_providers=list(body.allowed_providers),
            )
            audit_log.record_audit_event(
                connection,
                org_id=org_id,
                actor_id=identity.user_id,
                event_type="organization.ai_policy_updated",
                resource_type="organization",
                resource_id=str(org_id),
                metadata=updated,
            )
            return updated

    @router.get("/organizations/{org_id}/audit-events", response_model=SecurityAuditEventPage)
    def get_org_audit_events(
        identity: Caller,
        org_id: UUID,
        after_seq: int | None = None,
        limit: Annotated[int, Query(ge=1, le=100)] = 50,
    ) -> dict:
        with tenant_transaction(store.engine, user_id=identity.user_id, org_id=org_id) as connection:
            if organization_role(connection, identity.user_id, org_id) != "org_admin":
                raise AccessError(403, "permission_denied")
            return audit_log.list_audit_events(connection, org_id, after_seq=after_seq, limit=limit)

    return router
