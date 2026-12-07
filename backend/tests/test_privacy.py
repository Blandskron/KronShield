"""Unit tests for ISO 29184 privacy notices, ISO TS 27560 consent receipts, and API routes (PRIV-011..014)."""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

from kronshield.adapters.api.auth import RequestAuth, RequestIdentity
from kronshield.adapters.api.privacy import ConsentInput, privacy_routes
from kronshield.application.authentication import Authentication
from kronshield.application.privacy import (
    DEFAULT_PRIVACY_NOTICE_SUMMARY,
    DEFAULT_PRIVACY_NOTICE_VERSION,
    build_ts27560_receipt,
    consent_proof_digest,
    notice_content_sha256,
)
from kronshield.application.report_input import SavedAudit
from kronshield.infra import privacy as privacy_store
from kronshield.reports.report_html import generate_audit_html_report


def test_privacy_notice_digest_and_ts27560_receipt_are_deterministic():
    digest = notice_content_sha256(DEFAULT_PRIVACY_NOTICE_SUMMARY)
    assert len(digest) == 64

    consent_id, user_id = uuid4(), uuid4()
    now = datetime(2026, 11, 29, 18, 0, tzinfo=timezone.utc)
    proof = consent_proof_digest(
        consent_id=consent_id,
        user_id=user_id,
        purpose="external-ai-summary",
        notice_version=DEFAULT_PRIVACY_NOTICE_VERSION,
        notice_sha256=digest,
        status="granted",
        recorded_at=now,
    )
    receipt = build_ts27560_receipt({
        "id": consent_id,
        "user_id": user_id,
        "org_id": None,
        "purpose": "external-ai-summary",
        "notice_version": DEFAULT_PRIVACY_NOTICE_VERSION,
        "notice_sha256": digest,
        "status": "granted",
        "granted_at": now,
        "revoked_at": None,
        "proof_digest": proof,
    })
    assert receipt.schema_version == "iso-ts-27560-v1"
    assert receipt.consent_record_id == consent_id
    assert receipt.pii_principal_id == user_id
    assert receipt.proof_digest == proof


def test_privacy_api_routes_grant_list_receipt_and_revoke(monkeypatch):
    user_id = uuid4()
    consent_id = uuid4()
    digest = notice_content_sha256(DEFAULT_PRIVACY_NOTICE_SUMMARY)
    now = datetime(2026, 11, 29, 18, 0, tzinfo=timezone.utc)
    granted = {
        "id": consent_id,
        "user_id": user_id,
        "org_id": None,
        "purpose": "external-ai-summary",
        "notice_version": "v1",
        "notice_sha256": digest,
        "status": "granted",
        "granted_at": now,
        "revoked_at": None,
        "proof_digest": "a" * 64,
    }
    revoked = {**granted, "status": "revoked", "revoked_at": now, "proof_digest": "b" * 64}

    @contextmanager
    def fake_tx(_engine, **_kwargs):
        yield Mock()

    class FakeEngine:
        @contextmanager
        def connect(self):
            yield Mock()

    store = Mock(engine=FakeEngine())
    monkeypatch.setattr("kronshield.adapters.api.privacy.tenant_transaction", fake_tx)
    monkeypatch.setattr(privacy_store, "active_notice", lambda _c: {
        "version": "v1",
        "locale": "es",
        "content_sha256": digest,
        "effective_from": now,
        "summary": DEFAULT_PRIVACY_NOTICE_SUMMARY,
    })
    monkeypatch.setattr(privacy_store, "grant_consent", lambda _c, _u, **_kw: granted)
    monkeypatch.setattr(privacy_store, "list_consents", lambda _c, _u: [granted])
    monkeypatch.setattr(privacy_store, "get_consent", lambda _c, _u, _id: granted)
    monkeypatch.setattr(privacy_store, "revoke_consent", lambda _c, _u, _p: revoked)

    access = RequestAuth(Authentication(Mock(), store), "http://localhost:8080", pilot=True)
    router = privacy_routes(access, store)
    endpoints = {r.path + ":" + next(iter(r.methods)): r.endpoint for r in router.routes}
    caller = RequestIdentity(user_id=user_id)

    notice = endpoints["/api/v1/privacy/notice:GET"]()
    assert notice["version"] == "v1"
    assert notice["content_sha256"] == digest

    created = endpoints["/api/v1/privacy/consents:POST"](
        caller, ConsentInput(purpose="external-ai-summary", notice_version="v1")
    )
    assert created.status_code == 201
    created_body = json.loads(created.body)
    assert created_body["schema_version"] == "iso-ts-27560-v1"
    assert created_body["status"] == "granted"

    listed = endpoints["/api/v1/privacy/consents:GET"](caller)
    assert len(listed["items"]) == 1

    receipt_resp = endpoints["/api/v1/privacy/consents/{consent_id}/receipt:GET"](caller, consent_id)
    assert "attachment" in receipt_resp.headers["content-disposition"]

    revoked_resp = endpoints["/api/v1/privacy/consents/{purpose}:DELETE"](caller, "external-ai-summary")
    revoked_body = json.loads(revoked_resp.body)
    assert revoked_body["status"] == "revoked"
    assert revoked_body["revoked_at"] is not None


def test_audit_html_report_includes_classification_banner(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    audit = SavedAudit(url="https://scope.example", findings=())
    html = Path(generate_audit_html_report(audit)).read_text(encoding="utf8")
    assert "CONFIDENCIAL · USO AUTORIZADO" in html
    assert "No redistribuir fuera del alcance autorizado." in html
