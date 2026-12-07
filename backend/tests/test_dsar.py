"""Unit tests for DSAR endpoints: export, rectification, restriction, request, and tombstone erasure (PRIV-015..018)."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from unittest.mock import Mock
from uuid import uuid4

import pytest

from kronshield.adapters.api.auth import RequestAuth, RequestIdentity
from kronshield.adapters.api.privacy import (
    DSARCreateInput,
    ErasureInput,
    ProfileRectificationInput,
    privacy_routes,
)
from kronshield.application.access import AccessError
from kronshield.application.authentication import Authentication, WebSession
from kronshield.application.privacy import pseudonymize_subject
from kronshield.infra import privacy as privacy_store


def test_pseudonymize_subject_is_irreversible_and_unique():
    uid = uuid4()
    p1 = pseudonymize_subject(uid)
    p2 = pseudonymize_subject(uid)
    assert p1.startswith("deleted:") and len(p1) == 8 + 64
    assert p1 != p2
    assert str(uid) not in p1


def test_dsar_api_export_rectify_request_and_erasure(monkeypatch):
    user_id = uuid4()
    now = datetime(2026, 11, 29, 19, 0, tzinfo=timezone.utc)
    pseudonym = pseudonymize_subject(user_id)

    @contextmanager
    def fake_tx(_engine, **_kwargs):
        yield Mock()

    store = Mock(engine=Mock())
    monkeypatch.setattr("kronshield.adapters.api.privacy.tenant_transaction", fake_tx)
    monkeypatch.setattr(privacy_store, "export_personal_data", lambda _c, _u: {
        "schema_version": "kronshield-dsar-export-v1",
        "exported_at": now.isoformat(),
        "identity": {"id": str(user_id), "issuer": "urn:pentest-agent:pilot", "subject": "alice",
                     "processing_restricted": False, "deleted_at": None},
        "organization_memberships": [],
        "active_web_sessions": [{"expires_at": (now + timedelta(hours=1)).isoformat()}],
        "consents": [],
        "dsar_requests": [],
    })
    monkeypatch.setattr(privacy_store, "rectify_me", lambda _c, _u, **kw: {
        "id": user_id,
        "issuer": "urn:pentest-agent:pilot",
        "subject": kw.get("username") or "alice",
        "processing_restricted": bool(kw.get("processing_restricted")),
        "deleted_at": None,
    })
    monkeypatch.setattr(privacy_store, "create_dsar_request", lambda _c, _u, **kw: {
        "id": uuid4(),
        "user_id": user_id,
        "kind": kw["kind"],
        "status": "open",
        "reason": kw["reason"],
        "requested_at": now,
        "due_at": now + timedelta(days=30),
        "completed_at": None,
    })
    monkeypatch.setattr(privacy_store, "erasure_user", lambda _c, _u, **_kw: {
        "user_id": user_id,
        "pseudonym": pseudonym,
        "executed_at": now,
        "revoked_web_sessions": 2,
        "revoked_cli_tokens": 1,
    })

    access = RequestAuth(Authentication(Mock(), store), "http://localhost:8080", pilot=True)
    router = privacy_routes(access, store)
    endpoints = {r.path + ":" + next(iter(r.methods)): r.endpoint for r in router.routes}
    caller = RequestIdentity(
        user_id=user_id,
        session=WebSession(user_id=user_id, csrf="csrf-val", expires_at=now + timedelta(hours=1)),
    )

    # 1. Export / portability
    export_resp = endpoints["/api/v1/privacy/me/export:GET"](caller)
    assert export_resp.status_code == 200
    assert export_resp.headers["etag"] == f'"{sha256(export_resp.body).hexdigest()}"'
    assert "attachment" in export_resp.headers["content-disposition"]
    exported = json.loads(export_resp.body)
    assert exported["identity"]["subject"] == "alice"
    assert "password_hash" not in export_resp.body.decode("utf-8")
    assert "salt" not in export_resp.body.decode("utf-8")

    # 2. Rectification & restriction
    rectified = endpoints["/api/v1/privacy/me:PATCH"](
        caller, ProfileRectificationInput(processing_restricted=True, username="alice_new")
    )
    assert rectified["processing_restricted"] is True
    assert rectified["subject"] == "alice_new"

    with pytest.raises(AccessError, match="empty_rectification"):
        endpoints["/api/v1/privacy/me:PATCH"](caller, ProfileRectificationInput())

    # 3. DSAR request with 30-day statutory deadline
    dsar = endpoints["/api/v1/privacy/dsar:POST"](caller, DSARCreateInput(kind="objection", reason="Oposición"))
    assert dsar["kind"] == "objection"
    assert (dsar["due_at"] - dsar["requested_at"]).days == 30

    # 4. Erasure requires explicit confirmation and clears session cookie
    with pytest.raises(AccessError, match="erasure_confirmation_required"):
        endpoints["/api/v1/privacy/me/erasure:POST"](caller, ErasureInput(confirm=False))

    erased_resp = endpoints["/api/v1/privacy/me/erasure:POST"](caller, ErasureInput(confirm=True))
    erased = json.loads(erased_resp.body)
    assert erased["pseudonym"] == pseudonym
    assert erased["revoked_web_sessions"] == 2
    assert 'pentest-pilot-session=""' in erased_resp.headers.get("set-cookie", "")
