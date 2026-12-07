"""Tests for Cycles 5-7: local purge, external AI allowlist policy, and hash-chained audit log (PRIV-019..027)."""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
import sqlite3
import time
from unittest.mock import Mock
from uuid import uuid4

import pytest
from typer.testing import CliRunner

from kronshield.adapters.api.auth import RequestAuth, RequestIdentity
from kronshield.adapters.api.privacy import ExternalAIPolicyInput, privacy_routes
from kronshield.application.access import AccessError
from kronshield.application.authentication import Authentication
from kronshield.application.privacy import assert_external_provider_allowed
from kronshield.infra import audit_log
from kronshield.infra import privacy as privacy_store


def test_audit_purge_local_removes_expired_files_and_vacuums_sqlite(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    results = tmp_path / "results"
    results.mkdir()
    old_file = results / "report-old.html"
    new_file = results / "report-new.html"
    old_file.write_text("old", encoding="utf-8")
    new_file.write_text("new", encoding="utf-8")
    old_time = time.time() - (45 * 86400)
    os.utime(old_file, (old_time, old_time))

    db_path = tmp_path / "local.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY, detail TEXT)")
    conn.execute("INSERT INTO findings (detail) VALUES ('synthetic')")
    conn.commit()
    conn.close()

    from main import app

    dry = CliRunner().invoke(app, ["audit", "purge-local", "--older-than-days", "30", "--dry-run"])
    assert dry.exit_code == 0, dry.output
    assert json.loads(dry.output)["files"] == ["report-old.html"]
    assert old_file.exists()

    real = CliRunner().invoke(app, ["audit", "purge-local", "--older-than-days", "30"])
    assert real.exit_code == 0, real.output
    assert not old_file.exists()
    assert new_file.exists()

    purge_db = CliRunner().invoke(app, ["audit", "purge-local", "--older-than-days", "0", "--database", str(db_path)])
    assert purge_db.exit_code == 0, purge_db.output
    assert json.loads(purge_db.output)["sqlite_vacuumed"] is True
    conn = sqlite3.connect(str(db_path))
    assert conn.execute("SELECT count(*) FROM findings").fetchone()[0] == 0
    conn.close()


def test_external_provider_allowlist_denies_by_default_and_allows_explicit_opt_in():
    with pytest.raises(AccessError, match="provider_not_allowed"):
        assert_external_provider_allowed(None, "groq")
    with pytest.raises(AccessError, match="provider_not_allowed"):
        assert_external_provider_allowed({"enabled": False, "allowed_providers": ["groq"]}, "groq")
    with pytest.raises(AccessError, match="provider_not_allowed"):
        assert_external_provider_allowed({"enabled": True, "allowed_providers": []}, "groq")

    assert_external_provider_allowed({"enabled": True, "allowed_providers": ["groq"]}, "groq")


def test_org_ai_policy_and_audit_events_require_org_admin(monkeypatch):
    org_id, user_id = uuid4(), uuid4()
    role_state = {"role": "member"}
    recorded: list[dict] = []

    @contextmanager
    def fake_tx(_engine, **_kwargs):
        yield Mock()

    store = Mock(engine=Mock())
    monkeypatch.setattr("kronshield.adapters.api.privacy.tenant_transaction", fake_tx)
    monkeypatch.setattr("kronshield.adapters.api.privacy.organization_role", lambda _c, _u, _o: role_state["role"])
    monkeypatch.setattr(privacy_store, "get_external_ai_policy", lambda _c, _o: {"enabled": False, "allowed_providers": []})
    monkeypatch.setattr(
        privacy_store,
        "update_external_ai_policy",
        lambda _c, _o, *, enabled, allowed_providers: {"enabled": enabled, "allowed_providers": allowed_providers},
    )
    monkeypatch.setattr(audit_log, "record_audit_event", lambda _c, **kw: recorded.append(kw) or kw)
    monkeypatch.setattr(audit_log, "list_audit_events", lambda _c, _o, **_kw: {"items": [], "next_seq": None})

    access = RequestAuth(Authentication(Mock(), store), "http://localhost:8080", pilot=True)
    router = privacy_routes(access, store)
    endpoints = {r.path + ":" + next(iter(r.methods)): r.endpoint for r in router.routes}
    caller = RequestIdentity(user_id=user_id)

    with pytest.raises(AccessError, match="permission_denied"):
        endpoints["/api/v1/privacy/organizations/{org_id}/ai-policy:GET"](caller, org_id)

    role_state["role"] = "org_admin"
    policy = endpoints["/api/v1/privacy/organizations/{org_id}/ai-policy:GET"](caller, org_id)
    assert policy == {"enabled": False, "allowed_providers": []}

    updated = endpoints["/api/v1/privacy/organizations/{org_id}/ai-policy:PUT"](
        caller, org_id, ExternalAIPolicyInput(enabled=True, allowed_providers=["groq"])
    )
    assert updated == {"enabled": True, "allowed_providers": ["groq"]}
    assert len(recorded) == 1
    assert recorded[0]["event_type"] == "organization.ai_policy_updated"

    page = endpoints["/api/v1/privacy/organizations/{org_id}/audit-events:GET"](caller, org_id)
    assert page == {"items": [], "next_seq": None}


def test_security_audit_hash_chain_detects_tampering_and_redacts_metadata():
    org_id, actor_id = uuid4(), uuid4()
    t1 = datetime(2026, 11, 29, 20, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 11, 29, 20, 1, tzinfo=timezone.utc)

    meta1 = audit_log._redact_metadata({"note": "Contacto alice@example.invalid desde 10.0.0.1"})
    assert "alice@example.invalid" not in meta1["note"]
    assert "[REDACTED:EMAIL]" in meta1["note"]
    assert "[REDACTED:PRIVATE_IP]" in meta1["note"]

    h1 = audit_log.compute_event_hash(
        org_id=org_id, seq=1, actor_id=actor_id, event_type="auth.login",
        resource_type="session", resource_id="s1", request_id=None,
        metadata=meta1, prev_hash=audit_log.GENESIS_HASH, occurred_at=t1,
    )
    h2 = audit_log.compute_event_hash(
        org_id=org_id, seq=2, actor_id=actor_id, event_type="privacy.erasure",
        resource_type="identity", resource_id=str(actor_id), request_id=None,
        metadata={}, prev_hash=h1, occurred_at=t2,
    )
    chain = [
        {"org_id": org_id, "seq": 1, "actor_id": actor_id, "event_type": "auth.login",
         "resource_type": "session", "resource_id": "s1", "request_id": None,
         "metadata_json": meta1, "prev_hash": audit_log.GENESIS_HASH, "event_hash": h1, "occurred_at": t1},
        {"org_id": org_id, "seq": 2, "actor_id": actor_id, "event_type": "privacy.erasure",
         "resource_type": "identity", "resource_id": str(actor_id), "request_id": None,
         "metadata_json": {}, "prev_hash": h1, "event_hash": h2, "occurred_at": t2},
    ]
    assert audit_log.verify_audit_chain(chain) is True

    tampered = [chain[0], {**chain[1], "event_type": "auth.login"}]
    assert audit_log.verify_audit_chain(tampered) is False
