"""Tests for Cycle 2 security hardening: gateway CSP, Redis auth, PG TLS, lockout, and revoke-all (PRIV-008..010)."""

from base64 import b64encode
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from starlette.requests import Request

from kronshield.adapters.api.app import create_app
from kronshield.adapters.api.auth import RequestAuth, auth_routes
from kronshield.application.access import AccessError
from kronshield.application.authentication import Authentication, WebSession
from kronshield.infra.pilot_auth import LOCKOUT_THRESHOLD, PilotStore, _password_hash

ROOT = Path(__file__).resolve().parents[2]


def test_gateway_config_enforces_csp_and_redacted_access_log():
    conf = (ROOT / "deploy" / "gateway.conf").read_text(encoding="utf-8")
    assert "Content-Security-Policy" in conf
    assert "script-src 'self'" in conf
    assert "frame-ancestors 'none'" in conf
    assert "Permissions-Policy" in conf
    assert "access_log /dev/stdout kronshield_redacted;" in conf
    assert "$args" not in conf
    assert "$query_string" not in conf

    tls_conf = (ROOT / "deploy" / "gateway-tls.conf.example").read_text(encoding="utf-8")
    assert "Strict-Transport-Security" in tls_conf
    assert "TLSv1.3" in tls_conf


def test_compose_requires_redis_password():
    compose = (ROOT / "deploy" / "compose.yaml").read_text(encoding="utf-8")
    assert "--requirepass" in compose
    assert "subpath: redis" in compose


def test_oidc_mode_rejects_postgres_url_without_secure_sslmode(monkeypatch):
    env = {
        "PENTEST_AGENT_AUTH_MODE": "oidc",
        "PENTEST_AGENT_WEB_ORIGIN": "https://app.example",
        "PENTEST_AGENT_OIDC_ISSUER": "https://idp.example",
        "PENTEST_AGENT_OIDC_AUTHORIZE_URL": "https://idp.example/auth",
        "PENTEST_AGENT_OIDC_TOKEN_URL": "https://idp.example/token",
        "PENTEST_AGENT_OIDC_JWKS_URL": "https://idp.example/keys",
        "PENTEST_AGENT_OIDC_INTROSPECTION_URL": "https://idp.example/introspect",
        "PENTEST_AGENT_OIDC_CLIENT_ID": "web",
        "PENTEST_AGENT_OIDC_CLIENT_SECRET": "secret",
        "PENTEST_AGENT_OIDC_API_AUDIENCE": "api",
        "PENTEST_AGENT_OIDC_API_SCOPE": "api:use",
        "PENTEST_AGENT_RUNTIME_URL": "postgresql+psycopg://runtime:pw@db.example/pentest",
        "PENTEST_AGENT_DOCUMENT_KEY": b64encode(b"k" * 32).decode(),
    }
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("PENTEST_AGENT_ALLOW_INSECURE_DB", raising=False)

    with pytest.raises(ValueError, match="sslmode"):
        create_app()


def test_pilot_account_locks_out_after_threshold_failures():
    user_id = uuid4()
    salt = b"s" * 16
    pw_hash = _password_hash("correct-horse-battery", salt)
    state = {"failed_attempts": 0, "locked_until": None}

    class FakeResult:
        def __init__(self, row):
            self._row = row

        def one_or_none(self):
            return self._row

    class FakeConn:
        def execute(self, stmt, params=None):
            sql = str(stmt)
            if "SELECT user_id, salt, password_hash" in sql:
                return FakeResult(SimpleNamespace(
                    user_id=user_id,
                    salt=salt,
                    password_hash=pw_hash,
                    failed_attempts=state["failed_attempts"],
                    locked_until=state["locked_until"],
                ))
            if "UPDATE pentest_agent.pilot_account" in sql:
                state["failed_attempts"] = params.get("attempts", 0)
                state["locked_until"] = params.get("locked_until")
            return FakeResult(None)

    class FakeEngine:
        @contextmanager
        def begin(self):
            yield FakeConn()

    store = PilotStore(FakeEngine(), "bootstrap-secret-12345678901234567890")
    for _ in range(LOCKOUT_THRESHOLD):
        with pytest.raises(AccessError) as err:
            store.authenticate("alice", "wrong-password-123")
        assert err.value.status == 401

    assert state["failed_attempts"] == LOCKOUT_THRESHOLD
    assert state["locked_until"] is not None

    with pytest.raises(AccessError) as locked:
        store.authenticate("alice", "correct-horse-battery")
    assert locked.value.status == 429
    assert locked.value.code == "account_locked"

    # Once lockout expires, a valid password resets counters.
    state["locked_until"] = datetime.now(timezone.utc) - timedelta(seconds=1)
    assert store.authenticate("alice", "correct-horse-battery") == user_id
    assert state["failed_attempts"] == 0
    assert state["locked_until"] is None


def test_revoke_all_sessions_endpoint_clears_own_cookie_and_delegates_to_store():
    user_id = uuid4()
    token = "a" * 43
    session = WebSession(user_id=user_id, csrf="csrf-token-value", expires_at=datetime.now(timezone.utc) + timedelta(hours=1))

    auth_store = Mock()
    auth_store.session.return_value = session
    auth_store.revoke_all_sessions.return_value = {"revoked_web_sessions": 3, "revoked_cli_tokens": 1}

    provider = Mock()
    access = RequestAuth(Authentication(provider, auth_store), "http://localhost:8080", pilot=True)
    router = auth_routes(access, auth_store)

    route = next(r for r in router.routes if getattr(r, "path", None) == "/api/v1/auth/sessions/revoke-all")
    request = Request({
        "type": "http",
        "method": "POST",
        "path": "/api/v1/auth/sessions/revoke-all",
        "headers": [
            (b"cookie", f"pentest-pilot-session={token}".encode("ascii")),
            (b"origin", b"http://localhost:8080"),
            (b"x-csrf-token", b"csrf-token-value"),
        ],
    })
    response = route.endpoint(request)
    assert response.status_code == 200
    import json
    assert json.loads(response.body) == {
        "user_id": str(user_id),
        "revoked_web_sessions": 3,
        "revoked_cli_tokens": 1,
    }
    auth_store.revoke_all_sessions.assert_called_once_with(user_id, user_id)
    assert 'pentest-pilot-session=""' in response.headers.get("set-cookie", "")
