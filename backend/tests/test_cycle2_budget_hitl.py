"""Cycle 2 tests: InferenceBudget, Groq post-LLM DLP, API rate limiting, project kill switch & pause (EVO-C2-01/02)."""

from base64 import b64encode
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import pytest

from kronshield.adapters.api.app import ApiRateLimiter, build_app
from kronshield.adapters.api.auth import RequestAuth
from kronshield.adapters.api.contract import SCHEMA_REVISION
from kronshield.application.access import AccessError
from kronshield.application.documents import DocumentCipher
from kronshield.application.scope_review import review
from kronshield.domain.budget import (
    BudgetLimits,
    ExecutionBudget,
    InferenceBudget,
    InferenceBudgetExceeded,
    InferenceBudgetLimits,
    InferenceBudgetReason,
)
from kronshield.gpt import client as gpt_client
from kronshield.gpt import summarize


def test_execution_budget_read_refunds_reserved_bytes_on_exception():
    budget = ExecutionBudget(BudgetLimits(max_bytes=100, max_response_bytes=100))

    def failing_receive(_allowance: int) -> int:
        raise OSError("transient read error")

    with pytest.raises(OSError):
        budget.read(80, failing_receive)

    assert budget.usage().bytes == 0
    assert budget.read(80, lambda n: min(n, 40)) == 40
    assert budget.usage().bytes == 40


def test_inference_budget_enforces_calls_bytes_and_tokens_deterministically():
    budget = InferenceBudget(
        InferenceBudgetLimits(
            max_calls=2,
            max_input_bytes=100,
            max_input_tokens=50,
            max_output_tokens=30,
        )
    )
    budget.admit(input_bytes=40, estimated_input_tokens=20, requested_output_tokens=15)
    usage = budget.settle(input_tokens=25, output_tokens=10)
    assert (usage.calls, usage.input_bytes, usage.input_tokens, usage.output_tokens) == (1, 40, 25, 10)

    with pytest.raises(InferenceBudgetExceeded) as err_bytes:
        budget.admit(input_bytes=70, estimated_input_tokens=5, requested_output_tokens=5)
    assert err_bytes.value.reason is InferenceBudgetReason.INPUT_BYTES

    with pytest.raises(InferenceBudgetExceeded) as err_tokens:
        budget.admit(input_bytes=10, estimated_input_tokens=30, requested_output_tokens=5)
    assert err_tokens.value.reason is InferenceBudgetReason.INPUT_TOKENS

    budget.admit(input_bytes=10, estimated_input_tokens=10, requested_output_tokens=10)
    budget.settle(input_tokens=10, output_tokens=10)

    with pytest.raises(InferenceBudgetExceeded) as err_calls:
        budget.admit(input_bytes=1, estimated_input_tokens=1, requested_output_tokens=1)
    assert err_calls.value.reason is InferenceBudgetReason.CALLS


def test_generate_summary_applies_post_llm_dlp_and_enforces_external_ai_policy(monkeypatch):
    # 1. Fail-closed when org policy disables external AI
    with pytest.raises(AccessError) as denied:
        summarize.generate_summary(
            {"url": "https://scope.example/", "findings": []},
            external_ai_policy={"enabled": False, "allowed_providers": []},
        )
    assert (denied.value.status, denied.value.code) == (403, "provider_not_allowed")

    # 2. Post-LLM DLP redacts secrets echoed by model and settles InferenceBudget
    leaked_output = (
        "Resumen: revisar contacto ops@example.invalid y URI "
        + "postgresql://" + "svc:synthOutPass99@db.internal:5432/prod"
    )
    monkeypatch.setattr(gpt_client, "chat", lambda messages, max_tokens=None: leaked_output)

    budget = InferenceBudget(InferenceBudgetLimits(max_calls=1, max_input_tokens=4096, max_output_tokens=1024))
    output = summarize.generate_summary(
        {"url": "https://scope.example/", "findings": [{"type": "info", "detail": "Header faltante"}]},
        budget=budget,
        external_ai_policy={"enabled": True, "allowed_providers": ["groq"]},
    )
    assert "ops@example.invalid" not in output
    assert "synthOutPass99" not in output
    assert "[REDACTED:EMAIL]" in output
    assert "[REDACTED:URL_CREDENTIAL]" in output
    assert budget.usage().calls == 1
    assert budget.usage().input_tokens > 0


def test_api_rate_limiter_enforces_sliding_window_and_retry_after():
    now = [100.0]
    limiter = ApiRateLimiter(limit_per_minute=2, window_seconds=60.0, clock=lambda: now[0])

    assert limiter.allow("127.0.0.1:api") == (True, 0)
    assert limiter.allow("127.0.0.1:api") == (True, 0)
    allowed, retry_after = limiter.allow("127.0.0.1:api")
    assert allowed is False
    assert retry_after == 60

    # Distinct route group or client has its own bucket
    assert limiter.allow("127.0.0.1:auth") == (True, 0)

    # After window elapses, requests are admitted again
    now[0] += 61.0
    assert limiter.allow("127.0.0.1:api") == (True, 0)

    # Verify build_app accepts injected rate limiter cleanly
    app = build_app(
        RequestAuth(Mock(), "https://app.example"),
        Mock(),
        cipher=DocumentCipher(b64encode(bytes(32)).decode()),
        rate_limiter=limiter,
    )
    assert app.title == "KronShield"


def test_scope_review_blocks_when_project_kill_switch_is_enabled():
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    org, proj, auth_id, assess_id = (str(uuid4()) for _ in range(4))
    record = {
        "revision": 1,
        "status": "approved",
        "delegator_id": uuid4(),
        "verifier_id": uuid4(),
        "document_evidence_id": uuid4(),
        "document_digest": "f" * 64,
        "limits": {},
        "valid_from": now - timedelta(minutes=5),
        "valid_until": now + timedelta(minutes=30),
        "environment": "lab",
        "scope_rules": [{"effect": "allow", "kind": "fqdn", "destination": "app.example.net"}],
    }
    target = {
        "id": uuid4(),
        "canonical_address": "https://app.example.net/",
        "version": 1,
        "environment": "lab",
        "attribution": "first_party",
        "third_party_id": None,
    }
    res = review(
        org,
        proj,
        {"state": "active", "version": 1, "kill_switch": False, "project_kill_switch": True},
        {"authorization_id": auth_id, "assessment_id": assess_id},
        record,
        1,
        [target],
        now,
    )
    assert res["status"] == "blocked"
    assert res["execution"] == "disabled"
    assert res["denials"] == ["project_kill_switch"]


def test_migration_0025_rls_and_pii_catalog_alignment():
    repo_root = Path(__file__).resolve().parents[2]
    mig = (repo_root / "backend" / "migrations" / "versions" / "0025_project_stop_and_pause.py").read_text(
        encoding="utf-8"
    )
    catalog = (repo_root / "docs" / "compliance" / "schema-pii-catalog.yaml").read_text(encoding="utf-8")

    assert f'schema_revision: "{SCHEMA_REVISION}"' in catalog
    assert "project_stop_event:" in catalog
    assert "analysis_pause_event:" in catalog
    assert "ENABLE ROW LEVEL SECURITY" in mig
    assert "FORCE ROW LEVEL SECURITY" in mig
    assert "update_project_stop" in mig
