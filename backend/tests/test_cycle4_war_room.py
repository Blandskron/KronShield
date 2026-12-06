"""Cycle 4 tests: War Room allowlisted telemetry (no CoT/PII), SSE formatting, and migration 0027 (EVO-C4-01/02)."""

from datetime import datetime, timezone
import json
from pathlib import Path
from uuid import uuid4

from adapters.api.contract import SCHEMA_REVISION
from core.telemetry import (
    RedactedSpan,
    format_traceparent,
    new_trace_context,
    parse_traceparent,
    sanitize_war_room_payload,
)
from infra.war_room import format_sse_event


def test_war_room_sanitizer_strips_cot_prompts_and_redacts_pii():
    dirty = {
        "specialty": "yellow",
        "status": "completed",
        "model_id": "qwen2.5-1.5b-instruct-q4_k_m",
        "input_tokens": 512,
        "output_tokens": 128,
        "reason": "Evaluado para ops@example.invalid desde 10.1.2.3",
        # Forbidden fields that must NEVER pass through
        "chain_of_thought": "internal private reasoning trace",
        "reasoning": "step by step private thought",
        "prompt": "full sensitive user prompt",
        "raw_body": "HTTP/1.1 200 OK secret body",
        "password": "synthForbiddenPassword",
        "authorization": "Bearer synthForbiddenToken12345",
    }
    clean = sanitize_war_room_payload(dirty)
    assert set(clean.keys()) == {"specialty", "status", "model_id", "input_tokens", "output_tokens", "reason"}
    for forbidden in ("chain_of_thought", "reasoning", "prompt", "raw_body", "password", "authorization"):
        assert forbidden not in clean
    assert "ops@example.invalid" not in clean["reason"]
    assert "10.1.2.3" not in clean["reason"]
    assert "[REDACTED:EMAIL]" in clean["reason"]
    assert "[REDACTED:PRIVATE_IP]" in clean["reason"]


def test_w3c_traceparent_and_redacted_span():
    tid, sid = new_trace_context()
    header = format_traceparent(tid, sid, sampled=True)
    assert parse_traceparent(header) == (tid, sid)
    assert parse_traceparent("invalid-header") is None
    assert parse_traceparent("00-" + ("0" * 32) + "-" + ("1" * 16) + "-01") is None

    span = RedactedSpan.create(
        "analysis.step",
        trace_id=tid,
        span_id=sid,
        attributes={
            "step_id": "code-review",
            "duration_ms": 42.5,
            "chain_of_thought": "must be dropped",
        },
    )
    assert span.trace_id == tid
    assert span.attributes == {"step_id": "code-review", "duration_ms": 42.5}


def test_format_sse_event_emits_valid_frame_without_leaks():
    event = {
        "seq": 7,
        "id": uuid4(),
        "org_id": uuid4(),
        "project_id": uuid4(),
        "correlation_id": uuid4(),
        "analysis_id": uuid4(),
        "specialty": "blue",
        "event_type": "analysis.step_completed",
        "status": "completed",
        "actor_id": uuid4(),
        "payload_json": {
            "duration_ms": 18.2,
            "prompt": "should be dropped",
            "reason": "triage completed for user@example.invalid",
        },
        "occurred_at": datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc),
    }
    frame = format_sse_event(event)
    assert frame.startswith("id: 7\nevent: analysis.step_completed\ndata: ")
    assert frame.endswith("\n\n")
    data_line = frame.splitlines()[2].removeprefix("data: ")
    parsed = json.loads(data_line)
    assert parsed["seq"] == 7
    assert "prompt" not in parsed["payload"]
    assert "user@example.invalid" not in parsed["payload"]["reason"]
    assert "[REDACTED:EMAIL]" in parsed["payload"]["reason"]


def test_migration_0027_war_room_and_gateway_sse_alignment():
    repo_root = Path(__file__).resolve().parents[2]
    mig = (repo_root / "backend" / "migrations" / "versions" / "0027_war_room_events.py").read_text(encoding="utf-8")
    catalog = (repo_root / "docs" / "compliance" / "schema-pii-catalog.yaml").read_text(encoding="utf-8")
    gateway = (repo_root / "deploy" / "gateway.conf").read_text(encoding="utf-8")

    assert SCHEMA_REVISION == "0027_war_room_events"
    assert f'schema_revision: "{SCHEMA_REVISION}"' in catalog
    assert "war_room_event:" in catalog
    assert "FORCE ROW LEVEL SECURITY" in mig
    assert "notify_war_room_event" in mig
    assert "proxy_buffering off;" in gateway
