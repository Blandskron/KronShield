"""Allowlisted, redacted observability & W3C traceparent helpers for War Room (EVO-C4-01).

Strictly forbids chain-of-thought, prompts, raw evidence bodies, secrets, or PII
from ever entering observability events or telemetry spans.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import re
from secrets import token_hex
from uuid import UUID

from kronshield.application.redaction import redact_text

_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")

ALLOWED_OBSERVABILITY_FIELDS = frozenset({
    "trace_id",
    "span_id",
    "correlation_id",
    "analysis_id",
    "step_id",
    "specialty",
    "status",
    "policy_version",
    "prompt_version",
    "model_id",
    "model_digest",
    "evidence_digests",
    "deterministic_rule_id",
    "confidence",
    "duration_ms",
    "input_tokens",
    "output_tokens",
    "input_bytes",
    "calls",
    "error_code",
    "reason",
    "human_decision",
})


def _sanitize_value(value):
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, str):
        return redact_text(value).text[:256]
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item) for item in value[:32]]
    return redact_text(str(value)).text[:256]


def sanitize_war_room_payload(payload: dict | None) -> dict:
    """Keep ONLY allowlisted observability keys and redact every string value."""
    if not payload:
        return {}
    cleaned: dict = {}
    for key, value in payload.items():
        if key not in ALLOWED_OBSERVABILITY_FIELDS:
            continue
        cleaned[key] = _sanitize_value(value)
    return cleaned


def new_trace_context() -> tuple[str, str]:
    """Generate a W3C Trace Context (trace_id, span_id) pair."""
    return token_hex(16), token_hex(8)


def parse_traceparent(header: str | None) -> tuple[str, str] | None:
    if not header:
        return None
    match = _TRACEPARENT_RE.fullmatch(header.strip().lower())
    if not match:
        return None
    trace_id, span_id = match.group(1), match.group(2)
    if trace_id == "0" * 32 or span_id == "0" * 16:
        return None
    return trace_id, span_id


def format_traceparent(trace_id: str, span_id: str, *, sampled: bool = True) -> str:
    return f"00-{trace_id}-{span_id}-{'01' if sampled else '00'}"


@dataclass(frozen=True)
class RedactedSpan:
    """OpenTelemetry-compatible local span with strict attribute allowlisting (no CoT/PII)."""

    name: str
    trace_id: str
    span_id: str
    attributes: dict = field(default_factory=dict)
    recorded_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    @classmethod
    def create(
        cls,
        name: str,
        *,
        attributes: dict | None = None,
        trace_id: str | None = None,
        span_id: str | None = None,
    ) -> "RedactedSpan":
        tid, sid = new_trace_context()
        return cls(
            name=name[:128],
            trace_id=trace_id or tid,
            span_id=span_id or sid,
            attributes=sanitize_war_room_payload(attributes),
        )
