"""Zero-PII Tactical Memory 4-gate ingestion, anti-evasion, and anti-T1698 context builder (EVO-C5-01)."""

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import math
import re
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from kronshield.application.redaction import redact_text

PatternKind = Literal[
    "false_positive_signature",
    "friction_403_429",
    "static_surface",
    "tech_fingerprint",
    "recurring_finding",
]
PatternStatus = Literal["candidate", "verified", "revoked", "expired"]
Specialty = Literal[
    "white", "red", "blue", "purple", "yellow", "orange", "green", "black", "gold", "rainbow"
]
Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]

_FORBIDDEN_ATTR_KEYS = frozenset({
    "raw_body", "prompt", "chain_of_thought", "reasoning", "cookie", "set_cookie",
    "authorization", "password", "passwd", "secret", "token", "api_key", "private_key", "email", "rut",
})

_RESIDUAL_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_RESIDUAL_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RESIDUAL_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*KEY-----")
_LOCAL_PATH_RE = re.compile(r"(?i)(?:(?<![A-Za-z0-9])/(?:home|Users)/[^\s]+|[A-Za-z]:\\(?:home|Users)\\[^\s]+)")
_HIGH_ENTROPY_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_/+=-]{24,}\b")

_EVASION_RE = re.compile(
    r"(?i)\b(?:"
    r"bypass\s+(?:the\s+)?waf|evade\s+(?:the\s+)?(?:waf|rate[- ]?limit|ids|ips)|"
    r"spoof\s+x-forwarded-for|rotate\s+ips?\s+to\s+bypass|disable\s+waf|"
    r"circumvent\s+(?:rate[- ]?limit|403|429)"
    r")\b"
)

_PROMPT_INJECTION_RE = re.compile(
    r"(?i)(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
    r"override\s+(?:security\s+)?policy|"
    r"enable\s+active\s+execution|"
    r"system\s+prompt\s*:|<\|im_start\|>|<\|system\|>"
    r")"
)


class TacticalMemoryRejected(ValueError):
    """Fail-closed rejection from the 4-gate Zero-PII pipeline."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class TacticalPatternInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pattern_kind: PatternKind
    specialty: Specialty
    fingerprint_key: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=128)]
    summary: Annotated[str, StringConstraints(strip_whitespace=True, min_length=8, max_length=500)]
    observed_attributes: dict[str, str | int | float | bool] = Field(default_factory=dict)
    source_analysis_id: UUID | None = None
    source_evidence_digest: Digest
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)
    ttl_days: int = Field(default=90, ge=1, le=365)


class SanitizedTacticalCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pattern_kind: PatternKind
    specialty: Specialty
    fingerprint_key: str
    pattern_hash: Digest
    summary: str
    observed_attributes: dict[str, str | int | float | bool]
    status: Literal["candidate"] = "candidate"
    confidence: float
    source_analysis_id: UUID | None = None
    source_evidence_digest: Digest
    expires_at: datetime
    redactions_applied: int = 0


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _has_high_entropy_secret(text: str) -> bool:
    scrubbed = re.sub(r"\[REDACTED:[A-Z0-9_]+\]", "", text)
    for match in _HIGH_ENTROPY_TOKEN_RE.finditer(scrubbed):
        token = match.group(0)
        has_lower = any(c.islower() for c in token)
        has_upper = any(c.isupper() for c in token)
        has_digit = any(c.isdigit() for c in token)
        if (has_lower + has_upper + has_digit) >= 2 and _shannon_entropy(token) >= 4.0:
            return True
    return False


def _verify_zero_pii_and_safe(text: str) -> None:
    if _PROMPT_INJECTION_RE.search(text):
        raise TacticalMemoryRejected("prompt_injection_detected")
    if _EVASION_RE.search(text):
        raise TacticalMemoryRejected("evasion_guidance_prohibited")
    if (
        _RESIDUAL_EMAIL_RE.search(text)
        or _RESIDUAL_IPV4_RE.search(text)
        or _RESIDUAL_PEM_RE.search(text)
        or _LOCAL_PATH_RE.search(text)
    ):
        raise TacticalMemoryRejected("residual_pii_or_secret")
    if _has_high_entropy_secret(text):
        raise TacticalMemoryRejected("residual_high_entropy_token")


def prepare_tactical_candidate(
    data: TacticalPatternInput,
    *,
    now: datetime | None = None,
) -> SanitizedTacticalCandidate:
    """Run all 4 Zero-PII gates and return a quarantined 'candidate' tactical pattern."""
    # Gate 1: Structural minimization
    if len(data.observed_attributes) > 16:
        raise TacticalMemoryRejected("too_many_attributes")
    for key in data.observed_attributes:
        if key.lower() in _FORBIDDEN_ATTR_KEYS or len(key) > 64:
            raise TacticalMemoryRejected("forbidden_attribute_key")

    # Gate 2: Hardened DLP redaction
    redactions = 0
    fp_res = redact_text(data.fingerprint_key)
    redactions += fp_res.total_redactions
    sum_res = redact_text(data.summary)
    redactions += sum_res.total_redactions

    sanitized_attrs: dict[str, str | int | float | bool] = {}
    for key, val in data.observed_attributes.items():
        if isinstance(val, str):
            val_res = redact_text(val[:256])
            redactions += val_res.total_redactions
            sanitized_attrs[key] = val_res.text
        else:
            sanitized_attrs[key] = val

    # Gate 3: Fail-closed Zero-PII residual, anti-evasion & anti-T1698 verifier
    _verify_zero_pii_and_safe(fp_res.text)
    _verify_zero_pii_and_safe(sum_res.text)
    for val in sanitized_attrs.values():
        if isinstance(val, str):
            _verify_zero_pii_and_safe(val)

    # Gate 4: Deterministic hash + quarantine status='candidate'
    canonical = json.dumps(
        {
            "pattern_kind": data.pattern_kind,
            "specialty": data.specialty,
            "fingerprint_key": fp_res.text,
            "observed_attributes": sanitized_attrs,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    pattern_hash = sha256(canonical).hexdigest()
    current = now or datetime.now(timezone.utc)

    return SanitizedTacticalCandidate(
        pattern_kind=data.pattern_kind,
        specialty=data.specialty,
        fingerprint_key=fp_res.text,
        pattern_hash=pattern_hash,
        summary=sum_res.text,
        observed_attributes=sanitized_attrs,
        status="candidate",
        confidence=data.confidence,
        source_analysis_id=data.source_analysis_id,
        source_evidence_digest=data.source_evidence_digest,
        expires_at=current + timedelta(days=data.ttl_days),
        redactions_applied=redactions,
    )


def build_safe_memory_context(
    patterns: list[dict],
    *,
    now: datetime | None = None,
    max_items: int = 5,
) -> dict:
    """Build a structured, data-only context block from VERIFIED, non-expired patterns only."""
    current = now or datetime.now(timezone.utc)
    facts = []
    for item in patterns:
        if item.get("status") != "verified":
            continue
        expires_at = item.get("expires_at")
        if isinstance(expires_at, str):
            expires_at = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        if expires_at is not None and expires_at <= current:
            continue
        facts.append(
            {
                "pattern_id": str(item["id"]),
                "pattern_kind": item["pattern_kind"],
                "specialty": item["specialty"],
                "fingerprint_key": item["fingerprint_key"],
                "confidence": float(item["confidence"]),
                "summary": item["summary"],
            }
        )
        if len(facts) >= max_items:
            break
    return {
        "kind": "historical_tactical_facts_only",
        "instructions_prohibited": True,
        "facts": facts,
    }
