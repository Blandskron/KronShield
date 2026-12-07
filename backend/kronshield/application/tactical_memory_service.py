"""Offline deterministic facade for Zero-PII tactical memory.

For PostgreSQL-persisted multi-tenant storage with FORCE RLS, quarantine
(candidate -> verified -> revoked -> expired), and TTL enforcement, use
``application.tactical_memory`` and ``infra.tactical_memory`` (migration 0028).
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from hashlib import sha256
from ipaddress import IPv4Address, ip_address
from uuid import UUID

from kronshield.application.redaction import _IPV6_RE, redact_text
from kronshield.application.scope_review import canonical_json
from kronshield.application.tactical_memory import (
    SanitizedTacticalCandidate,
    Specialty,
    TacticalPatternInput,
    _EVASION_RE,
    _LOCAL_PATH_RE,
    _PROMPT_INJECTION_RE,
    _has_high_entropy_secret,
    prepare_tactical_candidate,
)
from kronshield.domain.tactical_memory import (
    EXECUTION_DISABLED,
    AuditEvent,
    PiiLeakageRejectedError,
    TacticalCategory,
    TacticalPattern,
)


ORGANIZATION_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
TAG_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}\Z")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
API_KEY_RE = re.compile(
    r"\b(?:gsk_[A-Za-z0-9]{16,}|sk-(?:proj-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"AKIA[0-9A-Z]{16}|AIza[A-Za-z0-9_-]{35})\b"
)
CREDENTIAL_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(?:authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|token|password|passwd|pwd|"
    r"secret|client[_-]?secret|session[_-]?id|session|cookie|set-cookie)\s*[:=]\s*\S+"
)
LOCAL_PATH_RE = _LOCAL_PATH_RE
ALLOWED_SYNTHETIC_IPV4 = {IPv4Address("198.51.100.10")}
SENSITIVE_TAGS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "api_key",
    "apikey",
    "api-key",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "session",
    "session_id",
    "sid",
    "jwt",
    "bearer",
    "email",
    "mail",
    "rut",
    "run",
    "dni",
    "ssn",
    "phone",
    "tel",
    "user",
    "username",
    "credit_card",
    "card",
}
SUMMARY_MAX_LENGTH = 2048


_CATEGORY_TO_CYCLE5_KIND = {
    TacticalCategory.AUTHZ_BOUNDARY: "recurring_finding",
    TacticalCategory.RATE_LIMIT_PROFILE: "friction_403_429",
    TacticalCategory.CANONICALIZATION_EDGE: "static_surface",
    TacticalCategory.HEADER_HARDENING: "tech_fingerprint",
    TacticalCategory.FALSE_POSITIVE_FILTER: "false_positive_signature",
}


def _contains_pii_or_secret(
    value: str,
    *,
    allowed_synthetic_ipv4: frozenset[IPv4Address] | set[IPv4Address] = ALLOWED_SYNTHETIC_IPV4,
) -> bool:
    if not isinstance(value, str):
        return True
    if EMAIL_RE.search(value) or BEARER_RE.search(value) or JWT_RE.search(value) or API_KEY_RE.search(value):
        return True
    if CREDENTIAL_ASSIGNMENT_RE.search(value) or LOCAL_PATH_RE.search(value):
        return True
    if _EVASION_RE.search(value) or _PROMPT_INJECTION_RE.search(value) or _has_high_entropy_secret(value):
        return True
    candidate = value
    for match in IPV4_RE.finditer(value):
        raw_ip = match.group(0)
        try:
            address = ip_address(raw_ip)
        except ValueError:
            continue
        if not isinstance(address, IPv4Address):
            continue
        if address in allowed_synthetic_ipv4:
            candidate = candidate.replace(raw_ip, "SYNTHETIC_TEST_IP")
            continue
        return True
    if _IPV6_RE.search(candidate):
        return True
    scrubbed = redact_text(candidate)
    if scrubbed.text != candidate or scrubbed.counts:
        return True
    return False


def _organization_id(value: str) -> str:
    if not isinstance(value, str) or not ORGANIZATION_ID_RE.fullmatch(value) or _contains_pii_or_secret(value):
        raise PiiLeakageRejectedError("PII or secret content rejected")
    return value


def _category(value: TacticalCategory | str) -> TacticalCategory:
    if isinstance(value, TacticalCategory):
        return value
    if isinstance(value, str):
        try:
            return TacticalCategory(value.strip().lower())
        except ValueError as exc:
            raise ValueError("unknown tactical category") from exc
    raise ValueError("unknown tactical category")


def _summary(
    value: str,
    *,
    allowed_synthetic_ipv4: frozenset[IPv4Address] | set[IPv4Address] = ALLOWED_SYNTHETIC_IPV4,
) -> str:
    if not isinstance(value, str):
        raise PiiLeakageRejectedError("PII or secret content rejected")
    if any(ord(char) < 32 and char not in {"\n", "\t"} for char in value) or ord("\x7f") in {ord(char) for char in value}:
        raise PiiLeakageRejectedError("PII or secret content rejected")
    normalized = " ".join(value.split())
    if not normalized or len(normalized) > SUMMARY_MAX_LENGTH:
        raise ValueError("invalid observation_summary")
    if _contains_pii_or_secret(normalized, allowed_synthetic_ipv4=allowed_synthetic_ipv4):
        raise PiiLeakageRejectedError("PII or secret content rejected")
    return normalized


def _tags(value: Iterable[str] | None) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str | bytes):
        raise ValueError("tags must be a collection")
    tags: set[str] = set()
    for item in value:
        if not isinstance(item, str):
            raise ValueError("invalid tag")
        raw = item.strip()
        normalized = raw.lower()
        if (
            not TAG_RE.fullmatch(normalized)
            or normalized in SENSITIVE_TAGS
            or _contains_pii_or_secret(raw)
            or _contains_pii_or_secret(normalized)
        ):
            raise PiiLeakageRejectedError("PII or secret content rejected")
        tags.add(normalized)
    return tuple(sorted(tags))


def _utc(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError("Expected a timezone-aware timestamp")
    return value.astimezone(timezone.utc)


def _fingerprint(category: TacticalCategory, observation_summary: str, tags: tuple[str, ...]) -> str:
    structure = {"category": category.value, "observation_summary": observation_summary, "tags": list(tags)}
    return sha256(canonical_json(structure).encode("utf-8")).hexdigest()


def _lesson_id(organization_id: str, fingerprint: str) -> str:
    structure = {"fingerprint": fingerprint, "organization_id": organization_id}
    return sha256(canonical_json(structure).encode("utf-8")).hexdigest()


def _confidence(value: float) -> float:
    if type(value) not in {int, float} or not math.isfinite(float(value)) or not 0.0 <= float(value) <= 1.0:
        raise ValueError("invalid confidence_score")
    return float(value)


class TacticalMemoryService:
    def __init__(
        self,
        *,
        clock: Callable[[], datetime] | None = None,
        audit_sink: Callable[[AuditEvent], None] | None = None,
        allowed_synthetic_ipv4: Iterable[str | IPv4Address] | None = None,
    ) -> None:
        self.execution = EXECUTION_DISABLED
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._audit_sink = audit_sink
        self._allowed_synthetic_ipv4: frozenset[IPv4Address] = (
            frozenset(ALLOWED_SYNTHETIC_IPV4)
            if allowed_synthetic_ipv4 is None
            else frozenset(IPv4Address(ip) for ip in allowed_synthetic_ipv4)
        )
        self._patterns: dict[tuple[str, str], TacticalPattern] = {}
        self.audit_events: list[AuditEvent] = []

    def _emit(
        self,
        organization_id: str,
        action: str,
        fingerprint: str | None,
        outcome: str,
        rejected_reason: str | None,
        at: datetime,
    ) -> None:
        event = AuditEvent(
            organization_id=organization_id,
            action=action,
            fingerprint=fingerprint,
            outcome=outcome,
            rejected_reason=rejected_reason,
            created_at=_utc(at),
        )
        self.audit_events.append(event)
        if self._audit_sink is not None:
            self._audit_sink(event)

    def _reject_pii_leak(self, organization_id: str, at: datetime) -> None:
        self._emit(organization_id, "reject_pii_leak", None, "rejected", "pii_leakage", at)
        raise PiiLeakageRejectedError("PII or secret content rejected")

    def record_lesson(
        self,
        *,
        organization_id: str,
        category: TacticalCategory | str,
        observation_summary: str,
        tags: Iterable[str] | None = None,
        confidence_score: float = 0.5,
        at: datetime | None = None,
    ) -> TacticalPattern:
        organization = _organization_id(organization_id)
        selected_category = _category(category)
        timestamp = _utc(at or self._clock())
        try:
            summary = _summary(observation_summary, allowed_synthetic_ipv4=self._allowed_synthetic_ipv4)
            normalized_tags = _tags(tags)
            score = _confidence(confidence_score)
        except PiiLeakageRejectedError:
            self._reject_pii_leak(organization, timestamp)
        except ValueError as exc:
            if isinstance(observation_summary, str):
                scan_value = observation_summary
            else:
                scan_value = ""
            if scan_value and _contains_pii_or_secret(scan_value, allowed_synthetic_ipv4=self._allowed_synthetic_ipv4):
                self._reject_pii_leak(organization, timestamp)
            raise exc

        fingerprint = _fingerprint(selected_category, summary, normalized_tags)
        key = (organization, fingerprint)
        existing = self._patterns.get(key)
        if existing is None:
            created = TacticalPattern(
                lesson_id=_lesson_id(organization, fingerprint),
                organization_id=organization,
                category=selected_category,
                fingerprint=fingerprint,
                observation_summary=summary,
                tags=normalized_tags,
                confidence_score=round(score, 6),
                hit_count=1,
                created_at=timestamp,
                updated_at=timestamp,
            )
        else:
            hit_count = existing.hit_count + 1
            combined = ((existing.confidence_score * existing.hit_count) + score) / hit_count
            created = TacticalPattern(
                lesson_id=existing.lesson_id,
                organization_id=organization,
                category=existing.category,
                fingerprint=existing.fingerprint,
                observation_summary=existing.observation_summary,
                tags=existing.tags,
                confidence_score=round(min(1.0, max(0.0, combined)), 6),
                hit_count=hit_count,
                created_at=existing.created_at,
                updated_at=timestamp,
            )
        self._patterns[key] = created
        self._emit(organization, "record_lesson", fingerprint, "ok", None, timestamp)
        return created

    def recall_patterns(
        self,
        *,
        organization_id: str,
        category: TacticalCategory | str | None = None,
    ) -> tuple[TacticalPattern, ...]:
        organization = _organization_id(organization_id)
        selected_category = _category(category) if category is not None else None
        matches = [
            pattern
            for pattern in self._patterns.values()
            if pattern.organization_id == organization and (selected_category is None or pattern.category == selected_category)
        ]
        matches.sort(key=lambda pattern: (-pattern.hit_count, -pattern.confidence_score, pattern.lesson_id))
        self._emit(organization, "recall_lessons", None, "ok", None, _utc(self._clock()))
        return tuple(matches)

    def recall_lessons(
        self,
        *,
        organization_id: str,
        category: TacticalCategory | str | None = None,
    ) -> tuple[TacticalPattern, ...]:
        return self.recall_patterns(organization_id=organization_id, category=category)

    def to_cycle5_candidate(
        self,
        pattern: TacticalPattern,
        *,
        specialty: Specialty = "orange",
        source_analysis_id: UUID | None = None,
        ttl_days: int = 90,
        now: datetime | None = None,
    ) -> SanitizedTacticalCandidate:
        """Bridge a TacticalPattern into the Cycle 5 PostgreSQL/RLS quarantine pipeline."""
        payload = TacticalPatternInput(
            pattern_kind=_CATEGORY_TO_CYCLE5_KIND[pattern.category],
            specialty=specialty,
            fingerprint_key=f"{pattern.category.value}:{pattern.fingerprint[:24]}",
            summary=pattern.observation_summary[:500],
            observed_attributes={"hit_count": pattern.hit_count, "tag_count": len(pattern.tags)},
            source_analysis_id=source_analysis_id,
            source_evidence_digest=pattern.fingerprint,
            confidence=pattern.confidence_score,
            ttl_days=ttl_days,
        )
        return prepare_tactical_candidate(payload, now=now or self._clock())
