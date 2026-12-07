from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from enum import Enum


EXECUTION_DISABLED = "disabled"
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")


class PiiLeakageRejectedError(ValueError):
    pass


class TacticalCategory(str, Enum):
    AUTHZ_BOUNDARY = "authz_boundary"
    RATE_LIMIT_PROFILE = "rate_limit_profile"
    CANONICALIZATION_EDGE = "canonicalization_edge"
    HEADER_HARDENING = "header_hardening"
    FALSE_POSITIVE_FILTER = "false_positive_filter"


@dataclass(frozen=True)
class TacticalPattern:
    lesson_id: str
    organization_id: str
    category: TacticalCategory
    fingerprint: str
    observation_summary: str
    tags: tuple[str, ...]
    confidence_score: float
    hit_count: int
    created_at: datetime
    updated_at: datetime
    execution: str = EXECUTION_DISABLED

    def __post_init__(self) -> None:
        if self.execution != EXECUTION_DISABLED:
            raise ValueError("execution must be disabled")
        if not SHA256_RE.fullmatch(self.fingerprint):
            raise ValueError("invalid fingerprint")
        if type(self.confidence_score) not in {int, float} or not 0.0 <= float(self.confidence_score) <= 1.0:
            raise ValueError("invalid confidence_score")
        if type(self.hit_count) is not int or self.hit_count < 1:
            raise ValueError("invalid hit_count")


TacticalLesson = TacticalPattern


@dataclass(frozen=True)
class AuditEvent:
    organization_id: str
    action: str
    fingerprint: str | None
    outcome: str
    rejected_reason: str | None
    created_at: datetime
    execution: str = EXECUTION_DISABLED

    def __post_init__(self) -> None:
        if self.execution != EXECUTION_DISABLED:
            raise ValueError("execution must be disabled")


def canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
