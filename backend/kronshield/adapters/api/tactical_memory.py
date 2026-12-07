"""Zero-PII Tactical Memory REST routes with quarantine and 4-eyes promotion (EVO-C5-02)."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, StringConstraints

from kronshield.adapters.api.auth import RequestAuth, RequestIdentity
from kronshield.adapters.api.contract import Output
from kronshield.application.access import AccessError, Action
from kronshield.application.tactical_memory import (
    PatternKind,
    PatternStatus,
    Specialty,
    TacticalMemoryRejected,
    TacticalPatternInput,
    prepare_tactical_candidate,
)
from kronshield.infra import audit_log
from kronshield.infra import tactical_memory as memory_store
from kronshield.infra.auth_store import PostgresAuthStore


class _MemoryInput(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class TacticalDecisionInput(_MemoryInput):
    decision: Literal["verified", "revoked"]
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500, pattern=r"^[^\x00]+$")]


class TacticalFeedbackInput(_MemoryInput):
    feedback_kind: Literal["confirm", "false_positive", "revoke"]
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500, pattern=r"^[^\x00]+$")]


class TacticalPatternOutput(Output):
    id: UUID
    pattern_kind: PatternKind
    specialty: Specialty
    fingerprint_key: str
    pattern_hash: str
    summary: str
    observed_attributes: dict
    status: PatternStatus
    confidence: float
    source_analysis_id: UUID | None = None
    source_evidence_digest: str
    actor_id: UUID
    reviewer_id: UUID | None = None
    decision_reason: str | None = None
    expires_at: datetime
    created_at: datetime
    updated_at: datetime


class TacticalPatternList(Output):
    items: list[TacticalPatternOutput]


class TacticalFeedbackOutput(Output):
    id: UUID
    pattern_id: UUID
    actor_id: UUID
    feedback_kind: Literal["confirm", "false_positive", "revoke"]
    reason: str
    created_at: datetime


def tactical_memory_routes(auth: RequestAuth, store: PostgresAuthStore) -> APIRouter:
    router = APIRouter(prefix="/api/v1/projects/{project_id}/tactical-memory")
    Caller = Annotated[RequestIdentity, Depends(auth.identity)]

    @router.get("", response_model=TacticalPatternList)
    def list_tactical_patterns(
        identity: Caller,
        org_id: UUID,
        project_id: UUID,
        status: PatternStatus | None = None,
        pattern_kind: PatternKind | None = None,
        specialty: Specialty | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> dict:
        with store.project(identity.user_id, org_id, project_id, Action.READ) as (connection, _):
            items = memory_store.list_patterns(
                connection,
                org_id=org_id,
                project_id=project_id,
                status=status,
                pattern_kind=pattern_kind,
                specialty=specialty,
                limit=limit,
            )
            return {"items": items}

    @router.post("", status_code=201, response_model=TacticalPatternOutput)
    def create_tactical_candidate(
        identity: Caller,
        org_id: UUID,
        project_id: UUID,
        body: TacticalPatternInput,
    ) -> dict:
        try:
            candidate = prepare_tactical_candidate(body)
        except TacticalMemoryRejected as exc:
            raise AccessError(422, exc.code) from None
        with store.project(identity.user_id, org_id, project_id, Action.REQUEST_EVIDENCE) as (connection, _):
            return memory_store.record_candidate(
                connection,
                org_id=org_id,
                project_id=project_id,
                actor_id=identity.user_id,
                candidate=candidate,
            )

    @router.put("/{pattern_id}/decision", response_model=TacticalPatternOutput)
    def decide_tactical_pattern(
        identity: Caller,
        org_id: UUID,
        project_id: UUID,
        pattern_id: UUID,
        body: TacticalDecisionInput,
    ) -> dict:
        with store.project(identity.user_id, org_id, project_id, Action.PUBLISH_ANALYSIS) as (connection, _):
            updated = memory_store.decide_pattern(
                connection,
                org_id=org_id,
                project_id=project_id,
                pattern_id=pattern_id,
                reviewer_id=identity.user_id,
                decision=body.decision,
                reason=body.reason,
            )
            audit_log.record_audit_event(
                connection,
                org_id=org_id,
                actor_id=identity.user_id,
                event_type=f"tactical_memory.{body.decision}",
                resource_type="tactical_pattern",
                resource_id=str(pattern_id),
                metadata={"pattern_kind": updated["pattern_kind"], "status": updated["status"]},
            )
            return updated

    @router.post("/{pattern_id}/feedback", status_code=201, response_model=TacticalFeedbackOutput)
    def submit_tactical_feedback(
        identity: Caller,
        org_id: UUID,
        project_id: UUID,
        pattern_id: UUID,
        body: TacticalFeedbackInput,
    ) -> dict:
        with store.project(identity.user_id, org_id, project_id, Action.REQUEST_EVIDENCE) as (connection, _):
            return memory_store.record_feedback(
                connection,
                org_id=org_id,
                project_id=project_id,
                pattern_id=pattern_id,
                actor_id=identity.user_id,
                feedback_kind=body.feedback_kind,
                reason=body.reason,
            )

    return router
