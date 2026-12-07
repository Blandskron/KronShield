"""Owner-scoped lifecycle for defensive offline analyses."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends
from fastapi.responses import HTMLResponse
from pydantic import StringConstraints

from kronshield.adapters.api.auth import AUTH_HEADERS, RequestAuth, RequestIdentity
from kronshield.adapters.api.contract import Output
from kronshield.adapters.api.evidence import IdempotencyKey, required_idempotency_key
from kronshield.application.access import Action
from kronshield.application.analyses import AnalysisDraft
from kronshield.application.analysis_dispatch import (
    CoverageMatrix, EventTriage, OfflineInput, StepOutput, StepWork,
    capture_review, code_review, coverage_review, dispatch_step, event_review,
    learning_brief, remediation_comparison, risk_summary, tabletop_review,
)
from kronshield.application.team_capabilities import (
    CodeReviewDraft, ContinuityRecord, LearningCard, RedExposureObservation,
    RemediationRecord, RiskBrief,
)
from kronshield.application.analysis_proposals import ModelVersion, ProposalProvider, generate_proposal
from kronshield.application.documents import DocumentCipher
from kronshield.application.evidence import ControlObservation, Digest, EvidenceModel, Revision
from kronshield.domain.team_modes import TeamId, ToolId
from kronshield.infra.analyses import create_draft
from kronshield.infra.analysis_dispatch import AssistedWork, PostgresDispatch
from kronshield.infra.auth_store import PostgresAuthStore
from kronshield.infra import analysis_reviews


Strategy = Literal["deterministic", "assisted"]
Inference = tuple[ModelVersion, ProposalProvider]


def review_scope(inputs: tuple[OfflineInput, ...]) -> StepOutput:
    return StepOutput(status="observed", citations=tuple(item.digest for item in inputs))


def review_coverage(work: StepWork) -> StepOutput:
    if work.coverage_scenario is None:
        raise ValueError("A coverage scenario is required")
    return coverage_review(work.inputs, work.coverage_scenario)


DETERMINISTIC = {
    ToolId.SCOPE_RECORD_REVIEW: lambda work: review_scope(work.inputs),
    ToolId.EVENT_REVIEW: lambda work: event_review(work.inputs),
    ToolId.COVERAGE_COMPARISON: review_coverage,
    ToolId.CODE_REVIEW: lambda work: code_review(work.inputs),
    ToolId.CAPTURE_REVIEW: lambda work: capture_review(work.inputs),
    ToolId.LEARNING_BRIEF: lambda work: learning_brief(work.inputs),
    ToolId.REMEDIATION_COMPARISON: lambda work: remediation_comparison(work.inputs),
    ToolId.TABLETOP_SCENARIO: lambda work: tabletop_review(work.inputs),
    ToolId.RISK_SUMMARY: lambda work: risk_summary(work.inputs),
}


class AnalysisAdvance(EvidenceModel):
    strategy: Strategy = "deterministic"


class AnalysisCreated(Output):
    id: UUID
    snapshot_digest: Digest
    created_at: datetime


class AnalysisStepReceipt(Output):
    step_id: str
    reservation_id: UUID | None
    state: Literal["processing", "completed", "blocked", "failed"]
    reason: str | None
    created_at: datetime
    strategy: Strategy
    proposal_error: str | None


class AnalysisDetail(AnalysisCreated):
    plan_id: UUID
    plan_hash: Digest
    mode_id: TeamId
    mode_version: Revision
    selection_version: int
    state: Literal["draft", "ready", "processing", "awaiting_review", "published", "cancelled", "blocked", "failed"]
    cancelled_at: datetime | None
    paused: bool = False
    next_step: str | None
    steps: list[AnalysisStepReceipt]


class AnalysisCancellation(Output):
    id: UUID
    state: Literal["cancelled"]
    cancelled_at: datetime


class AnalysisPauseInput(EvidenceModel):
    paused: bool
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500, pattern=r"^[^\x00]+$")]


class AnalysisPauseState(Output):
    id: UUID
    paused: bool
    reason: str
    changed_at: datetime


ConclusionId = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{0,63}[.](observation|draft)$")]
ReviewDecision = Literal["approve", "reject"]


class AnalysisDecisionInput(EvidenceModel):
    decision: ReviewDecision
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500, pattern=r"^[^\x00]+$")]


class AnalysisDecision(Output):
    conclusion_id: ConclusionId
    actor_id: UUID
    decision: ReviewDecision
    reason: str
    decided_at: datetime


class AnalysisProvenance(Output):
    tool: ToolId
    mode_id: TeamId
    mode_version: Revision
    policy_version: str | None = None
    prompt_version: str | None = None
    model: ModelVersion | None = None


class AnalysisConclusion(Output):
    id: ConclusionId
    status: Literal["observed", "missing", "inconclusive"]
    citations: list[Digest]
    observation: ControlObservation | None
    triage: EventTriage | None = None
    coverage: CoverageMatrix | None = None
    code_review: CodeReviewDraft | None = None
    exposure: list[RedExposureObservation] | None = None
    learning_cards: list[LearningCard] | None = None
    remediations: list[RemediationRecord] | None = None
    continuity: list[ContinuityRecord] | None = None
    risk_brief: RiskBrief | None = None
    provenance: AnalysisProvenance


class AnalysisPublication(Output):
    analysis_id: UUID
    actor_id: UUID
    report_digest: Digest
    published_at: datetime


class AnalysisReview(Output):
    analysis_id: UUID
    author_id: UUID
    snapshot_digest: Digest
    conclusions: list[AnalysisConclusion]
    decisions: list[AnalysisDecision]
    publication: AnalysisPublication | None = None


def analysis_routes(auth: RequestAuth, store: PostgresAuthStore, cipher: DocumentCipher,
                    inference: Inference | None = None) -> APIRouter:
    router = APIRouter(prefix="/api/v1/projects/{project_id}/analyses")
    Caller = Annotated[RequestIdentity, Depends(auth.identity)]

    @router.post("", status_code=201, response_model=AnalysisCreated)
    def create_analysis(identity: Caller, org_id: UUID, project_id: UUID, body: AnalysisDraft,
                        idempotency_key: IdempotencyKey = None) -> dict:
        with store.project(identity.user_id, org_id, project_id, Action.REQUEST_EVIDENCE) as (connection, caller):
            row = create_draft(connection, caller, cipher, body, required_idempotency_key(idempotency_key))
        return {name: row[name] for name in AnalysisCreated.model_fields}

    @router.get("/{analysis_id}", response_model=AnalysisDetail)
    def read_analysis(identity: Caller, org_id: UUID, project_id: UUID, analysis_id: UUID) -> dict:
        return PostgresDispatch(store, cipher, org_id, project_id, identity.user_id).detail(analysis_id)

    @router.post("/{analysis_id}/steps/{step_id}", response_model=AnalysisStepReceipt)
    def advance_analysis(identity: Caller, org_id: UUID, project_id: UUID, analysis_id: UUID, step_id: str,
                         body: AnalysisAdvance, idempotency_key: IdempotencyKey = None) -> dict:
        dispatch = PostgresDispatch(store, cipher, org_id, project_id, identity.user_id)
        key = required_idempotency_key(idempotency_key)
        if body.strategy == "deterministic":
            return dispatch_step(dispatch, DETERMINISTIC, analysis_id, step_id, key)
        work = dispatch.start(analysis_id, step_id, key, frozenset(DETERMINISTIC), assisted=True,
                              inference_available=inference is not None)
        if isinstance(work, dict):
            return work
        proposal = generate_proposal(work.prepared, *inference) if isinstance(work, AssistedWork) and inference else None
        output = review_scope(work.inputs)
        return dispatch.finish(analysis_id, step_id, key, work.reservation_id, output=output, failure=None,
                               proposal=proposal)

    @router.put("/{analysis_id}/cancellation", response_model=AnalysisCancellation)
    def cancel_analysis(identity: Caller, org_id: UUID, project_id: UUID, analysis_id: UUID) -> dict:
        return PostgresDispatch(store, cipher, org_id, project_id, identity.user_id).cancel(analysis_id)

    @router.put("/{analysis_id}/pause", response_model=AnalysisPauseState)
    def pause_analysis(identity: Caller, org_id: UUID, project_id: UUID, analysis_id: UUID,
                       body: AnalysisPauseInput) -> dict:
        return PostgresDispatch(store, cipher, org_id, project_id, identity.user_id).pause(
            analysis_id, paused=body.paused, reason=body.reason
        )

    @router.get("/{analysis_id}/review", response_model=AnalysisReview)
    def review_analysis(identity: Caller, org_id: UUID, project_id: UUID, analysis_id: UUID) -> dict:
        with store.project(identity.user_id, org_id, project_id, Action.PUBLISH_ANALYSIS,
                           guard_membership=True) as (connection, caller):
            item = analysis_reviews.review(connection, caller, cipher, analysis_id)
        return {key: item[key] for key in AnalysisReview.model_fields}

    @router.put("/{analysis_id}/review/decisions/{conclusion_id}", response_model=AnalysisDecision)
    def decide_analysis(identity: Caller, org_id: UUID, project_id: UUID, analysis_id: UUID,
                        conclusion_id: ConclusionId, body: AnalysisDecisionInput) -> dict:
        with store.project(identity.user_id, org_id, project_id, Action.PUBLISH_ANALYSIS,
                           guard_membership=True) as (connection, caller):
            return analysis_reviews.decide(connection, caller, cipher, analysis_id, conclusion_id, body.decision, body.reason)

    @router.put("/{analysis_id}/publication", response_model=AnalysisPublication)
    def publish_analysis(identity: Caller, org_id: UUID, project_id: UUID, analysis_id: UUID) -> dict:
        with store.project(identity.user_id, org_id, project_id, Action.PUBLISH_ANALYSIS,
                           guard_membership=True) as (connection, caller):
            return analysis_reviews.publish(connection, caller, cipher, analysis_id)

    @router.get("/{analysis_id}/publication/report", response_class=HTMLResponse)
    def download_analysis(identity: Caller, org_id: UUID, project_id: UUID, analysis_id: UUID) -> HTMLResponse:
        with store.project(identity.user_id, org_id, project_id, Action.READ, guard_membership=True) as (connection, caller):
            report, digest = analysis_reviews.read_report(connection, caller, cipher, analysis_id)
        return HTMLResponse(report, headers={
            **AUTH_HEADERS, "Content-Disposition": f'attachment; filename="analysis-{analysis_id}.html"',
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
            "X-Content-Type-Options": "nosniff", "ETag": f'"{digest}"',
        })

    return router
