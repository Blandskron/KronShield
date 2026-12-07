"""GREEN Team defensive artifacts REST routes (draft-only until 4-eyes approval, no auto-deploy) (EVO-C6-02)."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, StringConstraints

from kronshield.adapters.api.auth import AUTH_HEADERS, RequestAuth, RequestIdentity
from kronshield.adapters.api.contract import Output
from kronshield.application.access import AccessError, Action
from kronshield.application.green_synthesizer import (
    ArtifactKind,
    ArtifactStatus,
    DefensiveArtifactInvalid,
    DefensiveArtifactRequest,
    synthesize_defensive_artifact,
)
from kronshield.infra import audit_log
from kronshield.infra import defensive_artifacts as artifact_store
from kronshield.infra.auth_store import PostgresAuthStore


class DefensiveDecisionInput(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    decision: Literal["approved", "rejected"]
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500, pattern=r"^[^\x00]+$")]


class DefensiveArtifactOutput(Output):
    id: UUID
    artifact_kind: ArtifactKind
    version: int
    status: ArtifactStatus
    title: str
    content: str
    content_sha256: str
    evidence_digests: list[str]
    justification: str
    confidence: float
    limitations: list[str]
    mitre_d3fend_ids: list[str]
    generator_mode: Literal["deterministic", "assisted"]
    validation_report: dict
    actor_id: UUID
    reviewer_id: UUID | None = None
    decision_reason: str | None = None
    created_at: datetime
    updated_at: datetime


class DefensiveArtifactList(Output):
    items: list[DefensiveArtifactOutput]


def defensive_artifact_routes(auth: RequestAuth, store: PostgresAuthStore) -> APIRouter:
    router = APIRouter(prefix="/api/v1/projects/{project_id}/defensive-artifacts")
    Caller = Annotated[RequestIdentity, Depends(auth.identity)]

    @router.get("", response_model=DefensiveArtifactList)
    def list_defensive_artifacts(
        identity: Caller,
        org_id: UUID,
        project_id: UUID,
        status: ArtifactStatus | None = None,
        artifact_kind: ArtifactKind | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> dict:
        with store.project(identity.user_id, org_id, project_id, Action.READ) as (connection, _):
            items = artifact_store.list_artifacts(
                connection,
                org_id=org_id,
                project_id=project_id,
                status=status,
                artifact_kind=artifact_kind,
                limit=limit,
            )
            return {"items": items}

    @router.post("", status_code=201, response_model=DefensiveArtifactOutput)
    def synthesize_artifact(
        identity: Caller,
        org_id: UUID,
        project_id: UUID,
        body: DefensiveArtifactRequest,
    ) -> dict:
        try:
            draft = synthesize_defensive_artifact(body)
        except DefensiveArtifactInvalid:
            raise AccessError(422, "defensive_artifact_validation_failed") from None
        with store.project(identity.user_id, org_id, project_id, Action.REQUEST_EVIDENCE) as (connection, _):
            return artifact_store.create_draft(
                connection,
                org_id=org_id,
                project_id=project_id,
                actor_id=identity.user_id,
                draft=draft,
            )

    @router.put("/{artifact_id}/decision", response_model=DefensiveArtifactOutput)
    def decide_defensive_artifact(
        identity: Caller,
        org_id: UUID,
        project_id: UUID,
        artifact_id: UUID,
        body: DefensiveDecisionInput,
    ) -> dict:
        with store.project(identity.user_id, org_id, project_id, Action.PUBLISH_ANALYSIS) as (connection, _):
            updated = artifact_store.decide_artifact(
                connection,
                org_id=org_id,
                project_id=project_id,
                artifact_id=artifact_id,
                reviewer_id=identity.user_id,
                decision=body.decision,
                reason=body.reason,
            )
            audit_log.record_audit_event(
                connection,
                org_id=org_id,
                actor_id=identity.user_id,
                event_type=f"green_artifact.{body.decision}",
                resource_type="defensive_artifact",
                resource_id=str(artifact_id),
                metadata={"artifact_kind": updated["artifact_kind"], "sha256": updated["content_sha256"]},
            )
            return updated

    @router.get("/{artifact_id}/export", response_class=PlainTextResponse)
    def export_defensive_artifact(
        identity: Caller,
        org_id: UUID,
        project_id: UUID,
        artifact_id: UUID,
    ) -> PlainTextResponse:
        with store.project(identity.user_id, org_id, project_id, Action.READ) as (connection, _):
            artifact = artifact_store.export_approved_artifact(
                connection, org_id=org_id, project_id=project_id, artifact_id=artifact_id
            )
        ext = {"sigma_rule": "yml", "waf_secrule": "conf", "nginx_config": "conf", "hardening_policy": "yml"}[
            artifact["artifact_kind"]
        ]
        return PlainTextResponse(
            artifact["content"],
            headers={
                **AUTH_HEADERS,
                "Content-Disposition": f'attachment; filename="green-{artifact_id}.{ext}"',
                "X-Content-Type-Options": "nosniff",
                "ETag": f'"{artifact["content_sha256"]}"',
            },
        )

    return router
