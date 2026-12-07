"""War Room real-time observability REST & SSE routes (EVO-C4-01)."""

from datetime import datetime
import json
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query
from fastapi.responses import StreamingResponse

from kronshield.adapters.api.auth import AUTH_HEADERS, RequestAuth, RequestIdentity
from kronshield.adapters.api.contract import Output
from kronshield.application.access import Action
from kronshield.infra import engagements as engagement_store
from kronshield.infra import war_room as war_room_store
from kronshield.infra.auth_store import PostgresAuthStore

Specialty = Literal[
    "white", "red", "blue", "purple", "yellow", "orange", "green", "black", "gold", "rainbow", "system"
]
WarRoomStatus = Literal[
    "queued", "running", "paused", "awaiting_review", "approved",
    "rejected", "blocked", "cancelled", "completed", "failed",
]


class WarRoomEventOutput(Output):
    seq: int
    id: UUID
    correlation_id: UUID
    analysis_id: UUID | None = None
    specialty: Specialty
    event_type: str
    status: WarRoomStatus
    actor_id: UUID | None = None
    payload_json: dict
    occurred_at: datetime


class WarRoomEventList(Output):
    items: list[WarRoomEventOutput]
    last_seq: int
    halted: bool = False


def war_room_routes(auth: RequestAuth, store: PostgresAuthStore) -> APIRouter:
    router = APIRouter(prefix="/api/v1/projects/{project_id}/war-room")
    Caller = Annotated[RequestIdentity, Depends(auth.identity)]

    @router.get("/events", response_model=WarRoomEventList)
    def list_events(
        identity: Caller,
        org_id: UUID,
        project_id: UUID,
        after_seq: Annotated[int, Query(ge=0)] = 0,
        specialty: Specialty | None = None,
        status: WarRoomStatus | None = None,
        correlation_id: UUID | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> dict:
        with store.project(identity.user_id, org_id, project_id, Action.READ) as (connection, _):
            org_halted = engagement_store.organization_stop(connection, org_id)["enabled"]
            proj_halted = engagement_store.project_stop(connection, project_id)["enabled"]
            events = war_room_store.list_war_room_events(
                connection,
                org_id=org_id,
                project_id=project_id,
                after_seq=after_seq,
                specialty=specialty,
                status=status,
                correlation_id=correlation_id,
                limit=limit,
            )
            last_seq = int(events[-1]["seq"]) if events else after_seq
            return {"items": events, "last_seq": last_seq, "halted": bool(org_halted or proj_halted)}

    @router.get("/stream")
    def stream_events(
        identity: Caller,
        org_id: UUID,
        project_id: UUID,
        after_seq: Annotated[int, Query(ge=0)] = 0,
        last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
    ) -> StreamingResponse:
        cursor = after_seq
        if last_event_id is not None and last_event_id.isdigit():
            cursor = max(cursor, int(last_event_id))

        with store.project(identity.user_id, org_id, project_id, Action.READ) as (connection, _):
            org_halted = engagement_store.organization_stop(connection, org_id)["enabled"]
            proj_halted = engagement_store.project_stop(connection, project_id)["enabled"]
            events = war_room_store.list_war_room_events(
                connection,
                org_id=org_id,
                project_id=project_id,
                after_seq=cursor,
                limit=100,
            )

        def generate():
            if org_halted or proj_halted:
                reason = "organization_kill_switch" if org_halted else "project_kill_switch"
                yield f"event: control_revoked\ndata: {json.dumps({'reason': reason})}\n\n"
                return
            for item in events:
                yield war_room_store.format_sse_event(item)
            yield ": heartbeat\n\n"

        return StreamingResponse(
            generate(),
            media_type="text/event-stream",
            headers={
                **AUTH_HEADERS,
                "X-Accel-Buffering": "no",
            },
        )

    return router
