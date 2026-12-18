from __future__ import annotations

import hmac
import logging
import socket
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from tailguard.common.config import Settings, load_settings
from tailguard.common.schemas import (
    AiClaimRequest,
    AiClaimResponse,
    AiCompleteRequest,
    AiFailRequest,
    EventIngestResponse,
    HeartbeatRequest,
    NormalizedEvent,
    TicketDetail,
    TicketPatchRequest,
    TicketSummary,
)
from tailguard.core.notifier import send_ticket_notification
from tailguard.core.service import IngestService
from tailguard.core.storage import TicketRepository
from tailguard.detection.engine import RuleEngine
from tailguard.detection.simulator import build_demo_events

logger = logging.getLogger("tailguard.api")
WEB_DIR = Path(__file__).resolve().parent / "web"


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or load_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        repo = TicketRepository(cfg.db_path)
        engine = RuleEngine.from_directory(cfg.rules_dir)
        service = IngestService(repo=repo, engine=engine, settings=cfg)
        repo.prune_old_tickets(cfg.retention_days)
        service.seed_demo_if_empty()
        repo.upsert_heartbeat(
            HeartbeatRequest(
                node_id="soc-core",
                node_role="core",
                host=socket.gethostname(),
                tailscale_ip=cfg.bind_host,
                meta={"rules_loaded": len(engine.rules)},
            )
        )
        app.state.settings = cfg
        app.state.repo = repo
        app.state.rule_engine = engine
        app.state.ingest_service = service
        logger.info(
            "TailGuard-SOC Core ready | rules=%d | db=%s", len(engine.rules), cfg.db_path
        )
        try:
            yield
        finally:
            repo.close()

    app = FastAPI(title="TailGuard-SOC Core", version="1.0.0", lifespan=lifespan)

    def verify_api_key(x_soc_api_key: str | None = Header(default=None)) -> None:
        expected = app.state.settings.api_key
        if not x_soc_api_key or not hmac.compare_digest(x_soc_api_key, expected):
            raise HTTPException(status_code=401, detail="Invalid or missing X-SOC-API-Key")

    @app.get("/api/v1/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "rules_loaded": len(app.state.rule_engine.rules),
            "db_path": str(app.state.settings.db_path),
        }

    @app.get("/api/v1/stats")
    def stats() -> dict[str, Any]:
        data = app.state.repo.get_stats()
        data["rules_loaded"] = len(app.state.rule_engine.rules)
        return data

    @app.post("/api/v1/heartbeat", dependencies=[Depends(verify_api_key)])
    def heartbeat(payload: HeartbeatRequest) -> dict[str, str]:
        app.state.repo.upsert_heartbeat(payload)
        return {"status": "ok"}

    @app.post(
        "/api/v1/events",
        response_model=EventIngestResponse,
        dependencies=[Depends(verify_api_key)],
    )
    async def ingest_events(
        payload: NormalizedEvent | list[NormalizedEvent],
        background_tasks: BackgroundTasks,
    ) -> EventIngestResponse:
        events = payload if isinstance(payload, list) else [payload]
        response, new_tickets = app.state.ingest_service.process_events(events)
        for ticket in new_tickets:
            background_tasks.add_task(
                send_ticket_notification, app.state.settings, ticket, False
            )
        return response

    @app.post(
        "/api/v1/demo/simulate",
        response_model=EventIngestResponse,
        dependencies=[Depends(verify_api_key)],
    )
    async def simulate_demo_events(
        background_tasks: BackgroundTasks,
    ) -> EventIngestResponse:
        response, new_tickets = app.state.ingest_service.process_events(build_demo_events())
        for ticket in new_tickets:
            background_tasks.add_task(
                send_ticket_notification, app.state.settings, ticket, False
            )
        return response

    @app.get("/api/v1/tickets", response_model=list[TicketSummary])
    def list_tickets(
        severity: str | None = Query(default=None),
        status: str | None = Query(default=None),
        ai_status: str | None = Query(default=None),
        q: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> list[TicketSummary]:
        return app.state.repo.list_tickets(
            severity=severity,
            status=status,
            ai_status=ai_status,
            search=q,
            limit=limit,
            offset=offset,
        )

    @app.get("/api/v1/tickets/{ticket_id}", response_model=TicketDetail)
    def get_ticket(ticket_id: int) -> TicketDetail:
        ticket = app.state.repo.get_ticket(ticket_id)
        if ticket is None:
            raise HTTPException(status_code=404, detail="Ticket not found")
        return ticket

    @app.patch(
        "/api/v1/tickets/{ticket_id}",
        response_model=TicketDetail,
        dependencies=[Depends(verify_api_key)],
    )
    def patch_ticket(ticket_id: int, payload: TicketPatchRequest) -> TicketDetail:
        ticket = app.state.repo.get_ticket(ticket_id)
        if ticket is None:
            raise HTTPException(status_code=404, detail="Ticket not found")
        if payload.status is not None:
            ticket = app.state.repo.update_ticket_status(ticket_id, payload.status)
        if payload.requeue_ai:
            ticket = app.state.repo.requeue_ai_triage(ticket_id)
        assert ticket is not None
        return ticket

    @app.post(
        "/api/v1/ai/claim",
        response_model=AiClaimResponse,
        dependencies=[Depends(verify_api_key)],
    )
    def claim_ai_ticket(payload: AiClaimRequest) -> AiClaimResponse:
        app.state.repo.upsert_heartbeat(
            HeartbeatRequest(
                node_id=payload.worker_id,
                node_role="ai_worker",
                host=payload.host,
                tailscale_ip=payload.tailscale_ip,
                meta={"model": payload.model},
            )
        )
        return AiClaimResponse(ticket=app.state.repo.claim_next_pending_ticket())

    @app.post(
        "/api/v1/ai/complete",
        response_model=TicketDetail,
        dependencies=[Depends(verify_api_key)],
    )
    async def complete_ai_ticket(
        payload: AiCompleteRequest, background_tasks: BackgroundTasks
    ) -> TicketDetail:
        ticket = app.state.repo.complete_ai_triage(
            ticket_id=payload.ticket_id,
            result=payload.result,
            model_name=payload.model_name,
            latency_ms=payload.latency_ms,
        )
        if ticket is None:
            raise HTTPException(status_code=404, detail="Ticket not found")
        background_tasks.add_task(
            send_ticket_notification, app.state.settings, ticket, True
        )
        return ticket

    @app.post("/api/v1/ai/fail", dependencies=[Depends(verify_api_key)])
    def fail_ai_ticket(payload: AiFailRequest) -> dict[str, str]:
        ticket = app.state.repo.fail_ai_triage(payload.ticket_id, payload.error)
        if ticket is None:
            raise HTTPException(status_code=404, detail="Ticket not found")
        return {"status": "recorded"}

    if WEB_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

        @app.get("/", include_in_schema=False)
        def index() -> FileResponse:
            return FileResponse(str(WEB_DIR / "index.html"))

    return app
