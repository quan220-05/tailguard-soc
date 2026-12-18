from __future__ import annotations

import logging

from tailguard.common.config import Settings
from tailguard.common.schemas import (
    EventIngestResponse,
    NormalizedEvent,
    TicketDetail,
)
from tailguard.core.storage import TicketRepository
from tailguard.detection.engine import RuleEngine
from tailguard.detection.simulator import build_demo_events

logger = logging.getLogger("tailguard.service")


class IngestService:
    """Coordinates deterministic rule evaluation and ticket persistence."""

    def __init__(
        self, repo: TicketRepository, engine: RuleEngine, settings: Settings
    ) -> None:
        self.repo = repo
        self.engine = engine
        self.settings = settings

    def process_events(
        self, events: list[NormalizedEvent]
    ) -> tuple[EventIngestResponse, list[TicketDetail]]:
        matched_rules = 0
        tickets_created: list[str] = []
        tickets_updated: list[str] = []
        new_tickets: list[TicketDetail] = []

        for event in events:
            matches = self.engine.evaluate(event)
            matched_rules += len(matches)
            for match in matches:
                ticket, is_new = self.repo.create_or_append_ticket(
                    match.rule, event, match.dedup_key
                )
                if is_new:
                    tickets_created.append(ticket.ticket_uid)
                    new_tickets.append(ticket)
                elif ticket.ticket_uid not in tickets_updated:
                    tickets_updated.append(ticket.ticket_uid)

        response = EventIngestResponse(
            received=len(events),
            matched_rules=matched_rules,
            tickets_created=tickets_created,
            tickets_updated=tickets_updated,
        )
        return response, new_tickets

    def seed_demo_if_empty(self) -> int:
        if not self.settings.auto_seed_demo:
            return 0
        stats = self.repo.get_stats()
        if stats["total_tickets"] > 0:
            return 0
        resp, _ = self.process_events(build_demo_events())
        logger.info("Auto-seeded %d demo tickets on empty database.", len(resp.tickets_created))
        return len(resp.tickets_created)
