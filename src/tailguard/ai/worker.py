from __future__ import annotations

import logging
import socket
import time

import httpx

from tailguard.ai.client import LlmClient
from tailguard.common.config import Settings
from tailguard.common.network import SocApiClient, detect_tailscale_ip

logger = logging.getLogger("tailguard.ai.worker")


class AiTriageWorker:
    """Polls SOC Core over Tailscale and triages pending tickets using local Gemma 4 12B."""

    def __init__(self, settings: Settings, worker_id: str = "main-pc-gemma4-worker") -> None:
        self.settings = settings
        self.worker_id = worker_id
        self.host = socket.gethostname()
        self.tailscale_ip = detect_tailscale_ip()
        self.api = SocApiClient(settings.soc_core_url, settings.api_key)
        self.llm = LlmClient(
            base_url=settings.llm_base_url,
            model=settings.llm_model,
            timeout_seconds=settings.llm_timeout_seconds,
        )

    def process_one(self) -> bool:
        ticket = self.api.claim_ticket(
            worker_id=self.worker_id,
            host=self.host,
            tailscale_ip=self.tailscale_ip,
            model=self.settings.llm_model,
        )
        if not ticket:
            return False

        ticket_id = int(ticket["id"])
        ticket_uid = ticket["ticket_uid"]
        logger.info(
            "Claimed %s [%s] (%s) — calling %s...",
            ticket_uid,
            ticket["severity"],
            ticket["rule_id"],
            self.settings.llm_model,
        )
        try:
            result, latency_ms = self.llm.analyze_ticket(ticket)
            self.api.complete_ticket(
                ticket_id=ticket_id,
                model_name=self.settings.llm_model,
                latency_ms=latency_ms,
                result=result,
            )
            logger.info(
                "Completed %s in %d ms | Summary: %s",
                ticket_uid,
                latency_ms,
                result.summary_vi[:120],
            )
        except Exception as exc:
            logger.error("Failed triaging %s: %s", ticket_uid, exc)
            try:
                self.api.fail_ticket(ticket_id, str(exc))
            except Exception:
                pass
        return True

    def run_batch(self, max_tickets: int) -> int:
        processed = 0
        while processed < max_tickets:
            if not self.process_one():
                break
            processed += 1
        logger.info("Finished batch mode: processed=%d ticket(s).", processed)
        return processed

    def run_forever(self, poll_interval: float = 3.0) -> None:
        logger.info(
            "TailGuard AI Worker started | SOC Core=%s | LLM=%s (%s) | Tailscale=%s",
            self.settings.soc_core_url,
            self.settings.llm_base_url,
            self.settings.llm_model,
            self.tailscale_ip or "unknown",
        )
        while True:
            try:
                if not self.process_one():
                    time.sleep(poll_interval)
            except httpx.ConnectError as exc:
                logger.warning("Connection error (retrying in 5s): %s", exc)
                time.sleep(5.0)
            except Exception as exc:
                logger.warning("Worker loop error (retrying in 5s): %s", exc)
                time.sleep(5.0)
