from __future__ import annotations

import subprocess
from typing import Any

import httpx

from tailguard.common.schemas import AiTriageResult, NormalizedEvent


def detect_tailscale_ip() -> str:
    """Return this node's Tailscale IPv4 address if Tailscale CLI is installed."""
    candidates = [
        ["tailscale", "ip", "-4"],
        [r"C:\Program Files\Tailscale\tailscale.exe", "ip", "-4"],
    ]
    for cmd in candidates:
        try:
            out = subprocess.check_output(
                cmd, text=True, encoding="utf-8", errors="replace", timeout=3, stderr=subprocess.DEVNULL
            ).strip()
            if out:
                return out.splitlines()[0]
        except Exception:
            continue
    return ""


class SocApiClient:
    """Authenticated HTTP client for talking to TailGuard-SOC Core over Tailscale/localhost."""

    def __init__(self, base_url: str, api_key: str, timeout: float = 15.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.headers = {"X-SOC-API-Key": api_key}
        self.timeout = timeout

    def send_events(self, events: list[NormalizedEvent] | list[dict[str, Any]]) -> dict[str, Any]:
        payload = [
            ev.model_dump() if isinstance(ev, NormalizedEvent) else ev for ev in events
        ]
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.base_url}/api/v1/events", json=payload, headers=self.headers
            )
            resp.raise_for_status()
            return resp.json()

    async def send_events_async(
        self, client: httpx.AsyncClient, events: list[NormalizedEvent] | list[dict[str, Any]]
    ) -> dict[str, Any]:
        payload = [
            ev.model_dump() if isinstance(ev, NormalizedEvent) else ev for ev in events
        ]
        resp = await client.post(
            f"{self.base_url}/api/v1/events", json=payload, headers=self.headers
        )
        resp.raise_for_status()
        return resp.json()

    def send_heartbeat(
        self, node_id: str, node_role: str, host: str, tailscale_ip: str = "", meta: dict[str, Any] | None = None
    ) -> None:
        with httpx.Client(timeout=self.timeout) as client:
            client.post(
                f"{self.base_url}/api/v1/heartbeat",
                json={
                    "node_id": node_id,
                    "node_role": node_role,
                    "host": host,
                    "tailscale_ip": tailscale_ip,
                    "meta": meta or {},
                },
                headers=self.headers,
            )

    async def send_heartbeat_async(
        self,
        client: httpx.AsyncClient,
        node_id: str,
        node_role: str,
        host: str,
        tailscale_ip: str = "",
        meta: dict[str, Any] | None = None,
    ) -> None:
        await client.post(
            f"{self.base_url}/api/v1/heartbeat",
            json={
                "node_id": node_id,
                "node_role": node_role,
                "host": host,
                "tailscale_ip": tailscale_ip,
                "meta": meta or {},
            },
            headers=self.headers,
        )

    def claim_ticket(
        self, worker_id: str, host: str, tailscale_ip: str, model: str
    ) -> dict[str, Any] | None:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.base_url}/api/v1/ai/claim",
                json={
                    "worker_id": worker_id,
                    "host": host,
                    "tailscale_ip": tailscale_ip,
                    "model": model,
                },
                headers=self.headers,
            )
            resp.raise_for_status()
            return resp.json().get("ticket")

    def complete_ticket(
        self, ticket_id: int, model_name: str, latency_ms: int, result: AiTriageResult
    ) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(
                f"{self.base_url}/api/v1/ai/complete",
                json={
                    "ticket_id": ticket_id,
                    "model_name": model_name,
                    "latency_ms": latency_ms,
                    "result": result.model_dump(),
                },
                headers=self.headers,
            )
            resp.raise_for_status()
            return resp.json()

    def fail_ticket(self, ticket_id: int, error: str) -> None:
        with httpx.Client(timeout=self.timeout) as client:
            client.post(
                f"{self.base_url}/api/v1/ai/fail",
                json={"ticket_id": ticket_id, "error": error},
                headers=self.headers,
            )
