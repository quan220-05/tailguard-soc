from __future__ import annotations

import asyncio
import logging
import socket
from pathlib import Path
from typing import Any

import httpx

from tailguard.agents.linux.file_integrity import FileIntegrityMonitor
from tailguard.agents.linux.log_parsers import parse_auditd_line, parse_auth_log_line
from tailguard.agents.linux.network_monitors import (
    ConntrackEgressMonitor,
    PortBaselineMonitor,
    start_canary_servers,
)
from tailguard.common.config import PROJECT_ROOT, Settings
from tailguard.common.network import SocApiClient, detect_tailscale_ip

logger = logging.getLogger("tailguard.linux.runner")


class LinuxNucSensor:
    """Async sensor orchestrator for Ubuntu 24.04 Intel NUC (Tailscale Exit Node)."""

    def __init__(self, settings: Settings, init_baseline: bool = False) -> None:
        self.settings = settings
        self.host = socket.gethostname()
        self.tailscale_ip = detect_tailscale_ip()
        self.api = SocApiClient(settings.soc_core_url, settings.api_key)
        self._file_offsets: dict[Path, int] = {}
        self.port_monitor = PortBaselineMonitor(
            host=self.host,
            baseline_path=PROJECT_ROOT / "data" / "port_baseline_linux.json",
            excluded_ports=settings.canary_ports,
            init_baseline=init_baseline,
        )
        self.conntrack_monitor = ConntrackEgressMonitor(
            host=self.host, self_tailscale_ip=self.tailscale_ip
        )
        self.fim_monitor = FileIntegrityMonitor(host=self.host)

    def _poll_log_file(self, path: Path, parser) -> list[dict[str, Any]]:
        if not path.exists():
            return []
        try:
            size = path.stat().st_size
            if path not in self._file_offsets or size < self._file_offsets[path]:
                self._file_offsets[path] = size
                return []
            events: list[dict[str, Any]] = []
            with path.open("r", encoding="utf-8", errors="replace") as f:
                f.seek(self._file_offsets[path])
                for line in f:
                    ev = parser(self.host, line)
                    if ev:
                        events.append(ev)
                self._file_offsets[path] = f.tell()
            return events
        except PermissionError:
            return []

    async def run(self) -> None:
        logger.info(
            "Starting TailGuard Linux NUC Sensor on %s (Tailscale IP: %s)",
            self.host,
            self.tailscale_ip or "unknown",
        )
        async with httpx.AsyncClient(timeout=10.0) as client:

            async def ship(events: list[dict[str, Any]]) -> None:
                if not events:
                    return
                try:
                    await self.api.send_events_async(client, events)
                except Exception as exc:
                    logger.warning("Could not reach SOC Core: %s", exc)

            servers = (
                await start_canary_servers(
                    self.host,
                    self.settings.canary_ports,
                    lambda ev: ship([ev]),
                )
                if self.settings.enable_canary_ports
                else []
            )
            tick = 0
            try:
                while True:
                    batch: list[dict[str, Any]] = []
                    batch.extend(self._poll_log_file(Path("/var/log/auth.log"), parse_auth_log_line))
                    batch.extend(self._poll_log_file(Path("/var/log/audit/audit.log"), parse_auditd_line))

                    if tick % 3 == 0:
                        batch.extend(self.port_monitor.poll())
                    if tick % 2 == 0:
                        batch.extend(self.conntrack_monitor.poll())
                    if tick % 6 == 0:
                        batch.extend(self.fim_monitor.poll())
                        try:
                            await self.api.send_heartbeat_async(
                                client,
                                node_id="nuc-linux-sensor",
                                node_role="sensor",
                                host=self.host,
                                tailscale_ip=self.tailscale_ip,
                                meta={"exit_node": True, "canary_ports": self.settings.canary_ports},
                            )
                        except Exception:
                            pass

                    await ship(batch)
                    tick += 1
                    await asyncio.sleep(5)
            finally:
                for srv in servers:
                    srv.close()
