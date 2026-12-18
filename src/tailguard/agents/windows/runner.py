from __future__ import annotations

import logging
import socket
import time
from typing import Any

from tailguard.agents.windows.eventlog import SECURITY_EVENT_IDS, WindowsEventLogPoller
from tailguard.agents.windows.ports import WindowsPortMonitor
from tailguard.common.config import PROJECT_ROOT, Settings
from tailguard.common.network import SocApiClient, detect_tailscale_ip

logger = logging.getLogger("tailguard.windows.runner")


class WindowsAgent:
    """Lightweight Windows endpoint sensor for listening ports & Event Logs."""

    def __init__(self, settings: Settings, init_baseline: bool = False) -> None:
        self.settings = settings
        self.host = socket.gethostname()
        self.tailscale_ip = detect_tailscale_ip()
        self.api = SocApiClient(settings.soc_core_url, settings.api_key)
        self.port_monitor = WindowsPortMonitor(
            host=self.host,
            baseline_path=PROJECT_ROOT / "data" / "port_baseline_windows.json",
            init_baseline=init_baseline,
        )
        self.eventlog_poller = WindowsEventLogPoller(host=self.host)

    def run(self) -> None:
        logger.info(
            "Starting TailGuard Windows Agent on %s (Tailscale IP: %s)",
            self.host,
            self.tailscale_ip or "unknown",
        )
        tick = 0
        while True:
            batch: list[dict[str, Any]] = []
            batch.extend(self.port_monitor.poll())
            batch.extend(self.eventlog_poller.poll_channel("Security", SECURITY_EVENT_IDS))
            batch.extend(
                self.eventlog_poller.poll_channel("Microsoft-Windows-PowerShell/Operational", (4104,))
            )
            if batch:
                try:
                    self.api.send_events(batch)
                except Exception as exc:
                    logger.warning("Could not reach SOC Core: %s", exc)
            if tick % 2 == 0:
                try:
                    self.api.send_heartbeat(
                        node_id="win-main-agent",
                        node_role="sensor",
                        host=self.host,
                        tailscale_ip=self.tailscale_ip,
                        meta={"security_log_access": self.eventlog_poller.security_channel_allowed},
                    )
                except Exception:
                    pass
            tick += 1
            time.sleep(15)
