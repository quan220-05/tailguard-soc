from __future__ import annotations

import logging
import subprocess
import xml.etree.ElementTree as ET
from typing import Any

from tailguard.common.schemas import utc_now_iso

logger = logging.getLogger("tailguard.windows.eventlog")
SECURITY_EVENT_IDS = (4625, 4720, 4732, 4688)


def parse_wevtutil_xml_events(
    xml_blob: str, host: str, channel: str
) -> tuple[list[dict[str, Any]], int]:
    events: list[dict[str, Any]] = []
    max_record_id = 0
    if not xml_blob.strip():
        return events, max_record_id

    try:
        root = ET.fromstring(f"<Events>{xml_blob}</Events>")
    except ET.ParseError:
        return events, max_record_id

    for ev_el in root:
        ns = ev_el.tag.split("}")[0] + "}" if ev_el.tag.startswith("{") else ""
        sys_el = ev_el.find(f"{ns}System")
        if sys_el is None:
            continue

        eid_el = sys_el.find(f"{ns}EventID")
        rec_el = sys_el.find(f"{ns}EventRecordID")
        event_id = int(eid_el.text) if eid_el is not None and eid_el.text else 0
        record_id = int(rec_el.text) if rec_el is not None and rec_el.text else 0
        max_record_id = max(max_record_id, record_id)

        data_fields: dict[str, Any] = {"event_id": event_id, "record_id": record_id}
        ev_data = ev_el.find(f"{ns}EventData")
        if ev_data is not None:
            for item in ev_data.findall(f"{ns}Data"):
                name = item.attrib.get("Name")
                if name and item.text:
                    data_fields[name] = item.text

        raw_summary = (
            f"WinEvent Channel={channel} EventID={event_id} RecordID={record_id} "
            + " ".join(f"{k}={v}" for k, v in data_fields.items() if k not in {"event_id", "record_id"})
        )

        event_type = "win_security"
        if event_id == 4625:
            event_type = "win_auth_failure"
            data_fields["src_ip"] = data_fields.get("IpAddress", "unknown")
            data_fields["user"] = data_fields.get("TargetUserName", "unknown")
        elif event_id in {4720, 4732}:
            event_type = "win_priv_change"
            data_fields["target_user"] = (
                data_fields.get("MemberName") or data_fields.get("TargetUserName") or "unknown"
            )
        elif event_id == 4688:
            event_type = "win_process_create"
            data_fields["user"] = data_fields.get("SubjectUserName", "unknown")
        elif event_id == 4104:
            event_type = "win_powershell"
            data_fields["user"] = data_fields.get("UserId", "unknown")

        events.append(
            {
                "timestamp": utc_now_iso(),
                "host": host,
                "os_type": "windows",
                "source": "win_eventlog",
                "event_type": event_type,
                "raw_log": raw_summary[:1800],
                "fields": data_fields,
            }
        )
    return events, max_record_id


class WindowsEventLogPoller:
    def __init__(self, host: str) -> None:
        self.host = host
        self._last_record_ids: dict[str, int] = {}
        self.security_channel_allowed = True

    def poll_channel(self, channel: str, event_ids: tuple[int, ...]) -> list[dict[str, Any]]:
        if channel == "Security" and not self.security_channel_allowed:
            return []

        id_expr = " or ".join(f"EventID={eid}" for eid in event_ids)
        last_rec = self._last_record_ids.get(channel, 0)
        query = (
            f"*[System[({id_expr}) and EventRecordID>{last_rec}]]"
            if last_rec > 0
            else f"*[System[({id_expr})]]"
        )
        cmd = ["wevtutil", "qe", channel, f"/q:{query}", "/f:xml", "/rd:true", "/c:15"]
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8
            )
        except Exception:
            return []

        if proc.returncode != 0:
            if channel == "Security" and "denied" in (proc.stderr or "").lower():
                self.security_channel_allowed = False
                logger.warning(
                    "Windows Security Event Log requires Administrator privileges. "
                    "Continuing with TCP Port Watcher + PowerShell Operational logs."
                )
            return []

        events, max_rec = parse_wevtutil_xml_events(proc.stdout, self.host, channel)
        if last_rec == 0:
            self._last_record_ids[channel] = max_rec or 1
            return []
        if max_rec > last_rec:
            self._last_record_ids[channel] = max_rec
        return events
