from __future__ import annotations

import re
from typing import Any

from tailguard.common.schemas import NormalizedEvent


def decode_auditd_hex(hex_value: str) -> str:
    """Decode Linux auditd hex-encoded proctitle (null-byte separated) into readable text."""
    cleaned = hex_value.strip()
    if not cleaned or len(cleaned) % 2 != 0:
        return hex_value
    if not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        return hex_value
    try:
        raw_bytes = bytes.fromhex(cleaned)
        parts = [p for p in raw_bytes.split(b"\x00") if p]
        return " ".join(p.decode("utf-8", errors="replace") for p in parts)
    except ValueError:
        return hex_value


def extract_field(event: NormalizedEvent, path: str) -> Any:
    """Resolve dot-notation paths like 'source', 'raw_log', or 'fields.dst_port'."""
    if path in {"timestamp", "host", "os_type", "source", "event_type", "raw_log"}:
        return getattr(event, path)
    if path.startswith("fields."):
        current: Any = event.fields
        for part in path.split(".")[1:]:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None
        return current
    return event.fields.get(path)
