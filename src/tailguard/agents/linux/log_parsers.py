from __future__ import annotations

import re
from typing import Any

from tailguard.common.schemas import utc_now_iso
from tailguard.detection.decoders import decode_auditd_hex

PROCTITLE_RE = re.compile(r"proctitle=([0-9a-fA-F]+)")


def parse_auth_log_line(host: str, line: str) -> dict[str, Any] | None:
    stripped = line.strip()
    if not stripped:
        return None
    low = stripped.lower()

    if "sudo:" in low and (
        "authentication failure" in low
        or "not in sudoers" in low
        or "incorrect password" in low
    ):
        user_match = re.search(r"sudo:\s+(\S+)\s+:", stripped) or re.search(r"user=(\S+)", stripped)
        return {
            "timestamp": utc_now_iso(),
            "host": host,
            "os_type": "linux",
            "source": "auth_log",
            "event_type": "sudo_auth_failure",
            "raw_log": stripped,
            "fields": {"user": user_match.group(1) if user_match else "unknown"},
        }

    if "sshd" in low and ("failed password" in low or "invalid user" in low):
        ip_match = re.search(r"from\s+(\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]+)", stripped)
        user_match = re.search(r"for\s+(?:invalid user\s+)?(\S+)", stripped)
        return {
            "timestamp": utc_now_iso(),
            "host": host,
            "os_type": "linux",
            "source": "auth_log",
            "event_type": "ssh_auth_failure",
            "raw_log": stripped,
            "fields": {
                "src_ip": ip_match.group(1) if ip_match else "unknown",
                "user": user_match.group(1) if user_match else "unknown",
            },
        }

    if any(
        tok in low
        for tok in ("usermod", "gpasswd", "added to group", "chmod +s", "chmod u+s", "/etc/sudoers")
    ):
        user_match = re.search(r"(?:user|for)\s+['\"]?([a-zA-Z0-9_.-]+)['\"]?", stripped)
        return {
            "timestamp": utc_now_iso(),
            "host": host,
            "os_type": "linux",
            "source": "auth_log",
            "event_type": "privilege_escalation",
            "raw_log": stripped,
            "fields": {"target_user": user_match.group(1) if user_match else "unknown"},
        }
    return None


def parse_auditd_line(host: str, line: str) -> dict[str, Any] | None:
    stripped = line.strip()
    if not stripped:
        return None
    m = PROCTITLE_RE.search(stripped)
    decoded = decode_auditd_hex(m.group(1)) if m else ""
    combined = f"{stripped} {decoded}".lower()
    if not any(
        k in combined
        for k in ("chmod", "+s", "sudoers", "/etc/passwd", "/etc/shadow", "usermod", "gpasswd")
    ):
        return None
    fields: dict[str, Any] = {}
    if decoded:
        fields["decoded_cmdline"] = decoded
    for key in ("uid", "euid", "comm", "exe"):
        km = re.search(rf'\b{key}=(?:"([^"]+)"|(\S+))', stripped)
        if km:
            fields[key] = km.group(1) or km.group(2)
    return {
        "timestamp": utc_now_iso(),
        "host": host,
        "os_type": "linux",
        "source": "auditd",
        "event_type": "privilege_escalation",
        "raw_log": stripped,
        "fields": fields,
    }
