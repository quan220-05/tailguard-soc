from __future__ import annotations

import csv
import io
import json
import logging
import re
import subprocess
from pathlib import Path
from typing import Any

from tailguard.common.schemas import utc_now_iso

logger = logging.getLogger("tailguard.windows.ports")

NETSTAT_LISTEN_RE = re.compile(
    r"^\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING\s+(\d+)\s*$", re.IGNORECASE
)


def get_pid_process_map() -> dict[int, str]:
    mapping: dict[int, str] = {}
    try:
        out = subprocess.check_output(
            ["tasklist", "/fo", "csv", "/nh"],
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        for row in csv.reader(io.StringIO(out)):
            if len(row) >= 2 and row[1].isdigit():
                mapping[int(row[1])] = row[0]
    except Exception:
        pass
    return mapping


def parse_windows_netstat(output: str, pid_map: dict[int, str]) -> list[dict[str, Any]]:
    listeners: list[dict[str, Any]] = []
    for line in output.splitlines():
        m = NETSTAT_LISTEN_RE.match(line)
        if not m:
            continue
        raw_addr, port_str, pid_str = m.groups()
        pid = int(pid_str)
        listeners.append(
            {
                "proto": "tcp",
                "bind_addr": raw_addr.strip("[]"),
                "dst_port": int(port_str),
                "pid": pid,
                "exe": pid_map.get(pid, f"pid:{pid}"),
                "raw_line": line.strip(),
            }
        )
    return listeners


class WindowsPortMonitor:
    def __init__(self, host: str, baseline_path: Path, init_baseline: bool = False) -> None:
        self.host = host
        self.baseline_path = baseline_path
        self.init_baseline = init_baseline

    def poll(self) -> list[dict[str, Any]]:
        try:
            out = subprocess.check_output(
                ["netstat", "-ano", "-p", "tcp"],
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
        except Exception:
            return []
        current = parse_windows_netstat(out, get_pid_process_map())
        keys = {f"{x['proto']}|{x['bind_addr']}|{x['dst_port']}|{x['exe']}" for x in current}

        if self.init_baseline or not self.baseline_path.exists():
            self.baseline_path.parent.mkdir(parents=True, exist_ok=True)
            self.baseline_path.write_text(json.dumps(sorted(keys), indent=2), encoding="utf-8")
            self.init_baseline = False
            logger.info("Saved Windows port baseline (%d sockets)", len(keys))
            return []

        baseline = set(json.loads(self.baseline_path.read_text(encoding="utf-8")))
        events: list[dict[str, Any]] = []
        for item in current:
            key = f"{item['proto']}|{item['bind_addr']}|{item['dst_port']}|{item['exe']}"
            if key not in baseline:
                events.append(
                    {
                        "timestamp": utc_now_iso(),
                        "host": self.host,
                        "os_type": "windows",
                        "source": "win_port_watcher",
                        "event_type": "port_listen_new",
                        "raw_log": f"{item['raw_line']} ({item['exe']})",
                        "fields": {
                            "proto": item["proto"],
                            "bind_addr": item["bind_addr"],
                            "dst_port": item["dst_port"],
                            "pid": item["pid"],
                            "exe": item["exe"],
                        },
                    }
                )
        return events
