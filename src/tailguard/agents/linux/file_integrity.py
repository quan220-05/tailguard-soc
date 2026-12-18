from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from tailguard.common.schemas import utc_now_iso

DEFAULT_SENSITIVE_FILES = [
    Path("/etc/passwd"),
    Path("/etc/group"),
    Path("/etc/sudoers"),
    Path("/etc/crontab"),
    Path.home() / ".ssh" / "authorized_keys",
]


class FileIntegrityMonitor:
    """Lightweight SHA-256 poller for critical Linux persistence and privilege files."""

    def __init__(self, host: str, paths: list[Path] | None = None) -> None:
        self.host = host
        self.paths = paths or DEFAULT_SENSITIVE_FILES
        self._hashes: dict[Path, str] = {}

    def poll(self) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for path in self.paths:
            if not path.exists():
                continue
            try:
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
            except PermissionError:
                continue
            prev = self._hashes.get(path)
            if prev is None:
                self._hashes[path] = digest
            elif prev != digest:
                self._hashes[path] = digest
                events.append(
                    {
                        "timestamp": utc_now_iso(),
                        "host": self.host,
                        "os_type": "linux",
                        "source": "file_integrity",
                        "event_type": "file_integrity",
                        "raw_log": f"File modified: {path} (sha256 {prev[:12]} -> {digest[:12]})",
                        "fields": {"target_file": str(path), "sha256": digest},
                    }
                )
        return events
