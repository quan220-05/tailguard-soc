from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import subprocess
import time
from collections import deque
from pathlib import Path
from typing import Any, Awaitable, Callable

from tailguard.common.schemas import utc_now_iso

logger = logging.getLogger("tailguard.linux.net")

TAILSCALE_CGNAT = ipaddress.ip_network("100.64.0.0/10")
SS_LINE_RE = re.compile(
    r"^(tcp|udp)\s+\S+\s+\d+\s+\d+\s+(\S+):(\d+)\s+\S+(?:\s+(.*))?$", re.IGNORECASE
)
CONNTRACK_KV_RE = re.compile(r"\b(src|dst|sport|dport)=([^\s]+)")
PROTO_RE = re.compile(r"\b(tcp|udp)\b", re.IGNORECASE)


def parse_ss_listeners(output: str) -> list[dict[str, Any]]:
    listeners: list[dict[str, Any]] = []
    for line in output.splitlines():
        line = line.strip()
        m = SS_LINE_RE.match(line)
        if not m:
            continue
        proto, raw_addr, port_str, proc = m.groups()
        addr = raw_addr.strip("[]")
        if "%" in addr:
            addr = addr.split("%", 1)[0]
        exe_match = re.search(r'"([^"]+)"', proc or "")
        listeners.append(
            {
                "proto": proto.lower(),
                "bind_addr": addr,
                "dst_port": int(port_str),
                "exe": exe_match.group(1) if exe_match else "unknown",
                "raw_line": line,
            }
        )
    return listeners


def parse_conntrack_line(
    line: str, exclude_src_ips: set[str] | None = None
) -> dict[str, Any] | None:
    proto_match = PROTO_RE.search(line)
    if not proto_match:
        return None
    first: dict[str, str] = {}
    for k, v in CONNTRACK_KV_RE.findall(line):
        if k not in first:
            first[k] = v
    if not {"src", "dst", "dport"}.issubset(first):
        return None
    try:
        src_ip = ipaddress.ip_address(first["src"])
        dst_ip = ipaddress.ip_address(first["dst"])
        dport = int(first["dport"])
    except ValueError:
        return None

    if src_ip.version != 4 or src_ip not in TAILSCALE_CGNAT:
        return None
    if exclude_src_ips and str(src_ip) in exclude_src_ips:
        return None
    if dst_ip.is_private or dst_ip.is_loopback or (dst_ip.version == 4 and dst_ip in TAILSCALE_CGNAT):
        return None

    return {
        "src_ip": str(src_ip),
        "dst_ip": str(dst_ip),
        "dst_port": dport,
        "proto": proto_match.group(1).lower(),
        "raw_line": line.strip(),
    }


def resolve_tailscale_peers() -> dict[str, dict[str, str]]:
    """Map Tailscale peer IPv4 addresses (100.x.y.z) to their HostName & OS."""
    peers: dict[str, dict[str, str]] = {}
    try:
        raw = subprocess.check_output(
            ["tailscale", "status", "--json"],
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3,
            stderr=subprocess.DEVNULL,
        )
        data = json.loads(raw)
    except Exception:
        return peers

    for peer in (data.get("Peer") or {}).values():
        hostname = str(peer.get("HostName") or "").strip()
        os_name = str(peer.get("OS") or "network").strip()
        for ip in peer.get("TailscaleIPs") or []:
            if "." in str(ip):
                peers[str(ip)] = {"hostname": hostname or str(ip), "os": os_name}
    return peers


class PortBaselineMonitor:
    def __init__(
        self, host: str, baseline_path: Path, excluded_ports: list[int], init_baseline: bool = False
    ) -> None:
        self.host = host
        self.baseline_path = baseline_path
        self.excluded_ports = set(excluded_ports)
        self.init_baseline = init_baseline

    def poll(self) -> list[dict[str, Any]]:
        try:
            out = subprocess.check_output(
                ["ss", "-tulpn"],
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            return []
        current = parse_ss_listeners(out)
        keys = {f"{x['proto']}|{x['bind_addr']}|{x['dst_port']}|{x['exe']}" for x in current}

        if self.init_baseline or not self.baseline_path.exists():
            self.baseline_path.parent.mkdir(parents=True, exist_ok=True)
            self.baseline_path.write_text(json.dumps(sorted(keys), indent=2), encoding="utf-8")
            self.init_baseline = False
            logger.info("Saved Linux port baseline (%d sockets)", len(keys))
            return []

        baseline = set(json.loads(self.baseline_path.read_text(encoding="utf-8")))
        events: list[dict[str, Any]] = []
        for item in current:
            key = f"{item['proto']}|{item['bind_addr']}|{item['dst_port']}|{item['exe']}"
            if key not in baseline and item["dst_port"] not in self.excluded_ports:
                events.append(
                    {
                        "timestamp": utc_now_iso(),
                        "host": self.host,
                        "os_type": "linux",
                        "source": "port_watcher",
                        "event_type": "port_listen_new",
                        "raw_log": item["raw_line"],
                        "fields": {
                            "proto": item["proto"],
                            "bind_addr": item["bind_addr"],
                            "dst_port": item["dst_port"],
                            "exe": item["exe"],
                        },
                    }
                )
        return events


class ConntrackEgressMonitor:
    """Monitors forwarded external traffic from Tailscale peers using this NUC as Exit Node."""

    def __init__(
        self, host: str, self_tailscale_ip: str = "", max_seen: int = 4000
    ) -> None:
        self.host = host
        self.exclude_src_ips = {self_tailscale_ip} if self_tailscale_ip else set()
        self._seen: deque[tuple[str, str, int, str]] = deque(maxlen=max_seen)
        self._seen_set: set[tuple[str, str, int, str]] = set()
        self._peer_cache: dict[str, dict[str, str]] = {}
        self._peer_cache_ts: float = 0.0

    def _get_peers(self) -> dict[str, dict[str, str]]:
        now = time.monotonic()
        if now - self._peer_cache_ts > 60.0:
            resolved = resolve_tailscale_peers()
            if resolved:
                self._peer_cache = resolved
            self._peer_cache_ts = now
        return self._peer_cache

    def _read_conntrack_output(self) -> str:
        ct_path = Path("/proc/net/nf_conntrack")
        if ct_path.exists():
            try:
                return ct_path.read_text(encoding="utf-8", errors="replace")
            except PermissionError:
                return ""
        # Ubuntu 24.04 Kernel 6.x/7.0 uses Netlink (`conntrack -L`) instead of procfs
        try:
            return subprocess.check_output(
                ["conntrack", "-L"],
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            return ""

    def poll(self) -> list[dict[str, Any]]:
        content = self._read_conntrack_output()
        if not content:
            return []

        peers = self._get_peers()
        events: list[dict[str, Any]] = []
        for line in content.splitlines():
            flow = parse_conntrack_line(line, exclude_src_ips=self.exclude_src_ips)
            if not flow:
                continue
            key = (flow["src_ip"], flow["dst_ip"], flow["dst_port"], flow["proto"])
            if key in self._seen_set:
                continue
            if len(self._seen) == self._seen.maxlen:
                self._seen_set.discard(self._seen.popleft())
            self._seen.append(key)
            self._seen_set.add(key)

            peer_info = peers.get(flow["src_ip"])
            peer_host = peer_info["hostname"] if peer_info else flow["src_ip"]
            peer_os = peer_info["os"] if peer_info else "network"

            events.append(
                {
                    "timestamp": utc_now_iso(),
                    "host": f"{peer_host} -> {self.host}",
                    "os_type": "network",
                    "source": "exitnode_flow",
                    "event_type": "conntrack_egress",
                    "raw_log": flow["raw_line"],
                    "fields": {
                        "src_ip": flow["src_ip"],
                        "dst_ip": flow["dst_ip"],
                        "dst_port": flow["dst_port"],
                        "proto": flow["proto"],
                        "peer_host": peer_host,
                        "peer_os": peer_os,
                        "exit_node": self.host,
                    },
                }
            )
        return events


async def start_canary_servers(
    host: str,
    ports: list[int],
    on_event: Callable[[dict[str, Any]], Awaitable[None]],
) -> list[asyncio.AbstractServer]:
    servers: list[asyncio.AbstractServer] = []

    async def handle_probe(
        port: int, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        src_ip = str(peer[0])
        probe_preview = ""
        try:
            data = await asyncio.wait_for(reader.read(128), timeout=1.5)
            if data:
                probe_preview = data.decode("utf-8", errors="replace").strip()[:80]
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

        ev = {
            "timestamp": utc_now_iso(),
            "host": host,
            "os_type": "network",
            "source": "canary_trap",
            "event_type": "canary_connection",
            "raw_log": f"CANARY_HIT dst_port={port} src_ip={src_ip} probe={probe_preview!r}",
            "fields": {"src_ip": src_ip, "dst_port": port, "probe": probe_preview},
        }
        logger.warning("Canary decoy port %d hit by %s", port, src_ip)
        await on_event(ev)

    for port in ports:
        try:
            srv = await asyncio.start_server(
                lambda r, w, p=port: handle_probe(p, r, w), "0.0.0.0", port
            )
            servers.append(srv)
            logger.info("Canary decoy listener active on 0.0.0.0:%d", port)
        except OSError as exc:
            logger.warning("Could not bind canary port %d: %s", port, exc)
    return servers
