# TailGuard-SOC Modular Architecture

## 1. Layered Package Boundaries (`src/tailguard/`)

```text
tailguard.cli               -> Unified CLI & all-in-one local demo supervisor
   ├── tailguard.core       -> 24/7 Control Plane (SQLite WAL, IngestService, Notifier, FastAPI, Web Console)
   ├── tailguard.agents     -> Edge Sensors (linux: auth/auditd/ss/conntrack/canary; windows: netstat/wevtutil)
   └── tailguard.ai         -> GPU Inference Plane (prompts, Gemma 4 parser, OpenAI-compat LLM client, worker)
         │
         ▼
   tailguard.detection      -> Pure deterministic YAML RuleEngine, auditd hex decoder & attack simulator
         │
         ▼
   tailguard.common         -> Shared Pydantic v2 schemas, Settings loader, Tailscale IP & SocApiClient
```

## 2. Hardware-Aware Split-Plane Design
- **Mini PC (`Intel NUC J5040`, Ubuntu 24.04, 8GB RAM, active Tailscale Exit Node)**:
  - Runs `tailguard core` (`MemoryMax=250M`) and `tailguard agent-linux` (`MemoryMax=150M`).
  - Passive `/proc/net/nf_conntrack` flow inspection and `ss -tulpn` baseline diffing never inline-block or slow down `tailscale0` Exit Node forwarding.
  - SQLite WAL + 30-day closed-ticket retention protects the 120 GB SSD.
- **Main PC (`i5-13400F`, 32GB RAM, `RTX 5070 12GB VRAM`, Windows)**:
  - Runs `tailguard worker` connected to local `Gemma 4 12B` (`gemma-4-12b-qat-quantv3`, 4096 context, ~6.9 GiB VRAM) and `tailguard agent-win`.
  - Asynchronous pull queue (`/api/v1/ai/claim` with 180s stale-claim recovery) ensures zero data loss when Main PC is asleep or powered off.
