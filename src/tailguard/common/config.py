from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

# src/tailguard/common/config.py -> parents[3] == project root (d:\SoC Ai)
PROJECT_ROOT = Path(__file__).resolve().parents[3]


def _parse_ports(raw: str) -> list[int]:
    ports: list[int] = []
    for part in raw.split(","):
        part = part.strip()
        if part.isdigit():
            ports.append(int(part))
    return ports


def _parse_bool(raw: str) -> bool:
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    bind_host: str
    bind_port: int
    api_key: str
    db_path: Path
    rules_dir: Path
    retention_days: int
    auto_seed_demo: bool
    soc_core_url: str
    llm_base_url: str
    llm_model: str
    llm_timeout_seconds: float
    telegram_bot_token: str
    telegram_chat_id: str
    discord_webhook_url: str
    alert_min_severity: str
    enable_canary_ports: bool
    canary_ports: list[int]


def _resolve_path(value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        return (PROJECT_ROOT / path).resolve()
    return path


def load_settings(env_file: Path | None = None) -> Settings:
    target_env = env_file or (PROJECT_ROOT / ".env")
    if target_env.exists():
        load_dotenv(target_env, override=False)

    return Settings(
        bind_host=os.getenv("SOC_BIND_HOST", "127.0.0.1"),
        bind_port=int(os.getenv("SOC_BIND_PORT", "8080")),
        api_key=os.getenv("SOC_API_KEY", "change-me-tailguard-secret-key"),
        db_path=_resolve_path(os.getenv("SOC_DB_PATH", "data/tailguard_soc.db")),
        rules_dir=_resolve_path(os.getenv("SOC_RULES_DIR", "configs/rules")),
        retention_days=int(os.getenv("SOC_RETENTION_DAYS", "30")),
        auto_seed_demo=_parse_bool(os.getenv("SOC_AUTO_SEED_DEMO", "false")),
        soc_core_url=os.getenv("SOC_CORE_URL", "http://127.0.0.1:8080").rstrip("/"),
        llm_base_url=os.getenv("LLM_BASE_URL", "http://127.0.0.1:1234/v1").rstrip("/"),
        llm_model=os.getenv("LLM_MODEL", "gemma-4-12b-qat-quantv3"),
        llm_timeout_seconds=float(os.getenv("LLM_TIMEOUT_SECONDS", "120")),
        telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", "").strip(),
        telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", "").strip(),
        discord_webhook_url=os.getenv("DISCORD_WEBHOOK_URL", "").strip(),
        alert_min_severity=os.getenv("ALERT_MIN_SEVERITY", "HIGH").strip().upper(),
        enable_canary_ports=_parse_bool(os.getenv("ENABLE_CANARY_PORTS", "true")),
        canary_ports=_parse_ports(os.getenv("CANARY_PORTS", "2323,16379")),
    )
