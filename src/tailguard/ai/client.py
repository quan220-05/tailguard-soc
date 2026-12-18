from __future__ import annotations

import time
from typing import Any

import httpx

from tailguard.ai.parser import parse_ai_json_response
from tailguard.ai.prompts import SYSTEM_PROMPT, build_user_prompt
from tailguard.common.schemas import AiTriageResult


class LlmClient:
    """OpenAI-compatible local LLM client (LM Studio / llama-server / Ollama / vLLM)."""

    def __init__(self, base_url: str, model: str, timeout_seconds: float = 120.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_seconds = timeout_seconds

    def analyze_ticket(self, ticket: dict[str, Any]) -> tuple[AiTriageResult, int]:
        url = f"{self.base_url}/chat/completions"
        payload = {
            "model": self.model,
            "temperature": 0.2,
            "max_tokens": 2048,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": build_user_prompt(ticket)},
            ],
        }
        t0 = time.perf_counter()
        with httpx.Client(timeout=self.timeout_seconds) as client:
            resp = client.post(url, json=payload)
            resp.raise_for_status()
            data = resp.json()
        latency_ms = int((time.perf_counter() - t0) * 1000)

        choices = data.get("choices") or []
        if not choices:
            raise ValueError(f"LLM returned empty choices: {data}")
        message = choices[0].get("message") or {}
        content = message.get("content") or message.get("reasoning_content") or ""
        return parse_ai_json_response(str(content)), latency_ms
