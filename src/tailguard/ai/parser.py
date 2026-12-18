from __future__ import annotations

import json
import re

from tailguard.common.schemas import AiTriageResult

THOUGHT_BLOCK_PATTERNS = [
    re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE),
    re.compile(
        r"<\|thought\|>.*?(?:<\|end_thought\|>|</thought>|<\|/thought\|>)",
        re.DOTALL | re.IGNORECASE,
    ),
    re.compile(r"<\|thought\|>.*?(?=\{)", re.DOTALL | re.IGNORECASE),
]
CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)
TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")


def _extract_balanced_json(text: str) -> str:
    start = text.find("{")
    if start == -1:
        raise ValueError("No JSON object found in model output")

    depth = 0
    in_string = False
    escape = False
    for idx in range(start, len(text)):
        ch = text[idx]
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : idx + 1]
    raise ValueError("Unterminated JSON object in model output")


def parse_ai_json_response(raw_text: str) -> AiTriageResult:
    """Strip Gemma 4 thinking tags / markdown code fences and validate AiTriageResult."""
    cleaned = raw_text.strip()
    for pat in THOUGHT_BLOCK_PATTERNS:
        cleaned = pat.sub("", cleaned).strip()

    fence_match = CODE_FENCE_RE.search(cleaned)
    if fence_match:
        cleaned = fence_match.group(1).strip()

    candidate = _extract_balanced_json(cleaned)
    try:
        return AiTriageResult.model_validate_json(candidate)
    except Exception:
        repaired = TRAILING_COMMA_RE.sub(r"\1", candidate)
        return AiTriageResult.model_validate(json.loads(repaired))
