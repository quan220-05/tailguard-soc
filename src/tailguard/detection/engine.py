from __future__ import annotations

import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from tailguard.common.schemas import NormalizedEvent, Severity
from tailguard.detection.decoders import extract_field


@dataclass
class Condition:
    field: str
    op: str
    value: Any
    _compiled_regex: re.Pattern[str] | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.op == "regex":
            self._compiled_regex = re.compile(str(self.value), re.IGNORECASE)

    def matches(self, event: NormalizedEvent) -> bool:
        actual = extract_field(event, self.field)
        op = self.op
        expected = self.value

        if op == "eq":
            if isinstance(actual, str) and isinstance(expected, str):
                return actual.lower() == expected.lower()
            return actual == expected

        if op == "neq":
            if isinstance(actual, str) and isinstance(expected, str):
                return actual.lower() != expected.lower()
            return actual != expected

        if op == "in":
            if not isinstance(expected, list):
                return False
            if isinstance(actual, str):
                return actual.lower() in {str(x).lower() for x in expected}
            return actual in expected

        if op == "not_in":
            if not isinstance(expected, list) or actual is None:
                return True
            if isinstance(actual, str):
                return actual.lower() not in {str(x).lower() for x in expected}
            return actual not in expected

        if op == "contains":
            if actual is None:
                return False
            haystack = str(actual).lower()
            if isinstance(expected, list):
                return any(str(item).lower() in haystack for item in expected)
            return str(expected).lower() in haystack

        if op == "not_contains":
            if actual is None:
                return True
            haystack = str(actual).lower()
            if isinstance(expected, list):
                return not any(str(item).lower() in haystack for item in expected)
            return str(expected).lower() not in haystack

        if op == "startswith":
            if actual is None:
                return False
            text = str(actual).lower()
            if isinstance(expected, list):
                return any(text.startswith(str(item).lower()) for item in expected)
            return text.startswith(str(expected).lower())

        if op == "regex":
            if actual is None or self._compiled_regex is None:
                return False
            return bool(self._compiled_regex.search(str(actual)))

        if op in {"gte", "lte"}:
            try:
                num_actual = float(actual)
                num_expected = float(expected)
            except (TypeError, ValueError):
                return False
            return num_actual >= num_expected if op == "gte" else num_actual <= num_expected

        raise ValueError(f"Unsupported condition operator: {op}")


@dataclass
class ThresholdConfig:
    count: int
    window_seconds: int
    group_by: list[str]
    distinct_field: str | None = None


@dataclass
class Rule:
    id: str
    title: str
    severity: Severity
    mitre_tactic: str
    mitre_technique: str
    description: str
    conditions: list[Condition]
    dedup_window_seconds: int = 300
    dedup_fields: list[str] = field(default_factory=lambda: ["host"])
    threshold: ThresholdConfig | None = None

    def matches_conditions(self, event: NormalizedEvent) -> bool:
        return all(cond.matches(event) for cond in self.conditions)

    def build_dedup_key(self, event: NormalizedEvent) -> str:
        return "|".join(str(extract_field(event, f) or "-") for f in self.dedup_fields)


@dataclass
class RuleMatch:
    rule: Rule
    dedup_key: str


def _parse_event_epoch(timestamp_str: str) -> float:
    try:
        dt = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return time.time()


class RuleEngine:
    """Deterministic YAML rule matcher with bounded sliding-window threshold correlation."""

    def __init__(self, rules: list[Rule]) -> None:
        self.rules = rules
        self._windows: dict[tuple[str, str], deque[tuple[float, Any]]] = defaultdict(deque)

    @classmethod
    def from_directory(cls, rules_dir: Path) -> "RuleEngine":
        rules: list[Rule] = []
        if rules_dir.exists():
            for yaml_file in sorted(rules_dir.glob("*.yaml")):
                raw_doc = yaml.safe_load(yaml_file.read_text(encoding="utf-8")) or {}
                for item in raw_doc.get("rules", []):
                    conditions = [
                        Condition(field=c["field"], op=c["op"], value=c["value"])
                        for c in item.get("conditions", [])
                    ]
                    threshold_raw = item.get("threshold")
                    threshold = (
                        ThresholdConfig(
                            count=int(threshold_raw["count"]),
                            window_seconds=int(threshold_raw["window_seconds"]),
                            group_by=list(threshold_raw.get("group_by", ["host"])),
                            distinct_field=threshold_raw.get("distinct_field"),
                        )
                        if threshold_raw
                        else None
                    )
                    rules.append(
                        Rule(
                            id=item["id"],
                            title=item["title"],
                            severity=item["severity"],
                            mitre_tactic=item.get("mitre_tactic", "Unknown"),
                            mitre_technique=item.get("mitre_technique", "Unknown"),
                            description=item.get("description", ""),
                            conditions=conditions,
                            dedup_window_seconds=int(item.get("dedup_window_seconds", 300)),
                            dedup_fields=list(item.get("dedup_fields", ["host"])),
                            threshold=threshold,
                        )
                    )
        return cls(rules)

    def evaluate(self, event: NormalizedEvent) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        event_epoch = _parse_event_epoch(event.timestamp)

        for rule in self.rules:
            if not rule.matches_conditions(event):
                continue

            if rule.threshold is not None:
                group_key = "|".join(
                    str(extract_field(event, f) or "-") for f in rule.threshold.group_by
                )
                bucket = self._windows[(rule.id, group_key)]
                cutoff = event_epoch - rule.threshold.window_seconds

                while bucket and bucket[0][0] < cutoff:
                    bucket.popleft()

                distinct_val = (
                    extract_field(event, rule.threshold.distinct_field)
                    if rule.threshold.distinct_field
                    else None
                )
                bucket.append((event_epoch, distinct_val))

                observed = (
                    len({val for _, val in bucket if val is not None})
                    if rule.threshold.distinct_field
                    else len(bucket)
                )
                if observed < rule.threshold.count:
                    continue

            matches.append(RuleMatch(rule=rule, dedup_key=rule.build_dedup_key(event)))

        return matches
