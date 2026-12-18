from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["LOW", "MEDIUM", "HIGH"]
TicketStatus = Literal["OPEN", "RESOLVED", "FALSE_POSITIVE"]
AiStatus = Literal["PENDING", "PROCESSING", "COMPLETED", "FAILED"]
OsType = Literal["linux", "windows", "network"]

SEVERITY_RANK: dict[str, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class NormalizedEvent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    timestamp: str = Field(default_factory=utc_now_iso)
    host: str = Field(..., min_length=1)
    os_type: OsType
    source: str = Field(..., min_length=1)
    event_type: str = Field(..., min_length=1)
    raw_log: str = Field(..., min_length=1)
    fields: dict[str, Any] = Field(default_factory=dict)


class AiTriageResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    summary_vi: str = Field(..., min_length=1)
    log_explanation_vi: str = Field(..., min_length=1)
    risk_assessment_vi: str = Field(..., min_length=1)
    recommended_actions: list[str] = Field(default_factory=list)


class TicketEventRecord(BaseModel):
    id: int
    event_timestamp: str
    source: str
    event_type: str
    raw_log: str
    fields: dict[str, Any] = Field(default_factory=dict)


class TicketSummary(BaseModel):
    id: int
    ticket_uid: str
    created_at: str
    updated_at: str
    first_seen_at: str
    last_seen_at: str
    host: str
    os_type: str
    rule_id: str
    rule_title: str
    rule_description: str
    severity: Severity
    mitre_tactic: str
    mitre_technique: str
    dedup_key: str
    event_count: int
    status: TicketStatus
    ai_status: AiStatus
    ai_claimed_at: str | None = None
    ai_completed_at: str | None = None
    ai_model: str | None = None
    ai_latency_ms: int | None = None
    ai_error: str | None = None
    ai_summary_vi: str | None = None
    ai_log_explanation_vi: str | None = None
    ai_risk_assessment_vi: str | None = None
    ai_recommended_actions: list[str] = Field(default_factory=list)


class TicketDetail(TicketSummary):
    events: list[TicketEventRecord] = Field(default_factory=list)


class EventIngestResponse(BaseModel):
    received: int
    matched_rules: int
    tickets_created: list[str] = Field(default_factory=list)
    tickets_updated: list[str] = Field(default_factory=list)


class TicketPatchRequest(BaseModel):
    status: TicketStatus | None = None
    requeue_ai: bool = False


class HeartbeatRequest(BaseModel):
    node_id: str = Field(..., min_length=1)
    node_role: Literal["sensor", "ai_worker", "core"]
    host: str = Field(..., min_length=1)
    tailscale_ip: str = ""
    meta: dict[str, Any] = Field(default_factory=dict)


class AiClaimRequest(BaseModel):
    worker_id: str = "main-pc-gemma4-worker"
    host: str = "main-pc"
    tailscale_ip: str = ""
    model: str = ""


class AiClaimResponse(BaseModel):
    ticket: TicketDetail | None = None


class AiCompleteRequest(BaseModel):
    ticket_id: int
    model_name: str
    latency_ms: int
    result: AiTriageResult


class AiFailRequest(BaseModel):
    ticket_id: int
    error: str
