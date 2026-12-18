from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from tailguard.common.schemas import (
    AiTriageResult,
    HeartbeatRequest,
    NormalizedEvent,
    TicketDetail,
    TicketEventRecord,
    TicketStatus,
    TicketSummary,
    utc_now_iso,
)
from tailguard.detection.engine import Rule

MAX_EVENTS_PER_TICKET = 25


class TicketRepository:
    """Lightweight SQLite WAL store for timestamped SOC tickets and offline AI queue."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS tickets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ticket_uid TEXT UNIQUE NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    host TEXT NOT NULL,
                    os_type TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    rule_title TEXT NOT NULL,
                    rule_description TEXT NOT NULL DEFAULT '',
                    severity TEXT NOT NULL,
                    mitre_tactic TEXT NOT NULL,
                    mitre_technique TEXT NOT NULL,
                    dedup_key TEXT NOT NULL,
                    event_count INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    ai_status TEXT NOT NULL DEFAULT 'PENDING',
                    ai_claimed_at TEXT,
                    ai_completed_at TEXT,
                    ai_model TEXT,
                    ai_latency_ms INTEGER,
                    ai_error TEXT,
                    ai_summary_vi TEXT,
                    ai_log_explanation_vi TEXT,
                    ai_risk_assessment_vi TEXT,
                    ai_recommended_actions_json TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_tickets_dedup
                    ON tickets(rule_id, host, dedup_key, status, last_seen_at);
                CREATE INDEX IF NOT EXISTS idx_tickets_ai_queue
                    ON tickets(ai_status, severity, created_at);
                CREATE INDEX IF NOT EXISTS idx_tickets_created
                    ON tickets(created_at DESC);

                CREATE TABLE IF NOT EXISTS ticket_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ticket_id INTEGER NOT NULL,
                    event_timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    raw_log TEXT NOT NULL,
                    fields_json TEXT NOT NULL DEFAULT '{}',
                    FOREIGN KEY (ticket_id) REFERENCES tickets(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_ticket_events_tid
                    ON ticket_events(ticket_id);

                CREATE TABLE IF NOT EXISTS node_heartbeats (
                    node_id TEXT PRIMARY KEY,
                    node_role TEXT NOT NULL,
                    host TEXT NOT NULL,
                    tailscale_ip TEXT NOT NULL DEFAULT '',
                    last_seen_at TEXT NOT NULL,
                    meta_json TEXT NOT NULL DEFAULT '{}'
                );
                """
            )
            self._conn.commit()

    def _row_to_summary(self, row: sqlite3.Row) -> TicketSummary:
        actions: list[str] = []
        if row["ai_recommended_actions_json"]:
            try:
                loaded = json.loads(row["ai_recommended_actions_json"])
                if isinstance(loaded, list):
                    actions = [str(item) for item in loaded]
            except json.JSONDecodeError:
                actions = []
        return TicketSummary(
            id=row["id"],
            ticket_uid=row["ticket_uid"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            first_seen_at=row["first_seen_at"],
            last_seen_at=row["last_seen_at"],
            host=row["host"],
            os_type=row["os_type"],
            rule_id=row["rule_id"],
            rule_title=row["rule_title"],
            rule_description=row["rule_description"],
            severity=row["severity"],
            mitre_tactic=row["mitre_tactic"],
            mitre_technique=row["mitre_technique"],
            dedup_key=row["dedup_key"],
            event_count=row["event_count"],
            status=row["status"],
            ai_status=row["ai_status"],
            ai_claimed_at=row["ai_claimed_at"],
            ai_completed_at=row["ai_completed_at"],
            ai_model=row["ai_model"],
            ai_latency_ms=row["ai_latency_ms"],
            ai_error=row["ai_error"],
            ai_summary_vi=row["ai_summary_vi"],
            ai_log_explanation_vi=row["ai_log_explanation_vi"],
            ai_risk_assessment_vi=row["ai_risk_assessment_vi"],
            ai_recommended_actions=actions,
        )

    def _get_events(self, ticket_id: int) -> list[TicketEventRecord]:
        rows = self._conn.execute(
            """
            SELECT id, event_timestamp, source, event_type, raw_log, fields_json
            FROM ticket_events
            WHERE ticket_id = ?
            ORDER BY id ASC
            """,
            (ticket_id,),
        ).fetchall()
        records: list[TicketEventRecord] = []
        for r in rows:
            try:
                parsed_fields = json.loads(r["fields_json"]) if r["fields_json"] else {}
            except json.JSONDecodeError:
                parsed_fields = {}
            records.append(
                TicketEventRecord(
                    id=r["id"],
                    event_timestamp=r["event_timestamp"],
                    source=r["source"],
                    event_type=r["event_type"],
                    raw_log=r["raw_log"],
                    fields=parsed_fields,
                )
            )
        return records

    def _next_ticket_uid(self) -> str:
        date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
        prefix = f"SOC-{date_part}-"
        row = self._conn.execute(
            "SELECT ticket_uid FROM tickets WHERE ticket_uid LIKE ? ORDER BY id DESC LIMIT 1",
            (f"{prefix}%",),
        ).fetchone()
        if not row:
            return f"{prefix}0001"
        try:
            seq = int(str(row["ticket_uid"]).split("-")[-1]) + 1
        except ValueError:
            seq = 1
        return f"{prefix}{seq:04d}"

    def create_or_append_ticket(
        self, rule: Rule, event: NormalizedEvent, dedup_key: str
    ) -> tuple[TicketDetail, bool]:
        now = utc_now_iso()
        cutoff = (
            datetime.now(timezone.utc) - timedelta(seconds=rule.dedup_window_seconds)
        ).isoformat(timespec="seconds")

        with self._lock:
            existing = self._conn.execute(
                """
                SELECT * FROM tickets
                WHERE rule_id = ? AND host = ? AND dedup_key = ?
                  AND status = 'OPEN' AND last_seen_at >= ?
                ORDER BY id DESC LIMIT 1
                """,
                (rule.id, event.host, dedup_key, cutoff),
            ).fetchone()

            if existing is not None:
                ticket_id = int(existing["id"])
                self._conn.execute(
                    """
                    UPDATE tickets
                    SET event_count = event_count + 1,
                        last_seen_at = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (event.timestamp, now, ticket_id),
                )
                count_row = self._conn.execute(
                    "SELECT COUNT(*) AS cnt FROM ticket_events WHERE ticket_id = ?",
                    (ticket_id,),
                ).fetchone()
                if count_row and int(count_row["cnt"]) < MAX_EVENTS_PER_TICKET:
                    self._conn.execute(
                        """
                        INSERT INTO ticket_events
                            (ticket_id, event_timestamp, source, event_type, raw_log, fields_json)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ticket_id,
                            event.timestamp,
                            event.source,
                            event.event_type,
                            event.raw_log,
                            json.dumps(event.fields, ensure_ascii=False),
                        ),
                    )
                self._conn.commit()
                detail = self.get_ticket(ticket_id)
                assert detail is not None
                return detail, False

            ticket_uid = self._next_ticket_uid()
            cur = self._conn.execute(
                """
                INSERT INTO tickets (
                    ticket_uid, created_at, updated_at, first_seen_at, last_seen_at,
                    host, os_type, rule_id, rule_title, rule_description,
                    severity, mitre_tactic, mitre_technique, dedup_key,
                    event_count, status, ai_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'OPEN', 'PENDING')
                """,
                (
                    ticket_uid,
                    now,
                    now,
                    event.timestamp,
                    event.timestamp,
                    event.host,
                    event.os_type,
                    rule.id,
                    rule.title,
                    rule.description,
                    rule.severity,
                    rule.mitre_tactic,
                    rule.mitre_technique,
                    dedup_key,
                ),
            )
            ticket_id = int(cur.lastrowid)
            self._conn.execute(
                """
                INSERT INTO ticket_events
                    (ticket_id, event_timestamp, source, event_type, raw_log, fields_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    ticket_id,
                    event.timestamp,
                    event.source,
                    event.event_type,
                    event.raw_log,
                    json.dumps(event.fields, ensure_ascii=False),
                ),
            )
            self._conn.commit()
            detail = self.get_ticket(ticket_id)
            assert detail is not None
            return detail, True

    def get_ticket(self, ticket_id: int) -> TicketDetail | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tickets WHERE id = ?", (ticket_id,)
            ).fetchone()
            if row is None:
                return None
            summary = self._row_to_summary(row)
            events = self._get_events(ticket_id)
            return TicketDetail(**summary.model_dump(), events=events)

    def list_tickets(
        self,
        severity: str | None = None,
        status: str | None = None,
        ai_status: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[TicketSummary]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity:
            clauses.append("severity = ?")
            params.append(severity.upper())
        if status:
            clauses.append("status = ?")
            params.append(status.upper())
        if ai_status:
            clauses.append("ai_status = ?")
            params.append(ai_status.upper())
        if search:
            like = f"%{search}%"
            clauses.append(
                "(ticket_uid LIKE ? OR host LIKE ? OR rule_id LIKE ? OR rule_title LIKE ? OR ai_summary_vi LIKE ?)"
            )
            params.extend([like, like, like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM tickets {where} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [self._row_to_summary(r) for r in rows]

    def claim_next_pending_ticket(self, stale_seconds: int = 180) -> TicketDetail | None:
        now = utc_now_iso()
        stale_cutoff = (
            datetime.now(timezone.utc) - timedelta(seconds=stale_seconds)
        ).isoformat(timespec="seconds")

        with self._lock:
            row = self._conn.execute(
                """
                SELECT id FROM tickets
                WHERE ai_status = 'PENDING'
                   OR (ai_status = 'PROCESSING' AND (ai_claimed_at IS NULL OR ai_claimed_at < ?))
                ORDER BY
                    CASE severity WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END DESC,
                    created_at ASC,
                    id ASC
                LIMIT 1
                """,
                (stale_cutoff,),
            ).fetchone()
            if row is None:
                return None

            ticket_id = int(row["id"])
            self._conn.execute(
                """
                UPDATE tickets
                SET ai_status = 'PROCESSING',
                    ai_claimed_at = ?,
                    ai_error = NULL,
                    updated_at = ?
                WHERE id = ?
                """,
                (now, now, ticket_id),
            )
            self._conn.commit()
            return self.get_ticket(ticket_id)

    def complete_ai_triage(
        self,
        ticket_id: int,
        result: AiTriageResult,
        model_name: str,
        latency_ms: int,
    ) -> TicketDetail | None:
        now = utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE tickets
                SET ai_status = 'COMPLETED',
                    ai_completed_at = ?,
                    ai_model = ?,
                    ai_latency_ms = ?,
                    ai_error = NULL,
                    ai_summary_vi = ?,
                    ai_log_explanation_vi = ?,
                    ai_risk_assessment_vi = ?,
                    ai_recommended_actions_json = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    now,
                    model_name,
                    latency_ms,
                    result.summary_vi,
                    result.log_explanation_vi,
                    result.risk_assessment_vi,
                    json.dumps(result.recommended_actions, ensure_ascii=False),
                    now,
                    ticket_id,
                ),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            return self.get_ticket(ticket_id)

    def fail_ai_triage(self, ticket_id: int, error_msg: str) -> TicketDetail | None:
        now = utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE tickets
                SET ai_status = 'FAILED',
                    ai_error = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (error_msg[:1000], now, ticket_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            return self.get_ticket(ticket_id)

    def requeue_ai_triage(self, ticket_id: int) -> TicketDetail | None:
        now = utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE tickets
                SET ai_status = 'PENDING',
                    ai_claimed_at = NULL,
                    ai_error = NULL,
                    updated_at = ?
                WHERE id = ?
                """,
                (now, ticket_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            return self.get_ticket(ticket_id)

    def update_ticket_status(
        self, ticket_id: int, status: TicketStatus
    ) -> TicketDetail | None:
        now = utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE tickets SET status = ?, updated_at = ? WHERE id = ?",
                (status, now, ticket_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            return self.get_ticket(ticket_id)

    def upsert_heartbeat(self, hb: HeartbeatRequest) -> None:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO node_heartbeats (node_id, node_role, host, tailscale_ip, last_seen_at, meta_json)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    node_role = excluded.node_role,
                    host = excluded.host,
                    tailscale_ip = excluded.tailscale_ip,
                    last_seen_at = excluded.last_seen_at,
                    meta_json = excluded.meta_json
                """,
                (
                    hb.node_id,
                    hb.node_role,
                    hb.host,
                    hb.tailscale_ip,
                    now,
                    json.dumps(hb.meta, ensure_ascii=False),
                ),
            )
            self._conn.commit()

    def get_stats(self) -> dict[str, Any]:
        online_cutoff = (datetime.now(timezone.utc) - timedelta(seconds=90)).isoformat(
            timespec="seconds"
        )
        with self._lock:
            row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total_tickets,
                    SUM(CASE WHEN status = 'OPEN' THEN 1 ELSE 0 END) AS total_open,
                    SUM(CASE WHEN status = 'OPEN' AND severity = 'HIGH' THEN 1 ELSE 0 END) AS high_open,
                    SUM(CASE WHEN status = 'OPEN' AND severity = 'MEDIUM' THEN 1 ELSE 0 END) AS medium_open,
                    SUM(CASE WHEN status = 'OPEN' AND severity = 'LOW' THEN 1 ELSE 0 END) AS low_open,
                    SUM(CASE WHEN ai_status IN ('PENDING', 'PROCESSING') THEN 1 ELSE 0 END) AS pending_ai,
                    SUM(CASE WHEN ai_status = 'COMPLETED' THEN 1 ELSE 0 END) AS triaged_ai
                FROM tickets
                """
            ).fetchone()

            hb_rows = self._conn.execute(
                "SELECT * FROM node_heartbeats ORDER BY node_role ASC, node_id ASC"
            ).fetchall()

        nodes = []
        for h in hb_rows:
            try:
                meta = json.loads(h["meta_json"]) if h["meta_json"] else {}
            except json.JSONDecodeError:
                meta = {}
            nodes.append(
                {
                    "node_id": h["node_id"],
                    "node_role": h["node_role"],
                    "host": h["host"],
                    "tailscale_ip": h["tailscale_ip"],
                    "last_seen_at": h["last_seen_at"],
                    "online": h["last_seen_at"] >= online_cutoff,
                    "meta": meta,
                }
            )

        return {
            "total_tickets": int(row["total_tickets"] or 0),
            "total_open": int(row["total_open"] or 0),
            "high_open": int(row["high_open"] or 0),
            "medium_open": int(row["medium_open"] or 0),
            "low_open": int(row["low_open"] or 0),
            "pending_ai": int(row["pending_ai"] or 0),
            "triaged_ai": int(row["triaged_ai"] or 0),
            "nodes": nodes,
        }

    def prune_old_tickets(self, retention_days: int) -> int:
        if retention_days <= 0:
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat(
            timespec="seconds"
        )
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM tickets WHERE created_at < ? AND status != 'OPEN'",
                (cutoff,),
            )
            self._conn.commit()
            return cur.rowcount
