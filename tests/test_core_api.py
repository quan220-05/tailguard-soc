from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from tailguard.common.config import Settings
from tailguard.core.app import create_app

RULES_DIR = Path(__file__).resolve().parent.parent / "configs" / "rules"


def _make_settings(tmp_path: Path, auto_seed_demo: bool = False) -> Settings:
    return Settings(
        bind_host="127.0.0.1",
        bind_port=8080,
        api_key="test-secret-key",
        db_path=tmp_path / "test_soc.db",
        rules_dir=RULES_DIR,
        retention_days=30,
        auto_seed_demo=auto_seed_demo,
        soc_core_url="http://127.0.0.1:8080",
        llm_base_url="http://127.0.0.1:1234/v1",
        llm_model="gemma-4-12b-qat-quantv3",
        llm_timeout_seconds=30.0,
        telegram_bot_token="",
        telegram_chat_id="",
        discord_webhook_url="",
        alert_min_severity="HIGH",
        enable_canary_ports=False,
        canary_ports=[2323],
    )


def test_api_auth_dedup_priority_claim_and_simulate_endpoint(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    headers = {"X-SOC-API-Key": "test-secret-key"}

    with TestClient(app) as client:
        idx = client.get("/")
        assert idx.status_code == 200
        assert "TailGuard-SOC" in idx.text

        # Missing API key rejected
        assert client.post("/api/v1/demo/simulate").status_code == 401

        # Trigger simulation via API
        sim = client.post("/api/v1/demo/simulate", headers=headers)
        assert sim.status_code == 200
        assert len(sim.json()["tickets_created"]) == 6

        # Priority AI claim returns HIGH ticket
        claim = client.post(
            "/api/v1/ai/claim",
            json={"worker_id": "main-pc-test", "host": "main-gpu-pc", "model": "gemma-4-12b-qat-quantv3"},
            headers=headers,
        )
        assert claim.status_code == 200
        claimed = claim.json()["ticket"]
        assert claimed["severity"] == "HIGH"

        # Complete AI triage
        comp = client.post(
            "/api/v1/ai/complete",
            json={
                "ticket_id": claimed["id"],
                "model_name": "gemma-4-12b-qat-quantv3",
                "latency_ms": 1200,
                "result": {
                    "summary_vi": "Tóm tắt thử nghiệm tiếng Việt.",
                    "log_explanation_vi": "Giải thích chi tiết raw log.",
                    "risk_assessment_vi": "Đánh giá rủi ro MITRE ATT&CK.",
                    "recommended_actions": ["Bước 1 kiểm tra ngay."],
                },
            },
            headers=headers,
        )
        assert comp.status_code == 200
        assert comp.json()["ai_status"] == "COMPLETED"

        # Update status
        patch = client.patch(
            f"/api/v1/tickets/{claimed['id']}",
            json={"status": "RESOLVED"},
            headers=headers,
        )
        assert patch.status_code == 200
        assert patch.json()["status"] == "RESOLVED"


def test_auto_seed_and_stale_claim_recovery(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path, auto_seed_demo=True))
    headers = {"X-SOC-API-Key": "test-secret-key"}

    with TestClient(app) as client:
        stats = client.get("/api/v1/stats").json()
        assert stats["total_tickets"] == 6

        first = client.post("/api/v1/ai/claim", json={}, headers=headers).json()["ticket"]
        assert first is not None

        old_ts = (datetime.now(timezone.utc) - timedelta(seconds=300)).isoformat(timespec="seconds")
        app.state.repo._conn.execute(
            "UPDATE tickets SET ai_claimed_at = ? WHERE id = ?", (old_ts, first["id"])
        )
        app.state.repo._conn.commit()

        recovered = client.post("/api/v1/ai/claim", json={}, headers=headers).json()["ticket"]
        assert recovered is not None
        assert recovered["id"] == first["id"]
