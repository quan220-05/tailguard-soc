from __future__ import annotations

import logging

import httpx

from tailguard.common.config import Settings
from tailguard.common.schemas import SEVERITY_RANK, TicketDetail

logger = logging.getLogger("tailguard.notifier")


def _should_notify(severity: str, min_severity: str) -> bool:
    return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(min_severity, 3)


def format_ticket_alert(ticket: TicketDetail, enriched: bool = False) -> str:
    lines = [
        f"[{ticket.severity}] TailGuard-SOC Ticket {ticket.ticket_uid}",
        f"Time: {ticket.last_seen_at}",
        f"Host: {ticket.host} ({ticket.os_type})",
        f"Rule: {ticket.rule_id} — {ticket.rule_title}",
        f"MITRE: {ticket.mitre_tactic} ({ticket.mitre_technique})",
    ]
    if enriched and ticket.ai_summary_vi:
        lines.append("")
        lines.append(f"AI Tóm tắt ({ticket.ai_model or 'Gemma 4 12B'}):")
        lines.append(ticket.ai_summary_vi)
        if ticket.ai_recommended_actions:
            lines.append("Khuyến nghị:")
            for idx, act in enumerate(ticket.ai_recommended_actions[:3], start=1):
                lines.append(f"{idx}. {act}")
    else:
        lines.append(f"Mô tả luật: {ticket.rule_description}")
        lines.append("Trạng thái AI: Đang chờ Gemma 4 12B trên Main PC phân tích...")
    return "\n".join(lines)


async def send_ticket_notification(
    settings: Settings, ticket: TicketDetail, enriched: bool = False
) -> None:
    if not _should_notify(ticket.severity, settings.alert_min_severity):
        return

    has_telegram = bool(settings.telegram_bot_token and settings.telegram_chat_id)
    has_discord = bool(settings.discord_webhook_url)
    if not has_telegram and not has_discord:
        return

    message = format_ticket_alert(ticket, enriched=enriched)

    async with httpx.AsyncClient(timeout=10.0) as client:
        if has_telegram:
            try:
                url = f"https://api.telegram.org/bot{settings.telegram_bot_token}/sendMessage"
                await client.post(
                    url,
                    json={"chat_id": settings.telegram_chat_id, "text": message[:4000]},
                )
            except Exception as exc:
                logger.warning("Telegram notification failed: %s", exc)

        if has_discord:
            try:
                await client.post(
                    settings.discord_webhook_url,
                    json={"content": f"```\n{message[:1900]}\n```"},
                )
            except Exception as exc:
                logger.warning("Discord notification failed: %s", exc)
