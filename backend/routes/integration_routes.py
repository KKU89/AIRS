from flask import Blueprint, current_app, jsonify, request

from integrations.telegram import verify_telegram_bot
from models import AuditLog, Notification, ThreatIntelligence
from utils.auth_decorators import require_auth

integrations_bp = Blueprint("integrations", __name__, url_prefix="/api/integrations")


def _mask_secret(value: str) -> str | None:
    if not value:
        return None
    if len(value) <= 6:
        return "*" * len(value)
    return f"{value[:3]}...{value[-4:]}"


@integrations_bp.get("/status")
@require_auth
def get_integrations_status():
    verify_live = request.args.get("verify", "").lower() == "true"

    abuse_key = current_app.config.get("ABUSEIPDB_API_KEY", "")
    tg_token = current_app.config.get("TELEGRAM_BOT_TOKEN", "")
    tg_chat = current_app.config.get("TELEGRAM_CHAT_ID", "")

    last_abuse = (
        ThreatIntelligence.query.filter_by(source_mode="live_api")
        .order_by(ThreatIntelligence.checked_at.desc())
        .first()
    )
    abuse_failures = AuditLog.query.filter_by(event_type="api_failure").count()

    last_tg = (
        Notification.query.filter_by(telegram_sent=True)
        .order_by(Notification.created_at.desc())
        .first()
    )

    tg_live_check = None
    if verify_live and tg_token:
        tg_live_check = verify_telegram_bot(
            bot_token=tg_token,
            timeout=current_app.config.get("TELEGRAM_TIMEOUT_SECONDS", 10),
        )

    return jsonify(
        {
            "allowed_external_apis": ["AbuseIPDB", "Telegram Bot API"],
            "integrations": {
                "abuseipdb": {
                    "name": "AbuseIPDB",
                    "configured": bool(abuse_key),
                    "key_preview": _mask_secret(abuse_key),
                    "endpoint": current_app.config.get("ABUSEIPDB_BASE_URL"),
                    "total_live_checks": ThreatIntelligence.query.filter_by(
                        source_mode="live_api"
                    ).count(),
                    "total_demo_checks": ThreatIntelligence.query.filter_by(
                        source_mode="demo"
                    ).count(),
                    "last_live_check_at": (
                        last_abuse.to_dict()["checked_at"] if last_abuse else None
                    ),
                    "api_failure_count": abuse_failures,
                },
                "telegram": {
                    "name": "Telegram Bot API",
                    "configured": bool(tg_token and tg_chat),
                    "token_preview": _mask_secret(tg_token),
                    "chat_id_preview": _mask_secret(tg_chat),
                    "total_sent": Notification.query.filter_by(telegram_sent=True).count(),
                    "total_failed": Notification.query.filter_by(
                        telegram_status="failed"
                    ).count(),
                    "last_sent_at": last_tg.to_dict()["created_at"] if last_tg else None,
                    "live_bot_check": tg_live_check,
                },
            },
        }
    )
