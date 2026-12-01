from flask import current_app

from database import db
from models import Notification, SystemSetting, User
from services.audit_service import log_audit_event
from utils.id_generator import generate_uid


def get_notification_preferences() -> dict:
    defaults = {
        "notify_critical_alert": True,
        "notify_high_incident": True,
        "notify_pending_approval": True,
        "notify_response_result": True,
    }
    setting = SystemSetting.query.filter_by(key="notification_preferences").first()
    if setting and isinstance(setting.value, dict):
        defaults.update({k: bool(v) for k, v in setting.value.items() if k in defaults})
    return defaults


def dispatch_notification(
    *,
    event_type: str,
    title: str,
    message: str,
    severity: str = "Info",
    related_alert_id: int | None = None,
    related_incident_id: int | None = None,
    related_action_id: int | None = None,
    actor: User | None = None,
) -> Notification:
    """
    Persist an internal dashboard notification and attempt Telegram delivery
    when configured. Dashboard notifications always work even if Telegram is unconfigured.
    """
    telegram_sent = False
    telegram_status = "skipped_unconfigured"
    telegram_message_id = None
    telegram_error = None
    channel = "dashboard"

    bot_token = current_app.config.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = current_app.config.get("TELEGRAM_CHAT_ID", "")

    if bot_token and chat_id:
        try:
            from integrations.telegram import send_telegram_alert

            result = send_telegram_alert(
                title=title,
                message=message,
                severity=severity,
                event_type=event_type,
                bot_token=bot_token,
                chat_id=chat_id,
                timeout=current_app.config.get("TELEGRAM_TIMEOUT_SECONDS", 10),
            )
            if result.get("ok"):
                telegram_sent = True
                telegram_status = "sent"
                telegram_message_id = str(result.get("message_id") or "")
                channel = "both"
            else:
                telegram_status = "failed"
                telegram_error = result.get("error") or "Telegram API error"
        except ImportError:
            telegram_status = "skipped_unconfigured"
        except Exception as exc:
            telegram_status = "failed"
            telegram_error = str(exc)

    notif = Notification(
        notification_uid=generate_uid("NTF"),
        event_type=event_type,
        title=title,
        message=message,
        severity=severity,
        channel=channel,
        telegram_sent=telegram_sent,
        telegram_status=telegram_status,
        telegram_message_id=telegram_message_id,
        telegram_error=telegram_error,
        related_alert_id=related_alert_id,
        related_incident_id=related_incident_id,
        related_action_id=related_action_id,
    )
    db.session.add(notif)
    db.session.flush()

    log_audit_event(
        "notification_dispatched" if telegram_status != "failed" else "api_failure",
        f"Notification '{notif.notification_uid}' ({event_type}) recorded (telegram={telegram_status}).",
        actor=actor,
        target_type="notification",
        target_id=notif.notification_uid,
        details={
            "event_type": event_type,
            "telegram_sent": telegram_sent,
            "telegram_status": telegram_status,
            "telegram_error": telegram_error,
        },
        status="success" if telegram_status != "failed" else "warning",
    )
    return notif
