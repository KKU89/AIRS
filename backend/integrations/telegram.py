import html
import requests

TELEGRAM_API_BASE = "https://api.telegram.org"

SEVERITY_TAGS = {
    "Critical": "[CRITICAL]",
    "High": "[HIGH]",
    "Medium": "[MEDIUM]",
    "Low": "[LOW]",
    "Info": "[INFO]",
}


def format_telegram_message(*, title: str, message: str, severity: str, event_type: str) -> str:
    tag = SEVERITY_TAGS.get(severity, f"[{severity.upper()}]")
    safe_title = html.escape(title)
    safe_message = html.escape(message)
    safe_event = html.escape(event_type)
    return (
        f"<b>AIRS Security Notification {tag}</b>\n"
        f"<b>Event:</b> <code>{safe_event}</code>\n"
        f"<b>Title:</b> {safe_title}\n"
        f"<b>Details:</b> {safe_message}"
    )


def send_telegram_alert(
    *,
    title: str,
    message: str,
    severity: str = "Info",
    event_type: str = "system",
    bot_token: str,
    chat_id: str,
    timeout: int = 10,
) -> dict:
    """
    Send a formatted notification via the Telegram Bot API sendMessage endpoint.
    Never raises on network/API errors; returns structured status dictionary.
    """
    if not bot_token or not chat_id:
        return {
            "ok": False,
            "error": "TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID is not configured.",
            "error_type": "missing_credentials",
        }

    url = f"{TELEGRAM_API_BASE}/bot{bot_token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": format_telegram_message(
            title=title, message=message, severity=severity, event_type=event_type
        ),
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }

    try:
        resp = requests.post(url, json=payload, timeout=timeout)
    except requests.Timeout:
        return {
            "ok": False,
            "error": f"Telegram API request timed out after {timeout}s.",
            "error_type": "timeout",
        }
    except requests.RequestException as exc:
        return {
            "ok": False,
            "error": f"Telegram API connection error: {exc}",
            "error_type": "network_error",
        }

    try:
        data = resp.json()
    except ValueError:
        return {
            "ok": False,
            "error": f"Telegram API returned non-JSON HTTP {resp.status_code}.",
            "error_type": "invalid_response",
        }

    if not resp.ok or not data.get("ok"):
        desc = data.get("description") or f"HTTP {resp.status_code}"
        error_type = "rate_limit" if resp.status_code == 429 else "api_error"
        return {
            "ok": False,
            "error": f"Telegram API error: {desc}",
            "error_type": error_type,
        }

    result_obj = data.get("result") or {}
    return {
        "ok": True,
        "message_id": result_obj.get("message_id"),
        "chat_id": str((result_obj.get("chat") or {}).get("id", chat_id)),
    }


def verify_telegram_bot(*, bot_token: str, timeout: int = 10) -> dict:
    if not bot_token:
        return {"ok": False, "error": "TELEGRAM_BOT_TOKEN is not configured."}
    url = f"{TELEGRAM_API_BASE}/bot{bot_token}/getMe"
    try:
        resp = requests.get(url, timeout=timeout)
        data = resp.json()
        if resp.ok and data.get("ok"):
            bot_info = data.get("result") or {}
            return {
                "ok": True,
                "bot_username": bot_info.get("username"),
                "bot_name": bot_info.get("first_name"),
            }
        return {"ok": False, "error": data.get("description", f"HTTP {resp.status_code}")}
    except requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}
