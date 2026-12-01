from flask import Blueprint, jsonify, request
from flask_jwt_extended import current_user

from database import db
from models import Notification
from services.notification_service import dispatch_notification
from utils.auth_decorators import require_admin, require_auth
from utils.pagination import paginate_query

notifications_bp = Blueprint("notifications", __name__, url_prefix="/api/notifications")


@notifications_bp.get("")
@require_auth
def list_notifications():
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 20, type=int)
    unread_only = request.args.get("unread_only", "").lower() == "true"
    event_type = request.args.get("event_type", "").strip()

    query = Notification.query
    if unread_only:
        query = query.filter_by(is_read=False)
    if event_type:
        query = query.filter_by(event_type=event_type)

    query = query.order_by(Notification.created_at.desc(), Notification.id.desc())
    result = paginate_query(query, page=page, per_page=per_page)
    unread_count = Notification.query.filter_by(is_read=False).count()
    return jsonify(
        {
            "notifications": result["items"],
            "unread_count": unread_count,
            "pagination": result["pagination"],
        }
    )


@notifications_bp.patch("/<int:notification_id>/read")
@require_auth
def mark_notification_read(notification_id: int):
    notif = db.session.get(Notification, notification_id)
    if not notif:
        return jsonify({"error": "Notification not found."}), 404
    notif.is_read = True
    db.session.commit()
    return jsonify({"message": "Notification marked as read.", "notification": notif.to_dict()})


@notifications_bp.post("/read-all")
@require_auth
def mark_all_read():
    Notification.query.filter_by(is_read=False).update({"is_read": True})
    db.session.commit()
    return jsonify({"message": "All notifications marked as read."})


@notifications_bp.post("/test-telegram")
@require_admin
def test_telegram_notification():
    notif = dispatch_notification(
        event_type="system",
        title="AIRS Integration Verification",
        message=f"Test notification triggered by administrator '{current_user.username}'.",
        severity="Info",
        actor=current_user,
    )
    db.session.commit()
    status_code = 200 if notif.telegram_sent else 200
    return (
        jsonify(
            {
                "message": (
                    "Telegram test notification delivered."
                    if notif.telegram_sent
                    else f"Dashboard notification recorded; Telegram status: {notif.telegram_status}."
                ),
                "notification": notif.to_dict(),
            }
        ),
        status_code,
    )
