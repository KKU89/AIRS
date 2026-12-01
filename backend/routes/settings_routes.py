from flask import Blueprint, current_app, jsonify, request
from flask_jwt_extended import current_user

from database import db
from engine.rule_engine import get_rule_thresholds
from models import SystemSetting
from services.audit_service import log_audit_event
from services.notification_service import get_notification_preferences
from utils.auth_decorators import require_admin, require_auth

settings_bp = Blueprint("settings", __name__, url_prefix="/api/settings")


@settings_bp.get("")
@require_auth
def get_settings():
    return jsonify(
        {
            "rule_thresholds": get_rule_thresholds(),
            "notification_preferences": get_notification_preferences(),
            "response_mode": current_app.config.get("RESPONSE_MODE", "simulation"),
            "allow_real_response": current_app.config.get("ALLOW_REAL_RESPONSE", False),
        }
    )


@settings_bp.put("/rule-thresholds")
@require_admin
def update_rule_thresholds():
    data = request.get_json(silent=True) or {}
    current = get_rule_thresholds()

    updated = dict(current)
    for key in current:
        if key in data:
            try:
                val = int(data[key])
                if val < 1:
                    return jsonify({"error": f"{key} must be >= 1."}), 400
                updated[key] = val
            except (TypeError, ValueError):
                return jsonify({"error": f"{key} must be an integer."}), 400

    if not (
        updated["failed_login_low_max"]
        < updated["failed_login_medium_max"]
        < updated["failed_login_high_max"]
        < updated["failed_login_critical_min"]
    ):
        return (
            jsonify(
                {
                    "error": "Failed-login thresholds must satisfy low_max < medium_max < high_max < critical_min."
                }
            ),
            400,
        )

    setting = SystemSetting.query.filter_by(key="rule_thresholds").first()
    if not setting:
        setting = SystemSetting(
            key="rule_thresholds",
            value=updated,
            description="Configurable severity classification thresholds.",
            updated_by_id=current_user.id,
        )
        db.session.add(setting)
    else:
        setting.value = updated
        setting.updated_by_id = current_user.id

    log_audit_event(
        "configuration_changed",
        f"Admin '{current_user.username}' updated rule engine thresholds.",
        actor=current_user,
        target_type="system_setting",
        target_id="rule_thresholds",
        details=updated,
        commit=True,
    )
    return jsonify({"message": "Rule thresholds updated.", "rule_thresholds": updated})


@settings_bp.put("/notifications")
@require_admin
def update_notification_preferences():
    data = request.get_json(silent=True) or {}
    current = get_notification_preferences()
    updated = {k: bool(data.get(k, current[k])) for k in current}

    setting = SystemSetting.query.filter_by(key="notification_preferences").first()
    if not setting:
        setting = SystemSetting(
            key="notification_preferences",
            value=updated,
            description="Notification trigger toggles.",
            updated_by_id=current_user.id,
        )
        db.session.add(setting)
    else:
        setting.value = updated
        setting.updated_by_id = current_user.id

    log_audit_event(
        "configuration_changed",
        f"Admin '{current_user.username}' updated notification preferences.",
        actor=current_user,
        target_type="system_setting",
        target_id="notification_preferences",
        details=updated,
        commit=True,
    )
    return jsonify(
        {
            "message": "Notification preferences updated.",
            "notification_preferences": updated,
        }
    )
