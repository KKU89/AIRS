from flask import Blueprint, jsonify, request
from flask_jwt_extended import current_user

from database import db
from models import Alert, Incident, ResponseAction, ThreatIntelligence
from services.alert_service import generate_demo_alert_payload, validate_and_create_alert
from services.audit_service import log_audit_event
from utils.auth_decorators import require_auth
from utils.pagination import paginate_query
from utils.validators import VALID_ALERT_STATUSES, VALID_SEVERITIES, normalize_alert_type

alerts_bp = Blueprint("alerts", __name__, url_prefix="/api/alerts")


@alerts_bp.get("")
@require_auth
def list_alerts():
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 20, type=int)
    severity = request.args.get("severity", "").strip()
    status = request.args.get("status", "").strip()
    source = request.args.get("source", "").strip().lower()
    alert_type = request.args.get("alert_type", "").strip()
    search = request.args.get("search", "").strip()

    query = Alert.query
    if severity in VALID_SEVERITIES:
        query = query.filter(Alert.severity == severity)
    if status in VALID_ALERT_STATUSES:
        query = query.filter(Alert.status == status)
    if source:
        query = query.filter(Alert.source == source)
    if alert_type:
        norm = normalize_alert_type(alert_type)
        if norm:
            query = query.filter(Alert.alert_type == norm)
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            (Alert.alert_uid.ilike(pattern))
            | (Alert.source_ip.ilike(pattern))
            | (Alert.destination_ip.ilike(pattern))
            | (Alert.description.ilike(pattern))
            | (Alert.host_identifier.ilike(pattern))
        )

    query = query.order_by(Alert.timestamp.desc(), Alert.id.desc())
    result = paginate_query(query, page=page, per_page=per_page)
    return jsonify({"alerts": result["items"], "pagination": result["pagination"]})


@alerts_bp.post("")
@require_auth
def create_alert():
    data = request.get_json(silent=True) or {}
    result, error, status_code = validate_and_create_alert(
        data, actor=current_user, default_source="manual"
    )
    if error:
        return jsonify({"error": error}), status_code
    return jsonify({"message": "Alert ingested and classified.", **result}), status_code


@alerts_bp.post("/demo")
@require_auth
def create_demo_alert():
    data = request.get_json(silent=True) or {}
    scenario_index = data.get("scenario_index")
    payload = generate_demo_alert_payload(
        scenario_index if isinstance(scenario_index, int) else None
    )
    result, error, status_code = validate_and_create_alert(
        payload, actor=current_user, default_source="demo"
    )
    if error:
        return jsonify({"error": error}), status_code
    return jsonify({"message": "Demo alert generated and processed.", **result}), status_code


@alerts_bp.get("/<int:alert_id>")
@require_auth
def get_alert_detail(alert_id: int):
    alert = db.session.get(Alert, alert_id)
    if not alert:
        return jsonify({"error": "Alert not found."}), 404

    related_incidents = [
        inc.to_dict()
        for inc in Incident.query.filter_by(related_alert_id=alert.id)
        .order_by(Incident.created_at.desc())
        .all()
    ]
    related_ti = [
        ti.to_dict()
        for ti in ThreatIntelligence.query.filter_by(ip_address=alert.source_ip)
        .order_by(ThreatIntelligence.checked_at.desc())
        .limit(5)
        .all()
    ]
    related_actions = [
        act.to_dict()
        for act in ResponseAction.query.filter_by(alert_id=alert.id)
        .order_by(ResponseAction.created_at.desc())
        .all()
    ]

    return jsonify(
        {
            "alert": alert.to_dict(),
            "incidents": related_incidents,
            "threat_intelligence": related_ti,
            "response_actions": related_actions,
        }
    )


@alerts_bp.patch("/<int:alert_id>")
@require_auth
def update_alert_status(alert_id: int):
    alert = db.session.get(Alert, alert_id)
    if not alert:
        return jsonify({"error": "Alert not found."}), 404

    data = request.get_json(silent=True) or {}
    new_status = str(data.get("status") or "").strip()
    if new_status not in VALID_ALERT_STATUSES:
        return (
            jsonify(
                {
                    "error": f"Invalid status. Must be one of: {sorted(VALID_ALERT_STATUSES)}"
                }
            ),
            400,
        )

    old_status = alert.status
    alert.status = new_status
    log_audit_event(
        "alert_updated",
        f"Alert {alert.alert_uid} status updated: {old_status} -> {new_status}.",
        actor=current_user,
        target_type="alert",
        target_id=alert.alert_uid,
        details={"old_status": old_status, "new_status": new_status},
        commit=True,
    )
    return jsonify({"message": "Alert updated.", "alert": alert.to_dict()})
