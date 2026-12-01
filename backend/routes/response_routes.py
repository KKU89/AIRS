from flask import Blueprint, jsonify, request
from flask_jwt_extended import current_user

from database import db
from engine.automation_engine import (
    approve_response_action,
    create_response_request,
    execute_response_action,
    reject_response_action,
    rollback_response_action,
)
from models import Incident, ResponseAction
from utils.auth_decorators import require_admin, require_auth
from utils.pagination import paginate_query
from utils.validators import VALID_RESPONSE_STATUSES

responses_bp = Blueprint("responses", __name__, url_prefix="/api/responses")


@responses_bp.get("")
@require_auth
def list_responses():
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 20, type=int)
    status = request.args.get("status", "").strip()
    action_type = request.args.get("action_type", "").strip()
    search = request.args.get("search", "").strip()

    query = ResponseAction.query
    if status in VALID_RESPONSE_STATUSES:
        query = query.filter(ResponseAction.status == status)
    if action_type in ("block_ip", "isolate_host"):
        query = query.filter(ResponseAction.action_type == action_type)
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            (ResponseAction.action_uid.ilike(pattern))
            | (ResponseAction.target.ilike(pattern))
            | (ResponseAction.reason.ilike(pattern))
        )

    query = query.order_by(ResponseAction.created_at.desc(), ResponseAction.id.desc())
    result = paginate_query(query, page=page, per_page=per_page)
    return jsonify({"responses": result["items"], "pagination": result["pagination"]})


@responses_bp.post("")
@require_auth
def submit_response_request():
    data = request.get_json(silent=True) or {}
    action_type = str(data.get("action_type") or "").strip()
    target = str(data.get("target") or "").strip()
    reason = str(data.get("reason") or "Manual analyst response request").strip()
    incident_id = data.get("incident_id")
    alert_id = data.get("alert_id")

    if incident_id is not None:
        inc = db.session.get(Incident, int(incident_id))
        if not inc:
            return jsonify({"error": "Referenced incident not found."}), 404
        if alert_id is None:
            alert_id = inc.related_alert_id

    action, err = create_response_request(
        action_type=action_type,
        target=target,
        reason=reason,
        incident_id=int(incident_id) if incident_id else None,
        alert_id=int(alert_id) if alert_id else None,
        actor=current_user,
        notify=True,
    )
    if err:
        return jsonify({"error": err}), 400

    db.session.commit()
    return (
        jsonify(
            {
                "message": "Response request submitted and pending administrator approval.",
                "response": action.to_dict(),
            }
        ),
        201,
    )


@responses_bp.post("/<int:action_id>/approve")
@require_admin
def approve_response(action_id: int):
    action = db.session.get(ResponseAction, action_id)
    if not action:
        return jsonify({"error": "Response action not found."}), 404

    ok, msg = approve_response_action(action, admin_user=current_user)
    if not ok:
        return jsonify({"error": msg}), 400

    db.session.commit()
    return jsonify({"message": msg, "response": action.to_dict()})


@responses_bp.post("/<int:action_id>/reject")
@require_admin
def reject_response(action_id: int):
    action = db.session.get(ResponseAction, action_id)
    if not action:
        return jsonify({"error": "Response action not found."}), 404

    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason") or "Rejected by administrator").strip()
    ok, msg = reject_response_action(action, admin_user=current_user, reason=reason)
    if not ok:
        return jsonify({"error": msg}), 400

    db.session.commit()
    return jsonify({"message": msg, "response": action.to_dict()})


@responses_bp.post("/<int:action_id>/execute")
@require_admin
def execute_response(action_id: int):
    action = db.session.get(ResponseAction, action_id)
    if not action:
        return jsonify({"error": "Response action not found."}), 404

    ok, msg = execute_response_action(action, actor=current_user)
    db.session.commit()
    if not ok:
        return jsonify({"error": msg, "response": action.to_dict()}), 400
    return jsonify({"message": msg, "response": action.to_dict()})


@responses_bp.post("/<int:action_id>/rollback")
@require_admin
def rollback_response(action_id: int):
    action = db.session.get(ResponseAction, action_id)
    if not action:
        return jsonify({"error": "Response action not found."}), 404

    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason") or "Manual administrator rollback").strip()
    ok, msg = rollback_response_action(action, admin_user=current_user, reason=reason)
    if not ok:
        return jsonify({"error": msg}), 400

    db.session.commit()
    return jsonify({"message": msg, "response": action.to_dict()})
