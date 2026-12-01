from flask import Blueprint, jsonify, request
from flask_jwt_extended import current_user

from database import db
from models import BlockedIP, Host, Incident, ResponseAction, User
from services.audit_service import log_audit_event
from utils.auth_decorators import require_auth
from utils.pagination import paginate_query
from utils.validators import VALID_INCIDENT_STATUSES, VALID_SEVERITIES

incidents_bp = Blueprint("incidents", __name__, url_prefix="/api/incidents")


@incidents_bp.get("")
@require_auth
def list_incidents():
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 20, type=int)
    severity = request.args.get("severity", "").strip()
    status = request.args.get("status", "").strip()
    search = request.args.get("search", "").strip()

    query = Incident.query
    if severity in VALID_SEVERITIES:
        query = query.filter(Incident.severity == severity)
    if status in VALID_INCIDENT_STATUSES:
        query = query.filter(Incident.status == status)
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            (Incident.incident_uid.ilike(pattern))
            | (Incident.title.ilike(pattern))
            | (Incident.source_ip.ilike(pattern))
            | (Incident.description.ilike(pattern))
        )

    query = query.order_by(Incident.timestamp.desc(), Incident.id.desc())
    result = paginate_query(query, page=page, per_page=per_page)
    return jsonify({"incidents": result["items"], "pagination": result["pagination"]})


@incidents_bp.get("/<int:incident_id>")
@require_auth
def get_incident_detail(incident_id: int):
    incident = db.session.get(Incident, incident_id)
    if not incident:
        return jsonify({"error": "Incident not found."}), 404

    actions = [
        a.to_dict()
        for a in ResponseAction.query.filter_by(incident_id=incident.id)
        .order_by(ResponseAction.created_at.desc())
        .all()
    ]
    blocked_ip = BlockedIP.query.filter_by(ip_address=incident.source_ip, is_active=True).first()
    host = (
        Host.query.filter_by(host_identifier=incident.host_identifier).first()
        if incident.host_identifier
        else None
    )
    analysts = [
        {"id": u.id, "username": u.username, "role": u.role}
        for u in User.query.filter_by(is_active=True).order_by(User.username.asc()).all()
    ]

    return jsonify(
        {
            "incident": incident.to_dict(),
            "related_alert": incident.related_alert.to_dict() if incident.related_alert else None,
            "response_actions": actions,
            "blocked_ip": blocked_ip.to_dict() if blocked_ip else None,
            "host": host.to_dict() if host else None,
            "assignable_users": analysts,
        }
    )


@incidents_bp.patch("/<int:incident_id>")
@require_auth
def update_incident(incident_id: int):
    incident = db.session.get(Incident, incident_id)
    if not incident:
        return jsonify({"error": "Incident not found."}), 404

    data = request.get_json(silent=True) or {}
    changes: dict = {}

    if "status" in data:
        new_status = str(data["status"]).strip()
        if new_status not in VALID_INCIDENT_STATUSES:
            return (
                jsonify(
                    {
                        "error": f"Invalid status. Must be one of: {sorted(VALID_INCIDENT_STATUSES)}"
                    }
                ),
                400,
            )
        if new_status != incident.status:
            changes["status"] = {"from": incident.status, "to": new_status}
            incident.status = new_status

    if "assigned_analyst_id" in data:
        analyst_id = data["assigned_analyst_id"]
        if analyst_id is None or analyst_id == "":
            incident.assigned_analyst_id = None
            changes["assigned_analyst_id"] = None
        else:
            assignee = db.session.get(User, int(analyst_id))
            if not assignee or not assignee.is_active:
                return jsonify({"error": "Assigned user not found or inactive."}), 400
            incident.assigned_analyst_id = assignee.id
            changes["assigned_analyst"] = assignee.username

    if "resolution_notes" in data:
        incident.resolution_notes = str(data["resolution_notes"] or "").strip()
        changes["resolution_notes_updated"] = True

    log_audit_event(
        "incident_updated",
        f"User '{current_user.username}' updated incident {incident.incident_uid}.",
        actor=current_user,
        target_type="incident",
        target_id=incident.incident_uid,
        details=changes,
        commit=True,
    )
    return jsonify({"message": "Incident updated.", "incident": incident.to_dict()})
