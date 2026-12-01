from flask import Blueprint, jsonify, request
from flask_jwt_extended import current_user

from models import AuditLog
from utils.auth_decorators import require_auth
from utils.pagination import paginate_query

audit_bp = Blueprint("audit", __name__, url_prefix="/api/audit-logs")

ANALYST_RESTRICTED_EVENTS = {"admin_created"}


@audit_bp.get("")
@require_auth
def list_audit_logs():
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 25, type=int)
    event_type = request.args.get("event_type", "").strip()
    status = request.args.get("status", "").strip()
    search = request.args.get("search", "").strip()

    query = AuditLog.query

    # Analysts see permitted operational audit logs only
    if current_user.role != "admin":
        query = query.filter(~AuditLog.event_type.in_(ANALYST_RESTRICTED_EVENTS))

    if event_type:
        query = query.filter(AuditLog.event_type == event_type)
    if status:
        query = query.filter(AuditLog.status == status)
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            (AuditLog.action.ilike(pattern))
            | (AuditLog.actor_username.ilike(pattern))
            | (AuditLog.event_type.ilike(pattern))
            | (AuditLog.target_id.ilike(pattern))
        )

    query = query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
    result = paginate_query(query, page=page, per_page=per_page)
    return jsonify({"audit_logs": result["items"], "pagination": result["pagination"]})
