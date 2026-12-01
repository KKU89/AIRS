from flask import Blueprint, jsonify, request
from flask_jwt_extended import current_user

from actions.ip_blocker import rollback_ip_block
from database import db
from models import BlockedIP, Host, ResponsePolicy
from services.audit_service import log_audit_event
from utils.auth_decorators import require_admin, require_auth
from utils.pagination import paginate_query
from utils.validators import VALID_SEVERITIES, normalize_alert_type, validate_host_identifier, validate_ip_address

policies_bp = Blueprint("policies", __name__, url_prefix="/api")


@policies_bp.get("/policies")
@require_auth
def list_policies():
    policies = ResponsePolicy.query.order_by(ResponsePolicy.id.asc()).all()
    return jsonify({"policies": [p.to_dict() for p in policies]})


@policies_bp.post("/policies")
@require_admin
def create_policy():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name") or "").strip()
    if len(name) < 3:
        return jsonify({"error": "Policy name must be at least 3 characters."}), 400

    if ResponsePolicy.query.filter_by(name=name).first():
        return jsonify({"error": "A policy with this name already exists."}), 409

    raw_type = data.get("alert_type")
    alert_type = normalize_alert_type(raw_type) if raw_type else None
    if raw_type and not alert_type:
        return jsonify({"error": "Invalid alert_type."}), 400

    min_severity = str(data.get("min_severity") or "High").strip()
    if min_severity not in VALID_SEVERITIES:
        return jsonify({"error": "Invalid min_severity."}), 400

    action_type = str(data.get("action_type") or "block_ip").strip()
    if action_type not in ("block_ip", "isolate_host"):
        return jsonify({"error": "action_type must be 'block_ip' or 'isolate_host'."}), 400

    policy = ResponsePolicy(
        name=name,
        description=str(data.get("description") or "").strip(),
        alert_type=alert_type,
        min_severity=min_severity,
        action_type=action_type,
        require_admin_approval=bool(data.get("require_admin_approval", True)),
        auto_trigger=bool(data.get("auto_trigger", True)),
        cooldown_minutes=max(1, int(data.get("cooldown_minutes", 60))),
        is_enabled=bool(data.get("is_enabled", True)),
        created_by_id=current_user.id,
    )
    db.session.add(policy)
    db.session.flush()

    log_audit_event(
        "configuration_changed",
        f"Admin '{current_user.username}' created response policy '{policy.name}'.",
        actor=current_user,
        target_type="response_policy",
        target_id=policy.id,
        commit=True,
    )
    return jsonify({"message": "Response policy created.", "policy": policy.to_dict()}), 201


@policies_bp.patch("/policies/<int:policy_id>")
@require_admin
def update_policy(policy_id: int):
    policy = db.session.get(ResponsePolicy, policy_id)
    if not policy:
        return jsonify({"error": "Response policy not found."}), 404

    data = request.get_json(silent=True) or {}
    if "description" in data:
        policy.description = str(data["description"]).strip()
    if "min_severity" in data:
        sev = str(data["min_severity"]).strip()
        if sev not in VALID_SEVERITIES:
            return jsonify({"error": "Invalid min_severity."}), 400
        policy.min_severity = sev
    if "is_enabled" in data:
        policy.is_enabled = bool(data["is_enabled"])
    if "auto_trigger" in data:
        policy.auto_trigger = bool(data["auto_trigger"])
    if "require_admin_approval" in data:
        policy.require_admin_approval = bool(data["require_admin_approval"])
    if "cooldown_minutes" in data:
        policy.cooldown_minutes = max(1, int(data["cooldown_minutes"]))

    log_audit_event(
        "configuration_changed",
        f"Admin '{current_user.username}' updated response policy '{policy.name}'.",
        actor=current_user,
        target_type="response_policy",
        target_id=policy.id,
        details={"is_enabled": policy.is_enabled, "min_severity": policy.min_severity},
        commit=True,
    )
    return jsonify({"message": "Response policy updated.", "policy": policy.to_dict()})


@policies_bp.get("/blocked-ips")
@require_auth
def list_blocked_ips():
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 20, type=int)
    active_only = request.args.get("active_only", "").lower() == "true"
    search = request.args.get("search", "").strip()

    query = BlockedIP.query
    if active_only:
        query = query.filter_by(is_active=True)
    if search:
        query = query.filter(BlockedIP.ip_address.ilike(f"%{search}%"))

    query = query.order_by(BlockedIP.blocked_at.desc(), BlockedIP.id.desc())
    result = paginate_query(query, page=page, per_page=per_page)
    return jsonify({"blocked_ips": result["items"], "pagination": result["pagination"]})


@policies_bp.post("/blocked-ips/<int:blocked_id>/unblock")
@require_admin
def unblock_ip(blocked_id: int):
    blocked = db.session.get(BlockedIP, blocked_id)
    if not blocked:
        return jsonify({"error": "Blocked IP record not found."}), 404

    ok, details = rollback_ip_block(
        target_ip=blocked.ip_address,
        reason="Manual unblock from Blocked IPs console",
        actor=current_user,
    )
    if not ok:
        return jsonify({"error": details.get("error", "Unblock failed")}), 400

    log_audit_event(
        "response_rollback",
        f"Admin '{current_user.username}' manually unblocked IP {blocked.ip_address}.",
        actor=current_user,
        target_type="blocked_ip",
        target_id=blocked.ip_address,
        commit=True,
    )
    return jsonify({"message": details["message"], "blocked_ip": blocked.to_dict()})


@policies_bp.get("/hosts")
@require_auth
def list_hosts():
    hosts = Host.query.order_by(Host.host_identifier.asc()).all()
    return jsonify({"hosts": [h.to_dict() for h in hosts]})


@policies_bp.post("/hosts")
@require_admin
def create_host():
    data = request.get_json(silent=True) or {}
    ok, host_id = validate_host_identifier(data.get("host_identifier"))
    if not ok or not host_id:
        return jsonify({"error": "Invalid host_identifier."}), 400

    if Host.query.filter_by(host_identifier=host_id).first():
        return jsonify({"error": "Host already exists."}), 409

    ip_addr = data.get("ip_address")
    norm_ip = None
    if ip_addr:
        ip_ok, norm_ip, _ = validate_ip_address(str(ip_addr))
        if not ip_ok:
            return jsonify({"error": "Invalid host ip_address."}), 400

    host = Host(
        host_identifier=host_id,
        hostname=str(data.get("hostname") or host_id.lower()).strip(),
        ip_address=norm_ip,
        os_type=str(data.get("os_type") or "Linux").strip(),
        department=str(data.get("department") or "Operations").strip(),
    )
    db.session.add(host)
    db.session.commit()
    return jsonify({"message": "Host registered.", "host": host.to_dict()}), 201
