from database import db
from models import BlockedIP, ResponseAction, User
from utils.time_utils import utc_now
from utils.validators import validate_ip_address


def execute_ip_block(
    *,
    target_ip: str,
    reason: str,
    mode: str,
    action: ResponseAction,
    actor: User | None = None,
    allow_real_response: bool = False,
) -> tuple[bool, dict]:
    valid, normalized_ip, ip_version = validate_ip_address(target_ip)
    if not valid or not normalized_ip:
        return False, {"error": f"Invalid IP address for blocking: {target_ip}"}

    if mode == "real" and not allow_real_response:
        return False, {
            "error": "Real response execution is disabled. Explicit ALLOW_REAL_RESPONSE authorization is required."
        }

    existing = BlockedIP.query.filter_by(ip_address=normalized_ip).first()
    now = utc_now()
    if existing:
        existing.reason = reason
        existing.is_active = True
        existing.mode = mode
        existing.response_action_id = action.id
        existing.incident_id = action.incident_id
        existing.blocked_by_id = actor.id if actor else action.approved_by_id
        existing.blocked_at = now
        existing.unblocked_at = None
        existing.unblocked_by_id = None
        blocked = existing
    else:
        blocked = BlockedIP(
            ip_address=normalized_ip,
            reason=reason,
            is_active=True,
            mode=mode,
            response_action_id=action.id,
            incident_id=action.incident_id,
            blocked_by_id=actor.id if actor else action.approved_by_id,
            blocked_at=now,
        )
        db.session.add(blocked)

    db.session.flush()
    return True, {
        "action": "block_ip",
        "target_ip": normalized_ip,
        "ip_version": ip_version,
        "mode": mode,
        "simulated": mode == "simulation",
        "blocked_ip_id": blocked.id,
        "message": (
            f"[SIMULATION] IP {normalized_ip} added to AIRS simulated blocklist."
            if mode == "simulation"
            else f"[REAL-AUTHORIZED] IP {normalized_ip} enforcement adapter invoked."
        ),
    }


def rollback_ip_block(*, target_ip: str, reason: str, actor: User | None = None) -> tuple[bool, dict]:
    valid, normalized_ip, _ = validate_ip_address(target_ip)
    if not valid or not normalized_ip:
        return False, {"error": f"Invalid IP address for rollback: {target_ip}"}

    blocked = BlockedIP.query.filter_by(ip_address=normalized_ip).first()
    if not blocked or not blocked.is_active:
        return True, {
            "action": "rollback_ip_block",
            "target_ip": normalized_ip,
            "message": f"IP {normalized_ip} was already unblocked.",
        }

    blocked.is_active = False
    blocked.unblocked_at = utc_now()
    blocked.unblocked_by_id = actor.id if actor else None
    db.session.flush()
    return True, {
        "action": "rollback_ip_block",
        "target_ip": normalized_ip,
        "reason": reason,
        "message": f"IP {normalized_ip} removed from active blocklist (rolled back).",
    }
