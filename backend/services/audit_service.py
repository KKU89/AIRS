from flask import has_request_context, request

from database import db
from models import AuditLog, User


def log_audit_event(
    event_type: str,
    action: str,
    *,
    actor: User | None = None,
    actor_username: str | None = None,
    actor_role: str | None = None,
    target_type: str | None = None,
    target_id: str | int | None = None,
    details: dict | None = None,
    ip_address: str | None = None,
    status: str = "success",
    commit: bool = False,
) -> AuditLog:
    resolved_ip = ip_address
    if resolved_ip is None and has_request_context():
        forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        resolved_ip = forwarded or request.remote_addr

    entry = AuditLog(
        event_type=event_type,
        actor_id=actor.id if actor else None,
        actor_username=actor.username if actor else actor_username,
        actor_role=actor.role if actor else actor_role,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        action=action,
        details=details,
        ip_address=resolved_ip,
        status=status,
    )
    db.session.add(entry)
    if commit:
        db.session.commit()
    return entry
