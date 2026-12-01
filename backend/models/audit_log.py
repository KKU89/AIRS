from sqlalchemy import event

from database import db
from utils.time_utils import isoformat_utc, utc_now


class AuditLog(db.Model):
    """Append-only audit trail. Updates and deletes are blocked at the ORM layer."""

    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    event_type = db.Column(db.String(64), nullable=False, index=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    actor_username = db.Column(db.String(80), nullable=True)
    actor_role = db.Column(db.String(32), nullable=True)
    target_type = db.Column(db.String(64), nullable=True)
    target_id = db.Column(db.String(64), nullable=True)
    action = db.Column(db.String(255), nullable=False)
    details = db.Column(db.JSON, nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    status = db.Column(db.String(32), nullable=False, default="success")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "event_type": self.event_type,
            "actor_id": self.actor_id,
            "actor_username": self.actor_username,
            "actor_role": self.actor_role,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "action": self.action,
            "details": self.details,
            "ip_address": self.ip_address,
            "status": self.status,
            "created_at": isoformat_utc(self.created_at),
        }


@event.listens_for(AuditLog, "before_update")
def _prevent_audit_log_update(mapper, connection, target):
    raise PermissionError("AuditLog records are append-only and cannot be modified.")


@event.listens_for(AuditLog, "before_delete")
def _prevent_audit_log_delete(mapper, connection, target):
    raise PermissionError("AuditLog records are append-only and cannot be deleted.")
