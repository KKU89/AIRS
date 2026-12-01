from database import db
from utils.time_utils import isoformat_utc, utc_now


class BlockedIP(db.Model):
    __tablename__ = "blocked_ips"

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), unique=True, nullable=False, index=True)
    reason = db.Column(db.Text, nullable=False, default="")
    is_active = db.Column(db.Boolean, nullable=False, default=True, index=True)
    mode = db.Column(db.String(20), nullable=False, default="simulation")
    response_action_id = db.Column(db.Integer, db.ForeignKey("response_actions.id"), nullable=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id"), nullable=True)
    blocked_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    blocked_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    unblocked_at = db.Column(db.DateTime(timezone=True), nullable=True)
    unblocked_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)

    blocked_by = db.relationship("User", foreign_keys=[blocked_by_id])
    unblocked_by = db.relationship("User", foreign_keys=[unblocked_by_id])

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "ip_address": self.ip_address,
            "reason": self.reason,
            "is_active": self.is_active,
            "mode": self.mode,
            "is_simulated": self.mode == "simulation",
            "response_action_id": self.response_action_id,
            "incident_id": self.incident_id,
            "blocked_by_id": self.blocked_by_id,
            "blocked_by": self.blocked_by.username if self.blocked_by else None,
            "blocked_at": isoformat_utc(self.blocked_at),
            "unblocked_at": isoformat_utc(self.unblocked_at),
            "unblocked_by": self.unblocked_by.username if self.unblocked_by else None,
        }
