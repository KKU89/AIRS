from database import db
from utils.time_utils import isoformat_utc, utc_now


class ResponsePolicy(db.Model):
    __tablename__ = "response_policies"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), unique=True, nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    alert_type = db.Column(db.String(64), nullable=True, index=True)
    min_severity = db.Column(db.String(20), nullable=False, default="High")
    action_type = db.Column(db.String(32), nullable=False, default="block_ip")
    require_admin_approval = db.Column(db.Boolean, nullable=False, default=True)
    auto_trigger = db.Column(db.Boolean, nullable=False, default=True)
    cooldown_minutes = db.Column(db.Integer, nullable=False, default=60)
    is_enabled = db.Column(db.Boolean, nullable=False, default=True, index=True)
    created_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    response_actions = db.relationship("ResponseAction", back_populates="policy", lazy="dynamic")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "alert_type": self.alert_type,
            "min_severity": self.min_severity,
            "action_type": self.action_type,
            "require_admin_approval": self.require_admin_approval,
            "auto_trigger": self.auto_trigger,
            "cooldown_minutes": self.cooldown_minutes,
            "is_enabled": self.is_enabled,
            "created_by_id": self.created_by_id,
            "created_at": isoformat_utc(self.created_at),
            "updated_at": isoformat_utc(self.updated_at),
        }
