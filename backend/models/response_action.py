from database import db
from utils.time_utils import isoformat_utc, utc_now


class ResponseAction(db.Model):
    __tablename__ = "response_actions"

    id = db.Column(db.Integer, primary_key=True)
    action_uid = db.Column(db.String(40), unique=True, nullable=False, index=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id"), nullable=True, index=True)
    alert_id = db.Column(db.Integer, db.ForeignKey("alerts.id"), nullable=True, index=True)
    policy_id = db.Column(db.Integer, db.ForeignKey("response_policies.id"), nullable=True)
    action_type = db.Column(db.String(32), nullable=False, index=True)
    target = db.Column(db.String(128), nullable=False, index=True)
    execution_mode = db.Column(db.String(20), nullable=False, default="simulation")
    status = db.Column(db.String(32), nullable=False, default="Pending", index=True)
    reason = db.Column(db.Text, nullable=False, default="")
    verification_result = db.Column(db.Text, nullable=True)
    execution_details = db.Column(db.JSON, nullable=True)
    requested_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    approved_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    approved_at = db.Column(db.DateTime(timezone=True), nullable=True)
    executed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    rolled_back_at = db.Column(db.DateTime(timezone=True), nullable=True)
    rollback_reason = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    incident = db.relationship("Incident", back_populates="response_actions")
    alert = db.relationship("Alert", back_populates="response_actions")
    policy = db.relationship("ResponsePolicy", back_populates="response_actions")
    requested_by = db.relationship("User", foreign_keys=[requested_by_id])
    approved_by = db.relationship("User", foreign_keys=[approved_by_id])

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "action_uid": self.action_uid,
            "incident_id": self.incident_id,
            "incident_uid": self.incident.incident_uid if self.incident else None,
            "alert_id": self.alert_id,
            "alert_uid": self.alert.alert_uid if self.alert else None,
            "policy_id": self.policy_id,
            "policy_name": self.policy.name if self.policy else None,
            "action_type": self.action_type,
            "target": self.target,
            "execution_mode": self.execution_mode,
            "is_simulated": self.execution_mode == "simulation",
            "status": self.status,
            "reason": self.reason,
            "verification_result": self.verification_result,
            "execution_details": self.execution_details,
            "requested_by_id": self.requested_by_id,
            "requested_by": self.requested_by.username if self.requested_by else None,
            "approved_by_id": self.approved_by_id,
            "approved_by": self.approved_by.username if self.approved_by else None,
            "approved_at": isoformat_utc(self.approved_at),
            "executed_at": isoformat_utc(self.executed_at),
            "rolled_back_at": isoformat_utc(self.rolled_back_at),
            "rollback_reason": self.rollback_reason,
            "created_at": isoformat_utc(self.created_at),
        }
