from database import db
from utils.time_utils import isoformat_utc, utc_now
from utils.validators import ALERT_TYPE_LABELS


class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    alert_uid = db.Column(db.String(40), unique=True, nullable=False, index=True)
    alert_type = db.Column(db.String(64), nullable=False, index=True)
    source_ip = db.Column(db.String(45), nullable=False, index=True)
    destination_ip = db.Column(db.String(45), nullable=True)
    host_identifier = db.Column(db.String(128), nullable=True)
    attempt_count = db.Column(db.Integer, nullable=False, default=1)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    description = db.Column(db.Text, nullable=False)
    source = db.Column(db.String(32), nullable=False, default="manual", index=True)
    severity = db.Column(db.String(20), nullable=False, default="Low", index=True)
    classification_reason = db.Column(db.Text, nullable=False, default="")
    status = db.Column(db.String(32), nullable=False, default="New", index=True)
    is_demo = db.Column(db.Boolean, nullable=False, default=False)
    raw_payload = db.Column(db.JSON, nullable=True)
    submitted_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    submitted_by = db.relationship("User", back_populates="alerts")
    incidents = db.relationship("Incident", back_populates="related_alert", lazy="dynamic")
    response_actions = db.relationship("ResponseAction", back_populates="alert", lazy="dynamic")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "alert_uid": self.alert_uid,
            "alert_type": self.alert_type,
            "alert_type_label": ALERT_TYPE_LABELS.get(self.alert_type, self.alert_type),
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "host_identifier": self.host_identifier,
            "attempt_count": self.attempt_count,
            "timestamp": isoformat_utc(self.timestamp),
            "description": self.description,
            "source": self.source,
            "severity": self.severity,
            "classification_reason": self.classification_reason,
            "status": self.status,
            "is_demo": self.is_demo,
            "raw_payload": self.raw_payload,
            "submitted_by_id": self.submitted_by_id,
            "submitted_by": self.submitted_by.username if self.submitted_by else None,
            "created_at": isoformat_utc(self.created_at),
        }
