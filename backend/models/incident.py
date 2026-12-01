from database import db
from utils.time_utils import isoformat_utc, utc_now


class Incident(db.Model):
    __tablename__ = "incidents"

    id = db.Column(db.Integer, primary_key=True)
    incident_uid = db.Column(db.String(40), unique=True, nullable=False, index=True)
    related_alert_id = db.Column(
        db.Integer, db.ForeignKey("alerts.id"), nullable=False, index=True
    )
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(20), nullable=False, index=True)
    source_ip = db.Column(db.String(45), nullable=False, index=True)
    host_identifier = db.Column(db.String(128), nullable=True)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    assigned_analyst_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    status = db.Column(db.String(32), nullable=False, default="Open", index=True)
    resolution_notes = db.Column(db.Text, nullable=True)
    dedup_key = db.Column(db.String(255), nullable=True, index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    related_alert = db.relationship("Alert", back_populates="incidents")
    assigned_analyst = db.relationship("User", back_populates="assigned_incidents")
    response_actions = db.relationship("ResponseAction", back_populates="incident", lazy="dynamic")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "incident_uid": self.incident_uid,
            "related_alert_id": self.related_alert_id,
            "related_alert_uid": self.related_alert.alert_uid if self.related_alert else None,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "host_identifier": self.host_identifier,
            "timestamp": isoformat_utc(self.timestamp),
            "assigned_analyst_id": self.assigned_analyst_id,
            "assigned_analyst": (
                self.assigned_analyst.username if self.assigned_analyst else None
            ),
            "status": self.status,
            "resolution_notes": self.resolution_notes,
            "created_at": isoformat_utc(self.created_at),
            "updated_at": isoformat_utc(self.updated_at),
        }
