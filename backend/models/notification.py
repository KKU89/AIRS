from database import db
from utils.time_utils import isoformat_utc, utc_now


class Notification(db.Model):
    __tablename__ = "notifications"

    id = db.Column(db.Integer, primary_key=True)
    notification_uid = db.Column(db.String(40), unique=True, nullable=False, index=True)
    event_type = db.Column(db.String(40), nullable=False, index=True)
    title = db.Column(db.String(255), nullable=False)
    message = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(20), nullable=False, default="Info")
    channel = db.Column(db.String(20), nullable=False, default="dashboard")
    telegram_sent = db.Column(db.Boolean, nullable=False, default=False)
    telegram_status = db.Column(db.String(40), nullable=False, default="not_applicable")
    telegram_message_id = db.Column(db.String(64), nullable=True)
    telegram_error = db.Column(db.Text, nullable=True)
    is_read = db.Column(db.Boolean, nullable=False, default=False, index=True)
    related_alert_id = db.Column(db.Integer, db.ForeignKey("alerts.id"), nullable=True)
    related_incident_id = db.Column(db.Integer, db.ForeignKey("incidents.id"), nullable=True)
    related_action_id = db.Column(db.Integer, db.ForeignKey("response_actions.id"), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "notification_uid": self.notification_uid,
            "event_type": self.event_type,
            "title": self.title,
            "message": self.message,
            "severity": self.severity,
            "channel": self.channel,
            "telegram_sent": self.telegram_sent,
            "telegram_status": self.telegram_status,
            "telegram_message_id": self.telegram_message_id,
            "telegram_error": self.telegram_error,
            "is_read": self.is_read,
            "related_alert_id": self.related_alert_id,
            "related_incident_id": self.related_incident_id,
            "related_action_id": self.related_action_id,
            "created_at": isoformat_utc(self.created_at),
        }
