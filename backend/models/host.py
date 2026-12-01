from database import db
from utils.time_utils import isoformat_utc, utc_now


class Host(db.Model):
    __tablename__ = "hosts"

    id = db.Column(db.Integer, primary_key=True)
    host_identifier = db.Column(db.String(128), unique=True, nullable=False, index=True)
    hostname = db.Column(db.String(128), nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)
    os_type = db.Column(db.String(64), nullable=True)
    department = db.Column(db.String(64), nullable=True)
    isolation_status = db.Column(db.String(32), nullable=False, default="normal", index=True)
    isolation_mode = db.Column(db.String(20), nullable=True)
    last_action_id = db.Column(db.Integer, db.ForeignKey("response_actions.id"), nullable=True)
    isolated_at = db.Column(db.DateTime(timezone=True), nullable=True)
    restored_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "host_identifier": self.host_identifier,
            "hostname": self.hostname,
            "ip_address": self.ip_address,
            "os_type": self.os_type,
            "department": self.department,
            "isolation_status": self.isolation_status,
            "isolation_mode": self.isolation_mode,
            "last_action_id": self.last_action_id,
            "isolated_at": isoformat_utc(self.isolated_at),
            "restored_at": isoformat_utc(self.restored_at),
            "created_at": isoformat_utc(self.created_at),
            "updated_at": isoformat_utc(self.updated_at),
        }
